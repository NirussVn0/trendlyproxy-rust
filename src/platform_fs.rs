//! Native Windows owner-private storage. Never treats an ordinary inherited
//! ACL, an ACL-less filesystem, or a reparse point as an acceptable key store.
//!
//! Scope: fixed local NTFS with non-adversarial current-user/SYSTEM/admin
//! processes. A process running as the same user (or a privileged local
//! administrator) is outside this data protection boundary, as on Unix.
use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
    ERROR_NOT_SUPPORTED, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetLengthSid,
    GetSecurityDescriptorControl, GetTokenInformation, INHERIT_ONLY_ACE, IsValidAcl, IsValidSid,
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, DELETE, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
    FILE_TYPE_PIPE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA, GetDriveTypeW,
    GetFileInformationByHandle, GetFileType, GetVolumeInformationW, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_ALWAYS, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

fn refused(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, message)
}

struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the security APIs used here return LocalFree allocations.
            unsafe { LocalFree(self.0) };
        }
    }
}

struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: OpenProcessToken returned this owned handle.
        unsafe { CloseHandle(self.0) };
    }
}

pub(crate) struct UserIdentity {
    // A SID contains u32 subauthorities: use aligned storage for Win32.
    sid: [u32; SECURITY_MAX_SID_SIZE as usize / 4],
    text: String,
}
impl UserIdentity {
    fn psid(&self) -> PSID {
        self.sid.as_ptr().cast_mut().cast()
    }

    fn query() -> io::Result<Self> {
        let mut handle = null_mut();
        // SAFETY: process pseudo-handle and output pointer are valid.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(handle);
        let mut bytes = 0;
        // SAFETY: Win32 documents a size query with null buffer, zero length.
        if unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut bytes) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                return Err(error);
            }
        }
        let size = bytes as usize;
        if !(size_of::<TOKEN_USER>()..=4096).contains(&size) {
            return Err(refused("invalid Windows token SID size"));
        }
        // Aligned for TOKEN_USER, which contains a pointer into this buffer.
        let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: the buffer is writable and at least bytes bytes long.
        if unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful TokenUser query initialized a TOKEN_USER in
        // the aligned buffer and its SID points to live token data.
        let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(refused("invalid Windows token SID"));
        }
        let size = unsafe { GetLengthSid(sid) } as usize;
        if !(8..=SECURITY_MAX_SID_SIZE as usize).contains(&size) {
            return Err(refused("invalid Windows token SID length"));
        }
        let mut stored = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
        // SAFETY: Win32 returned a valid SID of the checked length; local
        // storage is disjoint and large enough for the complete SID.
        unsafe {
            std::ptr::copy_nonoverlapping(sid.cast::<u8>(), stored.as_mut_ptr().cast(), size)
        };
        let mut string = null_mut();
        // SAFETY: SID points to the still-live, validated token SID.
        if unsafe { ConvertSidToStringSidW(sid, &mut string) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _local = LocalAllocation(string.cast());
        // SAFETY: successful ConvertSidToStringSidW returns a terminating NUL.
        let len = (0..192)
            .find(|index| unsafe { *string.add(*index) } == 0)
            .ok_or_else(|| refused("Windows SID string exceeds limit"))?;
        let text = String::from_utf16(unsafe { std::slice::from_raw_parts(string, len) })
            .map_err(|_| refused("invalid Windows SID string"))?;
        Ok(Self { sid: stored, text })
    }
}

pub(crate) fn current_user() -> io::Result<&'static UserIdentity> {
    static USER: OnceLock<UserIdentity> = OnceLock::new();
    if let Some(user) = USER.get() {
        return Ok(user);
    }
    let _ = USER.set(UserIdentity::query()?);
    USER.get()
        .ok_or_else(|| refused("Windows user identity unavailable"))
}

pub(crate) fn current_user_sid_string() -> io::Result<&'static str> {
    Ok(&current_user()?.text)
}

/// Owns the descriptor backing SECURITY_ATTRIBUTES. Keep it alive through the
/// synchronous CreateFile/CreateDirectory/CreateNamedPipe call, not an await.
pub(crate) struct PrivateSecurityAttributes {
    _descriptor: LocalAllocation,
    attrs: SECURITY_ATTRIBUTES,
}
impl PrivateSecurityAttributes {
    pub(crate) fn as_mut_ptr(&mut self) -> *mut SECURITY_ATTRIBUTES {
        &mut self.attrs
    }

    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: wide is NUL-terminated; descriptor is a valid output pointer.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            _descriptor: LocalAllocation(descriptor),
            attrs: SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
        })
    }
}

pub(crate) fn private_security_attributes(inherit: bool) -> io::Result<PrivateSecurityAttributes> {
    let user = current_user_sid_string()?;
    let flags = if inherit { "OICI" } else { "" };
    PrivateSecurityAttributes::from_sddl(&format!(
        "O:{user}D:P(A;{flags};FA;;;{user})(A;{flags};FA;;;SY)"
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AclPolicy {
    PrivateDisk,
    PrivatePipe,
    Ancestor,
    SourceFile,
}

// Windows Resource Protection (WRP) system objects can be owned by this OS
// servicing principal. The SID is documented by Microsoft:
// https://learn.microsoft.com/en-us/archive/msdn-magazine/2008/november/access-control-understanding-windows-file-and-registry-permissions
// S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464
// Fixed binary layout, including 4-byte alignment for SID subauthorities.
// Do not trust other service SIDs, translated display names or RID suffixes.
#[repr(C)]
struct TrustedInstallerSid {
    revision: u8,
    count: u8,
    authority: [u8; 6],
    subauthorities: [u32; 6],
}

static TRUSTED_INSTALLER_SID: TrustedInstallerSid = TrustedInstallerSid {
    revision: 1,
    count: 6,
    authority: [0, 0, 0, 0, 0, 5],
    subauthorities: [
        80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464,
    ],
};

fn is_trusted_installer(sid: PSID) -> bool {
    // SAFETY: caller validated sid; the static SID has the Win32 SID binary
    // layout and correct alignment. EqualSid reads, but does not mutate, it.
    unsafe { EqualSid(sid, (&raw const TRUSTED_INSTALLER_SID).cast_mut().cast()) != 0 }
}

fn check_acl(handle: RawHandle, object: SE_OBJECT_TYPE, policy: AclPolicy) -> io::Result<()> {
    let user = current_user()?;
    let mut owner = null_mut();
    let mut acl: *mut ACL = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: handle refers to an open file or pipe; outputs remain valid
    // until the descriptor allocation is freed.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            object,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _guard = LocalAllocation(descriptor);
    check_descriptor(user, owner, acl, descriptor, policy)
}

// Keep descriptor interpretation in one place so native tests can exercise
// synthetic ownership/DACL combinations without altering real file ownership
// or requiring administrator/TrustedInstaller impersonation.
fn check_descriptor(
    user: &UserIdentity,
    owner: PSID,
    acl: *mut ACL,
    descriptor: PSECURITY_DESCRIPTOR,
    policy: AclPolicy,
) -> io::Result<()> {
    let private = matches!(policy, AclPolicy::PrivateDisk | AclPolicy::PrivatePipe);
    // SAFETY: GetSecurityInfo returns these descriptor-owned pointers.
    if owner.is_null()
        || unsafe { IsValidSid(owner) } == 0
        || acl.is_null()
        || unsafe { IsValidAcl(acl) } == 0
    {
        return Err(refused("Windows object has no verifiable owner or DACL"));
    }
    let is_user = |sid| unsafe { EqualSid(sid, user.psid()) != 0 };
    let is_system = |sid| unsafe { IsWellKnownSid(sid, WinLocalSystemSid) != 0 };
    let trusted = |sid| {
        is_user(sid)
            || is_system(sid)
            || unsafe { IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 }
            || is_trusted_installer(sid)
    };
    if private && !is_user(owner) {
        // Private objects must explicitly set TokenUser as owner. An
        // elevated process may have a different default TokenOwner; it is
        // intentionally not trusted here.
        return Err(refused(
            "Windows private object owner differs from token user",
        ));
    }
    if !private && !trusted(owner) {
        return Err(refused(match policy {
            AclPolicy::Ancestor => "Windows path ancestor is not owned by a trusted principal",
            AclPolicy::SourceFile => "Windows source file is not owned by a trusted principal",
            _ => "Windows object is not owned by a trusted principal",
        }));
    }
    if policy == AclPolicy::PrivateDisk {
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: descriptor and control/revision outputs are live.
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if control & SE_DACL_PROTECTED == 0 {
            return Err(refused("Windows state requires a protected private DACL"));
        }
    }

    let mut seen_user = false;
    let mut seen_system = false;
    let count = u32::from(unsafe { (*acl).AceCount });
    if count > 256 {
        return Err(refused("Windows DACL is too complex to verify"));
    }
    for index in 0..count {
        let mut entry = null_mut();
        // SAFETY: validated ACL is still live, entry is an output pointer.
        if unsafe { GetAce(acl, index, &mut entry) } == 0 || entry.is_null() {
            return Err(refused("cannot inspect a Windows access rule"));
        }
        let header = unsafe { &*entry.cast::<ACE_HEADER>() };
        let inherit_only = u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0;
        if !private && (inherit_only || u32::from(header.AceType) == ACCESS_DENIED_ACE_TYPE) {
            // Inherit-only rules don't protect this object. Every traversed
            // child is checked separately. Deny rules don't grant capabilities.
            continue;
        }
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() + 4
        {
            return Err(refused("unsupported Windows access rule"));
        }
        // SAFETY: normal allow ACE contains a mask and variable-length SID.
        // IsValidAcl checked its layout, and the minimum SID size was checked.
        let allow = unsafe { &*entry.cast::<ACCESS_ALLOWED_ACE>() };
        let sid: PSID = (&raw const allow.SidStart).cast_mut().cast();
        // A SID has an eight-byte header and four bytes per subauthority.
        // Bound the variable tail to this ACE before asking Win32 to parse it.
        let capacity =
            usize::from(header.AceSize) - std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        let sid_size = 8 + 4 * usize::from(unsafe { *sid.cast::<u8>().add(1) });
        if sid_size > capacity || unsafe { IsValidSid(sid) } == 0 {
            return Err(refused("invalid SID in Windows access rule"));
        }
        if private {
            if !(is_user(sid) || is_system(sid)) {
                return Err(refused("Windows private object admits another principal"));
            }
            let full =
                allow.Mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS || allow.Mask & GENERIC_ALL != 0;
            seen_user |= !inherit_only && full && is_user(sid);
            seen_system |= !inherit_only && full && is_system(sid);
        } else {
            // Untrusted users may be able to add an unrelated sibling to the
            // drive root. They must not delete/rename children, change a
            // verified ancestor's ACL, ownership, attributes or reparse data.
            // A source file also requires protection against data mutation.
            let mut mutating = DELETE
                | WRITE_DAC
                | WRITE_OWNER
                | FILE_DELETE_CHILD
                | FILE_WRITE_ATTRIBUTES
                | FILE_WRITE_EA
                | GENERIC_ALL
                | GENERIC_WRITE;
            if policy == AclPolicy::SourceFile {
                use windows_sys::Win32::Storage::FileSystem::{FILE_APPEND_DATA, FILE_WRITE_DATA};
                mutating |= FILE_APPEND_DATA | FILE_WRITE_DATA;
            }
            if !trusted(sid) && allow.Mask & mutating != 0 {
                return Err(refused("Windows path is mutable by an untrusted principal"));
            }
        }
    }
    if private && !(seen_user && seen_system) {
        return Err(refused(
            "Windows private DACL must grant access to only owner and SYSTEM",
        ));
    }
    Ok(())
}

pub(crate) fn verify_private_pipe(handle: RawHandle) -> io::Result<()> {
    // SAFETY: caller passes a live Tokio named pipe handle.
    if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
        return Err(refused("expected a Windows named pipe"));
    }
    match check_acl(handle, SE_KERNEL_OBJECT, AclPolicy::PrivatePipe) {
        // NPFS is a kernel object implemented with file handles. Use the
        // documented handle check with the file object class only if the OS
        // rejects the object class, never after an ACL/owner rejection.
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(code) if code == ERROR_INVALID_PARAMETER as i32 || code == ERROR_NOT_SUPPORTED as i32
            ) =>
        {
            check_acl(handle, SE_FILE_OBJECT, AclPolicy::PrivatePipe)
        }
        result => result,
    }
}

fn valid_component(name: &OsStr) -> bool {
    let wide: Vec<_> = name.encode_wide().collect();
    if wide.is_empty() || wide.len() > 255 || matches!(wide.last(), Some(32 | 46)) {
        return false;
    }
    if wide
        .iter()
        .any(|&ch| ch < 32 || [34, 42, 47, 58, 60, 62, 63, 92, 124].contains(&ch))
    {
        return false;
    }
    // Avoid DOS devices even with an extension, because consumers of managed
    // paths (including wgproxyrs) also open them independently.
    let stem = name.to_string_lossy();
    let stem = stem
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    !(matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|digit| {
            matches!(
                digit,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    }))
}

/// Canonical spelling without following links or accepting Windows alternate
/// data streams/device namespaces. Only paths rooted on a DOS drive letter.
fn disk_path(path: &Path) -> io::Result<(PathBuf, PathBuf)> {
    if path.as_os_str().is_empty()
        || path.components().any(|part| match part {
            Component::ParentDir => true,
            Component::Normal(name) => !valid_component(name),
            Component::Prefix(prefix) => {
                !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
                    || !path.has_root()
            }
            _ => false,
        })
    {
        return Err(refused("Windows path is not a safe local disk path"));
    }
    let absolute = std::path::absolute(path)?;
    let mut parts = absolute.components();
    let drive = match parts.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
            _ => return Err(refused("UNC and device paths are not supported")),
        },
        _ => return Err(refused("expected a Windows disk drive path")),
    };
    if !matches!(parts.next(), Some(Component::RootDir)) {
        return Err(refused("expected an absolute Windows disk path"));
    }
    let root = PathBuf::from(format!("{}:\\", char::from(drive.to_ascii_uppercase())));
    let mut normalized = root.clone();
    for part in parts {
        match part {
            Component::Normal(name) if valid_component(name) => normalized.push(name),
            _ => return Err(refused("unsafe Windows path component")),
        }
    }
    Ok((normalized, root))
}

fn object_path(path: &Path) -> io::Result<Vec<u16>> {
    let (absolute, _) = disk_path(path)?;
    let wide: Vec<_> = "\\\\?\\"
        .encode_utf16()
        .chain(absolute.as_os_str().encode_wide())
        .chain([0])
        .collect();
    if wide.len() > 32_767 {
        return Err(refused("Windows path exceeds supported length"));
    }
    Ok(wide)
}

fn check_volume(root: &Path) -> io::Result<()> {
    let path: Vec<_> = root.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: path points to a NUL-terminated drive root.
    if unsafe { GetDriveTypeW(path.as_ptr()) } != DRIVE_FIXED {
        return Err(refused(
            "Windows private state requires a fixed local NTFS volume",
        ));
    }
    let mut name = [0u16; 32];
    let mut flags = 0;
    // SAFETY: path is NUL-terminated and the FS name/flags buffers are sized.
    if unsafe {
        GetVolumeInformationW(
            path.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if flags & FILE_PERSISTENT_ACLS == 0 || !name.starts_with(&[78, 84, 70, 83, 0]) {
        return Err(refused(
            "Windows private state requires NTFS with persistent ACLs",
        ));
    }
    Ok(())
}

fn open_handle(
    path: &Path,
    access: u32,
    share: u32,
    disposition: u32,
    directory: bool,
    attrs: Option<&mut PrivateSecurityAttributes>,
) -> io::Result<File> {
    let path = object_path(path)?;
    let attrs = attrs.map_or(null(), |attrs| &raw const attrs.attrs);
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            FILE_ATTRIBUTE_NORMAL
        };
    // SAFETY: path is NUL-terminated, attributes are live or null, and the
    // returned successful handle is owned exactly once by File.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            share,
            attrs,
            disposition,
            flags,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn file_info(file: &File, directory: bool) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let handle = file.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle is owned by File and info is an initialized output.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(refused("expected a Windows disk file or directory"));
    }
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(refused("Windows reparse paths are not supported"));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(refused(
            "expected a regular singly-linked file or directory",
        ));
    }
    Ok(info)
}

fn open_dir(path: &Path, policy: AclPolicy) -> io::Result<File> {
    let file = open_handle(
        path,
        READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        OPEN_EXISTING,
        true,
        None,
    )?;
    file_info(&file, true)?;
    check_acl(file.as_raw_handle(), SE_FILE_OBJECT, policy)?;
    Ok(file)
}

pub(crate) fn private_dir(path: &Path) -> io::Result<File> {
    open_dir(path, AclPolicy::PrivateDisk)
}

pub(crate) fn create_private_dir(path: &Path) -> io::Result<bool> {
    let path = object_path(path)?;
    let mut attrs = private_security_attributes(true)?;
    // SAFETY: path and attrs remain valid for this synchronous call.
    if unsafe { CreateDirectoryW(path.as_ptr(), attrs.as_mut_ptr()) } != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
        Ok(false)
    } else {
        Err(error)
    }
}

/// Validate every component without following reparse points, and pin each
/// visited directory against renames while opening its descendants.
pub(crate) fn trusted_directory(path: &Path, create: bool) -> io::Result<PathBuf> {
    let (absolute, root) = disk_path(path)?;
    check_volume(&root)?;
    let mut current = root.clone();
    let mut pins = vec![open_dir(&current, AclPolicy::Ancestor)?];
    let relative = absolute
        .strip_prefix(&root)
        .map_err(|_| refused("invalid Windows path root"))?;
    for part in relative.components() {
        current.push(part.as_os_str());
        let dir = match open_dir(&current, AclPolicy::Ancestor) {
            Ok(dir) => dir,
            Err(error) if create && error.kind() == ErrorKind::NotFound => {
                create_private_dir(&current)?;
                private_dir(&current)?
            }
            Err(error) => return Err(error),
        };
        pins.push(dir);
    }
    Ok(absolute)
}

pub(crate) fn open_source_file(path: &Path) -> io::Result<File> {
    let file = open_handle(
        path,
        GENERIC_READ,
        FILE_SHARE_READ,
        OPEN_EXISTING,
        false,
        None,
    )?;
    file_info(&file, false)?;
    check_acl(file.as_raw_handle(), SE_FILE_OBJECT, AclPolicy::SourceFile)?;
    Ok(file)
}

pub(crate) fn verify_private_file(file: &File) -> io::Result<()> {
    file_info(file, false)?;
    check_acl(file.as_raw_handle(), SE_FILE_OBJECT, AclPolicy::PrivateDisk)
}

pub(crate) fn open_private_file(path: &Path, writable: bool) -> io::Result<File> {
    let access = if writable {
        GENERIC_READ | GENERIC_WRITE
    } else {
        GENERIC_READ
    };
    let file = open_handle(
        path,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OPEN_EXISTING,
        false,
        None,
    )?;
    verify_private_file(&file)?;
    Ok(file)
}

pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    let mut attrs = private_security_attributes(false)?;
    let file = open_handle(
        path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        CREATE_NEW,
        false,
        Some(&mut attrs),
    )?;
    verify_private_file(&file)?;
    Ok(file)
}

pub(crate) fn open_private_lock(path: &Path, create: bool) -> io::Result<File> {
    let mut attrs = if create {
        Some(private_security_attributes(false)?)
    } else {
        None
    };
    let file = open_handle(
        path,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        if create { OPEN_ALWAYS } else { OPEN_EXISTING },
        false,
        attrs.as_mut(),
    )?;
    verify_private_file(&file)?;
    Ok(file)
}

/// A checked pathname must still identify the same filesystem object before
/// deleting it. The caller holds its state lock in an owner-private directory.
pub(crate) fn same_private_file(path: &Path, original: &File) -> io::Result<()> {
    let current = open_private_file(path, false)?;
    let old = file_info(original, false)?;
    let new = file_info(&current, false)?;
    if (
        old.dwVolumeSerialNumber,
        old.nFileIndexHigh,
        old.nFileIndexLow,
    ) != (
        new.dwVolumeSerialNumber,
        new.nFileIndexHigh,
        new.nFileIndexLow,
    ) {
        return Err(refused("Windows private file changed; preserved it"));
    }
    Ok(())
}

/// Publish a fully synced file on the same NTFS directory. No COPY_ALLOWED:
/// never fall back to a partial cross-volume write. WRITE_THROUGH is not an
/// NTFS directory fsync/power-loss guarantee for this same-volume move.
pub(crate) fn replace_same_directory(source: &Path, dest: &Path) -> io::Result<()> {
    if source.parent() != dest.parent() {
        return Err(refused(
            "Windows state replacement must stay in one directory",
        ));
    }
    // A corrupted existing target is not silently normalized on replacement.
    match open_private_file(dest, false) {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let source = object_path(source)?;
    let dest = object_path(dest)?;
    // SAFETY: both paths are NUL-terminated and live for the duration.
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            dest.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    const TRUSTED_INSTALLER: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const OTHER_SERVICE: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478465";

    fn verify_fixture(sddl: &str, policy: AclPolicy) -> io::Result<()> {
        use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner};

        let attrs = PrivateSecurityAttributes::from_sddl(sddl)?;
        let descriptor = attrs.attrs.lpSecurityDescriptor;
        let mut owner = null_mut();
        let mut owner_defaulted = 0;
        let mut acl = null_mut();
        let mut dacl_present = 0;
        let mut dacl_defaulted = 0;
        // SAFETY: the fixture's descriptor remains live and each pointer is
        // a writable output for these synchronous Win32 APIs.
        if unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut owner_defaulted) } == 0
            || unsafe {
                GetSecurityDescriptorDacl(
                    descriptor,
                    &mut dacl_present,
                    &mut acl,
                    &mut dacl_defaulted,
                )
            } == 0
            || dacl_present == 0
        {
            return Err(refused("invalid test security descriptor"));
        }
        check_descriptor(current_user()?, owner, acl, descriptor, policy)
    }

    #[test]
    fn trusted_installer_is_allowed_only_for_privileged_path_ancestry_and_source() {
        let user = current_user_sid_string().unwrap();
        // Parsed by Win32 from Microsoft's exact SID. This positive fixture
        // fails under the old three-principal ancestor allowlist.
        let protected_system_path = format!(
            "O:{TRUSTED_INSTALLER}D:P(A;;FA;;;{TRUSTED_INSTALLER})(A;;FA;;;SY)(A;;FR;;;{user})(A;;FR;;;WD)"
        );
        for policy in [AclPolicy::Ancestor, AclPolicy::SourceFile] {
            verify_fixture(&protected_system_path, policy).unwrap();
        }
        // A private owner must still be the current token user, not any
        // privileged OS owner. Even an otherwise owner-only DACL is not enough.
        let private_wrong_owner = format!("O:{TRUSTED_INSTALLER}D:P(A;;FA;;;{user})(A;;FA;;;SY)");
        for policy in [AclPolicy::PrivateDisk, AclPolicy::PrivatePipe] {
            assert!(verify_fixture(&private_wrong_owner, policy).is_err());
        }
        // A token whose default owner is Administrators still needs the
        // explicitly requested TokenUser owner for private files/pipes.
        let administrators_owned = format!("O:BAD:P(A;;FA;;;{user})(A;;FA;;;SY)");
        assert!(verify_fixture(&administrators_owned, AclPolicy::Ancestor).is_ok());
        assert!(verify_fixture(&administrators_owned, AclPolicy::PrivateDisk).is_err());
        assert!(verify_fixture(&administrators_owned, AclPolicy::PrivatePipe).is_err());
        // No extra principal may appear in the private DACL, even an exact
        // TrustedInstaller SID, whereas this ACE is safe for path ancestors.
        let extra_rule =
            format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;{TRUSTED_INSTALLER})");
        assert!(verify_fixture(&extra_rule, AclPolicy::Ancestor).is_ok());
        assert!(verify_fixture(&extra_rule, AclPolicy::PrivateDisk).is_err());
        assert!(verify_fixture(&extra_rule, AclPolicy::PrivatePipe).is_err());
        let exact_private = format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)");
        assert!(verify_fixture(&exact_private, AclPolicy::PrivateDisk).is_ok());
        assert!(verify_fixture(&exact_private, AclPolicy::PrivatePipe).is_ok());
    }

    #[test]
    fn other_service_owners_and_mutating_aces_are_not_trusted() {
        let user = current_user_sid_string().unwrap();
        let other_owner = format!("O:{OTHER_SERVICE}D:P(A;;FA;;;{user})(A;;FA;;;SY)");
        let other_full_ace =
            format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;{OTHER_SERVICE})");
        for policy in [
            AclPolicy::Ancestor,
            AclPolicy::SourceFile,
            AclPolicy::PrivateDisk,
            AclPolicy::PrivatePipe,
        ] {
            assert!(verify_fixture(&other_owner, policy).is_err());
            assert!(verify_fixture(&other_full_ace, policy).is_err());
        }
        // TrustedInstaller ownership must not mask an unrelated writable ACE.
        let unsafe_system_path = format!(
            "O:{TRUSTED_INSTALLER}D:P(A;;FA;;;{TRUSTED_INSTALLER})(A;;FA;;;SY)(A;;FA;;;WD)"
        );
        assert!(verify_fixture(&unsafe_system_path, AclPolicy::Ancestor).is_err());
        assert!(verify_fixture(&unsafe_system_path, AclPolicy::SourceFile).is_err());
    }

    #[test]
    fn rejects_ambiguous_windows_paths() {
        for path in [
            r"C:\a\..\b",
            r"C:relative",
            r"C:\state\config.conf:stream",
            r"C:\state\bad. ",
            r"\\server\share\state",
            r"\\.\pipe\state",
            r"C:\state\nUL.txt",
            r"C:\state\COM¹.txt",
        ] {
            assert!(disk_path(Path::new(path)).is_err());
        }
        let (normalized, _) = disk_path(Path::new(r"c:\safe\state")).unwrap();
        assert_eq!(normalized, Path::new(r"C:\safe\state"));
    }

    #[test]
    fn private_file_no_clobber_hardlink_refusal_and_replace() {
        let tmp = tempfile::tempdir().unwrap();
        let root = trusted_directory(&tmp.path().join("state"), true).unwrap();
        private_dir(&root).unwrap();
        let path = root.join("catalog");
        let mut source = create_private_file(&path).unwrap();
        source.write_all(b"fixture one").unwrap();
        source.sync_all().unwrap();
        assert_eq!(
            create_private_file(&path).unwrap_err().kind(),
            ErrorKind::AlreadyExists
        );
        let link = root.join("hardlink");
        std::fs::hard_link(&path, &link).unwrap();
        assert!(open_private_file(&path, false).is_err());
        std::fs::remove_file(link).unwrap();
        same_private_file(&path, &source).unwrap();
        drop(source);
        let replacement = root.join("tmp");
        let mut file = create_private_file(&replacement).unwrap();
        file.write_all(b"fixture two").unwrap();
        file.sync_all().unwrap();
        drop(file);
        replace_same_directory(&replacement, &path).unwrap();
        let mut bytes = Vec::new();
        open_private_file(&path, false)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        assert_eq!(bytes, b"fixture two");
    }

    #[test]
    fn windows_registry_preview_stop_and_event_history() {
        use crate::event_log::EventLog;
        use crate::registry::Registry;

        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let source = trusted_directory(&tmp.path().join("input"), true).unwrap();
        // Key-shaped placeholders only; the test never starts a tunnel.
        let data = format!(
            "[Interface]\nPrivateKey = {}=\nAddress = 192.0.2.5/32\n\n[Peer]\nPublicKey = {}=\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 0.0.0.0/0\n",
            "A".repeat(43),
            "E".repeat(43),
        );
        create_private_file(&source.join("alpha.conf"))
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
        let registry = Registry::open(&state).unwrap();
        let (_, ticket) = registry.preview_ticket(&source, "fixture").unwrap();
        assert!(registry.list().unwrap().is_empty());
        let instances = registry
            .import_confirmed(&source, "fixture", ticket)
            .unwrap();
        assert_eq!(instances.len(), 1);
        let config = &instances[0].config_path;
        open_private_file(config, false).unwrap();
        registry.set_desired("alpha", true).unwrap();
        registry.set_desired("alpha", false).unwrap();
        drop(registry);

        let registry = Registry::open(&state).unwrap();
        assert!(!registry.get("alpha").unwrap().desired_running);
        let events = EventLog::open(&state).unwrap();
        events.append("alpha", "engine started").unwrap();
        events.append("alpha", "engine stopped").unwrap();
        drop(events);
        let recent = EventLog::open(&state).unwrap().recent("alpha").unwrap();
        assert_eq!(recent.len(), 2);
        assert!(recent[0].ends_with("engine started"));
        assert!(recent[1].ends_with("engine stopped"));
        registry.remove("alpha").unwrap();
        assert!(registry.list().unwrap().is_empty());
        assert!(!config.exists());
    }

    #[test]
    #[ignore = "requires Windows symlink privilege or Developer Mode"]
    fn windows_reparse_directory_refused_without_touching_target() {
        let tmp = tempfile::tempdir().unwrap();
        let state = trusted_directory(&tmp.path().join("original"), true).unwrap();
        let alias = tmp.path().join("alias");
        std::os::windows::fs::symlink_dir(&state, &alias).unwrap();
        assert!(trusted_directory(&alias, false).is_err());
        assert!(std::fs::read_dir(&state).unwrap().next().is_none());
    }

    #[test]
    fn refuses_a_dacl_that_grants_world_read() {
        let tmp = tempfile::tempdir().unwrap();
        let root = trusted_directory(&tmp.path().join("state"), true).unwrap();
        let path = root.join("insecure-fixture");
        let user = current_user_sid_string().unwrap();
        let mut attributes = PrivateSecurityAttributes::from_sddl(&format!(
            "O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FR;;;WD)"
        ))
        .unwrap();
        let mut file = open_handle(
            &path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            CREATE_NEW,
            false,
            Some(&mut attributes),
        )
        .unwrap();
        file.write_all(b"non-secret fixture").unwrap();
        assert!(verify_private_file(&file).is_err());
    }
}
