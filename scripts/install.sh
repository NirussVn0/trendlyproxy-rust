#!/bin/sh
# Installs owner-trusted local Linux artifacts. Never starts a service or changes PATH/routing.
set -eu
umask 077
prefix=${HOME:?HOME is required}/.local
service=no
remove_service=no
mode=install
manager_version=0.2.0
usage() {
    echo 'Usage: install.sh [--prefix ABS_DIR] [--service] TRENDPROXY_BIN WGPROXYRS_BIN'
    echo '       install.sh [--prefix ABS_DIR] --rollback | --uninstall'
    echo '       install.sh --uninstall --remove-service'
}
die() { printf 'trendproxy installer: %s\n' "$*" >&2; exit 1; }
while [ "$#" -gt 0 ]; do
    case "$1" in
        --prefix) [ "$#" -ge 2 ] || die 'missing prefix'; prefix=$2; shift 2;;
        --service) service=yes; shift;;
        --remove-service) remove_service=yes; shift;;
        --rollback) mode=rollback; shift;;
        --uninstall) mode=uninstall; shift;;
        --help|-h) usage; exit 0;;
        --) shift; break;;
        -*) die 'unknown option';;
        *) break;;
    esac
done
[ "$(uname -s):$(uname -m)" = Linux:x86_64 ] || die 'Linux x86_64 is required'
case "$prefix" in /*) ;; *) die 'prefix must be absolute';; esac
[ "$prefix" != / ] || die 'refusing root prefix'
prefix=${prefix%/}
# Normalize only after verifying it exists; a custom prefix is chosen by the operator.
case "$prefix" in *'/../'*|*'/./'*|*/..|*/.) die 'use a normalized prefix';; esac
root=$prefix/lib/trendproxy
releases=$root/releases
bin=$prefix/bin
link=$bin/trendproxy
managed_link=../lib/trendproxy/current/trendproxy
[ "$service" = no ] || [ "$prefix" = "$HOME/.local" ] || die 'service unit requires default prefix'
[ "$mode" = install ] || [ "$service" = no ] || die '--service only applies to install'

service_paths() {
    here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
    unit_name=trendproxy.service
    unit=$here/../packaging/$unit_name
    config_base=${XDG_CONFIG_HOME:-$HOME/.config}
    config=${config_base%/}/systemd/user
    dest=$config/$unit_name
    runtime=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
}
parse_release_id() {
    release_name=$1
    expected_version=${release_name%%-*}
    # A prior v0.1 installation remains a rollback source; all other formats
    # are rejected. New installs are pinned separately to manager_version.
    case "$release_name" in 0.1.0-*-*|0.2.0-*-*) ;; *) die 'invalid release identifier';; esac
    release_rest=${release_name#*-}
    expected_manager=${release_rest%%-*}
    expected_engine=${release_rest#*-}
    [ "${#expected_manager}" -eq 64 ] && [ "${#expected_engine}" -eq 64 ] || die 'invalid release identifier'
    case "$expected_manager$expected_engine" in *[!0123456789abcdef]*) die 'invalid release digest';; esac
}
require_managed_installation() {
    # Exact unit bytes alone are not ownership evidence. Broken binaries do not
    # block cleanup, but the installer must recognize both managed links.
    [ -L "$link" ] && [ "$(readlink -- "$link")" = "$managed_link" ] && [ -L "$root/current" ] ||
        die 'no complete managed installation; service left untouched. Restore a verified pair or inspect manually'
    active_pointer=$(readlink -- "$root/current")
    case "$active_pointer" in releases/*) ;; *) die 'unexpected active release pointer';; esac
    parse_release_id "${active_pointer#releases/}"
}
if [ "$remove_service" = yes ]; then
    [ "$mode" = uninstall ] || die '--remove-service only applies to --uninstall'
    [ "$prefix" = "$HOME/.local" ] || die '--remove-service requires default prefix'
    # Do not auto-create a prefix to claim a pre-existing unit. The same
    # check is repeated under the installer lock before touching systemd.
    service_paths
    if [ -e "$dest" ] || [ -L "$dest" ]; then require_managed_installation; fi
fi
# Prevent concurrent installers. The lock is held by the shell until it exits.
[ "$(realpath -m "$root")" = "$root" ] && [ "$(realpath -m "$bin")" = "$bin" ] || die 'symlink or non-normalized install path refused'
[ ! -L "$root" ] && [ ! -L "$releases" ] && [ ! -L "$bin" ] || die 'symlink directory refused'
mkdir -p "$releases" "$bin"
trusted_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u "$1")" = "$(id -u)" ] || die 'install directory not owner-controlled'
    trusted_mode=$(stat -c %a "$1")
    [ "$((0$trusted_mode & 0022))" -eq 0 ] || die 'install directory is writable by others'
}
for install_dir in "$prefix" "$prefix/lib" "$root" "$releases" "$bin"; do trusted_dir "$install_dir"; done
lock=$root/.install.lock
[ ! -L "$lock" ] || die 'symlink lock refused'
if [ -e "$lock" ]; then
    [ -f "$lock" ] && [ "$(stat -c %u "$lock")" = "$(id -u)" ] && [ "$(stat -c %h "$lock")" = 1 ] || die 'unsafe installer lock'
    lock_mode=$(stat -c %a "$lock")
    [ "$((0$lock_mode & 0077))" -eq 0 ] || die 'unsafe installer lock permissions'
fi
exec 9>>"$lock"
flock -n 9 || die 'another installer is running'
require_x64_elf() {
    magic=$(od -An -v -tx1 -N6 -- "$1" | tr -d ' \n')
    machine=$(od -An -v -tx1 -j18 -N2 -- "$1" | tr -d ' \n')
    [ "$magic" = 7f454c460201 ] && [ "$machine" = 3e00 ] || die 'artifact must be an x86-64 ELF'
}
check_pair_versions() {
    # Trusted executable bytes were staged/checked for the current install,
    # or verified against their full release digests before rollback.
    manager_output=$(timeout --kill-after=2 10 "$1/trendproxy" --version 2>/dev/null) || die 'manager version check failed'
    [ "$manager_output" = "trendproxy $2" ] || die 'manager version mismatch'
    engine_output=$(timeout --kill-after=2 10 "$1/wgproxyrs" --version 2>/dev/null) || die 'engine version check failed'
    case "$engine_output" in 'wgproxyrs 0.3.0'|'wgproxyrs 0.3.0+trendproxy.metrics.1') ;; *) die 'engine version mismatch';; esac
}
verify_release() {
    release_path=$1
    parse_release_id "${release_path##*/}"
    trusted_dir "$release_path"
    for verify_bin in trendproxy wgproxyrs; do
        verify_file=$release_path/$verify_bin
        [ -f "$verify_file" ] && [ ! -L "$verify_file" ] && [ -x "$verify_file" ] || die 'release executable missing or unsafe'
        [ "$(stat -c %u "$verify_file")" = "$(id -u)" ] || die 'release executable not owner-controlled'
        verify_mode=$(stat -c %a "$verify_file")
        [ "$((0$verify_mode & 06022))" -eq 0 ] || die 'release executable permissions unsafe'
        require_x64_elf "$verify_file"
    done
    actual_manager=$(sha256sum "$release_path/trendproxy" | cut -d ' ' -f 1)
    actual_engine=$(sha256sum "$release_path/wgproxyrs" | cut -d ' ' -f 1)
    [ "$actual_manager" = "$expected_manager" ] && [ "$actual_engine" = "$expected_engine" ] || die 'release digest mismatch'
    check_pair_versions "$release_path" "$expected_version"
}
check_pointer() {
    p=$1
    if [ -L "$p" ]; then
        t=$(readlink "$p")
        case "$t" in releases/*) ;; *) die 'unexpected release pointer';; esac
        case "${t#releases/}" in ''|*/*|.|..) die 'unsafe release pointer';; esac
        [ ! -L "$root/$t" ] && { [ ! -e "$root/$t" ] || [ -d "$root/$t" ]; } || die 'unsafe release directory'
    elif [ -e "$p" ]; then die 'refusing to replace non-symlink release pointer'
    fi
}
check_pointer "$root/current"
check_pointer "$root/previous"
if [ -e "$link" ] || [ -L "$link" ]; then
    [ -L "$link" ] && [ "$(readlink "$link")" = "$managed_link" ] || die 'existing trendproxy binary is not managed by this installer'
fi

check_managed_unit() {
    [ "$(realpath -m -- "$config")" = "$config" ] || die 'unsafe service directory; inspect manually'
    for service_dir in "${config_base%/}" "${config_base%/}/systemd" "$config"; do trusted_dir "$service_dir"; done
    [ -f "$dest" ] && [ ! -L "$dest" ] && [ "$(stat -c %u -- "$dest")" = "$(id -u)" ] &&
        [ "$(stat -c %h -- "$dest")" = 1 ] && cmp -s -- "$unit" "$dest" ||
        die 'existing service differs from the packaged unit; inspect manually'
    unit_mode=$(stat -c %a -- "$dest")
    [ "$((0$unit_mode & 0022))" -eq 0 ] || die 'service file is writable by others'
    [ ! -e "$dest.d" ] && [ ! -L "$dest.d" ] || die 'local service drop-in exists; inspect manually'
}
systemd_user() {
    LC_ALL=C timeout 45 systemctl --user "$@"
}
service_status() {
    status=$(systemd_user show --all --no-pager -p LoadState -p ActiveState -p UnitFileState \
        -p FragmentPath -p DropInPaths -p NeedDaemonReload -- "$unit_name" 2>/dev/null) || return 1
    seen=
    while IFS='=' read -r field value; do
        case ",$seen," in *",$field,"*) return 1;; esac
        case "$field" in
            LoadState) unit_load=$value;;
            ActiveState) unit_active=$value;;
            UnitFileState) unit_enabled=$value;;
            FragmentPath) unit_fragment=$value;;
            DropInPaths) unit_dropins=$value;;
            NeedDaemonReload) unit_reload=$value;;
            *) return 1;;
        esac
        seen=$seen,$field
    done <<EOF
$status
EOF
    for required in LoadState ActiveState UnitFileState FragmentPath DropInPaths NeedDaemonReload; do
        case ",$seen," in *",$required,"*) ;; *) return 1;; esac
    done
}
require_managed_service_status() {
    service_status || die 'cannot verify user systemd service state; use the owning user session'
    [ "$unit_load" = loaded ] && [ "$unit_fragment" = "$dest" ] &&
        [ -z "$unit_dropins" ] && [ "$unit_reload" = no ] ||
        die 'user service is shadowed, customized or stale; inspect it before uninstall'
    case "$unit_enabled" in disabled|enabled) ;; *) die 'unexpected user service enablement; inspect manually';; esac
}
require_no_installed_processes() {
    # Compare executable identities from this install, not a broad process-name
    # match. Never signal a manually launched daemon/engine here.
    [ -L /proc/self/exe ] || die 'cannot inspect running processes without /proc'
    for proc_exe in /proc/[0-9]*/exe; do
        running_exe=$(readlink -- "$proc_exe" 2>/dev/null) || continue
        case "$running_exe" in
            "$releases"/*/trendproxy|"$releases"/*/wgproxyrs|\
            "$releases"/*/'trendproxy (deleted)'|"$releases"/*/'wgproxyrs (deleted)')
                die 'an installed TrendProxy or engine process is still running; stop it before uninstall';;
        esac
    done
}
require_no_service_refs() {
    for service_root in "$config" "$runtime/systemd/user"; do
        for relation in "$service_root"/*.wants "$service_root"/*.requires "$service_root"/*.upholds; do
            ref=$relation/$unit_name
            [ ! -e "$ref" ] && [ ! -L "$ref" ] ||
                die 'user service still has an enablement link; inspect it before uninstall'
        done
    done
}
require_service_absent() {
    [ "$unit_load" = not-found ] && [ "$unit_active" = inactive ] &&
        [ -z "$unit_enabled" ] && [ -z "$unit_fragment" ] && [ -z "$unit_dropins" ] ||
        die 'a user service is still configured or running; inspect it before uninstall'
}
if [ "$mode" = uninstall ]; then
    [ "$#" -eq 0 ] || die 'uninstall takes no binaries'
    if [ "$prefix" = "$HOME/.local" ]; then
        service_paths
        if [ -e "$dest" ] || [ -L "$dest" ]; then
            [ "$remove_service" = yes ] ||
                die 'user service exists; use --uninstall --remove-service for the unmodified packaged unit'
            require_managed_installation
            check_managed_unit
            service_status || die 'cannot verify user systemd service state; use the owning user session'
            if [ "$unit_load" = not-found ]; then
                # A freshly staged unit can be missing from a cached user
                # manager. Reload only if no active or shadow unit was found.
                require_service_absent
                systemd_user daemon-reload || die 'could not load the staged unit for verification'
            fi
            require_managed_service_status
            systemd_user stop -- "$unit_name" || die 'could not stop managed user service; install links kept'
            require_managed_service_status
            [ "$unit_active" = inactive ] || die 'managed user service did not become inactive'
            require_no_installed_processes
            check_managed_unit
            systemd_user disable -- "$unit_name" || die 'could not disable managed user service; install links kept'
            require_managed_service_status
            [ "$unit_active" = inactive ] && [ "$unit_enabled" = disabled ] ||
                die 'managed user service is not inactive and disabled'
            require_no_service_refs
            check_managed_unit
            rm -- "$dest"
            systemd_user daemon-reload || die 'unit file removed, but user manager reload failed; install links kept'
            service_status || die 'unit file removed, but service absence not confirmed; install links kept'
            require_service_absent
            echo 'Removed the verified managed user service.'
        else
            [ ! -e "$dest.d" ] && [ ! -L "$dest.d" ] || die 'local service drop-in exists; inspect manually'
            require_no_service_refs
            # An absent file does not imply that the user manager forgot it.
            # CLI-only installs on non-systemd/headless hosts need no bus.
            if [ -S "$runtime/systemd/private" ] || [ -S "$runtime/bus" ] ||
                [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
                service_status || die 'cannot verify user systemd service state; use the owning user session'
                require_service_absent
            fi
        fi
    fi
    require_no_installed_processes
    if [ -L "$link" ] || [ -L "$root/current" ]; then
        if [ -L "$link" ]; then rm -- "$link"; fi
        if [ -L "$root/current" ]; then rm -- "$root/current"; fi
        echo 'Uninstalled managed CLI and deactivated current release. State and release backups were preserved.'
    else
        echo 'No managed CLI or active release pointer to uninstall. State and release backups were preserved.'
    fi
    exit 0
fi
# GNU mv -T atomically replaces only the destination directory entry, not contents.
stage=$(mktemp -d "$root/.install.XXXXXX")
unit_stage=
cleanup() {
    [ -z "$unit_stage" ] || rm -f -- "$unit_stage"
    rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
pointer() {
    pointer_target=$1 pointer_dest=$2
    ln -s "$pointer_target" "$stage/pointer"
    mv -Tf -- "$stage/pointer" "$pointer_dest"
}
if [ "$mode" = rollback ]; then
    [ "$#" -eq 0 ] || die 'rollback takes no binaries'
    [ -L "$root/current" ] && [ -L "$root/previous" ] || die 'no previous release'
    old=$(readlink "$root/current"); prev=$(readlink "$root/previous")
    [ "$old" != "$prev" ] || die 'rollback pointers are identical; releases preserved, inspect previous interrupted switch'
    verify_release "$root/$prev"
    # A broken active release must not block recovery to a verified previous one.
    if (verify_release "$root/$old") >/dev/null 2>&1; then
        pointer "$prev" "$root/current"
        pointer "$old" "$root/previous"
    else
        pointer "$prev" "$root/current"
        rm -- "$root/previous"
        echo 'Previous active release was damaged; it remains on disk but is not a rollback target.' >&2
    fi
    [ -L "$link" ] || ln -s "$managed_link" "$link"
    echo 'Rolled back installed binary pointer. Restart any running daemon explicitly.'
    exit 0
fi
[ "$#" -eq 2 ] || { usage >&2; exit 2; }
if [ "$service" = yes ]; then
    service_paths
    [ -f "$unit" ] || die 'missing packaged user service'
    [ "$(realpath -m "$config")" = "$config" ] || die 'unsafe or non-normalized service directory'
    mkdir -p "$config"
    trusted_dir "$config"
    if [ -e "$dest" ] || [ -L "$dest" ]; then
        [ -f "$dest" ] && [ ! -L "$dest" ] && cmp -s "$unit" "$dest" || die 'existing service differs; inspect manually'
    else
        unit_stage=$(mktemp "$config/.trendproxy.XXXXXX")
        install -m 0600 -- "$unit" "$unit_stage"
    fi
fi
manager=$1 engine=$2
for src in "$manager" "$engine"; do
    [ -f "$src" ] && [ ! -L "$src" ] && [ -r "$src" ] || die 'artifact must be a readable regular file'
    require_x64_elf "$src"
done
mkdir "$stage/release"
install -m 0700 -- "$manager" "$stage/release/trendproxy"
install -m 0700 -- "$engine" "$stage/release/wgproxyrs"
# These are operator-trusted local executables; a version check is not authenticity verification.
require_x64_elf "$stage/release/trendproxy"
require_x64_elf "$stage/release/wgproxyrs"
check_pair_versions "$stage/release" "$manager_version"
manager_sha=$(sha256sum "$stage/release/trendproxy" | cut -d ' ' -f 1)
engine_sha=$(sha256sum "$stage/release/wgproxyrs" | cut -d ' ' -f 1)
release=$manager_version-$manager_sha-$engine_sha
if [ -e "$releases/$release" ] || [ -L "$releases/$release" ]; then
    [ -d "$releases/$release" ] && [ ! -L "$releases/$release" ] || die 'release path collision'
    verify_release "$releases/$release"
else
    mv -T -- "$stage/release" "$releases/$release"
fi
verify_release "$releases/$release"
if [ -n "$unit_stage" ]; then
    # Publish a fully written, no-clobber inert unit before switching binaries.
    ln -- "$unit_stage" "$dest" || die 'cannot install user service (existing unit preserved)'
    rm -- "$unit_stage"
    unit_stage=
fi
if [ -L "$root/current" ]; then
    old=$(readlink "$root/current")
    if [ "$old" != "releases/$release" ] && (verify_release "$root/$old") >/dev/null 2>&1; then
        pointer "$old" "$root/previous"
    fi
fi
pointer "releases/$release" "$root/current"
[ -L "$link" ] || ln -s "$managed_link" "$link"
printf 'Installed %s\nManager SHA-256: %s\nEngine SHA-256: %s\n' "$link" "$manager_sha" "$engine_sha"
echo 'No service started, PATH/routing unchanged. Run doctor; restart an existing daemon explicitly.'
