#!/bin/sh
# Public Ubuntu/CachyOS/Arch Linux x86-64 installer. No sudo, PATH edits or service starts.
set -eu
umask 077
export LC_ALL=C

rust_version=1.98.1
target=x86_64-unknown-linux-gnu
manager_version=0.2.0
engine_version=0.3.0
engine_crate=wgproxyrs-$engine_version.crate
engine_url=https://static.crates.io/crates/wgproxyrs/$engine_crate
engine_crate_sha=dce8c3e45b22d565947d8ab0e45f1f83f6febaa721663fd245dc00fa1754b6d0
mode=source
mode_set=no
prefix=
service=no
remove_service=no
metrics=no
local_crate=
manager_src=
engine_src=
manager_sha=
engine_sha=
stage=

usage() {
    cat <<'USAGE'
Usage (Linux x86-64):
  ./install.sh [--prefix ABS_DIR] [--service] [--engine-crate LOCAL_CRATE] [--metrics]
  ./install.sh [--prefix ABS_DIR] [--service] --offline MANAGER WGPROXYRS \
      --manager-sha256 SHA256 --engine-sha256 SHA256
  ./install.sh [--prefix ABS_DIR] --doctor | --rollback | --uninstall
  ./install.sh --uninstall --remove-service

Default: build the checked-out source with Rust 1.98.1 and the locked dependencies.
The wgproxyrs 0.3.0 crate is SHA-256 verified before extraction/build. --engine-crate
supplies that exact local archive without downloading it. Cargo may still fetch locked
dependencies; use CARGO_NET_OFFLINE=true only with a populated cache. --metrics opts
into the separately versioned health-counter overlay; the default is stock. --offline
accepts two prebuilt x86-64 ELF files
and SHA-256 values obtained independently from a trusted release; it uses no network
or build toolchain. --service only stages an optional user unit at the default prefix.
The default prefix is ~/.local. No admin, PATH edits, route changes or service starts.
Rollback/uninstall preserve profiles and release backups. Plain --uninstall refuses
existing service configuration or running installed processes. Explicit
--uninstall --remove-service stops, disables and removes only the verified,
unmodified packaged user unit before deactivating the install.
USAGE
}
die() { printf 'trendproxy bootstrap: %s\n' "$*" >&2; exit 1; }
choose_mode() {
    [ "$mode_set" = no ] || die 'choose only one of --offline, --doctor, --rollback or --uninstall'
    mode=$1
    mode_set=yes
}
while [ "$#" -gt 0 ]; do
    case "$1" in
        --prefix)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die 'missing prefix'
            [ -z "$prefix" ] || die 'duplicate prefix'
            prefix=$2; shift 2;;
        --service) service=yes; shift;;
        --remove-service) remove_service=yes; shift;;
        --metrics) metrics=yes; shift;;
        --engine-crate)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die 'missing local engine crate path'
            [ -z "$local_crate" ] || die 'duplicate local engine crate path'
            local_crate=$2; shift 2;;
        --offline)
            [ "$#" -ge 3 ] && [ -n "$2" ] && [ -n "$3" ] || die '--offline needs MANAGER and WGPROXYRS paths'
            choose_mode offline
            manager_src=$2 engine_src=$3; shift 3;;
        --manager-sha256)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die 'missing manager SHA-256'
            [ -z "$manager_sha" ] || die 'duplicate manager SHA-256'
            manager_sha=$2; shift 2;;
        --engine-sha256)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die 'missing engine SHA-256'
            [ -z "$engine_sha" ] || die 'duplicate engine SHA-256'
            engine_sha=$2; shift 2;;
        --doctor) choose_mode doctor; shift;;
        --rollback) choose_mode rollback; shift;;
        --uninstall) choose_mode uninstall; shift;;
        --help|-h) usage; exit 0;;
        *) die 'unknown argument; see ./install.sh --help';;
    esac
done

command -v uname >/dev/null 2>&1 || die 'uname is required'
[ "$(uname -s):$(uname -m)" = Linux:x86_64 ] || die 'requires Linux x86_64; this does not install Windows'
: "${HOME:?HOME is required}"
if [ -z "$prefix" ]; then prefix=$HOME/.local; fi
case "$prefix" in /*) ;; *) die 'prefix must be absolute';; esac
prefix=${prefix%/}
[ -n "$prefix" ] && [ "$prefix" != / ] || die 'refusing root prefix'
if [ "$service" = yes ]; then
    case "$mode" in source|offline) ;; *) die '--service only applies to install';; esac
    [ "$prefix" = "$HOME/.local" ] || die 'service unit requires default prefix'
fi
if [ "$remove_service" = yes ]; then
    [ "$mode" = uninstall ] || die '--remove-service only applies to --uninstall'
    [ "$prefix" = "$HOME/.local" ] || die '--remove-service requires default prefix'
fi
if [ "$mode" != source ] && { [ -n "$local_crate" ] || [ "$metrics" = yes ]; }; then
    die '--engine-crate and --metrics only apply to source installs'
fi
if [ "$mode" != offline ] && { [ -n "$manager_sha" ] || [ -n "$engine_sha" ]; }; then
    die 'artifact digests are only used with --offline'
fi

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
installer=$here/scripts/install.sh
[ -x "$installer" ] || die 'missing companion scripts/install.sh'
cache_home=${XDG_CACHE_HOME:-$HOME/.cache}
cache=${cache_home%/}/trendproxy-bootstrap
base_tools='cat chmod cmp cp cut dirname flock id install ln mkdir mktemp mv od readlink realpath rm sha256sum stat timeout tr'
build_tools='cc diff grep tar'
if [ -z "$local_crate" ] && [ ! -f "$cache/$engine_crate" ]; then build_tools="$build_tools curl"; fi
if [ "$metrics" = yes ]; then build_tools="$build_tools git rustup sed"; fi
missing_tools() {
    for tool in "$@"; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            printf '%s ' "$tool"
        fi
    done
}
distro() {
    if [ -r /etc/os-release ]; then
        while IFS= read -r os_line; do
            case "$os_line" in
                ID=*)
                    os_id=${os_line#ID=}
                    os_id=${os_id#\"}; os_id=${os_id%\"}
                    case "$os_id" in
                        ubuntu|debian|arch|cachyos) printf '%s\n' "$os_id"; return;;
                    esac;;
            esac
        done < /etc/os-release
    fi
    printf '%s\n' other
}
package_hints() {
    case "$(distro)" in
        ubuntu|debian) printf '%s\n' 'Ubuntu/Debian source packages: build-essential, ca-certificates, curl, diffutils, tar, coreutils, util-linux.';;
        arch|cachyos) printf '%s\n' 'CachyOS/Arch source packages: base-devel, ca-certificates, curl, diffutils, tar, coreutils, util-linux.';;
        *) printf '%s\n' 'Source build needs a C linker, CA certificates, curl, GNU tar/diffutils/coreutils and util-linux flock.';;
    esac
    printf 'Rust toolchain (explicit setup): rustup toolchain install %s --profile minimal\n' "$rust_version"
}
rust_tool() {
    if command -v rustup >/dev/null 2>&1; then
        # rustup run, without --install, never requests a missing toolchain install.
        rustup run "$rust_version" "$@"
    else
        "$@"
    fi
}
check_toolchain() {
    tm_cargo=$(rust_tool cargo --version 2>/dev/null) || return 1
    tm_rustc=$(rust_tool rustc --version 2>/dev/null) || return 1
    case "$tm_cargo" in "cargo $rust_version "*) ;; *) return 1;; esac
    case "$tm_rustc" in "rustc $rust_version "*) ;; *) return 1;; esac
}
# Intentional splitting of fixed command lists, not of user input.
# shellcheck disable=SC2086
missing_base=$(missing_tools $base_tools)
if [ "$mode" = doctor ]; then
    printf 'Platform: Linux x86_64 (%s)\n' "$(distro)"
    printf 'Target release pair: TrendProxy %s, wgproxyrs %s\n' "$manager_version" "$engine_version"
    printf 'Install prefix: %s\nSource build cache: %s\n' "$prefix" "$cache"
    case ":${PATH:-}:" in
        *":$prefix/bin:"*) echo 'PATH: installation bin directory is present';;
        *) echo 'PATH: installation bin directory is absent; use the full CLI path';;
    esac
    if [ -x "$prefix/bin/trendproxy" ]; then
        printf 'Installed CLI found: %s/bin/trendproxy (run its doctor for the actual engine version check)\n' "$prefix"
    else
        echo 'Installed CLI: not present or not executable'
    fi
    if [ -n "$missing_base" ]; then echo "Offline installer prerequisites missing: $missing_base"; else echo 'Offline installer prerequisites present'; fi
    # shellcheck disable=SC2086
    missing_build=$(missing_tools $build_tools)
    if [ -z "$missing_build" ] && check_toolchain; then
        printf 'Source build prerequisites present (Rust/Cargo %s)\n' "$rust_version"
    else
        printf 'Source build needs Rust/Cargo %s and build tools. Missing commands: %s\n' "$rust_version" "${missing_build:-none detected}"
        package_hints
    fi
    if command -v ss >/dev/null 2>&1 && command -v awk >/dev/null 2>&1 &&
        listeners=$(ss -Hltn 2>/dev/null); then
        printf '%s\n' "$listeners" | awk '{
            p=$4; sub(/^.*:/,"",p)
            if (p ~ /^[0-9]+$/ && p>=20000 && p<=21999) used[p]=1
        } END { for (n in used) count++; printf "Local TCP listeners in 20000-21999: %d (snapshot, not a bind test)\n", count }'
    else
        echo 'Local TCP port snapshot unavailable; daemon checks actual binds'
    fi
    [ -z "$missing_base" ]
    exit
fi
[ -z "$missing_base" ] || die "installer commands missing: $missing_base"
[ "$(realpath -m -- "$prefix")" = "$prefix" ] || die 'prefix must be normalized and must not resolve through a symlink'
case "$mode" in
    rollback) exec "$installer" --prefix "$prefix" --rollback;;
    uninstall)
        if [ "$remove_service" = yes ]; then set -- --remove-service; else set --; fi
        exec "$installer" --prefix "$prefix" --uninstall "$@";;
esac

cleanup() { [ -z "$stage" ] || rm -rf -- "$stage"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM

sha_of() (
    s=$(sha256sum < "$1") || exit 1
    printf '%s\n' "${s%% *}"
)
normalize_sha() (
    [ "${#1}" -eq 64 ] || exit 1
    case "$1" in *[!0123456789abcdefABCDEF]*) exit 1;; esac
    printf '%s' "$1" | tr 'A-F' 'a-f'
)
verify_sha() {
    checked_sha=$(sha_of "$1") || die "cannot compute $3 SHA-256"
    [ "$checked_sha" = "$2" ] || die "$3 SHA-256 mismatch"
}
require_x64_elf() {
    # ELF64 little-endian plus EM_X86_64; version checks are delegated.
    magic=$(od -An -v -tx1 -N6 -- "$1" | tr -d ' \n')
    machine=$(od -An -v -tx1 -j18 -N2 -- "$1" | tr -d ' \n')
    [ "$magic" = 7f454c460201 ] && [ "$machine" = 3e00 ] || die "$2 must be an x86-64 ELF"
}
copy_input() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ] || die "$3 must be a readable regular file, not a symlink"
    timeout 30 cp -P -- "$1" "$2" || die "cannot stage $3"
    [ -f "$2" ] && [ ! -L "$2" ] || die "$3 changed while staging"
}

if [ "$mode" = offline ]; then
    manager_sha=$(normalize_sha "$manager_sha") || die '--manager-sha256 must be 64 hex digits'
    engine_sha=$(normalize_sha "$engine_sha") || die '--engine-sha256 must be 64 hex digits'
    stage=$(mktemp -d)
    manager=$stage/trendproxy engine=$stage/wgproxyrs
    copy_input "$manager_src" "$manager" manager
    copy_input "$engine_src" "$engine" engine
    verify_sha "$manager" "$manager_sha" manager
    verify_sha "$engine" "$engine_sha" engine
else
    # shellcheck disable=SC2086
    missing_build=$(missing_tools $build_tools)
    if [ -n "$missing_build" ]; then package_hints >&2; die "source build commands missing: $missing_build"; fi
    if ! check_toolchain; then package_hints >&2; die "source build requires exact Rust/Cargo $rust_version"; fi
    [ -f "$here/Cargo.toml" ] && [ -f "$here/Cargo.lock" ] &&
        grep -Fqx "channel = \"$rust_version\"" "$here/rust-toolchain.toml" ||
        die 'checked-out source, Cargo.lock or toolchain pin missing'
    if [ "$metrics" = yes ]; then
        metrics_helper=$here/scripts/build-engine-metrics.sh
        [ -x "$metrics_helper" ] && [ -f "$here/packaging/engine-metrics.patch" ] ||
            die 'metrics overlay build helper is not present in this checkout'
    fi

    uid=$(id -u)
    private_dir() (
        [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u -- "$1")" = "$uid" ] || die 'cache directory not owner-controlled'
        dmode=$(stat -c %a -- "$1")
        [ "$((0$dmode & 0077))" -eq 0 ] || die 'installer cache directory must be private'
    )
    case "$cache_home" in /*) ;; *) die 'XDG_CACHE_HOME must be absolute';; esac
    [ -n "${cache_home%/}" ] || die 'refusing root cache directory'
    [ "$(realpath -m -- "$cache")" = "$cache" ] || die 'installer cache must be normalized and must not resolve through a symlink'
    mkdir -p -- "$cache"
    private_dir "$cache"
    build_lock=$cache/build.lock
    [ ! -L "$build_lock" ] || die 'symlink cache lock refused'
    if [ -e "$build_lock" ]; then
        [ -f "$build_lock" ] && [ "$(stat -c %u -- "$build_lock")" = "$uid" ] &&
            [ "$(stat -c %h -- "$build_lock")" = 1 ] || die 'unsafe cache lock'
        lockmode=$(stat -c %a -- "$build_lock")
        [ "$((0$lockmode & 0077))" -eq 0 ] || die 'unsafe cache lock permissions'
    fi
    exec 8>>"$build_lock"
    flock -n 8 || die 'another source installer is building'
    stage=$(mktemp -d "$cache/.stage.XXXXXX")
    archive=$cache/$engine_crate
    if [ -n "$local_crate" ]; then
        copy_input "$local_crate" "$stage/$engine_crate" 'local engine archive'
        verify_sha "$stage/$engine_crate" "$engine_crate_sha" 'wgproxyrs crate'
    elif [ -e "$archive" ] || [ -L "$archive" ]; then
        [ -f "$archive" ] && [ ! -L "$archive" ] || die 'unsafe cached engine archive'
        copy_input "$archive" "$stage/$engine_crate" 'cached engine archive'
        verify_sha "$stage/$engine_crate" "$engine_crate_sha" 'wgproxyrs crate'
    else
        fetch_crate() {
            curl --disable "$@" --fail --silent --show-error --location --proto '=https' \
                --proto-redir '=https' --tlsv1.2 --connect-timeout 10 --max-time 45 \
                --max-filesize 4194304 --output "$stage/$engine_crate" "$engine_url"
        }
        if ! fetch_crate; then
            echo 'Retrying the same official HTTPS crate URL over IPv4.' >&2
            fetch_crate --ipv4 || die 'download of pinned wgproxyrs crate failed; use --engine-crate with the exact official archive'
        fi
        verify_sha "$stage/$engine_crate" "$engine_crate_sha" 'wgproxyrs crate'
        cp -- "$stage/$engine_crate" "$stage/archive.verified"
        ln -- "$stage/archive.verified" "$archive" || die 'cached archive appeared during installation'
    fi

    build_cache() (
        [ ! -L "$1" ] || die 'symlink build cache refused'
        mkdir -p -- "$1"
        private_dir "$1"
    )
    manager_target=$cache/trendproxy-target
    build_cache "$manager_target"

    build_locked() (
        cd "$1"
        if command -v rustup >/dev/null 2>&1; then
            RUSTC=$(rustup which --toolchain "$rust_version" rustc)
        else
            RUSTC=$(command -v rustc)
        fi
        # Do not let an inherited compiler wrapper override the chosen toolchain.
        RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER=
        export RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
        rust_tool cargo build --locked --release --target "$target" --target-dir "$2" --bin "$3"
    )
    build_locked "$here" "$manager_target" trendproxy
    manager=$manager_target/$target/release/trendproxy
    if [ "$metrics" = yes ]; then
        metrics_out=$stage/metrics
        mkdir -- "$metrics_out"
        (
            # Reuse the verified archive, with no second source fetch by the helper.
            RUSTC=$(rustup which --toolchain "$rust_version" rustc)
            RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER=
            export RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
            "$metrics_helper" "$metrics_out" "$stage/$engine_crate"
        )
        set -- "$metrics_out"/wgproxyrs-metrics.*
        [ "$#" -eq 1 ] && [ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/wgproxyrs" ] ||
            die 'metrics build did not produce one native artifact'
        metrics_artifact=$1
        for output in wgproxyrs LICENSE.wgproxyrs PROVENANCE SHA256SUMS; do
            [ -f "$metrics_artifact/$output" ] && [ ! -L "$metrics_artifact/$output" ] ||
                die 'metrics artifact is missing a regular binary, license, provenance or manifest'
        done
        # Compare the known files, never follow arbitrary paths from a manifest.
        (cd "$metrics_artifact" && sha256sum -- wgproxyrs LICENSE.wgproxyrs PROVENANCE | cmp -s - SHA256SUMS) ||
            die 'metrics artifact digest check failed'
        engine=$metrics_artifact/wgproxyrs
    else
        # Extract only after checking the official pinned digest.
        mkdir -- "$stage/unpacked"
        tar --extract --gzip --file "$stage/$engine_crate" --directory "$stage/unpacked" \
            --no-same-owner --no-same-permissions
        unpacked=$stage/unpacked/wgproxyrs-$engine_version
        engine_source=$cache/wgproxyrs-$engine_version
        [ -f "$unpacked/Cargo.toml" ] && [ -f "$unpacked/Cargo.lock" ] || die 'verified crate is missing its manifest or lockfile'
        if [ -e "$engine_source" ] || [ -L "$engine_source" ]; then
            private_dir "$engine_source"
            # A stable source path makes repeated builds reusable; compare it to fresh verified content.
            diff -qr --no-dereference -- "$unpacked" "$engine_source" >/dev/null ||
                die 'cached engine sources differ from the verified crate; inspect the build cache'
        else
            chmod 0700 -- "$unpacked"
            mv -T -- "$unpacked" "$engine_source"
            private_dir "$engine_source"
        fi
        engine_target=$cache/wgproxyrs-target
        build_cache "$engine_target"
        build_locked "$engine_source" "$engine_target" wgproxyrs
        engine=$engine_target/$target/release/wgproxyrs
    fi
fi

require_x64_elf "$manager" manager
require_x64_elf "$engine" engine
set -- --prefix "$prefix"
if [ "$service" = yes ]; then set -- "$@" --service; fi
"$installer" "$@" "$manager" "$engine"
printf 'CLI: %s/bin/trendproxy; run its doctor to verify the installed pair.\n' "$prefix"
