#!/bin/sh
# Exercises the public installer in an isolated HOME. No system service starts.
set -eu
umask 077
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
installer=$repo/install.sh
fail() { printf 'bootstrap test: %s\n' "$*" >&2; exit 1; }
[ -x "$installer" ] || fail 'public executable install.sh is missing'
[ "$#" -eq 0 ] || [ "$#" -eq 2 ] || fail 'supply both native binaries, or neither for ELF version fixtures'
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
export HOME=$temp/'test home'
export XDG_CACHE_HOME=$HOME/.cache XDG_CONFIG_HOME=$HOME/.config TMPDIR=$temp/tmp
export XDG_RUNTIME_DIR=$temp/runtime
unset DBUS_SESSION_BUS_ADDRESS
export BOOTSTRAP_TEST_MARKER=$temp/unexpected-call BOOTSTRAP_TEST_CURL_LOG=$temp/fetches
export BOOTSTRAP_TEST_SERVICE=$temp/service-state
mkdir -p "$HOME" "$TMPDIR" "$temp/bin" "$XDG_RUNTIME_DIR"
export TRENDPROXY_TEST_EXEC_LOG=$temp/artifact-executed

if [ "$#" -eq 2 ]; then
    manager=$(realpath -- "$1")
    engine=$(realpath -- "$2")
else
    # Synthetic x64 ELF fixtures only implement the two required version checks.
    cat > "$temp/version.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--hold") == 0) {
        puts("ready");
        fflush(stdout);
        for (;;) pause();
    }
    if (argc != 2 || strcmp(argv[1], "--version") != 0) return 2;
    const char *log = getenv("TRENDPROXY_TEST_EXEC_LOG");
    if (log) {
        FILE *f = fopen(log, "a");
        if (!f) return 3;
        fputs(VERSION "\n", f);
        fclose(f);
    }
    puts(VERSION);
    return 0;
}
C
    manager=$temp/'trendproxy fixture'
    engine=$temp/'wgproxyrs fixture'
    cc -D'VERSION="trendproxy 0.2.0"' "$temp/version.c" -o "$manager"
    cc -D'VERSION="wgproxyrs 0.3.0"' "$temp/version.c" -o "$engine"
fi

for tool in cargo rustc; do
    cat > "$temp/bin/$tool" <<'SH'
#!/bin/sh
printf '%s\n' "$0" >> "$BOOTSTRAP_TEST_MARKER"
exit 88
SH
done
cat > "$temp/bin/systemctl" <<'SH'
#!/bin/sh
set -eu
[ "$1" = --user ] || exit 88
shift
cmd=$1
shift
dir=$BOOTSTRAP_TEST_SERVICE
unit=$XDG_CONFIG_HOME/systemd/user/trendproxy.service
last=
for arg in "$@"; do last=$arg; done
[ "$cmd:$last" = daemon-reload: ] || [ "$last" = trendproxy.service ] || exit 88
case "$cmd" in
    show)
        [ ! -e "$dir/unavailable" ] || exit 1
        path=$unit
        load=loaded
        unit_state=$(cat "$dir/enabled")
        if [ -e "$dir/wrong-fragment" ]; then path=$dir/foreign.service; fi
        if { [ ! -f "$unit" ] || [ -e "$dir/cached-miss" ]; } && [ ! -e "$dir/wrong-fragment" ]; then
            load=not-found
            path=
            unit_state=
        fi
        dropins=
        if [ -e "$dir/dropins" ]; then dropins=$unit.d/local.conf; fi
        printf 'LoadState=%s\nActiveState=%s\nUnitFileState=%s\nFragmentPath=%s\nDropInPaths=%s\nNeedDaemonReload=no\n' \
            "$load" "$(cat "$dir/active")" "$unit_state" "$path" "$dropins"
        ;;
    stop)
        printf 'stop\n' >> "$dir/mutations"
        [ ! -e "$dir/fail-stop" ] || exit 1
        echo inactive > "$dir/active"
        ;;
    disable)
        printf 'disable\n' >> "$dir/mutations"
        echo disabled > "$dir/enabled"
        rm -f -- "$XDG_CONFIG_HOME/systemd/user/default.target.wants/trendproxy.service"
        ;;
    daemon-reload)
        if [ -f "$unit" ]; then
            [ -e "$dir/cached-miss" ] || exit 88
            rm "$dir/cached-miss"
        fi
        printf 'daemon-reload\n' >> "$dir/mutations"
        [ -f "$unit" ] || [ ! -e "$dir/fail-final-reload" ] || exit 1
        ;;
    *) exit 88;;
esac
SH
cat > "$temp/bin/rustup" <<'SH'
#!/bin/sh
[ "${BOOTSTRAP_TEST_SOURCE:-0}" = 1 ] || { echo rustup >> "$BOOTSTRAP_TEST_MARKER"; exit 88; }
[ "$1" = run ] && [ "$2" = 1.98.1 ] || exit 88
case "$3:$4" in
    cargo:--version) echo 'cargo 1.98.1 (fixture)' ;;
    rustc:--version) echo 'rustc 1.98.1 (fixture)' ;;
    *) echo build-before-checksum >> "$BOOTSTRAP_TEST_MARKER"; exit 88 ;;
esac
SH
cat > "$temp/bin/curl" <<'SH'
#!/bin/sh
[ "${BOOTSTRAP_TEST_SOURCE:-0}" = 1 ] || { echo curl >> "$BOOTSTRAP_TEST_MARKER"; exit 88; }
output=
transport=default
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output) output=$2; shift 2;;
        --ipv4) transport=ipv4; shift;;
        *) last=$1; shift;;
    esac
done
[ "${last:-}" = https://static.crates.io/crates/wgproxyrs/wgproxyrs-0.3.0.crate ] && [ -n "$output" ] || exit 88
printf '%s\n' "$transport" >> "$BOOTSTRAP_TEST_CURL_LOG"
if [ "${BOOTSTRAP_TEST_FALLBACK:-0}" = 1 ] && [ "$transport" = default ]; then exit 28; fi
printf 'tampered archive fixture\n' > "$output"
SH
chmod 700 "$temp/bin/"*
export PATH=$temp/bin:$PATH

sha() { sha256sum < "$1" | cut -d ' ' -f 1; }
msha=$(sha "$manager")
esha=$(sha "$engine")
bad=$(printf '%064d' 0)
prefix=$HOME/.local
release=$prefix/lib/trendproxy
unit=$XDG_CONFIG_HOME/systemd/user/trendproxy.service
mkdir -p "$BOOTSTRAP_TEST_SERVICE"
echo inactive > "$BOOTSTRAP_TEST_SERVICE/active"
echo disabled > "$BOOTSTRAP_TEST_SERVICE/enabled"
reject() {
    if "$@" >"$temp/out" 2>"$temp/err"; then fail 'expected action to be refused'; fi
}

# Exact upgrade boundary: emulate a previously verified v0.1 installer
# layout in a second isolated HOME from both actual ELF fixture versions.
if [ "$#" -eq 0 ]; then
    (
        export HOME=$temp/legacy-home
        export XDG_CONFIG_HOME=$HOME/.config
        export TRENDPROXY_TEST_EXEC_LOG=$temp/legacy-artifacts-executed
        legacy=$temp/legacy-manager
        cc -D'VERSION="trendproxy 0.1.0"' "$temp/version.c" -o "$legacy"
        [ "$("$legacy" --version)" = 'trendproxy 0.1.0' ]
        [ "$("$engine" --version)" = 'wgproxyrs 0.3.0' ]
        legacy_sha=$(sha "$legacy")
        lib=$HOME/.local/lib/trendproxy
        bin=$HOME/.local/bin
        state=$HOME/.local/state/trendproxy
        old="releases/0.1.0-$legacy_sha-$esha"
        mkdir -p "$lib/$old" "$bin" "$state/configs"
        install -m 0700 "$legacy" "$lib/$old/trendproxy"
        install -m 0700 "$engine" "$lib/$old/wgproxyrs"
        ln -s "$old" "$lib/current"
        ln -s ../lib/trendproxy/current/trendproxy "$bin/trendproxy"
        printf 'v1 fixture state
' > "$state/registry.toml"
        printf 'v2 fixture state
' > "$state/groups-v2.json"
        printf 'synthetic credential
' > "$state/configs/keep.conf"

        # A trusted old local artifact is NOT an admissible new installation.
        reject "$installer" --offline "$legacy" "$engine" --manager-sha256 "$legacy_sha" --engine-sha256 "$esha"
        grep -F 'manager version mismatch' "$temp/err" >/dev/null
        [ "$(readlink "$lib/current")" = "$old" ] && [ ! -L "$lib/previous" ]
        "$installer" --offline "$manager" "$engine" --manager-sha256 "$msha" --engine-sha256 "$esha"
        new="releases/0.2.0-$msha-$esha"
        [ "$(readlink "$lib/current")" = "$new" ] && [ "$(readlink "$lib/previous")" = "$old" ] || fail 'legacy verified pair was not retained'

        # Both unknown versions and mislabeled but checksum-correct pairs
        # must refuse rollback without changing the active pointers.
        for fake in "releases/0.9.0-$legacy_sha-$esha" "releases/0.1.0-$msha-$esha"; do
            mkdir "$lib/$fake"
            case "$fake" in
                releases/0.9.0-*) install -m 0700 "$legacy" "$lib/$fake/trendproxy";;
                *) install -m 0700 "$manager" "$lib/$fake/trendproxy";;
            esac
            install -m 0700 "$engine" "$lib/$fake/wgproxyrs"
            rm -- "$lib/previous"
            ln -s "$fake" "$lib/previous"
            reject "$installer" --rollback
            [ "$(readlink "$lib/current")" = "$new" ] && [ "$(readlink "$lib/previous")" = "$fake" ] || fail 'failed rollback changed install pointers'
        done
        rm -- "$lib/previous"
        ln -s "$old" "$lib/previous"
        "$installer" --rollback
        [ "$(readlink "$lib/current")" = "$old" ] && [ "$(readlink "$lib/previous")" = "$new" ] || fail 'rollback to v0.1 failed'
        [ "$("$bin/trendproxy" --version)" = 'trendproxy 0.1.0' ]
        "$installer" --rollback
        [ "$(readlink "$lib/current")" = "$new" ] && [ "$(readlink "$lib/previous")" = "$old" ] || fail 'roll-forward to v0.2 failed'
        [ "$("$bin/trendproxy" --version)" = 'trendproxy 0.2.0' ]
        grep -Fx 'v1 fixture state' "$state/registry.toml" >/dev/null
        grep -Fx 'v2 fixture state' "$state/groups-v2.json" >/dev/null
        grep -Fx 'synthetic credential' "$state/configs/keep.conf" >/dev/null
        [ "$(sha "$lib/$old/trendproxy")" = "$legacy_sha" ] || fail 'old artifact mutated'
        [ "$(sha "$lib/$new/trendproxy")" = "$msha" ] || fail 'new artifact mutated'
        "$installer" --uninstall
        [ -d "$lib/$old" ] && [ -d "$lib/$new" ] && [ -f "$state/configs/keep.conf" ] || fail 'uninstall removed old/new release or state'
    )
fi

"$installer" --help | grep -F -- '--offline' >/dev/null
mkdir -- "$temp/unsupported"
cat > "$temp/unsupported/uname" <<'SH'
#!/bin/sh
case "$1" in
    -s) echo Linux;;
    -m) echo aarch64;;
    *) exit 2;;
esac
SH
chmod 700 "$temp/unsupported/uname"
reject env PATH="$temp/unsupported:$PATH" "$installer" --doctor
grep -F 'requires Linux x86_64' "$temp/err" >/dev/null
BOOTSTRAP_TEST_SOURCE=1 "$installer" --doctor >"$temp/doctor"
grep -F 'x86_64' "$temp/doctor" >/dev/null
[ ! -e "$XDG_CACHE_HOME/trendproxy-bootstrap" ] && [ ! -e "$prefix" ] || fail 'doctor wrote installer state'

reject "$installer" --offline "$manager" "$engine" --manager-sha256 "$bad" --engine-sha256 "$esha"
grep -F 'manager SHA-256 mismatch' "$temp/err" >/dev/null
reject "$installer" --offline "$manager" "$engine" --manager-sha256 "$msha" --engine-sha256 "$bad"
grep -F 'engine SHA-256 mismatch' "$temp/err" >/dev/null
reject "$installer" --offline "$manager" "$engine" --manager-sha256 "$msha"
[ ! -e "$prefix" ] && [ ! -e "$TRENDPROXY_TEST_EXEC_LOG" ] || fail 'rejected artifact was executed or installed'

# x86-64 little-endian ELF is mandatory, not just a matching caller hash.
cp -- "$manager" "$temp/wrong-arch"
printf '\267\000' | dd of="$temp/wrong-arch" bs=1 seek=18 conv=notrunc status=none
reject "$installer" --offline "$temp/wrong-arch" "$engine" --manager-sha256 "$(sha "$temp/wrong-arch")" --engine-sha256 "$esha"
grep -F 'x86-64 ELF' "$temp/err" >/dev/null
[ ! -e "$prefix" ] && [ ! -e "$TRENDPROXY_TEST_EXEC_LOG" ] || fail 'wrong architecture artifact ran'

# Source fetch is checked before unpack, any compiler invocation or publication.
reject env BOOTSTRAP_TEST_SOURCE=1 "$installer"
grep -F 'wgproxyrs crate SHA-256 mismatch' "$temp/err" >/dev/null
: > "$BOOTSTRAP_TEST_CURL_LOG"
reject env BOOTSTRAP_TEST_SOURCE=1 BOOTSTRAP_TEST_FALLBACK=1 "$installer"
grep -F 'wgproxyrs crate SHA-256 mismatch' "$temp/err" >/dev/null
[ "$(cat "$BOOTSTRAP_TEST_CURL_LOG")" = "$(printf 'default\nipv4\n')" ] || fail 'expected one IPv4 retry to the same URL'
printf 'tampered local archive\n' > "$temp/local.crate"
reject env BOOTSTRAP_TEST_SOURCE=1 "$installer" --engine-crate "$temp/local.crate"
grep -F 'wgproxyrs crate SHA-256 mismatch' "$temp/err" >/dev/null
reject "$installer" --offline "$manager" "$engine" --manager-sha256 "$msha" --engine-sha256 "$esha" --metrics
grep -F 'only apply to source installs' "$temp/err" >/dev/null
[ ! -e "$prefix" ] && [ ! -e "$BOOTSTRAP_TEST_MARKER" ] || fail 'bad crate triggered a build or install'

# Exact bytes alone do not give the installer authority over an existing unit.
(
    export HOME=$temp/unmanaged-home
    export XDG_CONFIG_HOME=$HOME/.config
    unmanaged_unit=$XDG_CONFIG_HOME/systemd/user/trendproxy.service
    mkdir -p "$(dirname "$unmanaged_unit")"
    install -m 0600 "$repo/packaging/trendproxy.service" "$unmanaged_unit"
    reject "$installer" --uninstall --remove-service
    grep -F 'managed installation' "$temp/err" >/dev/null
    cmp -s "$repo/packaging/trendproxy.service" "$unmanaged_unit" || fail 'unmanaged unit was touched'
    [ ! -e "$HOME/.local" ] || fail 'service removal created an install tree'
    [ ! -e "$BOOTSTRAP_TEST_SERVICE/mutations" ] || fail 'unmanaged unit changed systemd state'
)

mkdir -p "$prefix/state/trendproxy"
printf 'state-only canary\n' > "$prefix/state/trendproxy/canary"
printf 'shell-profile canary\n' > "$HOME/.profile"
"$installer" --service --offline "$manager" "$engine" --manager-sha256 "$(printf '%s' "$msha" | tr 'a-f' 'A-F')" --engine-sha256 "$esha"
old=$(readlink "$release/current")
[ "$("$prefix/bin/trendproxy" --version)" = 'trendproxy 0.2.0' ]
[ "$("$release/current/wgproxyrs" --version)" = 'wgproxyrs 0.3.0' ]
[ -f "$unit" ] || fail 'explicit inert service unit was not installed'
[ ! -e "$BOOTSTRAP_TEST_SERVICE/mutations" ] || fail 'install changed service state'
"$installer" --offline "$manager" "$engine" --manager-sha256 "$msha" --engine-sha256 "$esha"
[ "$(readlink "$release/current")" = "$old" ] && [ ! -L "$release/previous" ] || fail 'reinstall was not idempotent'

cp -- "$manager" "$temp/update"
printf '\000bootstrap-test-update\000' >> "$temp/update"
"$installer" --offline "$temp/update" "$engine" --manager-sha256 "$(sha "$temp/update")" --engine-sha256 "$esha"
[ "$(readlink "$release/current")" != "$old" ] || fail 'update did not switch the pair'
"$installer" --rollback
[ "$(readlink "$release/current")" = "$old" ] || fail 'rollback did not restore the previous pair'
previous=$(readlink "$release/previous")
cmp -s "$repo/packaging/trendproxy.service" "$unit" || fail 'fixture unit differs'
installed_pair_unchanged() {
    [ -L "$prefix/bin/trendproxy" ] && [ "$(readlink "$release/current")" = "$old" ] &&
        [ "$(readlink "$release/previous")" = "$previous" ] || fail 'refusal changed installed pointers'
}

# A plain invocation may not silently deactivate the CLI under a service.
echo active > "$BOOTSTRAP_TEST_SERVICE/active"
echo enabled > "$BOOTSTRAP_TEST_SERVICE/enabled"
mkdir "$XDG_CONFIG_HOME/systemd/user/default.target.wants"
ln -s ../trendproxy.service "$XDG_CONFIG_HOME/systemd/user/default.target.wants/trendproxy.service"
reject "$installer" --uninstall
installed_pair_unchanged
cmp -s "$repo/packaging/trendproxy.service" "$unit" || fail 'plain uninstall touched unit'
[ ! -e "$BOOTSTRAP_TEST_SERVICE/mutations" ] || fail 'plain uninstall changed service state'
echo inactive > "$BOOTSTRAP_TEST_SERVICE/active"
reject "$installer" --uninstall
installed_pair_unchanged
echo active > "$BOOTSTRAP_TEST_SERVICE/active"
# External manual deletion is not evidence that enablement is gone.
mv -- "$unit" "$temp/staged-unit"
reject "$installer" --uninstall
installed_pair_unchanged
[ -L "$XDG_CONFIG_HOME/systemd/user/default.target.wants/trendproxy.service" ] ||
    fail 'default uninstall touched dangling enablement'
mv -- "$temp/staged-unit" "$unit"
reject "$installer" --rollback --remove-service
reject "$installer" --prefix "$HOME/other" --uninstall --remove-service
[ ! -e "$HOME/other" ] || fail 'invalid service removal wrote files'

# A release pointer without its CLI can be a prior interrupted install.
# Preserve the service until the operator restores a verifiable install pair.
mv -- "$prefix/bin/trendproxy" "$temp/managed-link"
reject "$installer" --uninstall --remove-service
mv -- "$temp/managed-link" "$prefix/bin/trendproxy"
installed_pair_unchanged
mv -- "$release/current" "$temp/managed-current"
ln -s "releases/0.2.0-$msha" "$release/current"
reject "$installer" --uninstall --remove-service
rm -- "$release/current"
mv -- "$temp/managed-current" "$release/current"
installed_pair_unchanged
cmp -s "$repo/packaging/trendproxy.service" "$unit" || fail 'unverified install touched unit'
[ ! -e "$BOOTSTRAP_TEST_SERVICE/mutations" ] || fail 'unverified install changed service state'

# Customized, shadowed or unverified services must remain untouched.
printf '\n# local customization\n' >> "$unit"
reject "$installer" --uninstall --remove-service
grep -q 'local customization' "$unit" || fail 'modified unit was touched'
install -m 0600 "$repo/packaging/trendproxy.service" "$unit"
for condition in wrong-fragment dropins unavailable; do
    : > "$BOOTSTRAP_TEST_SERVICE/$condition"
    reject "$installer" --uninstall --remove-service
    installed_pair_unchanged
    cmp -s "$repo/packaging/trendproxy.service" "$unit" || fail 'preflight failure touched unit'
    [ ! -e "$BOOTSTRAP_TEST_SERVICE/mutations" ] || fail 'preflight failure changed service state'
    rm "$BOOTSTRAP_TEST_SERVICE/$condition"
done
: > "$BOOTSTRAP_TEST_SERVICE/fail-stop"
reject "$installer" --uninstall --remove-service
installed_pair_unchanged
cmp -s "$repo/packaging/trendproxy.service" "$unit" || fail 'failed stop touched unit'
[ "$(cat "$BOOTSTRAP_TEST_SERVICE/mutations")" = stop ] || fail 'continued after failed stop'
rm "$BOOTSTRAP_TEST_SERVICE/fail-stop" "$BOOTSTRAP_TEST_SERVICE/mutations"

# Identity checks must not require a damaged release executable to run.
chmod 600 "$release/$old/wgproxyrs"
"$installer" --uninstall --remove-service
chmod 700 "$release/$old/wgproxyrs"
[ ! -L "$prefix/bin/trendproxy" ] && [ ! -e "$prefix/bin/trendproxy" ] || fail 'CLI link survived uninstall'
[ ! -L "$release/current" ] && [ ! -e "$release/current" ] || fail 'current pointer survived uninstall'
[ ! -e "$unit" ] && [ ! -L "$unit" ] || fail 'managed unit survived explicit removal'
[ ! -L "$XDG_CONFIG_HOME/systemd/user/default.target.wants/trendproxy.service" ] || fail 'service stayed enabled'
[ "$(cat "$BOOTSTRAP_TEST_SERVICE/mutations")" = "$(printf 'stop\ndisable\ndaemon-reload\n')" ] ||
    fail 'explicit removal should stop, disable and reload exactly once'
[ "$(readlink "$release/previous")" = "$previous" ] && [ -d "$release/$previous" ] &&
    [ -d "$release/$old" ] || fail 'uninstall removed backups'
# A repeated cleanup has nothing to stop, disable or reload.
rm "$BOOTSTRAP_TEST_SERVICE/mutations"
"$installer" --uninstall --remove-service
[ ! -e "$BOOTSTRAP_TEST_SERVICE/mutations" ] || fail 'repeated uninstall mutated systemd'
grep -F 'state-only canary' "$prefix/state/trendproxy/canary" >/dev/null
grep -F 'shell-profile canary' "$HOME/.profile" >/dev/null
# A staged but not yet loaded unit uses an explicit reload before checking it.
"$installer" --service --offline "$manager" "$engine" --manager-sha256 "$msha" --engine-sha256 "$esha"
: > "$BOOTSTRAP_TEST_SERVICE/cached-miss"
: > "$BOOTSTRAP_TEST_SERVICE/fail-final-reload"
reject "$installer" --uninstall --remove-service
grep -F 'user manager reload failed' "$temp/err" >/dev/null
[ -L "$release/current" ] && [ -L "$prefix/bin/trendproxy" ] && [ ! -e "$unit" ] ||
    fail 'late service reload failure should retain install pointers'
[ "$(cat "$BOOTSTRAP_TEST_SERVICE/mutations")" = "$(printf 'daemon-reload\nstop\ndisable\ndaemon-reload\n')" ] ||
    fail 'cached-miss cleanup did not verify the freshly loaded unit'
rm "$BOOTSTRAP_TEST_SERVICE/fail-final-reload" "$BOOTSTRAP_TEST_SERVICE/mutations"
# A retry after the manager is available again verifies the absent unit,
# finishes CLI cleanup, and does not repeat service mutations.
DBUS_SESSION_BUS_ADDRESS=unix:path=$temp/fake-bus "$installer" --uninstall --remove-service
[ ! -L "$release/current" ] && [ ! -e "$unit" ] &&
    [ ! -e "$BOOTSTRAP_TEST_SERVICE/mutations" ] || fail 'retry after unit removal did not finish safely'
if [ "$#" -eq 0 ]; then
    # An actually running executable of this release must block CLI-only
    # uninstall, not be stopped implicitly. This is a synthetic local process.
    "$installer" --offline "$manager" "$engine" --manager-sha256 "$msha" --engine-sha256 "$esha"
    "$prefix/bin/trendproxy" --hold > "$temp/hold-ready" &
    hold_pid=$!
    trap 'kill "$hold_pid" 2>/dev/null || :; wait "$hold_pid" 2>/dev/null || :; rm -rf -- "$temp"' EXIT
    for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$temp/hold-ready" ] && break; sleep 0.1; done
    [ -s "$temp/hold-ready" ] || fail 'manager fixture did not start'
    installed=$(readlink "$release/current")
    reject "$installer" --uninstall
    grep -F 'process is still running' "$temp/err" >/dev/null
    [ "$(readlink "$release/current")" = "$installed" ] && [ -L "$prefix/bin/trendproxy" ] ||
        fail 'uninstall touched a running installation'
    kill -0 "$hold_pid" || fail 'uninstall stopped manually launched process'
    kill "$hold_pid"
    wait "$hold_pid" 2>/dev/null || :
    trap 'rm -rf -- "$temp"' EXIT
    "$installer" --uninstall
    [ ! -L "$release/current" ] && [ ! -L "$prefix/bin/trendproxy" ] ||
        fail 'stopped CLI-only install was not removed'
fi
[ ! -e "$BOOTSTRAP_TEST_MARKER" ] || fail 'offline install invoked Cargo or network fetch'
printf 'Linux bootstrap passed: verified offline pair, reinstall/update/rollback, safe explicit service cleanup (fake systemctl), no service start.\n'
