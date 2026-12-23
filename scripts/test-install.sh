#!/bin/sh
# Test only supplied local artifacts in a fresh private HOME. Never enables a service.
set -eu
umask 077
[ "$#" -eq 2 ] || { echo 'Usage: test-install.sh TRENDPROXY_BIN WGPROXYRS_BIN' >&2; exit 2; }
manager=$(realpath "$1")
engine=$(realpath "$2")
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
temp=$(mktemp -d)
trap 'rm -rf -- "$temp"' EXIT
export HOME=$temp/home
export XDG_CONFIG_HOME=$HOME/.config
export XDG_RUNTIME_DIR=$temp/runtime
unset DBUS_SESSION_BUS_ADDRESS
mkdir -p "$HOME/.local/state/trendproxy" "$XDG_RUNTIME_DIR"
printf 'synthetic state\n' > "$HOME/.local/state/trendproxy/canary"
prefix=$HOME/.local
root=$prefix/lib/trendproxy
"$here/install.sh" --service "$manager" "$engine"
old=$(readlink "$root/current")
[ "$( "$prefix/bin/trendproxy" --version)" = 'trendproxy 0.2.0' ]
[ "$( "$root/current/wgproxyrs" --version)" = "$("$engine" --version)" ]
[ -f "$XDG_CONFIG_HOME/systemd/user/trendproxy.service" ]
# A version-mismatched but otherwise valid ELF cannot replace the installed pair.
if "$here/install.sh" "$manager" "$manager"; then exit 1; fi
[ "$(readlink "$root/current")" = "$old" ]
# Idempotent reinstall must not create a different release.
"$here/install.sh" "$manager" "$engine"
[ "$(readlink "$root/current")" = "$old" ]
# A second test-only ELF differs by trailing bytes; never shipped or executed as a real release.
cp "$manager" "$temp/manager-v2"
printf '\000trendproxy-install-fixture\000' >> "$temp/manager-v2"
chmod 700 "$temp/manager-v2"
"$here/install.sh" "$temp/manager-v2" "$engine"
new=$(readlink "$root/current")
[ "$new" != "$old" ] && [ "$(readlink "$root/previous")" = "$old" ]
# A customized user service is never overwritten, nor may that failure switch releases.
printf '\n# local customization\n' >> "$XDG_CONFIG_HOME/systemd/user/trendproxy.service"
if "$here/install.sh" --service "$manager" "$engine"; then exit 1; fi
[ "$(readlink "$root/current")" = "$new" ]
grep -q 'local customization' "$XDG_CONFIG_HOME/systemd/user/trendproxy.service"
chmod 600 "$root/$old/wgproxyrs"
if "$here/install.sh" --rollback; then exit 1; fi
[ "$(readlink "$root/current")" = "$new" ]
chmod 700 "$root/$old/wgproxyrs"
"$here/install.sh" --rollback
[ "$(readlink "$root/current")" = "$old" ]
[ "$(readlink "$root/previous")" = "$new" ]
# A damaged active release must still be recoverable using a verified previous pair.
chmod 600 "$root/$old/wgproxyrs"
"$here/install.sh" --rollback
[ "$(readlink "$root/current")" = "$new" ]
[ ! -L "$root/previous" ]
chmod 700 "$root/$old/wgproxyrs"
# A customized unit must not be removed, even with explicit opt-in.
if "$here/install.sh" --uninstall; then exit 1; fi
if "$here/install.sh" --uninstall --remove-service; then exit 1; fi
[ -L "$prefix/bin/trendproxy" ] && [ "$(readlink "$root/current")" = "$new" ]
grep -q 'local customization' "$XDG_CONFIG_HOME/systemd/user/trendproxy.service"
# The operator owns custom cleanup; simulate it with the fixture file only.
mv -- "$XDG_CONFIG_HOME/systemd/user/trendproxy.service" "$temp/customized.service"
"$here/install.sh" --uninstall
[ ! -e "$prefix/bin/trendproxy" ] && [ ! -L "$prefix/bin/trendproxy" ]
[ ! -e "$root/current" ] && [ ! -L "$root/current" ]
grep -q 'synthetic state' "$HOME/.local/state/trendproxy/canary"
[ -d "$root/$old" ] && [ -d "$root/$new" ]
export HOME=$temp/second-home
mkdir -p "$HOME"
export XDG_CONFIG_HOME=$HOME/not-a-dir
printf 'fixture' > "$XDG_CONFIG_HOME"
if "$here/install.sh" --service "$manager" "$engine"; then exit 1; fi
[ ! -e "$HOME/.local/bin/trendproxy" ] && [ ! -L "$HOME/.local/bin/trendproxy" ]
[ ! -L "$HOME/.local/lib/trendproxy/current" ]
echo 'Installer lifecycle passed (isolated local artifacts; user service not started).'
