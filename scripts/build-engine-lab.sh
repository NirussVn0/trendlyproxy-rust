#!/bin/sh
# Build a test executable only. Requires Linux x64, rustup 1.98.1, git/tar,
# sha256sum, Python 3, and cached locked crates (or network); no service setup.
# Usage: scripts/build-engine-lab.sh EXISTING_OUTPUT_DIR [VERIFIED_LOCAL_CRATE]
# See engine-lab-driver.rs; use only with a freshly created private scratch dir.
set -eu
umask 077
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo "usage: $0 OUTPUT_DIR [LOCAL_CRATE]" >&2; exit 2; }
case "$(uname -sm)" in 'Linux x86_64') ;; *) echo 'lab requires Linux x86_64' >&2; exit 2 ;; esac
out=$(CDPATH='' cd -- "$1" && pwd -P)
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/trendproxy-lab-build.XXXXXXXX")
artifact=
cleanup() { rm -rf -- "$work"; if [ -n "$artifact" ]; then rm -rf -- "$artifact"; fi; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
source_sha=dce8c3e45b22d565947d8ab0e45f1f83f6febaa721663fd245dc00fa1754b6d0
if [ "$#" -eq 2 ]; then cp -- "$2" "$work/upstream.crate"; else
    curl -fsSL --proto '=https' --proto-redir '=https' \
        https://static.crates.io/crates/wgproxyrs/wgproxyrs-0.3.0.crate -o "$work/upstream.crate"
fi
(cd "$work" && printf '%s  upstream.crate\n' "$source_sha" | sha256sum -c --status)
tar -xzf "$work/upstream.crate" -C "$work"
cd "$work/wgproxyrs-0.3.0"
# Adapt only upstream's *test peer* echo service; the appended lab driver
# controls its own first peer transport. No shipping engine, resolver,
# production transport or host configuration is patched. Reject changed inputs.
python3 - tests/e2e.rs <<'PYLAB'
import sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.read_text()
old = "let mut staging: VecDeque<u8> = VecDeque::new();"
a, b = "                // TCP echo.\n", "                // DNS responder.\n"
if s.count(old) != 1 or s.count(a) != 1 or s.count(b) != 1:
    raise SystemExit("upstream test peer changed: refusing fixture adaptation")
s = s.replace(old, "let mut lab_echo = LabEcho::new(&mut sockets, echo_handle);")
i, j = s.index(a), s.index(b)
if i >= j: raise SystemExit("unexpected upstream test layout")
p.write_text(s[:i] + "                lab_echo.poll(&mut sockets);\n\n" + s[j:])
PYLAB
cat "$here/engine-lab-driver.rs" >> tests/e2e.rs
cargo +1.98.1 test --locked --no-run --test e2e --target-dir "$work/target" \
    --message-format=json-render-diagnostics > "$work/build.jsonl"
binary=$(python3 - "$work/build.jsonl" <<'PY'
import json,sys
with open(sys.argv[1]) as f:
    records=[json.loads(x) for x in f]
hits=[x["executable"] for x in records if x.get("executable") and
      x.get("target",{}).get("name")=="e2e" and "test" in x["target"]["kind"]]
if len(hits)!=1: sys.exit("expected one native e2e test executable")
print(hits[0])
PY
)
"$binary" --list | grep -Fxq 'trendproxy_three_peer_lab: test'
artifact=$(mktemp -d "$out/trendproxy-lab.XXXXXXXX")
cp -- "$binary" "$artifact/three-peer-lab"
cp -- LICENSE "$artifact/LICENSE.wgproxyrs"
(cd "$artifact" && sha256sum three-peer-lab LICENSE.wgproxyrs > SHA256SUMS)
printf '%s\n' "$artifact/three-peer-lab"
artifact=
