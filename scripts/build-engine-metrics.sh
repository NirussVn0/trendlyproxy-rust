#!/bin/sh
# Build the optional, distinctly versioned TrendProxy health-counter overlay.
# Usage: scripts/build-engine-metrics.sh EXISTING_OUTPUT_DIRECTORY [LOCAL_0.3.0_CRATE]
# Needs git, tar, GNU sha256sum, rustup/cargo, Rust's native build prerequisites,
# curl (only if no archive provided) and the pinned toolchain. Git Bash is intended
# for native Windows Rust; native Windows execution is a separate release gate.
# CARGO_NET_OFFLINE=true permits builds with a populated dependency cache.
# Set TRENDPROXY_ENGINE_TEST=1 to run all upstream and counter/peer loopback tests.
# Produces a NEW per-build directory; does not install or overwrite anything.
set -eu
umask 077
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo "usage: $0 OUTPUT_DIRECTORY [LOCAL_CRATE]" >&2; exit 2; }
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
out=$(CDPATH='' cd -- "$1" && pwd -P)
patch=$root/packaging/engine-metrics.patch
archive_digest=dce8c3e45b22d565947d8ab0e45f1f83f6febaa721663fd245dc00fa1754b6d0
source_commit=d9a042b431b46c78c4f35782f5f4ec14de28e4e1
version=0.3.0+trendproxy.metrics.1
work=$(mktemp -d "${TMPDIR:-/tmp}/trendproxy-engine.XXXXXXXX")
artifact=
cleanup() {
    # Both paths can only be private mktemp directories created by this invocation.
    rm -rf -- "$work"
    if [ -n "$artifact" ]; then rm -rf -- "$artifact"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ "$#" -eq 2 ]; then
    cp -- "$2" "$work/upstream.crate"
else
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
        https://static.crates.io/crates/wgproxyrs/wgproxyrs-0.3.0.crate --output "$work/upstream.crate"
fi
(cd "$work" && printf '%s  upstream.crate\n' "$archive_digest" | sha256sum --check --status)
tar -xzf "$work/upstream.crate" -C "$work"
cd "$work/wgproxyrs-0.3.0"
grep -Fq "$source_commit" .cargo_vcs_info.json
git apply --check --no-index "$patch"
git apply --no-index "$patch"
# Path is set explicitly so caller's cargo config cannot make us pick a stale binary.
target=$work/target
# MSYS converts process arguments, not arbitrary text destined for the manifest.
host=$(rustc +1.98.1 --version --verbose | sed -n 's/^host: //p')
case "$host" in
    x86_64-*-linux-*) name=wgproxyrs ;;
    x86_64-pc-windows-msvc) name=wgproxyrs.exe ;;
    *) echo "unsupported build host: $host" >&2; exit 1 ;;
esac
case ${TRENDPROXY_ENGINE_TEST:-0} in
    0) ;;
    1)
        cargo +1.98.1 test --locked --target "$host" --target-dir "$target"
        cargo +1.98.1 test --locked --target "$host" --target-dir "$target" \
            --test e2e udp_loopback_ -- --ignored --test-threads=1
        ;;
    *) echo "TRENDPROXY_ENGINE_TEST must be 0 or 1" >&2; exit 2 ;;
esac
cargo +1.98.1 build --locked --release --bin wgproxyrs --target "$host" --target-dir "$target"
bin=$target/$host/release/$name
[ "$("$bin" --version)" = "wgproxyrs $version" ]
artifact=$(mktemp -d "$out/wgproxyrs-metrics.$host.XXXXXXXX")
cp -- "$bin" "$artifact/$name"
cp -- LICENSE "$artifact/LICENSE.wgproxyrs"
patch_digest=$(sha256sum -- "$patch" | cut -c1-64)
printf 'upstream_version=0.3.0\nupstream_git=%s\nupstream_crate_sha256=%s\noverlay_version=%s\npatch_sha256=%s\nrust=1.98.1\ntarget=%s\n' \
    "$source_commit" "$archive_digest" "$version" "$patch_digest" "$host" > "$artifact/PROVENANCE"
(cd "$artifact" && sha256sum -- "$name" LICENSE.wgproxyrs PROVENANCE > SHA256SUMS && sha256sum --check --status SHA256SUMS)
printf 'Build output (not installed): %s\n' "$artifact"
artifact=
