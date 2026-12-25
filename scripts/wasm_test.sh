#!/usr/bin/env bash
set -euo pipefail

# Build youki with one Wasm engine and run the Wasm contest group with it.
# Requires the wasm32-wasip1 Rust target.

engine="${1:-}"
case "$engine" in
    wasmer|wasmedge|wasmtime) ;;
    *) echo "Usage: $0 <wasmer|wasmedge|wasmtime>" >&2; exit 1 ;;
esac

cd "$(dirname "${BASH_SOURCE[0]}")/.."

cargo build --locked -p wasm-sample --release --target wasm32-wasip1
# Keep the binaries in target/debug, where they are run from below.
env -u CARGO_BUILD_TARGET cargo build --locked -p youki -p contest -p runtimetest \
    --features "systemd,seccomp,wasm-$engine"

target_dir="${CARGO_TARGET_DIR:-target}"
sample="$target_dir/wasm32-wasip1/release/wasm-sample.wasm"
bin="$target_dir/debug"

# Other test groups unpack this bundle while they are being registered.
if [ ! -f bundle.tar.gz ]; then
    bundle="tests/contest/contest/bundle-$(uname -m).tar.gz"
    [ -f "$bundle" ] || bundle=tests/contest/contest/bundle.tar.gz
    cp "$bundle" bundle.tar.gz
fi

# contest reports failures and skips in its output, even when it exits zero.
sudo env CONTEST_WASM_SAMPLE="$sample" timeout -k 10s 3m \
    "$bin/contest" run --runtime "$bin/youki" --runtimetest "$bin/runtimetest" -t wasm | \
    awk '
        { print }
        / : ok$/ { passed = 1 }
        / : (not ok|skipped)$/ { failed = 1 }
        END { exit (failed || !passed) }
    '
