#!/usr/bin/env bash
set -euo pipefail
# Arguments are disposable whir checkout, pinned capacity script, build volume.
test "$(git -C "$1" rev-parse HEAD)" = c206024010dd04d505f89e2802d5b4b87a0e8574
d="$1/integrations/bitvm3-nova/whir-bitvm"
mkdir -p "$d/examples/pqgc06"
cp "$(dirname "$0")/wiring.rs" "$d/examples/pqgc06/"
cp "$(dirname "$0")/field.rs" "$d/examples/pqgc06/main.rs"
export TMPDIR="$(realpath "$3")" CARGO_TARGET_DIR="$(realpath "$3")/target"
rustc --version
python3 "$2" "$TMPDIR"
/usr/bin/time -f 'tiny_build wall=%e peak_kib=%M' cargo build --release --locked --manifest-path "$d/Cargo.toml" --example pqgc06
