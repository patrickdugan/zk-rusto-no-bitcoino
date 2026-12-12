#!/usr/bin/env bash
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
cd "$d"
export R0VM="$1/engine/r0vm"
export CARGO_TARGET_DIR="$1/t4-target"
export RAYON_NUM_THREADS=4
export RUST_BACKTRACE=0
export RISC0_PROVER=ipc
ulimit -c 0
umask 077
test -x "$R0VM"
"$1/compiler/bin/rustc" -V
target=riscv32im-risc0-zkvm-elf
flags='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings -C panic=abort --cfg getrandom_backend="custom"'
RUSTC="$1/compiler/bin/rustc" RUSTFLAGS="$flags" cargo build --locked -p testnet4-guest --target "$target" --release
cargo build --locked -p pq-testnet4 --release
cargo test --locked -p pq-testnet4 --release
export ELF="$CARGO_TARGET_DIR/$target/release/testnet4-guest"
export HOST="$CARGO_TARGET_DIR/release/pq-testnet4"
out=$(mktemp -d "$1/testnet4.XXXXXXXX")
trap 'rm -f "$out"/{state,payment}{,.proof,.log} "$out/claims"; rmdir "$out"' EXIT
python3 oracle.py "$out" > "$out/claims"
# Independent native check using the sidecar's existing rust-bitcoin adapter.
(
    ref=$(mktemp -d "$1/reference.XXXXXXXX")
    mkdir -p "$ref/examples"
    cp ../../Cargo.toml "$ref/"
    cp -R ../../src "$ref/"
    cp reference.rs "$ref/examples/testnet4.rs"
    cargo run --manifest-path "$ref/Cargo.toml" --example testnet4 -- "$out"
)
while read -r name claim; do
    /usr/bin/time -f 'prove wall=%e peak_KiB=%M' "$HOST" prove "$ELF" "$claim" "$out/$name" "$out/$name.proof" | tee "$out/$name.log"
    image=$(sed -n 's/^image=//p' "$out/$name.log")
    test "$image" = dec5a1de564e1302928082092df23d2030d30b8420f52db126c5360712628908
    hash=$(sha256sum "$out/$name.proof" | cut -d' ' -f1)
    /usr/bin/time -f 'verify wall=%e peak_KiB=%M' "$HOST" verify "$image" "$claim" "$hash" "$out/$name.proof"
    if [[ -n "${ESPRESSOVM_SRC:-}" ]]; then
        PYTHONPATH="$ESPRESSOVM_SRC" python3 -m espressovm.testnet4 "$name" "$out/$name.proof" \
            --verifier "$HOST" --trusted-sha256 "$(sha256sum "$HOST" | cut -d' ' -f1)"
    fi
done < "$out/claims"
