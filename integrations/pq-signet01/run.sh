#!/usr/bin/env bash
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
cd "$d"
export R0VM="$1/engine/r0vm"
export CARGO_TARGET_DIR="$1/sg-target"
export RAYON_NUM_THREADS=4
export RUST_BACKTRACE=0
export RISC0_PROVER=ipc
ulimit -c 0
umask 077
test -x "$R0VM"
"$1/compiler/bin/rustc" -V
python3 -m unittest test_signet_headers.py -v
target=riscv32im-risc0-zkvm-elf
flags='-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings -C panic=abort --cfg getrandom_backend="custom"'
RUSTC="$1/compiler/bin/rustc" RUSTFLAGS="$flags" cargo build --locked -p signet01-guest --target "$target" --release
cargo build --locked -p pq-signet01 --release
cargo test --locked -p pq-signet01 --release
export ELF="$CARGO_TARGET_DIR/$target/release/signet01-guest"
export HOST="$CARGO_TARGET_DIR/release/pq-signet01"
out=$(mktemp -d "$1/signet01.XXXXXXXX")
trap 'rm -f "$out"/{signet_genesis,signet_tip}{,.proof,.log} "$out/claims" "$out/receipt.json"; rmdir "$out"' EXIT
python3 oracle.py "$out" > "$out/claims"

while read -r name claim; do
    /usr/bin/time -f 'prove wall=%e peak_KiB=%M' "$HOST" prove "$ELF" "$claim" "$out/$name" "$out/$name.proof" | tee "$out/$name.log"
    image=$(sed -n 's/^image=//p' "$out/$name.log")
    hash=$(sha256sum "$out/$name.proof" | cut -d' ' -f1)
    /usr/bin/time -f 'verify wall=%e peak_KiB=%M' "$HOST" verify "$image" "$claim" "$hash" "$out/$name.proof" | tee -a "$out/$name.log"
done < "$out/claims"

python3 - "$out" <<'PY'
import json, re, sys
from pathlib import Path

out = Path(sys.argv[1])
meta = json.loads(Path("fixtures/signet_fixtures_meta.json").read_text(encoding="utf-8"))
claims = {}
for line in (out / "claims").read_text(encoding="utf-8").splitlines():
    name, journal_hex = line.split()
    log = (out / f"{name}.log").read_text(encoding="utf-8")
    m_img = re.search(r"image=([0-9a-f]{64})", log)
    m_pr = re.search(r"proved=(\d+) journal=([0-9a-f]+) proof_sha256=([0-9a-f]{64}) bytes=(\d+) cycles=(\d+) user_cycles=(\d+) segments=(\d+) ms=(\d+)", log)
    m_vf = re.search(r"verified=(\d+) controls=(\d+) journal_sha256=([0-9a-f]{64}) proof_sha256=([0-9a-f]{64})", log)
    assert m_img and m_pr and m_vf, log
    claims[name] = {
        "mode": int(m_pr.group(1)),
        "image_id": m_img.group(1),
        "journal_hex": journal_hex,
        "journal_sha256": m_vf.group(3),
        "proof_sha256": m_pr.group(3),
        "proof_bytes": int(m_pr.group(4)),
        "total_cycles": int(m_pr.group(5)),
        "user_cycles": int(m_pr.group(6)),
        "segments": int(m_pr.group(7)),
        "prove_ms": int(m_pr.group(8)),
        "verify_controls_passed": int(m_vf.group(2)),
        "hashfn": "poseidon2",
        "dev_mode": False,
        "groth16_wrapper": False,
    }

receipt = {
    "schema": "pq-signet01-stark-receipt/v1",
    "network": "signet",
    "genesis_hash": meta["genesis_hash"],
    "genesis_prefix_range": meta["genesis_prefix_range"],
    "tip_window_range": meta["tip_window_range"],
    "coinbase_block_height": meta["coinbase_inclusion"]["block_height"],
    "coinbase_block_hash": meta["coinbase_inclusion"]["block_hash"],
    "coinbase_txid": meta["coinbase_inclusion"]["coinbase_txid"],
    "bip325_magic_verified": "ecc7daa2",
    "testnet4_genesis_rejected_control": True,
    "risc0_version": "3.1.0",
    "claims": claims,
    "canonical_chain_selection": False,
    "full_utxo_consensus": False,
    "offchain_verification_only": True,
    "custody_authorized": False,
    "security_qualification": "UNVERIFIED",
    "release_qualified": False,
}
print(json.dumps(receipt, indent=2, sort_keys=True))
print("::notice title=pq_signet01_stark_receipt::" + json.dumps(receipt, separators=(",", ":"), sort_keys=True))
PY
