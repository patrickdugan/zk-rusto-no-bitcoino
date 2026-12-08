# TRACE-06C: complete precommitted macro-witness publication

## Result

Stock Bitcoin Core 31.1 accepted a fixed-payout delivery-bond path that publishes the entire 21,956-byte (175,648-bit) V2 macro witness in a single publication transaction. Across eight genuine pinned windows, both 64- and 80-byte chunk widths passed (16 confirmed publications). A fresh Rust process rederived the independently pinned reference paths after deletion of the exported inputs and evaluated the exact recovered bytes from the confirmed transaction witness. All 16 evaluations matched the expected verdict and prior gate count (eight valid and eight deliberately altered claims, counting the two widths). The test does not use a trusted verdict to decide the publication award: a valid or invalid committed input may satisfy its separate delivery duty.

This is a bounded publication test for data known to the setup before funding, not a general data-availability protocol or a proof that a claimant's chosen input is the authorized transition. The prior manifest independently pins the proof, program, interval, descriptor and committed input digest. The setup signs fixed transaction outputs, commits to the ordered SHA-256 hash of each chunk in a Tapscript leaf, and independently verifies the whole input digest before funding. No garbled labels, output preimages or private seeds are in this experiment. Presigning-key erasure remains an assumption.

## Measured stock relay and consensus results

| Format | Data items | Final item bytes | Tapscript bytes | Publication weight | Publication vB | Total funded path vB |
|---|---:|---:|---:|---:|---:|---:|
| 64-byte | 344 | 4 | 12,142 | 35,022 | 8,756 | 9,159 |
| 80-byte | 275 | 36 | 9,727 | 32,538 | 8,135 | 8,538 |

All eight cases at each width have identical measured transaction sizes. Each successful route contains three confirmed transactions (fund, activate, publish), four pre-funding graph signatures across the possible edges, and fixed fees of 800 + 800 + 15,000 sats in private regtest. All 158 hostile spends were rejected (78 hash equality, 46 invalid Schnorr signature, 18 immature sequence, 16 invalid Schnorr signature size). The adversarial matrix includes incomplete, extra, modified, reordered and padded pieces, wrong signers, altered payouts and cross-session substitution. Both ordinary withholding controls (one valid and one invalid reference transition) confirmed at 574 vB for three transactions. The separate 81-byte-piece control failed standard relay with bad-witness-nonstandard, not a claim of consensus invalidity. The 64-byte format demonstrates that the 10,000-byte legacy script size is not a blocking bound for this tested Tapscript. Restart and reorg recovery passed on the first publication with a distinct replacement block.

## Provenance

- Tested source: `164dc335d7a28816c1093f09679e72ec9bd957bf`.
- [Hosted CI](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48036462687), job 147374373881: locked build passed, 8-window export 28.94 s, private regtest 37.15 s, independent recovered-input test 40.47 s. All three 6 GiB replay guards passed; peak aggregate RSS 659.6, 96.5 and 681.0 MiB, respectively. Build outside watchdog.
- Core binary archive pinned to SHA-256 `b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e` from previous official release checksum verification. No release-signature verification claim.
- [Original artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48036462687/artifacts/16157206035), 100,490-byte ZIP, SHA-256 `7a9e7b43719488b3751b0ecf99ddbe0e0a5f66ae817dd22dff4a0264f02f7f87`. Independently downloaded and hashed.
- Full regtest.json, 62,630 bytes, SHA-256 `ab57ff59073a5faacf0cfbdaeaa393038e7e010e0af399e2910da89495681cff`, remains in original artifact together with recovered public fixture inputs and all logs. Compact log-derived summary: `receipts/trace06c_full_witness_compact.json`. Exact replay receipt `receipts/trace06c_recovered_input_replay.json`, SHA-256 `053fa565917c600a115db49f3859618508a5136e65fa04beb67813dd023b4d85`, Git blob `711d401314cb52d6dfeed38eb1cc111eba2ac53d`, matches original artifact bytes.
- Independent local `scripts/audit_trace06c_artifact.py` checked 16/16 recovered inputs against the prior manifest, replay and publication digests, complete shape/vbyte and verdict accounting, and rejected four malformed-artifact canaries. Source Git blob `9f50593e53b268f4a70bd9bd6d2c71d668aa1e3d` matches tested local bytes.

From the crate at the tested source:

```sh
export TRACE06C_PACKED_DIR=/tmp/trace06c-packed
cargo test --release --locked -j4 --test trace06c_full_witness -- --nocapture --test-threads=1
unset TRACE06C_PACKED_DIR
python3 scripts/regtest_trace06c_full_witness.py --bitcoind /path/to/bitcoind --manifest receipts/trace06b_terminal_manifest.json --packed /tmp/trace06c-packed --recovered /tmp/trace06c-recovered --out /tmp/trace06c-regtest.json
rm -r /tmp/trace06c-packed
export TRACE06C_RECOVERED_DIR=/tmp/trace06c-recovered TRACE06C_REPLAY_OUT=/tmp/trace06c-replay.json
cargo test --release --locked -j4 --test trace06c_full_witness -- --nocapture --test-threads=1
```

Audit the original downloaded artifact against the committed prior manifest:

```sh
python3 scripts/audit_trace06c_artifact.py /path/to/trace06c-164dc335.zip receipts/trace06b_terminal_manifest.json --verify-original
```

## Next gate

The full input bytes are small enough for this bounded publication duty. The much larger active-label vector (2,810,368 bytes per instance) remains a separate delivery bottleneck. Test separately generated public active-label seeds for the fixed committed input with independent private garbling randomness, explicit scope and label commitments. Do not publish the full garbling seed. Independently verify actual evaluated output commitments, cross-instance substitution and adversarial metadata. Even if the seed payload is small, a funded protocol must enforce availability of the ciphertext, seed and correct output commitment; malicious-garbler/input consistency and active-security proof remain separate.

General full-witness delivery, label acquisition, trustless funded verdict binding, statistical garbling, full macro schedule enforcement, formal implementation refinement, PQ and production remain unqualified.
