# PQGC-01B V40: merged opening and assist transcript

V40 computes the 15 coordinates of rho and the parent chaining value supplied to V39. Its circuit starts immediately before `flock-merged-open-v1`, with an incoming 256-bit chaining value and empty pending bytes and scalar run. The fixed fixture has two ring-switched claims, zero packed-direct claims, 15 merged rounds, 15 multipoint rounds and 32 anchor rounds. The upstream source is pinned to `succinctlabs/flock@d5050a6baaccec3270c0609dd74c9f8d75dd5f24`.

The prefix derives two fork seeds through separate scalar squeezes. A child challenger starts from the BLAKE3 IV under the domain `flock-par-assist-v1` and observes those seeds. The assist executes on this child. The parent executes the V39 inner opening before receiving two closing child words. The resulting parent state contains the V39 ending CV, an empty byte buffer and a pending run of two scalar words. All parts of this checkpoint are exported and checked.

## Exact circuit

| Quantity | V40 |
| --- | ---: |
| Input bits | 133,248 |
| Output bits | 28,101 |
| Gates | 25,731,949 |
| AND gates | 3,781,853 |
| Ciphertext at 16 bytes per AND | 60,509,648 bytes |
| Serialized Boolean netlist | 308,895,816 bytes |
| Transcript hash rows | 401 of the archived 518 |
| Nonce predicates | 80 |
| Existing V38 input bits derived | 16,580 |
| Combined compact external inputs | 1,311,872 bits |

Netlist SHA-256: `2e4fbd353e04cc83e2462cf572b4b9d0a3880a7ef281e4653018e6bae338edf7`.

The builder instantiates the physical V39 netlist, whose SHA-256 is `b68efbf64f833e25f1eda758c77999f5fa5f4847842e5ce81d34e6d7dbedeb89`. Its initial CV wires connect directly to the computed parent handoff. The V39 observation inputs retain their shared V38 IDs. The new rho wires replace the first 1,920 V38 input bits. The builder also exports the ring, merged and assist challenges for later arithmetic work.

The merged rho rotates left by six: `rho[i] = merged_r[(i + 6) % 15]`. This rotation differs from the inner opening's OOD coordinate permutation. The native fixture reports `n_log = 8`, `dense_log = 15` and `k_cols = 7`; the rotation uses `dense_log - n_log - 1`.

## Transcript schedule

| Region | Hash rows | Nonce checks | Supplied bytes |
| --- | ---: | ---: | ---: |
| Merged label, two ring switches, batching, 15 rounds and fork seeds | 88 | 18 | 4,752 including incoming CV |
| Assist child, multipoint rounds, anchor and closing samples | 117 | 48 | 6,000 |
| Existing inner opening | 196 | 14 | 5,904 excluding its computed incoming CV |

The merged region absorbs two 128-word ring-switch vectors, derives seven challenges per vector with three PoW bits, derives two batching coefficients with six bits, then processes 15 two-word messages with two bits per challenge. Each merged challenge contributes one rho coordinate.

The child absorbs 256 dual values before its eight-bit batching check. Its 15 multipoint rounds and 32 anchor rounds use two bits each. The anchor's initial value joins the first round's two messages in a single three-word scalar run. The domain record uses opcode 1; protocol labels use opcode 2. The two fork samples and two closing samples remain separate calls.

For circuit evaluation, independent child closing gates can precede the parent suffix. Native event replay retains the actual execution order, including the late join and the pending scalar run. The raw capture records 567 transcript events and seven structural rows, for 574 TSV rows. Five snapshots cover the incoming state, child initialization, parent handoff, parent before joining and complete post-merge state.

## Validation

Local synthesis passed 419,840 new compression-output bit comparisons, 60,180 physical suffix-output comparisons and 112,404 final output comparisons across four lanes. The valid synthetic transcript passes all 80 nonce checks. Separate one-bit changes to a merged nonce, assist message and inner cap reject. These fixtures exercise transcript logic; their proof messages are synthetic.

`dependency_v40.mjs` checks ten one-bit source changes. Child mutations preserve rho and every parent suffix output while changing the pending child digest. Parent-prefix mutations propagate into both branches. An inner-cap mutation preserves the fork and child state.

Four executable framing mutants provide distinct controls. Rotating rho by five changes 912 output bits while preserving the PoW acceptance bit. Sampling the fork seeds in one vector call changes 10,993 bits. Joining the child early changes 7,492 bits. Discarding the pending child words changes 126 bits while preserving both the parent CV and PoW acceptance. Exact output parity detects each defect.

Four local garblings passed the registered parser and label controls. Every input and output wire was authenticated. Ordinary and GateTrace evaluation matched the expected outputs, fresh sessions produced distinct ciphertexts, and the first trial reproduced its ciphertext from its seed. Mutation, truncation and append controls rejected. Local medians were 2,161,327,597 ns for garbling and 1,765,255,991 ns for ordinary evaluation; peak process RSS was 688,623,616 bytes. `native_v40_local_receipt.json` records the successful local build and replay evidence.

The native gate captures one deterministic 256-block proof from the pinned Flock verifier. It compares every event and state snapshot with the independent reference, compares derived rho against the native opening point, and fills all 1,241,540 V38 inputs exactly once. Physical V40 output wires supply all 16,580 derived bits. The replay then evaluates the pinned 144,752,989-gate V37 arithmetic circuit and all three Merkle levels using those reconstructed inputs. The assist-message negative case must retain valid inner arithmetic and Merkle outputs while its PoW conjunction rejects.

Native traces, proof rows and paths stay in the disposable execution directory. Aggregate reports contain counts, hashes, timings and verdicts. The CI artifacts exclude raw native captures and ciphertext files.

The local native replay passed: 23,472 byte comparisons across the 567 events and state snapshots, all 220 queries, 32,768 cap bits, complete V38 input coverage and 256 bits of residual-claim parity. Its case verdicts were honest `[1,1,1,1]`, merged nonce `[0,0,0,0]`, assist message `[0,1,1,0]` and inner cap `[0,0,0,0]`, ordered as PoW, arithmetic, Merkle and combined acceptance. The initial native metadata guard caught the incorrect `k_cols = 6` assumption; after correction to seven, the locked run and physical replay passed.

## Hosted reproduction

[Run 48361437989](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48361437989) passed both `merged-transcript` and `native-connected` at commit `12f8e07c3d3b73422963e3c4ca2f3718f680a65c`. The hosted build reproduced the exact circuit and dependency receipt, ran four actual transcript garblings, captured the native proof and passed the shared-input arithmetic/Merkle replay. The resulting aggregate evidence is archived in [native_v40_receipt.json](native_v40_receipt.json).

| Hosted measurement | Result |
| --- | ---: |
| Actual transcript garblings | 4 |
| Median garbling time | 1,586,996,117 ns |
| Median ordinary evaluation | 1,276,748,790 ns |
| Median GateTrace evaluation | 1,303,860,273 ns |
| Median input authentication | 330,198,229 ns |
| Peak process RSS | 689,950,720 bytes |
| Ciphertext per garbling | 60,509,648 bytes |

All six parser controls passed. Each trial authenticated 133,248 input wires and 28,101 output wires, and ordinary and GateTrace evaluations matched the fixture outputs. The hosted native replay checked all 567 protocol events, five state snapshots and 23,472 bytes. It reproduced the complete V38 input, all 220 queries, 32,768 cap bits and 256-bit native residual claim. Its four acceptance cases match the local results above, including the assist mutation that preserves the parent arithmetic and Merkle outputs.

[Root Rust CI 48361438150](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48361438150) also passed formatting, all-target tests, Clippy with warnings denied and the fixture transaction inspection. The archived receipt records GitHub's ZIP digests for both V40 artifacts; an independent download and rehash of those ZIPs was not performed. Hosted timings and local timings retain separate provenance.

## Accounting and remaining work

The 205 added hash rows fit within the archived full Slim/chain histogram. That histogram already contributes to the conditional component ledger. V40 adds 144 AND gates for the new nonce predicates and their conjunction with V39. This adds 2,304 bytes to V39's 1,077,183,744-byte ledger, giving **1,077,186,048 bytes**. The existing duplicate target multiplier remains conservatively charged.

The new boundary leaves 117 earlier transcript hash rows to connect. The incoming merged CV still requires provenance from those rows. Arithmetic obligations also remain for the ring-switch claim checks, merged running claim and its final equality, multipoint endpoint, anchor endpoint, earlier PIOPs and matrix checks. V40 establishes challenge and state provenance through the covered transcript and checks its PoW predicates. Whole-verifier garbling and malicious-garbling, label-acquisition and post-quantum security qualification remain open.

## Reproduce

Node 22 and Rust 1.100.1 match CI. Use a disposable directory for large netlists and synthetic proof data. From the sidecar root:

```bash
work=/absolute/path/to/v40-work
mkdir -p "$work"
d=integrations/flock-gym
node "$d/mixed675_bristol.mjs" "$work/f128.bristol" > "$work/f128-construction.json"
node --max-old-space-size=4096 "$d/inner_transcript_v39.mjs" "$work" "$work/f128.bristol" > "$work/v39-construction.json"
node --max-old-space-size=4096 "$d/merged_transcript_v40.mjs" "$work" "$work/inner-transcript.pqgcpb" > "$work/construction.json"
node "$d/dependency_v40.mjs" "$work/merged-transcript-fixtures.json" > "$work/dependency.json"
diff -u "$d/dependency_v40_receipt.json" "$work/dependency.json"
sha256sum "$work/merged-transcript.pqgcpb"
```

The workflow `.github/workflows/pqgc01b-flock.yml` contains the complete locked garbler build, exact V37 expansion, native instrumentation and replay. It pins the garbler integration to `795666a6ab0912b876aad3ef35b7f9dc187574dc` and GSV to `af374b4a5bb5a805ecaea749c61ff446986e8f10`. `compare_transcript_v40.py` audits both garbling and native receipts. Run its two modes against the corresponding job directories:

```bash
python3 integrations/flock-gym/compare_transcript_v40.py garble GARBLER_RECEIPTS NETLISTS
python3 integrations/flock-gym/compare_transcript_v40.py native NATIVE_RECEIPTS GARBLER_RECEIPTS
```
