# TRACE-05C-B: fixed-family gate counts and terminal-branch frontier

## Outcome

Hosted CPU CI passed at `1b1f999809721441e12b09ef661dca9f1bad8bae`. Fixed-family REG_ROUTE, R_ALU and BRANCH circuits reduce the histogram-weighted one-instance gate projection by 44.2464% (1.793606x aggregate). Terminal-branch grouping gives a worst-fixture 3.085535x leaf reduction and 2.245857x optimistic authentication SHA-block reduction at widths 64 and 128. Neither arm meets the original joint 4x leaf / 2x actual aggregate ciphertext screening gate. Both results are valuable partial evidence; do not multiply independent savings into an unmeasured fused circuit estimate.

## Provenance

- [Successful hosted run](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48011894301), job 147291560712: locked Rust build, opcode test 1/1, locality tests 2/2, zero failures.
- [Original artifact](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48011894301/artifacts/16146348129), ZIP SHA-256 `43177e9fb3db232d40674a909be8237645b2bc625ae3c4dabf790dc12de4805a`. Downloaded bytes independently hashed.
- Archived receipts reconstructed from exact hosted log records and verified against the downloaded original SHA-256:
  - `receipts/trace05cb_opcode_specialization.json` (2,943 bytes): `424d7e7b5e4ec7186a0b9f968db6e6bbf8ac13850fa6759bc82c0aa1851851e1`.
  - `receipts/trace05cb_terminal_branch_locality.json` (136,358 bytes): `23cd82f92c01e37b5d7dd289338e88abbd3747ffc8b32812a3fc4ab568f2b651`.
- Rust 1.100.1 (20ddd0171 2026-11-25); unchanged Cargo.lock SHA-256 `f7ca01d137ac6b46bf9e01b2dd91d66bed0828725be25e2b5c10d760f47e7ef4`.
- Opcode test 170.83 s, 622,716 KiB measured peak process RSS; locality test 121.09 s, 636,620 KiB measured peak process RSS. CPU-only, four build/Rayon threads, one test thread. No aggregate RSS watchdog enforced.
- First run at 82b144f compiled but failed the assertion comparing the historical 3,244,810 garble count with the matched ExecuteMode count of 3,244,813. Revision 1b1f999 measures the generic ExecuteMode baseline directly and preserves both historical and matched counts. No semantic assertion was relaxed.

## Fixed-family specialization

Each candidate retains the full V2 witness input ABI, the checkpoint and code authentication checks, unchanged RAM and proof cursor, exact transcript/register semantics and sticky rejection. The opcode is a circuit construction parameter and an authenticated instruction-byte constraint. Default generic dispatch is byte-identical to the parent. No statement-level or funded-protocol promotion.

| Family | Dynamic count (4 fixtures) | Generic ExecuteMode nf | Specialized ExecuteMode nf | Ratio |
|---|---:|---:|---:|---:|
| REG_ROUTE | 7,163,333 | 3,244,813 | 1,253,799 | 2.587985x |
| R_ALU | 5,992,798 | 3,244,813 | 1,248,593 | 2.598776x |
| BRANCH | 7,058,600 | 3,244,813 | 1,248,282 | 2.599423x |

32 distinct opcode signatures in each of four pinned real traces, 131 positive checks and 286 negative checks. Includes wrong next state, PC, memory root, cursor, halt, index, code path, register state, opcode family, sticky rejection and invalid instruction flags. The synthetic authenticated bad-flag checks are local-relation tests outside the pinned full program. All four checkpoint Merkle roots match their earlier pins.

Aggregate matched-baseline projection: 91,121,447,212,153 non-free gates across four proof traces. Specialized projection: 50,803,493,982,331. Average one-instance ciphertext estimate (16 bytes/nf): 331.498 -> 184.822 TiB per proof. Other classes retain their historical counts. The 1,250,329 weighted mean specialized count exceeds the roughly 991,000 count necessary for a twofold total reduction with these families alone. Actual garbled ciphertext and macro-circuit costs remain unmeasured.

## Terminal-branch planner

Same canonical ROM partition and target marking as the conservative control, with one branch permitted only as the final microstep. All static jump destinations remain legal entries, and earlier microsteps must fall through. All four complete native traces passed and all prior conservative results reproduced.

| Width | Aggregate terminal leaves | Worst leaf ratio | Worst authentication block ratio |
|---:|---:|---:|---:|
| 2 | 17,962,962 | 1.593438x | 1.370068x |
| 4 | 12,146,296 | 2.355827x | 1.798332x |
| 8 | 10,191,152 | 2.807161x | 2.050497x |
| 16 | 9,641,592 | 2.966572x | 2.170457x |
| 32 | 9,363,314 | 3.054514x | 2.219949x |
| 64/128 | 9,268,716 | 3.085535x | 2.245857x |

Aggregate at width 64: 28,631,105 microsteps, 9,268,716 leaves, 566,366,473 candidate authentication blocks versus 1,273,065,112 baseline. Conservative arm has 13,216,671 leaves and 691,489,521 candidate blocks. Maximum realized group length is 56. Branches and non-memory-class singletons alone require 8,084,680 leaves under the terminal-branch rule, limiting the aggregate ratio to 3.541402x. At least 926,904 additional compulsory leaves must disappear to reach 4x, even before accounting for other boundary costs.

## Next actions

Test a separately bound, proof-independent ROM-pinned local circuit family; retain exact PC, program descriptor, authenticated instruction, state and witness checks. Measure actual gate counts and distinguish code-root binding from a trusted precomputed ROM opening. Test a bounded dynamic path grouping arm that admits multiple branches while checking every authenticated instruction and exact microstep count. Such an arm changes the canonical scheduling relation and needs a separate implementation refinement, including exact exit PC and malformed boundary rejection. The previous 4x and 2x gates remain in force.

## Reproduce

From the whir-bitvm crate at the tested source commit:

```sh
export CUDA_VISIBLE_DEVICES="" CARGO_BUILD_JOBS=4 RAYON_NUM_THREADS=4
export TRACE05CB_OPCODE_OUT=/tmp/trace05cb_opcode.json
cargo test --release --locked -j4 --test trace05c_opcode_specialization -- --nocapture --test-threads=1
export TRACE05CB_TERMINAL_BRANCH=1 TRACE05C_LOCALITY_OUT=/tmp/trace05cb_locality.json
cargo test --release --locked -j4 --test trace05c_real_locality -- --nocapture --test-threads=1
```

Wall times are observational and may vary. Both archived receipts preserve the actual run. Macro circuit parity, complete implementation refinement, active garbling/label security, full-trace settlement and production remain unqualified.
