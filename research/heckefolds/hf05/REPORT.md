# HF-05: public selection of query arithmetic

Date: 2026-12-11.

HF-05 reduces the largest Hecke component from **297,088,379** to
**296,429,267 emitted nonfree gates** while preserving the exact HF-03 structured
Claims bytes. The saving is **659,112 gates**, or **0.221857%**
against the frozen structured schedule. The ratio of dense-baseline gates to
selected-component gates is **10.087637** on this fixture.

All **109 registered requests** select a compact candidate
with fewer nonfree gates than the frozen structured baseline. Compared with
dense encoding, the selected compact component uses fewer nonfree gates on
98 requests, ties on six, and uses more on five. The secondary free-gate score
gives dense encoding four further wins among those six ties.

The native run used [source commit `89e80585cb5f153a229a88f1811b21deb45a9327`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/89e80585cb5f153a229a88f1811b21deb45a9327/research/heckefolds/hf05) and
[GitHub Actions run 48700481978](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48700481978).
The preserved archive is `hf05-circuits-recorded.zip`, SHA-256
`a735fc92176b3d1bc947c51544a3ea3dc7d09566e8e80420cb75473319c1a28d`. The [machine-readable summary](circuit_summary.json)
contains all six ledgers, public keys and stage costs for every request.

## Largest registered shapes

Each row uses dimension 16, 1,024 transitions and 32,768 padded field words.
Counts exclude the fixture-output comparator. All three select tensor residual
arithmetic with sparse boundary interpolation.

| Family | Dense baseline AND | Structured baseline AND | Selected compact AND | Dense / selected |
|---|---:|---:|---:|---:|
| hecke | 2,990,270,788 | 297,088,379 | 296,429,267 | 10.087637 |
| generic_commuting | 2,987,441,203 | 294,258,794 | 293,599,682 | 10.175219 |
| generic_noncommuting | 2,988,521,347 | 295,338,938 | 294,679,826 | 10.141588 |

The generic commuting control uses companion matrices; the generic
noncommuting control uses its registered noncommuting operators. The same
scheduling and compact descriptor rules apply to all families. These controls
place the gain in the public linear-recurrence representation and arithmetic
schedule. This experiment supplies no additional Hecke-specific asymptotic
advantage.

### Largest Hecke stage ledger

| Stage | Dense baseline AND | Structured baseline AND | Selected compact AND |
|---|---:|---:|---:|
| input_canonicality | 15,359 | 15,359 | 15,359 |
| adjoints | 2,919,045 | 2,919,045 | 2,919,045 |
| boundary_claim | 152,919 | 152,919 | 152,919 |
| form_construction | 1,876,987,894 | 0 | 0 |
| residual_mle | 926,680,690 | 287,427,063 | 287,427,063 |
| boundary_mle | 3,726,081 | 4,385,193 | 3,726,081 |
| claims_absorption | 179,788,800 | 2,188,800 | 2,188,800 |

The boundary change accounts for the full improvement over the structured
baseline at this shape. Both compact schedules absorb exactly
**18,996 Claims bytes**, using
**114 Keccak permutations** at incoming cursor **67**. Their transcript
output is byte-identical. The dense frame has
**1,573,002 bytes** and uses
**9,364 permutations**.

## Where residual selection changes

The experiment registers five dimensions and 14 recurrence lengths, retaining
three matching HF-04 rows. This table shows all 70 Hecke crossover points.
Each selected arm uses sparse boundary interpolation. The table reports sampled
lengths; values between samples were not added after viewing results.

| Dimension | Lengths selecting dense residual arithmetic | Lengths selecting tensor residual arithmetic |
|---:|---|---|
| 1 | 1, 2, 3, 4, 6, 7, 8, 12, 14, 15, 16, 30, 31, 32 | none |
| 2 | 1 | 2, 3, 4, 6, 7, 8, 12, 14, 15, 16, 30, 31, 32 |
| 4 | 1 | 2, 3, 4, 6, 7, 8, 12, 14, 15, 16, 30, 31, 32 |
| 8 | 1 | 2, 3, 4, 6, 7, 8, 12, 14, 15, 16, 30, 31, 32 |
| 16 | 1 | 2, 3, 4, 6, 7, 8, 12, 14, 15, 16, 30, 31, 32 |

Across the complete 109-request registry, including controls, alias fixtures and
dynamic twins, the selected-arm totals are:

| Selected compact arm | Requests |
|---|---:|
| `compact_dense_sparse` | 22 |
| `compact_tensor_sparse` | 87 |

The selector compiles each complete candidate and minimizes the tuple
`(component nonfree gates, component free gates, stable candidate index)`.
The public planner accepts only the statement and incoming cursor. Its public
key also binds the selector version and stable order. All 109 public plans
match the full requests' candidate scores, component stages and selected arms.

## Exact boundary cost difference

Let `T=nextpow2(n+2)`, `ell=log2(T)`, and `H=popcount(n+1)`. For the frozen
Goldilocks cubic gadgets and the boundary support at rows 0, 1, n+1, equality-product
boundary evaluation exceeds sparse interpolation by

\[
\Delta_{\mathrm{AND}}=54731\,\ell+580H+55911,
\]
\[
\Delta_{\mathrm{free}}=114287\,\ell+1825H+117567.
\]

These expressions depend on the public time shape. They are independent of
dimension, matrices, recurrence coefficients and runtime field values under
this lowering. Both are positive throughout the allowed range 1..4096.
The smallest differences are 165,953 nonfree gates and 347,966 free gates.

The independent audit reconstructs the underlying operation-cost pairs from
all 64 frozen HF-04 boundary stage measurements, checks the structural tree
formulas through n=4096, and predicts every HF-05 boundary difference exactly.
See [SCHEDULE_AUDIT.md](SCHEDULE_AUDIT.md) for the derivation and assumptions.
Every compact stage also equals the independently chosen stage from the two
frozen baseline ledgers.

## Cases where dense encoding still wins

The primary selector is constrained to the HF-03 compact Claims format. Dense
encoding uses fewer nonfree gates on the following registered requests:

| Request | Dense baseline AND | Best compact AND | Extra compact AND |
|---|---:|---:|---:|
| `fixture-high-limbs-d1-n1.json` | 401,774 | 420,974 | 19,200 |
| `fixture-high-limbs-d1-n1.twin.json` | 401,774 | 420,974 | 19,200 |
| `hecke-d1-n1.json` | 401,420 | 420,620 | 19,200 |
| `hecke-d1-n2.json` | 510,951 | 530,151 | 19,200 |
| `hecke-d2-n1.json` | 714,153 | 733,353 | 19,200 |

At the high-limb d1,n1 fixture, dense Claims contains 330 bytes while structured
Claims contains 436 bytes. Cursor 167 makes the compact frame require one extra
Keccak permutation, adding 19,200 nonfree gates even with identical arithmetic.
The dynamic twin preserves this public cost difference. This is an observed
limit of selecting arithmetic within a fixed transcript encoding.

Four further fixtures tie on nonfree gates and favor the dense baseline on free
gates: `fixture-rho-one-d2-n1` by 364, `fixture-rho-zero-d2-n2` by 367,
`hecke-d1-n3` by 172, and `hecke-d4-n1` by 364. The two remaining nonfree ties,
`hecke-d1-n4` and `hecke-d1-n6`, favor compact encoding by 20 and 398 free gates.
Using the full lexicographic objective across encodings therefore gives the
dense baseline nine wins and the selected compact component 100 wins.

## Evidence and tests

The registered design predates native gate results. It retains all 32 HF-04
requests, adds 67 Hecke crossover cases and six alias/general-b fixtures, then
adds four dynamic twins. The twins keep the exact public statement, including
its label, and the same cursor. They change field challenges and the retained
state; their rho values cover zero, one, arbitrary cubic and high-limb inputs.

| Check | Result |
|---|---:|
| Python algebra, receipt and archive tests | 40 passed |
| Native Rust circuit and selector tests | 20 passed |
| Registered full requests | 109 |
| Counted candidate/baseline circuits | 654 |
| Bounded execution fixtures | 31 |
| Executed candidate/baseline circuits | 186 |
| Separate public plans | 109 |
| Candidate circuits counted by public planning | 436 |
| Dynamic twin pairs with identical public costs | 4 |
| Controlled malformed/stale input rejections | 12 |
| Frozen HF-04 baseline fixture pairs reproduced | 32 |

Each bounded execution checks canonical input validity and fixture acceptance,
then compares both MLEs, the boundary claim, the complete Claims frame and the
120-byte squeeze against independently generated Python answers. Actual
upstream streaming-execution gate counts must equal Counter. The selected-arm
evidence references the execution already performed for that candidate, so it
adds no seventh execution to a fixture.

All six component stage ledgers remain identical across each dynamic twin pair.
The fixture comparator stays outside the primary score. Its concrete expected
bits can change its free-gate count. Noncanonical raw limbs and changed retained
state are also exercised directly in Rust, beneath the JSON parser.

The archive verifier requires exactly 440 files and regenerates every request
and public planning input. It enforces controlled exit code 1 with the HF05 error
prefix, canonical archive paths, aggregate size bounds, all published lock
bytes, and full stage identities. Unit tests use deliberately artificial
in-memory metadata for adversarial mutations; only the preserved Actions ZIP
provides measured circuit evidence.

The circuit source and locked dependencies match the measured commit. Final
replay compares all deterministic receipt and plan fields; host timing fields
are excluded. HF-01 through HF-04 sources and bundles retain their prior bytes.

## Scope and remaining arithmetic work

These are emitted AND-class and XOR/NOT-class gates before upstream live-output
skipping. Counter memoization reduces compilation effort while charging every
child invocation fully. Named component boundaries include explicit free output
copies. Ciphertext payload size and garbling memory require materialization.

The component begins with supplied field challenges and a retained 1600-bit
TurboSHAKE128 state. It computes the query checks and exact Claims transition.
A full WHIR integration must establish the earlier transcript state and
challenge relationships, reduce the raw squeeze into field elements, and
verify the rest of the proof. Native receipt hashes identify evidence bytes;
a complete proof system has additional obligations.

The four-candidate optimum assumes independent residual and boundary stages.
The residual tensor implementation already builds temporal basis weights.
Sharing those weights with boundary evaluation changes the candidate costs and
requires measuring the combined circuit. That is the next concrete arithmetic
experiment; its result must keep the same compact encoding and pass the public
planning and dynamic-input checks established here.
