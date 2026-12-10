# PQGC-01B V28: restricted-query scalar multiplication

## Entry gate

V27 exact head 1b491658594c7d38bc3ec4f7e627f41fa7187489, run 48229705911, passed both construction and actual shared-parent garbling. The native V26 consistency audit passed all twelve matched proof arms. Measured Slim L0 final-stage ciphertext was 20,949,856 B independent vs 13,304,816 B shared, with median evaluation 354,714,858 ns vs 201,024,599 ns. All 24 trials passed. Every indexed input commitment proof was authenticated. The full logged receipt is archived in native_v27_garble_receipt.json; the GitHub-reported ZIP digest has not been independently rehashed. V27's conditional Slim/chain ledger remains 1,131,579,936 B.

## Rank-contraction exploration

A broad orientation/coordinate-mask sweep exceeded the local execution limit. Narrowed exploratory sweeps on the source-derived Option-F binary forms gave the following body counts (field multiplications), before row-weight generation:

| Plan | Best body count |
|---|---:|
| Existing V15 column orientation, width 256 | 19712 |
| Row orientation, widths 64 through 2048 | 20546 |
| All 28 column-side two-bit inner coordinate masks | 19712 |
| Adaptive dyadic slices, shared weights and hierarchical merges, maximum width 256 | 19653 |

The adaptive tree selects the same 45 nonempty width-256 blocks as V15; its 59-product saving is mostly from hierarchical combination. These are exploratory symbolic rank counts, not installed native rank plans or measured native improvements. Retain V15 rather than introduce another minor plan revision. No savings from these sweeps are included in the V28 ledger.

## Exact affine restricted multiplication

The V9 warm native normalized standard-basis query map supplies w_k = s_k(query)/s_k(2^k), where s_k is the subspace polynomial vanishing on the span of the first k binary basis elements. The map is GF(2)-linear. At a configured stratum of depth c within tree depth d, query = (j << (d-c)) OR the low d-c bits of the sampled word. All bits of the stratum j are public schedule constants. Let lo=d-c. The scalar w_k has variable dimension max(0,lo-k), since the first k columns vanish. The fixed offset from the stratum and optional prefix one is a fixed field element. Multiplication by that offset is an XOR-only linear map in the other operand. This does not make the other operand or the sampled variable query bits public or constant.

For each of 87 registered (lo,k) shapes, compare three exact constructions:

- Direct bit selection: multiply by each fixed column using a linear map, AND with its query bit, XOR outputs.
- Restricted V19 675-term CRT: restrict each scalar-side linear form to the low query bits, discard zero variable terms, group identical nonzero parity masks, and factor the resulting binary matrix into independent rows.
- Restricted carryless Karatsuba: when the raw s_k(query) variable polynomial has degree at most 31, specialize zero branches, reduce each output polynomial in GHASH, and apply the inverse fixed normalization denominator as a linear map. Group identical query parity masks and factor their binary matrices.

For each candidate and each allowed variable query basis bit, compare the complete 128x128 binary product matrix with ordinary GHASH multiplication by the corresponding normalized column. Select the least AND count, then certify the selected group's row reconstruction exactly. All 296,022 assertions passed in the local JS isolate. Selection is static by shape, not proof value. The returned circuit construction is exact by bilinearity, including all affine constants, without a claim of minimal rank.

Five concrete Bristol examples include the affine offset from actual registered strata. All 4,992 independent parsed cases passed (every low query value for two deterministic operands plus the full 128-bit input basis crossed with query zero and each query basis bit). The examples have 352, 384, 128, 0, and 584 ANDs, respectively. See restricted_bristol_v28_receipt.json for full XOR, depth and layout counts. The zero-AND circuit is covered by parsed evaluation, not the actual nonempty-ciphertext benchmark. The four nonzero arms use independent Rust evaluation of s_k(x)=product over the low k-dimensional subspace and pinned streaming garbling, 32 cases per arm, existing indexed label, trace, parser and ciphertext integrity checks.

## Source-site accounting

The original V9 residual prefix fold starts at F256::ONE, multiplies each fixed F256 challenge by (1+w_k), then multiplies the running prefix by that factor. The first full extension product per nonempty prefix is multiplication by one, a wire identity in a circuit. After prefix scaling by the arbitrary row weight (retain full scalar cost), the suffix monomial expansion scales each current term by the corresponding w_k. At residual dimension 3, the multiplicities are 1,2,4. No discount is taken for the generic row-weight scalar, subsequent generic full products, or other operations.

The public m22 schedules predict:

| Profile | Restricted F256 scalar calls | Of these, constant scalar | Initial identity full products | Conditional saving B |
|---|---:|---:|---:|---:|
| Slim | 2434 | 960 | 179 | 40949616 |
| Fast | 4782 | 3200 | 363 | 99308528 |

The existing ledger charges two 675-AND base multipliers per extension scalar and 1443 ANDs per generic full extension product. Replace only those restricted scalar sites by two copies of the exact selected affine construction and the explicitly identified initial identity sites by zero ANDs. Fixed affine offset multiplication remains linear. The native gate must verify all three source-site contexts (query count, configured strata, block log, log_cols, prefix length, residual length), compare the 99 relevant columns against the actual warmed native normalized map, and reconcile full/scalar/base counts without overlapping the previous square or fixed-constant tags. The original proof verification and native arithmetic remain unchanged. Require all twelve original V26 proof arms and non-timing fields to replay; preserve the shape/count capture separately.

Conditional Slim/chain V28 candidate if these gates pass: 1,131,579,936 - 40,949,616 = 1,090,630,320 B. Fast/chain candidate: 1,593,385,152 - 99,308,528 = 1,494,076,624 B. These are reweighted component ledgers, not complete residual or whole-verifier measurements. No additional lower-path repetition discount. Exact statement/transcript wiring, complete residual composition, complete proof parsing and acceptance, input acquisition, dispute/setup cost, malicious-garbling and PQ qualification remain outstanding.

## Registered hosted gates and reproducibility

The construction job replays the V27 occupancy result, all restricted symbolic certificates and all five concrete netlist receipts. The native job uses the same pinned Flock checkout and V26 instrumentation chain plus the new source-site capture. The actual fragment job consumes the exact emitted Bristol artifact, checks SHA256, uses the pinned TRACE05B and GSV revisions and the original Cargo.lock, and measures the four nonzero-AND fragments with a separate strict audit. Artifact producer/consumer names checked. Local JS symbolic and parsed tests passed; hosted filesystem replay, Rust compilation, native site coverage and actual garbling remain pending at publication. No proof/security parameter changes, upstream writes, live funds or claim of full verifier security.
