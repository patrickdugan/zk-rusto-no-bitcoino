# PQGC-01B V21: extension multiplication and deterministic inversion garbling

## Verified entry state

V17, V18 and V19 actual garbling runs completed successfully (48085415651, 48087265056, 48091647864). V19's four matched arms produced 13392, 11904, 11280 and 10800 ciphertext bytes per GF128 multiplication, respectively, across 128 trials. Median ordinary evaluation for the four arms was 922665, 898574, 908339 and 896571 ns. The V19 native rows and comparison are archived in native_v19_receipt.json, with the GitHub-reported artifact ZIP digest (not independently downloaded and rehashed).

V20 exact head 4b6f54eb4b55606e4231212a4f6029fe2df6b0f7, run 48093906761, native job 147574700245, passed all 12 same-proof arms, full V15 counter replay, and file/log audit. Slim/chain rank256 measured 1133 full F256 products, of which 1102 were generic, 14 source-tagged squares, and 17 source-tagged constant products; 2905 F256-by-F128 products and 46064 other unclassified base products remained. All extension calls occurred in the PCS inner tail. Each proof had 20 captured inversions, all nonzero on these samples, and all captured reciprocal mutations were rejected. The entire run checked 240 captured inversion pairs. Only aggregate counts are recorded. native_v20_receipt.json retains the full native results and GitHub-reported artifact digest.

The V20 conditional estimate is 1147714528 B for Slim/chain. It now combines measured native counts, measured 675-AND base-multiplier ciphertext cost, and constructed but as-yet unmeasured extension and reciprocal fragment counts. No full-verifier garbling measurement.

## Matched extension multiplication

The V20 direct CRT circuit operates in Flock's exact canonical extension coordinates a0+a1*u, u^2+u=x^-1. Its 1443 ANDs, 77026 XORs, 78469 total gates, depth 35, and all 65536 ordered basis-pair comparisons are already certified locally. The new matched baseline instantiates the exact V19 675-AND base-field multiplier three times, computes p0=a0*b0, p1=a1*b1, p2=(a0+a1)*(b0+b1), and returns (p0+x^-1*p1,p2+p0). The inverse shift map x^-1 uses the pinned linear GHASH reduction. Both circuits use identical 512 dynamic input bits and 256 output bits, LSB first, low coordinate then high coordinate. The baseline's actual emitted gate count is 72844 (2025 AND,70819 XOR), depth 33. All 153 independently parsed tower evaluations passed. The direct circuit saves 582 nonfree gates but adds linear operations; actual evaluator cost remains to be measured.

## Deterministic totalized inversion

The V20 reciprocal relation requires a supplied y and checks x*y=1 or x=y=0. The native verifier instead evaluates x^(2^128-2). This exponent maps zero to zero and every nonzero element to its inverse. To avoid a supplied reciprocal witness, compute t_k=x^(2^k-1). Starting with t_1=x, the identity t_(i+j)=t_i^(2^j)*t_j gives a ten-product addition chain:

1,2,3,6,7,14,28,56,63,126,127.

After t_127, square once to obtain x^(2^128-2). The Frobenius maps x -> x^(2^j) are GF(2)-linear, including on zero. Construct the exact 128 binary basis images for j in {1,3,7,14,28,63}, then compile the linear maps using deterministic width sweeps with symbolic parity checks for every output. There are 11 applications of these maps in the chain, including the final square. Instantiate the existing V19 multiplication netlist ten times. This emits a 128-input,128-output circuit with 259409 gates, 6750 ANDs,252659 XORs, depth 366. Independent parsed evaluation passed 148 cases (zero, one, all-one, high bit, 128 basis elements, 16 deterministic random values); each output matched independent exponentiation and satisfied x*inverse(x)=1 for nonzero x and 0 for zero x. The exponent identity and certified field/linear maps establish the construction's arithmetic for arbitrary inputs.

The circuit supplies the actual inverse directly. This removes auxiliary inverse witnesses from that operation, while retaining zero semantics. A full verifier still has to use the resulting inverse wire in the correct place, and retain its original checks. The deterministic alternative may be simpler to compose even though it costs more AND gates and has higher depth.

## Concrete costs and registered actual measurement

| Circuit | ANDs | XORs | Gate count | Expected ciphertext B |
|---|---:|---:|---:|---:|
| tower2025 | 2025 | 70819 | 72844 | 32400 |
| mixed1443 | 1443 | 77026 | 78469 | 23088 |
| reciprocal675 | 1057 | 24116 | 25173 | 16912 |
| inverse6750 | 6750 | 252659 | 259409 | 108000 |

Use the original TRACE-05B checkout 795666a6ab0912b876aad3ef35b7f9dc187574dc and original locked GSV revision af374b4a5bb5a805ecaea749c61ff446986e8f10. The four-arm native harness accepts only the registered bounded Bristol shapes and exact gate/nonfree counts. Use 32 deterministic synthetic input fixtures per arm, fresh random garbling seeds, independent native field reference, indexed input-label commitment checks, ordinary/traced output-label parity, and exact expected-output bits. The extension arms share the same 32 operand pairs. The reciprocal and inversion arms share the same x values and native inverse digest; alternate correct and mutated y in reciprocal fixtures, including (0,0) and (0,1). All 16 correct pairs must have totalized_reject=0 and all 16 mutated pairs must have totalized_reject=1. Strict accept excludes zero. The two predicate output bits have different semantics and are not conflated.

Require all 128 trials, exact netlist SHA256, unique ciphertext digests, six malformed parser cases per arm, input bit/label/index and previous-session controls, wrong output commitment rejection, deterministic seed replay, and corrupted/truncated/extended ciphertext rejection. File/stdout receipts and timings must match. Measure actual ciphertext bytes, ordinary and traced evaluation time, and peak RSS. Remove temporary ciphertext files; do not persist private garbling seeds or raw labels. Reuse the original garbling stack rather than changing its algorithms. V21's workflow replays the earlier construction certificates and measures only the new four fragments, avoiding duplicate base-field and BLAKE3 garbling.

For the V20 measured Slim/chain ledger with 20 inversions, using 6750-AND deterministic inverses in place of 1057-AND totalized predicates gives the conditional estimate 1147714528 + 20*(108000-16912) = 1149536288 B. The premium is 1821760 B, or about 1.82 MB, for removing supplied reciprocal values from these operations. This is a conditional reweighting and not a complete verifier size measurement. The measured V19 multiplier is used; actual serialization, timings and labels for these V21 fragments remain pending. The 128-bit label convention does not constitute a PQ or malicious-security qualification.

## Next decision

Once V21 actual fragment checks pass, use the measured byte and evaluator costs to select between direct extension and tower multiplication and decide whether deterministic inversion is acceptable. The approximately 561.7 MB generic hash-table component remains the largest single floor in the current accounting model. Further improvements toward sub-GB storage should preserve the transcript, proof relation, soundness and every required check. Full verifier circuit synthesis, input/output statement binding, complete setup/dispute costs, security qualification and live deployment are outstanding. Local Rust execution was unavailable in earlier stages; native compilation is delegated to the locked hosted job. No upstream writes, production funds or weakened proof settings.
