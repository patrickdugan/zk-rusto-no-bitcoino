# TRACE-08B: measured local operation cost ledger

Parent: 31b568f2c10673bc41e08fccbfb54a14f924d0f0 (verified TRACE-08A). Status: REGISTERED; unexecuted. Read AGENTS.md. CPU only, pinned public research fixtures, no transactions. Preserve the existing verifier and all security parameters.

On both real eight-step windows, independently regenerate and check the reference with the qualified compact window API. Keep the honest bits and the registered altered terminal claim distinct. Measure each unchanged pinned local circuit on its own complete witness, the full macro with repeated authentication, and the shared-authentication macro. Require honest native parity for all sixteen local steps and both full macro modes; require the same registered altered claim to reject in both modes (and run an endpoint negative on each honest window). Preserve the exact macro counts from the pinned manifest. Report the opcode, PC, construction family, isolated non-free count, and estimated bytes (16 per counted gate, not actual ciphertext). Record gate count invariance under the terminal negative. Report sum of isolated counts, repeated-auth macro count, shared macro count, measured difference and the residual between the sum and the repeated-auth macro. Distinguish these diagnostics from marginal costs within the shared macro. Compare measured shared-boundary savings with the established TRACE-05C-E result of 241,454 gates per interior boundary and report deviations, without altering checks to force agreement.

The purpose is to identify the cost-heavy operations and generic fallback concentration, not to implement a changed transition circuit. No changes to hash function, proof parameters, circuit, witness ABI, settlement or security claims. No raw witness files or secret material archived.

## Hosted result (2026-12-08)

Source `3499a018e00073ea31d9c49b8477641cd7f88ff9`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48066799489), tested merge `a2d79a409e95589c272c0df21830d6ba4631f3f9`. Circuit and reference source, test, lockfile and workflow blobs match the tested merge.

| Case | Isolated local sum | Repeated macro | Shared macro | Shared saving |
| --- | ---: | ---: | ---: | ---: |
| shard0_cpu-0 | 11950984 | 11983437 | 10293259 | 1690178 |
| shard0_cpu-32 | 9932696 | 9965149 | 8274971 | 1690178 |

The repeated macro adds 32,453 gates over the isolated sum in both cases. Shared authentication saves precisely 7 x 241,454 non-free gates, matching the prior projection. All sixteen local honest checks passed; all four macro modes preserve the honest and altered endpoint verdicts and gate-count invariance.

Isolated specialized counts: REG_ROUTE 498366, BRANCH 492849, R_ALU 493160. All sampled generic fallback operations (SET_CONST_U0, PROOF_READ_WORD, ASSERT_U_EQ_MEM) cost 2489380 each. Generic fallback accounts for 9,957,520/11,950,984 (83.3%) and 7,468,140/9,932,696 (75.2%) of isolated local counts. These are standalone counts, not marginal shared macro costs. At 16 B/count the estimated shared costs are 164,692,144 and 132,399,536 B; historical actual garbled ciphertext volumes are 164,691,888 and 132,399,392 B. This test does not generate ciphertext.

[Log-derived evidence](receipts/trace08b_hosted_log_evidence.json) was read back from Git. Original artifact 16169054475 and hashes are GitHub-reported; the original ZIP was not independently downloaded. The next bounded candidate is ROM-pinned constant propagation in the existing generic fallback, retaining every original equality and transition check. No verifier or security changes were made in this experiment.
