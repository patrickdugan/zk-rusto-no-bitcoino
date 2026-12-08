# TRACE-08C: authenticated ROM constant propagation diagnostic

Parent: dd2199c5fe1e0613596914f07fedbaad07e7930b (TRACE-08B). Status: REGISTERED, unexecuted. Read AGENTS.md. CPU-only public pinned fixtures. Test-only circuit construction, no transactions or live deployment.

Compare the unchanged shared-authentication macro with a test-only wrapper using the existing macro implementation. In the wrapper, for each generic-fallback instruction, constrain every original instruction bit to the independently authenticated ROM constant, then substitute the corresponding constants into the unchanged macro. Combine the original macro result and all added equality checks. Preserve the full original witness ABI, code-path inputs, dynamic state, boundary equalities and existing verification relation. Do not change the specialized instructions. No host-side input filtering in either circuit arm.

Use the two pinned real windows. Require native honest verification, original macro gate-count pins, registered altered terminal parity, and rejection in both arms for one flipped bit in each of the eight instruction fields on the first generic-fallback step, a changed code-path bit and an interior boundary digest bit. Require invariant counted gates within each arm. Record measured non-free gates and 16-byte/count estimate separately from actual garbled ciphertext. Advancement gate: at least 10% lower non-free gate count on both windows with every parity check passed. This measures the circuit builder's ability to simplify public ROM constants, not a production circuit replacement, malicious-garbler security or a proof of equivalence for arbitrary witnesses.

No new hash, proof parameter, security level, output-label, settlement or availability claims. Archive public count receipts and failures; do not archive raw witness files or secrets.

## Hosted result (2026-12-08)

Source `5f3cb71e4438d125e36953476ab4b63593c20f1d`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48071001870), tested merge `e53f6bad58b663b9474060879ea31dc4e5741d8f`. Circuit, test module, reference VM, Cargo.lock and workflow blobs match the tested merge.

| Case | Baseline non-free | Candidate non-free | Saved | Reduction |
| --- | ---: | ---: | ---: | ---: |
| shard0_cpu-0 | 10293259 | 10206794 | 86465 | 0.8400% |
| shard0_cpu-32 | 8274971 | 8217690 | 57281 | 0.6922% |

Honest and registered terminal verdict parity passed. All 44 mutations rejected with invariant counts in each arm. Neither case reaches the 10% advancement gate. Retire the ROM-constant-only diagnostic; no production change. The measured counts correspond to estimated savings of 1,383,440 and 916,496 bytes at 16 B per counted non-free gate. No ciphertext was generated.

The small savings establish that substituting public ROM constants in this wrapper does not sufficiently reduce the existing generic fallback circuit. They do not determine the potential savings from a different, independently certified implementation of the same relation.

[Log-derived evidence](receipts/trace08c_hosted_log_evidence.json) was read back from Git. Original artifact 16171874893 and file hashes are GitHub-reported; the original ZIP was not independently downloaded. No security, settlement or deployment qualification changes.
