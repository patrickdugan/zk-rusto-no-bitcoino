# TRACE-08E: test-only SET_CONST_U0 macro composition and actual ciphertext

Parent: 84d3f0e86845b2e63c3e098e25b22c8f99ab2fd4 (qualified TRACE-08D local comparison). Status: REGISTERED; unexecuted. Read AGENTS.md. CPU-only public pinned fixtures, 6 GiB aggregate replay guard. No transactions or production dispatch changes.

Compare the unchanged shared-authentication macro against a test-only composition of the previously tested SET_CONST_U0 local circuit. For SET_CONST_U0 retain full previous AND successor authentication exactly as in TRACE-08D; all other local operations and the original shared-boundary linkage, start-step and exit-PC checks remain unchanged. The extra previous authentication on these four steps is intentional. Keep the complete witness ABI and all existing hash/ROM/transition checks.

Use the two pinned width-eight windows. Check native honest step parity, honest and registered operator macro verdicts, terminal and interior boundary negative controls in both arms. On window 0, reuse the fourteen TRACE-08D semantic/ROM mutation classes on the last SET_CONST_U0 instruction, with recomputed commitments where relevant. Require count invariance within each arm. Window 32 has no SET_CONST_U0; require exact baseline/candidate count and verdict equality.

For window 0, serialize actual fresh garbled ciphertext for each arm and each of two inputs (honest and terminal-endpoint negative). Use ordinary independent random garblings with public fixture active labels, no changes to the existing seeded release protocol. Read back exact file lengths and all ciphertext commitments; evaluate the verified sequence and check the output label commitment and plain verdict. This is a single-process garbler/evaluator fixture only; no claim of role isolation, malicious-garbler security or funded binding. Store files only in a transient directory outside uploaded artifacts. Archive only lengths, digests and aggregate measurements, never raw ciphertext, labels, witnesses or seeds.

Advancement: >=50% fewer measured non-free gates and actual ciphertext bytes on window 0, full finite parity and negative controls, unchanged window 32 control. Report native counts and actual ciphertext count separately. The isolated four-op projection (assuming the existing shared-authentication cost of 241454 gates for each interior boundary) is 7,023,696 gates saved when retaining full previous authentication at all four replaced steps; this is a prediction, not a requirement. No universal equivalence, deployment, availability, settlement or security qualification.

## Hosted result (2026-12-08)

Source `2f939e8e3528d662609320f8a0ca9125f4c8085d`; [passing workflow](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48076748274), tested merge `c9f61eb91e978c35aa9f5626e9890f73555ce832`. The macro test, reused local diagnostic, circuit module, Cargo.lock and workflow blobs match the tested merge.

| Metric | Original | Candidate |
| --- | ---: | ---: |
| Non-free gates | 10293259 | 3269563 |
| Actual ciphertext count | 10293243 | 3269559 |
| Actual ciphertext bytes | 164691888 | 52312944 |
| Honest garbling seconds | 2.7366 | 1.0328 |
| Honest evaluation seconds | 2.5548 | 0.9433 |

The 50% advancement gate passed. The measured 7,023,696 non-free savings exactly match the local-cost projection. Actual ciphertext savings are 112,378,944 B (68.2377%). Four fresh garblings (two arms x two fixture verdicts) verified all ciphertext commitments and the terminal label commitment. The unchanged window-32 control remains at 8,274,971 counted gates. Every registered plain control passed. Aggregate peak 302.1 MiB, no guard breach. This is a same-process ordinary garbling experiment, not separated-role seeded release.

[Log-derived evidence](receipts/trace08e_hosted_log_evidence.json) was read back from Git. Original artifact 16176271059 and file hashes are GitHub-reported; original ZIP bytes were not independently downloaded here.

The result supports the specialized local implementation on these tested paths. It leaves arbitrary-witness equivalence, independent circuit selection, separated-role delivery, malicious-garbler security and funded settlement qualification open. Production dispatch remains unchanged.
