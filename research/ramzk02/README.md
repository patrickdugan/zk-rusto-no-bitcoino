# RAMZK-02: exact RamFRI soundness and private ZetaProofs

Date: 2026-12-11. This stage extends the frozen
[RAMZK-01 package](../ramzk01/README.md). The code executes on a CPU with Python
and libsodium's native Ristretto255 operations.

RamFRI now has an exact local-test soundness constant for its 52-symbol
fixture. Its worst single-vertex defect lies 43 symbols from the code, which
forces the current authenticated tester to open the whole fixture at the
chosen error target.

ZetaProofs now has a staged interactive protocol for private integer matrices.
The common input range phase feeds a direct multiplication reference, a
large-field Freivalds proof, or the eleven-prime CRT construction. Every
arithmetic check operates on commitments with explicit range linkage.

The measured CRT wrapper spends substantially more on hidden intermediate
values than the large-field construction. The [report](REPORT.md) contains
the counts and the resulting research decisions.

## Replay

Requirements: Python 3.11 or newer and libsodium 1.0.18 or newer with the
Ristretto255 APIs. Debian and Ubuntu provide the native library in `libsodium23`.
The Python package uses the standard library and loads the installed native
library through `ctypes`.

From the repository root:

```sh
PYTHONPATH=research/ramzk01:research/ramzk02 python -m unittest discover -s research/ramzk02/tests -v
python research/ramzk02/run.py --check research/ramzk02/results
python research/ramzk02/bundle.py --check
```

The bundle includes the frozen predecessor and the new stage under a
`RAMZK02/research/` directory. The same commands run from the extracted
`RAMZK02` root. Source hashes, receipt hashes and the predecessor dependency
pin are recorded in [results/manifest.json](results/manifest.json).

## Private matrix API

```python
from ramzk02.private_matrix import Prover, Verifier

A = [[1, -2], [3, 4]]
B = [[5, 6], [-7, 7]]
C = [[19, -8], [-13, 46]]

verifier = Verifier(C, mode="field", input_bits=4)
prover = Prover(A, B, verifier.statement)
e_range = verifier.begin(prover.input_first())
vectors = verifier.accept_ranges(prover.input_response(e_range))
assert vectors is not None
e_arithmetic = verifier.arithmetic_challenge(prover.arithmetic_first(vectors))
assert verifier.finish(prover.arithmetic_response(e_arithmetic))
```

These are separate interactive messages. Live calls obtain fresh random
scalars from the operating system. Supplying fixture RNGs enables deterministic
public research runs. The current implementation accepts square matrices of
dimension at most four and signed input ranges of at most sixteen bits.

The public statement consists of C, dimensions, declared ranges, mode and
prime schedule, together with the input commitments revealed at the start.
An application can pass `expected_input_digest` to bind that commitment set to
an externally chosen input set. The digest must come from the application's
authenticated context. Without an external anchor, the prover selects the
bounded private inputs at the start of the session.

## Evidence and scope

| Item | Status |
|---|---|
| Exact finite RamFRI tester inequality | Implemented with coverage certificate |
| Native Pedersen and Sigma protocols | Implemented through libsodium |
| Complete private matrix interaction | Executed for all three modes |
| Honest-verifier transcript privacy | Written simulator argument; atomic simulators exercised |
| Integer range and cross-prime linkage | Implemented and audited |
| Tight quantitative computational reduction | Open |
| Malicious-verifier ZK and Fiat-Shamir compilation | Open |
| Post-quantum private matrix backend | Open |
| Succinct or recursive proof system | Open |
| Full verifier executed inside BitVM | Open |

The group backend depends on classical discrete-log binding. Python retains
private values in ordinary memory and has variable-time scalar operations.
Its purpose is to make the protocol and its costs inspectable. The JSON
receipts contain synthetic experiment results and hashes; a receipt carries
no independently transferable ZK proof.

## Files

| File | Purpose |
|---|---|
| [REPORT.md](REPORT.md) | Observed results and research decisions |
| [RAMFRI_SOUNDNESS.md](RAMFRI_SOUNDNESS.md) | Exact finite tester theorem and attaining defects |
| [SOUNDNESS.md](SOUNDNESS.md) | Composed privacy simulator, integer bounds and conditional error ledger |
| [PRIVATE_MATRIX.md](PRIVATE_MATRIX.md) | Interactive message flow, native execution and parser limits |
| [SIGMA_BACKEND.md](SIGMA_BACKEND.md) | Commitment, multiplication and range proof equations |
| [SOURCES.md](SOURCES.md) | Primary mathematical and implementation sources |
| [results](results) | Deterministic experiment receipts |
| [bundle](bundle) | Replay archive and SHA-256 checksum |
