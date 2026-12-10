# RAMZK-01: RamFRI and ZetaProofs CPU gym

This directory contains executable coding experiments, a bounded integer
verification kernel, and authenticated local checks. The results and written
soundness arguments identify the obligations needed for a complete zero-knowledge
argument. All workloads use public synthetic inputs and Python's standard library.

Read [REPORT.md](REPORT.md) for the findings and [SOUNDNESS.md](SOUNDNESS.md) for
the mathematical hypotheses. The companion Boolean kernels live in
[BitVMArena's research branch](https://github.com/patrickdugan/BitVMArena/tree/research/ramzk01-ramfri-zetaproofs/research/ramzk01).

## Reproduce

Run from the repository root using Python 3.11 or newer:

```sh
PYTHONPATH=research/ramzk01 python -m unittest discover -s research/ramzk01/tests -v
python research/ramzk01/run.py --check research/ramzk01/results
python research/ramzk01/bundle.py --check
```

To regenerate results after an intentional source change:

```sh
python research/ramzk01/run.py --output research/ramzk01/results
python research/ramzk01/bundle.py --write
```

The archive in `bundle/ramzk01-cpu.tar.gz` contains this directory's source,
tests, proof notes and receipts, with fixed archive metadata. After extraction,
run `PYTHONPATH=. python -m unittest discover -s tests -v` and
`python run.py --check results` from the extracted `ramzk01/` directory.
The archive excludes its own enclosing `bundle/` directory.

## Experiment inventory

| Module | Executed claim |
|---|---|
| `ramzk/ramfri.py` | Exact projective-plane geometry, binary code distance, dual-GRS code parameters and sampler probabilities |
| `ramzk/auth.py` | SHA-256 Merkle multiproof verification for disclosed bytes |
| `ramzk/committed.py` | Authentication composed with sampled dual-GRS membership checks |
| `ramzk/zetaproofs.py` | Exact integer matrix checks, prime-shard linkage and Freivalds verification |
| `ramzk/parameters.py` | Exact error-budget optimization over declared prime/repetition candidates |

`results/manifest.json` binds every Python source file and deterministic receipt
by SHA-256. The test suite includes executable counterexamples for invalid
range bounds, dependent or prover-selected challenges, noncanonical values and
omitted authenticated queries. Those expected attacks remain part of the evidence.

## Security and integration status

The ZetaProofs theorem applies to fixed integer matrices and fresh independent
uniform verifier challenges. Seeded challenges in saved fixtures support
reproducibility. Their public seeds offer no deployed challenge unpredictability.

RamFRI's local membership checker discloses queried symbols. Its finite code
distance certificates coexist with an open proximity theorem. Application
input/output binding is also a separate requirement. The code implements no
FRI folding protocol.

Zero knowledge, succinctness, Fiat-Shamir composition and post-quantum protocol
security remain open gates. SHA-256 receipts and openings authenticate data.
The arithmetic gym uses elementary CRT and finite-field linear algebra without
an RH assumption. Current sources for the mathematical motivation are collected
in [SOURCES.md](SOURCES.md).

## Next research gates

For RamFRI, select a code family with a proved robust tester and implement its
actual evaluation-binding protocol. Include fixed degree, rate, distance and
authentication cost in the comparison. The finite PG examples here provide
fixtures and controls for that work.

For ZetaProofs, bind all prime shards to one range-checked integer witness in an
existing proof backend. Measure the private protocol, including commitments,
range checks and challenge generation, against direct arithmetization of the
same matrix relation. The eleven-shard schedule provides a tested arithmetic
candidate for that comparison.

An eventual WHIR comparison must use the same relation and error budget, with
the complete verifier compiled. Arena's initial gate counts cover local
arithmetic kernels and canonical input checks.
