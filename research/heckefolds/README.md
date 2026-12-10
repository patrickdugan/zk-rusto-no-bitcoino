# HeckeFolds: HF-01

HF-01 establishes an exact CPU baseline for the proposed HeckeFold research direction. It derives genuine Hecke matrices, checks recurrence batching, and records adversarial examples that constrain a future proof protocol.

**Status: `ALGEBRA_VERIFIED_PROTOCOL_OPEN`.** Witnesses are visible. Polynomial commitment authentication, recursive knowledge soundness, and zero knowledge are open work items.

The weight-24 module supplies a two-dimensional quotient algebra. All 32 tested words in its Hecke generators agree with independently computed dense products. A generic commuting control obtains the same quotient dimension and equality results. The recurrence batching theorem holds for any fixed public linear operator.

Reusing one challenge for both trace folding and temporal batching accepts two fixed invalid traces for every challenge. HF-01 records that attack and an independent-challenge comparison, along with an endpoint identity's zero-challenge trap.

The argument, counts, and HF-02 research question are in [REPORT.md](REPORT.md). [receipt.json](receipt.json) contains the deterministic evidence.

## Reproduce

Run from the repository root using Python 3.10 or newer; the experiment uses the standard library.

```bash
python -m unittest discover -s research/heckefolds -p 'test_*.py' -v
python -m research.heckefolds.study --check research/heckefolds/receipt.json
```

To regenerate the receipt deliberately:

```bash
python -m research.heckefolds.study --output research/heckefolds/receipt.json
```

CI runs the same checks. `SHA256SUMS` covers the source, report, receipt, and workflow; `hf01-bundle.tar.gz` preserves the reproducibility inputs in their repository-relative layout. Its digest is in `hf01-bundle.sha256`.

| File | Purpose |
|---|---|
| `hecke.py` | Exact modular-form coefficients, Hecke matrices, quotient-word comparisons |
| `recurrence.py` | Recurrence batching and public terminal-state baseline |
| `study.py` | Deterministic experiment and receipt replay |
| `test_hecke.py`, `test_recurrence.py` | Independent checks and adversarial examples |
| `REPORT.md` | Theorems, results, interpretation, next experiment |
| `receipt.json` | Exact generated results |
