# TRACE-06F timing-bound supplement

Parent: 4ad27c19d622c09ef8c02cdfabdc378e852b2fe1. CPU-only finite chain-prefix model; separate from the real regtest in PR #62.

Let the seed release confirm at H, CSV delay be D positive blocks, and a rejection confirm at H+d, d positive. The last pre-maturity tip is H+D-1. A rejection present in that prefix survives every suffix replacement of at most r blocks at that tip, preserving the seed release, exactly when D >= d+r+1. Proof: the replacement erases heights strictly above H+D-1-r, so survival is equivalent to H+d <= H+D-1-r. Empty replacement suffix is a worst-case omission control. If rejection has not confirmed before maturity, there is a competing-spend possibility even at r=0.

Exhaustive finite replay: D,d=1..32; r=0..D-1; 16,896 cells, 191,488 enumerated rollback schedules (including repeated prefixes across bounds), zero formula mismatches, 5,456 safe cells, 11,440 unsafe cells. Counts describe the enumeration, not an empirical failure probability. Four unittest cases passed locally.

Negative control: D=4,d=1,r=1 satisfies the maturity-only bound. A one-block rollback at H+1 can remove the reject before it has depth; if it is never reconfirmed, the reclaim remains possible at H+4. A maximum rollback-depth assumption alone cannot establish liveness. A conditional deployment argument needs a bound on ciphertext acquisition, evaluation, relay, confirmation and reconfirmation, and a surviving rejection in the canonical prefix at maturity.

The model assumes a preserved seed-release block and considers a single suffix replacement at the maturity boundary for its equivalence. It does not cover removal of the seed release, arbitrary repeated reorgs, miner behavior, transaction propagation, cryptographic correctness, or trustless verdict binding. No live network activity or keys.

Reproduce from the integration directory:

    python -m unittest discover -s scripts -p trace06f_timing_bound.py -v
    python scripts/trace06f_timing_bound.py > /tmp/trace06f_timing_bound.json
    cmp /tmp/trace06f_timing_bound.json receipts/trace06f_timing_bound.json

Local hashes:
- script SHA-256: 48f7bf26275e5c5ff977d729e7625fcf745dbb8038b78dfe93d4fafeb1251e2e
- receipt SHA-256: 34359c8238cfbe841f10066ff7bd781845eef4d03b7fd427f0ef1a60677fe63d

The four-block choice in the parent is a regtest parameter. Do not infer a production challenge deadline from this model.
