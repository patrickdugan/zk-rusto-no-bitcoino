# V38: complete Merkle opening arithmetic binding

V37 exact head 1e8d26d8a634b6f43d202563be7129b42e4b0b7d, run 48308294735: all five jobs green, 24 component actual garblings, 64 native fixtures and physical linked replay. Supported conditional ledger 1,077,170,736 B. V37 physical netlist SHA256 61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328.

The 220 original sample-order slots now each reference the exact existing V37 opened-row wires and all existing sampled low query bits. Static high bits come from the pinned strata; each path consumes its original bottom-up sibling order. No additional row or query wires. 907,520 row bits and 1,220 query bits aliased, 32,768 cap bits and 271,104 siblings appended. Native leaf representation is canonical little endian F128 words; non-root BLAKE3 with the observed 736/256 byte sizes and exact flags. Each prefix computes the ordered final child pair after all lower parents; the V26 shared top hashes first K representatives and compares remaining pairs to the restricted selected representative. The stronger V26 predicate is retained (acceptance implies every original cap equality, reverse implication needs absence of differing colliding preimages). No new repeat/dedup saving.

|Level|Slots|Prefix AND/slot|Shared top AND|Expanded AND|Expanded gates|
|---|---:|---:|---:|---:|---:|
|0|119|163763|831551|20319348|135337964|
|1|60|83059|383007|5366547|35567923|
|2|41|72626|366623|3344289|22163576|

Exact physical prefix/top generation and packed gate replay on every slot passed 48 level cases, 1802240 ordered-pair bit comparisons and 48 complete level predicates. Each level has eight honest and eight mutations (leaf, lower and top sibling, cap, secondary row, low query path and cap-selector bit). Honest synthetic sparse tree fixtures fill frontier sibling CVs and force repeated queried positions to have the same row; 374 repeated slots across eight global cases. Reference both independent original and stricter shared paths agrees for all these cases. V37 arithmetic inputs repaired using independent exact enforced and claim references; two global row mutations repair arithmetic to remain accepted by arithmetic alone, while Merkle must reject. 16 combined reference cases; actual V37 physical replay on the new cases pending. Synthetic caps are externally supplied; no assertion of Fiat-Shamir-valid proofs.

Full logical Merkle gate count including two level conjunctions: 193069465 gates, 29030186 ANDs, 464482976 B. These gates were already included in the V23/V25/V26 ledger. One additional conjunction of arithmetic and Merkle acceptance costs 16 B; proposed ledger 1077170752 B. Whole linked logical circuit 337822455 gates, 36294498 ANDs. No new discount; no full linked garbling or transcript/PoW/statement binding yet. This commit provides exact locally evaluated modular circuits and fixtures; hosted native and combined physical replay will be registered separately.
