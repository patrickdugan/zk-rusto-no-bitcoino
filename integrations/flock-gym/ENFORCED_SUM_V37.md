# PQGC-01B V37: enforced sums from opening words

V36 exact head b66e2d29c29587d12fe3b4bd15d40f9f12587564, hosted run 48280249677: both jobs passed, 48 native fixtures and one actual running-claim replay site, 16 connected garbling trials. Supported conditional ledger 1,079,628,576 B. V36 connected netlist SHA256 d57b8b887b7df831b0ddde751647f9dda3b2132eaed53259d11dda14f662497e.

V28 archived Slim/chain shape: 119x46, 60x16, 41x16 opened row words, 7/6/6 alpha coordinates and 6/4/4 F256 lane challenges. Original induce_enforced_sum evaluates each row with lane weights then batches row values. V8 already charged a factored base-field row contraction then extension scalar lane dot, and V4 already charged one multiplication per equality butterfly parent. No duplicate credit for either.

V37 keeps the source bit order and static zero padding. Generate the row equality weights by a high-to-low prefix tree, omit only statically absent row indices and root identity products. Encode each weight once in the exact mixed675 CRT representation, encode each opened word, AND 675 corresponding terms and XOR-accumulate by column; decode only once per column. The CRT interpolation identity is unchanged. Fold the resulting live base words over the original extension lane challenges in low-to-high order. First level uses F256-by-F128, subsequent levels F256-by-F256; absent padded words are compile-time zeros, no value-dependent pruning. The direct independent reference multiplies the literal equality weights against every row and verifies the factored columns separately.

|level|rows x words|AND|XOR|conditional table bytes|conditional saving|
|---|---|---:|---:|---:|---:|
|0|119 x 46|3840957|49418404|61455312|1483632|
|1|60 x 16|708726|10275458|11339616|400704|
|2|41 x 16|492726|7398868|7883616|573504|

Local packed physical gate construction passed 48 level fixture lanes, 159744 intermediate column and 12,288 output-bit comparisons. Each pair shares opening words and challenge inputs; the full arithmetic relation is exercised by adjusting/mutating the last live sumcheck message as in V36. Binding removes the 768 supplied enforced bits and appends 7,090 raw F128 row words; shares the exact existing alpha and lane challenge IDs. New external bits 937668, connected gate plan 144752989 gates, 7264311 ANDs. Prospective saving 2457840 B, ledger 1077170736 B. This is a conditional arithmetic reweight pending native parity and actual garbling. Opening words are still externally supplied; their authentication and query/transcript binding are not complete. Full connected physical replay and garbling are not executed locally. No change to proof parameters or live funds.
