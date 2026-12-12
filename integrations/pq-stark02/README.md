# PQ-STARK-02: continuous header reference and proof composition plan

STAGING_ONLY | UNVERIFIED. The previous two RISC Zero proofs are historical
and disjoint. This new reference prepares a general header-checkpoint
relation; it is not a STARK and does not authorize settlement.

## Scope

Pinned PQ-STARK-01 sidecar d21455cb333314a655005d3bba29872f3b7be837.
The existing binary fixture contains heights 0..80, and the later window
contains 3980..3992. The missing 81..3979 headers are a data dependency;
no inferred intermediate state is accepted. A 3993-header continuous
prefix needs 319440 bytes and crosses the first retarget at 2016.

The reference implements compact target conversion, header linking,
cumulative work, median time past, Testnet4's 20-minute minimum-difficulty
rule, the BIP94 first-block retarget base and the boundary timestamp rule.
A caller may provide an observation time for the future-time check. The
historical prefix replay omits that time-dependent check. Every checkpoint
stores the period's first timestamp/target and the last eleven timestamps.
The 161-byte fixed encoding binds the network genesis, height, tip,
256-bit chainwork and contextual state. The caller must independently
authenticate any starting checkpoint; a commitment is not a proof.

Sources: BIP94 https://github.com/bitcoin/bips/blob/master/bip-0094.mediawiki
and Bitcoin Core https://github.com/bitcoin/bitcoin/blob/master/src/pow.cpp.
The reference is a test oracle for subsequent Rust/zkVM work; cross-check
against pinned Bitcoin Core or a mature header verifier before widening
its claim. The tests exercise the existing historical prefix, partition
agreement, arithmetic boundary controls and disjoint-window rejection.
The synthetic retarget cases are arithmetic checks, not mined chains.

## Next execution goal

1. Acquire a complete public historical header prefix 0..3992 from a
   trusted archival export. Verify the known genesis and payment endpoints
   and compare the existing two windows byte for byte. Keep provenance and
   a digest. Do not fill missing headers with placeholders.
2. Port the reference checkpoint transition into a new RISC Zero 3.1.0 guest.
   Pin its image separately from PQ-STARK-01. Verify each exact prior and
   resulting checkpoint, batch count and network domain. Compare native
   and guest results at the real 2016 boundary and all chunk splits.
3. Run real composite and Poseidon2 succinct STARK receipts at batches
   16,64,256,1024. Verify the upstream recursion control parameters and
   journal/image identity. RISC Zero's lift/join/resolve produces succinct
   STARK receipts; Groth16 wrapping is excluded. An independently verified
   sequence of receipts is a useful baseline, distinct from recursive
   proof composition. If using env::verify, resolve every assumption and
   ensure the prior journal commits to the exact input checkpoint; pin
   authorized image identities, including any self-composition policy.
   See https://dev.risczero.com/api/3.0/recursion and
   https://dev.risczero.com/api/3.0/zkvm/composition.
4. Measure total proof bytes, segments, cycles, RSS and timings; run the
   existing capacity preflight before heavy builds. Do not infer proof
   timing from the 65,536-cycle historical demos. Commit public aggregate
   receipts with no private material.
5. Keep canonical-chain selection, transaction inclusion, UTXO transition
   validity and consensus enforcement separate. For a full UTXO commitment,
   require complete block data, authentic initial state, input availability,
   coinbase maturity, value conservation, subsidy, locktime, scripts and
   witness/consensus rules with mature verification libraries. Record each
   unresolved obligation. Header work alone is insufficient.
6. In EspressoVM, consume the proven checkpoint only as public evidence.
   Keep separate from the BitVM authorization/settlement layer. A native
   proof verified by application software does not make Bitcoin Script
   enforce the proof. Require a separate standard-relay lifecycle for each
   indispensable settlement transaction, with stock Core default policy,
   ordinary inclusion assumptions and no special miner arrangements.
   The prior reduced PQSB wrapper results cover their measured scope;
   complete assertion/recovery/dispute paths remain a separate acceptance
   gate. Do not infer this gate from an off-chain proof or mined block alone.

## Reproduce

From sidecar root:
```sh
python3 -m unittest discover -s integrations/pq-stark02 -p 'test_*.py' -v
python3 integrations/pq-stark02/headers.py integrations/bitvm3-nova/m12/fixtures/testnet4-headers-0-80.bin
```
All flags remain false. No network listener, wallet, transaction creation,
signing, broadcast or mining. No new Rust guest or STARK execution is
claimed by this reference tranche. Preserve partial results and tests.
