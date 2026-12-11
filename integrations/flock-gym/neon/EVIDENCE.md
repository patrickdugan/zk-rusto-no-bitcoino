# Neon evidence contract

`evidence.py` audits the consistency of supplied receipts and their source files. Its result carries `execution_authenticated: false` and `security_qualified: false` in every status. Neon must run the registered commands, inspect their exit codes, and fetch commit and workflow metadata through the official GitHub API before reporting verified completion. Files can contain fabricated producer assertions; an offline hash join cannot establish who produced them or which process executed.

The initial `evidence.pending.json` returns `PARTIAL`. Use that document as the manifest for a run, keeping evidence under an external working directory:

```bash
python3 integrations/flock-gym/neon/evidence.py /ABS/RESULTS/evidence.json \
  --evidence-root /ABS/RESULTS
```

The gym's `assess` command calls the same function. Python callers can use `assess(path: Path, evidence_root: Path) -> dict`.

## Status and process exit

| Assessment | Meaning |
|---|---|
| `PARTIAL` | The supplied manifest has no completed stage; required evidence remains absent. |
| `BLOCKED` | A stage reports a blocker, or completed stages leave later obligations unresolved. |
| `EVIDENCE_COMPLETE` | All four stages satisfy the local evidence joins, counts, provenance fields and required coverage. |

Every valid assessment exits zero, including `PARTIAL` and `BLOCKED`. Malformed, inconsistent or substituted evidence exits two. A stage marked `ready` must pass every check. A later `ready` stage following an unresolved prerequisite is rejected.

`EVIDENCE_COMPLETE` describes the receipt audit. Claims of executed full-verifier parity require the independent command replay and authenticated service checks stated above. The report deliberately retains the two qualification flags as false.

## Top-level manifest

The exact top-level fields are:

| Field | Value |
|---|---|
| `schema` | `pqgc01b-neon-evidence/v1` |
| `baseline_archive_commit` | `97bab2b49563a3455ca7ad919513113b9af82653` |
| `code_commit` | Final tested 40-character Git commit, or `null` while pending |
| `baseline` | Manifested path to a fresh V44 `comparison.json`, or `null` while pending |
| `files` | Map from relative file path to lowercase SHA-256 |
| `stages` | Ordered records for `ring_switch`, `merged_assist`, `full_composition`, `measurement` |

The baseline comparison must use `pqgc01b-matrix-comparison/v44`, report 21 native cases, retain `complete_verifier_garbled: false`, and reproduce the V44 connected ciphertext count and `[true,false,false,false]` combined decisions. The baseline replay command produces this file under `receipts/comparison.json`.

Each stage record has exactly these fields:

```json
{
  "id": "ring_switch",
  "status": "pending",
  "code_commit": null,
  "parent_commit": null,
  "reports": {},
  "ci": null,
  "reason": ""
}
```

Use `pending`, `blocked` or `ready`. A blocked stage needs a concise reason. When ready, `code_commit` identifies the tested producer, and `parent_commit` identifies the preceding ready stage's producer. The first predecessor is the pinned V44 archive. Several stages can use the same tested code commit when a single hosted run contains their evidence. These fields record logical stage lineage; they do not assert that one commit is the other's immediate Git parent.

Stage requirements come from `stages.json`, including the source-grounded obligation IDs and rejection categories. Receipt producers must cover those requirements before advancing.

## Evidence files and bounds

Every referenced file must appear in `files`. Paths use normalized relative POSIX form beneath `--evidence-root`; parent traversal, drive prefixes and symlinks escaping that root fail. The checker reads and rehashes every manifested file before interpreting receipts.

Limits are 256 manifest entries, 4 MiB per evidence file, 64 MiB across manifested files and 256 KiB for the top-level manifest. JSON rejects duplicate keys, trailing data and non-finite numbers. Binary field values, raw proofs, ciphertext, private labels and seeds belong in the isolated run directory. Receipt files record hashes and measured values. Large circuit streams are represented by their independently checked digests and construction receipts.

## Native, independent, physical and garbled channels

Each of the first three stages maps `reports` to four manifested JSON files, keyed `native`, `independent`, `physical` and `garbled`. Each file uses schema `pqgc01b-neon-channel/v1` and supplies:

| Field | Requirement |
|---|---|
| `stage`, `channel` | Exact stage ID and channel name |
| `code_commit`, `parent_commit` | Match the stage record |
| `parent_acceptance_bit` | Preceding stage's accepted output; V44 starts at **65,994** |
| `parent_acceptance_consumed` | Boolean `true` |
| `parent_expanded_netlist_sha256` | Preceding registered circuit digest |
| `new_external_advice_bits` | Integer zero |
| `obligations` | Distinct strings covering the stage's obligation IDs |
| `input_contract_sha256` | Hash of the registered incoming semantic contract |
| `output_contract_sha256` | Hash of the registered outgoing semantic contract |
| `output_bits`, `acceptance_bit` | Output width and combined acceptance position |
| `predicate_bits` | Map from predicate name to output bit, covering the stage requirements |
| `cases` | Four through 256 common semantic case records |

V44's parent circuit digest is `ff14b66736a474dd32c893af95383d798930bc375ceb0214d4b56fa100041007`. Subsequent stages bind the preceding physical receipt's circuit digest. After the first stage, each incoming semantic contract must equal the preceding outgoing contract. All four channels must agree on output layout and contract hashes.

Each case has `id`, `category`, `input_sha256`, `output_sha256`, `prior_acceptance`, `predicate_values`, `acceptance`, `transcript_acceptance` and `repaired`. IDs contain lowercase letters, digits and underscores. Boolean fields require JSON booleans. `predicate_values` covers exactly the names in `predicate_bits`.

The checker partitions each stage's predicates using `inherited_predicates` and `new_predicates` from `stages.json`:

- For `ring_switch` and `merged_assist`, `inherited_predicates` is empty and every named predicate is a new predicate; the checker computes:

```text
acceptance = prior_acceptance AND every new predicate value
```

- For `full_composition`, the ten required predicates partition into six inherited predicates (`transcript`, `zerocheck`, `matrix`, `ring_switch`, `merged`, `assist`), whose conjunction physically equals Stage 2's combined acceptance wire (`prior_acceptance`), and four newly introduced predicates (`public_binding`, `inner_sum`, `merkle`, `parser`). For every `full_composition` case, the checker enforces:

```text
prior_acceptance      = transcript AND zerocheck AND matrix AND ring_switch AND merged AND assist
transcript_acceptance = predicate_values["transcript"]
acceptance            = prior_acceptance AND public_binding AND inner_sum AND merkle AND parser
```

All four channel files must contain identical case records keyed by ID. Hash `input_sha256` over the actual bound input. Each case requires a distinct bound input hash. Define a canonical semantic output packet during stage registration and hash it for `output_sha256`, using the same encoding in each producer. Keep intermediate diagnostic values in separate captured records with their own hashes.

An `honest` case must accept. Every rejection category from `stages.json` must reject through its named endpoint predicate; the lincheck endpoint is discharged by matrix equality. An invalid-grinding case must fail transcript acceptance. An `inherited_reject` case sets `prior_acceptance` false while every new predicate remains true, checking that the conjunction consumes its predecessor (for `full_composition`, at least one inherited predicate is false while `public_binding`, `inner_sum`, `merkle` and `parser` are all true). At least one repaired endpoint mutation must retain true transcript and inherited acceptance while a new predicate rejects it. Record `repaired: true` only after the real challenge/grinding repair runs.

For `full_composition`, the garbled report also includes `parser_controls`, mapping `truncated`, `trailing_bytes`, `wrong_shape` and `wrong_public_policy` to successful rejection booleans. These cases exercise the complete public input and proof decoding boundary; their rejected byte streams remain in the private run directory.

### Physical channel

Add positive integer `gates` and `ands`, `expanded_netlist_sha256`, and `physical_output_bit_checks`. The output-bit check count must equal the number of cases multiplied by output width. Record the digest while traversing the exact circuit; use the same canonical stream format throughout the stage.

### Garbled channel

Add matching `gates`, `ands` and `expanded_netlist_sha256`, set `mode: "actual"`, and include `trials`. Every semantic case must have an actual measured trial. Each trial records:

- `case_id`, matching input/output hashes and `acceptance`;
- `scheduled_gates`, `emitted_ands` and `ciphertext_bytes`, with bytes exactly `16 * ands` for this pinned label profile;
- `single_session: true`, `shared_global_gate_index: true`, and `live_slots_end: 0`;
- positive `garble_ns`, `evaluate_ns`, `trace_evaluate_ns`, `peak_rss_bytes` and `peak_live_slots`;
- `authenticated_inputs: true`, `authenticated_outputs: true`, `trace_label_parity: true`;
- unique `session_id_sha256` and `ciphertext_sha256` values.

Choose a fresh public run identifier for `session_id_sha256`. Private seeds and label material stay out of these records. The native runner owns its random seed and performs exact seed replay internally.

## Final measurement report

The measurement stage maps `reports.measurement` to schema `pqgc01b-neon-measurement/v1`. It supplies the stage's `code_commit` and `parent_commit`, its obligation IDs, and the full-composition output contract, acceptance bit, circuit digest, gate count and AND count. Its `mode` is `actual`, and its trial records use the same shape as above.

At least **eight distinct sessions** must include accepting and rejecting full-composition cases. Their input/output hashes must match cases from the completed full-composition stage. Reuse already recorded full-composition trials when they satisfy the measurement requirements, retaining their exact provenance.

The report sets `seed_replay_exact: true` and `label_material_published: false`. Its `controls` object covers every measurement rejection category from `stages.json`, with true values indicating observed rejection. Record ciphertext flip, truncation and extension checks, wrong input labels, altered output commitments and labels from another session.

## Commit and hosted provenance

Every ready stage references a `pqgc01b-neon-ci/v1` record through `ci`. That record contains manifested paths `run_metadata`, `commit_metadata` and `source_bundle_manifest`.

Fetch the first two documents from the official GitHub API. The workflow metadata must name the stage's code commit, completed status, successful conclusion and the matching run URL in `patrickdugan/zk-rusto-no-bitcoino`. Commit metadata must contain that SHA and a Git tree SHA. The source manifest supplies `code_commit` and a nonempty `sources` map from manifested source path to SHA-256. The checker independently rehashes those source files.

Preserve the fetched artifact metadata, downloaded ZIP, complete file checksum manifest and verification output in the run directory. The final report must cite the tested commit, hosted runs and verified public bundle. API-shaped JSON supplied by a caller remains a producer assertion until the service response has been obtained and checked by the executing agent.

## Checker tests

```bash
python3 -m unittest discover -s integrations/flock-gym/neon -p test_evidence.py -v
```

Tests construct explicitly synthetic producer records respecting physical predicate dependencies to exercise the join logic, plus exhaustive 1,024-combination truth-table tests across all ten `full_composition` predicates (covering fabricated predecessor flags, inherited failures, newly introduced failures, causal rejections and incorrect final acceptance values). They reject missing stage coverage, wrong parentage, source/file substitutions, traversal, false conjunctions, mismatched channel hashes, incorrect ciphertext counts, omitted trials, estimated mode, reused sessions and failed provenance. Parser controls reject duplicate keys and trailing or non-finite JSON. Synthetic complete fixtures still return `execution_authenticated: false`.
