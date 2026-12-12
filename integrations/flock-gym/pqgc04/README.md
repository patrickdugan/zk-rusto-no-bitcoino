# PQGC-04: fresh F6 sessions and separate evaluation

This branch connects the frozen F6 producer to the PQGC-03 receiver and a newly
invoked evaluator process. Each trial creates fresh garbling randomness. The
receiver resumes an interrupted transfer, rehashes the artifact when claiming
it, and hands its own saved ciphertext to the evaluator. The producer's retained
ciphertext is removed before evaluation starts.

**The hosted run passed.** Both fresh sessions went through the real EspressoVM
admission client and the separate evaluator. Computed acceptance was `true` for
the honest fixture and `false` for the rejecting fixture; all 13 negative
evaluator controls passed. See [HANDOFF.md](HANDOFF.md) for the measurements,
source pins and complete test status.

The F6 circuit has 1,230,788,482 gates, including 63,356,851 physical AND gates.
It emits 1,013,709,616 bytes of ciphertext. Its expanded netlist SHA-256 remains
`ec49545782dc56e12ff034da70475c7c476f5de6d46ef33c422c6aa4675e48fa`.
The producer and evaluator independently expand and check this identity.

## Reproduce

Use the workflow in `.github/workflows/pqgc04-split-evaluation.yml`, or follow
[reproduce/README.md](reproduce/README.md) with the pinned Flock and whir-bitvm
checkouts. Python 3.11 or later, Node 22 and Rust 1.100.1 are used by the recipe.
The native jobs use the CPU.

After reconstructing the config and fixtures, generate and build the additional
binary:

```sh
python3 integrations/flock-gym/pqgc04/evaluator/prepare_split_runner.py \
  --output /absolute/private-work/pqgc04_split_garble.rs
```

The reconstruction helper accepts this file through `--runner-source` with
`--runner-name pqgc04_split_garble`. Then invoke:

```sh
python3 integrations/flock-gym/pqgc04/run_fresh_sessions.py \
  --runner /absolute/private-work/target-garbler/release/pqgc04_split_garble \
  --config /absolute/private-work/configs/full-composition-config.json \
  --fixtures /absolute/private-work/fixtures/full-composition-fixtures.json \
  --espressovm-repository /absolute/EspressoVM \
  --workdir /absolute/private-work/sessions \
  --out /absolute/private-work/public/fresh-f6-sessions.json
```

The session directory must be new. The orchestrator deletes it after either
success or failure. Only bounded public receipts belong in the published
bundle. Native proof captures, packed proof fixtures and private packets stay
in the disposable workspace.

The hosted run pins EspressoVM to
`bbc98a0f323f506fc5b92e372a4530a66bbab9f1` and uses its actual artifact client
to resume the transfer, inspect the saved file and claim it. The client receives
an owned placeholder statement with zero payout. Its context binds this test's
case, proof-input hash and nonce. The result retains the `ArtifactAdmission`
type and the `UNVERIFIED` qualification.

## What the evaluator verifies

The caller supplies a trusted binding hash and context hash. The binding fixes
the exact public producer receipt, ciphertext commitments, input commitment root
and output commitments. It also commits to a private packet containing selected
input labels. The evaluator checks every selected label against the commitment
for its input bit and reconstructs the input commitment tree.

It reads the received ciphertext, independently expands the frozen circuit and
executes it with `EvaluateMode`. Every output label must match its commitment.
The output digest and acceptance bit come from that execution. They must agree
with the native fixture and the producer receipt before the evaluator publishes
its result.

The orchestrator chooses the native `honest` case and the well-formed
`inherited_reject_final_c` case. Both must pass transport admission. A successful
test computes acceptance `true` for the former and `false` for the latter.
Malformed transport and private-packet tests require exit code 2 with the
specific rejection code. A crash fails the test.

## Private packet and cost accounting

The `PQGCEV01` packet occupies 117,658,680 bytes:

| Component | Bytes |
| --- | ---: |
| Versioned header, gate salt and active constant labels | 80 |
| Packed proof input | 170,216 |
| 1,361,728 selected input labels | 21,787,648 |
| Input commitment pairs | 87,150,592 |
| Output commitment pairs | 8,550,144 |

Files use mode 0600 beneath directories with mode 0700. The packet contains no
garbling seed, inactive input labels, global delta or output-label preimages.
Its measured size describes this local handoff encoding. The cost of an
authenticated label-acquisition protocol remains open.

## Scope of the result

The new process checks execution and artifact consistency with a trusted local
producer and control plane. It shares the frozen circuit implementation with
the producer. Output commitments also come from that producer.

Application context remains `external-context-only`: the existing circuit fixes
its own policy and shape headers. An EspressoVM payout statement needs a
separately specified relationship to those circuit inputs. Every public receipt
keeps `settlement_authorized: false`, and the qualification flags for
post-quantum security, malicious garbling, evaluator label acquisition and
production remain false.

Fresh run results are recorded in `receipts/hosted/`.
`bundle.json` hashes each source, document and published receipt. Verify it with:

```sh
python3 integrations/flock-gym/pqgc04/verify_bundle.py
python3 -m unittest discover -s integrations/flock-gym/pqgc04 -p 'test_*.py' -v
```
