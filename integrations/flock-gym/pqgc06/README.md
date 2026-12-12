# PQGC-06 optional CPU integration

STAGING_ONLY · UNVERIFIED · settlement_authorized=false · all release qualifications false

The [hosted workflow](../../../.github/workflows/pqgc06-tiny.yml) pins the WHIR
lock and application preflight. It runs field, prefix adder and BLAKE3 known
answer tests, then checks three producer modes across the four two-bit inputs
and 36 malformed requests. The Boolean module is a clear differential model.
It does not emit garbled tables.

Use private binary pipes with the disposable example only. The producer takes
32 random bytes, emits 240 bytes of W5-format setup, one 16-byte table and
two 32-byte raw label hashlocks. After flushing, it reads one operation byte.
Zero retires. One takes two bit bytes and returns two 16-byte labels. Two
returns the raw output pair to a trusted setup auditor who already has the
seed. Never expose that operation as a peer interface. The evaluator takes
the setup and table, the two bits and the selected labels. It emits one
decision byte and a 16-byte active output on success. Code 2 denotes a failed
output mapping. AND is the intended circuit. Swap and OR are quarantined
controls. Close evaluator stdin after the fixed request. Each malformed
request must fail with empty stdout. Never log the pipes, preserve seeds
or reuse a session.

The six clear tests include interpolation at and away from public nodes,
low-coordinate tensor order and a sparse binary bilinear form with empty
and duplicate supports. The application supplies locally derived matrices.
These functions consume no peer-provided dimensions or indices.
