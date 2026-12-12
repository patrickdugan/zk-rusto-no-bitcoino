# W5 transport probe

Run `python3 prepare_transport.py /tmp/w5.py` on an LF checkout of this branch.
The generator checks the original PQGC-03 source hash before specializing the
profile table, size bounds, quotas and receipt discriminator. The resulting
script admits only W5. It leaves the historical F6 and F2 snapshots untouched.

The [profile run](https://github.com/patrickdugan/EspressoVM/actions/runs/48930397695/job/150490981352)
at EspressoVM 7dfe7b49ec86da49ca4d88652937998d251cbb2a measured 334,211,684
nonfree and 869,209,281 free gates for the dynamic DirectSparse circuit,
using the 80-bit configuration in the c2060240 harness. The
[physical writer](https://github.com/patrickdugan/EspressoVM/actions/runs/48931621880/job/150495020418)
emitted 334,211,436 blocks or 5,347,382,976 bytes. GSV counts a gate
before skipping unreachable outputs, so the logical count overstates
the stream by 248 blocks. This measurement supersedes the earlier size
projection. The specification
digest identifies the compiled verifier parameters and matrices. It is
not a digest of an expanded gate stream. Producer claims serve transport
accounting only. No proof, malicious-garbler or custody qualification follows.
The receiver needs a private local POSIX spool and separate authenticated
pins for the manifest and application context. Never publish session files.
