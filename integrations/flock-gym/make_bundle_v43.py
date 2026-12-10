#!/usr/bin/env python3
"""Build the deterministic V43 source overlay on the pinned V42 commit."""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
BASE = "d9352edb5ae5a884536385f23cb0fb4d89cf180a"
NAMES = [
    "LINCHECK_V43.md", "README.md",
    "lincheck_v43.mjs", "lincheck_v43_receipt.json",
    "connect_lincheck_v43.mjs", "connected_lincheck_v43_receipt.json",
    "lincheck_controls_v43.mjs", "lincheck_controls_v43_receipt.json",
    "connected_controls_v43.mjs", "connected_controls_v43_receipt.json",
    "instrument_v43_reference.py", "lincheck_capture_v43.rs",
    "native_lincheck_v43.rs", "pqgc01b_lincheck_v43_garble.rs",
    "replay_native_v43.mjs", "negative_native_v43.py", "compare_lincheck_v43.py",
    "connected_garbling_v43_local_receipt.json", "native_v43_local_receipt.json",
    "native_v43_capture_receipt.json", "native_v43_parser_receipt.json",
    "native_v43_audit_receipt.json", "native_v43_receipt.json", "workflow_v43_review.json",
    "source_audit_v43_receipt.json", "verify_artifact_v43.py", "ledger_v43.py", "ledger_v43_receipt.json", "make_bundle_v43.py",
]

paths = [ROOT / "AGENTS.md", ROOT / ".github/workflows/pqgc01b-flock.yml"]
paths += [HERE / name for name in NAMES]
payloads = {str(p.relative_to(ROOT)): p.read_bytes() for p in paths}
manifest = {
    "schema": "pqgc01b-v43-reproduction-overlay/v1",
    "repository": "patrickdugan/zk-rusto-no-bitcoino",
    "base_commit": BASE,
    "base_url": f"https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/{BASE}",
    "usage": "Overlay these paths on the pinned V42 checkout. Follow integrations/flock-gym/LINCHECK_V43.md and the included workflow. Dependencies from the V42 checkout retain their pinned versions.",
    "excludes": ["raw native proof captures", "ciphertexts", "large generated netlists"],
    "source_sha256": {p: hashlib.sha256(b).hexdigest() for p, b in sorted(payloads.items())},
}
payloads["V43_BUNDLE_MANIFEST.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
bundle = HERE / "sources_v43.zip"
if sys.argv[1:] == ["--check"]:
    blob = bundle.read_bytes()
    index = json.loads((HERE / "sources_v43_receipt.json").read_text())
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        assert z.testzip() is None and set(z.namelist()) == set(payloads)
        assert all(z.read(name) == data for name, data in payloads.items())
    assert index["sha256"] == hashlib.sha256(blob).hexdigest()
    assert index["bytes"] == len(blob) and index["member_count"] == len(payloads)
    assert index["source_sha256"] == manifest["source_sha256"]
    print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))
    raise SystemExit(0)
assert len(sys.argv) == 1, "usage: make_bundle_v43.py [--check]"
out = io.BytesIO()
with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for name, data in sorted(payloads.items()):
        info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
blob = out.getvalue()
with zipfile.ZipFile(io.BytesIO(blob)) as z:
    assert z.testzip() is None and set(z.namelist()) == set(payloads)
    assert all(z.read(name) == data for name, data in payloads.items())
bundle.write_bytes(blob)
index = {
    "schema": "pqgc01b-v43-reproduction-bundle/v1",
    "base_commit": BASE,
    "bundle": bundle.name,
    "bytes": len(blob),
    "sha256": hashlib.sha256(blob).hexdigest(),
    "member_count": len(payloads),
    "all_members_rehashed": True,
    "source_sha256": manifest["source_sha256"],
}
(HERE / "sources_v43_receipt.json").write_text(json.dumps(index, indent=2) + "\n")
print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))
