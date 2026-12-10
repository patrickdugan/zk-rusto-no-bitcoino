#!/usr/bin/env python3
"""Build the deterministic V44 source overlay on the pinned V43 commit."""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
BASE = "a09a448634503b5df3f1ecfd6f5e950b4a1bbc77"
NAMES = ['MATRIX_V44.md', 'README.md', 'workflow_v43.yml', 'matrix_program_v44.mjs', 'matrix_program_v44_receipt.json', 'matrix_hostile_v44.py', 'matrix_hostile_v44_receipt.json', 'matrix_controls_v44.mjs', 'matrix_controls_v44_receipt.json', 'instrument_v44_reference.py', 'matrix_capture_v44.rs', 'native_matrix_v44.rs', 'capture_native_v44_receipt.py', 'native_v44_capture_receipt.json', 'replay_native_v44.mjs', 'native_v44_replay_receipt.json', 'pqgc01b_matrix_v44_garble.rs', 'matrix_physical_v44_receipt.json', 'matrix_garbling_v44_receipt.json', 'connected_matrix_v44_receipt.json', 'compare_matrix_v44.py', 'matrix_v44_local_receipt.json', 'native_v44_receipt.json', 'ledger_v44.py', 'ledger_v44_receipt.json', 'source_audit_v44.py', 'source_audit_v44_receipt.json', 'connected_matrix_controls_v44.mjs', 'connected_matrix_controls_v44_receipt.json', 'time_command_v44.py', 'verify_artifact_v44.py', 'make_bundle_v44.py']

paths = [ROOT / "AGENTS.md", ROOT / ".github/workflows/pqgc01b-flock.yml"]
paths += [HERE / name for name in NAMES]
payloads = {str(p.relative_to(ROOT)): p.read_bytes() for p in paths}
manifest = {
    "schema": "pqgc01b-v44-reproduction-overlay/v1",
    "repository": "patrickdugan/zk-rusto-no-bitcoino",
    "base_commit": BASE,
    "base_url": f"https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/{BASE}",
    "usage": "Overlay these paths on the pinned V43 checkout. Follow integrations/flock-gym/MATRIX_V44.md and the included workflow. Dependencies from the V43 checkout retain their pinned versions.",
    "excludes": ["raw native proof captures", "ciphertexts", "large generated netlists"],
    "source_sha256": {p: hashlib.sha256(b).hexdigest() for p, b in sorted(payloads.items())},
}
payloads["V44_BUNDLE_MANIFEST.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
bundle = HERE / "sources_v44.zip"
if sys.argv[1:] == ["--check"]:
    blob = bundle.read_bytes()
    index = json.loads((HERE / "sources_v44_receipt.json").read_text())
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        assert z.testzip() is None and set(z.namelist()) == set(payloads)
        assert all(z.read(name) == data for name, data in payloads.items())
    assert index["sha256"] == hashlib.sha256(blob).hexdigest()
    assert index["bytes"] == len(blob) and index["member_count"] == len(payloads)
    assert index["source_sha256"] == manifest["source_sha256"]
    print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))
    raise SystemExit(0)
assert len(sys.argv) == 1, "usage: make_bundle_v44.py [--check]"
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
    "schema": "pqgc01b-v44-reproduction-bundle/v1",
    "base_commit": BASE,
    "bundle": bundle.name,
    "bytes": len(blob),
    "sha256": hashlib.sha256(blob).hexdigest(),
    "member_count": len(payloads),
    "all_members_rehashed": True,
    "source_sha256": manifest["source_sha256"],
}
(HERE / "sources_v44_receipt.json").write_text(json.dumps(index, indent=2) + "\n")
print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))
