#!/usr/bin/env python3
"""Build the deterministic V42 source overlay on the pinned V41 commit."""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
BASE = "16663b6fda0189005eb9e15a5466bc8218328bf2"
NAMES = [
    "ZEROCHECK_V42.md", "README.md",
    "zerocheck_v42.mjs", "zerocheck_v42_receipt.json",
    "connect_zerocheck_v42.mjs", "connected_zerocheck_v42_receipt.json",
    "batch_inverse_v42.mjs", "batch_inverse_v42_receipt.json",
    "zerocheck_controls_v42.mjs", "zerocheck_controls_v42_receipt.json",
    "connected_controls_v42.mjs", "connected_controls_v42_receipt.json",
    "instrument_v42_reference.py", "zerocheck_capture_v42.rs",
    "native_zerocheck_v42.rs", "pqgc01b_zerocheck_v42_garble.rs",
    "replay_native_v42.mjs", "negative_native_v42.py", "compare_zerocheck_v42.py",
    "connected_garbling_v42_local_receipt.json", "native_v42_local_receipt.json",
    "native_v42_capture_receipt.json", "native_v42_parser_receipt.json",
    "native_v42_audit_receipt.json", "native_v42_receipt.json", "workflow_v42_review.json",
    "ledger_v42.py", "ledger_v42_receipt.json", "make_bundle_v42.py",
]

paths = [ROOT / "AGENTS.md", ROOT / ".github/workflows/pqgc01b-flock.yml"]
paths += [HERE / name for name in NAMES]
payloads = {str(p.relative_to(ROOT)): p.read_bytes() for p in paths}
manifest = {
    "schema": "pqgc01b-v42-reproduction-overlay/v1",
    "repository": "patrickdugan/zk-rusto-no-bitcoino",
    "base_commit": BASE,
    "base_url": f"https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/{BASE}",
    "usage": "Overlay these paths on the pinned V41 checkout. Follow integrations/flock-gym/ZEROCHECK_V42.md and the included workflow. Dependencies from the V41 checkout retain their pinned versions.",
    "excludes": ["raw native proof captures", "ciphertexts", "large generated netlists"],
    "source_sha256": {p: hashlib.sha256(b).hexdigest() for p, b in sorted(payloads.items())},
}
payloads["V42_BUNDLE_MANIFEST.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
bundle = HERE / "sources_v42.zip"
if sys.argv[1:] == ["--check"]:
    blob = bundle.read_bytes()
    index = json.loads((HERE / "sources_v42_receipt.json").read_text())
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        assert z.testzip() is None and set(z.namelist()) == set(payloads)
        assert all(z.read(name) == data for name, data in payloads.items())
    assert index["sha256"] == hashlib.sha256(blob).hexdigest()
    assert index["bytes"] == len(blob) and index["member_count"] == len(payloads)
    assert index["source_sha256"] == manifest["source_sha256"]
    print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))
    raise SystemExit(0)
assert len(sys.argv) == 1, "usage: make_bundle_v42.py [--check]"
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
    "schema": "pqgc01b-v42-reproduction-bundle/v1",
    "base_commit": BASE,
    "bundle": bundle.name,
    "bytes": len(blob),
    "sha256": hashlib.sha256(blob).hexdigest(),
    "member_count": len(payloads),
    "all_members_rehashed": True,
    "source_sha256": manifest["source_sha256"],
}
(HERE / "sources_v42_receipt.json").write_text(json.dumps(index, indent=2) + "\n")
print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))
