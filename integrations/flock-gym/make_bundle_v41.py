#!/usr/bin/env python3
"""Build the deterministic V41 source overlay on the pinned V40 commit."""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
BASE = "12f8e07c3d3b73422963e3c4ca2f3718f680a65c"
NAMES = [
    "FULL_TRANSCRIPT_V41.md", "MERGED_TRANSCRIPT_V40.md", "README.md",
    "full_transcript_v41.mjs", "full_transcript_v41_receipt.json",
    "public_config_v41.json", "dependency_v41.mjs", "dependency_v41_receipt.json",
    "instrument_v41_reference.py", "transcript_capture_v41.rs",
    "native_transcript_v41.rs", "pqgc01b_transcript_v41_garble.rs",
    "replay_native_v41.mjs", "negative_native_v41.py", "compare_transcript_v41.py",
    "native_v40_receipt.json", "native_v41_local_receipt.json", "native_v41_receipt.json",
    "make_bundle_v41.py",
]
paths = [ROOT / "AGENTS.md", ROOT / ".github/workflows/pqgc01b-flock.yml"]
paths += [HERE / name for name in NAMES]
payloads = {str(p.relative_to(ROOT)): p.read_bytes() for p in paths}
manifest = {
    "schema": "pqgc01b-v41-reproduction-overlay/v1",
    "repository": "patrickdugan/zk-rusto-no-bitcoino",
    "base_commit": BASE,
    "base_url": f"https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/{BASE}",
    "usage": "Overlay these paths on the pinned V40 checkout. Follow integrations/flock-gym/FULL_TRANSCRIPT_V41.md and the included workflow. Dependencies from the V40 checkout retain their pinned versions.",
    "excludes": ["raw native proof captures", "ciphertexts", "large generated netlists"],
    "source_sha256": {p: hashlib.sha256(b).hexdigest() for p, b in sorted(payloads.items())},
}
payloads["V41_BUNDLE_MANIFEST.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
bundle = HERE / "sources_v41.zip"
if sys.argv[1:] == ["--check"]:
    blob = bundle.read_bytes()
    index = json.loads((HERE / "sources_v41_receipt.json").read_text())
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        assert z.testzip() is None and set(z.namelist()) == set(payloads)
        assert all(z.read(name) == data for name, data in payloads.items())
    assert index["sha256"] == hashlib.sha256(blob).hexdigest()
    assert index["bytes"] == len(blob) and index["member_count"] == len(payloads)
    assert index["source_sha256"] == manifest["source_sha256"]
    print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))
    raise SystemExit(0)
assert len(sys.argv) == 1, "usage: make_bundle_v41.py [--check]"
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
    "schema": "pqgc01b-v41-reproduction-bundle/v1",
    "base_commit": BASE,
    "bundle": bundle.name,
    "bytes": len(blob),
    "sha256": hashlib.sha256(blob).hexdigest(),
    "member_count": len(payloads),
    "all_members_rehashed": True,
    "source_sha256": manifest["source_sha256"],
}
(HERE / "sources_v41_receipt.json").write_text(json.dumps(index, indent=2) + "\n")
print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))
