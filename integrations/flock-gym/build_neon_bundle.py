#!/usr/bin/env python3
"""Build and verify the deterministic Neon completion source & sanitized-receipt bundle."""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OUT_DIR = HERE / "neon-complete"
START_COMMIT = "8d97bcddc7d58dab0cc3c0df845f7ce3d27ad8aa"
V44_ARCHIVE_COMMIT = "97bab2b49563a3455ca7ad919513113b9af82653"
MEASURED_PRODUCER_COMMIT = "8cf5c2d17bdf682cdc9b2eed3d5a4bcb3be8f131"
ASSESSOR_TESTED_COMMIT = "ae0c12dd166ec2b513a53059ff6b19fbd1883206"

SOURCE_REL_PATHS = [
    ".github/workflows/pqgc01b-neon-complete.yml",
    "integrations/flock-gym/neon/EVIDENCE.md",
    "integrations/flock-gym/neon/evidence.py",
    "integrations/flock-gym/neon/stages.json",
    "integrations/flock-gym/neon/test_evidence.py",
    "integrations/flock-gym/neon_contracts.mjs",
    "integrations/flock-gym/ring_switch_program_v45.mjs",
    "integrations/flock-gym/ring_switch_capture_v45.rs",
    "integrations/flock-gym/instrument_v45_reference.py",
    "integrations/flock-gym/native_ring_switch_v45.rs",
    "integrations/flock-gym/replay_native_v45.mjs",
    "integrations/flock-gym/merged_assist_program_v46.mjs",
    "integrations/flock-gym/merged_assist_capture_v46.rs",
    "integrations/flock-gym/instrument_v46_reference.py",
    "integrations/flock-gym/native_merged_assist_v46.rs",
    "integrations/flock-gym/replay_native_v46.mjs",
    "integrations/flock-gym/selftest_v45_v46.mjs",
    "integrations/flock-gym/full_composition_plan_v47.mjs",
    "integrations/flock-gym/instrument_v47_reference.py",
    "integrations/flock-gym/native_full_v47.rs",
    "integrations/flock-gym/replay_native_v47.mjs",
    "integrations/flock-gym/pqgc01b_neon_complete_garble.rs",
    "integrations/flock-gym/build_neon_stage_artifacts.mjs",
    "integrations/flock-gym/build_neon_bundle.py",
]

FORBIDDEN_SUBSTRINGS = (
    "fixtures.json",
    "full47-case-",
    ".ct",
    ".pqgcpb",
    "ring_switch45.json",
    "merged_assist46.json",
    "full47.json",
)


def collect_payloads():
    payloads = {}
    for rel in SOURCE_REL_PATHS:
        p = ROOT / rel
        if p.is_file():
            payloads[rel] = p.read_bytes()
    if OUT_DIR.is_dir():
        for p in sorted(OUT_DIR.rglob("*")):
            if not p.is_file():
                continue
            if p.name in ("sources_neon_complete.zip", "sources_neon_complete_receipt.json"):
                continue
            rel = p.relative_to(ROOT).as_posix()
            for bad in FORBIDDEN_SUBSTRINGS:
                assert bad not in rel, f"refusing to bundle raw/private file: {rel}"
            raw = p.read_bytes()
            assert len(raw) <= 4 * 1024 * 1024, f"bundle member exceeds 4 MiB hygiene cap: {rel}"
            assert b"input_hex" not in raw and b"output_hex" not in raw, f"raw fixture hex leaked in {rel}"
            payloads[rel] = raw
    manifest = {
        "schema": "pqgc01b-neon-complete-overlay/v1",
        "repository": "patrickdugan/zk-rusto-no-bitcoino",
        "starting_commit": START_COMMIT,
        "v44_archive_commit": V44_ARCHIVE_COMMIT,
        "measured_producer_commit": MEASURED_PRODUCER_COMMIT,
        "assessor_tested_commit": ASSESSOR_TESTED_COMMIT,
        "pinned_dependencies": {
            "flock": "d5050a6baaccec3270c0609dd74c9f8d75dd5f24",
            "trace05b": "795666a6ab0912b876aad3ef35b7f9dc187574dc",
            "garbled_snark_verifier": "af374b4a5bb5a805ecaea749c61ff446986e8f10",
            "v44_connected_netlist_sha256": "ff14b66736a474dd32c893af95383d798930bc375ceb0214d4b56fa100041007",
        },
        "excludes": [
            "raw native proof captures",
            "raw fixture input_hex/output_hex",
            "garbling seeds and active labels",
            "emitted .ct ciphertexts",
            "large generated .pqgcpb netlists and Cargo targets",
        ],
        "source_sha256": {k: hashlib.sha256(v).hexdigest() for k, v in sorted(payloads.items())},
    }
    payloads["NEON_COMPLETE_BUNDLE_MANIFEST.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    return payloads, manifest


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    bundle = OUT_DIR / "sources_neon_complete.zip"
    receipt = OUT_DIR / "sources_neon_complete_receipt.json"
    payloads, manifest = collect_payloads()

    if sys.argv[1:] == ["--check"]:
        blob = bundle.read_bytes()
        index = json.loads(receipt.read_text())
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            assert z.testzip() is None and set(z.namelist()) == set(payloads), "bundle member mismatch"
            assert all(z.read(name) == data for name, data in payloads.items()), "bundle content mismatch"
        assert index["sha256"] == hashlib.sha256(blob).hexdigest(), "bundle sha256 mismatch"
        assert index["bytes"] == len(blob) and index["member_count"] == len(payloads), "bundle size/count mismatch"
        assert index["source_sha256"] == manifest["source_sha256"], "manifest sha256 mismatch"
        print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))
        return

    assert len(sys.argv) == 1, "usage: build_neon_bundle.py [--check]"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in sorted(payloads.items()):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    blob = out.getvalue()
    assert len(blob) <= 100 * 1024 * 1024, "bundle exceeds 100 MB Git threshold"
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        assert z.testzip() is None and set(z.namelist()) == set(payloads)
        assert all(z.read(name) == data for name, data in payloads.items())
    bundle.write_bytes(blob)
    index = {
        "schema": "pqgc01b-neon-complete-bundle/v1",
        "starting_commit": START_COMMIT,
        "v44_archive_commit": V44_ARCHIVE_COMMIT,
        "measured_producer_commit": MEASURED_PRODUCER_COMMIT,
        "assessor_tested_commit": ASSESSOR_TESTED_COMMIT,
        "bundle": bundle.relative_to(ROOT).as_posix(),
        "bytes": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "member_count": len(payloads),
        "all_members_rehashed": True,
        "source_sha256": manifest["source_sha256"],
    }
    receipt.write_text(json.dumps(index, indent=2) + "\n")
    print(json.dumps({k: v for k, v in index.items() if k != "source_sha256"}, indent=2))


if __name__ == "__main__":
    main()
