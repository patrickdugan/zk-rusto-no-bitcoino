#!/usr/bin/env python3
"""Create or verify the deterministic Neon gym overlay for the V44 archive."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = '97bab2b49563a3455ca7ad919513113b9af82653'
NAMES = (
    'README.md', 'NEON_GOAL.md', 'BOUNDARIES.md', 'EVIDENCE.md',
    'stages.json', 'evidence.pending.json', 'neon_gym.py', 'evidence.py',
    'test_runner.py', 'test_evidence.py', 'make_bundle.py', 'validation.json',
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def render():
    paths = [HERE / name for name in NAMES]
    paths.extend([ROOT / 'AGENTS.md', ROOT / '.github/workflows/pqgc01b-neon-gym.yml'])
    members = {p.relative_to(ROOT).as_posix(): p.read_bytes() for p in paths}
    manifest = {
        'schema': 'pqgc-neon-bundle/v1',
        'base_archive_commit': BASE,
        'usage': 'Overlay these files on the pinned V44 Git checkout; run neon_gym.py check.',
        'future_verifier_stages': 'PENDING',
        'excluded': ['raw proof captures', 'private fixtures', 'ciphertexts', 'netlists', 'dependency checkouts', 'build caches'],
        'source_sha256': {name: sha(data) for name, data in sorted(members.items())},
    }
    members['NEON_BUNDLE_MANIFEST.json'] = (json.dumps(manifest, indent=2) + '\n').encode()
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(members.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 10, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    blob = stream.getvalue()
    receipt = dict(manifest, bytes=len(blob), members=len(members), sha256=sha(blob))
    return blob, receipt, members


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    blob, receipt, members = render()
    bundle = HERE / 'neon-gym.zip'
    record = HERE / 'bundle.json'
    if args.check:
        assert bundle.read_bytes() == blob, 'Bundle differs from deterministic source rendering'
        assert json.loads(record.read_text()) == receipt, 'Bundle receipt differs'
        with zipfile.ZipFile(bundle) as archive:
            assert archive.testzip() is None
            assert len(archive.namelist()) == len(set(archive.namelist())) == len(members)
            assert set(archive.namelist()) == set(members)
            for name, data in members.items():
                assert archive.read(name) == data, name
        action = 'BUNDLE_VERIFIED'
    else:
        bundle.write_bytes(blob)
        record.write_text(json.dumps(receipt, indent=2) + '\n')
        action = 'BUNDLE_CREATED'
    print(json.dumps({'status': action, 'bytes': receipt['bytes'], 'members': receipt['members'], 'sha256': receipt['sha256']}))


if __name__ == '__main__':
    main()
