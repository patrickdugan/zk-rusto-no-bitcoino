"""Rehash a downloaded V44 Actions ZIP and every declared internal file."""
import hashlib
import json
import sys
import zipfile
from pathlib import Path, PurePosixPath

archive, metadata_path, out = map(Path, sys.argv[1:])
metadata = json.loads(metadata_path.read_text())
blob = archive.read_bytes()
digest = hashlib.sha256(blob).hexdigest()
assert metadata['digest'] == 'sha256:' + digest
assert metadata['size_in_bytes'] == len(blob)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None
    files = [n for n in z.namelist() if not n.endswith('/')]
    assert len(files) == len(set(files))
    for name in files:
        path = PurePosixPath(name)
        assert not path.is_absolute() and '..' not in path.parts
        assert not name.endswith(('.ct', '.pqgcpb', '.bristol'))
        assert path.name not in ['lincheck43.json', 'lincheck43-native-controls.json', 'zerocheck42.json', 'trace40.tsv', 'trace41-prefix.tsv', 'matrix44-cases.json', 'matrix44-certification.json']
        assert 'fixtures' not in path.name and not path.name.endswith('.bin')
    assert 'SHA256SUMS' in files
    checked = {}
    for line in z.read('SHA256SUMS').decode().splitlines():
        expected, name = line.split(None, 1)
        name = name.removeprefix('*').removeprefix('./')
        assert name in files and name not in checked
        actual = hashlib.sha256(z.read(name)).hexdigest()
        assert expected == actual, name
        checked[name] = actual
    assert set(files) == set(checked) | {'SHA256SUMS'}
    out.mkdir(parents=True, exist_ok=True)
    for name in files:
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(z.read(name))
print(json.dumps({
    'id': metadata['id'], 'name': metadata['name'],
    'size_in_bytes': len(blob), 'github_reported_zip_digest': metadata['digest'],
    'independent_zip_rehash': True, 'independent_zip_sha256': digest,
    'inner_sha256sums': {'verified': True, 'entries': len(checked), 'all_artifact_files_covered': True},
    'ciphertext_and_raw_capture_absent': True,
}, indent=2))
