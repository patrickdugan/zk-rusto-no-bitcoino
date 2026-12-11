#!/usr/bin/env python3
import hashlib,json,zipfile
from pathlib import Path
here=Path(__file__).resolve().parent
root=here.parents[2]
manifest=json.loads((here/"bundle.json").read_text())
archive=here/"sources-pqgc02.zip"
assert hashlib.sha256(archive.read_bytes()).hexdigest()==manifest["sha256"]
with zipfile.ZipFile(archive) as z:
    assert len(z.namelist())==len(set(z.namelist()))==len(manifest["members"])
    assert set(z.namelist())==set(manifest["members"])
    assert z.testzip() is None
    for p,h in manifest["members"].items():
        f=(root/p).resolve()
        assert f.is_relative_to(root.resolve()) and f.is_file()
        assert hashlib.sha256(z.read(p)).hexdigest()==h
        assert z.read(p)==f.read_bytes(),p
print(json.dumps({"status":"PASS","members":len(manifest["members"]),"sha256":manifest["sha256"]},indent=2))
