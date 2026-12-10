#!/usr/bin/env python3
"""Reconstruct the archived successful V9 native file/log ledger for replay."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path
here=Path(__file__).resolve().parent
receipt=json.loads((here/"native_v9_receipt.json").read_text())
assert receipt["conclusion"]==receipt["file_log_audit"]=="success"
rows=receipt["rows"]
assert len(rows)==12
with tempfile.TemporaryDirectory() as directory:
    d=Path(directory)
    (d/"hash-profile.exit").write_text(str(receipt["native_exit"]))
    lines=[]
    for row in rows:
        name="-".join(row[k] for k in ("profile","transcript","arithmetic"))+".json"
        assert not (d/name).exists()
        (d/name).write_text(json.dumps(row))
        lines.append("PQGC_PROFILE "+json.dumps(row))
    (d/"hash-profile.log").write_text("\n".join(lines)+"\n")
    p=subprocess.run([sys.executable,str(here/"compare_novel.py"),directory],check=True,capture_output=True,text=True)
    result=json.loads(p.stdout)
    assert result["matched_proof_arms"]==12
    print(json.dumps({"source":"archived exact-head native logs reconstructed in temporary directory","result":result},indent=2))
