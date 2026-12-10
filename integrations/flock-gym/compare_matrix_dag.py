#!/usr/bin/env python3
"""Independent bounded parser and exact-head receipt audit for V11."""
import hashlib
import json
import struct
import sys
from pathlib import Path

N=16384
ZERO=0xffffffff
MAX_GATES=150_000
def parse(path):
    assert 40<=path.stat().st_size<=4*1024*1024
    raw=path.read_bytes()
    assert raw[:8]==b"PQGCDAG1"
    n,g,a,b=struct.unpack_from("<4Q",raw,8)
    assert n==a==b==N and g<=MAX_GATES
    assert len(raw)==40+8*g+4*(a+b)
    depths=[0]*n
    off=40
    for i in range(g):
        x,y=struct.unpack_from("<II",raw,off);off+=8
        assert x<n+i and y<n+i and x!=y
        depths.append(1+max(depths[x],depths[y]))
    ids=[x[0] for x in struct.iter_unpack("<I",raw[off:])]
    assert len(ids)==2*N
    assert all(x==ZERO or x<n+g for x in ids)
    depth=max((depths[x] for x in ids if x!=ZERO),default=0)
    return {"word_xors":g,"bit_xors":128*g,"depth":depth,"nonfree_gates":0,
            "serialized_bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def main():
    root=Path(sys.argv[1])
    here=Path(__file__).resolve().parent
    expected=json.loads((here/"matrix_dag_receipt.json").read_text())
    actual=json.loads((root/"dag-construction.json").read_text())
    assert actual==expected
    assert (root/"matrix-dag.exit").read_text().strip()=="0"
    rows=[json.loads(s[len("PQGC_DAG_MATRIX "):]) for s in (root/"matrix-dag.log").read_text().splitlines() if s.startswith("PQGC_DAG_MATRIX ")]
    assert len(rows)==1
    r=rows[0];assert r==json.loads((root/"native-dag.json").read_text())
    assert r["schema"]=="pqgc01b-native-expression-transpose/v11" and r["matrix_width"]==N
    assert r["matrix_nnz"]==44_442_498 and r["forward_symbolic_rows"]==r["transpose_symbolic_columns"]==2*N
    assert r["complete_support_parity"] is True and r["complete_verifier_garbled"] is False
    assert r["numeric_cases"]==8 and r["nonfree_gates"]==0
    f=parse(root/"matrix_forward_dag.bin");p=parse(root/"matrix_transpose_dag.bin")
    for got,ref in [(f,expected["forward"]),(p,expected[expected["selected"]])]:
        assert all(got[k]==v for k,v in ref.items())
    assert f["word_xors"]==r["forward_word_xors"] and f["depth"]==r["forward_depth"]
    assert p["word_xors"]==r["transpose_word_xors"] and p["depth"]==r["transpose_depth"]
    assert p["bit_xors"]==r["transpose_bit_xors"]
    prior=json.loads((here/"native_v10_receipt.json").read_text())
    assert prior["workflow_conclusion"]==prior["audit_conclusion"]=="success"
    old=prior["comparison"]["program"]
    print(json.dumps({"schema":"pqgc01b-expression-transpose-comparison/v1","file_log_parity":True,
        "actual_support_parity":True,"native":r,"forward_program":f,"transpose_program":p,
        "v10_program":old,"xor_reduction_vs_v10":1-p["word_xors"]/old["total_word_xors"],
        "program_reduction_vs_v10":1-p["serialized_bytes"]/old["serialized_bytes"],
        "scope":"Exact fixed linear map equivalence against pinned matrices; no complete matrix contraction or full verifier garbling."},indent=2))
if __name__=="__main__":
    main()
