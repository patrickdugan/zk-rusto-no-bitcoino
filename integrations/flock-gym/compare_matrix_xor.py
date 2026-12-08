#!/usr/bin/env python3
"""Fail-closed audit of the compact fixed-support XOR schedule and six native arms."""
import hashlib
import json
import mmap
import struct
import sys
from pathlib import Path

WIDTHS=(4,8,12)
ARMS={(w,d) for w in WIDTHS for d in (False,True)}
MAX_BYTES=512*1024*1024
def read_program(path):
    assert 72<=path.stat().st_size<=MAX_BYTES
    with path.open("rb") as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as buf:
        assert buf[:8]==b"PQGCXOR1"
        n,w,neighbor,ng,nr,no,na,nb=struct.unpack_from("<8Q",buf,8)
        assert n==na==nb==16384 and w in WIDTHS and neighbor in (0,1)
        assert no==11083+11075 and nr<=60_000_000 and ng<=n*((1<<w)-1)
        gate_at=72
        ref_at=gate_at+8*ng
        off_at=ref_at+4*nr
        delta_at=off_at+8*(no+1)
        id_at=delta_at+no
        assert len(buf)==id_at+4*(na+nb)
        view=memoryview(buf)
        try:
            for i,(a,b) in enumerate(struct.iter_unpack("<II",view[gate_at:ref_at])):
                assert a<n+i and b<n+i and a!=b
            for (r,) in struct.iter_unpack("<I",view[ref_at:off_at]):
                assert r<n+ng
            offsets=[v[0] for v in struct.iter_unpack("<Q",view[off_at:delta_at])]
            assert offsets[0]==0 and offsets[-1]==nr
            assert all(a<=b for a,b in zip(offsets,offsets[1:]))
            deltas=buf[delta_at:id_at]
            count=chain=maxchain=output_xors=0
            for i,d in enumerate(deltas):
                assert d in (0,1)
                terms=offsets[i+1]-offsets[i]
                if d:
                    assert neighbor and i>0
                    chain+=1;count+=1
                    assert chain<=16
                    output_xors+=terms
                else:
                    chain=0
                    output_xors+=max(0,terms-1)
                maxchain=max(maxchain,chain)
            ids=[v[0] for v in struct.iter_unpack("<I",view[id_at:])]
            a_ids,b_ids=ids[:na],ids[na:]
            assert {i for i in a_ids if i!=0xffffffff}==set(range(11083))
            assert {i for i in b_ids if i!=0xffffffff}==set(range(11083,no))
        finally:
            view.release()
        return {"width":w,"neighbor_delta":bool(neighbor),"input_words":n,
            "shared_subset_word_xors":ng,"ref_count":nr,"verified_symbolic_groups":no,
            "delta_outputs":count,"max_delta_chain":maxchain,"output_word_xors":output_xors,
            "total_word_xors":ng+output_xors,"total_bit_xors":128*(ng+output_xors),
            "serialized_bytes":len(buf)}
def audit(root):
    assert (root/"matrix-xor.exit").read_text().strip()=="0"
    rows=[json.loads(s[len("PQGC_MATRIX_XOR "):]) for s in (root/"matrix-xor.log").read_text().splitlines() if s.startswith("PQGC_MATRIX_XOR ")]
    by={(r["width"],r["neighbor_delta"]):r for r in rows}
    assert len(rows)==len(by)==6 and set(by)==ARMS
    for k,r in by.items():
        width,delta=k
        assert r==json.loads((root/f"xor-{width}-{str(delta).lower()}.json").read_text())
        assert r["schema"]=="pqgc01b-native-matrix-xor/v10"
        assert r["input_words"]==16384 and (r["a_groups"],r["b_groups"])==(11083,11075)
        assert r["verified_symbolic_groups"]==22158 and r["numeric_cases"]==2
        assert r["full_scatter_parity"] is True and r["complete_verifier_garbled"] is False
        assert r["nonfree_gates"]==0 and r["max_delta_chain"]<=16
        assert r["total_word_xors"]==r["shared_subset_word_xors"]+r["output_word_xors"]
        assert r["total_bit_xors"]==128*r["total_word_xors"]
        assert r["group_raw_terms"]-22158==r["baseline_word_xors"]
        assert r["group_raw_terms"]<=r["matrix_nnz"]
        assert r["delta_outputs"]==0 if not delta else r["delta_outputs"]>=0
    common=("matrix_nnz","group_raw_terms","baseline_word_xors","verified_symbolic_groups")
    assert all(all(r[k]==rows[0][k] for k in common) for r in rows)
    best=min(rows,key=lambda r:r["total_word_xors"])
    program=root/"matrix_xor_plan.bin"
    measured=read_program(program)
    assert all(best[k]==v for k,v in measured.items() if k!="serialized_bytes")
    with program.open("rb") as f:
        sha=hashlib.file_digest(f,"sha256").hexdigest()
    baseline=best["baseline_word_xors"]
    return {"schema":"pqgc01b-matrix-xor-comparison/v1",
        "arms":6,"file_log_parity":True,"matrix_nnz":best["matrix_nnz"],
        "baseline_word_xors":baseline,"baseline_bit_xors":128*baseline,
        "best_constructed_plan":best,
        "selected_arithmetic_count":min(baseline,best["total_word_xors"]),
        "constructed_plan_saves_word_xors":baseline-best["total_word_xors"],
        "program":dict(measured,sha256=sha),
        "scope":"Exact static linear map plan on pinned matrices; native parity and serialized shape check; no full matrix product circuit, actual garbling or PQ security claim."}
if __name__=="__main__":
    print(json.dumps(audit(Path(sys.argv[1])),indent=2))
