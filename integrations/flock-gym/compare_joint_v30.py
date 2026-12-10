#!/usr/bin/env python3
"""Strict matched actual garbling audit for expanded V30 joint prefix batches."""
import hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
def read(p):return json.loads(p.read_text())
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def main():
    assert len(sys.argv)==3
    root,nets=map(Path,sys.argv[1:])
    spec=read(HERE/"prefix_block_v29_receipt.json")
    assert spec==read(nets/"construction.json")
    assert [x["mode"] for x in spec["rows"]]==["baseline","shared","anf"]
    expanded=read(nets/"expanded.json")
    assert expanded["schema"]=="pqgc01b-prefix-expanded/v29"
    assert len(expanded["rows"])==3
    prior=read(HERE/"native_v28_native_receipt.json")
    assert prior["head"]=="abf6b109225a0f7b4c8bb32158e34fc68de655f0"
    assert prior["conclusion"]==prior["file_log_audit"]=="success"
    p=next(x for x in prior["comparison"]["rows"] if (x["profile"],x["transcript"],x["arithmetic"])==("slim","chain","rank256"))
    assert p["conditional_restricted_query_candidate_bytes"]==1090630320
    joint=read(HERE/"prefix_joint_v30_receipt.json")
    assert joint["new_anf_ands"]==joint["old_anf_ands"]==30241
    assert joint["old_anf_xors"]==2857906 and joint["new_anf_xors"]==1756538
    jc=read(nets/"joint-expanded.json")
    assert jc==read(HERE/"compose_joint_v30_receipt.json")
    assert jc["schema"]=="pqgc01b-prefix-joint-expanded/v30" and jc["output_bit_assertions"]==32768
    assert jc["original_linear_maps_matched"]==128 and jc["shared_coordinate_networks"]==2
    assert jc["gates"]==joint["new_expanded_gates"]==1786779
    assert jc["nonfree_gates"]==30241
    previous=read(HERE/"native_v29_garble_receipt.json")
    assert previous["head"]=="4e19f5caf1b4928e5a9fb05af807a60799572e35"
    assert previous["conclusion"]==previous["file_log_audit"]=="success"
    assert previous["comparison"]["trials"]==48
    oldrows={r["arm"]:r for r in previous["rows"]}
    arms=[(a,e) for a,e in zip(spec["rows"],expanded["rows"],strict=True) if a["mode"] in ("baseline","anf")]
    a={"mode":"joint","inputs":jc["inputs"],"outputs":jc["outputs"],"expanded_gates":jc["gates"],"and_gates":jc["nonfree_gates"],"ciphertext_bytes_16":16*jc["nonfree_gates"]}
    e={k:jc[k] for k in ("mode","inputs","outputs","gates","nonfree_gates","serialized_bytes")}
    arms.append((a,e))
    assert [a["mode"] for a,e in arms]==["baseline","anf","joint"]
    hashes=set();reports={};digests={}
    for a,e in arms:
        arm=a["mode"];d=root/arm;net=nets/f"prefix-{arm}.pqgcpb"
        assert e=={"mode":arm,"inputs":a["inputs"],"outputs":a["outputs"],"gates":a["expanded_gates"],"nonfree_gates":a["and_gates"],"serialized_bytes":24+4*a["outputs"]+12*a["expanded_gates"]}
        assert net.stat().st_size==e["serialized_bytes"]
        assert (d/"run.exit").read_text().strip()=="0"
        r=read(d/f"{arm}.json")
        log=[json.loads(x[len("PQGC_JOINT_GARBLE_SUMMARY "):]) for x in (d/"run.log").read_text().splitlines() if x.startswith("PQGC_JOINT_GARBLE_SUMMARY ")]
        assert log==[r] and r["schema"]=="pqgc01b-prefix-garbling/v30" and r["arm"]==arm
        assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["gate_hasher"]=="AES-CCR" and r["label_bytes"]==16
        assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"])==(1064,2048,e["gates"],e["nonfree_gates"])
        assert r["netlist_sha256"]==sha(net) and r["ciphertext_bytes"]==a["ciphertext_bytes_16"]==16*r["nonfree_gates"]
        if arm in oldrows:
            assert r["netlist_sha256"]==oldrows[arm]["netlist_sha256"]
        assert r["trials"]==len(r["rows"])==16 and r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
        assert all(r[k] is False for k in FLAGS)
        for i,t in enumerate(r["rows"]):
            assert t["trial"]==i and t["ciphertext_records"]==r["nonfree_gates"] and t["ciphertext_bytes"]==r["ciphertext_bytes"]
            assert t["authenticated_input_wires"]==1064 and t["authenticated_output_wires"]==2048
            assert t["original_path_parity_checks"]==4 and t["cached_path_auth_ns"]>0
            assert t["cross_session_input_rejected"] is (i>0)
            assert t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
            assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
            for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_sha256","expected_output_sha256"):
                assert re.fullmatch(r"[0-9a-f]{64}",t[k])
            assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
        for k in ("garble_ns","evaluate_ns","trace_evaluate_ns","cached_path_auth_ns"):
            times=sorted(t[k] for t in r["rows"]);assert times[0]>0 and r["median_"+k]==(times[7]+times[8])//2
        digests[arm]=[(t["input_sha256"],t["expected_output_sha256"]) for t in r["rows"]]
        reports[arm]={k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns","median_cached_path_auth_ns","peak_process_rss_bytes")}
    assert len(hashes)==48 and digests["baseline"]==digests["anf"]==digests["joint"]
    assert digests["baseline"]==[(t["input_sha256"],t["expected_output_sha256"]) for t in oldrows["baseline"]["rows"]]
    print(json.dumps({"schema":"pqgc01b-prefix-joint-garbling-comparison/v30","trials":48,"matched_fixtures":16,
        "authenticated_input_paths":48*1064,"authenticated_output_bits":48*2048,"file_log_parity":True,
        "arms":reports,"same_ciphertext_budget":reports["anf"]["ciphertext_bytes"]==reports["joint"]["ciphertext_bytes"],"exact_v29_reference_digests":True,"scope":"Measured eight-slot prefix interval only. Full workload linear synthesis and full verifier security remain outstanding."},indent=2))
if __name__=="__main__":main()
