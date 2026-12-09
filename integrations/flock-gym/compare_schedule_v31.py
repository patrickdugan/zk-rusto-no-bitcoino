#!/usr/bin/env python3
"""V31 strict full-selected-Slim-batch actual garbling audit."""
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
    prev=read(HERE/"native_v30_garble_receipt.json")
    assert prev["head"]=="0f837b1a8541543c653f1914529cbe5e7499b829"
    assert prev["conclusion"]==prev["file_log_audit"]=="success" and prev["comparison"]["trials"]==48
    schedule=read(HERE/"prefix_batch_v29_receipt.json")
    assert schedule["totals"]["slim"]["conditional_candidate_bytes"]==1084894448
    ledger=[]
    for arm in ("slim-l0","slim-l1","fast-l0","fast-l1"):
        spec=read(HERE/f"schedule_joint_v31_{arm}_receipt.json")
        assert spec==read(nets/f"{arm}-linear.json")
        r=spec["rows"][0]
        assert r["name"]==arm and r["selected"]=="global-assisted"
        assert r["total_ands"]==r["full_ands"]+r["outer_ands"]
        assert r["nonlinear_premium_ands"]==r["new_slot_ands"]-r["previous_slot_ands"]
        assert r["candidates"][1]["total_xors"]*2==r["linear_xors_both_coordinates"]
        assert r["candidates"][1]["total_xors"]<=r["candidates"][0]["total_xors"]
        assert r["total_xors"]==r["full_xors"]+r["outer_xors"]+r["linear_xors_both_coordinates"]
        ledger.append(r)
    assert sum(r["slots"] for r in ledger)==496
    premiums={p:sum(r["nonlinear_premium_ands"] for r in ledger if r["profile"]==p) for p in ("slim","fast")}
    assert premiums=={"slim":608,"fast":1344}
    conditional={p:schedule["totals"][p]["conditional_candidate_bytes"]+16*premiums[p] for p in premiums}
    assert conditional=={"slim":1084904176,"fast":1470566000}
    reports={};hashes=set();input_paths=0;output_bits=0
    for arm in ("slim-l0","slim-l1"):
        a=read(HERE/f"compose_schedule_v31_{arm}_receipt.json")
        assert a==read(nets/f"{arm}-expanded.json")
        spec=next(r for r in ledger if r["name"]==arm)
        assert a["schema"]=="pqgc01b-schedule-expanded/v31" and a["name"]==arm
        assert a["inputs"]==spec["input_bits"] and a["outputs"]==spec["output_bits"]
        assert a["nonfree_gates"]==spec["total_ands"] and a["xor_gates"]==spec["total_xors"]
        assert a["gates"]==a["nonfree_gates"]+a["xor_gates"]
        assert a["serialized_bytes"]==24+4*a["outputs"]+12*a["gates"]
        fixtures=read(nets/f"{arm}-fixtures.json")
        assert fixtures["schema"]=="pqgc01b-schedule-fixtures/v31" and fixtures["name"]==arm
        assert (fixtures["inputs"],fixtures["outputs"])==(a["inputs"],a["outputs"])
        assert len(fixtures["rows"])==16
        d=root/arm;net=nets/f"{arm}.pqgcpb"
        assert net.stat().st_size==a["serialized_bytes"]
        assert (d/"run.exit").read_text().strip()=="0"
        r=read(d/f"{arm}.json")
        log=[json.loads(x[len("PQGC_SCHEDULE_GARBLE_SUMMARY "):]) for x in (d/"run.log").read_text().splitlines() if x.startswith("PQGC_SCHEDULE_GARBLE_SUMMARY ")]
        assert log==[r] and r["schema"]=="pqgc01b-schedule-garbling/v31" and r["arm"]==arm
        assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["gate_hasher"]=="AES-CCR" and r["label_bytes"]==16
        assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"])==(a["inputs"],a["outputs"],a["gates"],a["nonfree_gates"])
        assert r["netlist_sha256"]==sha(net) and r["ciphertext_bytes"]==16*a["nonfree_gates"]
        assert r["trials"]==len(r["rows"])==16 and r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
        assert all(r[k] is False for k in FLAGS)
        for i,(t,f) in enumerate(zip(r["rows"],fixtures["rows"],strict=True)):
            assert t["trial"]==f["trial"]==i
            assert t["input_sha256"]==f["input_sha256"] and t["expected_output_sha256"]==f["expected_output_sha256"]
            assert t["ciphertext_records"]==r["nonfree_gates"] and t["ciphertext_bytes"]==r["ciphertext_bytes"]
            assert t["authenticated_input_wires"]==a["inputs"] and t["authenticated_output_wires"]==a["outputs"]
            assert t["original_path_parity_checks"]==4 and t["cached_path_auth_ns"]>0
            assert t["cross_session_input_rejected"] is (i>0)
            assert t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
            assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
            for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_sha256","expected_output_sha256"):
                assert re.fullmatch(r"[0-9a-f]{64}",t[k])
            assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
            input_paths+=t["authenticated_input_wires"];output_bits+=t["authenticated_output_wires"]
        for k in ("garble_ns","evaluate_ns","trace_evaluate_ns","cached_path_auth_ns"):
            times=sorted(t[k] for t in r["rows"]);assert times[0]>0 and r["median_"+k]==(times[7]+times[8])//2
        reports[arm]={k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns","median_cached_path_auth_ns","peak_process_rss_bytes")}
    assert len(hashes)==32 and input_paths==37120 and output_bits==589824
    print(json.dumps({"schema":"pqgc01b-schedule-garbling-comparison/v31","trials":32,"selected_slots_synthesized":496,"selected_slim_slots_garbled":144,"authenticated_input_paths":input_paths,"authenticated_output_bits":output_bits,"cross_language_fixture_parity":True,"file_log_parity":True,
      "uniform_anf_nonlinear_premiums":premiums,"conditional_candidate_bytes":conditional,"arms":reports,
      "scope":"Actual full selected Slim prefix intervals only; Fast counts are certified linear synthesis. Remaining prefix factors, residual stages, full verifier, and security qualification are outstanding."},indent=2))
if __name__=="__main__":main()
