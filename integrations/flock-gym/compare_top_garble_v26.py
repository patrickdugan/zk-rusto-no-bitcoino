#!/usr/bin/env python3
"""Strict matched top-stage garbling audit; macro expansion is charged in full."""
import hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
NAMES=("honest","representative_pair","secondary_pair","cap","dynamic_cap_bit","path_bit_only")
PINS=("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
FLAGS=("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready")
def sha(raw):return hashlib.sha256(raw).hexdigest()
def main():
    assert len(sys.argv)==3
    root,nets=map(Path,sys.argv[1:])
    spec=json.loads((HERE/"top_share_v26_receipt.json").read_text())
    assert spec==json.loads((nets/"construction.json").read_text())
    s=spec["rows"][0]
    assert (s["profile"],s["level"],s["d"],s["q"],s["K"])==("slim",0,11,119,64)
    fixtures=json.loads((nets/"fixtures.json").read_text())
    assert fixtures["schema"]=="pqgc01b-top-share-fixtures/v26"
    cases=fixtures["cases"];assert len(cases)==12
    hashes=set();reports={};all_rows={}
    for arm in ("baseline","shared"):
        a=s[arm];d=root/arm
        assert (d/"run.exit").read_text().strip()=="0"
        r=json.loads((d/f"{arm}.json").read_text())
        log=[json.loads(l[len("PQGC_TOP_GARBLE_SUMMARY "):]) for l in (d/"run.log").read_text().splitlines() if l.startswith("PQGC_TOP_GARBLE_SUMMARY ")]
        assert log==[r] and r["schema"]=="pqgc01b-top-sharing-garbling/v26" and r["arm"]==arm
        assert (r["gsv_rev"],r["trace05b_rev"])==PINS and r["gate_hasher"]=="AES-CCR" and r["label_bytes"]==16
        assert (r["q"],r["cap_depth"],r["input_bits"],r["output_bits"])==(119,6,92544,1)
        assert r["shared"] is (arm=="shared") and r["parent_hashes"]==a["hashes"]
        assert r["gates"]==a["total_gates"] and r["nonfree_gates"]==a["and_gates"]
        assert r["ciphertext_bytes"]==16*a["and_gates"]
        assert r["netlist_sha256"]==sha((nets/f"{arm}.pqgcts").read_bytes())
        assert r["parent_sha256"]==sha((nets/"parent.pqgcsh").read_bytes())
        assert r["fixture_sha256"]==sha((nets/"fixtures.json").read_bytes())
        assert r["trials"]==len(r["rows"])==12 and r["parser_negative_cases"]==6 and r["peak_process_rss_bytes"]>0
        assert all(r[k] is False for k in FLAGS)
        for i,(t,c) in enumerate(zip(r["rows"],cases,strict=True)):
            expected=i%6 in (0,5) or (i%6==4 and i//6==1)
            assert t["trial"]==i and t["mutation"]==c["name"]==NAMES[i%6]
            assert type(c["accept"]) is int and c["accept"]==int(expected) and t["accept"] is expected
            data=bytes.fromhex(c["input_hex"]);assert len(data)*8==92544
            assert t["input_sha256"]==sha(data) and t["expected_output_sha256"]==sha(bytes([int(expected)]))
            assert t["ciphertext_records"]==r["nonfree_gates"] and t["ciphertext_bytes"]==r["ciphertext_bytes"]
            assert t["authenticated_input_wires"]==92544 and t["authenticated_output_wires"]==1
            assert t["original_path_parity_checks"]==4 and t["cached_path_auth_ns"]>0
            assert t["cross_session_input_rejected"] is (i>0)
            assert t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
            assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
            for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root"):
                assert re.fullmatch(r"[0-9a-f]{64}",t[k])
            assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
        assert sum(t["accept"] for t in r["rows"])==r["accepts"]==5 and r["rejects"]==7
        for k in ("garble_ns","evaluate_ns","trace_evaluate_ns","cached_path_auth_ns"):
            times=sorted(t[k] for t in r["rows"]);assert times[0]>0 and r["median_"+k]==(times[5]+times[6])//2
        reports[arm]={k:r[k] for k in ("parent_hashes","gates","nonfree_gates","ciphertext_bytes","median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns","median_cached_path_auth_ns","peak_process_rss_bytes")}
        all_rows[arm]=r["rows"]
    assert len(hashes)==24
    assert all((a["input_sha256"],a["expected_output_sha256"])==(b["input_sha256"],b["expected_output_sha256"]) for a,b in zip(all_rows["baseline"],all_rows["shared"],strict=True))
    saving=reports["baseline"]["ciphertext_bytes"]-reports["shared"]["ciphertext_bytes"]
    assert saving==s["ciphertext_savings_bytes_16"]==7645040
    print(json.dumps({"schema":"pqgc01b-top-sharing-garbling-comparison/v26","trials":24,"matched_cases":12,"accepts":10,"rejects":14,"authenticated_input_paths":24*92544,"original_path_parity_checks":96,"file_log_parity":True,"ciphertext_savings_bytes":saving,"arms":reports,"scope":"Measured final parent/cap stage only. Sampled words and ordered pairs require enclosing transcript/path binding. Shared predicate is stronger than independent digest equalities; no full-verifier or security qualification."},indent=2))
if __name__=="__main__":main()
