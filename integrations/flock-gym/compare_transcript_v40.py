#!/usr/bin/env python3
"""Audit exact V40 transcript receipt and native bound replay."""
import hashlib,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
LOCAL=json.loads((HERE/"merged_transcript_v40_receipt.json").read_text())
C=LOCAL["circuit"]
def read(p):return json.loads(p.read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def garble(d,nets):
    assert read(d/"construction.json")==C and (d/"run.exit").read_text().strip()=="0"
    f=read(d/"merged-transcript-fixtures.json");assert f["schema"]=="pqgc01b-merged-transcript-fixtures/v40" and f["mode"]=="merged-transcript"
    rows=f["rows"];assert len(rows)==4
    for i,x in enumerate(rows):
        b=bytes.fromhex(x["input_hex"]);o=bytes.fromhex(x["output_hex"])
        assert x["trial"]==i and x["kind"]==LOCAL["fixtures"][i]["kind"] and x["accept"]==int(i==0)
        assert x["input_sha256"]==LOCAL["fixtures"][i]["input_sha256"] and x["expected_output_sha256"]==LOCAL["fixtures"][i]["expected_output_sha256"]
        assert len(b)==16656 and len(o)==(C["outputs"]+7)//8 and o[-1]>>(C["outputs"]%8)==0 and o[0]&1==x["accept"]
        assert sha(b)==x["input_sha256"] and sha(o)==x["expected_output_sha256"]
        if i:assert sum((a^b).bit_count() for a,b in zip(bytes.fromhex(rows[0]["input_hex"]),b,strict=True))==1
    r=read(d/"merged-transcript.json");logs=[json.loads(x[len("PQGC_V40_GARBLE_SUMMARY "):]) for x in (d/"run.log").read_text().splitlines() if x.startswith("PQGC_V40_GARBLE_SUMMARY ")]
    assert logs==[r] and r["schema"]=="pqgc01b-merged-transcript-garbling/v40" and r["arm"]=="merged-transcript"
    assert (r["gsv_rev"],r["trace05b_rev"])==("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
    assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"],r["ciphertext_bytes"])==(C["inputs"],C["outputs"],C["gates"],C["ands"],C["conditional_ciphertext_bytes"])
    net=nets/"merged-transcript.pqgcpb";assert net.stat().st_size==C["serialized_bytes"] and r["netlist_sha256"]==file_sha(net)==LOCAL["netlist_sha256"]
    assert r["label_bytes"]==16 and r["gate_hasher"]=="AES-CCR" and r["trials"]==len(r["rows"])==4 and r["parser_negative_cases"]==6
    assert all(r[k] is False for k in ("complete_verifier_garbled","malicious_garbling_qualified","label_acquisition_qualified","pq_security_qualified","production_ready"))
    hashes=set()
    for i,(t,f) in enumerate(zip(r["rows"],rows,strict=True)):
        assert t["trial"]==i and t["input_sha256"]==f["input_sha256"] and t["expected_output_sha256"]==f["expected_output_sha256"]
        assert t["ciphertext_records"]==C["ands"] and t["ciphertext_bytes"]==16*C["ands"]
        assert t["authenticated_input_wires"]==C["inputs"] and t["authenticated_output_wires"]==C["outputs"] and t["original_path_parity_checks"]==4
        assert t["cross_session_input_rejected"] is (i>0) and t["seed_replay_and_three_ct_mutations_checked"] is (i==0)
        assert all(t[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
        for k in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root","input_sha256","expected_output_sha256"):assert re.fullmatch(r"[0-9a-f]{64}",t[k])
        assert t["ciphertext_sha256"] not in hashes;hashes.add(t["ciphertext_sha256"])
    for k in ("garble_ns","evaluate_ns","trace_evaluate_ns","cached_path_auth_ns"):
        ts=sorted(t[k] for t in r["rows"]);assert ts[0]>0 and r["median_"+k]==(ts[1]+ts[2])//2
    print(json.dumps({"schema":"pqgc01b-v40-transcript-garble-audit/v1","trials":4,"output_bits_authenticated":4*C["outputs"],"file_log_parity":True,**{k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","netlist_sha256","median_evaluate_ns","peak_process_rss_bytes")}},indent=2))
def native(d,garbled):
    r=read(d/"v40-replay.json");g=read(garbled/"comparison.json")
    assert r["schema"]=="pqgc01b-v40-native-connected-replay/v1" and g["schema"]=="pqgc01b-v40-transcript-garble-audit/v1"
    assert (r["nativeTraceRows"],r["nativeOps"],r["nativePowChecks"],r["nativeStateSnapshots"])==(574,567,80,5)
    assert (r["actualSourceSites"],r["actualQueryChecks"],r["actualCapBitChecks"])==(3,220,32768)
    assert (r["sharedNativeInputBits"],r["compactExternalBits"],r["derivedBits"],r["actualClaimBitChecks"])==(1241540,1311872,16580,256)
    assert (r["derivedRhoBits"],r["derivedHandoffBits"],r["pendingJoinBits"])==(1920,256,256)
    assert (r["transcriptGateChecks"],r["arithmeticGateChecks"],r["merkleGateChecks"])==(C["gates"],144752989,193069463)
    assert r["transcriptNetlistSha256"]==g["netlist_sha256"]==LOCAL["netlist_sha256"]
    assert r["arithmeticNetlistSha256"]=="61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328"
    assert r["nativeTraceByteChecks"]>20000 and re.fullmatch(r"[0-9a-f]{64}",r["native_trace_sha256"])
    assert r["assistSiblingIsolation"] is True
    assert [x["kind"] for x in r["cases"]]==["honest","merged_nonce","assist_message","inner_cap"]
    assert all(r["cases"][0][k]==1 for k in ("pow","arith","merkle","accept"))
    assert all(x["pow"]==x["accept"]==0 for x in r["cases"][1:])
    assert r["cases"][2]["arith"]==r["cases"][2]["merkle"]==1
    lines=(d/"native.log").read_text().splitlines()
    assert lines.count("PQGC_V40_NATIVE_DONE 574 80 1 1")==lines.count("PQGC_V39_NATIVE_DONE 105 14 3")==1
    assert [x for x in lines if x.startswith("PQGC_V38_SITE ")]==["PQGC_V38_SITE 0 119 46 11 64 5","PQGC_V38_SITE 1 60 16 10 32 5","PQGC_V38_SITE 2 41 16 9 32 4"]
    assert (d/"native.exit").read_text().strip()=="0" and g["trials"]==4 and g["nonfree_gates"]==C["ands"]
    assert LOCAL["ledger"]["extraBytes"]==16*LOCAL["ledger"]["newPredicateAnds"]==2304
    assert LOCAL["ledger"]["prior"]+LOCAL["ledger"]["extraBytes"]==LOCAL["ledger"]["prospective"]==1077186048
    print(json.dumps({"schema":"pqgc01b-v40-native-linked-audit/v1","actual_transcript_garblings":4,"native_replay":r,"conditional_candidate_bytes":1077186048,"scope":"Merged, assist and inner transcript linked to actual native proof and modular V38 replay. Incoming merged CV and prior/ring/assist/merged arithmetic acceptance remain external."},indent=2))
if __name__=="__main__":
    cmd=sys.argv[1]
    if cmd=="garble":garble(Path(sys.argv[2]),Path(sys.argv[3]))
    else:assert cmd=="native";native(Path(sys.argv[2]),Path(sys.argv[3]))
