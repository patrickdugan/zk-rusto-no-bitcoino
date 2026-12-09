#!/usr/bin/env python3
"""Audit exact V41 transcript receipt and native bound replay."""
import hashlib,json,re,sys
from collections import Counter
from pathlib import Path
HERE=Path(__file__).resolve().parent
LOCAL=json.loads((HERE/"full_transcript_v41_receipt.json").read_text())
C=LOCAL["circuit"]
def read(p):return json.loads(p.read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def file_sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def registration():
    assert file_sha(HERE/"public_config_v41.json")==LOCAL["publicConfigSha256"]
    hist=Counter()
    parts=[read(HERE/"inner_transcript_v39_receipt.json")["circuit"]["shapeHistogram"],read(HERE/"merged_transcript_v40_receipt.json")["circuit"]["newShapeHistogram"],C["newShapeHistogram"]]
    for part in parts:
        for r in part:
            s=r["shape"];hist[(s["counter"],s["len"],s["flags"])]+=r["rows"]
    archived=[r for r in read(HERE/"native_v23_hash_receipt.json")["rows"] if r["profile"]=="slim" and r["transcript"]=="chain"]
    assert len(archived)==3
    for row in archived:
        assert hist==Counter({(s["counter"],s["len"],s["flags"]):s["count"] for s in row["chain_shapes"]})
        assert row["fs_chain_compressions"]==sum(hist.values())==C["compressions"]==518 and row["pow_calls"]==109
    assert LOCAL["archivedHashCoverage"]["shapeHistogram"]==[{"counter":k[0],"len":k[1],"flags":k[2],"count":v} for k,v in sorted(hist.items())]
    assert C["newCompressions"]==117 and C["newHashAnds"]==1172526
    assert C["gates"]==C["newHashGates"]+C["newPredicateGates"]+C["suffixGates"]
    assert C["ands"]==C["newHashAnds"]+C["newPredicateAnds"]+C["suffixAnds"]
    assert LOCAL["ledger"]["extraBytes"]==16*C["newPredicateAnds"]==1088
    assert LOCAL["ledger"]["prior"]==read(HERE/"merged_transcript_v40_receipt.json")["ledger"]["prospective"]
    assert LOCAL["ledger"]["prior"]+LOCAL["ledger"]["extraBytes"]==LOCAL["ledger"]["prospective"]==1077187136
def garble(d,nets):
    registration()
    assert read(d/"construction.json")==C and (d/"run.exit").read_text().strip()=="0"
    f=read(d/"full-transcript-fixtures.json");assert f["schema"]=="pqgc01b-full-transcript-fixtures/v41" and f["mode"]=="full-transcript"
    rows=f["rows"];assert len(rows)==4
    for i,x in enumerate(rows):
        b=bytes.fromhex(x["input_hex"]);o=bytes.fromhex(x["output_hex"])
        assert x["trial"]==i and x["kind"]==LOCAL["fixtures"][i]["kind"] and x["accept"]==int(i==0)
        assert x["input_sha256"]==LOCAL["fixtures"][i]["input_sha256"] and x["expected_output_sha256"]==LOCAL["fixtures"][i]["expected_output_sha256"]
        assert len(b)==20728 and len(o)==(C["outputs"]+7)//8 and o[-1]>>(C["outputs"]%8)==0 and o[0]&1==x["accept"]
        assert sha(b)==x["input_sha256"] and sha(o)==x["expected_output_sha256"]
        if i:assert sum((a^b).bit_count() for a,b in zip(bytes.fromhex(rows[0]["input_hex"]),b,strict=True))==1
    r=read(d/"full-transcript.json");logs=[json.loads(x[len("PQGC_V41_GARBLE_SUMMARY "):]) for x in (d/"run.log").read_text().splitlines() if x.startswith("PQGC_V41_GARBLE_SUMMARY ")]
    assert logs==[r] and r["schema"]=="pqgc01b-full-transcript-garbling/v41" and r["arm"]=="full-transcript"
    assert (r["gsv_rev"],r["trace05b_rev"])==("af374b4a5bb5a805ecaea749c61ff446986e8f10","795666a6ab0912b876aad3ef35b7f9dc187574dc")
    assert (r["input_bits"],r["output_bits"],r["gates"],r["nonfree_gates"],r["ciphertext_bytes"])==(C["inputs"],C["outputs"],C["gates"],C["ands"],C["conditional_ciphertext_bytes"])
    net=nets/"full-transcript.pqgcpb";assert net.stat().st_size==C["serialized_bytes"] and r["netlist_sha256"]==file_sha(net)==LOCAL["netlist_sha256"]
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
    print(json.dumps({"schema":"pqgc01b-v41-transcript-garble-audit/v1","trials":4,"output_bits_authenticated":4*C["outputs"],"file_log_parity":True,**{k:r[k] for k in ("input_bits","output_bits","gates","nonfree_gates","ciphertext_bytes","netlist_sha256","median_evaluate_ns","peak_process_rss_bytes")}},indent=2))
def native(d,garbled):
    registration()
    r=read(d/"v41-replay.json");g=read(garbled/"comparison.json")
    assert r["schema"]=="pqgc01b-native-connected-replay/v41" and g["schema"]=="pqgc01b-v41-transcript-garble-audit/v1"
    assert (r["nativeTraceRows"],r["nativeOps"],r["nativePowChecks"],r["nativeStateSnapshots"])==(666,657,109,7)
    assert (r["prefixTraceRows"],r["prefixOps"],r["prefixPowChecks"],r["prefixSampledWords"])==(92,90,29,43)
    assert (r["prefixHashRows"],r["suffixHashRows"],r["fullHashRows"],r["archivedNativeProfilesChecked"])==(117,401,518,3)
    assert r["independentPrefixHistogramParity"] is True and r["archivedHashHistogramParity"] is True
    assert (r["actualSourceSites"],r["actualQueryChecks"],r["actualCapBitChecks"],r["statementCapAliasByteChecks"],r["nativeSourceCount"])==(3,220,32768,2048,612)
    assert (r["sharedNativeInputBits"],r["compactExternalBits"],r["derivedBits"],r["actualClaimBitChecks"])==(1241540,1344448,16580,256)
    assert (r["externalIncomingCvBits"],r["derivedPrefixCvBits"],r["derivedPrefixChallengeBits"],r["derivedRhoBits"],r["derivedHandoffBits"],r["pendingJoinBits"])==(0,256,5504,1920,256,256)
    assert (r["transcriptInputBits"],r["transcriptOutputBits"])==(C["inputs"],C["outputs"])
    assert (r["transcriptGateChecks"],r["arithmeticGateChecks"],r["merkleGateChecks"])==(C["gates"],144752989,193069463)
    assert r["transcriptNetlistSha256"]==g["netlist_sha256"]==LOCAL["netlist_sha256"]
    assert r["arithmeticNetlistSha256"]=="61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328"
    assert r["nativeTraceByteChecks"]==30448 and r["nativePhysicalOutputBitChecks"]==r["savedFixtureOutputBitChecks"]==4*C["outputs"]==135444
    for name in ("prefix_trace_sha256","merged_trace_sha256","native_trace_sha256"):assert re.fullmatch(r"[0-9a-f]{64}",r[name])
    kinds=["honest","prefix_nonce","statement_cap","zerocheck_final_a"]
    assert [x["kind"] for x in r["cases"]]==r["savedFixtureKinds"]==kinds
    assert r["cases"][0]["mutation"] is None
    for i,x in enumerate(r["cases"]):
        assert all(x[k]==int(i==0) for k in ("pow","arith","merkle","accept"))
        if i:
            assert x["mutation"]["source"]==["nonce_zc_initial","cap0","zc_final_a"][i-1]
            assert 0<=x["mutation"]["bit"]<8 and x["mutation"]["search_trials"]==x["mutation"]["bit"]+1
        for key in ("input_sha256","transcript_input_sha256","transcript_output_sha256","arithmetic_output_sha256"):assert re.fullmatch(r"[0-9a-f]{64}",x[key])
    lines=(d/"native.log").read_text().splitlines()
    for marker in ("PQGC_V41_NATIVE_DONE 92 90 29 117","PQGC_V40_NATIVE_DONE 574 80 1 1","PQGC_V39_NATIVE_DONE 105 14 3"):assert lines.count(marker)==1
    assert [x for x in lines if x.startswith("PQGC_V38_SITE ")]==["PQGC_V38_SITE 0 119 46 11 64 5","PQGC_V38_SITE 1 60 16 10 32 5","PQGC_V38_SITE 2 41 16 9 32 4"]
    assert (d/"native.exit").read_text().strip()=="0" and g["trials"]==4 and g["nonfree_gates"]==C["ands"]
    neg=read(d/"v41-parser-negatives.json")
    assert neg["schema"]=="pqgc01b-native-replay-parser-negatives/v41" and neg["rejected"]==4 and neg["original_native_trace_unchanged"] is True
    assert neg["source_script_sha256"]==file_sha(HERE/"replay_native_v41.mjs")
    expected=[("constant_iv","constant IV prefix start"),("statement_cap_alias","native source alias cap0"),("public_geometry","registered native prefix geometry"),("prefix_histogram","independent native prefix histogram parity")]
    assert [(x["kind"],x["error"]) for x in neg["cases"]]==expected
    assert all(x["rejected"] is True and x["exit"]==1 for x in neg["cases"])
    print(json.dumps({"schema":"pqgc01b-v41-native-linked-audit/v1","actual_transcript_garblings":4,"native_replay":r,"native_parser_controls":neg,"conditional_candidate_bytes":1077187136,"scope":"Constant-IV/domain through full fixed-shape transcript, shared statement cap and actual native proof through modular V38 replay. Earlier, ring-switch, merged and assist arithmetic equalities remain external."},indent=2))
if __name__=="__main__":
    assert len(sys.argv)==4,"usage: compare_transcript_v41.py garble|native RECEIPT_DIR NETLIST_OR_GARBLE_DIR"
    cmd=sys.argv[1]
    if cmd=="garble":garble(Path(sys.argv[2]),Path(sys.argv[3]))
    else:assert cmd=="native";native(Path(sys.argv[2]),Path(sys.argv[3]))
