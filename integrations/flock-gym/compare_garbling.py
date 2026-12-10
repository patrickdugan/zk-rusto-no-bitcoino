#!/usr/bin/env python3
"""Fail-closed comparison of two completed V6 primitive-only receipts."""
import json
import re
import sys
from pathlib import Path

PINS = ("af374b4a5bb5a805ecaea749c61ff446986e8f10", "795666a6ab0912b876aad3ef35b7f9dc187574dc")
ARMS = {"karatsuba": (14924, 2187), "subfield": (24679, 837)}
FALSE_FLAGS = ("complete_verifier_garbled", "malicious_garbling_qualified", "label_acquisition_qualified", "pq_security_qualified", "production_ready")
def audit(path, arm):
    data = json.loads(Path(path).read_text())
    assert data["schema"] == "pqgc01b-bitvm3-primitive-garbling/v1"
    assert data["arm"] == arm
    assert (data["gsv_rev"], data["trace05b_rev"]) == PINS
    assert data["gate_hasher"] == "AES-CCR" and data["label_bytes"] == 16
    gates, nf = ARMS[arm]
    assert (data["gates"], data["nonfree_gates"]) == (gates,nf)
    assert data["ciphertext_bytes"] == nf*16
    assert data["parser_negative_cases"] == 6
    assert data["trials"] == 32 == len(data["rows"])
    assert all(data[x] is False for x in FALSE_FLAGS)
    assert re.fullmatch(r"[0-9a-f]{64}",data["netlist_sha256"])
    assert data["peak_process_rss_bytes"] > 0
    for i,r in enumerate(data["rows"]):
        assert r["trial"] == i
        assert r["ciphertext_records"] == nf and r["ciphertext_bytes"] == nf*16
        assert r["authenticated_input_wires"] == 256 and r["authenticated_output_wires"] == 128
        assert r["cross_session_input_rejected"] is (i>0)
        assert r["seed_replay_and_three_ct_mutations_checked"] is (i==0)
        assert all(r[k] is True for k in ("wrong_bit_rejected","wrong_label_rejected","wrong_index_rejected","wrong_output_commitment_rejected"))
        for key in ("ciphertext_sha256","ciphertext_blake3","ciphertext_merkle_root"):
            assert re.fullmatch(r"[0-9a-f]{64}",r[key])
    for name in ("garble_ns","evaluate_ns","trace_evaluate_ns"):
        values=sorted(r[name] for r in data["rows"])
        assert values[0]>0 and data["median_"+name]==(values[15]+values[16])//2
    assert len({r["ciphertext_sha256"] for r in data["rows"]})==32
    return data
def main():
    assert len(sys.argv)==3
    a,b=audit(sys.argv[1],"karatsuba"),audit(sys.argv[2],"subfield")
    assert a["netlist_sha256"]!=b["netlist_sha256"]
    assert not ({r["ciphertext_sha256"] for r in a["rows"]}&{r["ciphertext_sha256"] for r in b["rows"]})
    print(json.dumps({"schema":"pqgc01b-bitvm3-garbling-comparison/v1",
        "trials":a["trials"]+b["trials"],"authenticated_input_wires":64*256,
        "authenticated_output_wires":64*128,
        "ciphertext_bytes":{"karatsuba":a["ciphertext_bytes"],"subfield":b["ciphertext_bytes"]},
        "ciphertext_reduction":1-b["ciphertext_bytes"]/a["ciphertext_bytes"],
        "median_subfield_over_karatsuba":{k:b[k]/a[k] for k in ("median_garble_ns","median_evaluate_ns","median_trace_evaluate_ns")},
        "peak_process_rss_bytes":{x["arm"]:x["peak_process_rss_bytes"] for x in (a,b)},
        "scope":"Measured primitive only; full verifier and security qualification remain open."},indent=2))
if __name__=="__main__":
    main()
