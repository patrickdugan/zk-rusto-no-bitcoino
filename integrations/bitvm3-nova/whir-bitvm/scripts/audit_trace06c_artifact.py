#!/usr/bin/env python3
"""Independent arithmetic/data audit of the original TRACE06C hosted artifact."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

ORIGINAL = "7a9e7b43719488b3751b0ecf99ddbe0e0a5f66ae817dd22dff4a0264f02f7f87"
MANIFEST = "3f372beee60fdb818b87457c88af4feda98e0b5447f7e1c0cd5d85f978a9dc98"


def digest(b):
    return hashlib.sha256(b).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def audit(manifest, reg, replay, get_file):
    require(manifest["schema"] == "whir-trace06b/terminal-manifest/v1", "manifest schema")
    require(reg["schema"] == "whir-trace06c/full-witness-regtest/v1", "regtest schema")
    require(replay["schema"] == "whir-trace06c/recovered-input-evaluation/v1", "replay schema")
    by_case = {r["case_id"]: r for r in manifest["windows"]}
    require(len(by_case) == len(manifest["windows"]) == 8, "manifest count")
    expected = {(name, w) for name in by_case for w in (64, 80)}
    by_replay = {(r["case_id"], r["piece_bytes"]): r for r in replay["rows"]}
    require(set(by_replay) == expected and len(replay["rows"]) == 16, "replay coverage")
    checked = set()
    for r in reg["publications"]:
        name, w = k = (r["case_id"], r["piece_bytes"])
        require(k in expected and k not in checked, "publication coverage")
        checked.add(k)
        data = get_file(f"recovered/{name}-{w}.bin")
        m, p = by_case[name], by_replay[k]
        require(len(data) == 21956 == r["published_bytes"] == p["input_bytes"], "whole input length")
        require(digest(data) == m["operator_witness_sha256"] == r["recovered_sha256"] == p["input_sha256"], "whole input digest")
        require(r["piece_count"] == (len(data) + w - 1) // w, "piece count")
        require(r["final_piece_bytes"] == len(data) - w * (r["piece_count"] - 1), "final piece")
        require(p["exact_reference_bytes"] is True and p["verdict_valid"] == m["reference_verdict_valid"], "independent verdict")
        require(p["execute_nonfree"] == m["execute_nonfree"], "circuit count")
        require(r["award"] == "publication_duty_satisfied_only", "award scope")
        require(r["delivery_vbytes"] == (r["delivery_weight"] + 3) // 4, "vbyte arithmetic")
        require(sum(t["vsize_vbytes"] for t in r["transactions"]) == r["total_vbytes"], "total vbytes")
    require(checked == expected, "all publications")
    require(sum(p["verdict_valid"] for p in by_replay.values()) == 8, "balanced verdicts")
    require(len(reg["withholding_cases"]) == 2 and {x["reference_valid"] for x in reg["withholding_cases"]} == {True, False}, "withholding worlds")
    require(all(x["award"] == "withholding_duty_only" for x in reg["withholding_cases"]), "timeout scope")
    require(reg["above_policy_control"]["reject_reason"] == "bad-witness-nonstandard", "81-byte relay control")
    require(len(reg["hostile_rejections"]) == 158, "hostile checks")
    require(not any(reg[k] for k in ("general_full_witness_delivery_qualified", "label_acquisition_qualified", "trustless_funded_verdict_binding", "statistical_garbling_qualified", "production_ready")), "unsupported promotion")
    return {"publications": len(checked), "replayed_verdicts": len(by_replay), "hostile_rejections": len(reg["hostile_rejections"]), "withholding_cases": len(reg["withholding_cases"])}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("artifact", type=Path)
    p.add_argument("manifest", type=Path)
    p.add_argument("--verify-original", action="store_true")
    a = p.parse_args()
    if a.verify_original:
        require(digest(a.artifact.read_bytes()) == ORIGINAL, "ZIP SHA-256")
    raw = a.manifest.read_bytes()
    require(digest(raw) == MANIFEST, "manifest SHA-256")
    manifest = json.loads(raw)
    with ZipFile(a.artifact) as z:
        reg, replay = [json.loads(z.read(name)) for name in ("regtest.json", "replay.json")]
        report = audit(manifest, reg, replay, z.read)
        for edit in (lambda x: x["publications"][0].__setitem__("recovered_sha256", "00" * 32), lambda x: x["publications"].append(x["publications"][0]), lambda x: x.__setitem__("label_acquisition_qualified", True)):
            changed = copy.deepcopy(reg)
            edit(changed)
            try:
                audit(manifest, changed, replay, z.read)
            except ValueError:
                continue
            raise AssertionError("malformed receipt accepted")
        def corrupt(name):
            b = z.read(name)
            return bytes([b[0] ^ 1]) + b[1:]
        try:
            audit(manifest, reg, replay, corrupt)
        except ValueError:
            pass
        else:
            raise AssertionError("corrupted recovered input accepted")
    report["negative_canaries"] = 4
    report["scope"] = "independent digest and ledger audit, not Bitcoin consensus replay"
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
