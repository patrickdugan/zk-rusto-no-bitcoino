#!/usr/bin/env python3
"""Check the consistency of bounded, hash-bound Neon completion evidence."""
import argparse
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

BASE = "97bab2b49563a3455ca7ad919513113b9af82653"
BASE_CIRCUIT = "ff14b66736a474dd32c893af95383d798930bc375ceb0214d4b56fa100041007"
STAGES = ("ring_switch", "merged_assist", "full_composition", "measurement")
CHANNELS = ("native", "independent", "physical", "garbled")
MAX_JSON = 4 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
FULL_PARSER = {"truncated", "trailing_bytes", "wrong_shape", "wrong_public_policy"}
FULL_INHERITED = ("transcript", "zerocheck", "matrix", "ring_switch", "merged", "assist")
FULL_NEW = ("public_binding", "inner_sum", "merkle", "parser")
REJECT_PREDICATE = {"claim_mismatch": "ring_switch", "merged_endpoint": "merged",
    "multipoint_endpoint": "assist", "frobenius_endpoint": "assist", "public_binding": "public_binding",
    "matrix_endpoint": "matrix", "zerocheck_endpoint": "zerocheck", "lincheck_endpoint": "matrix",
    "ring_switch_endpoint": "ring_switch", "assist_endpoint": "assist", "inner_sum": "inner_sum",
    "merkle_path": "merkle", "transcript_binding": "transcript"}


def need(value, message):
    if not value:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result


def read_json(path, cap=MAX_JSON):
    with path.open("rb") as stream:
        raw = stream.read(cap + 1)
    need(len(raw) <= cap, "JSON byte cap: " + path.name)
    value = json.loads(raw, object_pairs_hook=unique,
                       parse_constant=lambda x: (_ for _ in ()).throw(ValueError("non-finite JSON")))
    need(isinstance(value, dict), "JSON root must be an object")
    return value


def digest(value, width=64):
    need(isinstance(value, str) and re.fullmatch("[0-9a-f]{%d}" % width, value), "digest encoding")
    return value


def integer(value, minimum=0):
    need(type(value) is int and minimum <= value < 2**63, "bounded integer")
    return value


def flag(value):
    need(type(value) is bool, "boolean required")
    return value


def manifest_files(root, files):
    need(isinstance(files, dict) and len(files) <= 256, "file manifest bound")
    checked, total = {}, 0
    for name, expected in files.items():
        digest(expected)
        need(isinstance(name, str) and 0 < len(name) <= 240 and ":" not in name and "\\" not in name, "file path encoding")
        rel = PurePosixPath(name)
        need(not rel.is_absolute() and ".." not in rel.parts and rel.as_posix() == name, "file path traversal")
        path = (root / name).resolve()
        need(path.is_relative_to(root) and path.is_file(), "evidence file outside root or missing: " + name)
        with path.open("rb") as stream:
            raw = stream.read(MAX_JSON + 1)
        total += len(raw)
        need(len(raw) <= MAX_JSON and total <= MAX_TOTAL, "evidence file byte cap")
        need(hashlib.sha256(raw).hexdigest() == expected, "evidence file hash: " + name)
        checked[name] = path
    return checked


def referenced(files, name):
    need(isinstance(name, str) and name in files, "unmanifested evidence reference")
    return read_json(files[name])


def ci_report(files, path, commit):
    ci = referenced(files, path)
    need(ci.get("schema") == "pqgc01b-neon-ci/v1", "CI schema")
    run, metadata, bundle = (referenced(files, ci[k]) for k in ("run_metadata", "commit_metadata", "source_bundle_manifest"))
    need(run.get("head_sha") == commit and run.get("status") == "completed" and run.get("conclusion") == "success", "CI commit/status")
    run_id = integer(run.get("id"), 1)
    need(run.get("html_url") == f"https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/{run_id}", "CI repository URL")
    need(metadata.get("sha") == commit and isinstance(metadata.get("tree"), dict), "commit metadata")
    digest(metadata["tree"].get("sha"), 40)
    need(bundle.get("code_commit") == commit and isinstance(bundle.get("sources"), dict) and bundle["sources"], "source manifest commit/files")
    for name, sha in bundle["sources"].items():
        need(name in files, "source file missing from evidence")
        need(hashlib.sha256(files[name].read_bytes()).hexdigest() == digest(sha), "compiled source hash")
    return run_id


def predicate_partition(spec):
    required = spec["required_predicates"]
    need(isinstance(required, list) and all(isinstance(x, str) for x in required)
         and len(required) == len(set(required)), "required predicate encoding")
    inherited = spec.get("inherited_predicates", [])
    need(isinstance(inherited, list) and all(isinstance(x, str) for x in inherited)
         and len(inherited) == len(set(inherited)), "inherited predicate encoding")
    inherited_set = set(inherited)
    need(inherited_set <= set(required), "inherited predicate partition")
    if "new_predicates" in spec:
        new_spec = spec["new_predicates"]
        need(isinstance(new_spec, list) and all(isinstance(x, str) for x in new_spec)
             and len(new_spec) == len(set(new_spec)), "new predicate encoding")
        new_set = set(new_spec)
        need(new_set.isdisjoint(inherited_set) and (inherited_set | new_set) == set(required),
             "new predicate partition")
    else:
        new_spec = [x for x in required if x not in inherited_set]
        new_set = set(new_spec)
    if spec.get("id") == "full_composition":
        need(inherited_set == set(FULL_INHERITED) and new_set == set(FULL_NEW),
             "full_composition predicate partition")
    return inherited, new_spec


def check_case_predicates(row, bits, inherited_predicates, new_keys):
    category = row.get("category"); need(isinstance(category, str), "case category")
    values = row.get("predicate_values")
    need(isinstance(values, dict) and set(values) == set(bits), "case predicate coverage")
    checked = {k: flag(v) for k, v in values.items()}
    prior, accepted, transcript = (flag(row.get(k)) for k in ("prior_acceptance", "acceptance", "transcript_acceptance"))
    if inherited_predicates:
        need(prior == all(checked[k] for k in inherited_predicates), "prior acceptance mismatch with inherited predicates")
    if "transcript" in checked:
        need(transcript == checked["transcript"], "transcript predicate mismatch")
    new_flags = [checked[k] for k in new_keys]
    need(accepted == (prior and all(new_flags)), "false full conjunction")
    flag(row.get("repaired"))
    if category == "honest":
        need(accepted and transcript, "honest proof rejected")
    else:
        need(not accepted, "hostile fixture accepted")
    if category == "inherited_reject":
        need(not prior and all(new_flags), "inherited predicate bypass")
    if category in REJECT_PREDICATE:
        need(checked.get(REJECT_PREDICATE[category]) is False, "rejection misses required predicate")
    if category == "invalid_grinding":
        need(not transcript, "invalid grinding accepted")
    return category, prior, accepted, transcript


def common(report, record, spec, parent_bit, parent_netlist):
    need(report.get("schema") == "pqgc01b-neon-channel/v1", "channel schema")
    need(report.get("stage") == record["id"] and report.get("code_commit") == record["code_commit"], "channel stage/commit")
    need(report.get("parent_commit") == record["parent_commit"], "channel parent commit")
    need(report.get("parent_acceptance_bit") == parent_bit and report.get("parent_acceptance_consumed") is True, "parent acceptance binding")
    need(report.get("parent_expanded_netlist_sha256") == parent_netlist, "parent circuit binding")
    need(report.get("new_external_advice_bits") == 0 and type(report["new_external_advice_bits"]) is int, "new external advice")
    obligations = report.get("obligations")
    need(isinstance(obligations, list) and all(isinstance(x, str) for x in obligations), "obligation encoding")
    need(len(obligations) == len(set(obligations)) and set(spec["obligations"]) <= set(obligations), "missing obligation")
    inherited_predicates, _ = predicate_partition(spec)
    inherited_set = set(inherited_predicates)
    bits, width = report.get("predicate_bits"), integer(report.get("output_bits"), 1)
    need(isinstance(bits, dict) and bits and set(spec["required_predicates"]) <= set(bits), "missing predicate outputs")
    new_keys = [name for name in bits if name not in inherited_set]
    need(bool(new_keys), "missing new predicate outputs")
    for bit in bits.values():
        need(integer(bit) < width, "predicate bit range")
    need(integer(report.get("acceptance_bit")) < width, "acceptance bit range")
    digest(report.get("input_contract_sha256")); digest(report.get("output_contract_sha256"))
    rows = report.get("cases")
    need(isinstance(rows, list) and 4 <= len(rows) <= 256, "case count")
    by_id, categories, inputs, repaired = {}, set(), set(), False
    for row in rows:
        need(isinstance(row, dict), "case record")
        case_id = row.get("id")
        need(isinstance(case_id, str) and re.fullmatch(r"[a-z0-9_]{1,80}", case_id) and case_id not in by_id, "case ID")
        category, prior, accepted, transcript = check_case_predicates(row, bits, inherited_predicates, new_keys)
        digest(row.get("input_sha256")); digest(row.get("output_sha256"))
        need(row["input_sha256"] not in inputs, "aliased case input"); inputs.add(row["input_sha256"])
        repaired |= row["repaired"] and prior and transcript and not accepted
        by_id[case_id] = row; categories.add(category)
    need({"honest", "inherited_reject", *spec["required_rejections"]} <= categories, "missing rejection category")
    need(repaired, "missing transcript-valid repaired rejection")
    return by_id


def resources(record, rows, gates, ands, minimum=4):
    need(record.get("mode") == "actual", "actual garbling required")
    trials = record.get("trials")
    need(isinstance(trials, list) and minimum <= len(trials) <= 512, "actual trial count")
    sessions, ciphertexts, seen = set(), set(), set()
    for trial in trials:
        need(isinstance(trial, dict), "trial record")
        case_id = trial.get("case_id"); need(case_id in rows, "trial case missing")
        case = rows[case_id]
        flag(trial.get("acceptance"))
        for key in ("input_sha256", "output_sha256", "acceptance"):
            need(trial.get(key) == case[key], "trial/semantic case alias")
        need(integer(trial.get("emitted_ands")) == ands and integer(trial.get("ciphertext_bytes")) == 16 * ands, "ciphertext count")
        need(integer(trial.get("scheduled_gates")) == gates, "scheduled gate count")
        need(trial.get("single_session") is True and trial.get("shared_global_gate_index") is True, "session continuity")
        need(integer(trial.get("live_slots_end")) == 0, "unreleased label slots")
        for key in ("garble_ns", "evaluate_ns", "trace_evaluate_ns", "peak_rss_bytes", "peak_live_slots"):
            integer(trial.get(key), 1)
        for key in ("authenticated_inputs", "authenticated_outputs", "trace_label_parity"):
            need(trial.get(key) is True, "missing authentication/trace check")
        sid, ct = digest(trial.get("session_id_sha256")), digest(trial.get("ciphertext_sha256"))
        need(sid not in sessions and ct not in ciphertexts, "reused session/ciphertext")
        sessions.add(sid); ciphertexts.add(ct); seen.add(case_id)
    return seen


def channel_stage(files, record, spec, parent_bit, parent_contract, parent_netlist):
    need(set(record["reports"]) == set(CHANNELS), "four evidence channels required")
    reports, joined = {}, None
    for name in CHANNELS:
        report = referenced(files, record["reports"][name])
        need(report.get("channel") == name, "channel identity")
        rows = common(report, record, spec, parent_bit, parent_netlist)
        if joined is None:
            joined = rows
        need(rows == joined, "native/independent/physical/garbled mismatch")
        if parent_contract is not None:
            need(report["input_contract_sha256"] == parent_contract, "predecessor output contract")
        reports[name] = report
    shape = reports["physical"]
    gates, ands = integer(shape.get("gates"), 1), integer(shape.get("ands"), 1)
    need(ands <= gates, "AND count exceeds gates")
    digest(shape.get("expanded_netlist_sha256"))
    need(integer(shape.get("physical_output_bit_checks")) == len(joined) * shape["output_bits"], "physical output coverage")
    for report in reports.values():
        for key in ("predicate_bits", "output_bits", "acceptance_bit", "input_contract_sha256", "output_contract_sha256"):
            need(report[key] == shape[key], "channel output contract mismatch")
    garbled = reports["garbled"]
    need(integer(garbled.get("gates")) == gates and integer(garbled.get("ands")) == ands, "garbling/physical counts")
    need(garbled.get("expanded_netlist_sha256") == shape["expanded_netlist_sha256"], "garbling circuit digest")
    need(resources(garbled, joined, gates, ands) == set(joined), "unmeasured fixture")
    if record["id"] == "full_composition":
        controls = garbled.get("parser_controls")
        need(isinstance(controls, dict) and FULL_PARSER <= set(controls), "full parser controls missing")
        need(all(value is True for value in controls.values()), "full parser rejection failed")
    return {"bit": shape["acceptance_bit"], "contract": shape["output_contract_sha256"],
            "rows": joined, "gates": gates, "ands": ands, "netlist": shape["expanded_netlist_sha256"]}


def measurement_stage(files, record, spec, parent):
    need(set(record["reports"]) == {"measurement"}, "measurement report required")
    report = referenced(files, record["reports"]["measurement"])
    need(report.get("schema") == "pqgc01b-neon-measurement/v1", "measurement schema")
    need(report.get("code_commit") == record["code_commit"] and report.get("parent_commit") == record["parent_commit"], "measurement commit")
    need(report.get("output_contract_sha256") == parent["contract"] and report.get("acceptance_bit") == parent["bit"], "measurement full output contract")
    need(report.get("expanded_netlist_sha256") == parent["netlist"], "measurement circuit identity")
    need(integer(report.get("gates")) == parent["gates"] and integer(report.get("ands")) == parent["ands"], "measurement counts")
    obligations = report.get("obligations", [])
    need(isinstance(obligations, list) and all(isinstance(x, str) for x in obligations) and set(spec["obligations"]) <= set(obligations), "measurement obligations")
    seen = resources(report, parent["rows"], parent["gates"], parent["ands"], minimum=8)
    need(any(parent["rows"][x]["acceptance"] for x in seen) and any(not parent["rows"][x]["acceptance"] for x in seen), "measurement needs honest and rejecting trials")
    controls = report.get("controls")
    need(isinstance(controls, dict) and set(spec["required_rejections"]) <= set(controls), "cryptographic controls missing")
    need(all(value is True for value in controls.values()), "cryptographic rejection failed")
    need(report.get("seed_replay_exact") is True and report.get("label_material_published") is False, "replay/secret handling")
    return parent


def assess(path, evidence_root):
    root = Path(evidence_root).resolve(); need(root.is_dir(), "evidence root missing")
    value = read_json(Path(path), 256 * 1024)
    need(set(value) == {"schema", "baseline_archive_commit", "code_commit", "baseline", "files", "stages"}, "manifest fields")
    need(value["schema"] == "pqgc01b-neon-evidence/v1" and value["baseline_archive_commit"] == BASE, "manifest schema/baseline")
    if value["code_commit"] is not None:
        digest(value["code_commit"], 40)
    files = manifest_files(root, value["files"])
    records = value["stages"]
    need(isinstance(records, list) and all(isinstance(r, dict) for r in records) and [r.get("id") for r in records] == list(STAGES), "ordered stage coverage")
    contract = read_json(Path(__file__).with_name("stages.json"))
    need(contract.get("schema") == "pqgc01b-neon-stages/v1", "stage contract schema")
    specs = contract["stages"]
    need([s["id"] for s in specs] == list(STAGES), "stage contract order")
    baseline = value["baseline"]
    if baseline is not None:
        b = referenced(files, baseline)
        need(b.get("schema") == "pqgc01b-matrix-comparison/v44" and b.get("passed") is True, "fresh V44 comparison required")
        need(b.get("native_cases") == 21 and b.get("complete_verifier_garbled") is False, "baseline scope")
        connected = [a for a in b.get("arms", []) if a.get("mode") == "matrix-connected"]
        need(len(connected) == 1 and connected[0].get("ciphertext_bytes") == 423459184 and connected[0].get("combined_accept") == [True, False, False, False], "baseline connected result")
    missing, completed, blocked = [], [], baseline is None
    if blocked:
        missing.append("fresh V44 baseline comparison")
    parent, parent_commit = {"bit": 65994, "contract": None, "netlist": BASE_CIRCUIT}, BASE
    for record, spec in zip(records, specs, strict=True):
        need(set(record) == {"id", "status", "code_commit", "parent_commit", "reports", "ci", "reason"}, "stage record fields")
        need(record["status"] in ("pending", "blocked", "ready") and isinstance(record["reason"], str) and len(record["reason"]) <= 2000, "stage state/reason")
        need(isinstance(record["reports"], dict), "stage report references")
        if record["status"] != "ready":
            if record["status"] == "blocked":
                need(bool(record["reason"]), "blocked stage needs reason")
            missing.append(record["id"] + (": " + record["reason"] if record["reason"] else "")); blocked = True
            continue
        need(not blocked, "ready stage precedes unresolved prerequisite")
        digest(record["code_commit"], 40)
        need(record["parent_commit"] == parent_commit, "stage parent commit")
        run_id = ci_report(files, record["ci"], record["code_commit"])
        parent = (measurement_stage(files, record, spec, parent) if record["id"] == "measurement"
                  else channel_stage(files, record, spec, parent["bit"], parent["contract"], parent["netlist"]))
        parent_commit = record["code_commit"]
        completed.append({"id": record["id"], "code_commit": parent_commit, "ci_run_id": run_id})
    if len(completed) == len(STAGES):
        need(value["code_commit"] == parent_commit, "final code commit mismatch")
    status = "EVIDENCE_COMPLETE" if not missing else ("BLOCKED" if completed or any(r["status"] == "blocked" for r in records) else "PARTIAL")
    return {"schema": "pqgc01b-neon-assessment/v1", "status": status, "completed_stages": completed,
            "missing": missing, "manifest_files_checked": len(files), "execution_authenticated": False,
            "security_qualified": False, "scope": "Offline consistency audit. Reexecute the pinned harnesses and obtain commit/CI metadata through the official service before asserting verified completion."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--evidence-root", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(assess(args.evidence, args.evidence_root), indent=2))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        parser.exit(2, f"evidence rejected: {exc}\n")
