"""Adversarial tests for the evidence join, using explicitly synthetic reports."""
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import evidence as E


def h(value, width=64):
    return (hashlib.sha256(value.encode()).hexdigest() if width == 64
            else hashlib.sha1(value.encode()).hexdigest())


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.specs = E.read_json(Path(E.__file__).with_name("stages.json"))["stages"]
        self.manifest = E.read_json(Path(E.__file__).with_name("evidence.pending.json"))
        self.path = self.root / "evidence.json"

    def tearDown(self):
        self.temp.cleanup()

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(data, indent=2) + "\n").encode()
        path.write_bytes(raw)
        self.manifest["files"][name] = hashlib.sha256(raw).hexdigest()
        return name

    def assess(self):
        self.path.write_text(json.dumps(self.manifest))
        return E.assess(self.path, self.root)

    def mutate(self, name, change):
        data = E.read_json(self.root / name)
        change(data)
        self.write(name, data)

    def complete_fixture(self):
        # These producer assertions exercise schema/joins; they prove no execution.
        self.manifest = E.read_json(Path(E.__file__).with_name("evidence.pending.json"))
        self.manifest["baseline"] = self.write("baseline.json", {
            "schema": "pqgc01b-matrix-comparison/v44", "passed": True,
            "native_cases": 21, "complete_verifier_garbled": False,
            "arms": [{"mode": "matrix-connected", "ciphertext_bytes": 423459184,
                      "combined_accept": [True, False, False, False]}]})
        parent_commit, parent_bit, parent_contract, netlist = E.BASE, 65994, None, E.BASE_CIRCUIT
        full = None
        for index, (record, spec) in enumerate(zip(self.manifest["stages"], self.specs, strict=True)):
            stage, commit = spec["id"], h(spec["id"], 40)
            record.update(status="ready", code_commit=commit, parent_commit=parent_commit)
            source = self.write(stage + "/source.json", {"synthetic_source": stage})
            source_manifest = self.write(stage + "/sources.json", {"code_commit": commit, "sources": {source: self.manifest["files"][source]}})
            run = self.write(stage + "/run.json", {"id": index + 1, "head_sha": commit,
                "status": "completed", "conclusion": "success",
                "html_url": f"https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/{index + 1}"})
            git = self.write(stage + "/commit.json", {"sha": commit, "tree": {"sha": h("tree" + stage, 40)}})
            record["ci"] = self.write(stage + "/ci.json", {"schema": "pqgc01b-neon-ci/v1",
                "run_metadata": run, "commit_metadata": git, "source_bundle_manifest": source_manifest})
            if stage == "measurement":
                report = {"schema": "pqgc01b-neon-measurement/v1", "code_commit": commit,
                    "parent_commit": parent_commit, "output_contract_sha256": parent_contract,
                    "acceptance_bit": parent_bit, "expanded_netlist_sha256": netlist,
                    "gates": full["gates"], "ands": full["ands"], "obligations": spec["obligations"],
                    "mode": "actual", "trials": [], "controls": {x: True for x in spec["required_rejections"]},
                    "seed_replay_exact": True, "label_material_published": False}
                for i in range(8):
                    trial = copy.deepcopy(full["trials"][i % len(full["trials"])])
                    trial.update(session_id_sha256=h(f"measurement session {i}"), ciphertext_sha256=h(f"measurement ct {i}"))
                    report["trials"].append(trial)
                record["reports"] = {"measurement": self.write(stage + "/measurement.json", report)}
            else:
                bits = {name: i + 1 for i, name in enumerate(spec["required_predicates"])}
                rows = []
                for i, category in enumerate(["honest", *spec["required_rejections"]]):
                    flags = {name: True for name in bits}
                    if category not in ("honest", "inherited_reject"):
                        flags[E.REJECT_PREDICATE.get(category, next(iter(flags)))] = False
                    rows.append({"id": category, "category": category,
                        "input_sha256": h(stage + " input " + category), "output_sha256": h(stage + " output " + category),
                        "prior_acceptance": category != "inherited_reject", "acceptance": category == "honest",
                        "transcript_acceptance": category != "invalid_grinding", "predicate_values": flags,
                        "repaired": category not in ("honest", "inherited_reject", "invalid_grinding")})
                common = {"schema": "pqgc01b-neon-channel/v1", "stage": stage, "code_commit": commit,
                    "parent_commit": parent_commit, "parent_acceptance_bit": parent_bit,
                    "parent_expanded_netlist_sha256": netlist, "parent_acceptance_consumed": True,
                    "new_external_advice_bits": 0, "obligations": spec["obligations"],
                    "predicate_bits": bits, "output_bits": 128, "acceptance_bit": 0,
                    "input_contract_sha256": parent_contract or h("first contract"),
                    "output_contract_sha256": h(stage + " contract"), "cases": rows}
                gates, ands, circuit = 1000 * (index + 1), 100 * (index + 1), h(stage + " circuit")
                for channel in E.CHANNELS:
                    report = copy.deepcopy(common); report["channel"] = channel
                    if channel in ("physical", "garbled"):
                        report.update(gates=gates, ands=ands, expanded_netlist_sha256=circuit)
                    if channel == "physical":
                        report["physical_output_bit_checks"] = len(rows) * common["output_bits"]
                    if channel == "garbled":
                        report.update(mode="actual", trials=[])
                        for i, row in enumerate(rows):
                            report["trials"].append({"case_id": row["id"], "input_sha256": row["input_sha256"],
                                "output_sha256": row["output_sha256"], "acceptance": row["acceptance"],
                                "emitted_ands": ands, "ciphertext_bytes": 16 * ands, "scheduled_gates": gates,
                                "single_session": True, "shared_global_gate_index": True, "live_slots_end": 0,
                                "garble_ns": 100, "evaluate_ns": 100, "trace_evaluate_ns": 100,
                                "peak_rss_bytes": 1000, "peak_live_slots": 20,
                                "authenticated_inputs": True, "authenticated_outputs": True, "trace_label_parity": True,
                                "session_id_sha256": h(stage + f" session {i}"), "ciphertext_sha256": h(stage + f" ct {i}")})
                        if stage == "full_composition":
                            report["parser_controls"] = {x: True for x in E.FULL_PARSER}; full = report
                    record["reports"][channel] = self.write(stage + "/" + channel + ".json", report)
                parent_contract, parent_bit, netlist = common["output_contract_sha256"], 0, circuit
            parent_commit = commit
        self.manifest["code_commit"] = parent_commit

    def test_pending_template_is_partial(self):
        result = self.assess()
        self.assertEqual(result["status"], "PARTIAL")
        self.assertFalse(result["execution_authenticated"])

    def test_complete_consistency_is_not_authenticated_execution(self):
        self.complete_fixture(); result = self.assess()
        self.assertEqual(result["status"], "EVIDENCE_COMPLETE")
        self.assertFalse(result["execution_authenticated"])
        self.assertFalse(result["security_qualified"])

    def test_explicit_blocker_stays_blocked(self):
        self.manifest["stages"][0].update(status="blocked", reason="Native capture unavailable")
        self.assertEqual(self.assess()["status"], "BLOCKED")

    def test_stage_coverage_and_parent(self):
        self.manifest["stages"].pop()
        with self.assertRaisesRegex(ValueError, "stage coverage"):
            self.assess()
        self.complete_fixture()
        self.manifest["stages"][1]["parent_commit"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "parent commit"):
            self.assess()

    def test_hash_and_traversal(self):
        self.complete_fixture(); (self.root / "baseline.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "file hash"):
            self.assess()
        self.manifest["files"] = {"../outside.json": "0" * 64}
        with self.assertRaisesRegex(ValueError, "traversal"):
            self.assess()

    def test_wrong_conjunction_and_unbound_parent(self):
        for mutation in (lambda r: r["cases"][0].update(acceptance=False),
                         lambda r: r.update(parent_acceptance_bit=0)):
            with self.subTest(mutation=mutation):
                self.complete_fixture(); self.mutate("ring_switch/native.json", mutation)
                with self.assertRaises(ValueError):
                    self.assess()

    def test_channel_case_alias(self):
        self.complete_fixture(); self.mutate("merged_assist/independent.json", lambda r: r["cases"][0].update(output_sha256="0" * 64))
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.assess()

    def test_false_endpoint_coverage_and_duplicate_input(self):
        for mutation in (lambda r: r["cases"][2].update(predicate_values={x: True for x in r["predicate_bits"]}, prior_acceptance=False),
                         lambda r: r["cases"][1].update(input_sha256=r["cases"][0]["input_sha256"])):
            self.complete_fixture(); self.mutate("ring_switch/native.json", mutation)
            with self.assertRaises(ValueError):
                self.assess()

    def test_ciphertext_count_and_missing_trial(self):
        for mutation in (lambda r: r["trials"][0].update(ciphertext_bytes=0), lambda r: r["trials"].pop()):
            self.complete_fixture(); self.mutate("ring_switch/garbled.json", mutation)
            with self.assertRaises(ValueError):
                self.assess()

    def test_nonactual_mode_and_reused_session(self):
        for mutation in (lambda r: r.update(mode="estimated"),
                         lambda r: r["trials"][1].update(session_id_sha256=r["trials"][0]["session_id_sha256"])):
            self.complete_fixture(); self.mutate("measurement/measurement.json", mutation)
            with self.assertRaises(ValueError):
                self.assess()

    def test_ci_commit_and_missing_predicate(self):
        self.complete_fixture(); self.mutate("full_composition/run.json", lambda r: r.update(head_sha="0" * 40))
        with self.assertRaisesRegex(ValueError, "CI commit"):
            self.assess()
        self.complete_fixture(); self.mutate("full_composition/native.json", lambda r: r["predicate_bits"].pop("matrix"))
        with self.assertRaisesRegex(ValueError, "predicate"):
            self.assess()

    def test_duplicate_keys_trailing_bytes_and_nonfinite(self):
        for raw in ('{"x":1,"x":2}', '{"x":1} trailing', '{"x":NaN}'):
            self.path.write_text(raw)
            with self.assertRaises(ValueError):
                E.assess(self.path, self.root)


if __name__ == "__main__":
    unittest.main()
