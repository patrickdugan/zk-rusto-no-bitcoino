from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

from research.heckefolds.hf04.prepare_requests import json_bytes
from research.heckefolds.hf07 import verify_recorded_run as v


class ArchiveBoundaryTests(unittest.TestCase):
    def archive(self, root, entries):
        path = root / "artifact.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in entries:
                archive.writestr(name, data)
        raw = path.read_bytes()
        return {"artifact": {"file": "artifact.zip", "bytes": len(raw),
                             "sha256": sha256(raw).hexdigest()}}

    def test_canonical_paths_and_alias_rejection(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = self.archive(root, [("tmp/results/a.json", b"original")])
            self.assertEqual(v.read_artifact(meta, root), {"tmp/results/a.json": b"original"})
            for name in ("tmp/results/./a.json", "tmp/results//a.json", "../a.json",
                         "/a.json", "tmp\\a.json", "."):
                meta = self.archive(root, [("tmp/results/a.json", b"original"), (name, b"replacement")])
                with self.subTest(name=name), self.assertRaises(ValueError):
                    v.read_artifact(meta, root)
            meta = self.archive(root, [("same/", b""), ("same", b"replacement")])
            with self.assertRaises(ValueError):
                v.read_artifact(meta, root)

    def test_compressed_aggregate_and_member_limits(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = self.archive(root, [("a", b"0123456789"), ("b", b"abcdefghij")])
            for constant, limit in (("MAX_ARCHIVE_MEMBERS", 1), ("MAX_UNCOMPRESSED_BYTES", 19),
                                    ("MAX_MEMBER_BYTES", 9), ("MAX_COMPRESSED_BYTES", 1)):
                with self.subTest(constant=constant), patch.object(v, constant, limit):
                    with self.assertRaises(ValueError):
                        v.read_artifact(meta, root)

    def test_filename_length_and_digest_are_bound(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("../artifact.zip", "/tmp/artifact.zip", "", ".", "..", "dir\\artifact.zip"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    v.read_artifact({"artifact": {"file": name}}, root)
            meta = self.archive(root, [("a", b"fixture")])
            for key, value in (("sha256", "00" * 32), ("bytes", True), ("bytes", 0)):
                changed = deepcopy(meta)
                changed["artifact"][key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    v.read_artifact(changed, root)

    def test_existing_symlink_cannot_escape_extraction_root(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            destination, outside = root / "destination", root / "outside"
            (destination / "tmp").mkdir(parents=True)
            outside.mkdir()
            (destination / "tmp/link").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                v._extract({"tmp/link/a.json": b"replacement"}, destination)
            self.assertFalse((outside / "a.json").exists())


class EvidenceManifestTests(unittest.TestCase):
    def fixture(self):
        request = {
            "schema": "heckefolds.hf07.circuit-request.v1", "execute": False,
            "fixture_kind": "execution_fixture", "statement": {"label": "fixture"},
            "binding": {"cursor": 7, "incoming_state_hex": "00" * 200},
            "challenges": {"rho": [2, 3, 4]},
        }
        records = [{"file": "fixture.json", "request": request,
                    "category": "fixture", "twin_of": None}]
        entry = {"request": "fixture.json", "receipt": "fixture.receipt.json",
                 "public_request": "fixture.public.json", "plan": "fixture.plan.json",
                 "execute": False, "category": "fixture", "twin_of": None}
        suite = {"schema": "heckefolds.hf07.circuit-suite.v1", "entries": [entry]}
        payload = json_bytes(request)
        index = [{"file": "fixture.json", "sha256": sha256(payload).hexdigest(),
                  "execute": False, "category": "fixture", "twin_of": None}]
        files = {
            "requests/index.json": json_bytes(index), "requests/fixture.json": payload,
            "results/suite.json": json_bytes(suite), "results/fixture.receipt.json": b"{}\n",
            "results/fixture.plan.json": b"{}\n",
            "results/fixture.public.json": json_bytes(v.public_request(request)),
            "environment.txt": b"bounded fixture\n", "source/Cargo.lock": b"locked\n",
        }
        metadata = {"schema": "heckefolds.hf07.recorded-run.v1",
                    "paths": {"requests": "requests", "results": "results",
                              "environment": "environment.txt", "cargo_lock": "source/Cargo.lock"}}
        return records, metadata, files

    def test_manifest_requires_every_file_and_rejects_extra_members(self):
        records, metadata, files = self.fixture()
        with patch.object(v, "registry", return_value=records):
            self.assertEqual(v._registered_archive(metadata, files)[0], records)
            missing = dict(files)
            del missing["results/fixture.plan.json"]
            with self.assertRaises(ValueError):
                v._registered_archive(metadata, missing)
            extra = {**files, "results/unregistered.json": b"unregistered"}
            with self.assertRaises(ValueError):
                v._registered_archive(metadata, extra)

    def test_coherently_rewritten_inputs_cannot_replace_the_fixed_registry(self):
        records, metadata, files = self.fixture()
        changed = json.loads(files["requests/fixture.json"])
        changed["execute"] = True
        files["requests/fixture.json"] = json_bytes(changed)
        index = json.loads(files["requests/index.json"])
        index[0]["execute"] = True
        index[0]["sha256"] = sha256(files["requests/fixture.json"]).hexdigest()
        files["requests/index.json"] = json_bytes(index)
        suite = json.loads(files["results/suite.json"])
        suite["entries"][0]["execute"] = True
        files["results/suite.json"] = json_bytes(suite)
        with patch.object(v, "registry", return_value=records):
            with self.assertRaises(ValueError):
                v._registered_archive(metadata, files)
            with TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                v.compare_results(metadata, files, Path(tmp))

    def test_suite_filenames_and_execution_types_are_exact(self):
        records, metadata, files = self.fixture()
        with patch.object(v, "registry", return_value=records):
            for key, value in (("receipt", "other.receipt.json"), ("plan", "../fixture.plan.json"),
                               ("execute", 0), ("twin_of", "fixture.json")):
                changed = dict(files)
                suite = json.loads(files["results/suite.json"])
                suite["entries"][0][key] = value
                changed["results/suite.json"] = json_bytes(suite)
                with self.subTest(key=key), self.assertRaises(ValueError):
                    v._registered_archive(metadata, changed)

    def test_public_input_bytes_must_match_registered_statement_and_cursor(self):
        records, metadata, files = self.fixture()
        with patch.object(v, "registry", return_value=records):
            for key, value in (("challenges", {}), ("incoming_cursor", 8)):
                changed = dict(files)
                public = json.loads(files["results/fixture.public.json"])
                public[key] = value
                changed["results/fixture.public.json"] = json_bytes(public)
                with self.subTest(key=key), self.assertRaises(ValueError):
                    v._registered_archive(metadata, changed)

    def test_archived_lock_must_match_published_bytes_after_digest_updates(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "circuit_adapter").mkdir()
            published = b"published lock\n"
            (root / "circuit_adapter/Cargo.lock").write_bytes(published)
            changed = b"different archived lock\n"
            metadata = {"cargo_lock_sha256": sha256(changed).hexdigest()}
            with patch.object(v, "LAB", root):
                with self.assertRaises(ValueError):
                    v._check_lock(metadata, {"lock": changed}, {"cargo_lock": "lock"})
                metadata["cargo_lock_sha256"] = sha256(published).hexdigest()
                v._check_lock(metadata, {"lock": published}, {"cargo_lock": "lock"})

    def test_complete_rejection_set_requires_controlled_errors(self):
        cases = [{"case": name, "exit_code": 1, "stderr": "HF07 error: fixture rejected"}
                 for name in sorted(v.NEGATIVE_CASES)]
        self.assertEqual(len(v._check_rejections({"fixture_rejections": cases})), 14)
        with self.assertRaises(ValueError):
            v._check_rejections({"fixture_rejections": cases[:-1]})
        for exit_code, stderr in ((-11, "HF07 error: signal"), (134, "HF07 error: abort"),
                                  (0, "HF07 error: success"), (1, "thread panicked"),
                                  (True, "HF07 error: boolean code")):
            changed = deepcopy(cases)
            changed[0].update(exit_code=exit_code, stderr=stderr)
            with self.subTest(exit_code=exit_code, stderr=stderr), self.assertRaises(ValueError):
                v._check_rejections({"fixture_rejections": changed})


class FactorEvidenceTests(unittest.TestCase):
    def receipt(self, eligible):
        # Deliberately artificial costs exercise archive invariants in memory.
        names = ("input_canonicality", "adjoints", "boundary_claim", "form_construction",
                 "residual_mle", "boundary_mle", "claims_absorption", "fixture_output_checks")
        arms = {}
        for arm in v.ALL_ARMS:
            costs = [1, 2, 3, 2 if arm.startswith("compact_dense_") else 0,
                     10 if arm.startswith("compact_dense_") else 8,
                     7 if arm.endswith("_tensor") else 5, 10, 1]
            if arm == "compact_interval_sparse":
                costs[4] = 6
            if arm == "compact_periodic_sparse":
                costs[4] = 4 if eligible else 6
            arms[arm] = {"stages": [{"stage": name, "nonfree": cost, "free": 2*cost}
                                    for name, cost in zip(names, costs)]}
        delegates = {
            "compact_periodic_operator_sparse": "compact_periodic_sparse" if eligible else "compact_interval_sparse",
            "compact_periodic_b_sparse": "compact_interval_sparse",
        }
        for name, target in delegates.items():
            arms[name] = deepcopy(arms[target])
        return {"arms": arms, "temporal_specialization": {"eligible": eligible},
                "factor_specialization": {"candidates": {
                    name: {"delegated_to": target} for name, target in delegates.items()}},
                "factor_delegation_identity_checked": {name: True for name in delegates},
                "test_only_artificial_metadata": True}

    def test_new_arithmetic_retains_shared_stages_and_exact_fallback(self):
        for eligible in (False, True):
            original = self.receipt(eligible)
            self.assertEqual(set(v._decomposition(original)), set(v.ALL_ARMS))
            for stage_index in (0, 1, 2, 3, 5, 6):
                changed = deepcopy(original)
                changed["arms"]["compact_interval_sparse"]["stages"][stage_index]["nonfree"] += 1
                with self.subTest(eligible=eligible, stage_index=stage_index), self.assertRaises(ValueError):
                    v._decomposition(changed)
        fallback = self.receipt(False)
        fallback["arms"]["compact_periodic_sparse"]["stages"][4]["nonfree"] += 1
        with self.assertRaises(ValueError):
            v._decomposition(fallback)

    def test_each_declared_factor_delegate_must_match_its_complete_stage_ledger(self):
        for eligible in (False, True):
            for name in v.NEW_ARMS:
                changed = self.receipt(eligible)
                changed["arms"][name]["stages"][4]["nonfree"] += 1
                with self.subTest(eligible=eligible, arm=name), self.assertRaises(ValueError):
                    v._decomposition(changed)
        changed = self.receipt(True)
        changed["factor_specialization"]["candidates"][v.NEW_ARMS[0]]["delegated_to"] = v.NEW_ARMS[1]
        with self.assertRaises(ValueError):
            v._decomposition(changed)

    def test_dynamic_twin_cannot_change_temporal_specialization(self):
        request = {"schema": "heckefolds.hf07.circuit-request.v1", "statement": {"label": "same"},
                   "binding": {"cursor": 7, "incoming_state_hex": "00"*200},
                   "challenges": {"rho": [0, 0, 0]}}
        twin = deepcopy(request)
        twin["challenges"]["rho"] = [1, 0, 0]
        records = [{"file": "base.json", "request": request, "twin_of": None},
                   {"file": "twin.json", "request": twin, "twin_of": "base.json"}]
        baseline = self.receipt(True)
        baseline["selection"] = {"public_key_sha256": "aa"*32}
        for arm in baseline["arms"].values():
            arm["component_gate_counts"] = {"nonfree": 1, "free": 2}
        receipts = {"base.json": baseline, "twin.json": deepcopy(baseline)}
        suite = {"public_twins_checked": [{"request": "twin.json", "base": "base.json",
                                           "public_key_sha256": "aa"*32}]}
        self.assertEqual(len(v._verify_twins(records, receipts, suite)), 1)
        receipts["twin.json"]["temporal_specialization"]["eligible"] = False
        with self.assertRaises(ValueError):
            v._verify_twins(records, receipts, suite)
        receipts["twin.json"] = deepcopy(baseline)
        receipts["twin.json"]["factor_specialization"]["candidates"][v.NEW_ARMS[0]]["delegated_to"] = None
        with self.assertRaises(ValueError):
            v._verify_twins(records, receipts, suite)
        receipts["twin.json"] = deepcopy(baseline)
        receipts["twin.json"]["factor_delegation_identity_checked"][v.NEW_ARMS[0]] = None
        with self.assertRaises(ValueError):
            v._verify_twins(records, receipts, suite)

    def test_factor_classes_keep_zero_and_partial_periods_distinct(self):
        cases = (
            ((21, 1, True), "zero_b_periodic_operator"),
            ((None, 1, True), "zero_b_aperiodic_operator"),
            ((21, 3, False), "both_periodic_nonzero_b"),
            ((21, None, False), "periodic_operator_only"),
            ((None, 3, False), "periodic_b_only"),
            ((None, None, False), "neither_periodic"),
        )
        for (schedule, coefficient, zero), expected in cases:
            self.assertEqual(v.factor_class({"schedule_period": schedule, "b_period": coefficient,
                                             "b_all_zero": zero}), expected)


if __name__ == "__main__":
    unittest.main()
