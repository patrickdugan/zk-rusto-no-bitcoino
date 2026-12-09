#!/usr/bin/env python3
"""Unit tests for WHIR-GPU-ZOO-01 factory coordinator and corpus exporter invariants."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import whir_gpu_zoo_factory as factory  # noqa: E402
import export_whir_gpu_zoo_01_corpus as exporter  # noqa: E402


class WhirGpuZooFactoryTests(unittest.TestCase):
    def test_frozen_generation_manifest_splits_and_counts(self):
        m1 = factory.build_frozen_generation_manifest()
        m2 = factory.build_frozen_generation_manifest()
        self.assertEqual(m1, m2, "frozen manifest must be deterministic")

        cal_fams = set(m1["calibration_families"])
        ho_fams = set(m1["held_out_families"])
        self.assertTrue(cal_fams and ho_fams)
        self.assertTrue(cal_fams.isdisjoint(ho_fams), "complete families reserved for held-out")
        self.assertEqual(len(cal_fams) + len(ho_fams), 8)

        self.assertEqual(len(m1["stage_a_batches"]), 8)
        self.assertEqual(len(m1["stage_b_1row_batches"]), 24)
        self.assertEqual(len(m1["stage_b_8row_batches"]), 4)
        self.assertEqual(len(m1["repeated_proving_observations"]), 2)

        # All 36 independent batches have unique seeds and fixture IDs, and match family->split mapping.
        indep = m1["stage_a_batches"] + m1["stage_b_1row_batches"] + m1["stage_b_8row_batches"]
        self.assertEqual(len({x["fixture_id"] for x in indep}), 36)
        self.assertEqual(len({x["seed"] for x in indep}), 36)
        for item in indep:
            self.assertEqual(item["observation_kind"], "independent_statement")
            if item["split"] == "calibration":
                self.assertIn(item["semantic_family"], cal_fams)
            else:
                self.assertEqual(item["split"], "held_out")
                self.assertIn(item["semantic_family"], ho_fams)

        # Repeated observations are tracked separately from independent statements.
        for rep in m1["repeated_proving_observations"]:
            self.assertEqual(rep["observation_kind"], "repeated_proving_observation")
            self.assertIn(rep["base_fixture_id"], {x["fixture_id"] for x in m1["stage_a_batches"]})

        # Experimental micro profile stays completely separate from SHZ settlement.
        micro = m1["experimental_micro_profile"]
        self.assertFalse(micro["shz_settlement_relation"])
        self.assertNotEqual(micro["relation_id"], m1["shz_settlement"]["native_relation_id"])
        self.assertNotEqual(micro["profile_id"], m1["shz_settlement"]["profile_id"])

    def test_gpu_participation_guard_fails_closed(self):
        good = {
            "backend": "gpu",
            "gpu_telemetry": {
                "gpu_dft_calls": 60,
                "gpu_mmcs_calls": 40,
                "gpu_kernel_ms": 115.4,
                "cpu_fallback_dft_calls": 0,
            },
        }
        factory.assert_real_gpu_participation(good, "good")

        bad_cases = [
            {**good, "backend": "cpu"},
            {"backend": "gpu"},
            {**good, "gpu_telemetry": {**good["gpu_telemetry"], "gpu_dft_calls": 0}},
            {**good, "gpu_telemetry": {**good["gpu_telemetry"], "gpu_mmcs_calls": 0}},
            {**good, "gpu_telemetry": {**good["gpu_telemetry"], "gpu_kernel_ms": 0.0}},
            {**good, "gpu_telemetry": {**good["gpu_telemetry"], "cpu_fallback_dft_calls": 1}},
        ]
        for idx, case in enumerate(bad_cases):
            with self.subTest(case=idx):
                with self.assertRaises(RuntimeError):
                    factory.assert_real_gpu_participation(case, f"bad-{idx}")

    def test_effective_vram_cap_reduces_when_device_occupied_and_fails_closed(self):
        # Idle RTX 5080 (16 GiB total, 500 MiB used) -> capped at requested 12,288 - 500 = 11,788 MiB
        with patch.object(
            factory.wps,
            "probe_gpu_telemetry",
            return_value={"available": True, "used_vram_mib": 500, "free_vram_mib": 15400},
        ):
            cap, _ = factory.effective_vram_cap(12288, 1024)
            self.assertEqual(cap, 11788)

        # Concurrent workload using 8,500 MiB -> reduced to 3,788 MiB
        with patch.object(
            factory.wps,
            "probe_gpu_telemetry",
            return_value={"available": True, "used_vram_mib": 8500, "free_vram_mib": 7400},
        ):
            cap, _ = factory.effective_vram_cap(12288, 1024)
            self.assertEqual(cap, 3788)

        # Heavy concurrent workload using 12,077 MiB -> fails closed (< 1024 MiB headroom)
        with patch.object(
            factory.wps,
            "probe_gpu_telemetry",
            return_value={"available": True, "used_vram_mib": 12077, "free_vram_mib": 3839},
        ):
            with self.assertRaises(RuntimeError):
                factory.effective_vram_cap(12288, 1024)

    def test_exporter_scrub_paths_and_secret_patterns(self):
        nested = {"a": "/home/tester/work/file", "b": ["/home/tester/bin", {"k": "ok"}]}
        scrubbed = exporter.scrub_paths(nested, {"/home/tester/work": "<WORK>", "/home/tester": "<HOME>"})
        self.assertEqual(scrubbed, {"a": "<WORK>/file", "b": ["<HOME>/bin", {"k": "ok"}]})

        # Secret regex catches actual HF tokens without false-positiving on JSON key names like hf_uris
        self.assertTrue(any(p.search('{"tok": "hf_' + 'A' * 34 + '"}') for p in exporter.SECRET_PATTERNS))
        self.assertFalse(any(p.search('{"hf_uris": {"vk_bin": "https://huggingface.co/datasets/x"}}') for p in exporter.SECRET_PATTERNS))


if __name__ == "__main__":
    unittest.main()
