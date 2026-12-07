#!/usr/bin/env python3
"""Unit and adversarial negative-control tests for `whir_proving_shards.py`."""

import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import whir_proving_shards as wps  # noqa: E402


def _synthetic_batch_and_colds(n_rows: int = 8, k: int = 4):
    def h(tag: str) -> str:
        return wps.sha256(tag.encode()).hexdigest()

    j_sha = h("journal")
    init_c = h("chain-0")
    boundaries = []
    cur_c = init_c
    cur_t = [0, 0, 0]
    for i in range(n_rows):
        nxt_c = h(f"chain-{i+1}")
        nxt_t = [cur_t[0] + 1000, cur_t[1] + 990, cur_t[2] + 10]
        boundaries.append(
            {
                "row_index": i,
                "transcript_sha256_hex": h(f"row-{i}"),
                "chain_before_hex": cur_c,
                "chain_after_hex": nxt_c,
                "totals_before": cur_t,
                "totals_after": nxt_t,
            }
        )
        cur_c, cur_t = nxt_c, nxt_t

    batch = {
        "rows": n_rows,
        "journal_sha256_hex": j_sha,
        "initial_chain_hex": init_c,
        "final_chain_hex": cur_c,
        "final_totals": cur_t,
        "row_boundaries": boundaries,
    }
    plan = wps.plan_whir_shards(
        total_rows=n_rows,
        k=k,
        parallel=2,
        verify_parallel=2,
        threads=4,
        memory_mib=6144,
    )
    anchor_cold = {
        "verified": True,
        "kind": "journal_anchor",
        "vk_sha256": h("vk-anchor"),
        "decoded_public_state": {
            "journal_sha256_hex": j_sha,
            "initial_chain_hex": init_c,
            "total_rows": n_rows,
            "final_totals": cur_t,
        },
    }
    shard_colds = []
    for sp in plan.shards:
        sl = boundaries[sp.start_row : sp.end_row]
        shard_colds.append(
            {
                "verified": True,
                "kind": "row_shard",
                "vk_sha256": h(f"vk-shard-k{sp.k}"),
                "decoded_public_state": {
                    "k": sp.k,
                    "start_chain_hex": sl[0]["chain_before_hex"],
                    "end_chain_hex": sl[-1]["chain_after_hex"],
                    "start_totals": list(sl[0]["totals_before"]),
                    "end_totals": list(sl[-1]["totals_after"]),
                    "transcript_shas_hex": [b["transcript_sha256_hex"] for b in sl],
                },
            }
        )
    return plan, batch, anchor_cold, shard_colds


class WhirProvingShardsTests(unittest.TestCase):
    def test_plan_shards_and_domain_utilization(self):
        plan = wps.plan_whir_shards(
            total_rows=16, k=4, parallel=2, verify_parallel=2, threads=4, memory_mib=6144
        )
        self.assertEqual(len(plan.shards), 4)
        self.assertEqual([(s.start_row, s.end_row) for s in plan.shards], [(0, 4), (4, 8), (8, 12), (12, 16)])
        self.assertEqual(plan.summary()["shared_key_setups_required"], 2)  # anchor + k=4

        # Non-divisible batch (e.g. 3-party 3-trade with k=2 -> 2 + 1)
        plan3 = wps.plan_whir_shards(
            total_rows=3, k=2, parallel=4, verify_parallel=4, threads=4, memory_mib=4096
        )
        self.assertEqual([(s.start_row, s.end_row) for s in plan3.shards], [(0, 2), (2, 3)])
        self.assertEqual(plan3.parallel, 2)

    def test_admit_memory_and_vram_budget_fail_closed(self):
        ok = wps.admit_whir_budget(
            memory_mib=5120,
            parallel=2,
            verify_parallel=2,
            total_memory_mib=12288,
            reserve_memory_mib=2048,
            available_bytes=16 * (1 << 30),
            gpu_vram_mib=1600,
            gpu_parallel=2,
            reserve_vram_mib=1024,
            free_vram_mib=15000,
        )
        self.assertEqual(ok["maximum_concurrent_limit_bytes"], 10240 << 20)

        # Exceeds total proving budget
        with self.assertRaises(ValueError):
            wps.admit_whir_budget(
                memory_mib=6144,
                parallel=3,
                verify_parallel=1,
                total_memory_mib=16384,
                reserve_memory_mib=2048,
                available_bytes=32 * (1 << 30),
            )

        # Exceeds available RAM + reserve
        with self.assertRaises(ValueError):
            wps.admit_whir_budget(
                memory_mib=6144,
                parallel=2,
                verify_parallel=2,
                total_memory_mib=16384,
                reserve_memory_mib=2048,
                available_bytes=13 * (1 << 30),
            )

        # Exceeds free GPU VRAM + reserve
        with self.assertRaises(ValueError):
            wps.admit_whir_budget(
                memory_mib=4096,
                parallel=1,
                verify_parallel=1,
                total_memory_mib=8192,
                reserve_memory_mib=1024,
                available_bytes=16 * (1 << 30),
                gpu_vram_mib=2000,
                gpu_parallel=2,
                reserve_vram_mib=1024,
                free_vram_mib=4500,
            )

    def test_continuity_accepts_valid_and_rejects_every_tampering(self):
        plan, batch, anchor, shards = _synthetic_batch_and_colds(n_rows=8, k=4)
        res = wps.validate_whir_shard_continuity(
            plan=plan, batch=batch, anchor_cold=anchor, shard_colds=shards
        )
        self.assertTrue(res["continuity_verified"])
        self.assertFalse(res["recursively_merged_snark"])

        # 1. Broken adjacent chain digest
        bad = copy.deepcopy(shards)
        bad[1]["decoded_public_state"]["start_chain_hex"] = "00" * 32
        with self.assertRaisesRegex(ValueError, "start_chain discontinuity"):
            wps.validate_whir_shard_continuity(
                plan=plan, batch=batch, anchor_cold=anchor, shard_colds=bad
            )

        # 2. Broken running totals accumulator
        bad = copy.deepcopy(shards)
        bad[0]["decoded_public_state"]["end_totals"][1] += 1
        with self.assertRaisesRegex(ValueError, "start_totals discontinuity"):
            wps.validate_whir_shard_continuity(
                plan=plan, batch=batch, anchor_cold=anchor, shard_colds=bad
            )

        # 3. Mismatched VK between equal-k shards
        bad = copy.deepcopy(shards)
        bad[1]["vk_sha256"] = "ff" * 32
        with self.assertRaisesRegex(ValueError, "vk_sha256 differs"):
            wps.validate_whir_shard_continuity(
                plan=plan, batch=batch, anchor_cold=anchor, shard_colds=bad
            )

        # 4. Tampered transcript SHA inside shard
        bad = copy.deepcopy(shards)
        bad[1]["decoded_public_state"]["transcript_shas_hex"][0] = "aa" * 32
        with self.assertRaisesRegex(ValueError, "transcript sha mismatch"):
            wps.validate_whir_shard_continuity(
                plan=plan, batch=batch, anchor_cold=anchor, shard_colds=bad
            )

        # 5. Tampered anchor journal SHA
        bad_a = copy.deepcopy(anchor)
        bad_a["decoded_public_state"]["journal_sha256_hex"] = "11" * 32
        with self.assertRaisesRegex(ValueError, "journal_sha256_hex differs"):
            wps.validate_whir_shard_continuity(
                plan=plan, batch=batch, anchor_cold=bad_a, shard_colds=shards
            )

        # 6. Unverified cold receipt rejected
        bad = copy.deepcopy(shards)
        bad[0]["verified"] = False
        with self.assertRaisesRegex(ValueError, "cold verification failed"):
            wps.validate_whir_shard_continuity(
                plan=plan, batch=batch, anchor_cold=anchor, shard_colds=bad
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
