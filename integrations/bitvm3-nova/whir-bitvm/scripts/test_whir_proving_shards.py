#!/usr/bin/env python3
"""Unit and adversarial negative-control tests for `whir_proving_shards.py`."""

import copy
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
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
        "proof_sha256": h("proof-anchor"),
        "public_inputs_sha256": h("pub-anchor"),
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
                "proof_sha256": h(f"proof-shard-{sp.index}"),
                "public_inputs_sha256": h(f"pub-shard-{sp.index}"),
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

    def test_versioned_ordered_commitment_and_merkle_inclusion(self):
        plan, batch, anchor, shards = _synthetic_batch_and_colds(n_rows=8, k=2)
        c1 = wps.compute_batch_commitment_v1(
            plan=plan, batch=batch, anchor_cold=anchor, shard_colds=shards
        )
        c2 = wps.compute_batch_commitment_v1(
            plan=plan, batch=batch, anchor_cold=anchor, shard_colds=shards
        )
        self.assertEqual(c1["batch_commitment_root_hex"], c2["batch_commitment_root_hex"])
        self.assertEqual(c1["shard_count"], 4)
        self.assertEqual(c1["edge_count"], 5)

        shard_leaves = [bytes.fromhex(h) for h in c1["shard_leaf_hashes_hex"]]
        shard_root = bytes.fromhex(c1["shard_merkle_root_hex"])
        for i, leaf in enumerate(shard_leaves):
            path = wps.merkle_prove_from_leaves(shard_leaves, i)
            self.assertTrue(wps.verify_merkle_inclusion(leaf, i, path, shard_root))
            # Reordered index MUST fail Merkle inclusion
            self.assertFalse(wps.verify_merkle_inclusion(leaf, (i + 1) % len(shard_leaves), path, shard_root))

        # Swapping two shards changes the ordered commitment root
        swapped = [shards[1], shards[0], shards[2], shards[3]]
        c_swap = wps.compute_batch_commitment_v1(
            plan=plan, batch=batch, anchor_cold=anchor, shard_colds=swapped
        )
        self.assertNotEqual(c1["batch_commitment_root_hex"], c_swap["batch_commitment_root_hex"])

        # Changing proof_sha256 changes the commitment root
        bad_proof = copy.deepcopy(shards)
        bad_proof[2]["proof_sha256"] = "00" * 32
        c_badp = wps.compute_batch_commitment_v1(
            plan=plan, batch=batch, anchor_cold=anchor, shard_colds=bad_proof
        )
        self.assertNotEqual(c1["batch_commitment_root_hex"], c_badp["batch_commitment_root_hex"])

    @unittest.skipIf(os.name == "nt", "Linux /proc process-tree enforcement test")
    def test_process_tree_memory_enforcer_catches_descendant_rss(self):
        cancel = threading.Event()
        # Tight 48 MiB aggregate tree cap; parent spawns child that touches 80 MiB!
        enforcer = wps.ProcessTreeMemoryEnforcer(
            total_memory_mib=48, cancel_event=cancel, poll_interval_seconds=0.02
        )
        code = (
            "import subprocess, sys, time; "
            "c = subprocess.Popen([sys.executable, '-c', 'b=bytearray(80*1024*1024); b[::4096]=bytes(len(b)//4096); time.sleep(5)']); "
            "c.wait()"
        )
        proc = subprocess.Popen([sys.executable, "-c", code], start_new_session=True)
        enforcer.register(proc, memory_mib=128, label="tree-parent")
        try:
            proc.wait(timeout=8)
        finally:
            enforcer.unregister(proc.pid)
            stats = enforcer.stop()
        self.assertTrue(cancel.is_set(), "enforcer must trigger on descendant process-tree RSS breach")
        self.assertIsNotNone(stats["breach_reason"])
        self.assertGreaterEqual(stats["max_concurrent_tree_pids"], 2)

    def test_auction_shard_continuity_rel2_rel3_and_rel4_negative_controls(self):
        def h(tag: str) -> str:
            return wps.sha256(tag.encode()).hexdigest()

        maturity = {
            "maturity_id": 0,
            "oracle_event_id": list(bytes.fromhex(h("oracle-ev"))),
            "oracle_pubkey": list(bytes.fromhex(h("oracle-pk"))),
            "settlement_price_usd": 102_000,
        }
        oracle_hdr = wps._expected_auction_oracle_header_sha(maturity)
        workload = {
            "workload_id": "unit-auction-16",
            "maturity": maturity,
            "total_fills": 16,
            "total_collateral_sats": 16_000,
            "total_payout_sats": 16_000,
            "total_fee_sats": 0,
            "epoch_settlement_root_hex": h("epoch-settle-root"),
        }

        # Rel2 valid continuity across 2 x 8-fill shards
        c1 = h("rel2-c1")
        c2 = h("rel2-c2")
        rel2_colds = [
            {
                "verified": True,
                "kind": "rel2_shared_oracle",
                "vk_sha256": h("vk-rel2"),
                "decoded_public_state": {
                    "oracle_header_sha_hex": oracle_hdr,
                    "start_chain_hex": oracle_hdr,
                    "end_chain_hex": c1,
                    "start_totals": [0, 0, 0],
                    "end_totals": [8_000, 8_000, 0],
                    "fill_count": 8,
                },
            },
            {
                "verified": True,
                "kind": "rel2_shared_oracle",
                "vk_sha256": h("vk-rel2"),
                "decoded_public_state": {
                    "oracle_header_sha_hex": oracle_hdr,
                    "start_chain_hex": c1,
                    "end_chain_hex": c2,
                    "start_totals": [8_000, 8_000, 0],
                    "end_totals": [16_000, 16_000, 0],
                    "fill_count": 8,
                },
            },
        ]
        res2 = wps.validate_auction_shard_continuity(
            relation="rel2_shared_oracle", workload=workload, chunk_size=8, shard_colds=rel2_colds
        )
        self.assertTrue(res2["continuity_verified"])

        # Negative: wrong oracle header rejected
        bad_hdr = copy.deepcopy(rel2_colds)
        bad_hdr[1]["decoded_public_state"]["oracle_header_sha_hex"] = "00" * 32
        with self.assertRaisesRegex(ValueError, "oracle_header_sha mismatch"):
            wps.validate_auction_shard_continuity(
                relation="rel2_shared_oracle", workload=workload, chunk_size=8, shard_colds=bad_hdr
            )

        # Negative: chain discontinuity rejected
        bad_chain = copy.deepcopy(rel2_colds)
        bad_chain[1]["decoded_public_state"]["start_chain_hex"] = "ff" * 32
        with self.assertRaisesRegex(ValueError, "start_chain discontinuity"):
            wps.validate_auction_shard_continuity(
                relation="rel2_shared_oracle", workload=workload, chunk_size=8, shard_colds=bad_chain
            )

        # Rel4 hierarchical (2 leaves + 1 Tier-2 epoch proof)
        import struct as _struct
        ld0 = h("leaf0")
        ld1 = h("leaf1")
        hr = wps.sha256(b"SHZ-AUCTION-01/rel4-epoch-leaves-v2\0")
        hr.update(_struct.pack("<IIQQQ", 0, 8, 8_000, 8_000, 0) + bytes.fromhex(ld0))
        hr.update(_struct.pack("<IIQQQ", 1, 8, 8_000, 8_000, 0) + bytes.fromhex(ld1))
        r = hr.digest()
        rel4_leaves = [
            {
                "verified": True,
                "kind": "rel4_leaf",
                "vk_sha256": h("vk-rel4-leaf"),
                "decoded_public_state": {
                    "oracle_header_sha_hex": oracle_hdr,
                    "leaf_digest_hex": ld0,
                    "totals": [8_000, 8_000, 0],
                    "leaf_index": 0,
                    "fill_count": 8,
                },
            },
            {
                "verified": True,
                "kind": "rel4_leaf",
                "vk_sha256": h("vk-rel4-leaf"),
                "decoded_public_state": {
                    "oracle_header_sha_hex": oracle_hdr,
                    "leaf_digest_hex": ld1,
                    "totals": [8_000, 8_000, 0],
                    "leaf_index": 1,
                    "fill_count": 8,
                },
            },
        ]
        rel4_epoch = {
            "verified": True,
            "kind": "rel4_epoch",
            "vk_sha256": h("vk-rel4-epoch"),
            "decoded_public_state": {
                "oracle_header_sha_hex": oracle_hdr,
                "epoch_leaves_root_hex": r.hex(),
                "epoch_settlement_root_hex": workload["epoch_settlement_root_hex"],
                "epoch_commitment_digest_hex": h("epoch-commit"),
                "epoch_totals": [16_000, 16_000, 0],
                "leaf_count": 2,
                "total_fills": 16,
            },
        }
        res4 = wps.validate_auction_shard_continuity(
            relation="rel4_hierarchical",
            workload=workload,
            chunk_size=8,
            shard_colds=rel4_leaves,
            epoch_cold=rel4_epoch,
        )
        self.assertTrue(res4["continuity_verified"])
        self.assertTrue(res4["non_recursive_tier2_obligation"])

        # Negative: tampered leaf digest breaks epoch_leaves_root!
        bad_leaf = copy.deepcopy(rel4_leaves)
        bad_leaf[1]["decoded_public_state"]["leaf_digest_hex"] = "aa" * 32
        with self.assertRaisesRegex(ValueError, "epoch_leaves_root"):
            wps.validate_auction_shard_continuity(
                relation="rel4_hierarchical",
                workload=workload,
                chunk_size=8,
                shard_colds=bad_leaf,
                epoch_cold=rel4_epoch,
            )

    def test_ledger_v2_continuity_and_negative_controls(self) -> None:
        h = lambda tag: wps.sha256(tag.encode()).hexdigest()
        fills = [
            {
                "fill_id": i + 1,
                "long_margin_sats": 1_000,
                "short_margin_sats": 1_000,
                "long_payout_sats": 990,
                "short_payout_sats": 990,
                "fee_sats": 20,
            }
            for i in range(16)
        ]
        workload = {"workload_id": "test_v2_16", "total_fills": 16, "fills": fills}
        hdr = [11, 22, 33, 44, 55, 66, 77, 88]
        r0 = [1] * 8
        r1 = [2] * 8
        r2 = [3] * 8
        colds = [
            {
                "verified": True,
                "vk_sha256": h("vk-v5"),
                "decoded_public_state": {
                    "epoch_id": 7,
                    "shard_index": 0,
                    "start_fill_id": 1,
                    "end_fill_id": 8,
                    "oracle_hdr_felts": list(hdr),
                    "fee_account_id": 999_000,
                    "pre_acct_root_felts": r0,
                    "post_acct_root_felts": r1,
                    "totals_sats": [16_000, 15_840, 160],
                    "btc_sha256_settlement_commit_hex": h("btc0"),
                },
            },
            {
                "verified": True,
                "vk_sha256": h("vk-v5"),
                "decoded_public_state": {
                    "epoch_id": 7,
                    "shard_index": 1,
                    "start_fill_id": 9,
                    "end_fill_id": 16,
                    "oracle_hdr_felts": list(hdr),
                    "fee_account_id": 999_000,
                    "pre_acct_root_felts": list(r1),
                    "post_acct_root_felts": list(r2),
                    "totals_sats": [16_000, 15_840, 160],
                    "btc_sha256_settlement_commit_hex": h("btc1"),
                },
            },
        ]
        res = wps.validate_ledger_v2_continuity(
            variant="v5_p2_sorted_btc",
            workload=workload,
            total_fills=16,
            chunk_size=8,
            epoch_id=7,
            shard_colds=colds,
            require_chained_state=True,
        )
        self.assertTrue(res["continuity_verified"])
        self.assertTrue(res["all_state_links_chained"])
        self.assertEqual(res["chained_state_links_verified"], 1)
        self.assertEqual(res["terminal_btc_sha256_settlement_commit_hex"], h("btc1"))

        # Negative 1: broken account-state chaining (pre_acct_root != prev post_acct_root)
        bad_state = copy.deepcopy(colds)
        bad_state[1]["decoded_public_state"]["pre_acct_root_felts"][0] += 1
        with self.assertRaisesRegex(ValueError, "account-state continuity break"):
            wps.validate_ledger_v2_continuity(
                variant="v5_p2_sorted_btc",
                workload=workload,
                total_fills=16,
                chunk_size=8,
                epoch_id=7,
                shard_colds=bad_state,
                require_chained_state=True,
            )

        # Negative 2: diverged oracle header across shards
        bad_hdr = copy.deepcopy(colds)
        bad_hdr[1]["decoded_public_state"]["oracle_hdr_felts"][0] += 1
        with self.assertRaisesRegex(ValueError, "oracle_hdr_felts diverged"):
            wps.validate_ledger_v2_continuity(
                variant="v5_p2_sorted_btc",
                workload=workload,
                total_fills=16,
                chunk_size=8,
                epoch_id=7,
                shard_colds=bad_hdr,
            )

        # Negative 3: swapped/mismatched VK across shards
        bad_vk = copy.deepcopy(colds)
        bad_vk[1]["vk_sha256"] = h("wrong-vk")
        with self.assertRaisesRegex(ValueError, "VK mismatch"):
            wps.validate_ledger_v2_continuity(
                variant="v5_p2_sorted_btc",
                workload=workload,
                total_fills=16,
                chunk_size=8,
                epoch_id=7,
                shard_colds=bad_vk,
            )

        # Negative 4: non-contiguous fill_id boundary
        bad_fid = copy.deepcopy(colds)
        bad_fid[1]["decoded_public_state"]["start_fill_id"] = 10
        with self.assertRaisesRegex(ValueError, "fill_id span"):
            wps.validate_ledger_v2_continuity(
                variant="v5_p2_sorted_btc",
                workload=workload,
                total_fills=16,
                chunk_size=8,
                epoch_id=7,
                shard_colds=bad_fid,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
