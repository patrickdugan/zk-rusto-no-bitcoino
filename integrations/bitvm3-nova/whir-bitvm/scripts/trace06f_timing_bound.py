#!/usr/bin/env python3
"""Finite chain-prefix model; no Bitcoin or garbling security qualification."""
import json
import unittest


def prefix(delay, confirmation):
    """Seed confirms at height zero; earliest reclaim inclusion is delay."""
    if delay < 1 or confirmation < 1:
        raise ValueError("positive block offsets required")
    return tuple("reject" if h == confirmation else "empty"
                 for h in range(1, delay))


def remove_suffix(chain, depth):
    if not 0 <= depth <= len(chain):
        raise ValueError("rollback must preserve seed release")
    return chain[:len(chain) - depth] + ("empty",) * depth


def survives_all_maturity_rollbacks(delay, confirmation, max_depth):
    chain = prefix(delay, confirmation)
    if not 0 <= max_depth <= len(chain):
        raise ValueError("rollback must preserve seed release")
    return all("reject" in remove_suffix(chain, depth)
               for depth in range(max_depth + 1))


def early_rollback_counterexample():
    # Four-block CSV; reject confirms at H+1. At H+1 a one-block rollback
    # removes it. Replacement blocks omit it and it is never reconfirmed.
    delay, confirmation, depth = 4, 1, 1
    chain = prefix(delay, confirmation)
    early = remove_suffix(chain[:confirmation], depth)
    replacement = early + chain[confirmation:]
    return {"delay": delay, "confirmation": confirmation, "rollback_depth": depth,
            "maturity_only_bound": survives_all_maturity_rollbacks(delay, confirmation, depth),
            "reject_survives_early_rollback_without_reconfirmation": "reject" in replacement,
            "reclaim_possible_at_maturity": "reject" not in replacement}


def exhaustive(max_delay=32, max_confirmation=32):
    cells = schedules = safe = 0
    for delay in range(1, max_delay + 1):
        for confirmation in range(1, max_confirmation + 1):
            for depth in range(delay):
                observed = survives_all_maturity_rollbacks(delay, confirmation, depth)
                expected = delay >= confirmation + depth + 1
                if observed != expected:
                    raise AssertionError((delay, confirmation, depth, observed, expected))
                cells += 1
                schedules += depth + 1
                safe += int(observed)
    return {"cells": cells, "rollback_schedules": schedules, "safe_cells": safe,
            "unsafe_cells": cells - safe, "formula_mismatches": 0,
            "early_rollback_counterexample": early_rollback_counterexample(),
            "qualification": "finite chain-prefix model only"}


class TimingBoundTests(unittest.TestCase):
    def test_exhaustive(self):
        self.assertEqual(exhaustive()["formula_mismatches"], 0)

    def test_exact_boundary(self):
        self.assertTrue(survives_all_maturity_rollbacks(4, 1, 2))
        self.assertFalse(survives_all_maturity_rollbacks(4, 1, 3))
        self.assertTrue(survives_all_maturity_rollbacks(4, 3, 0))
        self.assertFalse(survives_all_maturity_rollbacks(4, 4, 0))

    def test_early_rollback(self):
        result = early_rollback_counterexample()
        self.assertTrue(result["maturity_only_bound"])
        self.assertFalse(result["reject_survives_early_rollback_without_reconfirmation"])
        self.assertTrue(result["reclaim_possible_at_maturity"])

    def test_scope(self):
        with self.assertRaises(ValueError):
            survives_all_maturity_rollbacks(4, 1, 4)
        with self.assertRaises(ValueError):
            prefix(0, 1)


if __name__ == "__main__":
    print(json.dumps(exhaustive(), indent=2, sort_keys=True))
