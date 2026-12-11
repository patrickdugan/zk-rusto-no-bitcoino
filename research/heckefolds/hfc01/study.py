"""Generate and independently replay deterministic HFC-01 native receipts."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path

from . import examples as e
from . import framework as f


CHALLENGES = (0, 1, 2, 47, f.P - 1)


def expected_outputs(key, public, private):
    if key == "polynomial":
        return {"result": (private["y"] ** 2 + public["x"]) % f.P}
    if key == "conditional_accumulator":
        return {"next": (public["state"] + private["enabled"] * public["delta"] ** 2) % f.P}
    trace = e.direct_trace(e.hecke_spec(), [public["v0_0"], public["v0_1"]],
                          [public["v1_0"], public["v1_1"]])
    return {f"terminal{i}": value for i, value in enumerate(trace[-1])}


def generate():
    programs, evidence = {}, {}
    execution_count, fold_count = 0, 0
    for key, factory in e.EXAMPLES.items():
        program, assignments, instances = factory()
        shape = f.compile_program(program)
        expected = [expected_outputs(key, public, private) for public, private in assignments]
        if not all(f.verify_execution(shape, instance, public, outputs)
                   for instance, (public, _), outputs in zip(instances, assignments, expected)):
            raise AssertionError("direct output verification failed")
        folds = []
        expected_public = [{**{"input:" + k: v for k, v in public.items()},
                            **{"output:" + k: v for k, v in outputs.items()}}
                           for (public, _), outputs in zip(assignments, expected)]
        for alpha in CHALLENGES:
            folded, term = f.fold(shape, instances[0], instances[1], alpha)
            if not f.verify_fold(shape, instances[0], instances[1], alpha, folded, term,
                                 expected_public[0], expected_public[1]):
                raise AssertionError("bound fold identity failed")
            folds.append({"alpha": alpha, "cross_term": list(term), "instance": folded.document()})
        programs[key] = {"program": program, "assignments": [{"public": p, "private": w} for p, w in assignments],
                         "expected_outputs": expected, "ordinary_instances": [item.document() for item in instances],
                         "folds": folds}
        evidence[key] = {"plan": f.plan(program), "ordinary_instances": len(instances),
                         "fold_identities": len(folds), "direct_outputs": expected,
                         "evidence_sha256": f.digest(programs[key]),
                         "nonzero_cross_term_entries": sum(value != 0 for value in folds[0]["cross_term"])}
        execution_count += len(instances)
        fold_count += len(folds)

    program, assignments, instances = e.conditional_accumulator()
    shape = f.compile_program(program)
    public_inputs = [public for public, _ in assignments]
    expected = [{"next": value} for value in (8, 8, 33, 82)]
    if not f.verify_chain(shape, instances, public_inputs, expected, [("next", "state")]):
        raise AssertionError("state continuity failed")
    accumulated, terms = f.fold_sequence(shape, instances, [7, 11, 13])
    programs["conditional_accumulator"]["chain"] = {
        "challenges": [7, 11, 13], "links": [["next", "state"]],
        "initial_state": 4, "terminal_state": 82,
        "instance": accumulated.document(), "cross_terms": [list(t) for t in terms]}
    evidence["conditional_accumulator"]["evidence_sha256"] = f.digest(programs["conditional_accumulator"])

    polynomial, _, poly_instances = e.polynomial()
    poly_shape = f.compile_program(polynomial)
    combined, cross_term = f.fold(poly_shape, *poly_instances[:2], 7)
    incorrect_error = replace(combined, error=(0,) * len(combined.error))
    left, _ = f.fold(poly_shape, *poly_instances[:2], 2)
    right, _ = f.fold(poly_shape, poly_instances[1], poly_instances[2], 3)
    accumulated_nonzero, term = f.fold(poly_shape, left, right, 7)
    wrong_error = tuple((a + 7 * t + 7 * b) % f.P for a, t, b in zip(left.error, term, right.error))
    tamper = {
        "changed_expected_public_input_rejected": not f.verify_execution(poly_shape, poly_instances[0], {"x": 4}, {"result": 52}),
        "changed_expected_output_rejected": not f.verify_execution(poly_shape, poly_instances[0], {"x": 3}, {"result": 53}),
        "omitted_nonlinear_cross_term_rejected": not f.verify_relaxed(poly_shape, incorrect_error),
        "linear_instead_of_squared_error_coefficient_rejected": not f.verify_relaxed(poly_shape, replace(accumulated_nonzero, error=wrong_error)),
    }
    try:
        f.execute(shape, {"state": 10, "delta": 3}, {"enabled": 2})
        tamper["nonboolean_selection_rejected"] = False
    except ValueError:
        tamper["nonboolean_selection_rejected"] = True
    changed_public = [dict(value) for value in public_inputs]
    changed_public[2]["state"] = 999
    changed_instances = list(instances)
    changed_instances[2] = f.execute(shape, changed_public[2], assignments[2][1])
    changed_outputs = [dict(value) for value in expected]
    changed_outputs[2]["next"] = 1024
    tamper["broken_state_continuity_rejected"] = not f.verify_chain(shape, changed_instances, changed_public, changed_outputs, [("next", "state")])
    algebra_still_accepts = f.verify_relaxed(shape, f.fold_sequence(shape, changed_instances, [7, 11, 13])[0])
    if not all(tamper.values()) or not algebra_still_accepts:
        raise AssertionError("registered negative-control result changed")
    receipt = {"schema": "heckefolds.hfc01.receipt.v1", "status": "NATIVE_COMPILER_AND_FOLD_ALGEBRA_VERIFIED",
               "field": f.P, "challenges_are_public_test_constants": list(CHALLENGES),
               "programs": evidence, "native_executions": execution_count,
               "pair_fold_identities": fold_count, "chain_fold_identities": len(terms),
               "controlled_rejections": tamper,
               "broken_chain_relaxed_fold_accepts": algebra_still_accepts,
               "scope": {"witnesses_visible": True, "zero_knowledge": False, "cryptographic_fold_proof": False,
                          "recursive_verifier": False, "cairo_compatibility": False,
                          "hf07_native_gate_comparison": False, "hf08_specialized_backend": False},
               "examples_sha256": f.digest(programs)}
    return receipt, programs


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--check", type=Path)
    parser.add_argument("--examples", type=Path)
    args = parser.parse_args()
    receipt, examples = generate()
    selected = args.output or args.check
    examples_path = args.examples or selected.with_name("examples.json")
    if args.output:
        write_json(args.output, receipt)
        write_json(examples_path, examples)
    else:
        if f.read_json(args.check.read_bytes()) != receipt or f.read_json(examples_path.read_bytes()) != examples:
            raise SystemExit("HFC-01 recorded receipts differ from generated evidence")
    print(json.dumps({"status": "passed", "native_executions": receipt["native_executions"],
                      "pair_fold_identities": receipt["pair_fold_identities"],
                      "chain_fold_identities": receipt["chain_fold_identities"],
                      "controlled_rejections": len(receipt["controlled_rejections"]),
                      "examples_sha256": receipt["examples_sha256"]}, sort_keys=True))


if __name__ == "__main__":
    main()
