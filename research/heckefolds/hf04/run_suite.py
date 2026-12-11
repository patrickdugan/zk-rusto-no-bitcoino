"""Run, validate, and replay the paired HF-04 circuit component receipts."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from research.heckefolds.hf04.prepare_requests import json_bytes


STAGES = ("input_canonicality", "adjoints", "boundary_claim", "form_construction",
          "residual_mle", "boundary_mle", "claims_absorption", "fixture_output_checks")
COMPILER_PIN = "af374b4a5bb5a805ecaea749c61ff446986e8f10"
WHIR_PIN = "6f8c499e64d004a9cff98f25e904939f96842780"


def integer(value):
    if type(value) is not int or value < 0:
        raise ValueError("gate count must be a nonnegative integer")
    return value


def require_controlled_rejection(exit_code, stderr):
    if type(exit_code) is not int or exit_code != 1:
        raise ValueError("rejection must use controlled exit code 1")
    if not isinstance(stderr, str) or not stderr.startswith("HF04 error:"):
        raise ValueError("rejection must carry the adapter's controlled-error diagnostic")


def validate_receipt(request_bytes, receipt):
    request = json.loads(request_bytes)
    if receipt.get("schema") != "heckefolds.hf04.circuit-receipt.v1":
        raise ValueError("wrong receipt schema")
    if receipt.get("request_sha256") != sha256(request_bytes).hexdigest():
        raise ValueError("request digest mismatch")
    if receipt.get("label") != request["statement"]["label"]:
        raise ValueError("request label mismatch")
    if receipt.get("fixture_kind") != request["fixture_kind"]:
        raise ValueError("fixture kind mismatch")
    if receipt.get("compiler_pin") != COMPILER_PIN or receipt.get("whir_semantics_pin") != WHIR_PIN:
        raise ValueError("backend source pins differ")
    if receipt.get("native_reference_checked") is not True:
        raise ValueError("native reference comparison absent")
    if set(receipt.get("arms", {})) != {"dense", "structured"}:
        raise ValueError("both query arms are required")
    d = len(request["statement"]["operators"][0])
    n = len(request["statement"]["schedule"])
    N = (1 << (n+1).bit_length()) * d
    if (receipt.get("dimension"), receipt.get("transitions"), receipt.get("padded_words")) != (d, n, N):
        raise ValueError("public shape mismatch")
    if receipt.get("active_operator_count") != len(set(request["statement"]["schedule"])):
        raise ValueError("active operator count mismatch")
    extension_inputs = 1 + 4*d + N.bit_length()-1
    if receipt.get("dynamic_input_bits") != 192*extension_inputs+1600:
        raise ValueError("dynamic input count mismatch")
    if receipt.get("canonical_field_input_limbs") != 3*extension_inputs:
        raise ValueError("canonical input coverage mismatch")
    transcript = receipt.get("transcript", {})
    expected_transcript = {"algorithm": "TurboSHAKE128", "rate_bytes": 168, "rounds": 12,
                           "domain_byte": 31, "squeeze_bytes": 120, "state_input_bytes": 200,
                           "incoming_cursor": request["binding"]["cursor"],
                           "challenge_field_reduction_included": False}
    if transcript != expected_transcript:
        raise ValueError("transcript parameters or scope mismatch")
    for mode, arm in receipt["arms"].items():
        if (arm.get("claims_bytes") != request["expected"][f"{mode}_claims_bytes"]
                or arm.get("claims_sha256") != request["expected"][f"{mode}_claims_sha256"]
                or arm.get("challenge_hex") != request["binding"][f"{mode}_challenge_hex"]):
            raise ValueError("exact Claims or challenge output mismatch")
        stages = arm.get("stages", [])
        if tuple(stage.get("stage") for stage in stages) != STAGES:
            raise ValueError("stage ledger is incomplete or reordered")
        for kind in ("nonfree", "free"):
            if sum(integer(stage[kind]) for stage in stages) != integer(arm["gate_counts"][kind]):
                raise ValueError("stage gate counts do not sum to the total")
        execution = arm.get("execution", {})
        if request["execute"]:
            if any(execution.get(key) is not True for key in ("performed", "output_matches", "gate_counts_match")):
                raise ValueError("bounded circuit execution or exact count comparison failed")
        elif execution.get("performed") is not False:
            raise ValueError("large fixture execution scope differs from the registered suite")
        elif execution.get("output_matches") is not None or execution.get("gate_counts_match") is not None:
            raise ValueError("unexecuted fixture cannot claim an execution comparison")
    return receipt


def semantic_receipt(receipt):
    """Fields expected to remain exact across hardware and replay times."""
    result = deepcopy(receipt)
    for arm in result["arms"].values():
        arm.pop("count_seconds", None)
        arm.pop("execute_seconds", None)
    return result


def negative_requests(base):
    def changed(label, mutate):
        item = deepcopy(base)
        mutate(item)
        return label, item

    yield changed("stale_residual_mle", lambda x: x["expected"]["residual_mle"].__setitem__(0, (x["expected"]["residual_mle"][0]+1) % 18446744069414584321))
    yield changed("stale_boundary_mle", lambda x: x["expected"]["boundary_mle"].__setitem__(0, (x["expected"]["boundary_mle"][0]+1) % 18446744069414584321))
    yield changed("stale_dense_claims_digest", lambda x: x["expected"].__setitem__("dense_claims_sha256", "00"*32))
    yield changed("stale_structured_claims_digest", lambda x: x["expected"].__setitem__("structured_claims_sha256", "00"*32))
    yield changed("stale_dense_squeeze", lambda x: x["binding"].__setitem__("dense_challenge_hex", "00"*120))
    yield changed("stale_structured_squeeze", lambda x: x["binding"].__setitem__("structured_challenge_hex", "00"*120))
    yield changed("invalid_cursor", lambda x: x["binding"].__setitem__("cursor", 168))
    yield changed("noncanonical_challenge", lambda x: x["challenges"]["rho"].__setitem__(0, 18446744069414584321))

    def flip_state(item):
        state = bytearray.fromhex(item["binding"]["incoming_state_hex"])
        state[0] ^= 1
        item["binding"]["incoming_state_hex"] = state.hex()

    yield changed("changed_retained_state", flip_state)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--requests", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    binary = str(args.binary.resolve())
    args.output.mkdir(parents=True, exist_ok=True)
    index = json.loads((args.requests / "index.json").read_text())
    if len({entry["file"] for entry in index}) != len(index):
        raise ValueError("duplicate request files")
    entries = []
    for entry in index:
        name = entry["file"]
        if Path(name).name != name or "\\" in name:
            raise ValueError("request filename must be a basename")
        request_path = args.requests / name
        request_bytes = request_path.read_bytes()
        if sha256(request_bytes).hexdigest() != entry["sha256"]:
            raise ValueError("request index digest mismatch")
        request = json.loads(request_bytes)
        if entry["execute"] is not request["execute"]:
            raise ValueError("execution selection mismatch")
        output_path = args.output / (request_path.stem + ".receipt.json")
        command = "--execute" if request["execute"] else "--compare"
        subprocess.run([binary, command, str(request_path), str(output_path)], check=True)
        receipt = validate_receipt(request_bytes, json.loads(output_path.read_text()))
        if args.replay:
            previous = validate_receipt(request_bytes, json.loads((args.replay / output_path.name).read_text()))
            if semantic_receipt(receipt) != semantic_receipt(previous):
                raise ValueError(f"replayed circuit receipt differs: {name}")
        entries.append({"request": name, "receipt": output_path.name, "execute": request["execute"]})
        print(f"HF-04: validated both arms of {request_path.stem}", flush=True)
    base = json.loads((args.requests / "fixture-high-limbs-d1-n1.json").read_text())
    negatives = []
    with TemporaryDirectory(prefix="hf04-rejections-") as temp:
        for label, request in negative_requests(base):
            path = Path(temp) / (label + ".json")
            path.write_bytes(json_bytes(request))
            run = subprocess.run([binary, "--compare", str(path), str(Path(temp)/"out.json")],
                                 capture_output=True, text=True, timeout=90)
            require_controlled_rejection(run.returncode, run.stderr.strip())
            negatives.append({"case": label, "exit_code": run.returncode,
                              "stderr": run.stderr.strip()[-2000:]})
    suite = {"schema": "heckefolds.hf04.circuit-suite.v1", "entries": entries,
             "fixture_rejections": negatives,
             "rejection_scope": "malformed-input and stale-oracle harness checks; excludes WHIR forgery testing"}
    (args.output / "suite.json").write_bytes(json_bytes(suite))
    print(f"HF-04: {len(entries)} paired fixtures and {len(negatives)} harness rejections passed")


if __name__ == "__main__":
    main()
