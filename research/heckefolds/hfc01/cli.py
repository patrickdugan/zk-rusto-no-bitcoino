"""Plan, execute, and directly verify HFC-01 circuits with visible witnesses."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import sys

from . import framework as f


EXECUTION_SCHEMA = "heckefolds.hfc01.native-execution.v1"


def read_file(path):
    """Reject large or nonregular files; cap reads even if a file grows."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > f.MAX_BYTES:
            raise ValueError("input must be a regular JSON file of at most 1 MiB")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            payload = stream.read(f.MAX_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(payload) > f.MAX_BYTES:
        raise ValueError("input grew beyond the 1 MiB bound")
    return f.read_json(payload)


def write_file(path, document):
    payload = f.canonical_bytes(document) + b"\n"
    if len(payload) > f.MAX_BYTES:
        raise ValueError("output exceeds the 1 MiB bound")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)


def execution_document(shape, instance):
    return {"schema": EXECUTION_SCHEMA, "verification_kind": "native_full_witness",
            "instance": instance.document(), "outputs": f.output_values(shape, instance)}


def parse_execution(shape, document):
    if type(document) is dict and document.get("schema") == f.INSTANCE_SCHEMA:
        return f.parse_instance(shape, document)
    f.exact_keys(document, ("schema", "verification_kind", "instance", "outputs"), "native execution")
    if document["schema"] != EXECUTION_SCHEMA or document["verification_kind"] != "native_full_witness":
        raise ValueError("unsupported native execution schema")
    instance = f.parse_instance(shape, document["instance"])
    f.exact_keys(document["outputs"], (key for key, _ in shape.outputs), "execution outputs")
    declared = {key: f.canonical(value) for key, value in document["outputs"].items()}
    if declared != f.output_values(shape, instance):
        raise ValueError("execution output envelope differs from witness slots")
    return instance


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="compile public source and count sparse R1CS rows")
    plan.add_argument("--program", type=Path, required=True)
    plan.add_argument("--output", type=Path, required=True)
    execute = commands.add_parser("execute", help="write the complete visible native witness and outputs")
    execute.add_argument("--program", type=Path, required=True)
    execute.add_argument("--public", type=Path, required=True)
    execute.add_argument("--private", type=Path, required=True)
    execute.add_argument("--output", type=Path, required=True)
    verify = commands.add_parser("verify", help="check every row against independently supplied expected public values")
    verify.add_argument("--program", type=Path, required=True)
    verify.add_argument("--instance", type=Path, required=True)
    verify.add_argument("--expected-public", type=Path, required=True)
    verify.add_argument("--expected-outputs", type=Path, required=True)
    verify.add_argument("--output", type=Path)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        program = read_file(args.program)
        if args.command == "plan":
            write_file(args.output, f.plan(program))
        else:
            shape = f.compile_program(program)
            if args.command == "execute":
                instance = f.execute(shape, read_file(args.public), read_file(args.private))
                write_file(args.output, execution_document(shape, instance))
            else:
                instance = parse_execution(shape, read_file(args.instance))
                verified = f.verify_execution(shape, instance, read_file(args.expected_public),
                                               read_file(args.expected_outputs))
                result = {"schema": "heckefolds.hfc01.native-verification.v1",
                          "verification_kind": "native_full_witness",
                          "verified": verified, "shape_digest": shape.shape_digest}
                if args.output:
                    write_file(args.output, result)
                print(json.dumps(result, sort_keys=True))
                return 0 if verified else 1
        print(json.dumps({"status": "written", "command": args.command,
                          "output": str(args.output)}, sort_keys=True))
        return 0
    except (ValueError, OSError, TypeError, KeyError) as error:
        print(json.dumps({"status": "rejected", "command": args.command,
                          "error": str(error)}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
