#!/usr/bin/env python3
"""Derive the bounded private export and separate evaluator from frozen PQGC03.

The generated native binary uses the unchanged F6/F2 circuit builder. Private
active labels are written only to an operator-owned ephemeral directory.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
PQGC03 = HERE.parents[1] / "pqgc03"
SOURCE = PQGC03.parent / "pqgc02/entrants/garblers/pqgc02_garble.rs"
BRIDGE = HERE / "split_bridge.rs"
PQGC03_GENERATED_SHA256 = "d0889cdb70bebf350a0576c89ec524859fd0c3edcd9bcccbf50c21595af6e636"
PRIVATE_HOOK = r'''
    // The selected labels stay in an ephemeral private directory. Public
    // binding hashes identify this package without publishing its contents.
    if let Some(private_root) = std::env::var_os("PQGC04_PRIVATE_EXPORT_DIR") {
        let public_root = std::env::var_os("PQGC03_EXPORT_DIR").expect("public export directory required");
        let context = std::env::var("PQGC04_CONTEXT_SHA256").expect("context required");
        pqgc04_split::export_private(
            Path::new(&public_root), Path::new(&private_root), &context,
            loaded, s, f, accept_bit, &g, salt, &tree, &output_commits,
            &session_id_sha, &ciphertext_sha,
        ).expect("private evaluator export failed");
    }
'''
DISPATCH = r'''
fn main() {
    // Frozen assertions can compare labels. Their Debug output must never
    // enter a hosted log, including failures in the original garbler path.
    std::panic::set_hook(Box::new(|_| eprintln!("pqgc04 native failure")));
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|x| x == "evaluate-session") {
        if let Err(code) = pqgc04_split::evaluate_cli(&args) {
            eprintln!("PQGC04_ERROR {}", code);
            std::process::exit(2);
        }
    } else {
        if let Err(code) = pqgc04_split::check_export_environment() {
            eprintln!("PQGC04_ERROR {}", code);
            std::process::exit(2);
        }
        frozen_main();
    }
}
'''


def prior_generator():
    spec = importlib.util.spec_from_file_location("pqgc03_export_codegen", PQGC03 / "prepare_export_runner.py")
    if spec is None or spec.loader is None:
        raise ValueError("PQGC03 generator unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def generate(source: Path = SOURCE, bridge: Path = BRIDGE) -> tuple[bytes, dict[str, str]]:
    prior = prior_generator()
    base, base_record = prior.generate(source)
    if hashlib.sha256(base).hexdigest() != PQGC03_GENERATED_SHA256:
        raise ValueError("frozen PQGC03 generated source mismatch")
    text = base.decode("utf-8")
    if text.count("fn main() {") != 1 or text.count(prior.INSERTION_MARKER) != 1:
        raise ValueError("frozen entry/export markers are not unique")
    helper = bridge.read_bytes()
    generated = (
        text.replace("fn main() {", "fn frozen_main() {", 1)
        .replace(prior.INSERTION_MARKER, PRIVATE_HOOK + prior.INSERTION_MARKER, 1)
        + "\nmod pqgc04_split {\n" + helper.decode("utf-8") + "\n}\n" + DISPATCH
    ).encode("utf-8")
    return generated, {
        "schema": "pqgc04-split-runner-build/v1",
        "source_sha256": base_record["source_sha256"],
        "pqgc03_generated_sha256": hashlib.sha256(base).hexdigest(),
        "bridge_sha256": hashlib.sha256(helper).hexdigest(),
        "generated_sha256": hashlib.sha256(generated).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=SOURCE)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check == (args.output is not None):
        parser.error("choose exactly one of --check and --output")
    try:
        raw, record = generate(args.source)
        if args.output is not None:
            prior_generator().write_new(args.output, raw)
        print(json.dumps(record, sort_keys=True))
    except (OSError, ValueError, UnicodeError) as exc:
        parser.exit(2, f"pqgc04 split-runner: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
