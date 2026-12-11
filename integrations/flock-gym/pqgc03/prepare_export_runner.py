#!/usr/bin/env python3
"""Derive a public-artifact exporter from the hash-pinned PQGC-02 runner.

The original tournament source is read without modification. The generated
Rust binary still requires the pinned whir-bitvm/GSV workspace and compiled
F6 or F2 fixture inputs. This command does not produce ciphertext by itself.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "pqgc02/entrants/garblers/pqgc02_garble.rs"
BRIDGE = HERE / "export_bridge.rs"
SOURCE_SHA256 = "f628615a3fbea8b03b5b4c0c68e6b0ec9bef445b09db64caa9cdc5ce914bae84"
INSERTION_MARKER = "    fs::remove_file(path).unwrap();"
AUDIT_MARKER = "    let mut audit = physical_audit(&loaded, &fixtures, &s);"
AUDIT_HOOK = r'''
    // A matching gate count alone cannot identify a circuit. Bind export to
    // the audited expanded netlist before creating any exportable trial.
    if std::env::var_os("PQGC03_EXPORT_DIR").is_some() {
        assert_eq!(loaded.mode, "full-composition", "PQGC03 exports require full-composition mode");
        let expected_netlist = match (s.gates, s.ands) {
            (1_230_788_482, 63_356_851) => "ec49545782dc56e12ff034da70475c7c476f5de6d46ef33c422c6aa4675e48fa",
            (1_270_465_374, 65_495_365) => "feb0194ef5a4bd2c303123c5b8d6f9aaa6bca39b90dfa754a61743096ad0f264",
            _ => panic!("PQGC03 exports require the frozen F6 or F2 geometry"),
        };
        assert_eq!(
            audit["expanded_netlist_sha256"].as_str(), Some(expected_netlist),
            "PQGC03 export circuit differs from the frozen F6/F2 expanded netlist"
        );
    }
'''
EXPORT_HOOK = r'''
    // Retain public artifacts only after this trial's integrity/evaluation checks.
    // The report's acceptance bit remains a producer assertion.
    if let Some(export_root) = std::env::var_os("PQGC03_EXPORT_DIR") {
        assert_eq!(loaded.mode, "full-composition", "PQGC03 exports require full-composition mode");
        assert!(
            matches!((s.gates, s.ands), (1_230_788_482, 63_356_851) | (1_270_465_374, 65_495_365)),
            "PQGC03 exports require the frozen F6 or F2 geometry"
        );
        let public = pqgc03_export::PublicReceipt {
            producer_session_id: &session_id_sha,
            ciphertext_sha256: &ciphertext_sha,
            ciphertext_bytes: ct.count * 16,
            gates: s.gates,
            ands: ct.count,
            input_sha256: &f.input_sha,
            output_sha256: &f.output_sha,
            acceptance: f.output[accept_bit],
        };
        pqgc03_export::export_ciphertext(&path, Path::new(&export_root), &public)
            .expect("PQGC03 public export failed; original ciphertext retained");
    }
'''


def generate(source: Path = SOURCE, bridge: Path = BRIDGE) -> tuple[bytes, dict[str, str]]:
    raw = source.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SOURCE_SHA256:
        raise ValueError(f"frozen runner digest mismatch: {digest}")
    text = raw.decode("utf-8")
    if text.count(INSERTION_MARKER) != 1:
        raise ValueError("frozen runner deletion marker is not unique")
    if text.count(AUDIT_MARKER) != 1:
        raise ValueError("frozen runner physical audit marker is not unique")
    helper = bridge.read_bytes()
    # All frozen code, including the circuit builder, remains byte-for-byte
    # unchanged apart from export admission after the physical audit and
    # retention immediately before ciphertext deletion.
    generated = (
        text.replace(AUDIT_MARKER, AUDIT_MARKER + AUDIT_HOOK, 1)
        .replace(INSERTION_MARKER, EXPORT_HOOK + INSERTION_MARKER, 1)
        + "\nmod pqgc03_export {\n"
        + helper.decode("utf-8")
        + "\n}\n"
    ).encode("utf-8")
    return generated, {
        "schema": "pqgc03-export-runner-build/v1",
        "source_sha256": digest,
        "bridge_sha256": hashlib.sha256(helper).hexdigest(),
        "generated_sha256": hashlib.sha256(generated).hexdigest(),
    }


def write_new(path: Path, raw: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=SOURCE, help="source must match the frozen SHA-256")
    parser.add_argument("--output", type=Path, help="new .rs path inside the existing whir-bitvm src/bin directory")
    parser.add_argument("--check", action="store_true", help="verify and report build hashes without writing a file")
    args = parser.parse_args()
    if args.check == (args.output is not None):
        parser.error("choose exactly one of --output and --check")
    try:
        raw, record = generate(args.source)
        if args.output is not None:
            write_new(args.output, raw)
        print(json.dumps(record, sort_keys=True))
    except (OSError, ValueError, UnicodeError) as exc:
        parser.exit(2, f"pqgc03 export-runner: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
