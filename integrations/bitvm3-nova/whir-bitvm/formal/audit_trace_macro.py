#!/usr/bin/env python3
"""Audit the separately compiled TRACE-05C reference module, not Rust equivalence."""

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MODULE = ROOT / "WhirBitvmFormal/TraceMacroRefinement.lean"
AUDIT = ROOT / "TraceMacroAudit.lean"
NS = "WhirBitvmFormal.TraceMacroRefinement."
ALLOWED = {"propext", "Classical.choice", "Quot.sound"}
REPORT = re.compile(
    r"'([^'\n]+)' (?:does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])"
)


def strip_comments(s):
    """Strip nested Lean comments and line comments; this module has no strings."""
    out = []
    i = depth = 0
    while i < len(s):
        if s.startswith("/-", i):
            depth += 1
            out.append(" ")
            i += 2
        elif depth and s.startswith("-/", i):
            depth -= 1
            out.append(" ")
            i += 2
        elif depth:
            out.append("\n" if s[i] == "\n" else " ")
            i += 1
        elif s.startswith("--", i):
            end = s.find("\n", i)
            i = len(s) if end < 0 else end
        else:
            out.append(s[i])
            i += 1
    if depth:
        raise ValueError("unclosed Lean comment")
    return "".join(out)


def inventory(source, audit):
    code = strip_comments(source)
    bad = re.search(r"\b(sorry|sorryAx|admit|axiom|native_decide|unsafe|partial)\b", code)
    if bad:
        raise ValueError("forbidden Lean token: " + bad.group())
    decls = re.findall(r"(?m)^\s*theorem\s+([A-Za-z_][A-Za-z_0-9]*)\b", code)
    names = [NS + n for n in decls]
    requested = re.findall(r"(?m)^\s*#print axioms\s+([\w.]+)\s*$", strip_comments(audit))
    if not names or len(set(names)) != len(names) or names != requested:
        raise ValueError("theorem inventory does not exactly match explicit axiom audit")
    return names


def audit_log(log, expected):
    if "sorryAx" in log or "declaration uses 'sorry'" in log:
        raise ValueError("placeholder dependency")
    results = {}
    for match in REPORT.finditer(log):
        name = match.group(1)
        axioms = sorted(x.strip() for x in (match.group(2) or "").split(",") if x.strip())
        if name in results or set(axioms) - ALLOWED:
            raise ValueError("duplicate or unexpected axiom dependency: " + name)
        results[name] = axioms
    if set(results) != set(expected):
        raise ValueError("missing or unexpected theorem axiom report")
    return results


def selftest():
    name = NS + "canary"
    source = "theorem canary : True := by trivial\n"
    audit = "#print axioms " + name + "\n"
    expected = inventory(source, audit)
    assert audit_log(f"'{name}' does not depend on any axioms\n", expected) == {name: []}
    assert audit_log(f"'{name}' depends on axioms: [propext,\n Classical.choice]\n", expected)[name] == ["Classical.choice", "propext"]
    cases = [
        lambda: inventory("theorem canary : True := by sorry\n", audit),
        lambda: inventory(source, ""),
        lambda: audit_log("", expected),
        lambda: audit_log(f"'{name}' depends on axioms: [Custom.trustMe]\n", expected),
        lambda: audit_log(f"'{name}' depends on axioms: [sorryAx]\n", expected),
        lambda: audit_log(f"'{name}' depends on axioms: [Lean.ofReduceBool]\n", expected),
        lambda: audit_log(f"'{name}' does not depend on any axioms\n" * 2, expected),
    ]
    for check in cases:
        try:
            check()
        except ValueError:
            continue
        raise AssertionError("negative audit canary was accepted")
    return len(cases)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", type=Path)
    ap.add_argument("--version", type=Path)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    canaries = selftest()
    expected = inventory(MODULE.read_text(encoding="utf-8"), AUDIT.read_text(encoding="utf-8"))
    if args.log is None:
        print(json.dumps({"source_theorems": len(expected), "negative_audit_canaries": canaries, "compiler_verified": False}))
        return
    if args.version is None or args.out is None:
        ap.error("--log requires --version and --out")
    version = args.version.read_text(encoding="utf-8").strip()
    if "version 4.19.0," not in version or "commit 6caaee842e94" not in version:
        raise ValueError("unexpected Lean compiler version: " + version)
    results = audit_log(args.log.read_text(encoding="utf-8"), expected)
    receipt = {
        "schema": "whir-trace05c/lean-macro-audit/v1",
        "compiler": version,
        "source_theorems": len(expected),
        "audited_theorems": results,
        "negative_audit_canaries": canaries,
        "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in (MODULE, AUDIT, Path(__file__).resolve())},
        "formal_macro_reference_verified": True,
        "formal_implementation_refinement": False,
        "production_ready": False,
    }
    args.out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Audited {len(expected)} theorems; {canaries} negative audit canaries passed.")


if __name__ == "__main__":
    main()
