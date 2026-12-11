#!/usr/bin/env python3
"""Install Stage 3 (V47) full-composition native verification suite on top of V46."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
UPSTREAM = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
assert len(sys.argv) in (2, 3), "usage: instrument_v47_reference.py FLOCK_CHECKOUT [--after-v46]"
root = Path(sys.argv[1])
assert subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() == UPSTREAM
if len(sys.argv) == 2:
    subprocess.run([sys.executable, str(HERE / "instrument_v46_reference.py"), str(root)], check=True)
else:
    assert sys.argv[2] == "--after-v46"


def once(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)


bench_path = root / "crates/flock-prover/benches/verifier_hash_count.rs"
bench = bench_path.read_text()
bench = once(
    bench,
    "    pqgc_v46_merged_assist_cases(&setup, &commitment, &proof, domain, &dir);",
    """    pqgc_v46_merged_assist_cases(&setup, &commitment, &proof, domain, &dir);
    pqgc_v47_full_composition_cases(&setup, &commitment, &proof, domain, &dir);""",
)
bench += "\n" + (HERE / "native_full_v47.rs").read_text()
bench_path.write_text(bench)
print("V47 Stage 3 full-composition native verification suite installed")
