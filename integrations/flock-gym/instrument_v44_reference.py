#!/usr/bin/env python3
"""Add V44 matrix diagnostics and owning-CSC certification to the V43 capture."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
UPSTREAM = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"
assert len(sys.argv) in (2, 3), "usage: instrument_v44_reference.py FLOCK_CHECKOUT [--after-v43]"
root = Path(sys.argv[1])
assert subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() == UPSTREAM
if len(sys.argv) == 2:
    subprocess.run([sys.executable, str(HERE / "instrument_v43_reference.py"), str(root)], check=True)
else:
    assert sys.argv[2] == "--after-v43"


def once(text, old, new):
    assert text.count(old) == 1, (old, text.count(old))
    return text.replace(old, new)


# Reuse the existing bounded parsers and complete symbolic certificates. These
# methods inspect the actual immutable CSC and leave its evaluator unchanged.
dag = (HERE / "dag_contract.rs").read_text()
dag = dag[dag.index("const PQGC_DAG_ZERO:"):dag.index("    fn evaluate(&self,u:&[F128])")]
dag += "}\n"
rank = (HERE / "rank_contract.rs").read_text()
rank = rank[rank.index("const PQGC_RANK_N:"):rank.index("    fn marginal(id:usize")]
rank += "}\n"
p = root / "crates/flock-core/src/lincheck.rs"
s = p.read_text()
assert "PQGC_V44_MATRIX_ENABLE" not in s
p.write_text(s + "\n" + dag + "\n" + rank + "\n" + (HERE / "matrix_capture_v44.rs").read_text())

p = root / "crates/flock-core/src/lincheck/union.rs"
s = p.read_text()
s = once(s,
    "        let pqgc_v43_rhs = inner_product(&comb_partial, &self.z_partial);",
    """        let pqgc_v43_rhs = inner_product(&comb_partial, &self.z_partial);
        #[cfg(feature="hash-count")]
        crate::lincheck::pqgc_v44_matrix_capture(&comb_partial, pqgc_v43_rhs);""")
p.write_text(s)

bench = (HERE / "native_lincheck_v43.rs").read_text()
bench = once(bench, "    save_lincheck_capture(&dir, &proof.lincheck);",
    """    pqgc_v44_matrix_cases(&setup, &dir);
    save_lincheck_capture(&dir, &proof.lincheck);""")
bench += "\n" + (HERE / "native_matrix_v44.rs").read_text()
(root / "crates/flock-prover/benches/verifier_hash_count.rs").write_text(bench)
print("V44 native matrix endpoint and exact owning-CSC certificates installed")
