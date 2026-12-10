#!/usr/bin/env python3
"""V28 check actual residual schedule, native counters and fixed query columns."""
from pathlib import Path
from instrument import once, UPSTREAM
import sys, subprocess
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM
p=root/"crates/flock-core/src/pcs/ligerito.rs"
s=p.read_text()
s=once(s,"pub static PQGC_CAP_LEVELS: std::sync::Mutex<Vec<String>> =",r"""#[cfg(all(feature="hash-count",feature="mul-count"))]
pub static PQGC_RESIDUAL_SHAPES:std::sync::Mutex<Vec<String>>=std::sync::Mutex::new(Vec::new());
#[cfg(feature="hash-count")]
pub static PQGC_CAP_LEVELS: std::sync::Mutex<Vec<String>> =""")
p.write_text(s)
p=root/"crates/flock-core/src/pcs/ligerito/extension.rs"
s=p.read_text()
s=once(s,"                let values = induced_basis_at_residual(",r"""                #[cfg(all(feature="hash-count",feature="mul-count"))]
                let pqgc_before=pqgc_residual_snapshot();
                let values = induced_basis_at_residual(""")
s=once(s,"                let scale = coordinate_factor_product(&level_challenges, context.start_level)",r"""                #[cfg(all(feature="hash-count",feature="mul-count"))]
                pqgc_residual_capture(pqgc_before,context,fixed.len(),extension_dim,strat(context.start_level));
                let scale = coordinate_factor_product(&level_challenges, context.start_level)""")
s+="\n"+Path(__file__).with_name("residual_capture_v28.rs").read_text()
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
s=p.read_text()
s=once(s,"PQGC_CAP_CAPTURE,PQGC_CAP_LEVELS};","PQGC_CAP_CAPTURE,PQGC_CAP_LEVELS,PQGC_RESIDUAL_SHAPES};")
s=once(s,"    PQGC_CAP_LEVELS.lock().unwrap().clear();","    PQGC_CAP_LEVELS.lock().unwrap().clear();\n    PQGC_RESIDUAL_SHAPES.lock().unwrap().clear();")
s=once(s,'    let cap_json=cap_levels.join(",");',r"""    let cap_json=cap_levels.join(",");
    let residual_rows=std::mem::take(&mut *PQGC_RESIDUAL_SHAPES.lock().unwrap());
    assert_eq!(residual_rows.len(),3);
    let residual_json=residual_rows.join(",");""")
s=once(s,'"pqgc01b-native-cap-top-sharing/v26"','"pqgc01b-native-restricted-query/v28"')
s=once(s,r'        format!("\"cap_levels\":[{cap_json}]"),',r"""        format!("\"cap_levels\":[{cap_json}]"),
        format!("\"residual_shapes\":[{residual_json}]"),""")
p.write_text(s)
print("V28 native residual source-site capture installed")
