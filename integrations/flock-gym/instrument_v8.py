#!/usr/bin/env python3
"""Warm static CSC supports and factor the existing authenticated opening sum."""
from pathlib import Path
from instrument import once, UPSTREAM
import subprocess,sys
root=Path(sys.argv[1])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==UPSTREAM

p=root/"crates/flock-core/src/lincheck.rs"
s=p.read_text()
s=once(s,"    b_rows: Vec<u32>,\n    /// Constant-wire pin", """    b_rows: Vec<u32>,
    pqgc_support_plan: std::sync::OnceLock<PqgcSupportPlan>,
    /// Constant-wire pin""")
s=once(s,"            b_rows,\n            const_pin: None,","""            b_rows,
            pqgc_support_plan: std::sync::OnceLock::new(),
            const_pin: None,""")
start=s.index("fn pqgc_supports<'a>(")
end=s.index("impl CscCircuit {",start)
s=s[:start]+"""#[derive(Clone)]
struct PqgcSupportPlan {
    ai: Vec<Option<usize>>,
    ag: Vec<(usize,usize)>,
    bi: Vec<Option<usize>>,
    bg: Vec<(usize,usize)>,
    live: Vec<bool>,
}
fn pqgc_support_ranges(ptr:&[u32], rows:&[u32]) -> (Vec<Option<usize>>,Vec<(usize,usize)>) {
    use std::collections::HashMap;
    let mut dict:HashMap<&[u32],usize>=HashMap::new();
    let mut ids=Vec::with_capacity(ptr.len()-1);
    let mut groups=Vec::new();
    for c in 0..ptr.len()-1 {
        let lo=ptr[c] as usize;let hi=ptr[c+1] as usize;
        let slice=&rows[lo..hi];
        if slice.is_empty(){ids.push(None);continue;}
        let id=*dict.entry(slice).or_insert_with(||{let i=groups.len();groups.push((lo,hi));i});
        ids.push(Some(id));
    }
    (ids,groups)
}
impl CscCircuit {
    fn pqgc_plan(&self)->&PqgcSupportPlan {
        self.pqgc_support_plan.get_or_init(||{
            let (ai,ag)=pqgc_support_ranges(&self.a_col_ptr,&self.a_rows);
            let (bi,bg)=pqgc_support_ranges(&self.b_col_ptr,&self.b_rows);
            let mut live=vec![false;self.n_cols];
            for &i in self.a_rows.iter().chain(&self.b_rows){live[i as usize]=true;}
            PqgcSupportPlan{ai,ag,bi,bg,live}
        })
    }
    pub fn pqgc_warm_support_plan(&self){let _=self.pqgc_plan();}
}
"""+s[end:]
s=once(s,'''        let (ai,ag)=pqgc_supports(&self.a_col_ptr,&self.a_rows);
        let (bi,bg)=pqgc_supports(&self.b_col_ptr,&self.b_rows);
        let mut live=vec![false;n];
        for &i in self.a_rows.iter().chain(&self.b_rows){live[i as usize]=true;}
''','''        let PqgcSupportPlan{ai,ag,bi,bg,live}=self.pqgc_plan();
''')
s=once(s,"let u=pqgc_sparse_weights(seed,row,&live);","let u=pqgc_sparse_weights(seed,row,live);")
s=once(s,"let av:Vec<F128>=ag.iter().map(|s|gather_sum(s,&u)).collect();","let av:Vec<F128>=ag.iter().map(|&(lo,hi)|gather_sum(&self.a_rows[lo..hi],&u)).collect();")
s=once(s,"let bv:Vec<F128>=bg.iter().map(|s|gather_sum(s,&u)).collect();","let bv:Vec<F128>=bg.iter().map(|&(lo,hi)|gather_sum(&self.b_rows[lo..hi],&u)).collect();")
p.write_text(s)

p=root/"crates/flock-field/src/gf2_128.rs"
s=p.read_text()
s=once(s,"pub mod op_count {\n","""pub mod op_count {
    pub static PQGC_LANE_MEASURE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub static PQGC_LANE_FACTOR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    pub static PQGC_LANE_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_LANE_WORDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_LANE_ROWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_LANE_LIVE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_LANE_BODY_MULS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
""")
p.write_text(s)

p=root/"crates/flock-core/src/pcs/ligerito/extension.rs"
s=p.read_text()
start=s.index("pub(super) fn induce_enforced_sum(")
end=s.index("\n#[cfg(test)]",start)
part=s[start:end]
part=once(part,"    opened_rows\n        .par_iter()", """    #[cfg(feature="mul-count")]
    let factored=crate::field::gf2_128::op_count::PQGC_LANE_FACTOR.load(Ordering::Relaxed);
    #[cfg(not(feature="mul-count"))]
    let factored=false;
    let rows=opened_rows.len().min(row_weights.len());
    let live=opened_rows[..rows].iter().map(Vec::len).max().unwrap_or(0);
    assert!(live<=lane_weights.len());
    #[cfg(feature="mul-count")]
    let start=crate::field::gf2_128::op_count::snapshot().native_muls;
    let result=if factored {
        // Contract the authenticated base-field rows FIRST. F256 lane weights
        // are applied only once per live lane; lengths are public shape.
        let mut sums=vec![F128::ZERO;live];
        for (row,&rw) in opened_rows.iter().zip(&row_weights) {
            for (acc,&word) in sums.iter_mut().zip(row) {*acc+=word*rw;}
        }
        sums.iter().zip(&lane_weights).fold(F256::ZERO,|acc,(&s,&w)|acc+w*s)
    } else {
    opened_rows
        .par_iter()""")
part=once(part,"        .reduce(|| F256::ZERO, |a, b| a + b)\n}", """        .reduce(|| F256::ZERO, |a, b| a + b)
    };
    #[cfg(feature="mul-count")]
    if crate::field::gf2_128::op_count::PQGC_LANE_MEASURE.load(Ordering::Relaxed) {
        use crate::field::gf2_128::op_count::*;
        let words=opened_rows[..rows].iter().map(Vec::len).sum::<usize>() as u64;
        let body=snapshot().native_muls-start;
        let expected=if factored{words+2*live as u64}else{2*words+2*rows as u64};
        assert_eq!(body,expected,"lane contraction base multiplication count");
        PQGC_LANE_CALLS.fetch_add(1,Ordering::Relaxed);
        PQGC_LANE_WORDS.fetch_add(words,Ordering::Relaxed);
        PQGC_LANE_ROWS.fetch_add(rows as u64,Ordering::Relaxed);
        PQGC_LANE_LIVE.fetch_add(live as u64,Ordering::Relaxed);
        PQGC_LANE_BODY_MULS.fetch_add(body,Ordering::Relaxed);
    }
    result
}""")
p.write_text(s[:start]+part+s[end:])
p=root/"crates/flock-core/src/pcs/ligerito.rs"
s=p.read_text()
s=once(s,"pub(crate) mod extension;","""pub(crate) mod extension;
#[cfg(feature="mul-count")]
pub fn pqgc_lane_test(rows:&[Vec<F128>],point:&[crate::field::F256],alpha:&[F128])->crate::field::F256 {
    extension::induce_enforced_sum(rows,point,alpha)
}""")
p.write_text(s)
p=root/"crates/flock-prover/benches/verifier_hash_count.rs"
p.write_text(Path(__file__).with_name("native_profile_v8.rs").read_text())
print("V8 CSC support cache and exact lane contraction installed")
