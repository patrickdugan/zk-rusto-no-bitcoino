//! Four arithmetic schedules sharing the exact frozen HF03 structured encoding.

use garbled_snark_verifier::{CircuitContext, circuit::TRUE_WIRE};
use crate::{field as f, gates as g, harness::{GateCounts, Profiled}, model::{Prepared, ZERO, ONE}};
use f::E;
use g::W;

use crate::baseline_query::{Built, Stage};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Residual { Dense, Tensor }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boundary { Sparse, Tensor }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule { pub residual: Residual, pub boundary: Boundary }

pub const COMPACT_SCHEDULES: [Schedule;4] = [
    Schedule { residual:Residual::Dense, boundary:Boundary::Sparse },
    Schedule { residual:Residual::Dense, boundary:Boundary::Tensor },
    Schedule { residual:Residual::Tensor, boundary:Boundary::Sparse },
    Schedule { residual:Residual::Tensor, boundary:Boundary::Tensor },
];
impl Schedule {
    pub fn name(self) -> &'static str {
        match (self.residual,self.boundary) {
            (Residual::Dense,Boundary::Sparse)=>"compact_dense_sparse",
            (Residual::Dense,Boundary::Tensor)=>"compact_dense_tensor",
            (Residual::Tensor,Boundary::Sparse)=>"compact_tensor_sparse",
            (Residual::Tensor,Boundary::Tensor)=>"compact_tensor_tensor",
        }
    }
    pub fn residual_name(self) -> &'static str {
        match self.residual { Residual::Dense=>"dense_coefficients",Residual::Tensor=>"tensor" }
    }
    pub fn boundary_name(self) -> &'static str {
        match self.boundary { Boundary::Sparse=>"sparse_interpolation",Boundary::Tensor=>"tensor_equality" }
    }
}

fn mark<C:Profiled>(c:&C,previous:&mut GateCounts,stages:&mut Vec<Stage>,name:&'static str) {
    let now=c.gate_counts(); let delta=now.minus(*previous); *previous=now;
    stages.push(Stage {stage:name,nonfree:delta.nonfree,free:delta.free});
}

fn interpolate<C:CircuitContext>(c:&mut C,values:&[E],point:&[E])->E {
    assert_eq!(values.len(),1usize<<point.len());
    if point.is_empty() { return values[0]; }
    if values.iter().all(|value| *value==f::ext_const(ZERO)) {return f::ext_const(ZERO);}
    let half=values.len()/2;
    let left=interpolate(c,&values[..half],&point[1..]);
    let right=interpolate(c,&values[half..],&point[1..]);
    if left==right {return left;}
    let difference=f::ext_sub(c,&right,&left);
    let weighted=f::ext_mul(c,&difference,&point[0]);
    f::ext_add(c,&left,&weighted)
}

fn time_basis<C:CircuitContext>(c:&mut C,point:&[E],needed:usize)->Vec<E> {
    // Only the prefix referenced by the schedule is live. Known zero padding
    // also folds away in the dense arm's interpolation tree.
    let mut weights=vec![f::ext_const(ONE)];
    for (level,z) in point.iter().enumerate() {
        let remaining=point.len()-level-1;
        let live=needed.div_ceil(1usize<<remaining);
        let one_minus=f::ext_sub(c,&f::ext_const(ONE),z);
        let mut next=Vec::with_capacity(live);
        for value in weights {
            if next.len()<live {next.push(f::ext_mul(c,&value,&one_minus));}
            if next.len()<live {next.push(f::ext_mul(c,&value,z));}
        }
        weights=next;
    }
    weights
}

fn equality_at<C:CircuitContext>(c:&mut C,row:usize,point:&[E])->E {
    let mut value=f::ext_const(ONE);
    for (i,z) in point.iter().enumerate() {
        let factor=if row>>(point.len()-i-1)&1==1 {*z} else {f::ext_sub(c,&f::ext_const(ONE),z)};
        value=f::ext_mul(c,&value,&factor);
    }
    value
}

fn integer(out:&mut Vec<W>,value:usize) {out.extend(g::const_bits(value as u128,64));}
fn tag(out:&mut Vec<W>,value:&str) {integer(out,value.len());out.extend(g::const_bytes(value.as_bytes()));}
fn extensions(out:&mut Vec<W>,values:&[E]) {integer(out,values.len());for value in values {out.extend(f::ext_le_bits(value));}}

pub fn build<C:Profiled>(c:&mut C,p:&Prepared,schedule:Schedule,input:&[W])->Built {
    assert_eq!(input.len(),p.input_bytes.len()*8);
    let count=1+4*p.d+p.size.ilog2() as usize;
    let extension_inputs:Vec<E>=input[..count*192].chunks_exact(192).map(f::ext_from_bits).collect();
    let rho=extension_inputs[0];
    let projection=&extension_inputs[1..1+p.d];
    let boundary=&extension_inputs[1+p.d..1+4*p.d];
    let point=&extension_inputs[1+4*p.d..];
    let state=&input[count*192..];
    let mut previous=c.gate_counts();
    let mut stages=Vec::new();
    let mut valid=TRUE_WIRE;
    for limb in input[..count*192].chunks_exact(64) {
        let ok=f::canonical_check(c,limb); valid=g::and(c,valid,ok);
    }
    mark(c,&mut previous,&mut stages,"input_canonicality");
    let adjoints:Vec<Vec<E>>=p.active.iter().map(|&k| (0..p.d).map(|i| {
        let mut sum=f::ext_const(ZERO);
        for (j,a) in projection.iter().enumerate() {
            let product=f::ext_scale_const(c,a,p.operators[k][j][i]);
            sum=f::ext_add(c,&sum,&product);
        }
        sum
    }).collect()).collect();
    mark(c,&mut previous,&mut stages,"adjoints");
    let mut boundary_value=f::ext_const(ZERO);
    for block in 0..3 {for j in 0..p.d {
        let product=f::ext_scale_const(c,&boundary[block*p.d+j],p.endpoints[block][j]);
        boundary_value=f::ext_add(c,&boundary_value,&product);
    }}
    mark(c,&mut previous,&mut stages,"boundary_claim");
    let mut dense_residual=Vec::new();
    let mut dense_boundary=Vec::new();
    if let Residual::Dense=schedule.residual {
        dense_residual=vec![f::ext_const(ZERO);p.size];
        let mut power=f::ext_const(ONE);
        for r in 1..=p.n {
            for j in 0..p.d {
                let next=f::ext_mul(c,&power,&projection[j]);
                dense_residual[(r+1)*p.d+j]=f::ext_add(c,&dense_residual[(r+1)*p.d+j],&next);
                let prior=f::ext_scale_const(c,&next,p.b[r-1]);
                dense_residual[(r-1)*p.d+j]=f::ext_add(c,&dense_residual[(r-1)*p.d+j],&prior);
                let action=f::ext_mul(c,&power,&adjoints[p.schedule[r-1]][j]);
                dense_residual[r*p.d+j]=f::ext_sub(c,&dense_residual[r*p.d+j],&action);
            }
            if r<p.n {power=f::ext_mul(c,&power,&rho);}
        }
    }
    if let Boundary::Sparse=schedule.boundary {
        // Frozen dense interpolation prunes all-constant-zero branches. Keeping
        // its exact lowering also preserves its HF04 gate-cost baseline.
        dense_boundary=vec![f::ext_const(ZERO);p.size];
        for (block,row) in [0,1,p.n+1].into_iter().enumerate() {
            dense_boundary[row*p.d..(row+1)*p.d].copy_from_slice(&boundary[block*p.d..(block+1)*p.d]);
        }
    }
    mark(c,&mut previous,&mut stages,"form_construction");
    let time_bits=(p.size/p.d).ilog2() as usize;
    let (time,coordinate)=point.split_at(time_bits);
    let residual_mle=match schedule.residual {
        Residual::Dense=>interpolate(c,&dense_residual,point),
        Residual::Tensor=>{
            let weights=time_basis(c,time,p.n+2);
            let mut common=f::ext_const(ZERO);
            let mut by_operator=vec![f::ext_const(ZERO);adjoints.len()];
            let mut power=f::ext_const(ONE);
            for r in 1..=p.n {
                let previous=f::ext_scale_const(c,&weights[r-1],p.b[r-1]);
                let pair=f::ext_add(c,&weights[r+1],&previous);
                let term=f::ext_mul(c,&power,&pair);
                common=f::ext_add(c,&common,&term);
                let action=f::ext_mul(c,&power,&weights[r]);
                let k=p.schedule[r-1];
                by_operator[k]=f::ext_add(c,&by_operator[k],&action);
                if r<p.n {power=f::ext_mul(c,&power,&rho);}
            }
            let projected=interpolate(c,projection,coordinate);
            let mut value=f::ext_mul(c,&common,&projected);
            for (adjoint,weight) in adjoints.iter().zip(by_operator) {
                let evaluated=interpolate(c,adjoint,coordinate);
                let term=f::ext_mul(c,&weight,&evaluated);
                value=f::ext_sub(c,&value,&term);
            }
            value
        }
    };
    mark(c,&mut previous,&mut stages,"residual_mle");
    let boundary_mle=match schedule.boundary {
        Boundary::Sparse=>interpolate(c,&dense_boundary,point),
        Boundary::Tensor=>{
            let mut value=f::ext_const(ZERO);
            for (block,row) in [0,1,p.n+1].into_iter().enumerate() {
                let time_weight=equality_at(c,row,time);
                let spatial=interpolate(c,&boundary[block*p.d..(block+1)*p.d],coordinate);
                let term=f::ext_mul(c,&time_weight,&spatial);
                value=f::ext_add(c,&value,&term);
            }
            value
        }
    };
    mark(c,&mut previous,&mut stages,"boundary_mle");
    let forms={
            let mut residual=Vec::new();tag(&mut residual,"heckefolds/hf03/residual-tensor/v1");
            for x in [p.size,p.d,p.n] {integer(&mut residual,x);}
            residual.extend(f::ext_le_bits(&rho));extensions(&mut residual,projection);
            integer(&mut residual,adjoints.len());for adjoint in &adjoints {extensions(&mut residual,adjoint);}
            integer(&mut residual,p.n);for &index in &p.schedule {integer(&mut residual,index);}
            integer(&mut residual,p.n);for &b in &p.b {residual.extend(g::const_bits(b as u128,64));}
            let mut bd=Vec::new();tag(&mut bd,"heckefolds/hf03/boundary-sparse/v1");
            for x in [p.size,p.d,p.n+1] {integer(&mut bd,x);}
            for block in boundary.chunks_exact(p.d) {extensions(&mut bd,block);}
            vec![residual,bd]
    };
    let mut frame=Vec::new();integer(&mut frame,2);
    for form in forms {integer(&mut frame,form.len()/8);frame.extend(form);}
    extensions(&mut frame,&[f::ext_const(ZERO),boundary_value]);
    assert_eq!(frame.len(),p.frames[1].len()*8);
    let challenge=crate::transcript::absorb_and_squeeze(c,state,p.request.binding.cursor,&frame,120);
    mark(c,&mut previous,&mut stages,"claims_absorption");
    let mut outputs=Vec::new();
    for value in [&residual_mle,&boundary_mle,&boundary_value] {outputs.extend(f::ext_le_bits(value));}
    outputs.extend_from_slice(&challenge);
    let expected_values=[p.request.expected.residual_mle,p.request.expected.boundary_mle,p.request.expected.boundary_value];
    let mut expected:Vec<W>=expected_values.into_iter().flat_map(|value|g::const_bytes(&crate::model::extension_bytes(value))).collect();
    expected.extend(g::const_bytes(&p.squeeze[1]));
    let same=g::equal(c,&outputs,&expected);
    let pass=g::and(c,valid,same);
    mark(c,&mut previous,&mut stages,"fixture_output_checks");
    let mut output=vec![valid,pass];output.extend(outputs);
    let frame_bits=frame.len();output.extend(frame);
    Built {output,stages,frame_bits}
}
