//! Bounded public requests and the byte-exact HF03 form encodings.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use crate::field::{P, eadd, esub, emul, escale};

pub type V = [u64; 3];
pub const ZERO: V = [0, 0, 0];
pub const ONE: V = [1, 0, 0];
pub const SCHEMA: &str = "heckefolds.hf07.circuit-request.v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub label: String,
    pub operators: Vec<Vec<Vec<String>>>,
    pub schedule: Vec<usize>,
    pub b: Vec<String>,
    pub initial0: Vec<String>,
    pub initial1: Vec<String>,
    pub terminal: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenges {
    pub rho: V,
    pub projection: Vec<V>,
    pub boundary: Vec<V>,
    pub point: Vec<V>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub residual_mle: V,
    pub boundary_mle: V,
    pub boundary_value: V,
    pub dense_claims_bytes: usize,
    pub structured_claims_bytes: usize,
    pub dense_claims_sha256: String,
    pub structured_claims_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub incoming_state_hex: String,
    pub cursor: usize,
    pub dense_challenge_hex: String,
    pub structured_challenge_hex: String,
    #[serde(default)]
    pub prefix_hex: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema: String,
    pub fixture_kind: String,
    pub execute: bool,
    pub statement: Statement,
    pub challenges: Challenges,
    pub expected: Expected,
    pub binding: Binding,
}

pub struct Prepared {
    pub request: Request,
    pub d: usize,
    pub n: usize,
    pub size: usize,
    pub operators: Vec<Vec<Vec<u64>>>,
    pub active: Vec<usize>,
    pub schedule: Vec<usize>,
    pub b: Vec<u64>,
    pub endpoints: [Vec<u64>; 3],
    pub frames: [Vec<u8>; 2],
    pub squeeze: [Vec<u8>; 2],
    pub state: Vec<u8>,
    pub input_bytes: Vec<u8>,
}

pub fn digest(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }

fn residue(s: &str) -> Result<u64, String> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return Err("noncanonical decimal residue".into());
    }
    let value = s.parse::<u64>().map_err(|_| "residue exceeds u64")?;
    if value >= P { return Err("residue is outside Goldilocks".into()); }
    Ok(value)
}

fn vector(v: &[String], len: usize) -> Result<Vec<u64>, String> {
    if v.len() != len { return Err("public vector length mismatch".into()); }
    v.iter().map(|v| residue(v)).collect()
}

fn decode_hex(s: &str, len: usize) -> Result<Vec<u8>, String> {
    if s.len() != len * 2 || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return Err("hex value has wrong length or is not lowercase canonical hex".into());
    }
    hex::decode(s).map_err(|e| e.to_string())
}

pub fn extension_bytes(v: V) -> Vec<u8> { v.into_iter().flat_map(u64::to_le_bytes).collect() }
fn integer(out: &mut Vec<u8>, v: usize) { out.extend_from_slice(&(v as u64).to_le_bytes()); }
fn tag(out: &mut Vec<u8>, v: &str) { integer(out, v.len()); out.extend_from_slice(v.as_bytes()); }
fn extensions(out: &mut Vec<u8>, v: &[V]) { integer(out, v.len()); for &x in v { out.extend(extension_bytes(x)); } }

fn mle(vector: &[V], point: &[V]) -> V {
    let mut values = vector.to_vec();
    for &z in point.iter().rev() {
        values = values.chunks_exact(2).map(|pair| eadd(pair[0], emul(z, esub(pair[1], pair[0])))).collect();
    }
    assert_eq!(values.len(), 1);
    values[0]
}

/// Validate a full independent fixture before compiling dynamic wires.
pub fn prepare(request: Request) -> Result<Prepared, String> {
    prepare_internal(request, false)
}

pub const PUBLIC_PLAN_SCHEMA: &str = "heckefolds.hf07.public-plan-request.v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicPlanRequest {
    pub schema: String,
    pub statement: Statement,
    pub incoming_cursor: usize,
}

/// Public planning accepts no challenge values, expected answers, or sponge state.
/// Zero placeholders only allow the native preflight to reuse the bounded parser;
/// every corresponding bit remains a dynamic wire in the circuit compiler.
pub fn prepare_public_plan(plan: PublicPlanRequest) -> Result<Prepared, String> {
    if plan.schema != PUBLIC_PLAN_SCHEMA { return Err("unsupported public-plan schema".into()); }
    if plan.incoming_cursor >= 168 { return Err("incoming TurboSHAKE cursor must be in 0..167".into()); }
    let d = plan.statement.initial0.len();
    let n = plan.statement.schedule.len();
    if !(1..=64).contains(&d) || !d.is_power_of_two() || !(1..=4096).contains(&n) { return Err("dimension or transition bound".into()); }
    let size = ((n + 2) * d).next_power_of_two();
    if size > (1 << 15) { return Err("HF07 component profile exceeds 32768 padded words".into()); }
    let request = Request {
        schema: SCHEMA.into(), fixture_kind: "public_plan".into(), execute: false,
        statement: plan.statement,
        challenges: Challenges { rho: ZERO, projection: vec![ZERO;d], boundary: vec![ZERO;3*d], point: vec![ZERO;size.ilog2() as usize] },
        expected: Expected { residual_mle: ZERO, boundary_mle: ZERO, boundary_value: ZERO, dense_claims_bytes:0, structured_claims_bytes:0, dense_claims_sha256:String::new(), structured_claims_sha256:String::new() },
        binding: Binding { incoming_state_hex:"00".repeat(200), cursor:plan.incoming_cursor, dense_challenge_hex:String::new(), structured_challenge_hex:String::new(), prefix_hex:None },
    };
    prepare_internal(request, true)
}

fn prepare_internal(mut request: Request, public_plan: bool) -> Result<Prepared, String> {
    if request.schema != SCHEMA { return Err("unsupported request schema".into()); }
    if !["hf03_shape", "execution_fixture", "crossover_sweep", "public_twin", "temporal_sweep", "factor_sweep"].contains(&request.fixture_kind.as_str()) && !(public_plan && request.fixture_kind == "public_plan") { return Err("unknown fixture kind".into()); }
    let s = &request.statement;
    if s.label.is_empty() || s.label.len() > 256 { return Err("label length outside 1..256".into()); }
    let d = s.initial0.len();
    let n = s.schedule.len();
    if !(1..=64).contains(&d) || !d.is_power_of_two() || !(1..=4096).contains(&n) { return Err("dimension or transition bound".into()); }
    let size = ((n + 2) * d).next_power_of_two();
    if size > (1 << 15) { return Err("HF07 component profile exceeds 32768 padded words".into()); }
    if s.operators.is_empty() || s.operators.len() > 64 { return Err("operator count outside 1..64".into()); }
    let operators: Vec<Vec<Vec<u64>>> = s.operators.iter().map(|matrix| {
        if matrix.len() != d { return Err("operator is not square".into()); }
        matrix.iter().map(|row| vector(row, d)).collect()
    }).collect::<Result<_, String>>()?;
    if s.schedule.iter().any(|&i| i >= operators.len()) { return Err("schedule references absent operator".into()); }
    let b = vector(&s.b, n)?;
    let endpoints = [vector(&s.initial0, d)?, vector(&s.initial1, d)?, vector(&s.terminal, d)?];
    let h = &request.challenges;
    if h.projection.len() != d || h.boundary.len() != 3*d || h.point.len() != size.ilog2() as usize { return Err("challenge length mismatch".into()); }
    let incoming: Vec<V> = std::iter::once(h.rho).chain(h.projection.iter().copied()).chain(h.boundary.iter().copied()).chain(h.point.iter().copied()).collect();
    if incoming.iter().flatten().any(|&x| x >= P) { return Err("incoming challenge limb is not canonical".into()); }
    if [request.expected.residual_mle, request.expected.boundary_mle, request.expected.boundary_value].iter().flatten().any(|&x| x >= P) { return Err("expected extension limb is not canonical".into()); }
    let active: Vec<usize> = (0..operators.len()).filter(|i| s.schedule.contains(i)).collect();
    let schedule: Vec<usize> = s.schedule.iter().map(|i| active.iter().position(|j| i == j).unwrap()).collect();
    let adjoints: Vec<Vec<V>> = active.iter().map(|&k| (0..d).map(|i|
        (0..d).fold(ZERO, |sum,j| eadd(sum, escale(h.projection[j], operators[k][j][i])))
    ).collect()).collect();
    let mut residual = vec![ZERO; size];
    let mut boundary = vec![ZERO; size];
    let mut power = ONE;
    for r in 1..=n {
        for j in 0..d {
            let projected = emul(power, h.projection[j]);
            residual[(r+1)*d+j] = eadd(residual[(r+1)*d+j], projected);
            residual[(r-1)*d+j] = eadd(residual[(r-1)*d+j], escale(projected, b[r-1]));
            residual[r*d+j] = esub(residual[r*d+j], emul(power, adjoints[schedule[r-1]][j]));
        }
        power = emul(power, h.rho);
    }
    let mut boundary_value = ZERO;
    for (block,row) in [0,1,n+1].into_iter().enumerate() {
        for j in 0..d {
            boundary[row*d+j] = h.boundary[block*d+j];
            boundary_value = eadd(boundary_value, escale(h.boundary[block*d+j], endpoints[block][j]));
        }
    }
    let native_residual_mle = mle(&residual,&h.point);
    let native_boundary_mle = mle(&boundary,&h.point);
    if public_plan {
        request.expected.residual_mle = native_residual_mle;
        request.expected.boundary_mle = native_boundary_mle;
        request.expected.boundary_value = boundary_value;
    } else if native_residual_mle != request.expected.residual_mle || native_boundary_mle != request.expected.boundary_mle || boundary_value != request.expected.boundary_value {
        return Err("independent expected MLE or boundary claim does not match native arithmetic".into());
    }
    let dense: Vec<Vec<u8>> = [&residual,&boundary].iter().map(|weights| {
        let mut out=Vec::new(); tag(&mut out,"whir/covector"); extensions(&mut out,weights); out
    }).collect();
    let mut sr=Vec::new(); tag(&mut sr,"heckefolds/hf03/residual-tensor/v1");
    for x in [size,d,n] { integer(&mut sr,x); }
    sr.extend(extension_bytes(h.rho)); extensions(&mut sr,&h.projection);
    integer(&mut sr,adjoints.len()); for adjoint in &adjoints { extensions(&mut sr,adjoint); }
    integer(&mut sr,n); for &index in &schedule { integer(&mut sr,index); }
    integer(&mut sr,n); for &value in &b { sr.extend_from_slice(&value.to_le_bytes()); }
    let mut sb=Vec::new(); tag(&mut sb,"heckefolds/hf03/boundary-sparse/v1");
    for x in [size,d,n+1] { integer(&mut sb,x); }
    for block in h.boundary.chunks_exact(d) { extensions(&mut sb,block); }
    let frame = |forms: &[Vec<u8>]| {
        let mut out=Vec::new(); integer(&mut out,forms.len());
        for form in forms { integer(&mut out,form.len()); out.extend_from_slice(form); }
        extensions(&mut out,&[ZERO,boundary_value]); out
    };
    let frames=[frame(&dense),frame(&[sr,sb])];
    if public_plan {
        request.expected.dense_claims_bytes=frames[0].len();
        request.expected.structured_claims_bytes=frames[1].len();
        request.expected.dense_claims_sha256=digest(&frames[0]);
        request.expected.structured_claims_sha256=digest(&frames[1]);
    }
    let expected_sizes=[request.expected.dense_claims_bytes,request.expected.structured_claims_bytes];
    let expected_hashes=[&request.expected.dense_claims_sha256,&request.expected.structured_claims_sha256];
    for mode in 0..2 {
        if frames[mode].len()!=expected_sizes[mode] || digest(&frames[mode])!=*expected_hashes[mode] { return Err("claims encoding length or SHA256 mismatch".into()); }
    }
    let state=decode_hex(&request.binding.incoming_state_hex,200)?;
    if request.binding.cursor >= 168 { return Err("incoming TurboSHAKE cursor must be in 0..167".into()); }
    if let Some(prefix_hex)=&request.binding.prefix_hex {
        if prefix_hex.len()>32768 { return Err("diagnostic prefix exceeds bound".into()); }
        let prefix=decode_hex(prefix_hex,prefix_hex.len()/2)?;
        let (prefix_state,prefix_cursor)=crate::transcript::native_absorbing_state(&prefix);
        if prefix_state.as_slice()!=state || prefix_cursor!=request.binding.cursor {return Err("diagnostic prefix does not produce supplied retained state and cursor".into());}
    }
    if public_plan {
        request.binding.dense_challenge_hex=hex::encode(crate::transcript::native_absorb_and_squeeze(&state,request.binding.cursor,&frames[0],120));
        request.binding.structured_challenge_hex=hex::encode(crate::transcript::native_absorb_and_squeeze(&state,request.binding.cursor,&frames[1],120));
    }
    let squeeze=[decode_hex(&request.binding.dense_challenge_hex,120)?,decode_hex(&request.binding.structured_challenge_hex,120)?];
    for mode in 0..2 {
        let actual=crate::transcript::native_absorb_and_squeeze(&state,request.binding.cursor,&frames[mode],120);
        if actual!=squeeze[mode] { return Err("expected TurboSHAKE output does not match supplied state and claims".into()); }
    }
    let mut input_bytes: Vec<u8> = incoming.into_iter().flat_map(extension_bytes).collect();
    input_bytes.extend_from_slice(&state);
    Ok(Prepared {request,d,n,size,operators,active,schedule,b,endpoints,frames,squeeze,state,input_bytes})
}
