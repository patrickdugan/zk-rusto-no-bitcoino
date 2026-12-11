//! HF04 component lowering. Acceptance here means agreement with component
//! fixtures; authentication of a complete WHIR proof is outside this boundary.

mod field;
mod gates;
mod harness;
mod model;
mod query;
mod transcript;

use std::{env,fs,io::Read,path::Path,time::Instant};
use serde_json::{json,Value};
use harness::{Counter,GateCounts};
use model::{Prepared,Request};
use query::Mode;

const MAX_REQUEST_BYTES:u64=16*1024*1024;
const COMPILER_PIN:&str="af374b4a5bb5a805ecaea749c61ff446986e8f10";
const WHIR_PIN:&str="6f8c499e64d004a9cff98f25e904939f96842780";

fn bounded_file(path:&Path)->Result<Vec<u8>,String> {
    let file=fs::File::open(path).map_err(|e|e.to_string())?;
    let mut data=Vec::new();
    file.take(MAX_REQUEST_BYTES+1).read_to_end(&mut data).map_err(|e|e.to_string())?;
    if data.len() as u64>MAX_REQUEST_BYTES {return Err("request exceeds 16MiB".into());}
    Ok(data)
}

fn arm(prepared:&Prepared,mode:Mode,execute:bool)->Result<Value,String> {
    let start=Instant::now();
    let mut counter=Counter::new();
    let input=counter.inputs(prepared.input_bytes.len()*8);
    let counted=query::build(&mut counter,prepared,mode,&input);
    let count_seconds=start.elapsed().as_secs_f64();
    let counts=counter.counts();
    let summed=counted.stages.iter().fold(GateCounts::default(),|mut sum,stage| {
        sum.nonfree+=stage.nonfree;sum.free+=stage.free;sum
    });
    if summed!=counts {return Err("internal stage accounting mismatch".into());}
    let mut execute_seconds=None;
    let mut execution=json!({"performed":false,"output_matches":null,"gate_counts_match":null});
    if execute {
        let start=Instant::now();
        let (output,actual_counts)=harness::execute(harness::bits_le(&prepared.input_bytes),|c,w|query::build(c,prepared,mode,w).output);
        execute_seconds=Some(start.elapsed().as_secs_f64());
        if actual_counts!=counts {return Err(format!("{} count/ExecuteMode mismatch: counter {counts:?}, executor {actual_counts:?}",mode.name()));}
        if output.len()!=2+3*192+120*8+counted.frame_bits || !output[0] || !output[1] {return Err("component output validity or fixture comparison failed".into());}
        let mut expected=Vec::new();
        for value in [prepared.request.expected.residual_mle,prepared.request.expected.boundary_mle,prepared.request.expected.boundary_value] {
            expected.extend(model::extension_bytes(value));
        }
        expected.extend_from_slice(&prepared.squeeze[mode.index()]);
        expected.extend_from_slice(&prepared.frames[mode.index()]);
        if harness::bytes_le(&output[2..])!=expected {return Err("executed MLE, canonical encoding, or transcript bytes disagree with independent fixture".into());}
        execution=json!({"performed":true,"output_matches":true,"gate_counts_match":true});
    }
    Ok(json!({
        "claims_bytes":prepared.frames[mode.index()].len(),
        "claims_sha256":model::digest(&prepared.frames[mode.index()]),
        "challenge_hex":hex::encode(&prepared.squeeze[mode.index()]),
        "gate_counts":counts,
        "stages":counted.stages,
        "memoized_templates":counter.template_count(),
        "component_calls":counter.calls,
        "execution":execution,
        "count_seconds":count_seconds,
        "execute_seconds":execute_seconds,
    }))
}

fn run()->Result<(),String> {
    let args:Vec<String>=env::args().collect();
    if args.len()!=4 || !["--compare","--execute"].contains(&args[1].as_str()) {
        return Err("usage: heckefolds-circuit-hf04 --compare|--execute REQUEST.json RECEIPT.json".into());
    }
    let request_bytes=bounded_file(Path::new(&args[2]))?;
    let request:Request=serde_json::from_slice(&request_bytes).map_err(|e|e.to_string())?;
    let prepared=model::prepare(request)?;
    let execute=args[1]=="--execute";
    if execute && prepared.size>32 {return Err("streaming execution is limited to 32 padded words; use --compare for large profiles".into());}
    let dense=arm(&prepared,Mode::Dense,execute)?;
    let structured=arm(&prepared,Mode::Structured,execute)?;
    let receipt=json!({
        "schema":"heckefolds.hf04.circuit-receipt.v1",
        "label":prepared.request.statement.label,
        "fixture_kind":prepared.request.fixture_kind,
        "request_sha256":model::digest(&request_bytes),
        "dimension":prepared.d,"transitions":prepared.n,"padded_words":prepared.size,
        "active_operator_count":prepared.active.len(),
        "compiler_pin":COMPILER_PIN,"whir_semantics_pin":WHIR_PIN,
        "scope":"query construction, two deferred MLE evaluations, canonical input checks, exact Claims absorption into supplied retained TurboSHAKE128 state; component fixture checks separately identified; full WHIR proof authentication and prefix/challenge consistency outside circuit",
        "native_reference_checked":true,
        "constant_policy":"public matrices, schedule, b, endpoints and descriptor shape are compile-time constants in both arms; rho, projection, boundary weights, MLE point and incoming sponge state are dynamic inputs; all incoming field limbs are range checked",
        "optimization_policy":"same canonical Goldilocks/cubic gadgets; known zeros and identical wires fold, unused final rho power omitted, unused temporal padding branches pruned; dense interpolation preserves known boundary/padding zeros",
        "transcript":{"algorithm":"TurboSHAKE128","rate_bytes":168,"rounds":12,"domain_byte":31,"squeeze_bytes":120,"incoming_cursor":prepared.request.binding.cursor,"state_input_bytes":prepared.state.len(),"challenge_field_reduction_included":false},
        "dynamic_input_bits":prepared.input_bytes.len()*8,
        "canonical_field_input_limbs":(prepared.input_bytes.len()-200)/8,
        "gate_count_semantics":"emitted AND-class and XOR/NOT-class gates including explicit free output copies at named component boundaries; exact component composition with normalized constants/aliases and collision-checked template keys; not a measured garbled ciphertext payload",
        "arms":{"dense":dense,"structured":structured},
    });
    let output=Path::new(&args[3]);
    if let Some(parent)=output.parent() {fs::create_dir_all(parent).map_err(|e|e.to_string())?;}
    let mut encoded=serde_json::to_vec_pretty(&receipt).map_err(|e|e.to_string())?;encoded.push(b'\n');
    fs::write(output,encoded).map_err(|e|e.to_string())?;
    println!("{}",serde_json::to_string(&json!({"label":prepared.request.statement.label,"receipt":args[3],"executed":execute,"native_reference_checked":true})).unwrap());
    Ok(())
}

fn main() {if let Err(error)=run() {eprintln!("HF04 error: {error}");std::process::exit(1);}}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_component_rejects_noncanonical_field_and_changed_dynamic_state() {
        let request:Request=serde_json::from_str(include_str!("../testdata/high-limbs-d1-n1.json")).unwrap();
        let prepared=model::prepare(request).unwrap();
        for mode in [Mode::Dense,Mode::Structured] {
            for invalid in [field::P,u64::MAX] {
                let mut bytes=prepared.input_bytes.clone();
                bytes[..8].copy_from_slice(&invalid.to_le_bytes());
                let (out,_)=harness::execute(harness::bits_le(&bytes),|c,w|query::build(c,&prepared,mode,w).output);
                assert!(!out[0],"noncanonical raw challenge must fail the circuit range check");
                assert!(!out[1],"noncanonical raw challenge must fail component acceptance");
            }
            let mut bytes=prepared.input_bytes.clone();
            let state_start=bytes.len()-200;bytes[state_start]^=1;
            let (out,_)=harness::execute(harness::bits_le(&bytes),|c,w|query::build(c,&prepared,mode,w).output);
            assert!(out[0],"state mutation leaves field encodings canonical");
            assert!(!out[1],"changed dynamic state must fail the fixed expected squeeze");
        }
    }
}
