//! TRACE06D: independent public active-label seed vs private 256-bit
//! garbling randomness. Real fixed-input circuit viability only.
//! Each window is from the pinned V2 trace; invalid claims replace its final
//! checkpoint and corresponding claimed hash input. No fresh garbling or
//! active-security claim is made in this test.
use std::{collections::{BTreeMap,BTreeSet},fs,path::PathBuf};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
use serde_json::{Value,json};
use crossbeam::channel;
use rand::{rngs::OsRng,RngCore};
use garbled_snark_verifier::{AesCcrGateHasher,GarbleMode,GarbledWire,EvaluatedWire,S,
    circuit::CiphertextHandler};
use whir_bitvm::bitvm3::{ActiveWireInput,GateTraceEvaluateMode,StreamingCiphertextCommitter,TracedEvaluatedOutput};
use std::time::Instant;
use sha2::{Digest,Sha256};
use whir_bitvm::{
    bitvm3::merkle_root_from_leaves,
    spark_program_v2::{compile_spark_verifier_program_v2,verify_pinned_spark_proof_v2,SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2},
    trace_vm::{CompactSparkVkJson,StepKind},
    trace_vm_v2::{CapturePolicyV2,verify_step_v2_native},
    trace_step_circuits_v2::{CheckedV2MemPath,encode_v2_mem_path_bits,step_circuit_v2_mem_path,step_circuit_v2_input_bits},
};
fn hex(b:&[u8])->String{b.iter().map(|v|format!("{v:02x}")).collect()}
fn pack(bits:&[bool])->Vec<u8>{
    bits.chunks(8).map(|part|part.iter().enumerate().fold(0u8,|v,(i,&b)|v|((b as u8)<<i))).collect()
}
struct Bits(Vec<bool>);
impl CircuitInput for Bits{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut issue:impl FnMut()->WireId)->Vec<WireId>{(0..self.0.len()).map(|_|issue()).collect()}
    fn collect_wire_ids(r:&Vec<WireId>)->Vec<WireId>{r.clone()}
}
impl EncodeInput<ExecuteMode> for Bits{
    fn encode(&self,w:&Vec<WireId>,m:&mut ExecuteMode){for (id,&b) in w.iter().zip(&self.0){m.feed_wire(*id,b);}}
}
fn eval(path:&CheckedV2MemPath,bits:Vec<bool>)->(bool,u64){
    let r:StreamingResult<_,_,bool>=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(1<<20),
        |c,w|step_circuit_v2_mem_path(path,true,c,w));
    (r.output_value,r.gate_count.nonfree_gate_count())
}

const CAP:usize=1<<20;
type Hash=[u8;32];

fn hash(parts:&[&[u8]])->Hash{
    let mut h=Sha256::new();
    for p in parts {h.update(p);}
    h.finalize().into()
}

fn active_label(seed:&Hash,context:&Hash,index:usize)->S{
    let d=hash(&[b"WHIR-TRACE06D/active-label/v1",context,seed,&(index as u64).to_le_bytes()]);
    S::from_bytes(d[..16].try_into().unwrap())
}

fn input_context(descriptor:&Hash,input_hash:&Hash,nonce:&Hash,len:usize)->Hash{
    hash(&[b"WHIR-TRACE06D/input-context/v1",descriptor,input_hash,nonce,&(len as u64).to_le_bytes()])
}

fn seed_commit(context:&Hash,seed:&Hash)->Hash{
    hash(&[b"WHIR-TRACE06D/active-seed-commit/v1",context,seed])
}

fn active_digest(seed:&Hash,context:&Hash,len:usize)->Hash{
    let mut h=Sha256::new();
    h.update(b"WHIR-TRACE06D/active-label-list/v1");h.update(context);
    h.update((len as u64).to_le_bytes());
    for i in 0..len{h.update(active_label(seed,context,i).to_bytes());}
    h.finalize().into()
}

#[derive(Clone)]
struct SeededInput{
    bits:Vec<bool>,
    active_seed:Hash,
    context:Hash,
}
impl CircuitInput for SeededInput{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut issue:impl FnMut()->WireId)->Vec<WireId>{(0..self.bits.len()).map(|_|issue()).collect()}
    fn collect_wire_ids(r:&Vec<WireId>)->Vec<WireId>{r.clone()}
}
impl<H:garbled_snark_verifier::GateHasher,CT:CiphertextHandler> EncodeInput<GarbleMode<H,CT>> for SeededInput{
    fn encode(&self,w:&Vec<WireId>,mode:&mut GarbleMode<H,CT>){
        // The private-mode delta is independent of the public active seed.
        // Obtain it inside the garbler from one ephemeral private wire pair.
        let anchor=mode.issue_garbled_wire();
        let delta=S::xor(anchor.label0,anchor.label1);
        assert!(delta!=S::ZERO);
        for (i,(&wire,&bit)) in w.iter().zip(self.bits.iter()).enumerate(){
            let a=active_label(&self.active_seed,&self.context,i);
            let other=S::xor(a,delta);
            let pair=if bit{GarbledWire{label0:other,label1:a}}else{GarbledWire{label0:a,label1:other}};
            mode.feed_wire(wire,pair);
        }
    }
}

#[derive(Clone)]
struct PublicOffer{
    context:Hash,
    input_hash:Hash,
    bit_len:usize,
    seed_commitment:Hash,
    active_list_digest:Hash,
}

// The evaluator does not receive a garbling seed, Delta, inactive labels,
// or garbler input pairs. All context and exact input bytes are independent pins.
fn release(offer:&PublicOffer,expected_context:&Hash,bits:&[bool],seed:&Hash)->Result<ActiveWireInput,&'static str>{
    if &offer.context!=expected_context||bits.len()!=offer.bit_len{return Err("scope or length");}
    if hash(&[&pack(bits)])!=offer.input_hash{return Err("input digest");}
    if seed_commit(&offer.context,seed)!=offer.seed_commitment{return Err("seed commitment");}
    if active_digest(seed,&offer.context,bits.len())!=offer.active_list_digest{return Err("active list digest");}
    Ok(ActiveWireInput{wires:bits.iter().enumerate().map(|(i,&b)|EvaluatedWire{
        active_label:active_label(seed,&offer.context,i),value:b}).collect()})
}

fn seeded_garble(path:&CheckedV2MemPath,bits:&[bool],expect:bool,metadata_probe:bool,prior_seed:Option<Hash>)->(Value,Hash){
    let started=Instant::now();
    let mut private_seed=[0u8;32];let mut seed=[0u8;32];let mut nonce=[0u8;32];
    OsRng.fill_bytes(&mut private_seed);OsRng.fill_bytes(&mut seed);OsRng.fill_bytes(&mut nonce);
    assert!(private_seed!=seed);
    let input_hash=hash(&[&pack(bits)]);
    let ctx=input_context(&path.descriptor_id(),&input_hash,&nonce,bits.len());
    let offer=PublicOffer{context:ctx,input_hash,bit_len:bits.len(),seed_commitment:seed_commit(&ctx,&seed),
        active_list_digest:active_digest(&seed,&ctx,bits.len())};
    let input=SeededInput{bits:bits.to_vec(),active_seed:seed,context:ctx};
    let mode=GarbleMode::<AesCcrGateHasher,StreamingCiphertextCommitter>::new_with_seed(
        CAP,private_seed,StreamingCiphertextCommitter::new(&[],None));
    let salt=*mode.gate_hasher_seed();
    let true_const=mode.true_value().label1;let false_const=mode.false_value().label0;
    let first:StreamingResult<_,_,GarbledWire>=CircuitBuilder::run_streaming(input.clone(),mode,
        |c,w|step_circuit_v2_mem_path(path,true,c,w));
    // Private-side audit only; no labels, seed or delta are printed.
    assert_eq!(first.input_wire_values.len(),bits.len());
    for (i,(pair,&bit)) in first.input_wire_values.iter().zip(bits).enumerate(){
        assert!(pair.select(bit)==active_label(&seed,&ctx,i),"active-label derivation mismatch");
        assert!(pair.select(!bit)!=pair.select(bit),"collapsed wire labels");
    }
    let accept_commit=hash(&[&first.output_value.label1.to_bytes()]);
    let reject_commit=hash(&[&first.output_value.label0.to_bytes()]);
    assert!(accept_commit!=reject_commit);
    let ct_hash=first.ciphertext_handler_result.blake3_hash;
    let ct_root=first.ciphertext_handler_result.sha256_merkle_root;
    let ct_count=first.ciphertext_handler_result.count;
    drop(first);
    // Commitment checks reject unauthorized openings before evaluation.
    let mut negatives=0u64;
    let mut bad_seed=seed;bad_seed[0]^=1;
    assert!(release(&offer,&ctx,bits,&bad_seed).is_err());negatives+=1;
    let mut bad_context=ctx;bad_context[0]^=1;
    assert!(release(&offer,&bad_context,bits,&seed).is_err());negatives+=1;
    let mut bad_bits=bits.to_vec();bad_bits[0]=!bad_bits[0];
    assert!(release(&offer,&ctx,&bad_bits,&seed).is_err());negatives+=1;
    assert!(release(&offer,&ctx,&bits[..bits.len()-1],&seed).is_err());negatives+=1;
    let mut bad_offer=offer.clone();bad_offer.active_list_digest[0]^=1;
    assert!(release(&bad_offer,&ctx,bits,&seed).is_err());negatives+=1;
    // Publishing the full private garbler seed is expressly not the scheme.
    assert!(release(&offer,&ctx,bits,&private_seed).is_err());negatives+=1;
    if let Some(old)=prior_seed{
        assert!(release(&offer,&ctx,bits,&old).is_err());negatives+=1;
    }
    // Regenerate the SAME committed instance for streaming; never reuse it
    // with a second set of valid input labels. Evaluator uses public fields only.
    let evaluate=|active:ActiveWireInput|{
        let (tx,rx)=channel::bounded::<S>(16384);
        let d=path.clone();let gi=input.clone();
        let producer=std::thread::spawn(move|| -> StreamingResult<_,_,GarbledWire>{
            let gm=GarbleMode::<AesCcrGateHasher,StreamingCiphertextCommitter>::new_with_seed(
                CAP,private_seed,StreamingCiphertextCommitter::new(&[],Some(tx)));
            CircuitBuilder::run_streaming(gi,gm,move |c,w|step_circuit_v2_mem_path(&d,true,c,w))
        });
        let out:StreamingResult<_,_,TracedEvaluatedOutput>=CircuitBuilder::run_streaming(active,
            GateTraceEvaluateMode::new(AesCcrGateHasher::new(salt),CAP,true_const,false_const,rx,&[]),
            |c,w|step_circuit_v2_mem_path(path,true,c,w));
        let regenerated:StreamingResult<_,_,GarbledWire>=producer.join().unwrap();
        assert_eq!(regenerated.ciphertext_handler_result.count,ct_count);
        assert_eq!(regenerated.ciphertext_handler_result.blake3_hash,ct_hash);
        assert_eq!(regenerated.ciphertext_handler_result.sha256_merkle_root,ct_root);
        let output_hash=hash(&[&out.output_value.0.active_label.to_bytes()]);
        (out.output_value.0.value,output_hash)
    };
    let active=release(&offer,&ctx,bits,&seed).unwrap();
    let (value,digest)=evaluate(active);
    assert_eq!(value,expect);
    assert!(digest==if expect{accept_commit}else{reject_commit},"wrong output-label commitment");
    // Deliberately bypass public input validation and flip evaluator metadata
    // while keeping the same active labels. This is a negative test on the
    // already committed instance, not an alternate valid input evaluation.
    let metadata_result=if metadata_probe{
        let mut bad=release(&offer,&ctx,bits,&seed).unwrap();
        bad.wires[0].value=!bad.wires[0].value;
        let (reported,h)=evaluate(bad);
        let opposite=if expect{reject_commit}else{accept_commit};
        Some(json!({"reported_value":reported,"matched_opposite_output_commitment":h==opposite,
            "matched_original_output_commitment":h==digest}))
    }else{None};
    let full_label_bytes=bits.len() as u64*16;
    // The receipt stores only public commitments and aggregate counts.
    (json!({"context":hex(&ctx),"input_sha256":hex(&input_hash),"seed_commitment":hex(&offer.seed_commitment),
        "active_list_digest":hex(&offer.active_list_digest),"output_commit_true":hex(&accept_commit),
        "output_commit_false":hex(&reject_commit),"ciphertext_blake3":hex(&ct_hash),
        "ciphertext_merkle_root":hex(&ct_root),"expected_accept":expect,"derived_label_matches":true,
        "private_garbling_seed_bytes":32,"release_seed_bytes":32,"full_active_label_bytes":full_label_bytes,
        "label_payload_ratio":full_label_bytes as f64/32.0,"negative_opening_checks":negatives,
        "metadata_probe":metadata_result,"nonfree_gates":ct_count,"ciphertext_bytes":ct_count*16,
        "seconds":started.elapsed().as_secs_f64()}),seed)
}

#[test]
fn trace06d_seeded_active_labels(){
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fix=root.join("fixtures/trace05a_gpu_cpu_parity");
    let prior:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05c_real_locality.json")).unwrap()).unwrap();
    let earlier:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05ce_shared_mem_path.json")).unwrap()).unwrap();
    let vk:CompactSparkVkJson=serde_json::from_slice(&fs::read(fix.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_id=vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_id),"2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271");
    let spec=vk.to_verifier_spec(false);
    let prog=compile_spark_verifier_program_v2(&spec,vk_id,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    assert_eq!(hex(&prog.program_id),prior["program_id"].as_str().unwrap());
    assert_eq!(hex(&prog.descriptor.code_root),prior["code_root"].as_str().unwrap());
    let stride=step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    let mut rows=Vec::new();let mut seeded_rows=Vec::new();
    let mut prior_seed:Option<Hash>=None;
    let mut instance_contexts=BTreeSet::new();
    for rec in prior["fixture_runs"].as_array().unwrap(){
        let label=rec["label"].as_str().unwrap();
        let shard=label.split('_').next().unwrap();
        let raw=fs::read(fix.join(format!("{label}_proof.bin"))).unwrap();
        let pi=fs::read(fix.join(format!("{shard}_public_inputs.bin"))).unwrap();
        assert_eq!(hex(&Sha256::digest(&raw)),rec["proof_sha256"].as_str().unwrap());
        assert_eq!(hex(&Sha256::digest(&pi)),rec["public_inputs_sha256"].as_str().unwrap());
        let wanted=(0..8u32).chain(32..40u32).collect::<BTreeSet<_>>();
        let run=verify_pinned_spark_proof_v2(&prog,&spec,&raw,&pi,CapturePolicyV2::CaptureSteps(wanted)).unwrap();
        assert!(run.summary.accepted);
        assert_eq!(run.summary.total_steps as u64,rec["steps"].as_u64().unwrap());
        assert_eq!(hex(&run.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
        let by_step=run.captured_witnesses.into_iter().map(|w|(w.prev.step_index,w)).collect::<BTreeMap<_,_>>();
        assert_eq!(by_step.len(),16);
        for start in [0u32,32]{
            let end=start+8;
            let ws=(start..end).map(|i|by_step[&i].clone()).collect::<Vec<_>>();
            assert!(ws.iter().all(|w|w.kind==StepKind::MemAndTranscript&&verify_step_v2_native(&w.prev.state_hash(),&w.next.state_hash(),w)));
            let pcs=ws.iter().map(|w|w.prev.pc).collect::<Vec<_>>();
            let path=CheckedV2MemPath::checked(&prog,prog.program_id,start,&pcs,ws[7].next.pc).unwrap();
            let old=earlier["windows"].as_array().unwrap().iter().find(|r|r["fixture"]==label&&r["start"]==start).unwrap();
            assert_eq!(hex(&path.descriptor_id()),old["descriptor_id"].as_str().unwrap());
            let mut bits=encode_v2_mem_path_bits(&ws).unwrap();
            let good=eval(&path,bits.clone());assert!(good.0);
            assert_eq!(good.1,old["shared_nonfree"].as_u64().unwrap());
            let mut window=run.checkpoint_hashes[start as usize..=end as usize].to_vec();
            let reference_end=window[8];
            let invalid=start==32;
            if invalid {
                // The operator's claim is a false committed final checkpoint;
                // all other witness fields remain the genuine path.
                window[8][0]^=1;
                bits[7*stride+256]^=true;
            }
            let claimed=eval(&path,bits.clone());assert_eq!(claimed.0,!invalid);
            assert_eq!(claimed.1,good.1);
            let bytes=pack(&bits);
            let (mut seeded,s)=seeded_garble(&path,&bits,!invalid,label=="shard0_cpu",prior_seed);
            prior_seed=Some(s);
            seeded["case_id"]=json!(format!("{label}-{start}"));
            seeded["descriptor_id"]=json!(hex(&path.descriptor_id()));
            assert!(instance_contexts.insert(seeded["context"].as_str().unwrap().to_string()));
            println!("TRACE06D_CASE {}",serde_json::to_string(&seeded).unwrap());
            seeded_rows.push(seeded);
            // Small real encoded-witness chunk for the on-chain delivery-duty
            // experiment. A published chunk is not proof of full data availability.
            let chunk=&bytes[64..192];
            rows.push(json!({
                "case_id":format!("{label}-{start}"),"fixture":label,"start":start,"end":end,
                "program_id":hex(&prog.program_id),"code_root":hex(&prog.descriptor.code_root),
                "vk_sha256":hex(&vk_id),"proof_sha256":rec["proof_sha256"],"public_inputs_sha256":rec["public_inputs_sha256"],
                "reference_trace_root":rec["checkpoint_merkle_root"],"reference_total_steps":run.summary.total_steps,
                "descriptor_id":hex(&path.descriptor_id()),"pcs":pcs,
                "operator_window_root":hex(&merkle_root_from_leaves(&window)),
                "operator_prev_hash":hex(&window[0]),"operator_next_hash":hex(&window[8]),
                "reference_next_hash":hex(&reference_end),
                "operator_witness_bit_length":bits.len(),"operator_witness_sha256":hex(&Sha256::digest(&bytes)),
                "delivery_chunk_offset":64,"delivery_chunk_hex":hex(chunk),"delivery_chunk_sha256":hex(&Sha256::digest(chunk)),
                "reference_verdict_valid":claimed.0,"execute_nonfree":claimed.1
            }));
        }
    }
    assert_eq!(rows.len(),8);assert_eq!(rows.iter().filter(|r|r["reference_verdict_valid"]==true).count(),4);
    let result=json!({"schema":"whir-trace06b/terminal-manifest/v1","windows":rows,
        "scope":"eight genuine pinned windows with four honest and four altered final checkpoint claims; trusted CPU reference, one small public witness chunk, no funded validation or fresh garbling",
        "full_macro_schedule_enforcement":false,"label_acquisition_qualified":false,"production_ready":false});
    let old:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace06b_terminal_manifest.json")).unwrap()).unwrap();
    assert_eq!(result,old,"exact manifest parity");
    assert_eq!(seeded_rows.len(),8);
    let opposite=seeded_rows.iter().filter(|r|r["metadata_probe"]["matched_opposite_output_commitment"]==true).count();
    let output=json!({"schema":"whir-trace06d/seeded-active-inputs/v1","instances":seeded_rows,
        "opposite_label_counterexamples":opposite,
        "scope":"same-process public-input release interface; fresh private 256-bit garbling seeds; public active-seed expansion for one fixed input; honest garbler only; no active-security or PRG/GC composition proof",
        "label_acquisition_qualified":false,"statistical_garbling_qualified":false,
        "trustless_funded_verdict_binding":false,"production_ready":false});
    println!("TRACE06D_RESULT {}",serde_json::to_string(&output).unwrap());
    let p=std::env::var_os("TRACE06D_OUT").expect("output path");
    fs::write(p,serde_json::to_string_pretty(&output).unwrap()+"\n").unwrap();
}
