//! TRACE-05C-E: actual bounded memory path circuit, shared vs repeated
//! boundary authentication. The path descriptor is selected by independent
//! native replay, not a claimant. This is local circuit evidence only.
use std::{collections::{BTreeMap,BTreeSet},fs,path::PathBuf,time::Instant};
use crossbeam::channel;
use garbled_snark_verifier::{
    AesCcrGateHasher,Blake3AccumulatingHash,GarbleMode,GarbledWire,S,Sha256LabelCommitHasher,WireId,
    circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingMode,StreamingResult},
    cut_and_choose::{Config as CnCConfig,vanilla::{Evaluator,Garbler}},
};
use rand::rngs::OsRng;
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use spartan_whir::{PoseidonProof,QuinticExtension as EF};
use whir_bitvm::{
    bitvm3::{ActiveWireInput,BitLenInput,GateTraceEvaluateMode,StreamingCiphertextCommitter,TracedEvaluatedOutput,label_preimage_be},
    spark_program_v2::{SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2,compile_spark_verifier_program_v2},
    trace_vm::{CompactSparkVkJson,ProofTapeTree,StepKind,decode_bincode_public_inputs_u32,frame_poseidon_spark_proof},
    trace_vm_v2::{CapturePolicyV2,StepWitnessV2,InstructionV2,StepPayloadV2,MTV2_BRANCH,execute_program_v2_with_observer,execute_program_v2,verify_step_v2_native},
    trace_step_circuits_v2::{CheckedV2MemPath,encode_v2_mem_path_bits,step_circuit_v2_mem_path,step_circuit_v2_input_bits},
};
const CAP:usize=1<<20;
const WIDTH:usize=8;
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
struct Bits(Vec<bool>);
impl CircuitInput for Bits{
    type WireRepr=Vec<WireId>;
    fn allocate(&self,mut issue:impl FnMut()->WireId)->Vec<WireId>{(0..self.0.len()).map(|_|issue()).collect()}
    fn collect_wire_ids(r:&Vec<WireId>)->Vec<WireId>{r.clone()}
}
impl EncodeInput<ExecuteMode> for Bits{
    fn encode(&self,w:&Vec<WireId>,mode:&mut ExecuteMode){
        for (id,&b) in w.iter().zip(&self.0){mode.feed_wire(*id,b);}
    }
}

#[derive(Clone,Debug)]
struct Window{
    start:u32,
    pcs:Vec<u32>,
    exit:u32,
    branches:usize,
    internal_taken:bool,
    internal_fallthrough:bool,
    internal_backedge:bool,
    repeated_pc:bool,
}
fn window(steps:&[(u32,u32,InstructionV2)],exit:u32)->Window{
    let pcs=steps.iter().map(|x|x.1).collect::<Vec<_>>();
    let mut out=Window{start:steps[0].0,pcs,exit,branches:0,internal_taken:false,
        internal_fallthrough:false,internal_backedge:false,repeated_pc:false};
    let mut seen=BTreeSet::new();
    for (i,(_,pc,inst)) in steps.iter().enumerate(){
        if !seen.insert(*pc){out.repeated_pc=true;}
        let next=if i+1==steps.len(){exit}else{steps[i+1].1};
        if inst.sub_op==MTV2_BRANCH{
            out.branches+=1;
            if i+1<steps.len(){
                if inst.branch_pc!=inst.next_pc&&next==inst.branch_pc{out.internal_taken=true;}
                if inst.branch_pc!=inst.next_pc&&next==inst.next_pc{out.internal_fallthrough=true;}
                if next<=*pc{out.internal_backedge=true;}
            }
        }
    }
    out
}
fn select(candidates:&mut BTreeMap<&'static str,Window>,w:Window){
    if w.pcs.len()==WIDTH{
        candidates.entry("width8").or_insert_with(||w.clone());
        if w.branches>=2{candidates.entry("multiple_branches").or_insert_with(||w.clone());}
        if w.internal_taken{candidates.entry("taken").or_insert_with(||w.clone());}
        if w.internal_fallthrough{candidates.entry("fallthrough").or_insert_with(||w.clone());}
        if w.internal_backedge{candidates.entry("backedge").or_insert_with(||w.clone());}
        if w.repeated_pc{candidates.entry("repeated_pc").or_insert_with(||w.clone());}
    }else{
        candidates.entry("short_boundary").or_insert_with(||w.clone());
    }
}
fn eval(desc:&CheckedV2MemPath,shared:bool,bits:Vec<bool>)->(bool,u64,u64){
    let desc=desc.clone();
    let out=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(CAP),
        move |c,w|step_circuit_v2_mem_path(&desc,shared,c,w));
    (out.output_value,out.gate_count.nonfree_gate_count(),out.gate_count.total_gate_count())
}

/// Fresh independently seeded library garbling for one input only.
/// n=4,k=1 is a smoke test; neither the library's seed size nor this
/// cut-and-choose parameter qualifies malicious-party garbling security.
fn fresh_garble(desc:&CheckedV2MemPath,shared:bool,bits:Vec<bool>,expect:bool)->Value{
    let started=Instant::now();
    let bit_len=bits.len();
    let cfg=CnCConfig::new(4,1,BitLenInput{num_bits:bit_len});
    // The library requires a Copy circuit builder. Capture a shared reference
    // to the immutable checked descriptor, not an owned Vec-backed value.
    let builder=move |ctx:&mut StreamingMode<GarbleMode<AesCcrGateHasher,Blake3AccumulatingHash>>,w:&Vec<WireId>|
        ->WireId{step_circuit_v2_mem_path(desc,shared,ctx,w)};
    let mut rng=OsRng;
    let mut garbler=Garbler::<BitLenInput,AesCcrGateHasher>::create(&mut rng,cfg.clone(),CAP,builder);
    let commit1=garbler.commit_phase_one::<Sha256LabelCommitHasher>();
    let mut evaluator=Evaluator::<BitLenInput,AesCcrGateHasher,Sha256LabelCommitHasher>::create(&mut rng,cfg,commit1.clone());
    let nonce=evaluator.get_nonce();
    evaluator.fill_second_commit(garbler.commit_phase_two::<Sha256LabelCommitHasher>(nonce));
    let chosen=garbler.open_commit_without_ciphertexts(evaluator.finalized_indexes().to_vec());
    evaluator.run_regarbling(chosen.revealed.clone(),CAP,builder).expect("smoke regarbling");
    let (idx,seed)=chosen.finalized[0];
    let committed=&commit1[idx];
    let input=garbler.input_labels_for(idx);
    let expected_output=garbler.output_wire(idx).unwrap().clone();
    let active=ActiveWireInput::from_garbled_and_bits(&input,&bits);
    let salt=*committed.gate_hasher_seed();
    let true_const=committed.true_constant();let false_const=committed.false_constant();
    let (tx,rx)=channel::bounded::<S>(16_384);
    let d=desc.clone();
    let producer=std::thread::spawn(move||{
        CircuitBuilder::<GarbleMode<AesCcrGateHasher,StreamingCiphertextCommitter>>::streaming_garbling::<_,_,GarbledWire>(
            BitLenInput{num_bits:bit_len},CAP,seed,StreamingCiphertextCommitter::new(&[],Some(tx)),
            move |c,w|step_circuit_v2_mem_path(&d,shared,c,w))
    });
    let d=desc.clone();
    let evaluated:StreamingResult<_,_,TracedEvaluatedOutput>=CircuitBuilder::run_streaming(
        active,GateTraceEvaluateMode::new(AesCcrGateHasher::new(salt),CAP,
            S::from_u128(true_const),S::from_u128(false_const),rx,&[]),
        move |c,w|step_circuit_v2_mem_path(&d,shared,c,w));
    let garbled=producer.join().expect("garbler thread");
    let ct=&garbled.ciphertext_handler_result;
    assert_eq!(ct.blake3_hash,committed.ciphertext_hash());
    assert_eq!(evaluated.output_value.0.value,expect);
    let target=if expect{expected_output.label1}else{expected_output.label0};
    assert_eq!(label_preimage_be(evaluated.output_value.0.active_label),label_preimage_be(target));
    // Receipt contains only public counts and commitment digests; no labels,
    // seeds, salts, inactive input labels, or secret garbling state.
    json!({"shared":shared,"expected_accept":expect,"nonfree_gates":ct.count,
        "ciphertext_bytes":ct.count*16,"ciphertext_blake3":hex(&ct.blake3_hash),
        "ciphertext_merkle_root":hex(&ct.sha256_merkle_root),
        "n":4,"k":1,"seconds":started.elapsed().as_secs_f64()})
}

#[test]
fn trace05ce_shared_mem_path(){
    let started=Instant::now();
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures=root.join("fixtures/trace05a_gpu_cpu_parity");
    let prior:Value=serde_json::from_slice(&fs::read(root.join("receipts/trace05c_real_locality.json")).unwrap()).unwrap();
    let vk:CompactSparkVkJson=serde_json::from_slice(&fs::read(fixtures.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_sha=vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_sha),"2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271");
    let spec=vk.to_verifier_spec(false);
    let prog=compile_spark_verifier_program_v2(&spec,vk_sha,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    assert_eq!(hex(&prog.program_id),prior["program_id"].as_str().unwrap());
    assert_eq!(hex(&prog.descriptor.code_root),prior["code_root"].as_str().unwrap());
    let stride=step_circuit_v2_input_bits(StepKind::MemAndTranscript);
    let mut reports=Vec::new();let mut positive=0u64;let mut negative=0u64;
    let mut garbling=Vec::new();let mut fixture_caps=Vec::new();
    for rec in prior["fixture_runs"].as_array().unwrap(){
        let label=rec["label"].as_str().unwrap();let shard=label.split('_').next().unwrap();
        let raw=fs::read(fixtures.join(format!("{label}_proof.bin"))).unwrap();
        let pi_raw=fs::read(fixtures.join(format!("{shard}_public_inputs.bin"))).unwrap();
        assert_eq!(hex(&Sha256::digest(&raw)),rec["proof_sha256"].as_str().unwrap());
        assert_eq!(hex(&Sha256::digest(&pi_raw)),rec["public_inputs_sha256"].as_str().unwrap());
        let pi=decode_bincode_public_inputs_u32(&pi_raw).unwrap();
        let mut cur=std::io::Cursor::new(&raw);
        let proof:PoseidonProof<EF>=bincode::deserialize_from(&mut cur).unwrap();
        assert_eq!(cur.position() as usize,raw.len());
        let framed=frame_poseidon_spark_proof(&spec,&pi,&proof).unwrap();
        let tape=ProofTapeTree::from_framed(&framed);
        let mut candidates=BTreeMap::new();
        let mut pending=Vec::new();
        let run=execute_program_v2_with_observer(&prog,&pi,&tape,CapturePolicyV2::VerifyAllNative,
            |inst,hdr,_,_|{
                if !pending.is_empty() && (pending.len()==WIDTH || inst.kind!=StepKind::MemAndTranscript as u8){
                    select(&mut candidates,window(&pending,hdr.pc));pending.clear();
                }
                if inst.kind==StepKind::MemAndTranscript as u8{pending.push((hdr.step_index,hdr.pc,*inst));}
                Ok(())
            }).unwrap();
        if !pending.is_empty(){select(&mut candidates,window(&pending,run.final_header.pc));}
        assert!(run.summary.accepted);assert_eq!(run.summary.native_self_check_failures,0);
        assert_eq!(run.summary.total_steps as u64,rec["steps"].as_u64().unwrap());
        assert_eq!(hex(&run.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
        for name in ["width8","multiple_branches","taken","fallthrough","backedge","short_boundary"]{
            assert!(candidates.contains_key(name),"missing {name} in {label}");
        }
        let caps=candidates.keys().copied().collect::<Vec<_>>();
        fixture_caps.push(json!({"fixture":label,"window_categories":caps,"full_native_steps":run.summary.total_steps}));
        drop(run);
        let mut windows=BTreeMap::<u32,(Window,Vec<&str>)>::new();
        for (name,w) in candidates{
            windows.entry(w.start).or_insert_with(||(w.clone(),Vec::new())).1.push(name);
        }
        let mut wanted=BTreeSet::new();
        for (w,_) in windows.values(){for j in 0..w.pcs.len(){wanted.insert(w.start+j as u32);}}
        let captured=execute_program_v2(&prog,&pi,&tape,CapturePolicyV2::CaptureSteps(wanted.clone())).unwrap();
        assert!(captured.summary.accepted);
        assert_eq!(hex(&captured.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
        let by_step=captured.captured_witnesses.into_iter().map(|w|(w.prev.step_index,w)).collect::<BTreeMap<_,_>>();
        assert_eq!(by_step.len(),wanted.len());
        for (_, (w,categories)) in windows{
            let witnesses=(0..w.pcs.len()).map(|j|by_step[&(w.start+j as u32)].clone()).collect::<Vec<StepWitnessV2>>();
            assert_eq!(witnesses.last().unwrap().next.pc,w.exit);
            assert_eq!(witnesses.iter().map(|x|x.prev.pc).collect::<Vec<_>>(),w.pcs);
            assert!(witnesses.iter().all(|x|verify_step_v2_native(&x.prev.state_hash(),&x.next.state_hash(),x)));
            let desc=CheckedV2MemPath::checked(&prog,prog.program_id,w.start,&w.pcs,w.exit).unwrap();
            let bits=encode_v2_mem_path_bits(&witnesses).unwrap();
            assert_eq!(bits.len(),stride*w.pcs.len());
            let a=eval(&desc,false,bits.clone());let b=eval(&desc,true,bits.clone());
            assert!(a.0&&b.0);positive+=1;
            if w.pcs.len()>1{assert!(b.1<a.1);}else{assert_eq!(a.1,b.1);}
            let mut bad=bits.clone();bad[256]^=true;
            assert!(!eval(&desc,true,bad.clone()).0);negative+=1;
            // Corrupt intermediate prev and next copies independently. The
            // shared path must reject even though repeated prior hashes are omitted.
            if w.pcs.len()>1{
                let header_bits=4*32+2+8*256;
                let common=512+2*header_bits+160+17*256;
                let regs=36*32;let tr=32*32+16;
                for offset in [stride, stride+512+32, stride+common, stride+common+2*regs,
                    512+header_bits+32,common+regs,common+2*regs+tr]{
                    let mut invalid=bits.clone();invalid[offset]^=true;
                    assert!(!eval(&desc,true,invalid).0,"interior mutation offset {offset}");negative+=1;
                }
            }
            let mut forged=witnesses.clone();
            forged.last_mut().unwrap().next.pc^=1;
            let forged_bits=encode_v2_mem_path_bits(&forged).unwrap();
            assert!(!eval(&desc,true,forged_bits).0);negative+=1;
            let mut forged=witnesses.clone();
            if let StepPayloadV2::MemAndTranscript{next_regs,..}=&mut forged[0].payload{
                next_regs.r[0]^=1;forged[0].next.regs_hash=next_regs.hash();
            }
            assert!(!eval(&desc,true,encode_v2_mem_path_bits(&forged).unwrap()).0);negative+=1;
            // For a full path, dropping its last step while the next ROM
            // instruction is still MemAndTranscript is an illegal early stop.
            if w.pcs.len()==WIDTH{
                assert!(CheckedV2MemPath::checked(&prog,prog.program_id,w.start,&w.pcs[..WIDTH-1],w.pcs[WIDTH-1]).is_err());
                negative+=1;
            }
            let mut wrong_id=prog.program_id;wrong_id[0]^=1;
            assert!(CheckedV2MemPath::checked(&prog,wrong_id,w.start,&w.pcs,w.exit).is_err());
            negative+=1;
            if garbling.is_empty()&&w.pcs.len()==WIDTH&&categories.contains(&"backedge"){
                // Two fresh instances, one honest input and one corrupted
                // input, without reusing garbler seed or labels between them.
                let mut h=fresh_garble(&desc,true,bits.clone(),true);
                let mut m=fresh_garble(&desc,true,bad,false);
                h["descriptor_id"]=json!(hex(&desc.descriptor_id()));
                m["descriptor_id"]=json!(hex(&desc.descriptor_id()));
                assert_ne!(h["ciphertext_blake3"],m["ciphertext_blake3"]);
                garbling.push(h);garbling.push(m);
            }
            reports.push(json!({"fixture":label,"start":w.start,"pcs":w.pcs,"exit":w.exit,"categories":categories,
                "length":desc.len(),"branches":w.branches,"internal_taken":w.internal_taken,
                "internal_fallthrough":w.internal_fallthrough,"internal_backedge":w.internal_backedge,
                "repeated_pc":w.repeated_pc,"descriptor_id":hex(&desc.descriptor_id()),
                "independent_nonfree":a.1,"shared_nonfree":b.1,"independent_total":a.2,"shared_total":b.2,
                "shared_ciphertext_projection_bytes":16*b.1,"boundary_auth_ratio":a.1 as f64/b.1 as f64}));
        }
    }
    assert_eq!(garbling.len(),2);
    let result=json!({"schema":"whir-trace05c/shared-mem-path-local/v1","positive_windows":positive,
        "negative_checks":negative,"fixture_caps":fixture_caps,"windows":reports,"fresh_garbling":garbling,
        "scope":"fixed authenticated real path, shared-boundary local circuit vs independent pinned per-step control; samples only; no full-trace gate bound or funded descriptor selection",
        "formal_implementation_refinement":false,"full_macro_schedule_enforcement":false,
        "statistical_garbling_qualified":false,"production_ready":false,
        "wall_seconds":started.elapsed().as_secs_f64()});
    println!("TRACE05CE_RESULT {}",serde_json::to_string(&result).unwrap());
    if let Some(out)=std::env::var_os("TRACE05CE_OUT"){
        fs::write(out,serde_json::to_string_pretty(&result).unwrap()+"\n").unwrap();
    }
}
