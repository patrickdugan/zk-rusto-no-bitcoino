//! TRACE-05C-G: count every executed path using measured local circuit
//! templates and explicitly charged linkage. The full execution chronology is
//! replayed, not every instantiated Boolean circuit. The ledger remains a
//! conditional composition estimate (constant-pinned equality shapes).
use std::{collections::{BTreeMap,BTreeSet},fs,path::PathBuf,time::Instant};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode}};
use serde_json::{Value,json};
use sha2::{Digest,Sha256};
use spartan_whir::{PoseidonProof,QuinticExtension as EF};
use whir_bitvm::{
    spark_program_v2::{SHZ_K1_PROFILE_ID_V2,SHZ_K1_RELATION_ID_V2,compile_spark_verifier_program_v2},
    trace_vm::{CompactSparkVkJson,ProofTapeTree,StepKind,decode_bincode_public_inputs_u32,frame_poseidon_spark_proof},
    trace_vm_v2::{CapturePolicyV2,MTV2_BRANCH,execute_program_v2,execute_program_v2_with_observer,
        instruction_op_signature_v2,verify_step_v2_native},
    trace_step_circuits_v2::{CheckedV2MemPath,PinnedV2RomInstruction,encode_step_witness_v2_bits,
        encode_v2_mem_path_bits,run_step_circuit_v2_by_kind,step_circuit_v2_mem_pinned_local,
        step_circuit_v2_mem_path},
};
const WIDTH:usize=8;
const CAP:usize=1<<20;
const BOUNDARY_EQ:u64=4625;
const REMOVED_PREV_AUTH:u64=241454;
const LIMIT_BYTES:u64=1<<30;
type Hash=[u8;32];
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

fn path_cost(local_sum:u64,len:usize,shared:bool)->u64{
    assert!((1..=WIDTH).contains(&len));
    let n=len as u64;
    // Four field-wise boundary equality conjunctions; their combined
    // 4626 variable comparisons require 4625 non-free AND gates.
    // Two 32-bit endpoint equalities cost 62; final 2*n+1-way AND costs 2*n.
    let control=local_sum+(n-1)*BOUNDARY_EQ+62+2*n;
    if shared{control-(n-1)*REMOVED_PREV_AUTH}else{control}
}

#[derive(Clone,Debug)]
struct Group{start:u32,pcs:Vec<u32>,exit:u32,local_sum:u64,branches:u64}
#[derive(Default)]
struct Ledger{
    leaves:u64,mem_leaves:u64,mem_steps:u64,nonmem_steps:u64,
    baseline:u64,local_pinned:u64,control:u64,shared:u64,
    max_leaf:u64,over_budget:u64,branches:u64,
    lengths:BTreeMap<usize,u64>,shapes:BTreeMap<Vec<u8>,u64>,
}
impl Ledger{
    fn charge(&mut self,cost:u64){
        self.leaves+=1;self.shared+=cost;self.max_leaf=self.max_leaf.max(cost);
        self.over_budget+=u64::from(cost*16>LIMIT_BYTES);
    }
}

#[test]
fn trace05cg_exact_cost_ledger(){
    let started=Instant::now();
    let root=PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let receipts=root.join("receipts");
    let fixtures=root.join("fixtures/trace05a_gpu_cpu_parity");
    let read=|p:&str|->Value{serde_json::from_slice(&fs::read(receipts.join(p)).unwrap()).unwrap()};
    let prior=read("trace05c_real_locality.json");
    let dynamic=read("trace05cd_dynamic_path.json");
    let shared=read("trace05ce_shared_mem_path.json");
    let vk:CompactSparkVkJson=serde_json::from_slice(&fs::read(fixtures.join("spark_vk_compact.json")).unwrap()).unwrap();
    let vk_sha=vk.vk_sha256_bytes().unwrap();
    assert_eq!(hex(&vk_sha),"2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271");
    let spec=vk.to_verifier_spec(false);
    let prog=compile_spark_verifier_program_v2(&spec,vk_sha,SHZ_K1_RELATION_ID_V2,SHZ_K1_PROFILE_ID_V2);
    assert_eq!(hex(&prog.program_id),prior["program_id"].as_str().unwrap());
    assert_eq!(hex(&prog.descriptor.code_root),prior["code_root"].as_str().unwrap());
    // Check all static ROM descriptors for the memory class, including generic fallback.
    let mut static_count=BTreeMap::<u8,u64>::new();
    for pc in 0..prog.rom.code_len{
        let inst=prog.rom.fetch(pc);
        if inst.kind==StepKind::MemAndTranscript as u8{
            let pin=PinnedV2RomInstruction::checked_memory(&prog,prog.program_id,pc as u32).unwrap();
            assert_eq!(pin.opcode(),inst.sub_op);
            *static_count.entry(inst.sub_op).or_default()+=1;
        }
    }
    let mut baseline_counts=BTreeMap::<u8,u64>::new();
    let mut local_counts=BTreeMap::<u8,u64>::new();
    let mut sample_rows=Vec::new();
    let mut all_sig=BTreeSet::new();
    let mut all_pcs=BTreeSet::new();
    let mut traces=Vec::new();
    let mut total_baseline=0u64;let mut total_shared=0u64;let mut total_control=0u64;let mut total_pinned=0u64;
    let mut total_leaves=0u64;let mut total_steps=0u64;
    for rec in prior["fixture_runs"].as_array().unwrap(){
        let label=rec["label"].as_str().unwrap();
        let shard=label.split('_').next().unwrap();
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
        let sample=execute_program_v2(&prog,&pi,&tape,CapturePolicyV2::FirstOfEachOpcodeSignature).unwrap();
        assert!(sample.summary.accepted);
        assert_eq!(hex(&sample.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
        let mut fixture_sig=BTreeSet::new();
        for w in &sample.captured_witnesses{
            let sig=instruction_op_signature_v2(&w.inst);
            assert!(fixture_sig.insert(sig));all_sig.insert(sig);all_pcs.insert(w.prev.pc);
            let p=w.prev.state_hash();let n=w.next.state_hash();
            assert!(verify_step_v2_native(&p,&n,w));
            let kind=w.kind;
            let bits=encode_step_witness_v2_bits(&p,&n,w);
            let base= CircuitBuilder::run_streaming(Bits(bits.clone()),ExecuteMode::with_capacity(CAP),
                move |c,ww|run_step_circuit_v2_by_kind(kind,c,ww));
            let b:bool=base.output_value;assert!(b);
            let g=base.gate_count.nonfree_gate_count();
            if let Some(old)=baseline_counts.insert(kind as u8,g){assert_eq!(old,g,"generic shape count");}
            let mut local=g;
            if kind==StepKind::MemAndTranscript{
                let pin=PinnedV2RomInstruction::checked_memory(&prog,prog.program_id,w.prev.pc).unwrap();
                let res=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(CAP),
                    |c,ww|step_circuit_v2_mem_pinned_local(&pin,c,ww));
                let ok:bool=res.output_value;assert!(ok);
                local=res.gate_count.nonfree_gate_count();
                if let Some(old)=local_counts.insert(w.inst.sub_op,local){assert_eq!(old,local,"pinned opcode non-free count");}
            }
            sample_rows.push(json!({"fixture":label,"pc":w.prev.pc,"signature":sig,"generic_nonfree":g,"pinned_local_nonfree":local}));
        }
        assert_eq!(baseline_counts.len(),6);
        let expected_signatures=rec["opcode_histogram"].as_array().unwrap().iter().map(|v|
            (v["kind"].as_u64().unwrap() as u8,v["sub_op"].as_u64().unwrap() as u8,v["variant"].as_u64().unwrap() as u8)).collect::<BTreeSet<_>>();
        assert_eq!(fixture_sig,expected_signatures);
        drop(sample);
        let mut ledger=Ledger::default();
        let mut pending:Vec<(u32,u32,u8)>=Vec::new();
        let mut selected=BTreeMap::<u32,Group>::new();
        let mut thresholds=vec![rec["steps"].as_u64().unwrap()/4,rec["steps"].as_u64().unwrap()/2,
            3*rec["steps"].as_u64().unwrap()/4].into_iter().peekable();
        let recorded=shared["windows"].as_array().unwrap().iter().filter(|v|v["fixture"]==label)
            .map(|v|v["start"].as_u64().unwrap() as u32).collect::<BTreeSet<_>>();
        let mut flush=|ledger:&mut Ledger,pending:&mut Vec<(u32,u32,u8)>,exit:u32|{
            if pending.is_empty(){return;}
            let n=pending.len();let sum=pending.iter().map(|x|local_counts[&x.2]).sum::<u64>();
            let c=path_cost(sum,n,false);let s=path_cost(sum,n,true);
            let start=pending[0].0;
            let branch_count=pending.iter().filter(|x|x.2==MTV2_BRANCH).count() as u64;
            let shape=pending.iter().map(|x|x.2).collect::<Vec<_>>();
            *ledger.shapes.entry(shape).or_default()+=1;
            *ledger.lengths.entry(n).or_default()+=1;
            ledger.mem_leaves+=1;ledger.mem_steps+=n as u64;ledger.branches+=branch_count;
            ledger.control+=c;ledger.local_pinned+=sum;ledger.charge(s);
            let mut choose=recorded.contains(&start);
            if thresholds.peek().is_some_and(|&x|u64::from(start)>=x){
                thresholds.next();choose=true;
            }
            if choose{
                selected.insert(start,Group{start,pcs:pending.iter().map(|x|x.1).collect(),exit,local_sum:sum,branches:branch_count});
            }
            pending.clear();
        };
        let run=execute_program_v2_with_observer(&prog,&pi,&tape,CapturePolicyV2::VerifyAllNative,
            |inst,hdr,_,_|{
                ledger.baseline+=baseline_counts[&inst.kind];
                if !pending.is_empty()&&(pending.len()==WIDTH||inst.kind!=5){flush(&mut ledger,&mut pending,hdr.pc);}
                if inst.kind==5{
                    pending.push((hdr.step_index,hdr.pc,inst.sub_op));
                }else{
                    let cost=baseline_counts[&inst.kind];
                    ledger.nonmem_steps+=1;ledger.local_pinned+=cost;ledger.control+=cost;ledger.charge(cost);
                }
                Ok(())
            }).unwrap();
        flush(&mut ledger,&mut pending,run.final_header.pc);
        drop(flush);
        assert!(run.summary.accepted);assert_eq!(run.summary.native_self_check_failures,0);
        assert_eq!(hex(&run.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
        let steps=run.summary.total_steps as u64;
        assert_eq!(steps,rec["steps"].as_u64().unwrap());
        assert_eq!(steps,ledger.mem_steps+ledger.nonmem_steps);
        assert_eq!(ledger.mem_steps,ledger.lengths.iter().map(|(l,n)|*l as u64 * *n).sum::<u64>());
        assert_eq!(ledger.mem_leaves,ledger.lengths.values().sum::<u64>());
        assert_eq!(ledger.leaves,ledger.mem_leaves+ledger.nonmem_steps);
        assert_eq!(ledger.control-ledger.shared,(ledger.mem_steps-ledger.mem_leaves)*REMOVED_PREV_AUTH);
        let d=dynamic["fixture_runs"].as_array().unwrap().iter().find(|v|v["label"]==label).unwrap();
        let p=d["profiles"].as_array().unwrap().iter().find(|v|v["metrics"]["arm"]=="bounded_mem_path"&&v["metrics"]["width"]==WIDTH).unwrap();
        assert_eq!(ledger.leaves,p["metrics"]["dynamic_leaves"].as_u64().unwrap());
        assert!(recorded.iter().all(|k|selected.contains_key(k)));
        let independent_baseline=rec["opcode_histogram"].as_array().unwrap().iter().map(|x|
            x["count"].as_u64().unwrap()*baseline_counts[&(x["kind"].as_u64().unwrap() as u8)]).sum::<u64>();
        assert_eq!(ledger.baseline,independent_baseline);
        drop(run);
        let mut wanted=BTreeSet::new();
        for g in selected.values(){for j in 0..g.pcs.len(){wanted.insert(g.start+j as u32);}}
        let cap=execute_program_v2(&prog,&pi,&tape,CapturePolicyV2::CaptureSteps(wanted.clone())).unwrap();
        assert!(cap.summary.accepted);
        assert_eq!(hex(&cap.summary.checkpoint_merkle_root),rec["checkpoint_merkle_root"].as_str().unwrap());
        let cap_by_step=cap.captured_witnesses.into_iter().map(|w|(w.prev.step_index,w)).collect::<BTreeMap<_,_>>();
        assert_eq!(cap_by_step.len(),wanted.len());
        let mut validations=Vec::new();
        for g in selected.values(){
            let ws=(0..g.pcs.len()).map(|j|cap_by_step[&(g.start+j as u32)].clone()).collect::<Vec<_>>();
            assert_eq!(ws.last().unwrap().next.pc,g.exit);
            assert_eq!(ws.iter().map(|w|w.prev.pc).collect::<Vec<_>>(),g.pcs);
            let desc=CheckedV2MemPath::checked(&prog,prog.program_id,g.start,&g.pcs,g.exit).unwrap();
            let bits=encode_v2_mem_path_bits(&ws).unwrap();
            let c=CircuitBuilder::run_streaming(Bits(bits.clone()),ExecuteMode::with_capacity(CAP),
                |cx,ww|step_circuit_v2_mem_path(&desc,false,cx,ww));
            let s=CircuitBuilder::run_streaming(Bits(bits),ExecuteMode::with_capacity(CAP),
                |cx,ww|step_circuit_v2_mem_path(&desc,true,cx,ww));
            let c_ok:bool=c.output_value;let s_ok:bool=s.output_value;assert!(c_ok&&s_ok);
            assert_eq!(c.gate_count.nonfree_gate_count(),path_cost(g.local_sum,g.pcs.len(),false));
            assert_eq!(s.gate_count.nonfree_gate_count(),path_cost(g.local_sum,g.pcs.len(),true));
            if let Some(old)=shared["windows"].as_array().unwrap().iter().find(|v|v["fixture"]==label&&v["start"]==g.start){
                assert_eq!(old["shared_nonfree"].as_u64().unwrap(),s.gate_count.nonfree_gate_count());
                assert_eq!(old["independent_nonfree"].as_u64().unwrap(),c.gate_count.nonfree_gate_count());
            }
            validations.push(json!({"start":g.start,"length":g.pcs.len(),"branches":g.branches,"pcs":g.pcs,
                "recorded_control":recorded.contains(&g.start),"measured_control":c.gate_count.nonfree_gate_count(),
                "measured_shared":s.gate_count.nonfree_gate_count(),"composition_count_match":true}));
        }
        // The largest measured local template gives a width-only conservative
        // envelope under the same count-invariance assumption.
        let max_local=*local_counts.values().max().unwrap();
        let width_envelope=path_cost(max_local*WIDTH as u64,WIDTH,true).max(*baseline_counts.values().max().unwrap());
        assert!(ledger.max_leaf<=width_envelope);
        total_baseline+=ledger.baseline;total_control+=ledger.control;total_shared+=ledger.shared;total_pinned+=ledger.local_pinned;
        total_leaves+=ledger.leaves;total_steps+=steps;
        let shape_counts=ledger.shapes.iter().map(|(shape,count)|json!({"opcodes":shape,"count":count})).collect::<Vec<_>>();
        let result=json!({"label":label,"steps":steps,"leaves":ledger.leaves,"memory_leaves":ledger.mem_leaves,
            "memory_steps":ledger.mem_steps,"nonmemory_steps":ledger.nonmem_steps,"branches":ledger.branches,
            "length_histogram":ledger.lengths,"distinct_opcode_shapes":ledger.shapes.len(),"shape_histogram":shape_counts,
            "baseline_generic_nonfree":ledger.baseline,"pinned_local_nonfree":ledger.local_pinned,
            "independent_path_nonfree":ledger.control,"shared_path_nonfree":ledger.shared,
            "shared_boundary_savings":ledger.control-ledger.shared,
            "aggregate_gate_ratio":ledger.baseline as f64/ledger.shared as f64,
            "leaf_ratio":steps as f64/ledger.leaves as f64,
            "max_projected_leaf_ciphertext_bytes":16*ledger.max_leaf,
            "width_envelope_ciphertext_bytes":16*width_envelope,"leaves_above_1gib":ledger.over_budget,
            "sampled_exact_composition_checks":validations});
        // Keep the large shape histogram in the downloadable receipt; log
        // a compact summary to prevent CI log truncation.
        let mut compact=result.clone();compact.as_object_mut().unwrap().remove("shape_histogram");
        println!("TRACE05CG_FIXTURE {}",serde_json::to_string(&compact).unwrap());
        traces.push(result);
    }
    let receipt=json!({"schema":"whir-trace05c/compositional-cost-ledger/v1","width":WIDTH,
        "static_memory_descriptors":static_count,"generic_counts":baseline_counts,"pinned_memory_counts":local_counts,
        "distinct_real_pcs":all_pcs.len(),"distinct_real_signatures":all_sig.len(),"local_samples":sample_rows,
        "boundary_eq_nonfree":BOUNDARY_EQ,"shared_boundary_delta":REMOVED_PREV_AUTH,
        "aggregate_steps":total_steps,"aggregate_leaves":total_leaves,"aggregate_baseline_nonfree":total_baseline,
        "aggregate_pinned_nonfree":total_pinned,"aggregate_control_nonfree":total_control,"aggregate_shared_nonfree":total_shared,
        "aggregate_gate_ratio":total_baseline as f64/total_shared as f64,
        "aggregate_leaf_ratio":total_steps as f64/total_leaves as f64,
        "fixture_runs":traces,"scope":"all executed paths accounted for using measured invariant opcode-family template counts, analytic linkage and verified sampled composition; not actual full-trace garbling or exhaustive all-PC circuit generation",
        "full_trace_garbling_executed":false,"full_macro_schedule_enforcement":false,
        "formal_implementation_refinement":false,"production_ready":false,"wall_seconds":started.elapsed().as_secs_f64()});
    let mut compact=receipt.clone();compact.as_object_mut().unwrap().remove("fixture_runs");compact.as_object_mut().unwrap().remove("local_samples");
    println!("TRACE05CG_LEDGER {}",serde_json::to_string(&compact).unwrap());
    if let Some(out)=std::env::var_os("TRACE05CG_OUT"){fs::write(out,serde_json::to_string_pretty(&receipt).unwrap()+"\n").unwrap();}
}
