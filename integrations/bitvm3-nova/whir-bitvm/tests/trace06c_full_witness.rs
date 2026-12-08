//! TRACE06C: export public research-fixture inputs, then re-evaluate full inputs recovered from confirmed duty spends.
//! Each window is from the pinned V2 trace; invalid claims replace its final
//! checkpoint and corresponding claimed hash input. No fresh garbling or
//! active-security claim is made in this test.
use std::{collections::{BTreeMap,BTreeSet},fs,path::PathBuf};
use garbled_snark_verifier::{WireId,circuit::{CircuitBuilder,CircuitInput,CircuitMode,EncodeInput,ExecuteMode,StreamingResult}};
use serde_json::{Value,json};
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
#[test]
fn trace06c_full_witness(){
    // Separate processes: generate public fixture inputs, or independently
    // rederive the reference paths and evaluate bytes recovered from Core.
    let packed_dir=std::env::var_os("TRACE06C_PACKED_DIR").map(PathBuf::from);
    let recovered_dir=std::env::var_os("TRACE06C_RECOVERED_DIR").map(PathBuf::from);
    assert_ne!(packed_dir.is_some(),recovered_dir.is_some(),"select exactly one mode");
    if let Some(dir)=&packed_dir{fs::create_dir_all(dir).unwrap();}
    let mut replay_rows=Vec::new();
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
    let mut rows=Vec::new();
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
            let case_id=format!("{label}-{start}");
            assert_eq!(bits.len(),175648);
            assert_eq!(bytes.len(),21956);
            let digest=Sha256::digest(&bytes);
            if let Some(dir)=&packed_dir{
                fs::write(dir.join(format!("{case_id}.bin")),&bytes).unwrap();
            }
            if let Some(dir)=&recovered_dir{
                for size in [64,80]{
                    let file=dir.join(format!("{case_id}-{size}.bin"));
                    assert_eq!(fs::metadata(&file).unwrap().len(),bytes.len() as u64);
                    let actual=fs::read(file).unwrap();
                    assert_eq!(Sha256::digest(&actual),digest);
                    assert_eq!(actual,bytes,"confirmed transaction did not publish the exact committed input");
                    let unpacked=actual.iter().flat_map(|&b|(0..8).map(move |i|((b>>i)&1)!=0)).collect::<Vec<_>>();
                    assert_eq!(unpacked.len(),bits.len());
                    let observed=eval(&path,unpacked);
                    assert_eq!(observed,claimed);
                    replay_rows.push(json!({"case_id":case_id,"piece_bytes":size,"input_bytes":actual.len(),
                        "input_sha256":hex(&digest),"exact_reference_bytes":true,
                        "verdict_valid":observed.0,"execute_nonfree":observed.1}));
                }
            }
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
    assert_eq!(result,old,"exact manifest must match TRACE06B");
    if recovered_dir.is_some(){
        assert_eq!(replay_rows.len(),16);
        let output=json!({"schema":"whir-trace06c/recovered-input-evaluation/v1",
            "rows":replay_rows,"scope":"independent pinned reference path derivation and ExecuteMode evaluation of recovered confirmed-transaction input; no active-label or funded verdict qualification",
            "trustless_funded_verdict_binding":false,"label_acquisition_qualified":false,"production_ready":false});
        println!("TRACE06C_REPLAY {}",serde_json::to_string(&output).unwrap());
        let p=std::env::var_os("TRACE06C_REPLAY_OUT").expect("replay output");
        fs::write(p,serde_json::to_string_pretty(&output).unwrap()+"\n").unwrap();
    }else{
        println!("TRACE06C_MANIFEST_MATCH 8");
    }
}
