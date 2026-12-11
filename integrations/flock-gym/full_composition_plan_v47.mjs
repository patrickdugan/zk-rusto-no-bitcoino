// Derive the canonical Stage 3 (full_composition) wire plan directly from the
// registered V32..V43 bindings and hash all 15 modular PQGCPB01 subcircuits.
import {readFileSync,writeFileSync,mkdirSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {join,resolve} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {loadBinding} from "./bind_residual_v33.mjs";
import {originalBasisBinding} from "./original_basis_v34.mjs";
import {claimBinding} from "./running_claim_v36.mjs";
import {binding37} from "./enforced_sum_v37.mjs";
import {binding38} from "./merkle_binding_v38.mjs";
import {schedule39} from "./inner_transcript_v39.mjs";
import {schedule43} from "./connect_lincheck_v43.mjs";
import {STAGE3_INPUT_BITS} from "./neon_contracts.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);};
const shaFile=p=>createHash("sha256").update(readFileSync(p)).digest("hex");

function readNetPin(path){
  const abs=resolve(path);
  const fd=openSync(abs,"r");
  try{
    const size=fstatSync(fd).size;
    ck(size>=24,"netlist header size "+abs);
    const h=Buffer.alloc(24);
    ck(readSync(fd,h,0,24,0)===24,"header read");
    ck(h.subarray(0,8).toString("ascii")==="PQGCPB01","PQGCPB01 magic "+abs);
    const inputs=h.readUInt32LE(8),outputs=h.readUInt32LE(12),gates=h.readUInt32LE(16),ands=h.readUInt32LE(20);
    ck(size===24+4*outputs+12*gates,"exact file size "+abs);
    return {path:abs,sha256:shaFile(abs),inputs,outputs,gates,ands};
  }finally{closeSync(fd);}
}

export function expectedHeadersV47(){
  const pubCfg=JSON.parse(readFileSync(new URL("./public_config_v41.json",import.meta.url),"utf8"));
  const regDigest=Buffer.from(pubCfg.registry_digest_hex,"hex");
  const counts=Buffer.from(pubCfg.counts_hex,"hex");
  ck(regDigest.length===32&&counts.length===8,"public config digest/counts width");
  // Serialized PcsParams (24 B): m=22, log_inv_rate=2, log_batch_size=6, profile=Slim(2), num_lanes=46, merkle_hash=Blake3(1)
  const pcs=Buffer.alloc(24);
  [22,2,6,2,46,1].forEach((v,i)=>pcs.writeUInt32LE(v,4*i));
  const policyHeader=Buffer.concat([regDigest,counts,pcs]);
  ck(policyHeader.length===64,"64-byte policy header");
  // Fixed Slim/chain boolean-256 structural proof tags & counts (16 x u16 LE = 32 B)
  const shapeHeader=Buffer.alloc(32);
  [1,0,0,1,2,0,6,8,15,32,119,46,60,16,41,16].forEach((v,i)=>shapeHeader.writeUInt16LE(v,2*i));
  ck(shapeHeader.length===32,"32-byte shape header");
  return {
    policyHeader,
    policyHeaderHex:policyHeader.toString("hex"),
    shapeHeader,
    shapeHeaderHex:shapeHeader.toString("hex"),
  };
}

export function buildFullCompositionPlanV47(netlistDir){
  const res=loadBinding();
  const v34=originalBasisBinding();
  const v36=claimBinding();
  const v37=binding37(res);
  const capRows=JSON.parse(readFileSync(new URL("./cap_endpoints_v25_receipt.json",import.meta.url),"utf8")).rows;
  const v38=binding38(res,v37,capRows);
  const s39=schedule39(res,v38);
  const s43=schedule43();
  const by43=Object.fromEntries(s43.prior.sources.map(x=>[x.name,x]));

  // Build exact 1-to-1 wire map for V38 namespace [0..1,241,540)
  const rawSpans=[];
  // 1. rho (1,920 bits): v38[0..1920] <- stage2[1..1921]
  rawSpans.push({src:"stage2",src_start:1,dst_start:0,len:1920});
  // 2. s39.outputIds (14,660 bits): v38[outputIds[k]] <- stage2[1921 + k]
  for(let k=0;k<s39.outputIds.length;k++){
    const dst=s39.outputIds[k],src=1921+k;
    const last=rawSpans[rawSpans.length-1];
    if(last&&last.src==="stage2"&&last.src_start+last.len===src&&last.dst_start+last.len===dst){
      last.len++;
    }else{
      rawSpans.push({src:"stage2",src_start:src,dst_start:dst,len:1});
    }
  }
  // 3. s39.sources with oldStart !== null (46,336 bits) <- V44 external inputs (ext[0..165952])
  let s39PayloadBits=0;
  for(const x of s39.sources){
    if(x.oldStart===null)continue;
    const extSrc=by43[x.name];
    ck(extSrc&&extSrc.bytes===x.bytes,"V43 external alias for "+x.name);
    rawSpans.push({src:"ext",src_start:extSrc.offset*8,dst_start:x.oldStart,len:x.bytes*8});
    s39PayloadBits+=x.bytes*8;
  }
  ck(s39PayloadBits===46336,"46,336 shared V39/V44 external payload bits");

  // 4. Opened rows (907,520 bits) <- appended ext[165952..1073472]
  let extAt=165952;
  const rowExtStarts=[];
  for(const m of v37.modules){
    const bits=m.q*m.L*128;
    rowExtStarts.push({level:m.level,ext_bit_start:extAt,ext_byte_start:extAt/8,v38_bit_start:m.rowStart,bits,q:m.q,L:m.L});
    rawSpans.push({src:"ext",src_start:extAt,dst_start:m.rowStart,len:bits});
    extAt+=bits;
  }
  ck(extAt===165952+907520&&extAt===1073472,"907,520 opened-row external bits");

  // 5. Merkle sibling paths (271,104 bits) <- appended ext[1073472..1344576]
  const pathExtStarts=[];
  for(const s of v38.levels){
    const bits=s.q*s.p*256;
    pathExtStarts.push({level:s.level,ext_bit_start:extAt,ext_byte_start:extAt/8,v38_bit_start:s.pathStart,bits,q:s.q,p:s.p});
    rawSpans.push({src:"ext",src_start:extAt,dst_start:s.pathStart,len:bits});
    extAt+=bits;
  }
  ck(extAt===1344576,"1,344,576 bits before policy/cap/shape headers");

  // Assert exact 1-to-1 coverage of all 1,241,540 V38 namespace bits!
  const seen=new Uint8Array(v38.inputs);
  for(const sp of rawSpans){
    ck(sp.dst_start>=0&&sp.dst_start+sp.len<=v38.inputs,"v38 span bounds");
    for(let i=sp.dst_start;i<sp.dst_start+sp.len;i++){
      ck(seen[i]===0,"v38 span overlap at "+i);
      seen[i]=1;
    }
  }
  ck(seen.every(x=>x===1),"every bit in 1,241,540 V38 namespace covered exactly once");

  // External headers: policy (512 bits) + proof_initial_cap (16384 bits) + shape (256 bits) = 17152 bits
  const policyHeaderBit=extAt; extAt+=512;
  const proofInitialCapBit=extAt; extAt+=16384;
  const shapeHeaderBit=extAt; extAt+=256;
  ck(extAt===STAGE3_INPUT_BITS&&extAt===1361728,"1,361,728 total full-composition input bits");

  // Subcircuit wire maps through V37 -> V36 -> V35
  const enforcedInputs=v37.modules.map(m=>m.inputs.slice());
  const runningInputs=v36.claim_inputs.map(i=>{
    const e=v37.oldMap[i];
    ck(e,"v37 oldMap entry "+i);
    if(e.input!==undefined)return [0,e.input];
    return [1,e.module*256+e.output];
  });
  const mapV35ToV38=i=>{
    const a=v36.old_input_map[i];
    ck(a&&a.input!==undefined,"v35->v36 external bit "+i);
    const b=v37.oldMap[a.input];
    ck(b&&b.input!==undefined,"v36->v37 external bit "+a.input);
    return b.input;
  };
  const laneInputs=v34.basis_inputs.map(mapV35ToV38);
  const residualInputs=res.modules.map(m=>m.inputs.map(mapV35ToV38));
  const directInputs=res.tail_map.map(x=>{
    if(x.module!==undefined)return [2+x.module,x.output];
    if(x.input<2048)return [1,x.input];
    const a=v36.old_input_map[x.input];
    if(a.claim!==undefined)return [5,a.claim];
    const b=v37.oldMap[a.input];
    ck(b&&b.input!==undefined,"direct external map "+x.input);
    return [0,b.input];
  });
  const merkleLevels=v38.levels.map(s=>({
    level:s.level,
    leaf_bytes:s.leafBytes,
    p:s.p,
    k_cap:s.K,
    cap_start:s.capStart,
    slots:s.slots.map(z=>({
      row_start:z.rowStart,
      query_start:z.queryStart,
      path_start:z.pathStart,
      cap_bits:z.capBits,
    })),
  }));

  const headers=expectedHeadersV47();
  const cap0ExtBit=by43.cap0.offset*8;
  ck(cap0ExtBit===14840*8,"cap0 external bit offset");

  const enforcedNets=[0,1,2].map(l=>readNetPin(join(netlistDir,`enforced-l${l}.pqgcpb`)));
  const runningNet=readNetPin(join(netlistDir,"running.pqgcpb"));
  const laneNet=readNetPin(join(netlistDir,"lane.pqgcpb"));
  const residualNets=res.modules.map(m=>readNetPin(join(netlistDir,`${m.name}.pqgcpb`)));
  const directNet=readNetPin(join(netlistDir,"direct.pqgcpb"));
  const merklePrefixNets=[0,1,2].map(l=>readNetPin(join(netlistDir,`merkle-l${l}-prefix.pqgcpb`)));
  const merkleTopNets=[0,1,2].map(l=>readNetPin(join(netlistDir,`merkle-l${l}-top.pqgcpb`)));

  const plan={
    schema:"pqgc01b-full-composition-plan/v47",
    total_input_bits:STAGE3_INPUT_BITS,
    v38_namespace_bits:v38.inputs,
    v38_spans:rawSpans,
    enforced_inputs:enforcedInputs,
    running_inputs:runningInputs,
    lane_inputs:laneInputs,
    residual_inputs:residualInputs,
    direct_inputs:directInputs,
    merkle_levels:merkleLevels,
    policy_header_bit:policyHeaderBit,
    expected_policy_header_hex:headers.policyHeaderHex,
    proof_initial_cap_bit:proofInitialCapBit,
    cap0_ext_bit:cap0ExtBit,
    shape_header_bit:shapeHeaderBit,
    expected_shape_header_hex:headers.shapeHeaderHex,
    enforced_nets:enforcedNets,
    running_net:runningNet,
    lane_net:laneNet,
    residual_nets:residualNets,
    direct_net:directNet,
    merkle_prefix_nets:merklePrefixNets,
    merkle_top_nets:merkleTopNets,
  };

  // Compute exact Stage 3 inner+merkle+header gate/AND subtotal
  let v37Gates=enforcedNets.reduce((a,x)=>a+x.gates,0)+runningNet.gates+laneNet.gates+residualNets.reduce((a,x)=>a+x.gates,0)+directNet.gates;
  let v37Ands=enforcedNets.reduce((a,x)=>a+x.ands,0)+runningNet.ands+laneNet.ands+residualNets.reduce((a,x)=>a+x.ands,0)+directNet.ands;
  let v38Gates=0,v38Ands=0;
  for(let l=0;l<3;l++){
    const q=v38.levels[l].q;
    v38Gates+=q*merklePrefixNets[l].gates+merkleTopNets[l].gates;
    v38Ands+=q*merklePrefixNets[l].ands+merkleTopNets[l].ands;
  }
  const summary={
    schema:"pqgc01b-full-composition-plan-summary/v47",
    total_input_bits:STAGE3_INPUT_BITS,
    total_input_bytes:STAGE3_INPUT_BITS/8,
    v38_namespace_bits:v38.inputs,
    v38_span_count:rawSpans.length,
    row_ext_layout:rowExtStarts,
    path_ext_layout:pathExtStarts,
    policy_header_byte:policyHeaderBit/8,
    proof_initial_cap_byte:proofInitialCapBit/8,
    cap0_ext_byte:cap0ExtBit/8,
    shape_header_byte:shapeHeaderBit/8,
    v37_inner_gates:v37Gates,
    v37_inner_ands:v37Ands,
    v38_merkle_gates:v38Gates,
    v38_merkle_ands:v38Ands,
    shared_input_ownership:{
      v44_base_external_bits:165952,
      opened_rows_bits:907520,
      merkle_siblings_bits:271104,
      policy_header_bits:512,
      proof_initial_cap_bits:16384,
      shape_header_bits:256,
      duplicated_free_challenges:0,
      duplicated_free_claims:0,
      new_external_advice_bits:0,
    },
  };
  return {plan,summary};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  const [netlistDir,outDir]=process.argv.slice(2);
  ck(netlistDir&&outDir,"usage: full_composition_plan_v47.mjs NETLIST_DIR OUT_DIR");
  mkdirSync(outDir,{recursive:true});
  const {plan,summary}=buildFullCompositionPlanV47(netlistDir);
  const bytes=Buffer.from(JSON.stringify(plan)+"\n");
  const planPath=join(outDir,"full-composition-plan-v47.json");
  writeFileSync(planPath,bytes);
  const sha=createHash("sha256").update(bytes).digest("hex");
  writeFileSync(join(outDir,"full-composition-plan-summary.json"),JSON.stringify({...summary,plan_bytes:bytes.length,plan_sha256:sha},null,2)+"\n");
  console.log(JSON.stringify({...summary,plan_bytes:bytes.length,plan_sha256:sha},null,2));
}
