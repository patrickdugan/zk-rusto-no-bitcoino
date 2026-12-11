// Stage 3 (full_composition) native-vs-independent-vs-program replay & fixture builder.
import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {loadBinding} from "./bind_residual_v33.mjs";
import {claimBinding,claimReference} from "./running_claim_v36.mjs";
import {binding37,laneReference} from "./enforced_sum_v37.mjs";
import {binding38,referenceLevel38} from "./merkle_binding_v38.mjs";
import {utilities39} from "./inner_transcript_v39.mjs";
import {word42} from "./zerocheck_v42.mjs";
import {packWords43} from "./lincheck_v43.mjs";
import {schedule43,referenceConnected43} from "./connect_lincheck_v43.mjs";
import {evaluateProgram44} from "./matrix_program_v44.mjs";
import {RS45,evaluateRingSwitch45} from "./ring_switch_program_v45.mjs";
import {MA46,mergedAssistOracle46,evaluateMergedAssist46} from "./merged_assist_program_v46.mjs";
import {expectedHeadersV47} from "./full_composition_plan_v47.mjs";
import {
  STAGE2_OUTPUT_CONTRACT_SHA256,
  STAGE3_INPUT_BITS,
  STAGE3_OUTPUT_BITS,
  STAGE3_OUTPUT_CONTRACT,
  STAGE3_OUTPUT_CONTRACT_SHA256,
} from "./neon_contracts.mjs";

const args=process.argv.slice(2);
if(args.length<7){
  throw Error("usage: replay_native_v47.mjs NATIVE_DIR MATRIX_PROG RS_PROG MA_PROG FULL_PLAN OUT_DIR PARENT_NETLIST_SHA [CODE_COMMIT] [PARENT_COMMIT]");
}
const [nativeDir,matrixProgPath,rsProgPath,maProgPath,fullPlanPath,outDir,parentNetlistSha,codeCommitOpt,parentCommitOpt]=args;
const codeCommit=codeCommitOpt||"0".repeat(40);
const parentCommit=parentCommitOpt||"0".repeat(40);
mkdirSync(outDir,{recursive:true});

const ck=(x,m)=>{if(!x)throw Error(m);};
const sha=b=>createHash("sha256").update(b).digest("hex");
const {bit,put}=utilities39();

const sc=schedule43(),lib=hashShapeLibrary();
const resBind=loadBinding();
const capRows=JSON.parse(readFileSync(new URL("./cap_endpoints_v25_receipt.json",import.meta.url),"utf8")).rows;
const v36=claimBinding();
const v37=binding37(resBind);
const v38=binding38(resBind,v37,capRows);
const headers=expectedHeadersV47();

const matrixProg=JSON.parse(readFileSync(matrixProgPath,"utf8"));
const rsProg=JSON.parse(readFileSync(rsProgPath,"utf8"));
const maProg=JSON.parse(readFileSync(maProgPath,"utf8"));
const plan=JSON.parse(readFileSync(fullPlanPath,"utf8"));
ck(plan.schema==="pqgc01b-full-composition-plan/v47"&&plan.total_input_bits===STAGE3_INPUT_BITS,"full plan schema");

const nativeData=JSON.parse(readFileSync(join(nativeDir,"full47.json"),"utf8"));
ck(nativeData.schema==="pqgc01b-native-full-composition/v47"&&nativeData.ordinary_verify_preserved===true,"native v47 schema");
ck(nativeData.policy_controls.length===14&&nativeData.policy_controls.every(x=>x.rejected===true),"14 policy controls");
ck(nativeData.toy_collision_qualification.independent_cap_accept===true&&nativeData.toy_collision_qualification.shared_top_accept===false,"toy collision qualification");
ck(nativeData.connected_cases.length===12,"12 full-composition cases");

function readWordBits(buf,bitStart){
  let v=0n;
  for(let b=0;b<128;b++)if(bit(buf,bitStart+b))v|=1n<<BigInt(b);
  return v;
}

// Independent V35/V34/V32/V33 inner-residual reference (exact formula from connected_fixtures_v35.mjs, laneMajor=true)
const P128=(1n<<128n)|0x87n,M128=(1n<<128n)-1n;
const mul128=(a,b)=>{let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P128;}return r;};
function inv128(a){ck(a!==0n,"inv128 zero");let r=1n,e=M128-1n;while(e){if(e&1n)r=mul128(r,a);a=mul128(a,a);e>>=1n;}return r;}
const ext256=(a,b)=>{const p=mul128(a[0],b[0]),q=mul128(a[1],b[1]);return [p^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n),mul128(a[0],b[1])^mul128(a[1],b[0])^q];};
const add256=(a,b)=>[a[0]^b[0],a[1]^b[1]];
const scale256=(a,b)=>[mul128(a[0],b),mul128(a[1],b)];
const denV35=Array.from({length:9},(_,k)=>{let r=1n;for(let i=0;i<(1<<k);i++)r=mul128(r,(1n<<BigInt(k))^BigInt(i));return r;});
const recipV35=denV35.map(inv128);
const normCache=new Map();
function normalizedV35(q){
  if(normCache.has(q))return normCache.get(q);
  let x=BigInt(q),out=[];
  for(let k=0;k<9;k++){out.push(mul128(x,recipV35[k]));x=mul128(x,x)^mul128(x,denV35[k]);}
  normCache.set(q,out);return out;
}
function wordIds(buf,ids){
  ck(ids.length===128,"wordIds length");
  let x=0n;
  for(let i=0;i<128;i++)if(bit(buf,ids[i]))x|=1n<<BigInt(i);
  return x;
}
function referenceV35(b){
  const zero=[0n,0n],one=[1n,0n],lengths=[15,10,10,7,7],groups=[0,1,1,2,2];
  const residues=[];
  for(const mod of resBind.modules){
    const s=capRows.find(x=>x.profile==="slim"&&x.level===mod.level);
    const f=[6,3,0][mod.level],a=mod.alpha_bits/128;
    let at=0;
    const take=()=>{const v=wordIds(b,mod.inputs.slice(at,at+128));at+=128;return v;};
    const alpha=Array.from({length:a},take),fixed=Array.from({length:f},()=>[take(),take()]);
    const slots=s.summand_depths.flatMap(c=>Array.from({length:1<<c},(_,j)=>({c,j,lo:s.d-c})));
    const out=Array.from({length:8},()=>[0n,0n]);
    for(let i=0;i<slots.length;i++){
      const v=slots[i];
      let q=0;for(let k=0;k<v.lo;k++)q|=bit(b,mod.inputs[at++])<<k;
      const w=normalizedV35((v.j<<v.lo)|q);
      let eq=1n;for(let k=0;k<a;k++)eq=mul128(eq,alpha[k]^(((i>>k)&1)?0n:1n));
      let pre=one;for(let k=0;k<f;k++)pre=ext256(pre,add256(one,scale256(fixed[k],1n^w[k])));
      for(let y=0;y<8;y++){
        let c=eq;for(let k=0;k<3;k++)if((y>>k)&1)c=mul128(c,w[f+k]);
        out[y]=add256(out[y],scale256(pre,c));
      }
    }
    ck(at===mod.inputs.length,"v35 module consumed");
    if(!f)ck(out.every(v=>v[1]===0n),"L2 base residue");
    residues.push(out);
  }
  let at=0;
  const take=()=>{const v=readWordBits(b,at);at+=128;return v;};
  const vec=n=>Array.from({length:n},()=>[take(),take()]);
  const rho=Array.from({length:15},take),gamma=take(),initial=vec(6),L=[vec(4),vec(4)];
  const Z=lengths.map(n=>Array.from({length:n},take)),betas=Array.from({length:5},take),bs=Array.from({length:3},take);
  const Y=vec(8),claim=[take(),take()];
  ck(at===resBind.outer_input_bits,"v35 outer consumed");
  const fixed=[initial.concat(L[0].slice(1),L[1].slice(1)),L[0].concat(L[1].slice(1)),L[1]];
  const C=L.map(x=>add256(one,ext256(x[0],[1n,1n]))),S=[ext256(C[0],C[1]),C[1],one];
  const pt=Array.from({length:15},(_,i)=>rho[(i+9)%15]);
  let pre=one;for(let k=0;k<12;k++)pre=ext256(pre,add256(fixed[0][k],[1n^pt[k],0n]));
  const B=Array.from({length:8},(_,y)=>{let s=gamma;for(let j=0;j<3;j++)s=mul128(s,pt[12+j]^(((y>>j)&1)?0n:1n));return scale256(pre,s);});
  const V=B.map(v=>ext256(v,S[0]));
  for(let j=0;j<5;j++){
    const g=groups[j],F=fixed[g],z=Z[j];
    let p=scale256(S[g],betas[j]);
    for(let k=0;k<F.length;k++)p=ext256(p,add256(F[k],[1n^z[k],0n]));
    for(let y=0;y<8;y++){let v=p;for(let k=0;k<3;k++)v=scale256(v,z[F.length+k]^(((y>>k)&1)?0n:1n));V[y]=add256(V[y],v);}
  }
  for(let g=0;g<3;g++){
    const s=scale256(S[g],bs[g]);
    for(let y=0;y<8;y++)V[y]=add256(V[y],ext256(residues[g][y],s));
  }
  const actual=V.reduce((a,v,i)=>add256(a,ext256(v,Y[i])),zero);
  const accept=actual[0]===claim[0]&&actual[1]===claim[1];
  return {actual,accept};
}

function evalStage2Connected(extBase){
  const r43=referenceConnected43(lib,sc,extBase);
  const pkt=[];
  for(let w=0;w<93;w++)pkt.push(readWordBits(r43.output,54089+128*w));
  const m44=evaluateProgram44(matrixProg,pkt);
  const transcriptOk=bit(r43.output,33861)===1;
  const zerocheckOk=bit(r43.output,33862)===1;
  const matrixOk=m44.equal;
  const v44Accept=(bit(r43.output,0)===1)&&matrixOk;
  ck(v44Accept===(transcriptOk&&zerocheckOk&&matrixOk),"v44 conjunction");

  const v44Out=new Uint8Array(Math.ceil(66123/8));
  for(let i=0;i<65993;i++)put(v44Out,i,bit(r43.output,i));
  put(v44Out,65993,+matrixOk);
  put(v44Out,65994,+v44Accept);
  for(let b=0;b<128;b++)put(v44Out,65995+b,Number((m44.rhs>>BigInt(b))&1n));

  const rsWords=[];
  const ab=RS45.v44Offsets.abClaimBit,cc=RS45.v44Offsets.cClaimBit;
  rsWords.push(readWordBits(v44Out,ab),readWordBits(v44Out,ab+128),readWordBits(v44Out,ab+17*128));
  for(let i=0;i<128;i++)rsWords.push(word42(extBase,RS45.v44Offsets.ringValues0Byte+16*i));
  for(let i=0;i<7;i++)rsWords.push(readWordBits(v44Out,RS45.v44Offsets.ringR0Bit+128*i));
  rsWords.push(readWordBits(v44Out,cc),readWordBits(v44Out,cc+128),readWordBits(v44Out,cc+17*128));
  for(let i=0;i<128;i++)rsWords.push(word42(extBase,RS45.v44Offsets.ringValues1Byte+16*i));
  for(let i=0;i<7;i++)rsWords.push(readWordBits(v44Out,RS45.v44Offsets.ringR1Bit+128*i));

  const rsEv=evaluateRingSwitch45(rsProg,rsWords);
  const s1Accept=v44Accept&&rsEv.ringSwitchAccept;
  const s1Out=new Uint8Array(Math.ceil(RS45.connectedOutputBits/8));
  for(let i=0;i<66123;i++)put(s1Out,i,bit(v44Out,i));
  put(s1Out,66123,+rsEv.claimEq0);
  put(s1Out,66124,+rsEv.claimEq1);
  put(s1Out,66125,+rsEv.ringSwitchAccept);
  put(s1Out,66126,+s1Accept);
  const rsExp=packWords43(rsEv.exportWords);
  for(let i=0;i<rsEv.exportWords.length*128;i++)put(s1Out,66127+i,bit(rsExp,i));

  const maWords=[];
  for(let i=0;i<2;i++)maWords.push(readWordBits(s1Out,19269+128*i));
  for(let i=0;i<15;i++)maWords.push(readWordBits(s1Out,19525+128*i));
  maWords.push(readWordBits(s1Out,21701));
  for(let i=0;i<15;i++)maWords.push(readWordBits(s1Out,21829+128*i));
  for(let i=0;i<32;i++)maWords.push(readWordBits(s1Out,23749+128*i));
  for(let i=0;i<15;i++)maWords.push(readWordBits(s1Out,49481+(2+i)*128));
  for(let i=0;i<15;i++)maWords.push(readWordBits(s1Out,51785+(2+i)*128));
  for(let i=0;i<2;i++)maWords.push(readWordBits(s1Out,66383+128*i));
  for(let i=0;i<256;i++)maWords.push(readWordBits(s1Out,66639+128*i));
  for(let i=0;i<15;i++){maWords.push(word42(extBase,8224+40*i));maWords.push(word42(extBase,8224+40*i+16));}
  for(let i=0;i<256;i++)maWords.push(word42(extBase,8824+16*i));
  for(let i=0;i<15;i++){maWords.push(word42(extBase,12928+40*i));maWords.push(word42(extBase,12928+40*i+16));}
  maWords.push(word42(extBase,13528));
  for(let i=0;i<32;i++){maWords.push(word42(extBase,13544+40*i));maWords.push(word42(extBase,13544+40*i+16));}
  maWords.push(word42(extBase,14824));
  ck(maWords.length===MA46.inputWords,"735 ma words");

  const maOra=mergedAssistOracle46(maWords);
  const maEv=evaluateMergedAssist46(maProg,maWords);
  ck(maOra.anchorEq===maEv.anchorEq&&maOra.multipointEq===maEv.multipointEq&&maOra.assistAccept===maEv.assistAccept&&maOra.mergedEq===maEv.mergedEq,"Stage 2 oracle/program parity");
  const s2Accept=s1Accept&&maOra.assistAccept&&maOra.mergedEq;
  const s2Out=new Uint8Array(Math.ceil(MA46.connectedOutputBits/8));
  for(let i=0;i<MA46.parentOutputBits;i++)put(s2Out,i,bit(s1Out,i));
  put(s2Out,MA46.outputOffsets.anchorEq,+maOra.anchorEq);
  put(s2Out,MA46.outputOffsets.multipointEq,+maOra.multipointEq);
  put(s2Out,MA46.outputOffsets.assistAccept,+maOra.assistAccept);
  put(s2Out,MA46.outputOffsets.mergedEq,+maOra.mergedEq);
  put(s2Out,MA46.outputOffsets.combinedAccept,+s2Accept);
  const maExp=packWords43(maOra.exportWords);
  for(let i=0;i<maOra.exportWords.length*128;i++)put(s2Out,MA46.outputOffsets.mergedTarget+i,bit(maExp,i));

  return {
    s2Out,
    s2Accept,
    transcriptOk,
    zerocheckOk,
    matrixOk,
    ringSwitchOk:rsEv.ringSwitchAccept,
    mergedOk:maOra.mergedEq,
    assistOk:maOra.assistAccept,
  };
}

const fixtureRows=[],channelCases=[],caseSummary=[];
for(let idx=0;idx<nativeData.connected_cases.length;idx++){
  const c=nativeData.connected_cases[idx];
  ck(c.trial===idx,"trial ordering");
  const extBytes=readFileSync(join(nativeDir,c.input_file));
  ck(extBytes.length===STAGE3_INPUT_BITS/8&&extBytes.length===170216,"170,216-byte Stage 3 input "+c.id);

  // 1. Stage 2 prefix (20,744 B)
  const s2=evalStage2Connected(extBytes.subarray(0,20744));

  // 2. Assemble 1,241,540-bit V38 namespace via plan.v38_spans
  const v38Ns=new Uint8Array(Math.ceil(plan.v38_namespace_bits/8));
  for(const sp of plan.v38_spans){
    const src=sp.src==="ext"?extBytes:s2.s2Out;
    for(let k=0;k<sp.len;k++)put(v38Ns,sp.dst_start+k,bit(src,sp.src_start+k));
  }

  // 3. V37 enforced sums (3 levels)
  const enforcedVals=[];
  for(let l=0;l<3;l++){
    const m=v37.modules[l],ids=plan.enforced_inputs[l];
    const words=[];
    for(let p=0;p<ids.length;p+=128)words.push(wordIds(v38Ns,ids.slice(p,p+128)));
    enforcedVals.push(laneReference(m,words).value);
  }

  // 4. V36 running claim (133 words)
  const runWords=[];
  for(let w=0;w<133;w++){
    let val=0n;
    for(let b=0;b<128;b++){
      const [kind,i]=plan.running_inputs[128*w+b];
      const bv=kind===0?bit(v38Ns,i):Number((enforcedVals[Math.floor(i/256)]>>BigInt(i%256))&1n);
      if(bv)val|=1n<<BigInt(b);
    }
    runWords.push(val);
  }
  const runningClaim=claimReference(runWords).claim;

  // 5. V35/V34/V32/V33 inner-residual independent reference
  const v35Buf=new Uint8Array(Math.ceil(v36.old_inputs/8));
  for(let i=0;i<v36.old_inputs;i++){
    const a=v36.old_input_map[i];
    let bv;
    if(a.claim!==undefined){
      bv=Number((runningClaim>>BigInt(a.claim))&1n);
    }else{
      const b=v37.oldMap[a.input];
      ck(b&&b.input!==undefined,"v35->v38 bit");
      bv=bit(v38Ns,b.input);
    }
    put(v35Buf,i,bv);
  }
  const v35Ref=referenceV35(v35Buf);
  const innerSumOk=v35Ref.accept;

  // 6. V38 Merkle (3 levels: shared-top and independent)
  const merkleLvls=[];
  for(let l=0;l<3;l++){
    const r=referenceLevel38(lib,v38.levels[l],v38Ns);
    ck(r.shared===r.independent,"shared-top vs independent Merkle parity on real proof "+c.id+" L"+l);
    merkleLvls.push(Boolean(r.shared));
  }
  const merkleOk=merkleLvls[0]&&merkleLvls[1]&&merkleLvls[2];

  // 7. Public binding & parser headers
  const policyOk=extBytes.subarray(168072,168136).equals(headers.policyHeader);
  const initCapOk=extBytes.subarray(168136,170184).equals(extBytes.subarray(14840,16888));
  const publicBindingOk=policyOk&&initCapOk;
  const parserOk=extBytes.subarray(170184,170216).equals(headers.shapeHeader);

  // 8. Final acceptance conjunction & 10-predicate vector
  const finalAccept=s2.s2Accept&&innerSumOk&&merkleOk&&publicBindingOk&&parserOk;
  const predVals={
    public_binding:publicBindingOk,
    transcript:s2.transcriptOk,
    zerocheck:s2.zerocheckOk,
    matrix:s2.matrixOk,
    ring_switch:s2.ringSwitchOk,
    merged:s2.mergedOk,
    assist:s2.assistOk,
    inner_sum:innerSumOk,
    merkle:merkleOk,
    parser:parserOk,
  };
  ck(finalAccept===Object.values(predVals).every(Boolean),"10-predicate conjunction parity "+c.id);
  ck(finalAccept===c.native_accept,"native vs independent full acceptance parity "+c.id);

  // Specific causal isolation assertions
  if(c.id==="honest")ck(finalAccept&&s2.transcriptOk,"honest must accept");
  if(c.id==="inherited_reject_final_c")ck(!s2.s2Accept&&!s2.zerocheckOk&&s2.transcriptOk&&innerSumOk&&merkleOk&&publicBindingOk&&parserOk,"inherited_reject isolation");
  if(c.id==="public_binding_pcs_params")ck(s2.s2Accept&&innerSumOk&&merkleOk&&parserOk&&!publicBindingOk,"public_binding isolation");
  if(c.id==="assist_endpoint_anchor")ck(s2.transcriptOk&&!s2.assistOk&&innerSumOk&&merkleOk&&publicBindingOk&&parserOk,"assist_endpoint isolation");
  if(c.id==="merkle_path_repaired_row")ck(s2.s2Accept&&s2.transcriptOk&&innerSumOk&&!merkleOk&&publicBindingOk&&parserOk,"merkle_path repaired isolation");
  if(c.id==="inner_sum_final_yr")ck(s2.s2Accept&&s2.transcriptOk&&!innerSumOk&&publicBindingOk&&parserOk,"inner_sum isolation");
  if(c.id==="transcript_binding_pow")ck(!s2.transcriptOk&&merkleOk&&publicBindingOk&&parserOk,"transcript_binding isolation");

  // 9. Pack canonical 133,596-bit Stage 3 output
  const outBytes=new Uint8Array(Math.ceil(STAGE3_OUTPUT_BITS/8));
  for(let i=0;i<133332;i++)put(outBytes,i,bit(s2.s2Out,i));
  put(outBytes,133332,+innerSumOk);
  put(outBytes,133333,+merkleLvls[0]);
  put(outBytes,133334,+merkleLvls[1]);
  put(outBytes,133335,+merkleLvls[2]);
  put(outBytes,133336,+merkleOk);
  put(outBytes,133337,+publicBindingOk);
  put(outBytes,133338,+parserOk);
  put(outBytes,133339,+finalAccept);
  for(let b=0;b<128;b++){
    put(outBytes,133340+b,Number((v35Ref.actual[0]>>BigInt(b))&1n));
    put(outBytes,133340+128+b,Number((v35Ref.actual[1]>>BigInt(b))&1n));
  }
  ck((outBytes[outBytes.length-1]>>(STAGE3_OUTPUT_BITS%8))===0,"canonical zero tail padding");

  const inputSha=sha(extBytes),outputSha=sha(outBytes);
  fixtureRows.push({
    trial:idx,
    id:c.id,
    category:c.category,
    repaired:c.repaired,
    prior_acceptance:s2.s2Accept,
    transcript_acceptance:s2.transcriptOk,
    predicate_values:predVals,
    acceptance:finalAccept,
    input_hex:Buffer.from(extBytes).toString("hex"),
    output_hex:Buffer.from(outBytes).toString("hex"),
    input_sha256:inputSha,
    expected_output_sha256:outputSha,
  });
  channelCases.push({
    id:c.id,
    category:c.category,
    repaired:c.repaired,
    prior_acceptance:s2.s2Accept,
    transcript_acceptance:s2.transcriptOk,
    predicate_values:predVals,
    acceptance:finalAccept,
    input_sha256:inputSha,
    output_sha256:outputSha,
  });
  caseSummary.push({
    trial:idx,
    id:c.id,
    category:c.category,
    repaired:c.repaired,
    native_error:c.native_error,
    prior_acceptance:s2.s2Accept,
    transcript_acceptance:s2.transcriptOk,
    merkle_levels:merkleLvls,
    predicate_values:predVals,
    acceptance:finalAccept,
    input_sha256:inputSha,
    output_sha256:outputSha,
  });
}

const fixturesDoc={
  schema:"pqgc01b-neon-fixtures/v1",
  stage:"full_composition",
  mode:"full-composition",
  input_bits:STAGE3_INPUT_BITS,
  output_bits:STAGE3_OUTPUT_BITS,
  parent_acceptance_bit:STAGE3_OUTPUT_CONTRACT.parent_acceptance_bit,
  acceptance_bit:STAGE3_OUTPUT_CONTRACT.acceptance_bit,
  predicate_bits:STAGE3_OUTPUT_CONTRACT.predicate_bits,
  rows:fixtureRows,
};
writeFileSync(join(outDir,"full-composition-fixtures.json"),JSON.stringify(fixturesDoc)+"\n");

const obligations=[
  "full.public_policy",
  "full.v44",
  "full.v37",
  "full.v38",
  "full.aliases",
  "full.parser",
  "full.acceptance",
  "full.native_parity",
];
function makeChannel(channel){
  return {
    schema:"pqgc01b-neon-channel/v1",
    stage:"full_composition",
    channel,
    code_commit:codeCommit,
    parent_commit:parentCommit,
    parent_acceptance_bit:STAGE3_OUTPUT_CONTRACT.parent_acceptance_bit,
    parent_acceptance_consumed:true,
    parent_expanded_netlist_sha256:parentNetlistSha,
    new_external_advice_bits:0,
    obligations,
    predicate_bits:STAGE3_OUTPUT_CONTRACT.predicate_bits,
    output_bits:STAGE3_OUTPUT_BITS,
    acceptance_bit:STAGE3_OUTPUT_CONTRACT.acceptance_bit,
    input_contract_sha256:STAGE2_OUTPUT_CONTRACT_SHA256,
    output_contract_sha256:STAGE3_OUTPUT_CONTRACT_SHA256,
    cases:channelCases,
  };
}
writeFileSync(join(outDir,"full-composition-native-channel.json"),JSON.stringify(makeChannel("native"),null,2)+"\n");
writeFileSync(join(outDir,"full-composition-independent-channel.json"),JSON.stringify(makeChannel("independent"),null,2)+"\n");

const receipt={
  schema:"pqgc01b-full-composition-replay/v47",
  stage:"full_composition",
  ordinary_verify_preserved:true,
  merkle_scope_qualification:STAGE3_OUTPUT_CONTRACT.merkle_scope_qualification,
  toy_collision_qualification:nativeData.toy_collision_qualification,
  policy_controls_passed:nativeData.policy_controls.length,
  policy_controls:nativeData.policy_controls,
  connected_cases:caseSummary.length,
  cases:caseSummary,
  input_contract_sha256:STAGE2_OUTPUT_CONTRACT_SHA256,
  output_contract_sha256:STAGE3_OUTPUT_CONTRACT_SHA256,
  full_composition_fixtures_sha256:sha(readFileSync(join(outDir,"full-composition-fixtures.json"))),
};
writeFileSync(join(outDir,"full-composition-replay-receipt.json"),JSON.stringify(receipt,null,2)+"\n");
console.log("V47_REPLAY_PASS",JSON.stringify({
  connected_cases:caseSummary.length,
  policy_controls:nativeData.policy_controls.length,
  accepts:caseSummary.map(x=>x.acceptance),
  output_contract_sha256:STAGE3_OUTPUT_CONTRACT_SHA256,
}));
