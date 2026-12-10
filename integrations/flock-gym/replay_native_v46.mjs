// Stage 2 (merged_assist) native-vs-independent-vs-program replay & fixture builder.
import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {utilities39} from "./inner_transcript_v39.mjs";
import {word42,mul42} from "./zerocheck_v42.mjs";
import {packWords43} from "./lincheck_v43.mjs";
import {schedule43,referenceConnected43} from "./connect_lincheck_v43.mjs";
import {evaluateProgram44} from "./matrix_program_v44.mjs";
import {RS45,buildEqLiteral,ringSwitchOracle45,evaluateRingSwitch45} from "./ring_switch_program_v45.mjs";
import {
  MA46,
  jaggedParams46,
  assistSparseTransitions46,
  assistBlocks46,
  mergedAssistOracle46,
  evaluateMergedAssist46,
} from "./merged_assist_program_v46.mjs";
import {
  STAGE1_OUTPUT_CONTRACT_SHA256,
  STAGE2_OUTPUT_CONTRACT,
  STAGE2_OUTPUT_CONTRACT_SHA256,
} from "./neon_contracts.mjs";

const args=process.argv.slice(2);
if(args.length<6)throw Error("usage: replay_native_v46.mjs NATIVE_DIR MATRIX_PROG RS_PROG MA_PROG OUT_DIR PARENT_NETLIST_SHA [CODE_COMMIT] [PARENT_COMMIT]");
const [nativeDir,matrixProgPath,rsProgPath,maProgPath,outDir,parentNetlistSha,codeCommitOpt,parentCommitOpt]=args;
const codeCommit=codeCommitOpt||"0".repeat(40);
const parentCommit=parentCommitOpt||"0".repeat(40);
mkdirSync(outDir,{recursive:true});

const ck=(x,m)=>{if(!x)throw Error(m);};
const sha=b=>createHash("sha256").update(b).digest("hex");
const unhex=(s,n)=>{ck(typeof s==="string"&&s.length===2*n&&/^[0-9a-f]*$/.test(s),"hex width "+n);return Buffer.from(s,"hex");};
const toWords=(hexStr,count)=>{const b=unhex(hexStr,count*16);return Array.from({length:count},(_,i)=>word42(b,16*i));};
const {bit,put}=utilities39();

const sc=schedule43(),lib=hashShapeLibrary();
const matrixProg=JSON.parse(readFileSync(matrixProgPath,"utf8"));
const rsProg=JSON.parse(readFileSync(rsProgPath,"utf8"));
const maProg=JSON.parse(readFileSync(maProgPath,"utf8"));
const nativeData=JSON.parse(readFileSync(join(nativeDir,"merged_assist46.json"),"utf8"));
ck(nativeData.schema==="pqgc01b-native-merged-assist/v46"&&nativeData.ordinary_verify_preserved===true,"native v46 schema");

function readWordBits(buf,bitStart){
  let v=0n;
  for(let b=0;b<128;b++)if(bit(buf,bitStart+b))v|=1n<<BigInt(b);
  return v;
}

function evalStage1Connected(extBytes){
  const r43=referenceConnected43(lib,sc,extBytes);
  const pkt=[];
  for(let w=0;w<93;w++)pkt.push(readWordBits(r43.output,54089+128*w));
  const m44=evaluateProgram44(matrixProg,pkt);
  const v44Accept=(bit(r43.output,0)===1)&&m44.equal;
  const v44Out=new Uint8Array(Math.ceil(66123/8));
  for(let i=0;i<65993;i++)put(v44Out,i,bit(r43.output,i));
  put(v44Out,65993,+m44.equal);
  put(v44Out,65994,+v44Accept);
  for(let b=0;b<128;b++)put(v44Out,65995+b,Number((m44.rhs>>BigInt(b))&1n));

  const rsWords=[];
  const ab=RS45.v44Offsets.abClaimBit,cc=RS45.v44Offsets.cClaimBit;
  rsWords.push(readWordBits(v44Out,ab),readWordBits(v44Out,ab+128),readWordBits(v44Out,ab+17*128));
  for(let i=0;i<128;i++)rsWords.push(word42(extBytes,RS45.v44Offsets.ringValues0Byte+16*i));
  for(let i=0;i<7;i++)rsWords.push(readWordBits(v44Out,RS45.v44Offsets.ringR0Bit+128*i));
  rsWords.push(readWordBits(v44Out,cc),readWordBits(v44Out,cc+128),readWordBits(v44Out,cc+17*128));
  for(let i=0;i<128;i++)rsWords.push(word42(extBytes,RS45.v44Offsets.ringValues1Byte+16*i));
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
  return {s1Out,transcriptOk:bit(r43.output,33861)===1,s1Accept};
}

function gatherMaWords(extBytes,s1Out){
  const w=[];
  for(let i=0;i<2;i++)w.push(readWordBits(s1Out,19269+128*i));
  for(let i=0;i<15;i++)w.push(readWordBits(s1Out,19525+128*i));
  w.push(readWordBits(s1Out,21701));
  for(let i=0;i<15;i++)w.push(readWordBits(s1Out,21829+128*i));
  for(let i=0;i<32;i++)w.push(readWordBits(s1Out,23749+128*i));
  for(let i=0;i<15;i++)w.push(readWordBits(s1Out,49481+(2+i)*128));
  for(let i=0;i<15;i++)w.push(readWordBits(s1Out,51785+(2+i)*128));
  for(let i=0;i<2;i++)w.push(readWordBits(s1Out,66383+128*i));
  for(let i=0;i<256;i++)w.push(readWordBits(s1Out,66639+128*i));
  for(let i=0;i<15;i++){w.push(word42(extBytes,8224+40*i));w.push(word42(extBytes,8224+40*i+16));}
  for(let i=0;i<256;i++)w.push(word42(extBytes,8824+16*i));
  for(let i=0;i<15;i++){w.push(word42(extBytes,12928+40*i));w.push(word42(extBytes,12928+40*i+16));}
  w.push(word42(extBytes,13528));
  for(let i=0;i<32;i++){w.push(word42(extBytes,13544+40*i));w.push(word42(extBytes,13544+40*i+16));}
  w.push(word42(extBytes,14824));
  ck(w.length===MA46.inputWords,"735 merged-assist words");
  return w;
}

// 1. Verify standalone anchor edge cases against literal anchor DP formula
const params=jaggedParams46(),sparse=assistSparseTransitions46(),blocks=assistBlocks46(params.bounds,params.m);
function literalAnchorExpect(zRows,zCols,anchorC,point,sigma){
  const m=params.m,bounds=params.bounds;
  let eqCols=[1n];
  for(let l=m;l>=0;l--){
    const rc=sigma[2*l],rd=sigma[2*l+1];
    const e=[mul42(1n^rc,1n^rd),mul42(rc,1n^rd),mul42(1n^rc,rd),mul42(rc,rd)];
    const par=blocks.parent[l],cd=blocks.cd[l];
    eqCols=par.map((p,b)=>mul42(eqCols[p],e[cd[b]]));
  }
  let expect=0n;
  for(let c=0;c<2;c++){
    const eqC=buildEqLiteral(zCols[c]);
    let w=0n,y=0;
    for(let bi=0;bi<bounds.length;bi++){
      let sum=0n;
      for(let k=0;k<bounds[bi].run;k++)sum^=eqC[y+k];
      y+=bounds[bi].run;
      w^=mul42(mul42(sum,anchorC[c]),eqCols[bi]);
    }
    let g=[0n,0n,1n,0n];
    for(let l=m;l>=0;l--){
      const eq4=buildEqLiteral([l<zRows[c].length?zRows[c][l]:0n,l<point.length?point[l]:0n]);
      const rc=sigma[2*l],rd=sigma[2*l+1];
      const e=[mul42(1n^rc,1n^rd),mul42(rc,1n^rd),mul42(1n^rc,rd),mul42(rc,rd)];
      const prev=[0n,0n,0n,0n];
      for(let cd=0;cd<4;cd++)for(let s=0;s<4;s++){
        const [i0,o0]=sparse[cd][s][0],[i1,o1]=sparse[cd][s][1];
        prev[s]^=mul42(e[cd],mul42(eq4[i0],g[o0])^mul42(eq4[i1],g[o1]));
      }
      g=prev;
    }
    expect^=mul42(w,g[0]);
  }
  return expect;
}

ck(nativeData.anchor_edge_cases.length===5,"5 native anchor edge cases");
const edgeSummary=[];
for(const e of nativeData.anchor_edge_cases){
  const zr=[toWords(e.z_row_0,8),toWords(e.z_row_1,8)];
  const zc=[toWords(e.z_col_0,7),toWords(e.z_col_1,7)];
  const ac=toWords(e.anchor_c,2),pt=toWords(e.point,15),sig=toWords(e.sigma,32);
  const exp=literalAnchorExpect(zr,zc,ac,pt,sig);
  ck(exp===toWords(e.anchor_expect,1)[0]&&exp===toWords(e.anchor_running,1)[0],"anchor edge parity "+e.kind);
  edgeSummary.push({kind:e.kind,statement_count:e.statement_count,verified:true});
}

// 2. Verify all 6 connected cases (native vs independent oracle vs word program) + honest capture cross-check
ck(nativeData.connected_cases.length===6,"6 connected Stage 2 cases");
const fixtureRows=[],channelCases=[];
let honestVerified=false;

for(let idx=0;idx<nativeData.connected_cases.length;idx++){
  const c=nativeData.connected_cases[idx];
  const ext=unhex(c.input_hex,20744);
  const s1=evalStage1Connected(ext);
  ck(s1.s1Accept===c.prior_acceptance,"Stage 1 prior acceptance mismatch on "+c.id);
  ck(s1.transcriptOk===c.transcript_acceptance,"transcript acceptance mismatch on "+c.id);

  const maWords=gatherMaWords(ext,s1.s1Out);
  const oracle=mergedAssistOracle46(maWords);
  const progEv=evaluateMergedAssist46(maProg,maWords);

  ck(oracle.anchorEq===progEv.anchorEq&&oracle.multipointEq===progEv.multipointEq&&oracle.assistAccept===progEv.assistAccept&&oracle.mergedEq===progEv.mergedEq,"oracle vs program flags "+c.id);
  ck(oracle.exportWords.length===progEv.exportWords.length&&oracle.exportWords.every((x,i)=>x===progEv.exportWords[i]),"oracle vs program exports "+c.id);
  ck(oracle.mergedEq===c.merged&&oracle.assistAccept===c.assist,"native vs oracle Stage 2 flags "+c.id);
  const s2Accept=s1.s1Accept&&oracle.assistAccept&&oracle.mergedEq;
  ck(s2Accept===c.acceptance&&s2Accept===c.native_accept,"Stage 2 combined acceptance "+c.id);

  // Verify rho wire identity against V44 bits 1..1920!
  for(let i=0;i<15;i++){
    ck(oracle.rho[i]===readWordBits(s1.s1Out,1+128*i),"rho wire identity with V44 output "+c.id+"["+i+"]");
  }

  if(c.id==="honest"){
    const h=nativeData.honest;
    const eqW=(a,hexStr,n,label)=>{const b=toWords(hexStr,n);ck(a.length===b.length&&a.every((x,i)=>x===b[i]),"honest native mismatch "+label);};
    eqW([oracle.mergedTarget],h.merged_target,1,"merged_target");
    eqW([oracle.mergedRunning],h.merged_running,1,"merged_running");
    eqW(oracle.rho,h.rho,15,"rho");
    eqW(oracle.coeffs[0],h.coeffs_0,128,"coeffs_0");
    eqW(oracle.coeffs[1],h.coeffs_1,128,"coeffs_1");
    eqW([oracle.mpTarget],h.mp_target,1,"mp_target");
    eqW([oracle.mpRunning],h.mp_running,1,"mp_running");
    eqW([oracle.gAt],h.g_at,1,"g_at");
    eqW(oracle.anchorC,h.anchor_c,2,"anchor_c");
    eqW([oracle.anchorRunning],h.anchor_running,1,"anchor_running");
    eqW(oracle.eqCols,h.eq_cols,93,"eq_cols");
    eqW([oracle.anchorExpect],h.anchor_expect,1,"anchor_expect");
    eqW([oracle.assistV],h.assist_v,1,"assist_v");
    eqW([oracle.mergedRhs],h.merged_rhs,1,"merged_rhs");
    honestVerified=true;
  }

  const outBytes=new Uint8Array(Math.ceil(MA46.connectedOutputBits/8));
  for(let i=0;i<MA46.parentOutputBits;i++)put(outBytes,i,bit(s1.s1Out,i));
  put(outBytes,MA46.outputOffsets.anchorEq,+oracle.anchorEq);
  put(outBytes,MA46.outputOffsets.multipointEq,+oracle.multipointEq);
  put(outBytes,MA46.outputOffsets.assistAccept,+oracle.assistAccept);
  put(outBytes,MA46.outputOffsets.mergedEq,+oracle.mergedEq);
  put(outBytes,MA46.outputOffsets.combinedAccept,+s2Accept);
  const expPacked=packWords43(oracle.exportWords);
  for(let i=0;i<oracle.exportWords.length*128;i++)put(outBytes,MA46.outputOffsets.mergedTarget+i,bit(expPacked,i));

  const inputSha=sha(ext),outputSha=sha(outBytes);
  fixtureRows.push({
    trial:idx,
    id:c.id,
    category:c.category,
    repaired:c.repaired,
    prior_acceptance:s1.s1Accept,
    transcript_acceptance:s1.transcriptOk,
    predicate_values:{merged:oracle.mergedEq,assist:oracle.assistAccept},
    acceptance:s2Accept,
    input_hex:Buffer.from(ext).toString("hex"),
    output_hex:Buffer.from(outBytes).toString("hex"),
    input_sha256:inputSha,
    expected_output_sha256:outputSha,
  });
  channelCases.push({
    id:c.id,
    category:c.category,
    repaired:c.repaired,
    prior_acceptance:s1.s1Accept,
    transcript_acceptance:s1.transcriptOk,
    predicate_values:{merged:oracle.mergedEq,assist:oracle.assistAccept},
    acceptance:s2Accept,
    input_sha256:inputSha,
    output_sha256:outputSha,
  });
}
ck(honestVerified,"honest Stage 2 native capture verified");

const fixturesDoc={
  schema:"pqgc01b-neon-fixtures/v1",
  stage:"merged_assist",
  mode:"merged-assist",
  input_bits:MA46.connectedInputBits,
  output_bits:MA46.connectedOutputBits,
  parent_acceptance_bit:MA46.parentAcceptanceBit,
  acceptance_bit:MA46.outputOffsets.combinedAccept,
  predicate_bits:{merged:MA46.outputOffsets.mergedEq,assist:MA46.outputOffsets.assistAccept},
  rows:fixtureRows,
};
writeFileSync(join(outDir,"merged-assist-fixtures.json"),JSON.stringify(fixturesDoc,null,2)+"\n");

const makeChannel=channel=>({
  schema:"pqgc01b-neon-channel/v1",
  stage:"merged_assist",
  channel,
  code_commit:codeCommit,
  parent_commit:parentCommit,
  parent_acceptance_bit:MA46.parentAcceptanceBit,
  parent_acceptance_consumed:true,
  parent_expanded_netlist_sha256:parentNetlistSha,
  new_external_advice_bits:0,
  obligations:[
    "merged.target",
    "merged.rounds",
    "merged.rho",
    "assist.coefficients",
    "assist.multipoint_rounds",
    "assist.twisted_endpoint",
    "assist.anchor_rounds",
    "assist.anchor_endpoint",
    "assist.recombine",
    "merged.endpoint",
    "assist.bindings",
  ],
  output_bits:MA46.connectedOutputBits,
  predicate_bits:{merged:MA46.outputOffsets.mergedEq,assist:MA46.outputOffsets.assistAccept},
  acceptance_bit:MA46.outputOffsets.combinedAccept,
  input_contract_sha256:STAGE1_OUTPUT_CONTRACT_SHA256,
  output_contract_sha256:STAGE2_OUTPUT_CONTRACT_SHA256,
  cases:channelCases,
});
writeFileSync(join(outDir,"merged-assist-native-channel.json"),JSON.stringify(makeChannel("native"),null,2)+"\n");
writeFileSync(join(outDir,"merged-assist-independent-channel.json"),JSON.stringify(makeChannel("independent"),null,2)+"\n");

const receipt={
  schema:"pqgc01b-merged-assist-replay-receipt/v46",
  ordinary_verify_preserved:true,
  anchor_edge_cases:edgeSummary,
  connected_cases:channelCases.length,
  connected_results:channelCases,
  output_contract:STAGE2_OUTPUT_CONTRACT,
  output_contract_sha256:STAGE2_OUTPUT_CONTRACT_SHA256,
  fixtures_sha256:sha(readFileSync(join(outDir,"merged-assist-fixtures.json"))),
  binding_aliases:{
    merged_gamma:"s1_out[19269..19525]",
    merged_r:"s1_out[19525..21445] (rho rotate_left(6) verified bit-identical to s1_out[1..1921])",
    assist_gamma:"s1_out[21701..21829]",
    assist_r:"s1_out[21829..23749]",
    anchor_r:"s1_out[23749..27845]",
    ab_z_row_col:"s1_out[49737..51657]",
    c_z_row_col:"s1_out[52041..53961]",
    ring_sumcheck_claims:"s1_out[66383..66639]",
    ring_eq_r_dprime:"s1_out[66639..99407]",
    merged_msgs:"ext_bytes[8224..8824] stride 40",
    dual:"ext_bytes[8824..12920] (256 F128 words)",
    assist_msgs:"ext_bytes[12928..13528] stride 40",
    anchor_v:"ext_bytes[13528..13544]",
    anchor_msgs:"ext_bytes[13544..14824] stride 40",
    q_eval:"ext_bytes[14824..14840] (shared with V39 inner target and Stage 3 inner opening)",
    parent_acceptance:"s1_out[66126]",
    new_external_input_bits:0,
  },
};
writeFileSync(join(outDir,"merged-assist-replay-receipt.json"),JSON.stringify(receipt,null,2)+"\n");
console.log(JSON.stringify({
  status:"V46_REPLAY_PASS",
  anchor_edge_cases:edgeSummary.length,
  connected_cases:channelCases.length,
  honest_verified:honestVerified,
  output_contract_sha256:STAGE2_OUTPUT_CONTRACT_SHA256,
},null,2));
