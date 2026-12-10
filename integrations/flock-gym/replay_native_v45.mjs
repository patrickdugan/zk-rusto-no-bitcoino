// Stage 1 (ring_switch) native-vs-independent-vs-program replay & fixture builder.
import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {utilities39} from "./inner_transcript_v39.mjs";
import {word42} from "./zerocheck_v42.mjs";
import {packWords43} from "./lincheck_v43.mjs";
import {schedule43,referenceConnected43} from "./connect_lincheck_v43.mjs";
import {evaluateProgram44} from "./matrix_program_v44.mjs";
import {RS45,ringSwitchClaimOracle,ringSwitchOracle45,evaluateRingSwitch45} from "./ring_switch_program_v45.mjs";
import {
  V44_ARCHIVE_COMMIT,
  V44_CONNECTED_NETLIST_SHA256,
  V44_OUTPUT_CONTRACT_SHA256,
  STAGE1_OUTPUT_CONTRACT,
  STAGE1_OUTPUT_CONTRACT_SHA256,
} from "./neon_contracts.mjs";

const args=process.argv.slice(2);
if(args.length<4)throw Error("usage: replay_native_v45.mjs NATIVE_DIR MATRIX_PROG_JSON RS_PROG_JSON OUT_DIR [CODE_COMMIT]");
const [nativeDir,matrixProgPath,rsProgPath,outDir,codeCommitOpt]=args;
const codeCommit=codeCommitOpt||"0".repeat(40);
mkdirSync(outDir,{recursive:true});

const ck=(x,m)=>{if(!x)throw Error(m);};
const sha=b=>createHash("sha256").update(b).digest("hex");
const unhex=(s,n)=>{ck(typeof s==="string"&&s.length===2*n&&/^[0-9a-f]*$/.test(s),"hex width "+n);return Buffer.from(s,"hex");};
const toWords=(hexStr,count)=>{const b=unhex(hexStr,count*16);return Array.from({length:count},(_,i)=>word42(b,16*i));};
const {bit,put,equal}=utilities39();

const sc=schedule43(),lib=hashShapeLibrary();
const matrixProg=JSON.parse(readFileSync(matrixProgPath,"utf8"));
const rsProg=JSON.parse(readFileSync(rsProgPath,"utf8"));
const nativeData=JSON.parse(readFileSync(join(nativeDir,"ring_switch45.json"),"utf8"));
ck(nativeData.schema==="pqgc01b-native-ring-switch/v45"&&nativeData.capture_sites===2&&nativeData.ordinary_verify_preserved===true,"native v45 schema");

// Verify exact V44 connected output bit helper (66,123 bits = 8,266 bytes)
function evalV44Connected(inputBytes){
  const r43=referenceConnected43(lib,sc,inputBytes);
  // Extract 93-word matrix packet from r43.output starting at bit 54089
  const pktWords=[];
  for(let w=0;w<93;w++){
    let val=0n;
    const base=54089+128*w;
    for(let b=0;b<128;b++)if(bit(r43.output,base+b))val|=1n<<BigInt(b);
    pktWords.push(val);
  }
  const m44=evaluateProgram44(matrixProg,pktWords);
  const priorOk=bit(r43.output,0)===1;
  const v44Accept=priorOk&&m44.equal;
  const out=new Uint8Array(Math.ceil(66123/8));
  for(let i=0;i<65993;i++)put(out,i,bit(r43.output,i));
  put(out,65993,+m44.equal);
  put(out,65994,+v44Accept);
  for(let b=0;b<128;b++)put(out,65995+b,Number((m44.rhs>>BigInt(b))&1n));
  return {out,r43,m44,transcriptOk:bit(r43.output,33861)===1,zerocheckOk:bit(r43.output,33862)===1,matrixOk:m44.equal,v44Accept};
}

function readWordBits(buf,bitStart){
  let v=0n;
  for(let b=0;b<128;b++)if(bit(buf,bitStart+b))v|=1n<<BigInt(b);
  return v;
}

function gatherRsWords(extBytes,v44Out){
  const words=[];
  // Claim 0 (AB)
  const ab=RS45.v44Offsets.abClaimBit;
  words.push(readWordBits(v44Out,ab),readWordBits(v44Out,ab+128),readWordBits(v44Out,ab+17*128));
  for(let i=0;i<128;i++)words.push(word42(extBytes,RS45.v44Offsets.ringValues0Byte+16*i));
  for(let i=0;i<7;i++)words.push(readWordBits(v44Out,RS45.v44Offsets.ringR0Bit+128*i));
  // Claim 1 (C)
  const cc=RS45.v44Offsets.cClaimBit;
  words.push(readWordBits(v44Out,cc),readWordBits(v44Out,cc+128),readWordBits(v44Out,cc+17*128));
  for(let i=0;i<128;i++)words.push(word42(extBytes,RS45.v44Offsets.ringValues1Byte+16*i));
  for(let i=0;i<7;i++)words.push(readWordBits(v44Out,RS45.v44Offsets.ringR1Bit+128*i));
  ck(words.length===RS45.inputWords,"276 ring-switch words");
  return words;
}

// 1. Check all 12 standalone native controls against independent literal oracle
ck(nativeData.standalone_cases.length===12,"12 standalone native controls");
const standaloneSummary=[];
for(const c of nativeData.standalone_cases){
  const zSkip=toWords(c.z_skip,1)[0];
  const x0=toWords(c.x_outer_0,1)[0];
  const claim=toWords(c.claim,1)[0];
  const sHatV=toWords(c.s_hat_v,128);
  const ringR=toWords(c.ring_r,7);
  const expectedRhs=toWords(c.expected_rhs,1)[0];
  const ref=ringSwitchClaimOracle(zSkip,x0,claim,sHatV,ringR);
  ck(ref.claimRhs===expectedRhs,"standalone rhs mismatch on "+c.kind);
  if(c.error==="ClaimMismatch"){
    ck(!c.accept&&!ref.claimEq,"standalone ClaimMismatch parity");
  }else if(c.error==="InvalidGrinding"){
    ck(!c.accept&&ref.claimEq,"standalone InvalidGrinding parity");
  }else{
    ck(c.accept&&ref.claimEq,"standalone accept parity "+c.kind);
    const natEq=toWords(c.eq_r_dprime,128);
    const natU=toWords(c.s_hat_u,128);
    const natSc=toWords(c.sumcheck_claim,1)[0];
    ck(natSc===ref.sumcheckClaim,"standalone sumcheck_claim "+c.kind);
    for(let i=0;i<128;i++){
      ck(natEq[i]===ref.eqRDprime[i],"standalone eq_r_dprime "+c.kind);
      ck(natU[i]===ref.sHatU[i],"standalone s_hat_u "+c.kind);
    }
  }
  standaloneSummary.push({kind:c.kind,accept:c.accept,error:c.error,claim_eq:ref.claimEq});
}

// 2. Check all 5 connected cases: native vs independent vs word program + honest capture alias check
ck(nativeData.connected_cases.length===5,"5 connected Stage 1 cases");
const fixtureRows=[];
const channelCases=[];
let honestAliasesVerified=false;

for(let idx=0;idx<nativeData.connected_cases.length;idx++){
  const c=nativeData.connected_cases[idx];
  const ext=unhex(c.input_hex,20744);
  const v44=evalV44Connected(ext);
  ck(v44.v44Accept===c.prior_acceptance,"V44 prior acceptance mismatch on "+c.id);
  ck(v44.transcriptOk===c.transcript_acceptance,"transcript acceptance mismatch on "+c.id);

  const rsWords=gatherRsWords(ext,v44.out);
  const oracle=ringSwitchOracle45(rsWords);
  const progEv=evaluateRingSwitch45(rsProg,rsWords);

  ck(oracle.claimEq0===progEv.claimEq0&&oracle.claimEq1===progEv.claimEq1&&oracle.ringSwitchAccept===progEv.ringSwitchAccept,"oracle vs program flags "+c.id);
  ck(oracle.exportWords.length===progEv.exportWords.length&&oracle.exportWords.every((w,i)=>w===progEv.exportWords[i]),"oracle vs program exports "+c.id);
  ck(oracle.ringSwitchAccept===c.ring_switch,"native vs oracle ring_switch flag "+c.id);
  const stage1Accept=v44.v44Accept&&oracle.ringSwitchAccept;
  ck(stage1Accept===c.acceptance&&stage1Accept===c.native_accept,"stage1 combined acceptance mismatch "+c.id);

  if(c.id==="honest"){
    // Cross-check both captured ordinary native verify_succinct_with_grinding records bit-for-bit!
    for(let k=0;k<2;k++){
      const h=nativeData.honest_claims[k];
      const base=k*138;
      ck(rsWords[base]===toWords(h.z_skip,1)[0],"honest z_skip alias "+k);
      ck(rsWords[base+1]===toWords(h.x_outer_0,1)[0],"honest x_outer_0 alias "+k);
      ck(rsWords[base+2]===toWords(h.claim,1)[0],"honest claim alias "+k);
      const natV=toWords(h.s_hat_v,128);
      for(let i=0;i<128;i++)ck(rsWords[base+3+i]===natV[i],"honest s_hat_v alias "+k);
      const natR=toWords(h.r_dprime,7);
      for(let i=0;i<7;i++)ck(rsWords[base+131+i]===natR[i],"honest r_dprime alias "+k);
      const oc=oracle.claims[k];
      const natSkipW=toWords(h.skip_weights,64);
      for(let i=0;i<64;i++)ck(oc.skipWeights[i]===natSkipW[i],"honest skip_weights "+k);
      const natW=toWords(h.weights,128);
      for(let i=0;i<128;i++)ck(oc.weights[i]===natW[i],"honest weights "+k);
      ck(oc.claimRhs===toWords(h.claim_rhs,1)[0],"honest claim_rhs "+k);
      ck(oc.sumcheckClaim===toWords(h.sumcheck_claim,1)[0],"honest sumcheck_claim "+k);
      const natEq=toWords(h.eq_r_dprime,128);
      const natU=toWords(h.s_hat_u,128);
      for(let i=0;i<128;i++){
        ck(oc.eqRDprime[i]===natEq[i],"honest eq_r_dprime "+k);
        ck(oc.sHatU[i]===natU[i],"honest s_hat_u "+k);
      }
    }
    honestAliasesVerified=true;
  }

  // Assemble exact 132,175-bit Stage 1 connected output
  const outBytes=new Uint8Array(Math.ceil(RS45.connectedOutputBits/8));
  for(let i=0;i<66123;i++)put(outBytes,i,bit(v44.out,i));
  put(outBytes,66123,+oracle.claimEq0);
  put(outBytes,66124,+oracle.claimEq1);
  put(outBytes,66125,+oracle.ringSwitchAccept);
  put(outBytes,66126,+stage1Accept);
  const expPacked=packWords43(oracle.exportWords);
  for(let i=0;i<oracle.exportWords.length*128;i++)put(outBytes,66127+i,bit(expPacked,i));

  const inputSha=sha(ext),outputSha=sha(outBytes);
  fixtureRows.push({
    trial:idx,
    id:c.id,
    category:c.category,
    repaired:c.repaired,
    prior_acceptance:v44.v44Accept,
    transcript_acceptance:v44.transcriptOk,
    predicate_values:{ring_switch:oracle.ringSwitchAccept},
    acceptance:stage1Accept,
    input_hex:Buffer.from(ext).toString("hex"),
    output_hex:Buffer.from(outBytes).toString("hex"),
    input_sha256:inputSha,
    expected_output_sha256:outputSha,
  });
  channelCases.push({
    id:c.id,
    category:c.category,
    repaired:c.repaired,
    prior_acceptance:v44.v44Accept,
    transcript_acceptance:v44.transcriptOk,
    predicate_values:{ring_switch:oracle.ringSwitchAccept},
    acceptance:stage1Accept,
    input_sha256:inputSha,
    output_sha256:outputSha,
  });
}
ck(honestAliasesVerified,"honest native ring-switch capture verified");

const fixturesDoc={
  schema:"pqgc01b-neon-fixtures/v1",
  stage:"ring_switch",
  mode:"ring-switch",
  input_bits:RS45.connectedInputBits,
  output_bits:RS45.connectedOutputBits,
  parent_acceptance_bit:RS45.parentAcceptanceBit,
  acceptance_bit:RS45.outputOffsets.combinedAccept,
  predicate_bits:{ring_switch:RS45.outputOffsets.ringSwitchAccept},
  rows:fixtureRows,
};
writeFileSync(join(outDir,"ring-switch-fixtures.json"),JSON.stringify(fixturesDoc,null,2)+"\n");

const makeChannel=channel=>({
  schema:"pqgc01b-neon-channel/v1",
  stage:"ring_switch",
  channel,
  code_commit:codeCommit,
  parent_commit:V44_ARCHIVE_COMMIT,
  parent_acceptance_bit:RS45.parentAcceptanceBit,
  parent_acceptance_consumed:true,
  parent_expanded_netlist_sha256:V44_CONNECTED_NETLIST_SHA256,
  new_external_advice_bits:0,
  obligations:[
    "rs.claim_weights",
    "rs.claim_equalities",
    "rs.transpose",
    "rs.eq_tensor",
    "rs.sumcheck_claim",
    "rs.bindings",
  ],
  output_bits:RS45.connectedOutputBits,
  predicate_bits:{ring_switch:RS45.outputOffsets.ringSwitchAccept},
  acceptance_bit:RS45.outputOffsets.combinedAccept,
  input_contract_sha256:V44_OUTPUT_CONTRACT_SHA256,
  output_contract_sha256:STAGE1_OUTPUT_CONTRACT_SHA256,
  cases:channelCases,
});
writeFileSync(join(outDir,"ring-switch-native-channel.json"),JSON.stringify(makeChannel("native"),null,2)+"\n");
writeFileSync(join(outDir,"ring-switch-independent-channel.json"),JSON.stringify(makeChannel("independent"),null,2)+"\n");

const receipt={
  schema:"pqgc01b-ring-switch-replay-receipt/v45",
  capture_sites:2,
  ordinary_verify_preserved:true,
  standalone_cases:standaloneSummary.length,
  standalone_results:standaloneSummary,
  connected_cases:channelCases.length,
  connected_results:channelCases,
  output_contract:STAGE1_OUTPUT_CONTRACT,
  output_contract_sha256:STAGE1_OUTPUT_CONTRACT_SHA256,
  fixtures_sha256:sha(readFileSync(join(outDir,"ring-switch-fixtures.json"))),
  binding_aliases:{
    ab_claim_bits:"v44_out[49481..51785] (w0=z_skip, w1=x_outer_0, w17=claim_val)",
    c_claim_bits:"v44_out[51785..54089] (w0=z_skip, w1=x_outer_0, w17=claim_val)",
    ring_values_0:"ext_bytes[4104..6152] (128 F128 words)",
    ring_values_1:"ext_bytes[6160..8208] (128 F128 words)",
    ring_r_0:"v44_out[17477..18373] (7 F128 words)",
    ring_r_1:"v44_out[18373..19269] (7 F128 words)",
    parent_acceptance:"v44_out[65994]",
    new_external_input_bits:0,
  },
};
writeFileSync(join(outDir,"ring-switch-replay-receipt.json"),JSON.stringify(receipt,null,2)+"\n");
console.log(JSON.stringify({
  status:"V45_REPLAY_PASS",
  standalone_cases:standaloneSummary.length,
  connected_cases:channelCases.length,
  honest_aliases_verified:honestAliasesVerified,
  output_contract_sha256:STAGE1_OUTPUT_CONTRACT_SHA256,
},null,2));
