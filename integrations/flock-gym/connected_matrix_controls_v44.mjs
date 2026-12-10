// Check connected fixture packet aliases through the independent matrix oracle.
// The production runner separately evaluates every V43 prefix gate that emits
// these packets and every matrix gate that consumes them.
import {readFileSync,statSync} from "node:fs";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {auditMatrixPlans44,createMatrixOracle44,decodeMatrix44} from "./matrix_controls_v44.mjs";
import {independentField42 as F} from "./zerocheck_controls_v42.mjs";

const ck=(v,m)=>{if(!v)throw Error(m);},sha=b=>createHash("sha256").update(b).digest("hex");
const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
function readHex(value,bytes){ck(typeof value==="string"&&value.length===2*bytes&&/^[0-9a-f]+$/.test(value),"canonical fixture bytes");return Buffer.from(value,"hex");}
const bit=(bytes,i)=>bytes[i>>3]>>(i&7)&1;
function slice(bytes,first,width){const out=new Uint8Array(Math.ceil(width/8));for(let i=0;i<width;i++)out[i>>3]|=bit(bytes,first+i)<<(i&7);return out;}

export function connectedMatrixControls44(fixturePath,planDir){
 ck(statSync(fixturePath).size<=4*1024*1024,"connected matrix fixture bound");const raw=readFileSync(fixturePath),fixture=JSON.parse(raw);
 ck(fixture.schema==="pqgc01b-matrix-fixtures/v44"&&fixture.mode==="matrix-connected"&&fixture.input_bits===165952&&fixture.output_bits===66123,"connected fixture geometry");
 const kinds=["honest","final_c","lincheck_round_regrind","lincheck_partial_regrind"];
 ck(Array.isArray(fixture.rows)&&fixture.rows.length===4&&equal(fixture.rows.map(x=>x.kind),kinds),"connected fixture cases");
 const plans=auditMatrixPlans44(planDir),oracle=createMatrixOracle44(plans.forward),rows=[],packets=[];
 for(let i=0;i<fixture.rows.length;i++){
  const row=fixture.rows[i];ck(row.trial===i,"connected fixture trial");
  const input=readHex(row.input_hex,20744),output=readHex(row.output_hex,8266);ck(output[8265]>>3===0,"connected output padding");
  ck(sha(input)===row.input_sha256&&sha(output)===row.expected_output_sha256,"connected fixture hashes");
  const packet=slice(output,54089,11904),q=decodeMatrix44(packet),value=oracle(q),rhs=slice(output,65995,128);
  ck(equal(rhs,F.wordBytes(value.rhs)),"independent connected RHS: "+row.kind);
  const prior=!!bit(output,0),matrix=!!bit(output,65993),combined=!!bit(output,65994);
  ck(matrix===value.accepted&&combined===(prior&&matrix),"independent connected equality and conjunction: "+row.kind);
  packets.push(packet);rows.push({kind:row.kind,inputSha256:sha(input),expectedOutputSha256:sha(output),packetSha256:sha(packet),combSha256:sha(F.wordsBytes(value.comb)),rhsSha256:sha(rhs),priorAcceptance:prior,matrixEquality:matrix,combinedAcceptance:combined});
 }
 ck(equal(packets[0],packets[1]),"final C mutation preserves complete matrix packet");
 ck(equal(rows.map(x=>Number(x.priorAcceptance)),[1,0,1,1]),"connected prior flags");
 ck(equal(rows.map(x=>Number(x.matrixEquality)),[1,1,0,0]),"connected matrix flags");
 ck(equal(rows.map(x=>Number(x.combinedAcceptance)),[1,0,0,0]),"connected acceptance flags");
 const sources=["connected_matrix_controls_v44.mjs","matrix_controls_v44.mjs","zerocheck_controls_v42.mjs"];
 return {schema:"pqgc01b-connected-matrix-oracle/v44",passed:true,fixtureSha256:sha(raw),sourceSha256:Object.fromEntries(sources.map(name=>[name,sha(readFileSync(new URL(name,import.meta.url)))])),forwardPlanSha256:plans.forward.sha256,packetBits:11904,packetStartBit:54089,packetEndBitExclusive:65993,preservedPriorAcceptanceBit:0,matrixEqualityBit:65993,combinedAcceptanceBit:65994,rhsStartBit:65995,outputBits:66123,independentRhsWords:4,independentCombWordsComputed:256,rows,assertions:{allPacketsUseTheExpectedV43OutputAlias:true,allAppendedRhsWordsMatchIndependentOracle:true,allMatrixFlagsMatchIndependentOracle:true,allConjunctionFlagsMatch:true,finalCMutationLeavesMatrixPacketInvariant:true},scope:"Independent ordinary matrix evaluation on all four connected fixture packets. Physical V43 output binding and matrix gate evaluation are checked by the production runner."};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 ck(process.argv.length===4,"usage: connected_matrix_controls_v44.mjs FIXTURE_JSON PLAN_DIR");
 console.log(JSON.stringify(connectedMatrixControls44(...process.argv.slice(2)),null,2));
}
