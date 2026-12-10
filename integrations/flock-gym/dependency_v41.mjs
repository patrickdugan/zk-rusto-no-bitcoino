// Fixed-profile transcript dependency controls and executable framing defects.
// The public geometry below comes from the pinned native verifier source audit.
// The input is a deterministic synthetic fixture, with arithmetic checks separate.
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {schedule41,reference41} from "./full_transcript_v41.mjs";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);};
const sha=b=>createHash("sha256").update(b).digest("hex");
const hex=b=>Buffer.from(b).toString("hex");
const eq=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
const decode=s=>Uint8Array.from(Buffer.from(s,"hex"));
const DOMAIN="pqgc01b/native-profile/v2";
const REGISTRY="fa5c1de6b16dac27f12145d2cac8ccc5d5daa685c9d9cc5afc8681ebc85b6aa6";
const COUNTS="0001000000000000";
const IV="67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b";
const bit=(a,i)=>a[i>>3]>>(i&7)&1;
function difference(a,b){ck(a.length===b.length,"comparison width");let n=0;for(let i=0;i<a.length;i++){let x=a[i]^b[i];while(x){x&=x-1;n++;}}return n;}
function rangeEquals(output,start,bytes){for(let i=0;i<bytes.length*8;i++)if(bit(output,start+i)!==bit(bytes,i))return false;return true;}
function flipHex(s){const a=decode(s);a[0]^=1;return hex(a);}

function auditSchedule(s){
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x])),want=[];
 const event=(op,name)=>want.push({op,name});
 const observe=(op,name,bytes)=>{event(op,name);ck(by[name]?.bytes===bytes,"audited observation width: "+name);};
 const sample=(name,n,bits=null)=>{const nonce=bits===null?null:"nonce_"+name;want.push({op:bits===null?"sample":"pow",name,n,bits,nonce});if(nonce)ck(by[nonce]?.bytes===8,"audited nonce width");};
 event("domain",DOMAIN);event("label","flock-mixed-v1");
 want.push({op:"bytes",name:"registry",constant:REGISTRY},{op:"bytes",name:"counts",constant:COUNTS});
 observe("bytes","cap0",2048);event("label","flock-zerocheck-v0");
 sample("zc_initial",6,5);sample("zc_outer",9);
 observe("slice","zc_round1_ab",1024);observe("slice","zc_round1_c",1024);sample("zc_skip",1,7);
 for(let i=0;i<16;i++){observe("scalar","zc_one_"+i,16);observe("scalar","zc_inf_"+i,16);sample("zc_r_"+i,1,2);}
 observe("scalar","zc_final_a",16);observe("scalar","zc_final_b",16);
 event("label","flock-lincheck-v0");sample("lc_alpha",1,1);sample("lc_beta",1,1);
 for(let i=0;i<8;i++){observe("scalar","lc_one_"+i,16);observe("scalar","lc_inf_"+i,16);sample("lc_r_"+i,1,2);}
 observe("slice","lc_z_partial",1024);sample("lc_skip",1,6);
 const signature=o=>[o.op,o.name,o.n??null,o.bits??null,o.nonce??null,o.constant??null];
 ck(JSON.stringify(s.ops.map(signature))===JSON.stringify(want.map(signature)),"independent native operation schedule");
 ck(s.ops.length===90&&s.ops.every(x=>!x.derived),"90 plain prefix operations");
 ck(s.config.upstream==="d5050a6baaccec3270c0609dd74c9f8d75dd5f24"&&s.config.domain===DOMAIN&&s.config.registry_digest_hex===REGISTRY&&s.config.counts_hex===COUNTS,"pinned public constants");
 ck(s.config.m===22&&s.config.n_log===8&&s.config.k_skip===6&&s.config.count===256&&s.config.boolean_types===1&&s.config.element_types===0&&s.config.zeroed_word_cols===0&&s.config.cap_hashes===64,"pinned Mixed profile geometry");
 ck(s.inputBytes===20728&&s.prefixBytes===4104&&s.sources.length===612&&s.outputBits===33861&&s.compactExternalBits===1344448,"audited whole-circuit geometry");
 let at=0;for(const x of s.sources){ck(x.offset===at&&x.bytes>0,"contiguous source map");at+=x.bytes;}
 ck(at===s.inputBytes&&new Set(s.sources.map(x=>x.name)).size===s.sources.length,"complete unique source map");
 const prefixSources=s.sources.filter(x=>x.offset<s.prefixBytes);
 ck(prefixSources.reduce((n,x)=>n+x.bytes,0)===4104&&prefixSources.every(x=>x.oldStart===null),"new prefix source footprint");
 ck(!by.registry&&!by.counts&&!by.domain&&!by.cv&&by.cap0.offset===14840&&by.cap0.oldStart===937668,"constants and cap alias");
 for(const x of s.suffix.sources){const q=by[x.name];ck(q?.offset===x.offset+4072&&q.bytes===x.bytes&&q.oldStart===x.oldStart,"complete V40 source alias: "+x.name);}
 ck(s.suffix.sources.find(x=>x.name==="cap0").offset===10768,"audited V40 cap source");
 const pow=s.ops.filter(x=>x.op==="pow"),words=s.ops.filter(x=>x.op==="sample"||x.op==="pow").reduce((n,x)=>n+x.n,0),bits=pow.reduce((n,x)=>n+x.bits,0);
 ck(pow.length===29&&words===43&&bits===68&&s.powCount===109,"audited sample and predicate counts");
 const expectedOffsets={derived:1,handoff:16581,endCV:16837,target:17093,pendingRun:17221,aux:17477,prefixCV:28101,prefixAux:28357};
 ck(JSON.stringify(s.offsets)===JSON.stringify(expectedOffsets)&&s.outputIds.length===16580&&new Set(s.outputIds).size===16580,"audited output map");
 ck(JSON.stringify(s.outputIds)===JSON.stringify(s.suffix.outputIds),"inherited V38 challenge destinations");
 return {operationCount:90,inputSources:612,newSourceBytes:4104,inputBytes:20728,prefixPowChecks:29,totalPowChecks:109,prefixFieldWords:43,prefixPowBits:68,predicateAnds:pow.reduce((n,x)=>n+x.bits-1,0)+pow.length,predicateXors:bits,sharedCap:{bytes:2048,offset:14840,v40Offset:10768,oldStart:937668},v40SourceOffsetShift:4072,outputOffsets:expectedOffsets,sourceMapSha256:sha(JSON.stringify(s.sources)),allPrefixObservationsPlain:true};
}

function auditReference(s,input,r){
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x]));
 ck(r.ok&&r.predicates.length===109&&r.predicates.every(Boolean),"all honest nonce predicates");
 ck(hex(r.prefix.start.cv)===IV&&!r.prefix.start.buf.length&&!r.prefix.start.run.length,"constant IV entry state");
 const b=r.prefix.checkpoints.binding,z=r.prefix.checkpoints.zerocheck,e=r.prefix.end;
 ck(b.rows===34&&b.buf.length===48&&!b.run.length&&z.rows===89&&!z.buf.length&&z.run.length===32&&e.rows===117&&!e.buf.length&&!e.run.length,"native phase boundaries");
 ck(by.zc_final_b.offset===by.zc_final_a.offset+16&&eq(z.run,input.subarray(by.zc_final_a.offset,by.zc_final_b.offset+16)),"final a/b pending scalar run order");
 ck(eq(r.suffixInput.subarray(0,32),r.prefix.cv)&&eq(r.suffix.start.cv,r.prefix.cv),"computed CV reaches V40 entry");
 for(const x of s.suffix.sources){const q=by[x.name];ck(eq(r.suffixInput.subarray(x.offset,x.offset+x.bytes),input.subarray(q.offset,q.offset+q.bytes)),"V40 input bytes preserved: "+x.name);}
 for(let i=0;i<28101;i++)ck(bit(r.output,i)===bit(r.suffix.output,i),"inherited V40 output bit "+i);
 ck(rangeEquals(r.output,28101,r.prefix.cv),"prefix CV output wires");
 let at=28357;for(const x of s.aux){const a=r.prefix.sampled.get(x.name);ck(a.length===x.n*16&&rangeEquals(r.output,at,a),"prefix challenge output: "+x.name);at+=a.length*8;}
 ck(at===33861&&r.prefix.events.length===90&&r.prefix.predicates.length===29&&r.prefix.sampled.size===30,"prefix output/sample accounting");
 ck(r.rows.length+r.suffix.rows.length+r.suffix.suffix.rows.length===518&&r.suffix.end.run.length===32&&!r.suffix.end.buf.length,"complete hash count and preserved child join");
 const histogram=new Map();for(const {shape:x} of r.rows){ck(x.iv===false&&x.out==="full","full chain output shape");const k=[x.counter,x.len,x.flags].join("/");histogram.set(k,(histogram.get(k)||0)+1);}
 const expected=[
  ["0000000000000000/0/128",4],["0000000000000000/64/64",84],
  ["f10c501000000001/64/128",1],["f10c502000000006/64/128",1],
  ["f10c503000000001/64/128",1],["f10c503000000005/64/128",1],
  ["f10c503000000007/64/128",1],["f10c504000000002/64/128",24]
 ];
 ck(JSON.stringify([...histogram].sort())===JSON.stringify(expected),"independent 117-row prefix histogram");
 return {powPassed:109,powChecks:109,prefixPowPassed:29,prefixPowChecks:29,hashRows:518,prefixHashRows:117,phaseBoundaries:[{phase:"binding",rows:34,pendingBytes:48,scalarRunWords:0},{phase:"zerocheck",rows:89,pendingBytes:0,scalarRunWords:2},{phase:"beforeMergedOpen",rows:117,pendingBytes:0,scalarRunWords:0}],prefixHistogram:expected.map(([key,count])=>({key,count})),endPendingBytes:0,endScalarRunWords:2};
}

export function dependency41(fixturesPath){
 const stored=JSON.parse(readFileSync(fixturesPath,"utf8"));
 ck(stored.schema==="pqgc01b-full-transcript-fixtures/v41"&&stored.rows.length===4,"registered fixture schema");
 const good=stored.rows[0];ck(good.kind==="honest"&&good.accept===1,"honest fixture position");
 const s=schedule41(),lib=hashShapeLibrary(),input=decode(good.input_hex),expected=decode(good.output_hex),audit=auditSchedule(s);
 ck(input.length===s.inputBytes&&expected.length===Math.ceil(s.outputBits/8),"fixture widths");
 ck(sha(input)===good.input_sha256&&sha(expected)===good.expected_output_sha256,"fixture content hashes");
 ck(expected.at(-1)>>(s.outputBits%8)===0,"canonical unused output bits");
 const base=reference41(lib,s,input),honest=auditReference(s,input,base);
 ck(eq(base.output,expected)&&sha(input)===good.input_sha256,"honest stored full-output oracle and immutable input");
 const sourceBy=Object.fromEntries(s.sources.map(x=>[x.name,x]));
 const controls=[
  ["nonce_zc_initial","prefix","zc_initial"],["cap0","prefix","zc_initial"],
  ["zc_round1_ab","prefix","zc_skip"],["zc_round1_c","prefix","zc_skip"],
  ["zc_inf_15","prefix","zc_r_15"],["zc_final_a","prefix","lc_alpha"],
  ["zc_final_b","prefix","lc_alpha"],["lc_z_partial","prefix","lc_skip"],
  ["dual_0","assist",null]
 ];
 const singleBitControls=controls.map(([name,region,firstExpected])=>{
  const changed=input.slice(),offset=sourceBy[name].offset;changed[offset]^=1;
  const r=reference41(lib,s,changed),first=s.aux.find(x=>!eq(r.prefix.sampled.get(x.name),base.prefix.sampled.get(x.name)))?.name??null;
  const same={prefixCV:eq(r.prefix.cv,base.prefix.cv),prefixChallenges:s.aux.every(x=>eq(r.prefix.sampled.get(x.name),base.prefix.sampled.get(x.name))),rho:eq(r.suffix.rho,base.suffix.rho),mergedHandoff:eq(r.suffix.handoff.cv,base.suffix.handoff.cv),innerOutput:eq(r.suffix.suffix.output,base.suffix.suffix.output),pendingChildRun:eq(r.suffix.end.run,base.suffix.end.run)};
  ck(!r.ok&&difference(r.output,expected)>0,"one-bit control rejects and changes output: "+name);
  ck(first===firstExpected,"first affected prefix challenge: "+name);
  if(region==="prefix")ck(!same.prefixCV&&!same.rho&&!same.mergedHandoff&&!same.innerOutput&&!same.pendingChildRun,"prefix input reaches both later branches: "+name);
  else ck(r.prefix.ok&&same.prefixCV&&same.prefixChallenges&&same.rho&&same.mergedHandoff&&same.innerOutput&&!same.pendingChildRun,"assist mutation preserves prefix and parent sibling");
  return {source:name,region,byteOffset:offset,bitWithinByte:0,firstChangedPrefixSample:first,inputSha256:sha(changed),outputSha256:sha(r.output),accepted:r.ok,powPassed:r.predicates.filter(Boolean).length,powChecks:r.predicates.length,sameAsHonest:same};
 });

 const framingMutants=[];
 function fullOutputMutant(name,mutate){
  const m=structuredClone(s);mutate(m);const r=reference41(lib,m,input.slice()),different=difference(r.output,expected);
  ck(different>0,"full-output oracle detects framing defect: "+name);
  framingMutants.push({mutation:name,detection:"full-output mismatch",differentOutputBits:different,powAccepted:r.ok,outputSha256:sha(r.output)});
 }
 fullOutputMutant("domain_opcode_1_changed_to_label_2",m=>{m.ops[0].op="label";});
 fullOutputMutant("registry_digest_one_bit",m=>{m.ops.find(x=>x.name==="registry").constant=flipHex(REGISTRY);});
 fullOutputMutant("public_counts_one_bit",m=>{m.ops.find(x=>x.name==="counts").constant=flipHex(COUNTS);});
 fullOutputMutant("final_a_b_order_swapped",m=>{const a=m.ops.find(x=>x.name==="zc_final_a"),b=m.ops.find(x=>x.name==="zc_final_b");[a.name,b.name]=[b.name,a.name];});

 // Give the initial observation its own copy of cap0, then mutate the retained
 // V40 cap input. This isolates the equality that physical source sharing enforces.
 const detached=structuredClone(s),cap=sourceBy.cap0,extra={...cap,name:"detached_cap0",offset:s.inputBytes,oldStart:null};
 detached.sources.push(extra);detached.inputBytes+=cap.bytes;detached.ops.find(x=>x.name==="cap0").name=extra.name;
 const duplicate=new Uint8Array(detached.inputBytes);duplicate.set(input);duplicate.set(input.subarray(cap.offset,cap.offset+cap.bytes),extra.offset);
 ck(eq(reference41(lib,detached,duplicate).output,expected),"equal detached cap fixture starts with the same output");
 duplicate[cap.offset]^=1;const detachedRef=reference41(lib,detached,duplicate),sharedInput=input.slice();sharedInput[cap.offset]^=1;
 const sharedRef=reference41(lib,s,sharedInput),different=difference(detachedRef.output,sharedRef.output);
 ck(eq(detachedRef.prefix.cv,base.prefix.cv)&&!eq(sharedRef.prefix.cv,base.prefix.cv)&&different>0,"detached cap defect breaks required cross-phase dependency");
 framingMutants.push({mutation:"detached_initial_cap_input",detection:"shared-cap mutation output mismatch",addedInputBytes:2048,differentOutputBits:different,powAccepted:detachedRef.ok,prefixPreservedByDetachedCopy:true,sharedPrefixChanged:true,outputSha256:sha(detachedRef.output),sharedCapOracleOutputSha256:sha(sharedRef.output)});

 function boundaryMutant(name,mutate){
  const m=structuredClone(s);mutate(m);let error=null;
  try{reference41(lib,m,input.slice());}catch(e){error=e.message;}
  ck(error==="prefix end shape"||error==="prefix phase boundaries","explicit scalar-run boundary catches defect: "+name);
  framingMutants.push({mutation:name,detection:"explicit boundary assertion",assertion:error});
 }
 boundaryMutant("dropped_final_a_b_run",m=>{m.ops=m.ops.filter(x=>x.name!=="zc_final_a"&&x.name!=="zc_final_b");});
 boundaryMutant("final_a_slice_before_final_b_scalar",m=>{m.ops.find(x=>x.name==="zc_final_a").op="slice";});
 const source=readFileSync(new URL("./full_transcript_v41.mjs",import.meta.url));
 return {schema:"pqgc01b-v41-transcript-dependency/v1",scope:"Fixed 256-block Slim/chain Mixed transcript. Deterministic synthetic input dependencies and framing defects; native arithmetic acceptance remains separate.",inputBits:s.inputBytes*8,outputBits:s.outputBits,compactExternalBits:s.compactExternalBits,honestInputSha256:sha(input),honestOutputSha256:sha(expected),fullTranscriptSourceSha256:sha(source),publicConfig:{domain:DOMAIN,registryDigest:REGISTRY,countsHex:COUNTS},sourceAudit:audit,honest,singleBitControls,framingMutants,assertions:{independentNativeScheduleMatched:true,constantIVAndPublicBytesPinned:true,allV40SourcesAliased:true,initialCapSharedWithInnerTranscript:true,finalABRunPreservedUntilLincheckLabel:true,allOutputSegmentsChecked:true,allSingleBitControlsRejected:singleBitControls.every(x=>!x.accepted),prefixMessagesReachBothLaterBranches:true,assistMutationPreservesPrefixAndParentSibling:true,allFramingMutantsDetected:framingMutants.length===7}};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 ck(process.argv.length===3,"usage: dependency_v41.mjs FULL_TRANSCRIPT_FIXTURES_JSON");
 console.log(JSON.stringify(dependency41(process.argv[2]),null,2));
}
