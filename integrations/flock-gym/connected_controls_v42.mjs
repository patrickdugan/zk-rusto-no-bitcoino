// Repair every transcript nonce after changing final A, then require the
// connected physical circuit to reject through its final-product equality.
import {readFileSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {schedule42,referenceConnected42} from "./connect_zerocheck_v42.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);};
const sha=b=>createHash("sha256").update(b).digest("hex");
const same=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
const bit=(a,i)=>a[i>>3]>>(i&7)&1;
function unhex(s,n){ck(typeof s==="string"&&s.length===2*n&&/^[0-9a-f]+$/.test(s),"canonical fixture bytes");return Uint8Array.from(Buffer.from(s,"hex"));}
function changedBits(a,b){ck(a.length===b.length,"comparison width");let n=0;for(let i=0;i<a.length;i++){let x=a[i]^b[i];while(x){x&=x-1;n++;}}return n;}

function replay(path,expectedHash,inputs){
 const ni=165952,no=45129,ng=38871941,na=5098946,lanes=inputs.length;
 ck(lanes>=1&&lanes<=8&&inputs.every(x=>x.length===20744)&&/^[0-9a-f]{64}$/.test(expectedHash),"connected replay arguments");
 const w=new Uint8Array(ni+2+ng);w[1]=(1<<lanes)-1;
 for(let i=0;i<ni;i++){let v=0;for(let l=0;l<lanes;l++)v|=bit(inputs[l],i)<<l;w[i+2]=v;}
 const fd=openSync(path,"r"),head=Buffer.alloc(24+4*no),digest=createHash("sha256");let ands=0;
 function exact(b,offset){let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,offset+at);ck(n>0,"short connected netlist read");at+=n;}}
 try{
  exact(head,0);digest.update(head);
  ck(head.subarray(0,8).toString("ascii")==="PQGCPB01"&&[ni,no,ng,na].every((x,i)=>head.readUInt32LE(8+4*i)===x)&&fstatSync(fd).size===466643832,"registered connected netlist header");
  const block=Buffer.alloc(12*65536);
  for(let at=0;at<ng;){const n=Math.min(65536,ng-at),b=block.subarray(0,12*n);exact(b,head.length+12*at);digest.update(b);
   for(let i=0;i<n;i++){const a=b.readUInt32LE(12*i),c=b.readUInt32LE(12*i+4),t=b.readUInt32LE(12*i+8),id=ni+2+at+i;ck(a<id&&c<id&&t<=1,"connected gate topology");w[id]=t?w[a]&w[c]:w[a]^w[c];ands+=t;}at+=n;
  }
  ck(fstatSync(fd).size===466643832,"connected netlist unchanged");
 }finally{closeSync(fd);}
 ck(digest.digest("hex")===expectedHash&&ands===na,"connected netlist hash and AND count");
 const ids=Array.from({length:no},(_,i)=>head.readUInt32LE(24+4*i));ck(ids.every(x=>x<w.length),"connected output bounds");
 const outputs=inputs.map((_,l)=>{const a=new Uint8Array(Math.ceil(no/8));for(let i=0;i<no;i++)a[i>>3]|=((w[ids[i]]>>l)&1)<<(i&7);return a;});
 return {outputs,gateChecks:ng,andChecks:na};
}

export function connectedControls42(dir,expectedHash){
 const raw=readFileSync(join(dir,"zerocheck-transcript-fixtures.json"));ck(raw.length<300000,"bounded connected fixtures");const stored=JSON.parse(raw);
 ck(stored.schema==="pqgc01b-zerocheck-transcript-fixtures/v42"&&stored.mode==="zerocheck-transcript"&&stored.rows.length===4,"connected fixture schema");
 const good=stored.rows[0];ck(good.kind==="honest"&&good.accept===1&&good.pow===1&&good.c_equal===1&&good.ab_equal===1,"honest connected fixture");
 const s=schedule42(),lib=hashShapeLibrary(),input=unhex(good.input_hex,20744),expected=unhex(good.output_hex,5642),base=referenceConnected42(lib,s,input);
 ck(sha(input)===good.input_sha256&&sha(expected)===good.expected_output_sha256&&expected.at(-1)<2&&base.ok&&same(base.output,expected),"honest connected reference and hashes");
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x])),a=by.zc_final_a,changed=input.slice();changed[a.offset]^=1;
 const direct=referenceConnected42(lib,s,changed);ck(!direct.arithmetic.abEqual&&direct.arithmetic.cEqual,"final A directly breaks its product equality");
 const repaired=referenceConnected42(lib,s,changed,true);
 ck(repaired.transcript.ok&&repaired.transcript.predicates.length===109&&repaired.transcript.predicates.every(Boolean),"all proof-of-work predicates repaired");
 ck(repaired.arithmetic.cEqual&&!repaired.arithmetic.abEqual&&!repaired.arithmetic.ok&&!repaired.ok,"final-product equality independently rejects the reground transcript");
 ck(same(base.arithmetic.claims.map(String),repaired.arithmetic.claims.map(String))&&base.arithmetic.computedC===repaired.arithmetic.computedC,"zerocheck running claims preserved");
 const changedSources=[];let nonceSources=0,nonceBits=0;
 for(const source of s.sources){const x=input.subarray(source.offset,source.offset+source.bytes),y=changed.subarray(source.offset,source.offset+source.bytes);if(same(x,y))continue;const bits=changedBits(x,y);
  if(source.name==="zc_final_a")ck(bits===1,"one-bit final A mutation");
  else {ck(source.name.startsWith("nonce_")&&!source.name.startsWith("nonce_zc_"),"regrinding changes only later nonce sources");nonceSources++;nonceBits+=bits;}
  changedSources.push({name:source.name,bits});
 }
 ck(nonceSources>0&&changedSources.some(x=>x.name==="zc_final_a"),"nonce repair changed the intended transcript suffix");
 const prefixNames=s.transcript.aux.filter(x=>x.name.startsWith("zc_")).map(x=>x.name);
 for(const name of prefixNames)ck(same(base.transcript.prefix.sampled.get(name),repaired.transcript.prefix.sampled.get(name)),"zerocheck challenge preserved: "+name);
 const physical=replay(join(dir,"zerocheck-transcript.pqgcpb"),expectedHash,[input,changed]);
 for(const [i,ref] of [[0,base],[1,repaired]])ck(same(physical.outputs[i],ref.output),"complete physical connected control output");
 const flags=out=>({accept:bit(out,0),pow:bit(out,33861),arithmetic:bit(out,33862),cEqual:bit(out,33863),abEqual:bit(out,33864)});
 const honestFlags=flags(physical.outputs[0]),repairedFlags=flags(physical.outputs[1]);
 ck(Object.values(honestFlags).every(x=>x===1)&&repairedFlags.accept===0&&repairedFlags.pow===1&&repairedFlags.arithmetic===0&&repairedFlags.cEqual===1&&repairedFlags.abEqual===0,"physical final-product rejection with accepted transcript");
 return {schema:"pqgc01b-connected-controls/v42",scope:"Physical fixed-profile transcript plus zerocheck control. One final-A bit changes; every later proof-of-work nonce is reground before final-product rejection is checked.",netlistSha256:expectedHash,inputs:165952,outputs:45129,physicalCases:2,physicalGateChecks:physical.gateChecks,physicalAndChecks:physical.andChecks,physicalOutputBitChecks:2*45129,sourceSha256:sha(readFileSync(new URL("./connect_zerocheck_v42.mjs",import.meta.url))),honest:{inputSha256:sha(input),outputSha256:sha(physical.outputs[0]),flags:honestFlags},repairedFinalA:{inputSha256:sha(changed),outputSha256:sha(physical.outputs[1]),flags:repairedFlags,powPassed:109,powChecks:109,mutatedSource:"zc_final_a",mutatedByteOffset:a.offset,mutatedBitWithinByte:0,changedNonceSources:nonceSources,changedNonceBits:nonceBits,unchangedZerocheckSampleCalls:prefixNames.length,changedSources},assertions:{allPowPredicatesAccepted:true,finalCEqualityAccepted:true,finalABEqualityRejected:true,allZerocheckChallengesPreserved:true,allRunningClaimsPreserved:true,changesConfinedToFinalAAndLaterNonces:true,physicalConnectedCircuitRejected:true,allPhysicalOutputBitsMatched:true}};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 ck(process.argv.length===4,"usage: connected_controls_v42.mjs CONNECTED_DIR EXPECTED_NETLIST_SHA256");
 console.log(JSON.stringify(connectedControls42(...process.argv.slice(2)),null,2));
}
