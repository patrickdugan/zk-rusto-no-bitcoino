import {readFileSync,writeFileSync,mkdirSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {schedule42,referenceConnected42,fixturesConnected42,CONNECTED42} from "./connect_zerocheck_v42.mjs";
import {bit42,put42,sink42} from "./zerocheck_v42.mjs";
import {L43,referenceLincheck43} from "./lincheck_v43.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);},same=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
export const PRIOR_HASH43="64e4122e30f522e56015afb471c1b86bf63564f51e8152bb9fae8732e02a999a";
export const LIN_HASH43="e419a9baa3e303bf0349de3c6aad6b400effdfb97c6a9c30c653eb082796c24a";
export const CONNECTED43={inputs:165952,outputs:65993,gates:40837988,ands:5152946};
export function schedule43(){
 const prior=schedule42(),by=Object.fromEntries(prior.sources.map(x=>[x.name,x])),challenges={};let at=prior.transcript.offsets.prefixAux;
 for(const x of prior.transcript.aux){challenges[x.name]={start:at,count:128*x.n};at+=128*x.n;}
 const bindings=[],source=name=>{const x=by[name];ck(x,"lincheck shared source");bindings.push({name,kind:"input",start:x.offset*8,count:x.bytes*8});},sample=name=>{const x=challenges[name];ck(x,"lincheck derived challenge");bindings.push({name,kind:"prior",...x});};
 for(let i=0;i<8;i++){source("lc_one_"+i);source("lc_inf_"+i);}source("lc_z_partial");
 bindings.push({name:"zerocheck_claim",kind:"prior",start:prior.offsets.arithmetic+3+52*128,count:36*128});
 sample("lc_alpha");sample("lc_beta");for(let i=0;i<8;i++)sample("lc_r_"+i);sample("lc_skip");
 ck(bindings.reduce((n,x)=>n+x.count,0)===L43.inputs&&bindings.find(x=>x.name==="zerocheck_claim").start===40521,"lincheck input binding coverage");
 return {schema:"pqgc01b-lincheck-transcript-schedule/v43",prior,transcript:prior.transcript,sources:prior.sources,bindings,inputs:CONNECTED43.inputs,inputBytes:prior.inputBytes,outputs:CONNECTED43.outputs,outputIds:prior.outputIds,compactExternalBits:prior.compactExternalBits,offsets:{...prior.offsets,lincheck:prior.outputs,matrix:prior.outputs+70*128},upstreamAcceptanceBit:0,newAcceptanceBits:0,matrixDischargePending:true,scope:"V42 acceptance and outputs are retained; lincheck claims and all scalar inputs needed by the ordinary native matrix check are derived from shared proof and prior output wires. Native matrix discharge remains pending."};
}
export function lincheckInput43(s,input,priorOutput){
 ck(input.length===s.inputBytes&&priorOutput.length===Math.ceil(s.prior.outputs/8),"V43 source widths");const result=new Uint8Array(L43.inputBytes);let at=0;
 for(const x of s.bindings){const from=x.kind==="input"?input:priorOutput;for(let i=0;i<x.count;i++)put42(result,at++,bit42(from,x.start+i));}ck(at===L43.inputs,"all lincheck input wires");return result;
}
export function referenceConnected43(lib,s,input,grind=false){
 const prior=referenceConnected42(lib,s.prior,input,grind),lincheckInput=lincheckInput43(s,input,prior.output),lincheck=referenceLincheck43(lincheckInput),output=new Uint8Array(Math.ceil(s.outputs/8));
 for(let i=0;i<s.prior.outputs;i++)put42(output,i,bit42(prior.output,i));for(let i=0;i<L43.outputs;i++)put42(output,s.offsets.lincheck+i,bit42(lincheck.output,i));
 return {upstreamOk:prior.ok,prior,lincheck,lincheckInput,output,matrixDischargePending:true};
}
function changedBits(a,b){let n=0;for(let i=0;i<a.length;i++){let x=a[i]^b[i];while(x){x&=x-1;n++;}}return n;}
export function fixturesConnected43(lib,s){
 const input=fixturesConnected42(lib,s.prior)[0].input,base=referenceConnected43(lib,s,input),by=Object.fromEntries(s.sources.map(x=>[x.name,x]));ck(base.upstreamOk,"V43 honest upstream fixture");
 const out=[{kind:"honest",input,ref:base,mutation:null}];
 for(const [kind,name,grind] of [["final_c","final_c",false],["lincheck_round_regrind","lc_one_0",true],["lincheck_partial_regrind","lc_z_partial",true]]){
  const changed=input.slice();changed[by[name].offset]^=1;const ref=referenceConnected43(lib,s,changed,grind),sources=[];let nonceSources=0,nonceBits=0;
  for(const source of s.sources){const a=input.subarray(source.offset,source.offset+source.bytes),b=changed.subarray(source.offset,source.offset+source.bytes);if(same(a,b))continue;const bits=changedBits(a,b);if(source.name===name)ck(bits===1,"one proof bit changed");else{ck(source.name.startsWith("nonce_")&&!source.name.startsWith("nonce_zc_")&&source.name!=="nonce_lc_alpha"&&source.name!=="nonce_lc_beta","only later nonce repair");if(name==="lc_z_partial")ck(!source.name.startsWith("nonce_lc_r_"),"partial mutation preserves round nonces");nonceSources++;nonceBits+=bits;}sources.push({name:source.name,bits});}
  if(name==="final_c")ck(!ref.upstreamOk&&ref.prior.transcript.ok&&same(ref.lincheck.output,base.lincheck.output)&&nonceSources===0,"final C retains lincheck outputs and rejects upstream");
  else{ck(ref.upstreamOk&&ref.prior.transcript.predicates.every(Boolean)&&same(ref.prior.arithmetic.output,base.prior.arithmetic.output)&&same(ref.lincheck.cClaim,base.lincheck.cClaim)&&nonceSources>0,"reground lincheck retains upstream acceptance and C claim");ck(!same(ref.lincheck.abClaim,base.lincheck.abClaim),"changed AB claim");if(name==="lc_one_0")ck(ref.lincheck.running[8]!==base.lincheck.running[8],"changed pending matrix target");else ck(same(ref.lincheck.running,base.lincheck.running)&&changedBits(ref.lincheck.output.subarray(70*16),base.lincheck.output.subarray(70*16))===1,"partial changes one matrix data bit and preserves target");}
  out.push({kind,input:changed,ref,mutation:{source:name,proofBits:1,regrind:grind,nonceSources,nonceBits,changedSources:sources}});
 }
 ck(out.map(x=>+x.ref.upstreamOk).join(",")==="1,0,1,1","registered upstream acceptance flags");return out;
}

export function buildConnected43(s,priorPath,lincheckPath,fixtures,emit){
 const ni=s.inputs,lanes=fixtures.length;ck(lanes>0&&lanes<=16&&fixtures.every(x=>x.input.length===s.inputBytes),"V43 fixture bounds");const R=2**lanes,one=R+(R-1),buffer=emit?new Uint32Array(3*65536):null;let used=0,gates=0,ands=0;
 if(emit)emit.begin(ni,s.outputs);function flush(){if(emit&&used){emit.gates(buffer.subarray(0,3*used));used=0;}}
 function gate(a,b,t){const x=Math.floor(a/R),y=Math.floor(b/R),w=ni+2+gates;ck(Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&x>=0&&y>=0&&x<w&&y<w&&(t===0||t===1)&&gates<41000000,"V43 connected topology");if(buffer){buffer.set([x,y,t],3*used);if(++used===65536)flush();}gates++;ands+=t;return w*R+(t?(a%R)&(b%R):(a%R)^(b%R));}
 const input=new Float64Array(ni);for(let i=0;i<ni;i++){let value=0;for(let l=0;l<lanes;l++)value|=bit42(fixtures[l].input,i)<<l;input[i]=(i+2)*R+value;}
 function instantiate(path,spec,bindings){
  ck(bindings.length===spec.inputs,"V43 component input count");const fd=openSync(path,"r"),header=Buffer.alloc(24+4*spec.outputs),hash=createHash("sha256"),wires=new Float64Array(spec.inputs+2+spec.gates);wires[1]=one;wires.set(bindings,2);let counted=0;
  function exact(b,offset){let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,offset+at);ck(n>0,"short V43 component read");at+=n;}}
  try{exact(header,0);hash.update(header);ck(header.subarray(0,8).toString("ascii")==="PQGCPB01"&&[spec.inputs,spec.outputs,spec.gates,spec.ands].every((v,i)=>header.readUInt32LE(8+4*i)===v)&&fstatSync(fd).size===header.length+12*spec.gates,"registered V43 component header");const block=Buffer.alloc(12*65536);
   for(let at=0;at<spec.gates;){const n=Math.min(65536,spec.gates-at),bytes=block.subarray(0,12*n);exact(bytes,header.length+12*at);hash.update(bytes);for(let i=0;i<n;i++){const a=bytes.readUInt32LE(12*i),b=bytes.readUInt32LE(12*i+4),t=bytes.readUInt32LE(12*i+8),id=spec.inputs+2+at+i;ck(a<id&&b<id&&t<=1,"V43 component topology");wires[id]=gate(wires[a],wires[b],t);counted+=t;}at+=n;}
   ck(fstatSync(fd).size===header.length+12*spec.gates,"V43 component unchanged");
  }finally{closeSync(fd);}
  ck(counted===spec.ands&&hash.digest("hex")===spec.sha256,"V43 component count/hash");return Array.from({length:spec.outputs},(_,i)=>{const id=header.readUInt32LE(24+4*i);ck(id<wires.length,"V43 output range");return wires[id];});
 }
 const prior=instantiate(priorPath,{...CONNECTED42,sha256:PRIOR_HASH43},input),bound=[];for(const x of s.bindings){const from=x.kind==="input"?input:prior;for(let i=0;i<x.count;i++)bound.push(from[x.start+i]);}
 const lincheck=instantiate(lincheckPath,{inputs:L43.inputs,outputs:L43.outputs,gates:1966047,ands:54000,sha256:LIN_HASH43},bound),out=prior.concat(lincheck);
 ck(out.length===s.outputs&&gates===CONNECTED43.gates&&ands===CONNECTED43.ands,"V43 exact connected counts");let priorOutputBitChecks=0,lincheckOutputBitChecks=0,outputBitChecks=0;
 for(let l=0;l<lanes;l++){for(let i=0;i<prior.length;i++){ck(((prior[i]%R)>>l&1)===bit42(fixtures[l].ref.prior.output,i),"physical V42 output retained");priorOutputBitChecks++;}for(let i=0;i<lincheck.length;i++){ck(((lincheck[i]%R)>>l&1)===bit42(fixtures[l].ref.lincheck.output,i),"physical lincheck output");lincheckOutputBitChecks++;}for(let i=0;i<out.length;i++){ck(((out[i]%R)>>l&1)===bit42(fixtures[l].ref.output,i),"physical V43 connected output");outputBitChecks++;}}
 flush();if(emit)emit.end({inputs:ni,outputs:out.map(x=>Math.floor(x/R)),gates,ands});
 return {schema:"pqgc01b-lincheck-transcript-circuit/v43",inputs:ni,outputs:out.length,gates,ands,xors:gates-ands,serialized_bytes:24+4*out.length+12*gates,conditional_ciphertext_bytes:16*ands,priorGates:CONNECTED42.gates,priorAnds:CONNECTED42.ands,lincheckGates:1966047,lincheckAnds:54000,conjunctionAnds:0,priorNetlistSha256:PRIOR_HASH43,lincheckNetlistSha256:LIN_HASH43,sharedProofBits:80*128,derivedZerocheckClaimBits:36*128,derivedChallengeBits:11*128,newExternalInputBits:0,gateChecks:gates,priorOutputBitChecks,lincheckOutputBitChecks,outputBitChecks,fixtures:lanes,upstreamAccepted:fixtures.filter(x=>x.ref.upstreamOk).length,acceptanceSemantics:"Existing V42 transcript and zerocheck acceptance only",matrixAssertionWords:93,matrixDischargePending:true};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [dir,prior,lincheck]=process.argv.slice(2);ck(dir&&prior&&lincheck&&process.argv.length===5,"usage: connect_lincheck_v43.mjs OUT_DIR V42_NETLIST LINCHECK_NETLIST");mkdirSync(dir,{recursive:true});const lib=hashShapeLibrary(),s=schedule43(),fixtures=fixturesConnected43(lib,s),r=buildConnected43(s,prior,lincheck,fixtures,sink42(join(dir,"lincheck-transcript.pqgcpb"))),sha=x=>createHash("sha256").update(x).digest("hex"),hex=x=>Buffer.from(x).toString("hex");
 writeFileSync(join(dir,"lincheck-transcript-fixtures.json"),JSON.stringify({schema:"pqgc01b-lincheck-transcript-fixtures/v43",mode:"lincheck-transcript",acceptanceSemantics:"Existing V42 transcript and zerocheck acceptance only",matrixDischargePending:true,rows:fixtures.map((x,i)=>({trial:i,kind:x.kind,accept:+x.ref.upstreamOk,pow:+x.ref.prior.transcript.ok,c_equal:+x.ref.prior.arithmetic.cEqual,ab_equal:+x.ref.prior.arithmetic.abEqual,matrix_discharge_pending:true,mutation:x.mutation,input_hex:hex(x.input),output_hex:hex(x.ref.output),input_sha256:sha(x.input),expected_output_sha256:sha(x.ref.output)}))},null,2)+"\n");writeFileSync(join(dir,"schedule-v43.json"),JSON.stringify(s,null,2)+"\n");console.log(JSON.stringify(r,null,2));
}
