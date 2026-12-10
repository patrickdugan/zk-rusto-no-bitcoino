import {readFileSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {loadBinding} from "./bind_residual_v33.mjs";
import {binding37} from "./enforced_sum_v37.mjs";
import {binding38,query38,referenceLevel38,runLevel38} from "./merkle_binding_v38.mjs";
import {load39,reference39,utilities39} from "./inner_transcript_v39.mjs";
const [dir,netdir,transcriptHash]=process.argv.slice(2);if(!dir||!netdir||!transcriptHash)throw Error("usage: replay_native_v39.mjs SYNTHETIC_NATIVE_DIR NETLIST_DIR EXPECTED_TRANSCRIPT_SHA256");
const s=load39(),lib=hashShapeLibrary(),{bit,put,cat,equal,hex}=utilities39(),read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8")),res=loadBinding(),b=binding38(res,binding37(res),read("./cap_endpoints_v25_receipt.json").rows),reg=read("./top_share_v26_receipt.json").rows.filter(x=>x.profile==="slim"),receipt=read("./inner_transcript_v39_receipt.json");
const ck=(x,m)=>{if(!x)throw Error(m);},sha=x=>createHash("sha256").update(x).digest("hex");
function data(name,n){const a=readFileSync(join(dir,name));ck(a.length===n,"native file length "+name);return a;}
function unhex(x,n){ck(typeof x==="string"&&x.length===2*n&&/^[0-9a-f]+$/.test(x),"trace encoding");return Buffer.from(x,"hex");}
const trace=readFileSync(join(dir,"trace.tsv"),"utf8").trimEnd().split("\n").map(x=>x.split("\t"));ck(trace.length===107&&trace[0][0]==="start"&&trace.at(-1)[0]==="end","trace size");
const input=new Uint8Array(s.inputBytes),by=Object.fromEntries(s.sources.map(x=>[x.name,x]));input.set(unhex(trace[0][1],32));
for(let i=0;i<s.ops.length;i++){
 const o=s.ops[i],t=trace[i+1];ck(o.op===t[0],"actual op mismatch "+i+"/"+o.name);
 if(o.op==="label")ck(t.length===2&&t[1]===o.name,"actual label");
 else if(o.op==="sample")ck(t.length===3&&+t[1]===o.n&&unhex(t[2],16*o.n).length===16*o.n,"actual squeeze arity");
 else if(o.op==="pow"){ck(t.length===5&&+t[1]===o.bits&&+t[2]===o.n,"actual PoW geometry");input.set(unhex(t[3],8),by[o.nonce].offset);unhex(t[4],16*o.n);}
 else if(o.derived){ck(t.length===2&&unhex(t[1],16).length===16,"actual target");}
 else {const f=by[o.name];ck(t.length===2,"actual observe arity");input.set(unhex(t[1],f.bytes),f.offset);}
}
const nativeRef=reference39(lib,s,input);ck(nativeRef.ok&&nativeRef.events.length===105,"native suffix accept");
let traceByteChecks=0;
for(let i=0;i<s.ops.length;i++){
 const o=s.ops[i],t=trace[i+1],e=nativeRef.events[i];if(o.op==="label")continue;
 const raw=unhex(t.at(-1),e.bytes.length);ck(equal(raw,e.bytes),"native event value parity "+i+"/"+o.name);traceByteChecks+=raw.length;
}
ck(equal(nativeRef.cv,unhex(trace.at(-1)[1],32)),"native final continuation CV");traceByteChecks+=32;
const nativeOld=new Uint8Array(Math.ceil(b.inputs/8)),coverage=new Uint8Array(b.inputs);
function install(at,raw,n=raw.length*8){for(let i=0;i<n;i++){ck(at+i<coverage.length&&!coverage[at+i],"overlapping native input");put(nativeOld,at+i,bit(raw,i));coverage[at+i]=1;}}
install(0,data("rho.bin",240));
for(const x of s.sources)if(x.oldStart!==null)install(x.oldStart,input.subarray(x.offset,x.offset+x.bytes));
for(let i=0;i<s.outputIds.length;i++){const id=s.outputIds[i];ck(!coverage[id],"derived overlap");put(nativeOld,id,bit(nativeRef.output,1+i));coverage[id]=1;}
let queryChecks=0,capChecks=0;
for(const l of b.levels){
 const q=l.q,k=l.K,p=l.p,w=l.leafBytes,raw=data("open-"+l.level+".bin",2*q+32*k+32*q*p+q*w);
 const cap=raw.subarray(2*q,2*q+32*k),paths=raw.subarray(2*q+32*k,2*q+32*k+32*q*p),rows=raw.subarray(2*q+32*k+32*q*p);
 for(let i=0;i<cap.length*8;i++){ck(bit(nativeOld,l.capStart+i)===bit(cap,i),"same observed cap");capChecks++;}
 for(const z of l.slots){ck(query38(l,z,nativeOld)===raw.readUInt16LE(2*z.i),"same actual query");queryChecks++;install(z.rowStart,rows.subarray(z.i*w,(z.i+1)*w));install(z.pathStart,paths.subarray(z.i*p*32,(z.i+1)*p*32));}
}
ck(coverage.every(x=>x===1)&&queryChecks===220&&capChecks===32768,"native input coverage");
const oldToCompact=new Int32Array(b.inputs);oldToCompact.fill(-1);const derived=new Set(s.outputIds);let n=0;
for(let i=0;i<b.inputs;i++)if(!derived.has(i))oldToCompact[i]=n++;
const cvStart=n;n+=256;const nonceStarts={};for(const x of s.sources)if(x.oldStart===null){nonceStarts[x.name]=n;n+=64;}
ck(n===s.compactExternalBits,"compact external count");
const compact=new Uint8Array(Math.ceil(n/8));
for(let i=0;i<b.inputs;i++)if(oldToCompact[i]>=0)put(compact,oldToCompact[i],bit(nativeOld,i));
for(let i=0;i<256;i++)put(compact,cvStart+i,bit(input,i));
for(const x of s.sources)if(x.oldStart===null)for(let j=0;j<64;j++)put(compact,nonceStarts[x.name]+j,bit(input,x.offset*8+j));
function suffixInput(ext){const a=new Uint8Array(s.inputBytes);for(let i=0;i<256;i++)put(a,i,bit(ext,cvStart+i));for(const x of s.sources)for(let j=0;j<x.bytes*8;j++)put(a,x.offset*8+j,bit(ext,x.oldStart===null?nonceStarts[x.name]+j:oldToCompact[x.oldStart+j]));return a;}
ck(equal(suffixInput(compact),input),"source alias parity");
const cases=[{kind:"honest",ext:compact,input,ref:nativeRef}];
for(const [kind,name] of [["nonce","nonce_beta0"],["cap","cap1"],["message","msg17_0"]]){
 const x=by[name],start=x.oldStart===null?nonceStarts[name]:oldToCompact[x.oldStart];let ext,a,ref;
 for(let j=0;j<8;j++){ext=compact.slice();put(ext,start+j,1-bit(ext,start+j));a=suffixInput(ext);ref=reference39(lib,s,a);if(!ref.ok)break;}
 ck(!ref.ok,"mutated native suffix must reject");cases.push({kind,ext,input:a,ref});
}
// Bounded, independently serialized circuit replay. Every module uses the same compact global inputs.
function replay(path,ni,no,ng,nf,expectedHash,inputs){
 const lanes=inputs.length,mask=(1<<lanes)-1,v=new Uint16Array(ni+2+ng);v[1]=mask;
 for(let i=0;i<ni;i++){let m=0;for(let l=0;l<lanes;l++)m|=bit(inputs[l],i)<<l;v[i+2]=m;}
 const fd=openSync(path,"r"),h=Buffer.alloc(24+4*no),digest=createHash("sha256");let count=0;
 function readExact(z,pos){let at=0;while(at<z.length){const k=readSync(fd,z,at,z.length-at,pos+at);ck(k>0,"short read");at+=k;}}
 try{readExact(h,0);digest.update(h);ck(h.subarray(0,8).toString("ascii")==="PQGCPB01"&&h.readUInt32LE(8)===ni&&h.readUInt32LE(12)===no&&h.readUInt32LE(16)===ng&&h.readUInt32LE(20)===nf,"registered shape");ck(fstatSync(fd).size===h.length+12*ng,"netlist length");const z=Buffer.alloc(12*65536);
  for(let at=0;at<ng;){const m=Math.min(65536,ng-at),q=z.subarray(0,12*m);readExact(q,h.length+12*at);digest.update(q);for(let j=0;j<m;j++){const a=q.readUInt32LE(j*12),b=q.readUInt32LE(j*12+4),t=q.readUInt32LE(j*12+8),w=ni+2+at+j;ck(a<w&&b<w&&t<=1,"serialized topology");v[w]=t?v[a]&v[b]:v[a]^v[b];count+=t;}at+=m;}
 }finally{closeSync(fd);}
 const hash=digest.digest("hex");ck(hash===expectedHash&&count===nf,"netlist digest/count");const out=Array.from({length:no},(_,i)=>h.readUInt32LE(24+4*i));ck(out.every(x=>x<ni+2+ng),"output range");
 const outputs=inputs.map((_,l)=>{const a=new Uint8Array(Math.ceil(no/8));for(let i=0;i<no;i++)put(a,i,(v[out[i]]>>l)&1);return a;});
 return {hash,outputs};
}
const tr=receipt.circuit,t=replay(join(netdir,"inner-transcript.pqgcpb"),tr.inputs,tr.outputs,tr.gates,tr.ands,transcriptHash,cases.map(x=>x.input));
for(let i=0;i<cases.length;i++)ck(equal(t.outputs[i],cases[i].ref.output),"serialized transcript parity");
for(let i=0;i<cases.length;i++){
 const a=new Uint8Array(Math.ceil(b.inputs/8));
 for(let j=0;j<b.inputs;j++)if(oldToCompact[j]>=0)put(a,j,bit(cases[i].ext,oldToCompact[j]));
 for(let j=0;j<s.outputIds.length;j++)put(a,s.outputIds[j],bit(t.outputs[i],j+1));
 cases[i].old=a;
}
ck(equal(cases[0].old,nativeOld),"all reconstructed native V38 bits");
const merkle=[];
for(const l of b.levels){
 const small=cases.map(x=>{const r=referenceLevel38(lib,l,x.old);ck(r.shared===r.independent,"native independent/shared fixture parity");return {input:x.old,accept:r.shared,kind:x.kind};});
 const z=runLevel38(lib,l,Array.from({length:16},(_,i)=>small[i%4]),reg[l.level]);merkle.push(z.actual.slice(0,4));
}
const ar=replay(join(netdir,"v37-connected.pqgcpb"),937668,257,144752989,7264311,"61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328",cases.map(x=>x.old));
const claim=data("claim.bin",32);for(let i=0;i<256;i++)ck(bit(ar.outputs[0],i+1)===bit(claim,i),"actual residual claim parity");
const results=cases.map((x,i)=>{const pow=bit(t.outputs[i],0),arith=bit(ar.outputs[i],0),auth=merkle[0][i]&merkle[1][i]&merkle[2][i],accept=pow&arith&auth;ck(accept===+(i===0),"combined acceptance");return {kind:x.kind,pow,arith,merkle:auth,accept,input_sha256:sha(x.ext),transcript_output_sha256:sha(t.outputs[i]),arithmetic_output_sha256:sha(ar.outputs[i])};});
console.log(JSON.stringify({schema:"pqgc01b-v39-native-connected-replay/v1",nativeOps:105,nativePowChecks:14,nativeTraceByteChecks:traceByteChecks,actualSourceSites:3,actualQueryChecks:queryChecks,actualCapBitChecks:capChecks,sharedNativeInputBits:b.inputs,compactExternalBits:n,derivedBits:s.outputIds.length,transcriptGateChecks:tr.gates,arithmeticGateChecks:144752989,merkleGateChecks:193069463,transcriptNetlistSha256:t.hash,arithmeticNetlistSha256:ar.hash,actualClaimBitChecks:256,cases:results,native_trace_sha256:sha(readFileSync(join(dir,"trace.tsv"))),scope:"Actual native synthetic proof suffix replay and exact modular V38 binding. Incoming CV, rho and earlier verifier acceptance remain external; no whole-circuit garbling."},null,2));
