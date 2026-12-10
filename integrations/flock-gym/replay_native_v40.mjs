import {readFileSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {loadBinding} from "./bind_residual_v33.mjs";
import {binding37} from "./enforced_sum_v37.mjs";
import {binding38,query38,referenceLevel38,runLevel38} from "./merkle_binding_v38.mjs";
import {utilities39} from "./inner_transcript_v39.mjs";
import {schedule40,reference40} from "./merged_transcript_v40.mjs";
const [dir,netdir,transcriptHash]=process.argv.slice(2);
if(!dir||!netdir||!transcriptHash)throw Error("usage: replay_native_v40.mjs SYNTHETIC_NATIVE_DIR NETLIST_DIR EXPECTED_TRANSCRIPT_SHA256");
const s=schedule40(),lib=hashShapeLibrary(),{bit,put,cat,equal}=utilities39(),read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8")),res=loadBinding(),b=binding38(res,binding37(res),read("./cap_endpoints_v25_receipt.json").rows),reg=read("./top_share_v26_receipt.json").rows.filter(x=>x.profile==="slim"),receipt=read("./merged_transcript_v40_receipt.json");
const ck=(x,m)=>{if(!x)throw Error(m);},sha=x=>createHash("sha256").update(x).digest("hex");
function bounded(name,limit,exact=false){
 const fd=openSync(join(dir,name),"r");try{const n=fstatSync(fd).size;ck(Number.isSafeInteger(n)&&n>=0&&n<=limit&&(!exact||n===limit),"native file size "+name);const a=Buffer.alloc(n);let at=0;while(at<n){const k=readSync(fd,a,at,n-at,at);ck(k>0,"short native read");at+=k;}ck(fstatSync(fd).size===n,"native file changed");return a;}finally{closeSync(fd);}
}
function data(name,n){return bounded(name,n,true);}
function unhex(x,n){ck(typeof x==="string"&&x.length===2*n&&/^[0-9a-f]*$/.test(x),"trace encoding");return Buffer.from(x,"hex");}
const rawTrace=bounded("trace40.tsv",100000);
const trace=rawTrace.toString("utf8").replace(/\n$/,"").split("\n").map(x=>x.split("\t"));ck(trace.length===574,"trace size");
const shape=JSON.parse(bounded("merged-shape.json",4096).toString("utf8"));
const expectedShape={n_rs:2,n_pd:0,dense_log:15,n_log:8,k_cols:7,rho_rotation:6,scalar_groups:0,ring_switch_bits:3,batch_bits:6,merged_round_bits:2,multipoint_gamma_bits:8,multipoint_round_bits:2,anchor_round_bits:2};
ck(Object.keys(shape).length===Object.keys(expectedShape).length&&Object.entries(expectedShape).every(([k,v])=>shape[k]===v),"registered native geometry");
let pos=0,traceByteChecks=0;const input=new Uint8Array(s.inputBytes),by=Object.fromEntries(s.sources.map(x=>[x.name,x])),sourceSeen=new Set();
function snapshot(name){const t=trace[pos++];ck(t?.length===4&&t[0]===name,"snapshot "+name);const cv=unhex(t[1],32);ck(t[2].length<=128&&t[3].length<=128&&t[2].length%2===0&&t[3].length%32===0,"snapshot bounds");return {cv,buf:unhex(t[2],t[2].length/2),run:unhex(t[3],t[3].length/2)};}
function marker(name,label){const t=trace[pos++];ck(t?.[0]===name&&t.length===(label?2:1)&&(!label||t[1]===label),"marker "+name);}
function installSource(name,bytes){const x=by[name];ck(x&&bytes.length===x.bytes&&!sourceSeen.has(name),"native source coverage "+name);sourceSeen.add(name);input.set(bytes,x.offset);}
function ops(list){return list.map(o=>{
 const t=trace[pos++];ck(t?.[0]===o.op,"op order "+o.name+" at "+pos);
 if(o.op==="label"){ck(t.length===2&&t[1]===o.name,"label");return {op:o.op,name:o.name};}
 if(o.op==="sample"){ck(t.length===3&&t[1]===String(o.n),"sample arity");return {op:o.op,n:o.n,bytes:unhex(t[2],16*o.n)};}
 if(o.op==="pow"){ck(t.length===5&&t[1]===String(o.bits)&&t[2]===String(o.n),"pow geometry");const nonce=unhex(t[3],8);installSource(o.nonce,nonce);return {op:o.op,n:o.n,bits:o.bits,nonce,bytes:unhex(t[4],16*o.n)};}
 ck(t.length===2,"observation arity");const bytes=unhex(t[1],o.derived?16:by[o.name].bytes);if(!o.derived)installSource(o.name,bytes);return {op:o.op,bytes};
});}
const start=snapshot("start");ck(!start.buf.length&&!start.run.length,"start boundary");input.set(start.cv);
const prefixBefore=ops(s.prefix.slice(0,-2));marker("fork","flock-par-assist-v1");const seeds=ops(s.prefix.slice(-2)),childInit=snapshot("child_init"),childEvents=ops(s.child.slice(0,-2)),handoff=snapshot("parent_resume"),suffixEvents=ops(s.suffix.ops);
marker("join");const closes=ops(s.child.slice(-2)),parentJoin=snapshot("parent_join"),joinEvents=ops([{op:"scalar",derived:true,name:"child_close_0"},{op:"scalar",derived:true,name:"child_close_1"}]),end=snapshot("end");
ck(pos===trace.length&&sourceSeen.size===s.sources.length,"full native event/source coverage");
const nativeRef=reference40(lib,s,input);ck(nativeRef.ok&&nativeRef.predicates.length===80,"actual native transcript PoW");
function checkEvents(a,e){ck(a.length===e.length,"event arity");for(let i=0;i<a.length;i++){const x=a[i],y=e[i];ck(x.op===y.op,"event type");if(x.op==="label")ck(x.name===y.name,"event label");else{ck(equal(x.bytes,y.bytes),"native event bytes "+i);traceByteChecks+=x.bytes.length;if(x.op==="pow"){ck(x.bits===y.bits&&x.n===y.n&&equal(x.nonce,y.nonce),"native nonce/challenge");traceByteChecks+=8;}if(x.op==="sample")ck(x.n===y.n,"native sample width");}}}
checkEvents(prefixBefore.concat(seeds),nativeRef.prefixEvents);checkEvents(childEvents,nativeRef.childEvents);checkEvents(suffixEvents,nativeRef.suffix.events);checkEvents(closes,nativeRef.closeEvents);checkEvents(joinEvents,nativeRef.closeEvents.map(x=>({op:"scalar",bytes:x.bytes})));
function checkState(a,e,name){for(const k of ["cv","buf","run"]){ck(equal(a[k],e[k]),"native "+name+" "+k);traceByteChecks+=a[k].length;}}
checkState(start,nativeRef.start,"start");checkState(childInit,nativeRef.childInit,"child init");checkState(handoff,nativeRef.handoff,"handoff");checkState(parentJoin,{cv:nativeRef.suffix.cv,buf:new Uint8Array(0),run:new Uint8Array(0)},"parent join");checkState(end,nativeRef.end,"joined pending state");
ck(equal(nativeRef.rho,data("rho.bin",240)),"actual rho from all 15 derived coordinates");
const nativeOld=new Uint8Array(Math.ceil(b.inputs/8)),coverage=new Uint8Array(b.inputs);
function install(at,raw,n=raw.length*8){for(let i=0;i<n;i++){ck(at+i<coverage.length&&!coverage[at+i],"overlapping native input");put(nativeOld,at+i,bit(raw,i));coverage[at+i]=1;}}
for(const x of s.sources)if(x.oldStart!==null)install(x.oldStart,input.subarray(x.offset,x.offset+x.bytes));
for(let i=0;i<s.outputIds.length;i++){const id=s.outputIds[i];ck(!coverage[id],"derived overlap");put(nativeOld,id,bit(nativeRef.output,1+i));coverage[id]=1;}
let queryChecks=0,capChecks=0;
for(const l of b.levels){
 const q=l.q,k=l.K,p=l.p,w=l.leafBytes,raw=data("open-"+l.level+".bin",2*q+32*k+32*q*p+q*w);
 const cap=raw.subarray(2*q,2*q+32*k),paths=raw.subarray(2*q+32*k,2*q+32*k+32*q*p),rows=raw.subarray(2*q+32*k+32*q*p);
 for(let i=0;i<cap.length*8;i++){ck(bit(nativeOld,l.capStart+i)===bit(cap,i),"same observed cap");capChecks++;}
 for(const z of l.slots){ck(query38(l,z,nativeOld)===raw.readUInt16LE(2*z.i),"same actual query");queryChecks++;install(z.rowStart,rows.subarray(z.i*w,(z.i+1)*w));install(z.pathStart,paths.subarray(z.i*p*32,(z.i+1)*p*32));}
}
ck(coverage.every(x=>x===1)&&queryChecks===220&&capChecks===32768,"native V38 coverage");
const oldToCompact=new Int32Array(b.inputs);oldToCompact.fill(-1);const derived=new Set(s.outputIds);let n=0;
for(let i=0;i<b.inputs;i++)if(!derived.has(i))oldToCompact[i]=n++;
const cvStart=n;n+=256;const newStarts={};for(const x of s.sources)if(x.oldStart===null){newStarts[x.name]=n;n+=x.bytes*8;}
ck(n===s.compactExternalBits&&n===1311872,"compact count");const compact=new Uint8Array(Math.ceil(n/8));
for(let i=0;i<b.inputs;i++)if(oldToCompact[i]>=0)put(compact,oldToCompact[i],bit(nativeOld,i));
for(let i=0;i<256;i++)put(compact,cvStart+i,bit(input,i));
for(const x of s.sources)if(x.oldStart===null)for(let j=0;j<x.bytes*8;j++)put(compact,newStarts[x.name]+j,bit(input,x.offset*8+j));
function transcriptInput(ext){const a=new Uint8Array(s.inputBytes);for(let i=0;i<256;i++)put(a,i,bit(ext,cvStart+i));for(const x of s.sources)for(let j=0;j<x.bytes*8;j++)put(a,x.offset*8+j,bit(ext,x.oldStart===null?newStarts[x.name]+j:oldToCompact[x.oldStart+j]));return a;}
ck(equal(transcriptInput(compact),input),"source alias parity");
const cases=[{kind:"honest",ext:compact,input,ref:nativeRef}];
for(const [kind,name] of [["merged_nonce","nonce_merged_r_0"],["assist_message","dual_0"],["inner_cap","cap1"]]){
 const x=by[name],start=x.oldStart===null?newStarts[name]:oldToCompact[x.oldStart];let ext,a,ref;
 for(let j=0;j<8;j++){ext=compact.slice();put(ext,start+j,1-bit(ext,start+j));a=transcriptInput(ext);ref=reference40(lib,s,a);if(!ref.ok)break;}
 ck(!ref.ok,"one-bit native source rejection");cases.push({kind,ext,input:a,ref});
}
// Independent replay of bounded serialized circuits; all modules share compact inputs.
function replay(path,ni,no,ng,nf,expectedHash,inputs){
 const lanes=inputs.length;ck(lanes>0&&lanes<=16,"replay lanes");const mask=(1<<lanes)-1,v=new Uint16Array(ni+2+ng);v[1]=mask;
 for(let i=0;i<ni;i++){let m=0;for(let l=0;l<lanes;l++)m|=bit(inputs[l],i)<<l;v[i+2]=m;}
 const fd=openSync(path,"r"),h=Buffer.alloc(24+4*no),digest=createHash("sha256");let count=0;
 function readExact(z,pos){let at=0;while(at<z.length){const k=readSync(fd,z,at,z.length-at,pos+at);ck(k>0,"short read");at+=k;}}
 try{readExact(h,0);digest.update(h);ck(h.subarray(0,8).toString("ascii")==="PQGCPB01"&&h.readUInt32LE(8)===ni&&h.readUInt32LE(12)===no&&h.readUInt32LE(16)===ng&&h.readUInt32LE(20)===nf,"registered shape");ck(fstatSync(fd).size===h.length+12*ng,"netlist length");const z=Buffer.alloc(12*65536);
  for(let at=0;at<ng;){const m=Math.min(65536,ng-at),q=z.subarray(0,12*m);readExact(q,h.length+12*at);digest.update(q);for(let j=0;j<m;j++){const a=q.readUInt32LE(j*12),b=q.readUInt32LE(j*12+4),t=q.readUInt32LE(j*12+8),w=ni+2+at+j;ck(a<w&&b<w&&t<=1,"serialized topology");v[w]=t?v[a]&v[b]:v[a]^v[b];count+=t;}at+=m;}
 }finally{closeSync(fd);}
 const hash=digest.digest("hex");ck(hash===expectedHash&&count===nf,"netlist digest/count");const out=Array.from({length:no},(_,i)=>h.readUInt32LE(24+4*i));ck(out.every(x=>x<ni+2+ng),"output range");
 return {hash,outputs:inputs.map((_,l)=>{const a=new Uint8Array(Math.ceil(no/8));for(let i=0;i<no;i++)put(a,i,(v[out[i]]>>l)&1);return a;})};
}
const tr=receipt.circuit,t=replay(join(netdir,"merged-transcript.pqgcpb"),tr.inputs,tr.outputs,tr.gates,tr.ands,transcriptHash,cases.map(x=>x.input));
for(let i=0;i<cases.length;i++)ck(equal(t.outputs[i],cases[i].ref.output),"serialized transcript parity");
for(let i=0;i<cases.length;i++){
 const a=new Uint8Array(Math.ceil(b.inputs/8));for(let j=0;j<b.inputs;j++)if(oldToCompact[j]>=0)put(a,j,bit(cases[i].ext,oldToCompact[j]));
 for(let j=0;j<s.outputIds.length;j++)put(a,s.outputIds[j],bit(t.outputs[i],j+1));cases[i].old=a;
}
ck(equal(cases[0].old,nativeOld),"all native V38 bits from physical V40 output");
ck(equal(cases[2].old,nativeOld)&&equal(cases[2].ref.handoff.cv,nativeRef.handoff.cv)&&!equal(cases[2].ref.end.run,nativeRef.end.run),"child mutation isolates sibling and changes pending join");
const merkle=[];for(const l of b.levels){const small=cases.map(x=>{const r=referenceLevel38(lib,l,x.old);ck(r.shared===r.independent,"independent/shared native Merkle");return {input:x.old,accept:r.shared,kind:x.kind};});const z=runLevel38(lib,l,Array.from({length:16},(_,i)=>small[i%4]),reg[l.level]);merkle.push(z.actual.slice(0,4));}
const ar=replay(join(netdir,"v37-connected.pqgcpb"),937668,257,144752989,7264311,"61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328",cases.map(x=>x.old));
const claim=data("claim.bin",32);for(let i=0;i<256;i++)ck(bit(ar.outputs[0],i+1)===bit(claim,i),"actual residual claim parity");
const results=cases.map((x,i)=>{const pow=bit(t.outputs[i],0),arith=bit(ar.outputs[i],0),auth=merkle[0][i]&merkle[1][i]&merkle[2][i],accept=pow&arith&auth;ck(accept===+(i===0),"combined acceptance");if(i===2)ck(arith===1&&auth===1,"assist sibling arithmetic/Merkle unchanged");return {kind:x.kind,pow,arith,merkle:auth,accept,input_sha256:sha(x.ext),transcript_output_sha256:sha(t.outputs[i]),arithmetic_output_sha256:sha(ar.outputs[i])};});
console.log(JSON.stringify({schema:"pqgc01b-v40-native-connected-replay/v1",nativeTraceRows:574,nativeOps:567,nativePowChecks:80,nativeStateSnapshots:5,nativeTraceByteChecks:traceByteChecks,actualSourceSites:3,actualQueryChecks:queryChecks,actualCapBitChecks:capChecks,sharedNativeInputBits:b.inputs,compactExternalBits:n,derivedBits:s.outputIds.length,derivedRhoBits:1920,derivedHandoffBits:256,pendingJoinBits:256,transcriptGateChecks:tr.gates,arithmeticGateChecks:144752989,merkleGateChecks:193069463,transcriptNetlistSha256:t.hash,arithmeticNetlistSha256:ar.hash,actualClaimBitChecks:256,assistSiblingIsolation:true,cases:results,native_trace_sha256:sha(rawTrace),scope:"Merged/assist/inner transcript, all PoW predicates and exact modular V38 binding. Earlier incoming CV and arithmetic acceptance of ring-switch, merged/assist endpoints and PIOPs remain external; no whole-verifier garbling."},null,2));
