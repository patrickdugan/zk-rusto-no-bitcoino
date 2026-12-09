import {readFileSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {loadBinding} from "./bind_residual_v33.mjs";
import {binding37} from "./enforced_sum_v37.mjs";
import {binding38,query38,referenceLevel38,runLevel38} from "./merkle_binding_v38.mjs";
import {utilities39} from "./inner_transcript_v39.mjs";
import {IV40} from "./merged_transcript_v40.mjs";
import {schedule41,reference41} from "./full_transcript_v41.mjs";

const [dir,netdir,arithmeticPath,transcriptHash]=process.argv.slice(2);
if(!dir||!netdir||!arithmeticPath||!transcriptHash||process.argv.length!==6)throw Error("usage: replay_native_v41.mjs SYNTHETIC_NATIVE_DIR FULL_TRANSCRIPT_DIR V37_NETLIST EXPECTED_TRANSCRIPT_SHA256");
const ck=(x,m)=>{if(!x)throw Error(m);},sha=x=>createHash("sha256").update(x).digest("hex");
ck(/^[0-9a-f]{64}$/.test(transcriptHash),"transcript digest encoding");
const s=schedule41(),ss=s.suffix,lib=hashShapeLibrary(),{bit,put,cat,equal}=utilities39();
const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8")),res=loadBinding();
const b=binding38(res,binding37(res),read("./cap_endpoints_v25_receipt.json").rows),reg=read("./top_share_v26_receipt.json").rows.filter(x=>x.profile==="slim");
const tr={inputs:165824,outputs:33861,gates:33653671,ands:4954447};
ck(s.inputBytes*8===tr.inputs&&s.outputBits===tr.outputs&&ss.outputBits===28101&&s.offsets.prefixCV===28101&&s.offsets.prefixAux===28357,"registered full transcript geometry");

function boundedAt(base,name,limit,exact=false){
 const fd=openSync(join(base,name),"r");try{const n=fstatSync(fd).size;ck(Number.isSafeInteger(n)&&n>=0&&n<=limit&&(!exact||n===limit),"file size "+name);const a=Buffer.alloc(n);let at=0;while(at<n){const k=readSync(fd,a,at,n-at,at);ck(k>0,"short read "+name);at+=k;}ck(fstatSync(fd).size===n,"file changed "+name);return a;}finally{closeSync(fd);}
}
const bounded=(name,limit)=>boundedAt(dir,name,limit),data=(name,n)=>boundedAt(dir,name,n,true);
function unhex(x,n){ck(Number.isSafeInteger(n)&&n>=0&&typeof x==="string"&&x.length===2*n&&/^[0-9a-f]*$/.test(x),"trace encoding");return Buffer.from(x,"hex");}
function parseTrace(raw,n){ck(raw.length>0&&raw[raw.length-1]===10&&raw.every(x=>x===9||x===10||(x>=32&&x<=126)),"trace framing");const rows=raw.toString("ascii").slice(0,-1).split("\n");ck(rows.length===n&&rows.every(x=>x.length<16384),"trace row bounds");return rows.map(x=>x.split("\t"));}
function exactObject(actual,expected,name){ck(actual&&typeof actual==="object"&&!Array.isArray(actual)&&Object.keys(actual).length===Object.keys(expected).length&&Object.entries(expected).every(([k,v])=>actual[k]===v),name);}

const rawPrefix=bounded("trace41-prefix.tsv",32768),rawTrace=bounded("trace40.tsv",100000);
const prefixShape=JSON.parse(bounded("prefix-shape.json",4096).toString("utf8"));
exactObject(prefixShape,{schema:"pqgc01b-native-prefix-shape/v41",m:22,n_log:8,k_skip:6,boolean_types:1,element_types:0,zeroed_word_cols:0,count:256,cap_hashes:64,registry_digest:s.config.registry_digest_hex,counts_hex:s.config.counts_hex},"registered native prefix geometry");
for(const k of ["m","n_log","k_skip","boolean_types","element_types","zeroed_word_cols","count","cap_hashes"])ck(prefixShape[k]===s.config[k],"registered public configuration "+k);
exactObject(JSON.parse(bounded("merged-shape.json",4096).toString("utf8")),{n_rs:2,n_pd:0,dense_log:15,n_log:8,k_cols:7,rho_rotation:6,scalar_groups:0,ring_switch_bits:3,batch_bits:6,merged_round_bits:2,multipoint_gamma_bits:8,multipoint_round_bits:2,anchor_round_bits:2},"registered native merged geometry");

let trace=parseTrace(rawPrefix,92),pos=0,traceByteChecks=0,statementCapAliasChecks=0;
const input=new Uint8Array(s.inputBytes),by=Object.fromEntries(s.sources.map(x=>[x.name,x])),sourceSeen=new Map();
let sourceEnd=0;for(const x of s.sources){ck(x.offset===sourceEnd&&Number.isSafeInteger(x.bytes)&&x.bytes>0,"source layout");sourceEnd+=x.bytes;ck(x.oldStart===null||(Number.isSafeInteger(x.oldStart)&&x.oldStart>=0&&x.oldStart+x.bytes*8<=b.inputs),"source old input bounds");}ck(sourceEnd===s.inputBytes&&by.cap0.bytes===2048,"source width");
function snapshot(name){const t=trace[pos++];ck(t?.length===4&&t[0]===name,"snapshot "+name);const cv=unhex(t[1],32);ck(t[2].length<128&&t[3].length<=128&&t[2].length%2===0&&t[3].length%32===0,"snapshot bounds");return {cv,buf:unhex(t[2],t[2].length/2),run:unhex(t[3],t[3].length/2)};}
function marker(name,label){const t=trace[pos++];ck(t?.[0]===name&&t.length===(label?2:1)&&(!label||t[1]===label),"marker "+name);}
function installSource(name,bytes){
 const x=by[name],seen=sourceSeen.get(name)||0;ck(x&&bytes.length===x.bytes,"native source width "+name);
 if(seen){ck(name==="cap0"&&seen===1&&equal(input.subarray(x.offset,x.offset+x.bytes),bytes),"native source alias "+name);statementCapAliasChecks+=bytes.length;}
 else input.set(bytes,x.offset);
 sourceSeen.set(name,seen+1);
}
function ops(list){return list.map(o=>{
 const t=trace[pos++];ck(t?.[0]===o.op,"op order "+o.name+" at "+pos);
 if(o.op==="domain"||o.op==="label"){ck(t.length===2&&t[1]===o.name,"domain/label");return {op:o.op,name:o.name};}
 if(o.op==="sample"){ck(t.length===3&&t[1]===String(o.n),"sample arity");return {op:o.op,n:o.n,bytes:unhex(t[2],16*o.n)};}
 if(o.op==="pow"){ck(t.length===5&&t[1]===String(o.bits)&&t[2]===String(o.n),"pow geometry");const nonce=unhex(t[3],8);installSource(o.nonce,nonce);return {op:o.op,n:o.n,bits:o.bits,nonce,bytes:unhex(t[4],16*o.n)};}
 ck(t.length===2,"observation arity");const bytes=unhex(t[1],o.constant!==undefined?o.constant.length/2:o.derived?16:by[o.name].bytes);
 if(o.constant!==undefined)ck(equal(bytes,Buffer.from(o.constant,"hex")),"public statement bytes "+o.name);else if(!o.derived)installSource(o.name,bytes);
 return {op:o.op,bytes};
});}
const prefixStart=snapshot("start");ck(equal(prefixStart.cv,IV40)&&!prefixStart.buf.length&&!prefixStart.run.length,"constant IV prefix start");
const prefixEvents=ops(s.ops),prefixEnd=snapshot("end");ck(pos===trace.length&&!prefixEnd.buf.length&&!prefixEnd.run.length,"complete prefix boundary");
trace=parseTrace(rawTrace,574);pos=0;
const start=snapshot("start");ck(!start.buf.length&&!start.run.length,"merged start boundary");
const prefixBefore=ops(ss.prefix.slice(0,-2));marker("fork","flock-par-assist-v1");const seeds=ops(ss.prefix.slice(-2)),childInit=snapshot("child_init"),childEvents=ops(ss.child.slice(0,-2)),handoff=snapshot("parent_resume"),suffixEvents=ops(ss.suffix.ops);
marker("join");const closes=ops(ss.child.slice(-2)),parentJoin=snapshot("parent_join"),joinEvents=ops([{op:"scalar",derived:true,name:"child_close_0"},{op:"scalar",derived:true,name:"child_close_1"}]),end=snapshot("end");
ck(pos===trace.length&&sourceSeen.size===s.sources.length&&s.sources.every(x=>sourceSeen.get(x.name)===(x.name==="cap0"?2:1))&&statementCapAliasChecks===2048,"full native event/source coverage");

const nativeRef=reference41(lib,s,input),mergedRef=nativeRef.suffix;
ck(nativeRef.ok&&nativeRef.predicates.length===109&&nativeRef.prefix.predicates.length===29&&mergedRef.predicates.length===80,"actual native transcript PoW");
function checkEvents(a,e){ck(a.length===e.length,"event arity");for(let i=0;i<a.length;i++){const x=a[i],y=e[i];ck(x.op===y.op,"event type");if(x.op==="domain"||x.op==="label")ck(x.name===y.name,"event domain/label");else{ck(equal(x.bytes,y.bytes),"native event bytes "+i);traceByteChecks+=x.bytes.length;if(x.op==="pow"){ck(x.bits===y.bits&&x.n===y.n&&equal(x.nonce,y.nonce),"native nonce/challenge");traceByteChecks+=8;}if(x.op==="sample")ck(x.n===y.n,"native sample width");}}}
function checkState(a,e,name){for(const k of ["cv","buf","run"]){ck(equal(a[k],e[k]),"native "+name+" "+k);traceByteChecks+=a[k].length;}}
checkEvents(prefixEvents,nativeRef.prefix.events);checkEvents(prefixBefore.concat(seeds),mergedRef.prefixEvents);checkEvents(childEvents,mergedRef.childEvents);checkEvents(suffixEvents,mergedRef.suffix.events);checkEvents(closes,mergedRef.closeEvents);checkEvents(joinEvents,mergedRef.closeEvents.map(x=>({op:"scalar",bytes:x.bytes})));
checkState(prefixStart,nativeRef.prefix.start,"constant start");checkState(prefixEnd,nativeRef.prefix.end,"prefix end");checkState(start,prefixEnd,"prefix to merged tuple");checkState(start,mergedRef.start,"merged start");checkState(childInit,mergedRef.childInit,"child init");checkState(handoff,mergedRef.handoff,"handoff");checkState(parentJoin,{cv:mergedRef.suffix.cv,buf:new Uint8Array(0),run:new Uint8Array(0)},"parent join");checkState(end,mergedRef.end,"joined pending state");
ck(equal(mergedRef.rho,data("rho.bin",240)),"actual rho from all 15 derived coordinates");
const prefixWords=prefixEvents.filter(x=>x.op==="pow"||x.op==="sample").reduce((n,x)=>n+x.n,0);ck(prefixWords===43,"prefix sampled words");

const shapeKey=x=>{ck(x&&/^[0-9a-f]{16}$/.test(x.counter)&&Number.isInteger(x.len)&&x.len>=0&&x.len<=64&&(x.flags===64||x.flags===128),"hash shape bounds");return [x.counter,x.len,x.flags].join(":");};
function histogram(rows,native=false){const out=new Map();for(const row of rows){const x=native?row:row.shape,k=shapeKey(x),count=native?row.count:1;ck(Number.isSafeInteger(count)&&count>0&&count<=518,"hash count bounds");if(native)ck(Object.keys(row).length===4&&!out.has(k),"unique native hash shape");out.set(k,(out.get(k)||0)+count);}return out;}
function sameHistogram(a,e,name){ck(a.size===e.size&&[...a].every(([k,v])=>e.get(k)===v),name);}
const capturedHashRows=JSON.parse(bounded("prefix-hash-shapes.json",8192).toString("utf8"));ck(Array.isArray(capturedHashRows)&&capturedHashRows.length===8,"prefix native histogram bounds");
const capturedHist=histogram(capturedHashRows,true),prefixHist=histogram(nativeRef.prefix.rows),suffixRows=[...mergedRef.rows,...mergedRef.suffix.rows],fullRows=[...nativeRef.prefix.rows,...suffixRows],fullHist=histogram(fullRows);
ck(nativeRef.prefix.rows.length===117&&suffixRows.length===401&&fullRows.length===518,"full hash row coverage");sameHistogram(capturedHist,prefixHist,"independent native prefix histogram parity");
const archived=read("./native_v23_hash_receipt.json").rows.filter(x=>x.profile==="slim"&&x.transcript==="chain"&&x.blocks===256);ck(archived.length===3,"archived native fixture count");
for(const row of archived){ck(row.fs_chain_compressions===518&&row.pow_calls===109,"archived full transcript counts");sameHistogram(fullHist,histogram(row.chain_shapes,true),"complete archived hash histogram parity");}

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
const newStarts={};for(const x of s.sources)if(x.oldStart===null){newStarts[x.name]=n;n+=x.bytes*8;}
ck(n===s.compactExternalBits&&n===1344448,"compact count");const compact=new Uint8Array(Math.ceil(n/8));
for(let i=0;i<b.inputs;i++)if(oldToCompact[i]>=0)put(compact,oldToCompact[i],bit(nativeOld,i));
for(const x of s.sources)if(x.oldStart===null)for(let j=0;j<x.bytes*8;j++)put(compact,newStarts[x.name]+j,bit(input,x.offset*8+j));
function transcriptInput(ext){ck(ext.length===compact.length,"compact input width");const a=new Uint8Array(s.inputBytes);for(const x of s.sources)for(let j=0;j<x.bytes*8;j++){const at=x.oldStart===null?newStarts[x.name]+j:oldToCompact[x.oldStart+j];ck(at>=0&&at<n,"compact source map");put(a,x.offset*8+j,bit(ext,at));}return a;}
ck(equal(transcriptInput(compact),input),"source alias parity");
const mutations=[["prefix_nonce","nonce_zc_initial"],["statement_cap","cap0"],["zerocheck_final_a","zc_final_a"]];
const cases=[{kind:"honest",ext:compact,input,ref:nativeRef,mutation:null}];
for(const [kind,name] of mutations){
 const x=by[name],start=x.oldStart===null?newStarts[name]:oldToCompact[x.oldStart];let ext,a,ref,changedBit;
 for(let j=0;j<8;j++){ext=compact.slice();put(ext,start+j,1-bit(ext,start+j));a=transcriptInput(ext);ref=reference41(lib,s,a);changedBit=j;if(!ref.ok)break;}
 ck(!ref.ok,"one-bit native source rejection");ck(!equal(ref.prefix.cv,nativeRef.prefix.cv)&&equal(ref.suffix.start.cv,ref.prefix.cv),"derived prefix boundary mutation");
 cases.push({kind,ext,input:a,ref,mutation:{source:name,bit:changedBit,search_trials:changedBit+1}});
}

const fixtureDocument=JSON.parse(boundedAt(netdir,"full-transcript-fixtures.json",262144).toString("utf8"));
ck(fixtureDocument.schema==="pqgc01b-full-transcript-fixtures/v41"&&fixtureDocument.mode==="full-transcript"&&Array.isArray(fixtureDocument.rows)&&fixtureDocument.rows.length===4,"fixture schema/size");
const kinds=["honest",...mutations.map(x=>x[0])],fixtures=fixtureDocument.rows.map((x,i)=>{
 ck(x.trial===i&&x.kind===kinds[i]&&x.accept===+(i===0),"fixture identity");const input=unhex(x.input_hex,s.inputBytes),output=unhex(x.output_hex,Math.ceil(s.outputBits/8));
 ck(sha(input)===x.input_sha256&&sha(output)===x.expected_output_sha256,"fixture digest");for(let j=s.outputBits;j<output.length*8;j++)ck(bit(output,j)===0,"fixture output padding");
 const ref=reference41(lib,s,input);ck(+ref.ok===x.accept&&equal(ref.output,output),"fixture reference parity");return {kind:x.kind,input,output};
});
for(let i=1;i<fixtures.length;i++){const at=by[mutations[i-1][1]].offset;let changed=0;for(let j=0;j<fixtures[i].input.length;j++){const d=fixtures[i].input[j]^fixtures[0].input[j];for(let k=0;k<8;k++)changed+=d>>k&1;if(d)ck(j===at,"fixture mutation source");}ck(changed===1,"fixture single-bit mutation");}

// Bounded physical replay of the full transcript and the existing V37 circuit.
function replay(path,ni,no,ng,nf,expectedHash,inputs){
 const lanes=inputs.length;ck(lanes>0&&lanes<=16&&inputs.every(x=>x.length===Math.ceil(ni/8)),"replay lanes/width");const mask=(1<<lanes)-1,v=new Uint16Array(ni+2+ng);v[1]=mask;
 for(let i=0;i<ni;i++){let m=0;for(let l=0;l<lanes;l++)m|=bit(inputs[l],i)<<l;v[i+2]=m;}
 const fd=openSync(path,"r"),h=Buffer.alloc(24+4*no),digest=createHash("sha256");let count=0;
 function exact(z,pos){let at=0;while(at<z.length){const k=readSync(fd,z,at,z.length-at,pos+at);ck(k>0,"short netlist read");at+=k;}}
 try{exact(h,0);digest.update(h);ck(h.subarray(0,8).toString("ascii")==="PQGCPB01"&&h.readUInt32LE(8)===ni&&h.readUInt32LE(12)===no&&h.readUInt32LE(16)===ng&&h.readUInt32LE(20)===nf,"registered circuit shape");ck(fstatSync(fd).size===h.length+12*ng,"netlist length");const z=Buffer.alloc(12*65536);
  for(let at=0;at<ng;){const m=Math.min(65536,ng-at),q=z.subarray(0,12*m);exact(q,h.length+12*at);digest.update(q);for(let j=0;j<m;j++){const a=q.readUInt32LE(j*12),b=q.readUInt32LE(j*12+4),t=q.readUInt32LE(j*12+8),w=ni+2+at+j;ck(a<w&&b<w&&t<=1,"serialized topology");v[w]=t?v[a]&v[b]:v[a]^v[b];count+=t;}at+=m;}
  ck(fstatSync(fd).size===h.length+12*ng,"netlist changed");
 }finally{closeSync(fd);}
 const hash=digest.digest("hex");ck(hash===expectedHash&&count===nf,"netlist digest/count");const out=Array.from({length:no},(_,i)=>h.readUInt32LE(24+4*i));ck(out.every(x=>x<ni+2+ng),"output range");
 return {hash,outputs:inputs.map((_,l)=>{const a=new Uint8Array(Math.ceil(no/8));for(let i=0;i<no;i++)put(a,i,(v[out[i]]>>l)&1);return a;})};
}
const t=replay(join(netdir,"full-transcript.pqgcpb"),tr.inputs,tr.outputs,tr.gates,tr.ands,transcriptHash,[...cases.map(x=>x.input),...fixtures.map(x=>x.input)]);
for(let i=0;i<cases.length;i++)ck(equal(t.outputs[i],cases[i].ref.output),"serialized native full transcript parity");
for(let i=0;i<fixtures.length;i++)ck(equal(t.outputs[cases.length+i],fixtures[i].output),"serialized saved fixture parity");
for(let i=0;i<cases.length;i++){
 const a=new Uint8Array(Math.ceil(b.inputs/8));for(let j=0;j<b.inputs;j++)if(oldToCompact[j]>=0)put(a,j,bit(cases[i].ext,oldToCompact[j]));
 for(let j=0;j<s.outputIds.length;j++)put(a,s.outputIds[j],bit(t.outputs[i],j+1));cases[i].old=a;
 for(let j=0;j<256;j++)ck(bit(t.outputs[i],s.offsets.prefixCV+j)===bit(cases[i].ref.prefix.cv,j),"physical prefix CV");
 let at=s.offsets.prefixAux;for(const x of s.aux){const bytes=cases[i].ref.prefix.sampled.get(x.name);for(let j=0;j<bytes.length*8;j++)ck(bit(t.outputs[i],at++)===bit(bytes,j),"physical prefix challenge");}ck(at===s.outputBits,"physical prefix auxiliary coverage");
}
ck(equal(cases[0].old,nativeOld),"all native V38 bits from physical V41 output");
const merkle=[];for(const l of b.levels){const small=cases.map(x=>{const r=referenceLevel38(lib,l,x.old);ck(r.shared===r.independent,"independent/shared native Merkle");return {input:x.old,accept:r.shared,kind:x.kind};});const z=runLevel38(lib,l,Array.from({length:16},(_,i)=>small[i%4]),reg[l.level]);merkle.push(z.actual.slice(0,4));}
const ar=replay(arithmeticPath,937668,257,144752989,7264311,"61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328",cases.map(x=>x.old.subarray(0,Math.ceil(937668/8))));
const claim=data("claim.bin",32);for(let i=0;i<256;i++)ck(bit(ar.outputs[0],i+1)===bit(claim,i),"actual residual claim parity");
const results=cases.map((x,i)=>{const pow=bit(t.outputs[i],0),arith=bit(ar.outputs[i],0),auth=merkle[0][i]&merkle[1][i]&merkle[2][i],accept=pow&arith&auth;ck(accept===+(i===0),"combined acceptance");return {kind:x.kind,pow,arith,merkle:auth,accept,mutation:x.mutation,input_sha256:sha(x.ext),transcript_input_sha256:sha(x.input),transcript_output_sha256:sha(t.outputs[i]),arithmetic_output_sha256:sha(ar.outputs[i])};});
console.log(JSON.stringify({schema:"pqgc01b-native-connected-replay/v41",nativeTraceRows:666,nativeOps:657,nativePowChecks:109,nativeStateSnapshots:7,prefixTraceRows:92,prefixOps:90,prefixPowChecks:29,prefixHashRows:117,suffixHashRows:401,fullHashRows:518,prefixSampledWords:prefixWords,independentPrefixHistogramParity:true,archivedHashHistogramParity:true,archivedNativeProfilesChecked:archived.length,nativeTraceByteChecks:traceByteChecks,actualSourceSites:3,actualQueryChecks:queryChecks,actualCapBitChecks:capChecks,statementCapAliasByteChecks:statementCapAliasChecks,nativeSourceCount:s.sources.length,sharedNativeInputBits:b.inputs,compactExternalBits:n,externalIncomingCvBits:0,transcriptInputBits:tr.inputs,transcriptOutputBits:tr.outputs,derivedBits:s.outputIds.length,derivedPrefixCvBits:256,derivedPrefixChallengeBits:5504,derivedRhoBits:1920,derivedHandoffBits:256,pendingJoinBits:256,transcriptGateChecks:tr.gates,arithmeticGateChecks:144752989,merkleGateChecks:193069463,transcriptNetlistSha256:t.hash,arithmeticNetlistSha256:ar.hash,actualClaimBitChecks:256,nativePhysicalOutputBitChecks:cases.length*s.outputBits,savedFixtureOutputBitChecks:fixtures.length*s.outputBits,savedFixtureKinds:fixtures.map(x=>x.kind),cases:results,prefix_trace_sha256:sha(rawPrefix),merged_trace_sha256:sha(rawTrace),native_trace_sha256:sha(cat(rawPrefix,rawTrace)),scope:"Fixed 256-block Slim/chain Mixed transcript from the constant IV, all 109 PoW predicates, exact statement cap alias and connected V38/V37 replay. Ring-switch, merged/assist endpoints and earlier PIOP arithmetic acceptance remain external."},null,2));
