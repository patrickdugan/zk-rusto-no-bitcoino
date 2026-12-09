import {readFileSync,writeFileSync,mkdirSync,openSync,readSync,writeSync,closeSync,fstatSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {load39,reference39,utilities39} from "./inner_transcript_v39.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);};
export const V39_HASH="b68efbf64f833e25f1eda758c77999f5fa5f4847842e5ce81d34e6d7dbedeb89";
export const IV40=Uint8Array.from([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19].flatMap(v=>[v&255,v>>>8&255,v>>>16&255,v>>>24]));

export function schedule40(){
 const suffix=load39(),sources=[],prefix=[],child=[];let at=32;
 function source(name,bytes,oldStart=null){const x={name,bytes,oldStart,offset:at};at+=bytes;sources.push(x);return name;}
 const label=(ops,name)=>ops.push({op:"label",name});
 const observe=(ops,op,name,n)=>ops.push({op,name:source(name,n)});
 function sample(ops,name,n,bits=null){const nonce=bits===null?null:source("nonce_"+name,8);ops.push({op:bits===null?"sample":"pow",name,n,bits,nonce});}
 label(prefix,"flock-merged-open-v1");
 for(let i=0;i<2;i++){label(prefix,"flock-ring-switch-v0");observe(prefix,"slice","ring_values_"+i,2048);sample(prefix,"ring_r_"+i,7,3);}
 sample(prefix,"merged_gamma",2,6);
 for(let i=0;i<15;i++){observe(prefix,"scalar","merged_one_"+i,16);observe(prefix,"scalar","merged_inf_"+i,16);sample(prefix,"merged_r_"+i,1,2);}
 sample(prefix,"fork_seed_0",1);sample(prefix,"fork_seed_1",1);
 const prefixBytes=at;
 for(let i=0;i<2;i++)child.push({op:"scalar",name:"fork_seed_"+i,derived:true});
 label(child,"flock-multipoint-twisted-v1");
 for(let i=0;i<256;i++)observe(child,"scalar","dual_"+i,16);
 sample(child,"assist_gamma",1,8);
 for(let i=0;i<15;i++){observe(child,"scalar","assist_one_"+i,16);observe(child,"scalar","assist_inf_"+i,16);sample(child,"assist_r_"+i,1,2);}
 label(child,"flock-frobenius-assist-v0");observe(child,"scalar","anchor_v",16);
 for(let i=0;i<32;i++){observe(child,"scalar","anchor_one_"+i,16);observe(child,"scalar","anchor_inf_"+i,16);sample(child,"anchor_r_"+i,1,2);}
 sample(child,"child_close_0",1);sample(child,"child_close_1",1);
 const childBytes=at-prefixBytes;
 for(const x of suffix.sources)source(x.name,x.bytes,x.oldStart);
 const outputIds=Array.from({length:1920},(_,i)=>i).concat(suffix.outputIds);
 const aux=[...prefix,...child].filter(x=>x.op==="sample"||x.op==="pow").map(x=>({name:x.name,n:x.n}));
 const auxBits=aux.reduce((n,x)=>n+128*x.n,0),offsets={derived:1,handoff:1+outputIds.length};
 offsets.endCV=offsets.handoff+256;offsets.target=offsets.endCV+256;offsets.pendingRun=offsets.target+128;offsets.aux=offsets.pendingRun+256;
 const outputBits=offsets.aux+auxBits,powCount=[...prefix,...child,...suffix.ops].filter(x=>x.op==="pow").length;
 const newBytes=sources.filter(x=>x.oldStart===null).reduce((n,x)=>n+x.bytes,32);
 ck(prefix.length===55&&prefixBytes===4752&&childBytes===6000&&at===16656,"registered V40 inputs");
 ck(powCount===80&&outputBits===28101&&auxBits===10624&&new Set(outputIds).size===16580,"registered V40 outputs");
 return {schema:"pqgc01b-merged-transcript-schedule/v40",boundary:"Before flock-merged-open-v1, supplied incoming CV with empty pending bytes and scalar run",prefix,child,suffix,sources,prefixBytes,childBytes,inputBytes:at,outputIds,outputBits,offsets,aux,powCount,compactExternalBits:suffix.oldInputs-outputIds.length+newBytes*8,scope:"Fixed two-ring-claim, zero packed-direct intake; 15 merged rounds, rho rotate_left(6), 15 multipoint and 32 anchor rounds; parent/child state preserved through late join"};
}

export function reference40(lib,s,input,grind=false){
 const u=utilities39(),{cat,toBytes,header,bit,put,validPow,nonceBytes}=u;
 ck(input.length===s.inputBytes,"V40 input length");
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x])),src=name=>{const x=by[name];ck(x,"source "+name);return input.slice(x.offset,x.offset+x.bytes);};
 const rows=[],predicates=[],sampled=new Map();let attempts=0;
 const pad=b=>cat(b,new Uint8Array((16-b.length%16)%16));
 const state=(cv,buf=new Uint8Array(0),run=[])=>({cv,buf,run});
 const snap=x=>({cv:x.cv.slice(),buf:x.buf.slice(),run:cat(...x.run)});
 function engine(st,ops){
  const events=[];
  function compress(counter,len,flags,payload){const shape=lib.chainShape(counter,len,flags),value=toBytes(lib.reference(shape,cat(st.cv,payload)));rows.push({shape,value});return value;}
  function absorb(b){st.buf=cat(st.buf,b);while(st.buf.length>=64){st.cv=compress("0000000000000000",64,64,st.buf.slice(0,64)).slice(0,32);st.buf=st.buf.slice(64);}}
  function flush(){if(st.run.length){absorb(cat(header(3,3,st.run.length),...st.run));st.run=[];}}
  function normal(n){let out=new Uint8Array(0),p=st.buf;while(out.length<16*n){const r=compress("0000000000000000",p.length,128,p);st.cv=r.slice(0,32);out=cat(out,r);p=new Uint8Array(0);}st.buf=new Uint8Array(0);return out.slice(0,n*16);}
  for(const o of ops){
   if(o.op==="label"){flush();const b=Uint8Array.from(o.name,x=>x.charCodeAt(0));absorb(cat(header(2,0,b.length),pad(b)));events.push({op:o.op,name:o.name});}
   else if(o.op==="scalar"){const b=o.derived?sampled.get(o.name):src(o.name);ck(b?.length===16,"scalar shape");st.run.push(b);events.push({op:o.op,bytes:b});}
   else if(o.op==="slice"){flush();const b=src(o.name);absorb(cat(header(3,2,b.length/16),b));events.push({op:o.op,bytes:b});}
   else{
    flush();let bytes;
    if(o.op==="sample"){bytes=normal(o.n);events.push({op:o.op,n:o.n,bytes});}
    else{
     const counter=(0xf10c500000000000n|(BigInt(st.buf.length+16)<<32n)|BigInt(o.bits)).toString(16).padStart(16,"0");let nonce=src(o.nonce);
     if(grind){const shape=lib.chainShape(counter,64,128);let found=false;for(let k=0;k<1<<20;k++){nonce=nonceBytes(k);attempts++;const v=toBytes(lib.reference(shape,cat(st.cv,st.buf,nonce)));if(validPow(v,o.bits,nonce)){input.set(nonce,by[o.nonce].offset);found=true;break;}}ck(found,"bounded nonce search");}
     const r=compress(counter,64,128,cat(st.buf,nonce));predicates.push(validPow(r,o.bits,nonce));st.cv=r.slice(32,64);st.buf=new Uint8Array(0);
     const first=cat(r.slice(0,16),r.slice(32));bytes=o.n<=3?first.slice(0,16*o.n):cat(first,normal(o.n-3));events.push({op:o.op,n:o.n,bits:o.bits,nonce,bytes});
    }
    sampled.set(o.name,bytes);
   }
  }
  return events;
 }
 const parent=state(input.slice(0,32)),start=snap(parent),prefixEvents=engine(parent,s.prefix),handoff=snap(parent);
 ck(rows.length===88&&!parent.buf.length&&!parent.run.length,"prefix boundary");
 const label=Uint8Array.from("flock-par-assist-v1",x=>x.charCodeAt(0)),ch=state(IV40.slice(),cat(header(1,0,label.length),pad(label))),childInit=snap(ch);
 const childEvents=engine(ch,s.child.slice(0,-2)),childBeforeClose=snap(ch),closeEvents=engine(ch,s.child.slice(-2)),childEnd=snap(ch);
 ck(rows.length===205&&predicates.length===66&&!ch.buf.length&&!ch.run.length,"child boundary");
 const suffixInput=new Uint8Array(s.suffix.inputBytes);suffixInput.set(parent.cv);
 for(const x of s.suffix.sources)suffixInput.set(src(x.name),x.offset);
 const suffix=reference39(lib,s.suffix,suffixInput,grind);
 if(grind)for(const x of s.suffix.sources)if(x.oldStart===null)input.set(suffixInput.subarray(x.offset,x.offset+x.bytes),by[x.name].offset);
 attempts+=suffix.attempts;
 const rho=cat(...Array.from({length:15},(_,i)=>sampled.get("merged_r_"+((i+6)%15))));
 const pending=cat(sampled.get("child_close_0"),sampled.get("child_close_1")),ok=predicates.every(Boolean)&&suffix.ok;
 const output=new Uint8Array(Math.ceil(s.outputBits/8));put(output,0,+ok);
 for(let i=0;i<1920;i++)put(output,1+i,bit(rho,i));
 for(let i=0;i<s.suffix.outputIds.length;i++)put(output,1+1920+i,bit(suffix.output,1+i));
 for(const [at,b] of [[s.offsets.handoff,handoff.cv],[s.offsets.endCV,suffix.cv],[s.offsets.target,suffix.target],[s.offsets.pendingRun,pending]])for(let i=0;i<b.length*8;i++)put(output,at+i,bit(b,i));
 let at=s.offsets.aux;for(const x of s.aux){const b=sampled.get(x.name);ck(b.length===16*x.n,"aux size");for(let i=0;i<b.length*8;i++)put(output,at++,bit(b,i));}ck(at===s.outputBits,"output width");
 const end={cv:suffix.cv,buf:new Uint8Array(0),run:pending};
 return {output,rows,predicates:[...predicates,...suffix.predicates],sampled,attempts,ok,rho,suffixInput,suffix,start,handoff,childInit,childBeforeClose,childEnd,end,prefixEvents,childEvents,closeEvents};
}

export function fixtures40(lib,s){
 let st=0xc0de040b;const rnd=()=>{st^=st<<13;st^=st>>>17;st^=st<<5;return st>>>0;};
 const good=Uint8Array.from({length:s.inputBytes},()=>rnd()&255),ref=reference40(lib,s,good,true);ck(ref.ok,"honest synthetic transcript");
 const out=[{kind:"honest",input:good,ref}],by=Object.fromEntries(s.sources.map(x=>[x.name,x]));
 for(const [kind,name] of [["merged_nonce","nonce_merged_r_0"],["assist_message","dual_0"],["inner_cap","cap1"]]){
  let input,bad;for(let j=0;j<8;j++){input=good.slice();input[by[name].offset]^=1<<j;bad=reference40(lib,s,input);if(!bad.ok)break;}ck(!bad.ok,"one-bit negative fixture");out.push({kind,input,ref:bad});
 }
 return out;
}

// The V39 physical file is instantiated with computed handoff wires. Its input
// layout and hash remain pinned; no equality witness supplies those wires.
export function build40(lib,s,suffixPath,fixtures,emit){
 const {bit,header}=utilities39(),lanes=fixtures.length,R=2**lanes,mask=R-1,ni=s.inputBytes*8;
 ck(lanes>=1&&lanes<=16&&fixtures.every(x=>x.input.length===s.inputBytes),"fixture bounds");
 let gates=0,ands=0,hashGates=0,hashAnds=0,powGates=0,powAnds=0,compressions=0,hashBitChecks=0;
 const buffer=emit?new Uint32Array(3*65536):null;let used=0;
 if(emit)emit.begin(ni,s.outputBits);
 function flushGates(){if(emit&&used){emit.gates(buffer.subarray(0,3*used));used=0;}}
 function gate(a,b,t){const x=Math.floor(a/R),y=Math.floor(b/R),w=ni+2+gates;ck(Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&x>=0&&y>=0&&x<w&&y<w&&(t===0||t===1)&&gates<40000000,"gate topology");if(buffer){buffer[3*used]=x;buffer[3*used+1]=y;buffer[3*used+2]=t;if(++used===65536)flushGates();}gates++;ands+=t;return w*R+(t?(a%R)&(b%R):(a%R)^(b%R));}
 const xor=(a,b)=>gate(a,b,0),and=(a,b)=>gate(a,b,1),one=R+mask,constant=b=>Array.from({length:b.length*8},(_,i)=>bit(b,i)?one:0);
 const inputs=new Float64Array(ni);for(let i=0;i<ni;i++){let v=0;for(let l=0;l<lanes;l++)v|=bit(fixtures[l].input,i)<<l;inputs[i]=(i+2)*R+v;}
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x])),src=name=>{const x=by[name];return Array.from(inputs.subarray(x.offset*8,(x.offset+x.bytes)*8));};
 const cache=new Map(),hist=new Map(),sampled=new Map(),predicates=[];
 function template(shape){const key=JSON.stringify(shape);if(cache.has(key))return cache.get(key);const c=lib.compile(shape),p=lib.parse(c.text),z={ni:p.ni,out:p.out,gates:p.gates.length,ands:c.ands,rows:new Uint32Array(p.gates.length*3)};for(let i=0;i<p.gates.length;i++){const [a,b,w,t]=p.gates[i];ck(w===p.ni+2+i,"primitive topology");z.rows.set([a,b,+t],i*3);}cache.set(key,z);return z;}
 function apply(p,a){ck(a.length===p.ni,"primitive input width");const w=new Float64Array(p.ni+2+p.gates);w[1]=one;w.set(a,2);for(let i=0;i<p.gates;i++)w[p.ni+2+i]=gate(w[p.rows[3*i]],w[p.rows[3*i+1]],p.rows[3*i+2]);return p.out.map(i=>w[i]);}
 function reduce(a){if(!a.length)return one;while(a.length>1){const z=[];for(let i=0;i<a.length;i+=2)z.push(i+1<a.length?and(a[i],a[i+1]):a[i]);a=z;}return a[0];}
 const padded=x=>x.concat(Array((128-x.length%128)%128).fill(0));
 function engine(st,ops){
  function compress(counter,len,flags,payload){const shape=lib.chainShape(counter,len,flags),p=template(shape),z=apply(p,st.cv.concat(payload)),k=JSON.stringify(shape);hashGates+=p.gates;hashAnds+=p.ands;const h=hist.get(k)||{shape,rows:0,gates_each:p.gates,ands_each:p.ands};h.rows++;hist.set(k,h);
   for(let l=0;l<lanes;l++){const r=fixtures[l].ref.rows[compressions];ck(r&&JSON.stringify(r.shape)===k,"reference compression shape");for(let i=0;i<512;i++){ck(((z[i]%R)>>l&1)===bit(r.value,i),"prefix/child hash parity "+compressions+"/"+l+"/"+i);hashBitChecks++;}}compressions++;return z;
  }
  function absorb(a){st.buf.push(...a);while(st.buf.length>=512){st.cv=compress("0000000000000000",64,64,st.buf.slice(0,512)).slice(0,256);st.buf=st.buf.slice(512);}}
  function flush(){if(st.run.length){absorb(constant(header(3,3,st.run.length)).concat(...st.run));st.run=[];}}
  function normal(n){let out=[],p=st.buf;while(out.length<128*n){const r=compress("0000000000000000",p.length/8,128,p);st.cv=r.slice(0,256);out=out.concat(r);p=[];}st.buf=[];return out.slice(0,128*n);}
  for(const o of ops){
   if(o.op==="label"){flush();const b=Uint8Array.from(o.name,x=>x.charCodeAt(0));absorb(constant(header(2,0,b.length)).concat(padded(constant(b))));}
   else if(o.op==="scalar")st.run.push(o.derived?sampled.get(o.name):src(o.name));
   else if(o.op==="slice"){flush();const b=src(o.name);absorb(constant(header(3,2,b.length/128)).concat(b));}
   else{
    flush();let z;if(o.op==="sample")z=normal(o.n);
    else{const counter=(0xf10c500000000000n|(BigInt(st.buf.length/8+16)<<32n)|BigInt(o.bits)).toString(16).padStart(16,"0"),v=compress(counter,64,128,st.buf.concat(src(o.nonce))),before=gates,ba=ands;
     predicates.push(reduce(Array.from({length:o.bits},(_,j)=>xor(v[128+(j>>3)*8+7-(j&7)],one))));powGates+=gates-before;powAnds+=ands-ba;st.cv=v.slice(256,512);st.buf=[];
     const first=v.slice(0,128).concat(v.slice(256,512));z=o.n<=3?first.slice(0,o.n*128):first.concat(normal(o.n-3));}
    sampled.set(o.name,z);
   }
  }
 }
 const parent={cv:Array.from(inputs.subarray(0,256)),buf:[],run:[]};engine(parent,s.prefix);ck(compressions===88&&!parent.buf.length&&!parent.run.length,"physical prefix boundary");
 const domain=Uint8Array.from("flock-par-assist-v1",x=>x.charCodeAt(0)),child={cv:constant(IV40),buf:constant(header(1,0,domain.length)).concat(padded(constant(domain))),run:[]};engine(child,s.child);
 ck(compressions===205&&predicates.length===66&&!child.buf.length&&!child.run.length,"physical child boundary");
 // Stream and authenticate the previously measured serialized suffix.
 const spec={inputs:47488,outputs:15045,gates:11834181,ands:1724379},fd=openSync(suffixPath,"r"),h=Buffer.alloc(24+4*spec.outputs),digest=createHash("sha256"),w=new Float64Array(spec.inputs+2+spec.gates);
 w[1]=one;w.set(parent.cv,2);for(const x of s.suffix.sources)w.set(src(x.name),2+x.offset*8);
 const before=gates,ba=ands;let counted=0;
 function exact(buf,pos){let at=0;while(at<buf.length){const n=readSync(fd,buf,at,buf.length-at,pos+at);ck(n>0,"short suffix read");at+=n;}}
 try{exact(h,0);digest.update(h);ck(h.subarray(0,8).toString()==="PQGCPB01"&&[spec.inputs,spec.outputs,spec.gates,spec.ands].every((v,i)=>h.readUInt32LE(8+4*i)===v)&&fstatSync(fd).size===h.length+12*spec.gates,"suffix registered shape");
  const buffer=Buffer.alloc(12*65536);for(let at=0;at<spec.gates;){const n=Math.min(65536,spec.gates-at),b=buffer.subarray(0,12*n);exact(b,h.length+12*at);digest.update(b);for(let i=0;i<n;i++){const a=b.readUInt32LE(12*i),c=b.readUInt32LE(12*i+4),t=b.readUInt32LE(12*i+8),id=spec.inputs+2+at+i;ck(a<id&&c<id&&t<=1,"serialized suffix topology");w[id]=gate(w[a],w[c],t);counted+=t;}at+=n;}
 }finally{closeSync(fd);}
 ck(digest.digest("hex")===V39_HASH&&counted===spec.ands&&gates-before===spec.gates&&ands-ba===spec.ands,"suffix identity/count");
 const suffix=Array.from({length:spec.outputs},(_,i)=>{const id=h.readUInt32LE(24+4*i);ck(id<w.length,"suffix output bound");return w[id];});let suffixOutputBitChecks=0;
 for(let l=0;l<lanes;l++)for(let i=0;i<suffix.length;i++){ck(((suffix[i]%R)>>l&1)===bit(fixtures[l].ref.suffix.output,i),"physical suffix output parity");suffixOutputBitChecks++;}
 const pg=gates,pa=ands,ok=reduce(predicates.concat(suffix[0]));powGates+=gates-pg;powAnds+=ands-pa;
 const rho=Array.from({length:15},(_,i)=>sampled.get("merged_r_"+((i+6)%15))).flat();
 const out=[ok,...rho,...suffix.slice(1,1+s.suffix.outputIds.length),...parent.cv,...suffix.slice(1+s.suffix.outputIds.length),...sampled.get("child_close_0"),...sampled.get("child_close_1"),...s.aux.flatMap(x=>sampled.get(x.name))];
 ck(out.length===s.outputBits&&powAnds===144&&hashGates+powGates+spec.gates===gates&&hashAnds+powAnds+spec.ands===ands,"V40 gate ledger");
 let outputBitChecks=0;for(let l=0;l<lanes;l++)for(let i=0;i<out.length;i++){ck(((out[i]%R)>>l&1)===bit(fixtures[l].ref.output,i),"V40 output parity");outputBitChecks++;}
 flushGates();if(emit)emit.end({inputs:ni,outputs:out.map(x=>Math.floor(x/R)),gates,ands});
 return {schema:"pqgc01b-merged-transcript-circuit/v40",inputs:ni,outputs:out.length,gates,ands,xors:gates-ands,serialized_bytes:24+4*out.length+12*gates,conditional_ciphertext_bytes:16*ands,compressions:compressions+196,newCompressions:compressions,newHashGates:hashGates,newHashAnds:hashAnds,newPredicateGates:powGates,newPredicateAnds:powAnds,suffixGates:spec.gates,suffixAnds:spec.ands,suffixNetlistSha256:V39_HASH,gateChecks:gates,hashBitChecks,suffixOutputBitChecks,outputBitChecks,fixtures:lanes,accepted:fixtures.filter(x=>x.ref.ok).length,newShapeHistogram:[...hist.values()]};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [dir,suffix]=process.argv.slice(2);ck(dir&&suffix,"usage: merged_transcript_v40.mjs OUT_DIR V39_NETLIST");mkdirSync(dir,{recursive:true});ck(new Uint8Array(new Uint32Array([1]).buffer)[0]===1,"little endian");
 const lib=hashShapeLibrary(),s=schedule40(),fx=fixtures40(lib,s),sha=b=>createHash("sha256").update(b).digest("hex"),hex=b=>Buffer.from(b).toString("hex");let fd,bytes=0;
 function write(b){let at=0;while(at<b.length){const n=writeSync(fd,b,at,b.length-at);ck(n>0,"short write");at+=n;}bytes+=b.length;}
 const sink={begin(ni,no){fd=openSync(join(dir,"merged-transcript.pqgcpb"),"w");write(Buffer.alloc(24+4*no));},gates(g){write(Buffer.from(g.buffer,g.byteOffset,g.byteLength));},end(r){const h=Buffer.alloc(24+4*r.outputs.length);h.write("PQGCPB01");[r.inputs,r.outputs.length,r.gates,r.ands].forEach((v,i)=>h.writeUInt32LE(v,8+4*i));r.outputs.forEach((v,i)=>h.writeUInt32LE(v,24+4*i));ck(bytes===h.length+12*r.gates&&writeSync(fd,h,0,h.length,0)===h.length,"netlist header/size");closeSync(fd);}};
 const stat=build40(lib,s,suffix,fx,sink);
 writeFileSync(join(dir,"merged-transcript-fixtures.json"),JSON.stringify({schema:"pqgc01b-merged-transcript-fixtures/v40",mode:"merged-transcript",rows:fx.map((x,i)=>({trial:i,kind:x.kind,accept:+x.ref.ok,input_hex:hex(x.input),output_hex:hex(x.ref.output),input_sha256:sha(x.input),expected_output_sha256:sha(x.ref.output)}))},null,2)+"\n");
 writeFileSync(join(dir,"schedule-v40.json"),JSON.stringify(s,null,2)+"\n");
 writeFileSync(join(dir,"fixture-v40-certificate.json"),JSON.stringify({attempts:fx[0].ref.attempts,rows:fx.map(x=>({kind:x.kind,powPassed:x.ref.predicates.filter(Boolean).length,powChecks:x.ref.predicates.length}))},null,2)+"\n");
 console.log(JSON.stringify(stat,null,2));
}
