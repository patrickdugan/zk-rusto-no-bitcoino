import {readFileSync,writeFileSync,mkdirSync,openSync,readSync,writeSync,closeSync,fstatSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {utilities39} from "./inner_transcript_v39.mjs";
import {schedule40,reference40,IV40} from "./merged_transcript_v40.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);};
export const V40_HASH="2e4fbd353e04cc83e2462cf572b4b9d0a3880a7ef281e4653018e6bae338edf7";
export function publicConfig41(){
 const c=JSON.parse(readFileSync(new URL("./public_config_v41.json",import.meta.url),"utf8"));
 ck(c.upstream==="d5050a6baaccec3270c0609dd74c9f8d75dd5f24"&&c.domain==="pqgc01b/native-profile/v2"&&c.counts_hex==="0001000000000000"&&/^[0-9a-f]{64}$/.test(c.registry_digest_hex),"registered public configuration");
 return c;
}
export function schedule41(config=publicConfig41()){
 const suffix=schedule40(),sources=[],ops=[];let at=0;
 const source=(name,bytes,oldStart=null)=>{sources.push({name,bytes,oldStart,offset:at});at+=bytes;return name;};
 const label=name=>ops.push({op:"label",name});
 const observe=(op,name,n)=>ops.push({op,name:source(name,n)});
 function sample(name,n,bits=null){const nonce=bits===null?null:source("nonce_"+name,8);ops.push({op:bits===null?"sample":"pow",name,n,bits,nonce});}
 ops.push({op:"domain",name:config.domain});label("flock-mixed-v1");
 ops.push({op:"bytes",name:"registry",constant:config.registry_digest_hex});
 ops.push({op:"bytes",name:"counts",constant:config.counts_hex});
 ops.push({op:"bytes",name:"cap0"});
 label("flock-zerocheck-v0");sample("zc_initial",6,5);sample("zc_outer",9);
 observe("slice","zc_round1_ab",1024);observe("slice","zc_round1_c",1024);sample("zc_skip",1,7);
 for(let i=0;i<16;i++){observe("scalar","zc_one_"+i,16);observe("scalar","zc_inf_"+i,16);sample("zc_r_"+i,1,2);}
 observe("scalar","zc_final_a",16);observe("scalar","zc_final_b",16);
 label("flock-lincheck-v0");sample("lc_alpha",1,1);sample("lc_beta",1,1);
 for(let i=0;i<8;i++){observe("scalar","lc_one_"+i,16);observe("scalar","lc_inf_"+i,16);sample("lc_r_"+i,1,2);}
 observe("slice","lc_z_partial",1024);sample("lc_skip",1,6);
 const prefixBytes=at;
 for(const x of suffix.sources)source(x.name,x.bytes,x.oldStart);
 const aux=ops.filter(x=>x.op==="sample"||x.op==="pow").map(x=>({name:x.name,n:x.n}));
 const auxBits=aux.reduce((n,x)=>n+128*x.n,0),offsets={...suffix.offsets,prefixCV:suffix.outputBits,prefixAux:suffix.outputBits+256};
 const outputBits=offsets.prefixAux+auxBits,newBytes=sources.filter(x=>x.oldStart===null).reduce((n,x)=>n+x.bytes,0);
 ck(ops.length===90&&prefixBytes===4104&&at===20728&&auxBits===5504&&outputBits===33861,"registered V41 geometry");
 ck(new Set(sources.map(x=>x.name)).size===sources.length,"unique source names");
 return {schema:"pqgc01b-full-transcript-schedule/v41",boundary:"Constant BLAKE3 IV with empty byte buffer and scalar run, before registered domain initialization",config,ops,suffix,sources,prefixBytes,inputBytes:at,outputIds:suffix.outputIds,outputBits,offsets,aux,powCount:109,compactExternalBits:suffix.suffix.oldInputs-suffix.outputIds.length+newBytes*8,scope:"Fixed 256-block Slim/chain Mixed registry. Shared initial and inner cap0. Full transcript and all nonce predicates; arithmetic acceptance outside the existing V38 components remains separate."};
}

export function referencePrefix41(lib,s,input,grind=false){
 const {cat,toBytes,header,validPow,nonceBytes}=utilities39(),by=Object.fromEntries(s.sources.map(x=>[x.name,x]));
 ck(input.length===s.inputBytes,"V41 input width");
 const src=name=>{const x=by[name];ck(x,"source "+name);return input.slice(x.offset,x.offset+x.bytes);};
 const payload=o=>o.constant!==undefined?Uint8Array.from(Buffer.from(o.constant,"hex")):src(o.name);
 let cv=IV40.slice(),buf=new Uint8Array(0),run=[],attempts=0;const rows=[],events=[],predicates=[],sampled=new Map(),checkpoints={};
 const snapshot=()=>({cv:cv.slice(),buf:buf.slice(),run:cat(...run),rows:rows.length});
 function compress(counter,len,flags,bytes){const shape=lib.chainShape(counter,len,flags),value=toBytes(lib.reference(shape,cat(cv,bytes)));rows.push({shape,value});return value;}
 function absorb(b){buf=cat(buf,b);while(buf.length>=64){cv=compress("0000000000000000",64,64,buf.slice(0,64)).slice(0,32);buf=buf.slice(64);}}
 function flush(){if(run.length){absorb(cat(header(3,3,run.length),...run));run=[];}}
 const pad=b=>cat(b,new Uint8Array((16-b.length%16)%16));
 function normal(n){let out=new Uint8Array(0),p=buf;while(out.length<16*n){const r=compress("0000000000000000",p.length,128,p);cv=r.slice(0,32);out=cat(out,r);p=new Uint8Array(0);}buf=new Uint8Array(0);return out.slice(0,16*n);}
 const start=snapshot();
 for(const o of s.ops){
  if(o.op==="domain"||o.op==="label"){
   if(o.name==="flock-zerocheck-v0")checkpoints.binding=snapshot();
   if(o.name==="flock-lincheck-v0")checkpoints.zerocheck=snapshot();
   flush();const b=Uint8Array.from(o.name,x=>x.charCodeAt(0));absorb(cat(header(o.op==="domain"?1:2,0,b.length),pad(b)));events.push({op:o.op,name:o.name});
  }else if(o.op==="scalar"){const b=payload(o);ck(b.length===16,"scalar width");run.push(b);events.push({op:o.op,bytes:b});}
  else if(o.op==="slice"||o.op==="bytes"){flush();const b=payload(o);absorb(cat(header(o.op==="slice"?3:5,o.op==="slice"?2:0,o.op==="slice"?b.length/16:b.length),pad(b)));events.push({op:o.op,bytes:b});}
  else{
   flush();let bytes;
   if(o.op==="sample"){bytes=normal(o.n);events.push({op:o.op,n:o.n,bytes});}
   else{
    const counter=(0xf10c500000000000n|(BigInt(buf.length+16)<<32n)|BigInt(o.bits)).toString(16).padStart(16,"0");let nonce=src(o.nonce);
    if(grind){const shape=lib.chainShape(counter,64,128);let found=false;for(let k=0;k<1<<20;k++){nonce=nonceBytes(k);attempts++;const v=toBytes(lib.reference(shape,cat(cv,buf,nonce)));if(validPow(v,o.bits,nonce)){input.set(nonce,by[o.nonce].offset);found=true;break;}}ck(found,"bounded prefix nonce search");}
    const r=compress(counter,64,128,cat(buf,nonce));predicates.push(validPow(r,o.bits,nonce));cv=r.slice(32);buf=new Uint8Array(0);
    const first=cat(r.slice(0,16),r.slice(32));bytes=o.n<=3?first.slice(0,16*o.n):cat(first,normal(o.n-3));events.push({op:o.op,n:o.n,bits:o.bits,nonce,bytes});
   }
   sampled.set(o.name,bytes);
  }
 }
 const end=snapshot();ck(rows.length===117&&predicates.length===29&&events.length===90&&!buf.length&&!run.length,"prefix end shape");
 ck(checkpoints.binding.rows===34&&checkpoints.binding.buf.length===48&&!checkpoints.binding.run.length&&checkpoints.zerocheck.rows===89&&!checkpoints.zerocheck.buf.length&&checkpoints.zerocheck.run.length===32,"prefix phase boundaries");
 return {rows,events,predicates,sampled,attempts,ok:predicates.every(Boolean),cv,start,end,checkpoints};
}
export function reference41(lib,s,input,grind=false){
 const {bit,put}=utilities39(),prefix=referencePrefix41(lib,s,input,grind),by=Object.fromEntries(s.sources.map(x=>[x.name,x]));
 const suffixInput=new Uint8Array(s.suffix.inputBytes);suffixInput.set(prefix.cv);
 for(const x of s.suffix.sources){const q=by[x.name];suffixInput.set(input.subarray(q.offset,q.offset+q.bytes),x.offset);}
 const suffix=reference40(lib,s.suffix,suffixInput,grind);
 if(grind)for(const x of s.suffix.sources){const q=by[x.name];input.set(suffixInput.subarray(x.offset,x.offset+x.bytes),q.offset);}
 const ok=prefix.ok&&suffix.ok,output=new Uint8Array(Math.ceil(s.outputBits/8));
 for(let i=0;i<s.suffix.outputBits;i++)put(output,i,bit(suffix.output,i));put(output,0,+ok);
 for(let i=0;i<256;i++)put(output,s.offsets.prefixCV+i,bit(prefix.cv,i));
 let at=s.offsets.prefixAux;for(const x of s.aux){const bytes=prefix.sampled.get(x.name);ck(bytes.length===16*x.n,"prefix challenge width");for(let i=0;i<bytes.length*8;i++)put(output,at++,bit(bytes,i));}ck(at===s.outputBits,"output width");
 return {output,rows:prefix.rows,prefix,suffix,suffixInput,ok,predicates:[...prefix.predicates,...suffix.predicates],attempts:prefix.attempts+suffix.attempts};
}
export function fixtures41(lib,s){
 let st=0xc0de041b;const rnd=()=>{st^=st<<13;st^=st>>>17;st^=st<<5;return st>>>0;};
 const good=Uint8Array.from({length:s.inputBytes},()=>rnd()&255),ref=reference41(lib,s,good,true),by=Object.fromEntries(s.sources.map(x=>[x.name,x]));ck(ref.ok,"honest fixture");const out=[{kind:"honest",input:good,ref}];
 for(const [kind,name] of [["prefix_nonce","nonce_zc_initial"],["statement_cap","cap0"],["zerocheck_final_a","zc_final_a"]]){let input,bad;for(let j=0;j<8;j++){input=good.slice();input[by[name].offset]^=1<<j;bad=reference41(lib,s,input);if(!bad.ok)break;}ck(!bad.ok,"single-bit rejection");out.push({kind,input,ref:bad});}
 return out;
}

export function build41(lib,s,suffixPath,fixtures,emit){
 const {bit,header}=utilities39(),lanes=fixtures.length,R=2**lanes,mask=R-1,ni=s.inputBytes*8;ck(lanes>=1&&lanes<=16&&fixtures.every(x=>x.input.length===s.inputBytes),"fixture bounds");
 let gates=0,ands=0,hashGates=0,hashAnds=0,powGates=0,powAnds=0,compressions=0,hashBitChecks=0;
 const buffer=emit?new Uint32Array(3*65536):null;let used=0;if(emit)emit.begin(ni,s.outputBits);
 function flushGates(){if(emit&&used){emit.gates(buffer.subarray(0,3*used));used=0;}}
 function gate(a,b,t){const x=Math.floor(a/R),y=Math.floor(b/R),w=ni+2+gates;ck(Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&x>=0&&y>=0&&x<w&&y<w&&(t===0||t===1)&&gates<40000000,"gate topology");if(buffer){buffer[3*used]=x;buffer[3*used+1]=y;buffer[3*used+2]=t;if(++used===65536)flushGates();}gates++;ands+=t;return w*R+(t?(a%R)&(b%R):(a%R)^(b%R));}
 const xor=(a,b)=>gate(a,b,0),and=(a,b)=>gate(a,b,1),one=R+mask,constant=b=>Array.from({length:b.length*8},(_,i)=>bit(b,i)?one:0);
 const inputs=new Float64Array(ni);for(let i=0;i<ni;i++){let v=0;for(let l=0;l<lanes;l++)v|=bit(fixtures[l].input,i)<<l;inputs[i]=(i+2)*R+v;}
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x])),src=name=>{const x=by[name];return Array.from(inputs.subarray(x.offset*8,(x.offset+x.bytes)*8));};
 const payload=o=>o.constant!==undefined?constant(Buffer.from(o.constant,"hex")):src(o.name),cache=new Map(),hist=new Map(),sampled=new Map(),predicates=[];
 function template(shape){const key=JSON.stringify(shape);if(cache.has(key))return cache.get(key);const c=lib.compile(shape),p=lib.parse(c.text),z={ni:p.ni,out:p.out,gates:p.gates.length,ands:c.ands,rows:new Uint32Array(p.gates.length*3)};for(let i=0;i<p.gates.length;i++){const [a,b,w,t]=p.gates[i];ck(w===p.ni+2+i,"primitive topology");z.rows.set([a,b,+t],i*3);}cache.set(key,z);return z;}
 function apply(p,a){ck(a.length===p.ni,"primitive input width");const w=new Float64Array(p.ni+2+p.gates);w[1]=one;w.set(a,2);for(let i=0;i<p.gates;i++)w[p.ni+2+i]=gate(w[p.rows[3*i]],w[p.rows[3*i+1]],p.rows[3*i+2]);return p.out.map(i=>w[i]);}
 function reduce(a){if(!a.length)return one;while(a.length>1){const z=[];for(let i=0;i<a.length;i+=2)z.push(i+1<a.length?and(a[i],a[i+1]):a[i]);a=z;}return a[0];}
 const padded=x=>x.concat(Array((128-x.length%128)%128).fill(0));let cv=constant(IV40),pending=[],run=[];
 function compress(counter,len,flags,bytes){const shape=lib.chainShape(counter,len,flags),p=template(shape),z=apply(p,cv.concat(bytes)),k=JSON.stringify(shape);hashGates+=p.gates;hashAnds+=p.ands;const h=hist.get(k)||{shape,rows:0,gates_each:p.gates,ands_each:p.ands};h.rows++;hist.set(k,h);
  for(let l=0;l<lanes;l++){const r=fixtures[l].ref.rows[compressions];ck(r&&JSON.stringify(r.shape)===k,"reference hash shape");for(let i=0;i<512;i++){ck(((z[i]%R)>>l&1)===bit(r.value,i),"prefix hash parity "+compressions+"/"+l+"/"+i);hashBitChecks++;}}compressions++;return z;}
 function absorb(a){pending.push(...a);while(pending.length>=512){cv=compress("0000000000000000",64,64,pending.slice(0,512)).slice(0,256);pending=pending.slice(512);}}
 function flush(){if(run.length){absorb(constant(header(3,3,run.length)).concat(...run));run=[];}}
 function normal(n){let out=[],p=pending;while(out.length<128*n){const r=compress("0000000000000000",p.length/8,128,p);cv=r.slice(0,256);out=out.concat(r);p=[];}pending=[];return out.slice(0,128*n);}
 for(const o of s.ops){
  if(o.op==="domain"||o.op==="label"){flush();const b=Uint8Array.from(o.name,x=>x.charCodeAt(0));absorb(constant(header(o.op==="domain"?1:2,0,b.length)).concat(padded(constant(b))));}
  else if(o.op==="scalar")run.push(payload(o));
  else if(o.op==="slice"||o.op==="bytes"){flush();const b=payload(o);absorb(constant(header(o.op==="slice"?3:5,o.op==="slice"?2:0,o.op==="slice"?b.length/128:b.length/8)).concat(padded(b)));}
  else{flush();let z;if(o.op==="sample")z=normal(o.n);
   else{const counter=(0xf10c500000000000n|(BigInt(pending.length/8+16)<<32n)|BigInt(o.bits)).toString(16).padStart(16,"0"),v=compress(counter,64,128,pending.concat(src(o.nonce))),before=gates,ba=ands;
    predicates.push(reduce(Array.from({length:o.bits},(_,j)=>xor(v[128+(j>>3)*8+7-(j&7)],one))));powGates+=gates-before;powAnds+=ands-ba;cv=v.slice(256,512);pending=[];
    const first=v.slice(0,128).concat(v.slice(256,512));z=o.n<=3?first.slice(0,o.n*128):first.concat(normal(o.n-3));}
   sampled.set(o.name,z);
  }
 }
 ck(compressions===117&&predicates.length===29&&!pending.length&&!run.length,"physical prefix boundary");
 // The authenticated V40 file receives the computed prefix CV directly.
 const spec={inputs:133248,outputs:28101,gates:25731949,ands:3781853},fd=openSync(suffixPath,"r"),h=Buffer.alloc(24+4*spec.outputs),digest=createHash("sha256"),w=new Float64Array(spec.inputs+2+spec.gates);
 w[1]=one;w.set(cv,2);for(const x of s.suffix.sources)w.set(src(x.name),2+x.offset*8);const before=gates,ba=ands;let counted=0;
 function exact(buf,pos){let at=0;while(at<buf.length){const n=readSync(fd,buf,at,buf.length-at,pos+at);ck(n>0,"short V40 read");at+=n;}}
 try{exact(h,0);digest.update(h);ck(h.subarray(0,8).toString()==="PQGCPB01"&&[spec.inputs,spec.outputs,spec.gates,spec.ands].every((v,i)=>h.readUInt32LE(8+4*i)===v)&&fstatSync(fd).size===h.length+12*spec.gates,"registered V40 shape");const buf=Buffer.alloc(12*65536);
  for(let at=0;at<spec.gates;){const n=Math.min(65536,spec.gates-at),b=buf.subarray(0,12*n);exact(b,h.length+12*at);digest.update(b);for(let i=0;i<n;i++){const a=b.readUInt32LE(12*i),c=b.readUInt32LE(12*i+4),t=b.readUInt32LE(12*i+8),id=spec.inputs+2+at+i;ck(a<id&&c<id&&t<=1,"V40 topology");w[id]=gate(w[a],w[c],t);counted+=t;}at+=n;}
 }finally{closeSync(fd);}
 ck(digest.digest("hex")===V40_HASH&&counted===spec.ands&&gates-before===spec.gates&&ands-ba===spec.ands,"V40 identity/count");
 const suffix=Array.from({length:spec.outputs},(_,i)=>{const id=h.readUInt32LE(24+4*i);ck(id<w.length,"V40 output bound");return w[id];});let suffixOutputBitChecks=0;
 for(let l=0;l<lanes;l++)for(let i=0;i<suffix.length;i++){ck(((suffix[i]%R)>>l&1)===bit(fixtures[l].ref.suffix.output,i),"physical V40 output parity");suffixOutputBitChecks++;}
 const pg=gates,pa=ands,ok=reduce(predicates.concat(suffix[0]));powGates+=gates-pg;powAnds+=ands-pa;
 const out=[ok,...suffix.slice(1),...cv,...s.aux.flatMap(x=>sampled.get(x.name))];ck(out.length===s.outputBits&&powAnds===68&&hashGates+powGates+spec.gates===gates&&hashAnds+powAnds+spec.ands===ands,"V41 ledger");
 let outputBitChecks=0;for(let l=0;l<lanes;l++)for(let i=0;i<out.length;i++){ck(((out[i]%R)>>l&1)===bit(fixtures[l].ref.output,i),"V41 output parity");outputBitChecks++;}
 flushGates();if(emit)emit.end({inputs:ni,outputs:out.map(x=>Math.floor(x/R)),gates,ands});
 return {schema:"pqgc01b-full-transcript-circuit/v41",inputs:ni,outputs:out.length,gates,ands,xors:gates-ands,serialized_bytes:24+4*out.length+12*gates,conditional_ciphertext_bytes:16*ands,compressions:compressions+401,newCompressions:compressions,newHashGates:hashGates,newHashAnds:hashAnds,newPredicateGates:powGates,newPredicateAnds:powAnds,suffixGates:spec.gates,suffixAnds:spec.ands,suffixNetlistSha256:V40_HASH,gateChecks:gates,hashBitChecks,suffixOutputBitChecks,outputBitChecks,fixtures:lanes,accepted:fixtures.filter(x=>x.ref.ok).length,newShapeHistogram:[...hist.values()]};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [dir,suffix]=process.argv.slice(2);ck(dir&&suffix,"usage: full_transcript_v41.mjs OUT_DIR V40_NETLIST");mkdirSync(dir,{recursive:true});ck(new Uint8Array(new Uint32Array([1]).buffer)[0]===1,"little endian");
 const lib=hashShapeLibrary(),s=schedule41(),fx=fixtures41(lib,s),sha=b=>createHash("sha256").update(b).digest("hex"),hex=b=>Buffer.from(b).toString("hex");let fd,bytes=0;
 function write(b){let at=0;while(at<b.length){const n=writeSync(fd,b,at,b.length-at);ck(n>0,"short write");at+=n;}bytes+=b.length;}
 const sink={begin(ni,no){fd=openSync(join(dir,"full-transcript.pqgcpb"),"w");write(Buffer.alloc(24+4*no));},gates(g){write(Buffer.from(g.buffer,g.byteOffset,g.byteLength));},end(r){const h=Buffer.alloc(24+4*r.outputs.length);h.write("PQGCPB01");[r.inputs,r.outputs.length,r.gates,r.ands].forEach((v,i)=>h.writeUInt32LE(v,8+4*i));r.outputs.forEach((v,i)=>h.writeUInt32LE(v,24+4*i));ck(bytes===h.length+12*r.gates&&writeSync(fd,h,0,h.length,0)===h.length,"header/size");closeSync(fd);}};
 const stat=build41(lib,s,suffix,fx,sink);
 writeFileSync(join(dir,"full-transcript-fixtures.json"),JSON.stringify({schema:"pqgc01b-full-transcript-fixtures/v41",mode:"full-transcript",rows:fx.map((x,i)=>({trial:i,kind:x.kind,accept:+x.ref.ok,input_hex:hex(x.input),output_hex:hex(x.ref.output),input_sha256:sha(x.input),expected_output_sha256:sha(x.ref.output)}))},null,2)+"\n");
 writeFileSync(join(dir,"schedule-v41.json"),JSON.stringify(s,null,2)+"\n");writeFileSync(join(dir,"fixture-v41-certificate.json"),JSON.stringify({attempts:fx[0].ref.attempts,rows:fx.map(x=>({kind:x.kind,powPassed:x.ref.predicates.filter(Boolean).length,powChecks:x.ref.predicates.length}))},null,2)+"\n");
 console.log(JSON.stringify(stat,null,2));
}
