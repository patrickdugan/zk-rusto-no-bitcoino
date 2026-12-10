import {readFileSync,writeFileSync,mkdirSync,openSync,writeSync,closeSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {loadBinding} from "./bind_residual_v33.mjs";
import {binding37} from "./enforced_sum_v37.mjs";
import {binding38} from "./merkle_binding_v38.mjs";
export function schedule39(res,bind){
 const sources=[],ops=[],outputIds=[];let at=32,tx=0,powCount=0;
 const ck=(x,m)=>{if(!x)throw Error(m);};
 const source=(name,oldStart,bytes)=>{const x={name,oldStart,bytes,offset:at};at+=bytes;sources.push(x);return name;};
 const label=name=>ops.push({op:"label",name});
 const absorb=(op,name,oldStart,n)=>ops.push({op,name:source(name,oldStart,n)});
 const wordMap=(start,n)=>Array.from({length:n},(_,i)=>({sampleBit:128*i,oldStart:start+128*i,bits:128}));
 function sample(name,n,map,bits=null){const nonce=bits===null?null:source("nonce_"+name,null,8);ops.push({op:bits===null?"sample":"pow",name,n,map,bits,nonce});if(bits!==null)powCount++;for(const m of map)for(let j=0;j<m.bits;j++)outputIds.push(m.oldStart+j);}
 const y=i=>absorb("scalar","y"+i,i===0?15104:18884+128*(i-1),16);
 const msg=()=>{for(let part=0;part<2;part++)absorb("slice","msg"+tx+"_"+part,19396+512*tx+256*part,32);tx++;};
 const cap=i=>absorb("bytes","cap"+i,bind.levels[i].capStart,32*bind.levels[i].K);
 const zStarts=[44,59,69,79,86],zCounts=[15,10,10,7,7],claimBits=[6,7,8],consistencyBits=[9,10,11];
 function ood(i,level){const n=zCounts[i],start=zStarts[i]*128,map=i===0?Array.from({length:15},(_,j)=>({sampleBit:128*j,oldStart:start+128*((j+6)%15),bits:128})):wordMap(start,n);sample("z"+i,n,map);y(i);if(i!==0)msg();sample("beta"+i,1,wordMap((93+i)*128,1),claimBits[level]);}
 function query(i){const s=bind.levels[i],r=res.modules[i];sample("query"+i,s.q,s.slots.map(z=>({sampleBit:128*z.i,oldStart:z.queryStart,bits:z.low})),16);sample("alpha"+i,r.alpha_bits/128,wordMap(r.alpha_start,r.alpha_bits/128),consistencyBits[i]);}
 function beta(i,level){sample("consistency_beta"+i,1,wordMap((98+i)*128,1),claimBits[level]);}
 function rounds(begin,count){for(let i=begin;i<begin+count;i++){sample("r"+i,2,wordMap((16+2*i)*128,2));msg();}}
 label("flock-pcs-open-batch-v0");label("flock-pcs-packed-direct-v0");absorb("scalar","q_eval",14976,16);sample("gamma",1,wordMap(15*128,1));
 label("flock-ligerito-basis-f256-split-v0");ops.push({op:"scalar",name:"target",derived:true});cap(0);ood(0,0);msg();rounds(0,6);
 cap(1);ood(1,1);ood(2,1);query(0);msg();beta(0,1);rounds(6,4);
 cap(2);ood(3,2);ood(4,2);query(1);msg();beta(1,2);rounds(10,4);
 for(let i=0;i<16;i++)absorb("scalar","yr"+i,(101+i)*128,16);
 query(2);beta(2,2);
 ck(tx===21&&powCount===14&&at===5936&&outputIds.length===14660&&new Set(outputIds).size===14660,"registered schedule");
 const used=new Set(outputIds);let payload=0;for(const x of sources)if(x.oldStart!==null){payload+=x.bytes*8;for(let i=x.oldStart;i<x.oldStart+x.bytes*8;i++){ck(i>=0&&i<bind.inputs&&!used.has(i),"observed/source overlap");used.add(i);}}
 ck(payload===46336&&used.size===payload+outputIds.length,"payload shape");
 return {schema:"pqgc01b-inner-transcript-schedule/v39",boundary:"Immediately before flock-pcs-open-batch-v0: incoming CV, empty pending block and scalar run",oldInputs:bind.inputs,inputBytes:at,outputBits:1+outputIds.length+256+128,outputIds,sources,ops,powCount,claimBits,consistencyBits,removedBits:outputIds.length,compactExternalBits:bind.inputs-outputIds.length+256+64*powCount};
}
export function utilities39(){
 const bit=(b,i)=>(b[i>>3]>>(i&7))&1;
 function put(b,i,v){if(v)b[i>>3]|=1<<(i&7);else b[i>>3]&=~(1<<(i&7));}
 const cat=(...a)=>{const z=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let at=0;for(const x of a){z.set(x,at);at+=x.length;}return z;};
 const toBytes=w=>Uint8Array.from(w.flatMap(x=>[x&255,x>>>8&255,x>>>16&255,x>>>24]));
 const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
 function header(op,kind,len){const a=new Uint8Array(16);a[0]=op;a[1]=kind;let n=BigInt(len);for(let i=0;i<8;i++,n>>=8n)a[8+i]=Number(n&255n);return a;}
 function fmul(a,b){const num=x=>x.reduce((s,v,i)=>s|(BigInt(v)<<BigInt(8*i)),0n);let x=num(a),y=num(b),z=0n;const P=(1n<<128n)|0x87n;while(y){if(y&1n)z^=x;y>>=1n;x<<=1n;if(x>>128n)x^=P;}return Uint8Array.from({length:16},(_,i)=>Number(z>>BigInt(8*i)&255n));}
 function nonceBytes(n){return Uint8Array.from({length:8},(_,i)=>Number(BigInt(n)>>BigInt(8*i)&255n));}
 function validPow(out,bits,nonce){if(bits===0)return nonce.every(x=>x===0);for(let i=0;i<bits;i++)if(out[16+(i>>3)]>>(7-(i&7))&1)return false;return true;}
 const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
 return {bit,put,cat,toBytes,equal,header,fmul,nonceBytes,validPow,hex};
}
export function reference39(lib,s,input,grind=false){
 const u=utilities39(),{cat,toBytes,header,fmul,nonceBytes,validPow,bit,put}=u;
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x])),src=name=>{const x=by[name];return input.slice(x.offset,x.offset+x.bytes);};
 let cv=input.slice(0,32),buf=new Uint8Array(0),run=[],gamma,target,ok=true,attempts=0;
 const rows=[],events=[],predicates=[],sampled=[],output=new Uint8Array(Math.ceil(s.outputBits/8));let next=1;
 function compress(counter,len,flags,payload){const shape=lib.chainShape(counter,len,flags),v=toBytes(lib.reference(shape,cat(cv,payload)));rows.push({shape,value:v});return v;}
 function absorb(b){buf=cat(buf,b);while(buf.length>=64){cv=compress("0000000000000000",64,64,buf.slice(0,64)).slice(0,32);buf=buf.slice(64);}}
 function flush(){if(run.length){absorb(cat(header(3,3,run.length),...run));run=[];}}
 function pad(b){return cat(b,new Uint8Array((16-b.length%16)%16));}
 function emit(o,bytes){if(o.name==="gamma"){gamma=bytes.slice(0,16);target=fmul(gamma,src("q_eval"));}sampled.push({name:o.name,bytes});for(const m of o.map)for(let j=0;j<m.bits;j++)put(output,next++,bit(bytes,m.sampleBit+j));}
 function normal(n){let out=new Uint8Array(0),p=buf;while(out.length<16*n){const r=compress("0000000000000000",p.length,128,p);cv=r.slice(0,32);out=cat(out,r);p=new Uint8Array(0);}buf=new Uint8Array(0);return out.slice(0,n*16);}
 for(const o of s.ops){
  if(o.op==="label"){flush();const b=Uint8Array.from(o.name,x=>x.charCodeAt(0));absorb(cat(header(2,0,b.length),pad(b)));events.push({op:o.op,name:o.name});}
  else if(o.op==="scalar"){const b=o.derived?target:src(o.name);if(!b||b.length!==16)throw Error("scalar");run.push(b);events.push({op:o.op,bytes:b});}
  else if(o.op==="slice"||o.op==="bytes"){flush();const b=src(o.name);absorb(cat(header(o.op==="slice"?3:5,o.op==="slice"?2:0,o.op==="slice"?b.length/16:b.length),pad(b)));events.push({op:o.op,bytes:b});}
  else{
   flush();let bytes;
   if(o.op==="sample"){bytes=normal(o.n);events.push({op:o.op,n:o.n,bytes});}
   else{
    const counter=(0xf10c500000000000n|(BigInt(buf.length+16)<<32n)|BigInt(o.bits)).toString(16).padStart(16,"0");
    let nonce=src(o.nonce);
    if(grind){
     const shape=lib.chainShape(counter,64,128);let found=false;
     for(let n=0;n<1<<20;n++){nonce=nonceBytes(n);attempts++;const v=toBytes(lib.reference(shape,cat(cv,buf,nonce)));if(validPow(v,o.bits,nonce)){input.set(nonce,by[o.nonce].offset);found=true;break;}}
     if(!found)throw Error("bounded synthetic nonce search");
    }
    const r=compress(counter,64,128,cat(buf,nonce)),pass=validPow(r,o.bits,nonce);predicates.push(pass);ok&&=pass;cv=r.slice(32,64);buf=new Uint8Array(0);
    const first=cat(r.slice(0,16),r.slice(32,64));bytes=o.n<=3?first.slice(0,16*o.n):cat(first,normal(o.n-3));events.push({op:o.op,n:o.n,bits:o.bits,nonce,bytes});
   }
   emit(o,bytes);
  }
 }
 if(buf.length||run.length||next!==1+s.outputIds.length||!target||predicates.length!==14)throw Error("end shape");
 put(output,0,+ok);for(const b of [cv,target])for(let j=0;j<b.length*8;j++)put(output,next++,bit(b,j));if(next!==s.outputBits)throw Error("output");
 return {output,rows,events,predicates,attempts,ok,cv,target,sampled};
}
export function fixtures39(lib,s){
 let st=0xc0de039b;function rnd(){st^=st<<13;st^=st>>>17;st^=st<<5;return st>>>0;}
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x])),good=Uint8Array.from({length:s.inputBytes},()=>rnd()&255);
 const ref=reference39(lib,s,good,true);if(!ref.ok)throw Error("honest fixture");
 const rows=[{kind:"honest",input:good,ref}];
 for(const [kind,name] of [["nonce","nonce_beta0"],["cap","cap1"],["message","msg17_0"]]){
  const input=good.slice();const off=by[name].offset;let bad;
  for(let i=0;i<8;i++){input.set(good);input[off]^=1<<i;bad=reference39(lib,s,input);if(!bad.ok)break;}
  if(bad.ok)throw Error("negative fixture");rows.push({kind,input,ref:bad});
 }
 return rows;
}
export function build39(lib,s,baseRaw,fixtures,emit){
 const {bit,put,header,equal}=utilities39(),lanes=fixtures.length,R=2**lanes,mask=R-1,ni=s.inputBytes*8;
 if(lanes<1||lanes>16||fixtures.some(x=>x.input.length!==s.inputBytes))throw Error("fixture shape");
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x])),range=(start,n)=>Array.from({length:n},(_,i)=>start+i);
 let gates=0,ands=0,hashGates=0,hashAnds=0,powGates=0,powAnds=0,gateChecks=0,hashBitChecks=0,compressions=0;
 const buf=emit?new Uint32Array(3*65536):null;let used=0;
 if(emit)emit.begin(ni,s.outputBits);
 function flushGate(){if(emit&&used){emit.gates(buf.subarray(0,3*used));used=0;}}
 function gate(a,b,t){const x=Math.floor(a/R),y=Math.floor(b/R),w=ni+2+gates;if(!Number.isSafeInteger(a)||!Number.isSafeInteger(b)||x<0||y<0||x>=w||y>=w||(t!==0&&t!==1)||gates>=40000000)throw Error("gate topology");if(buf){buf[3*used]=x;buf[3*used+1]=y;buf[3*used+2]=t;if(++used===65536)flushGate();}gates++;ands+=t;gateChecks++;return w*R+(t?(a%R)&(b%R):(a%R)^(b%R));}
 const xor=(a,b)=>gate(a,b,0),and=(a,b)=>gate(a,b,1),one=R+mask;
 const inputs=new Float64Array(ni);for(let i=0;i<ni;i++){let v=0;for(let l=0;l<lanes;l++)v|=bit(fixtures[l].input,i)<<l;inputs[i]=(i+2)*R+v;}
 const src=name=>{const x=by[name];return Array.from(inputs.subarray(8*x.offset,8*(x.offset+x.bytes)));};
 const constant=b=>range(0,b.length*8).map(i=>bit(b,i)?one:0);
 const cache=new Map(),hist=new Map();
 function template(shape){const key=JSON.stringify(shape);if(cache.has(key))return cache.get(key);const c=lib.compile(shape),p=lib.parse(c.text),z={ni:p.ni,no:p.no,gates:p.gates.length,ands:c.ands,out:p.out,rows:new Uint32Array(p.gates.length*3)};for(let i=0;i<p.gates.length;i++){const [a,b,w,t]=p.gates[i];if(w!==p.ni+2+i)throw Error("hash topology");z.rows[3*i]=a;z.rows[3*i+1]=b;z.rows[3*i+2]=+t;}cache.set(key,z);return z;}
 function apply(p,a){if(a.length!==p.ni)throw Error("primitive inputs");const w=new Float64Array(p.ni+2+p.gates);w[1]=one;w.set(a,2);for(let i=0;i<p.gates;i++)w[p.ni+2+i]=gate(w[p.rows[3*i]],w[p.rows[3*i+1]],p.rows[3*i+2]);return p.out.map(i=>w[i]);}
 const ls=baseRaw.trimEnd().split("\n"),n=256,o=128,g=24024; if(ls[0]!==`${g} ${n+g}`||ls[1]!=="2 128 128"||ls[2]!=="1 128"||ls[3]!==""||ls.length!==g+4)throw Error("base primitive header");
 const bp={ni:n,no:o,gates:g,ands:675,rows:new Uint32Array(3*g),out:range(n+2+g-o,o)};let aa=0;
 for(let i=0;i<g;i++){const f=ls[i+4].split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]),t=+(f[5]==="AND");if(f.length!==6||f[0]!=="2"||f[1]!=="1"||!Number.isInteger(a)||!Number.isInteger(b)||a<0||b<0||a>=w||b>=w||w!==n+i||!["AND","XOR"].includes(f[5]))throw Error("base primitive gate");bp.rows[3*i]=a+2;bp.rows[3*i+1]=b+2;bp.rows[3*i+2]=t;aa+=t;}if(aa!==675)throw Error("base AND count");
 let cv=Array.from(inputs.subarray(0,256)),pending=[],run=[],target,outs=[],predicates=[];
 function compress(counter,len,flags,payload){const shape=lib.chainShape(counter,len,flags),p=template(shape),before=gates,beforeA=ands,z=apply(p,cv.concat(payload));if(gates-before!==p.gates||ands-beforeA!==p.ands)throw Error("hash count");hashGates+=p.gates;hashAnds+=p.ands;const k=JSON.stringify(shape),h=hist.get(k)||{shape,rows:0,gates_each:p.gates,ands_each:p.ands};h.rows++;hist.set(k,h);for(let l=0;l<lanes;l++){const r=fixtures[l].ref.rows[compressions];if(!r||JSON.stringify(r.shape)!==k)throw Error("reference shape");for(let i=0;i<512;i++){if(((z[i]%R)>>l&1)!==bit(r.value,i))throw Error("compression parity "+compressions+"/"+l+"/"+i);hashBitChecks++;}}compressions++;return z;}
 function absorb(x){pending.push(...x);while(pending.length>=512){cv=compress("0000000000000000",64,64,pending.slice(0,512)).slice(0,256);pending=pending.slice(512);}}
 function flush(){if(run.length){absorb(constant(header(3,3,run.length)).concat(...run));run=[];}}
 function padded(x){return x.concat(Array((128-x.length%128)%128).fill(0));}
 function norm(n){let z=[],p=pending;while(z.length<128*n){const r=compress("0000000000000000",p.length/8,128,p);cv=r.slice(0,256);z=z.concat(r);p=[];}pending=[];return z.slice(0,128*n);}
 function reduce(a,op){if(!a.length)return one;while(a.length>1){const z=[];for(let i=0;i<a.length;i+=2)z.push(i+1<a.length?op(a[i],a[i+1]):a[i]);a=z;}return a[0];}
 for(const o of s.ops){
  if(o.op==="label"){flush();const b=Uint8Array.from(o.name,x=>x.charCodeAt(0));absorb(constant(header(2,0,b.length)).concat(padded(constant(b))));}
  else if(o.op==="scalar"){run.push(o.derived?target:src(o.name));}
  else if(o.op==="slice"||o.op==="bytes"){flush();const b=src(o.name);absorb(constant(header(o.op==="slice"?3:5,o.op==="slice"?2:0,o.op==="slice"?b.length/128:b.length/8)).concat(padded(b)));}
  else{
   flush();let z;
   if(o.op==="sample")z=norm(o.n);
   else{
    const counter=(0xf10c500000000000n|(BigInt(pending.length/8+16)<<32n)|BigInt(o.bits)).toString(16).padStart(16,"0"),nonce=src(o.nonce),v=compress(counter,64,128,pending.concat(nonce)),before=gates,ba=ands;
    const tests=o.bits===0?nonce.map(w=>xor(w,one)):range(0,o.bits).map(j=>xor(v[128+(j>>3)*8+7-(j&7)],one));
    predicates.push(reduce(tests,and));powGates+=gates-before;powAnds+=ands-ba;cv=v.slice(256,512);pending=[];
    const first=v.slice(0,128).concat(v.slice(256,512));z=o.n<=3?first.slice(0,o.n*128):first.concat(norm(o.n-3));
   }
   if(o.name==="gamma"){const a=gates,b=ands;target=apply(bp,z.concat(src("q_eval")));if(gates-a!==24024||ands-b!==675)throw Error("target count");}
   for(const m of o.map)outs.push(...z.slice(m.sampleBit,m.sampleBit+m.bits));
  }
 }
 const before=gates,ba=ands,ok=reduce(predicates,and);powGates+=gates-before;powAnds+=ands-ba;outs=[ok,...outs,...cv,...target];
 if(pending.length||run.length||predicates.length!==14||outs.length!==s.outputBits||hashGates+powGates+24024!==gates||hashAnds+powAnds+675!==ands)throw Error("gate ledger");
 let outputBitChecks=0;
 for(let l=0;l<lanes;l++){if(fixtures[l].ref.rows.length!==compressions)throw Error("reference rows");for(let i=0;i<outs.length;i++){if(((outs[i]%R)>>l&1)!==bit(fixtures[l].ref.output,i))throw Error("output parity");outputBitChecks++;}}
 flushGate();if(emit)emit.end({inputs:ni,outputs:outs.map(x=>Math.floor(x/R)),gates,ands});
 return {schema:"pqgc01b-inner-transcript-circuit/v39",inputs:ni,outputs:outs.length,gates,ands,xors:gates-ands,serialized_bytes:24+4*outs.length+12*gates,conditional_ciphertext_bytes:16*ands,compressions,hashGates,hashAnds,targetGates:24024,targetAnds:675,powGates,powAnds,gateChecks,hashBitChecks,outputBitChecks,fixtures:lanes,accepted:fixtures.filter(x=>x.ref.ok).length,shapeHistogram:[...hist.values()]};
}
export function load39(){const res=loadBinding(),cap=JSON.parse(readFileSync(new URL("./cap_endpoints_v25_receipt.json",import.meta.url),"utf8")).rows;return schedule39(res,binding38(res,binding37(res),cap));}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){const [dir,base]=process.argv.slice(2);if(!dir||!base)throw Error("usage: inner_transcript_v39.mjs OUT_DIR GF128_BRISTOL");mkdirSync(dir,{recursive:true});if(new Uint8Array(new Uint32Array([1]).buffer)[0]!==1)throw Error("little endian");const lib=hashShapeLibrary(),s=load39(),fx=fixtures39(lib,s),sha=b=>createHash("sha256").update(b).digest("hex"),hex=b=>Buffer.from(b).toString("hex");let fd,bytes=0;const write=b=>{let i=0;while(i<b.length){const n=writeSync(fd,b,i,b.length-i);if(n<=0)throw Error("short write");i+=n;}bytes+=b.length;};const sink={begin(ni,no){fd=openSync(join(dir,"inner-transcript.pqgcpb"),"w");write(Buffer.alloc(24+4*no));},gates(g){write(Buffer.from(g.buffer,g.byteOffset,g.byteLength));},end(r){const h=Buffer.alloc(24+4*r.outputs.length);h.write("PQGCPB01");[r.inputs,r.outputs.length,r.gates,r.ands].forEach((v,i)=>h.writeUInt32LE(v,8+4*i));r.outputs.forEach((v,i)=>h.writeUInt32LE(v,24+4*i));if(bytes!==h.length+12*r.gates||writeSync(fd,h,0,h.length,0)!==h.length)throw Error("header/size");closeSync(fd);}};
const stat=build39(lib,s,readFileSync(base,"utf8"),fx,sink);writeFileSync(join(dir,"inner-transcript-fixtures.json"),JSON.stringify({schema:"pqgc01b-inner-transcript-fixtures/v39",mode:"inner-transcript",rows:fx.map((x,i)=>({trial:i,kind:x.kind,accept:+x.ref.ok,input_hex:hex(x.input),output_hex:hex(x.ref.output),input_sha256:sha(x.input),expected_output_sha256:sha(x.ref.output)}))},null,2)+"\n");writeFileSync(join(dir,"schedule.json"),JSON.stringify(s,null,2)+"\n");console.log(JSON.stringify(stat,null,2));}
