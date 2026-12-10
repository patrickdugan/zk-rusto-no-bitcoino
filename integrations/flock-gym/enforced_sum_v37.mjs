import {readFileSync,writeFileSync,mkdirSync,openSync,closeSync,writeSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {mixed675} from "./mixed675_probe.mjs";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {loadBinding} from "./bind_residual_v33.mjs";
import {loadConnectedFixtures} from "./connected_fixtures_v35.mjs";
import {claimBinding,claimReference,claimFixtures} from "./running_claim_v36.mjs";
function field37(){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 function mul(a,b){let c=0n;while(b){if(b&1n)c^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return c;}
 function scale(a,b){return mul(a&M,b)|(mul(a>>128n,b)<<128n);}
 function ext(a,b){const a0=a&M,a1=a>>128n,b0=b&M,b1=b>>128n,q=mul(a1,b1);return (mul(a0,b0)^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n))|((mul(a0,b1)^mul(a1,b0)^q)<<128n);}
 return {mul,scale,ext,M};
}
export function laneReference(shape,words){
 const {mul,scale,ext}=field37(),{q,L,k,a}=shape;
 if(words.length!==2*k+a+q*L)throw Error("shape");
 const r=Array.from({length:k},(_,i)=>words[2*i]|(words[2*i+1]<<128n)),alpha=words.slice(2*k,2*k+a),data=words.slice(2*k+a);
 const eq=(pt,n,m)=>Array.from({length:n},(_,i)=>pt.reduce((x,p,j)=>m(x,p^((i>>j&1)?0n:1n)),1n));
 const lw=eq(r,L,ext),rw=eq(alpha,q,mul);
 let direct=0n;const sums=Array(L).fill(0n);
 for(let i=0;i<q;i++){let row=0n;for(let j=0;j<L;j++){const w=data[i*L+j];row^=scale(lw[j],w);sums[j]^=mul(w,rw[i]);}direct^=scale(row,rw[i]);}
 let factored=0n;for(let j=0;j<L;j++)factored^=scale(lw[j],sums[j]);
 if(direct!==factored)throw Error("reference factored mismatch");
 return {value:direct,sums};
}
export function binding37(plan){
 const old=30916,start=19396,end=start+768,newBase=old-768,shapes=[{level:0,q:119,L:46,k:6,a:7},{level:1,q:60,L:16,k:4,a:6},{level:2,q:41,L:16,k:4,a:6}];
 let next=newBase;const range=(s,n)=>Array.from({length:n},(_,i)=>s+i),compact=i=>i<start?i:i>=end?i-768:(()=>{throw Error("removed input")})();
 const mods=shapes.map(s=>{
  const i=s.level,m=plan.modules[i],words=s.q*s.L;
  if(m.alpha_bits!==s.a*128)throw Error("alpha shape");
  const rstart=[16,28,36][i]*128;
  const inputs=range(rstart,256*s.k).concat(range(m.alpha_start,m.alpha_bits)).map(compact);
  const rowStart=next;next+=words*128;
  return {...s,rowStart,inputs:inputs.concat(range(rowStart,words*128)),outputs:256};
 });
 const oldMap=Array.from({length:old},(_,i)=>i<start||i>=end?{input:compact(i)}:{module:Math.floor((i-start)/256),output:(i-start)%256});
 if(next!==937668)throw Error("total inputs");
 const uses=new Uint8Array(next);for(const m of mods)for(const i of m.inputs)uses[i]++;for(const x of oldMap)if(x.input!==undefined)uses[x.input]++;
 if(uses.some(x=>x<1||x>2))throw Error("input coverage");
 return {schema:"pqgc01b-enforced-sum-binding/v37",oldInputs:old,removedStart:start,removedEnd:end,globalInputs:next,oldMap,modules:mods,assertions:next,scope:"Opening row words are supplied; their Merkle authentication, transcript and PoW must be connected separately."};
}
export function fixtures37(plan,oldRows,claimBinding,claimReference){
 const {M}=field37(),p=binding37(plan),c=claimBinding(),get=(b,i)=>b[i>>3]>>(i&7)&1,set=(b,i,v)=>{if(v)b[i>>3]|=1<<(i&7);else b[i>>3]&=~(1<<(i&7));};
 const word=(b,ids)=>ids.reduce((x,id,i)=>x|(BigInt(get(b,id))<<BigInt(i)),0n),range=(s,n)=>Array.from({length:n},(_,i)=>s+i);
 function put(b,at,x,n=128){for(let j=0;j<n;j++)set(b,at+j,Number(x>>BigInt(j)&1n));}
 const words=b=>Array.from({length:133},(_,i)=>word(b,c.claim_inputs.slice(i*128,(i+1)*128)));
 let state=0xc0de037b2026n;const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state;};
 const rows=[],cases=[[],[],[]];
 for(let t=0;t<8;t++){
  const old=oldRows[2*t].input.slice(),b=new Uint8Array(Math.ceil(p.globalInputs/8));
  for(let i=0;i<p.oldInputs;i++){const v=p.oldMap[i];if(v.input!==undefined)set(b,v.input,get(old,i));}
  for(const s of p.modules){
   const challengeWords=Array.from({length:2*s.k+s.a},(_,i)=>word(b,s.inputs.slice(128*i,128*(i+1))));
   const opened=Array.from({length:s.q*s.L},(_,i)=>t===0?0n:t===1?1n:t===2?M:t===3?(1n<<BigInt(i%128)):rand());
   for(let j=0;j<opened.length;j++)put(b,s.rowStart+128*j,opened[j]);
   const w=challengeWords.concat(opened),ref=laneReference(s,w);
   cases[s.level].push({words:w,expected:ref.value,sums:ref.sums},{words:w,expected:ref.value,sums:ref.sums});
   put(old,p.removedStart+256*s.level,ref.value,256);
  }
  const target=word(oldRows[2*t].output,range(1,256)),delta=claimReference(words(old)).claim^target,cur=word(old,range(c.mutation_start,256));
  put(old,c.mutation_start,cur^delta,256);
  if(claimReference(words(old)).claim!==target)throw Error("positive");
  put(b,c.mutation_start-768,cur^delta,256);
  const bad=b.slice();set(bad,c.mutation_start-768+t*19,1-get(bad,c.mutation_start-768+t*19));
  const oldBad=old.slice();set(oldBad,c.mutation_start+t*19,1-get(oldBad,c.mutation_start+t*19));
  if(claimReference(words(oldBad)).claim!==(target^(1n<<BigInt(t*19))))throw Error("negative");
  const o=oldRows[2*t].output.slice(),n=o.slice();n[0]^=1;
  rows.push({input:b,output:o,oldInput:old,accept:1},{input:bad,output:n,oldInput:oldBad,accept:0});
 }
 if(rows.some(x=>x.input.at(-1)>>4||x.oldInput.at(-1)>>4||x.output.at(-1)>1))throw Error("padding");
 return {plan:p,rows,cases};
}
export function crtPlan37(data,compileLinear){
 const choose=(rows,n)=>{let best=null;for(let w=2;w<=Math.min(n,12);w++){const p=compileLinear(rows,n,w,true);if(!best||p.xor_gates<best.xor_gates||(p.xor_gates===best.xor_gates&&p.depth<best.depth))best=p;}return best};
 const {blocks,evalRows,outputImages,terms}=data;
 const input=choose(evalRows,128),out=choose(Array.from({length:128},(_,i)=>outputImages.reduce((x,o,j)=>x^((o>>BigInt(i)&1n)?1n<<BigInt(j):0n),0n)),254);
 let at=0;
 const local=blocks.map(b=>{
  const aa=b.terms.map(t=>BigInt(t.m)),bb=Array.from({length:b.bits},(_,i)=>b.terms.reduce((x,t,j)=>x^((t.o>>i&1)?1n<<BigInt(j):0n),0n));
  const a=choose(aa,b.bits),d=choose(bb,b.terms.length),start=at;at+=b.terms.length;
  return {offset:b.offset,bits:b.bits,terms:b.terms.length,start,a,d};
 });
 if(at!==675||terms.length!==675)throw Error("CRT shape");
 return {input,out,local,encodeXors:input.xor_gates+local.reduce((n,x)=>n+x.a.xor_gates,0),decodeXors:out.xor_gates+local.reduce((n,x)=>n+x.d.xor_gates,0)};
}
export function buildLane37(shape,cases,crt,fullRaw,emit){
 const {q,L,k,a,level}=shape,R=65536,mask=65535,ni=128*(2*k+a+q*L),no=256;
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++;};
 ck(cases.length===16&&cases.every(x=>x.words.length*128===ni),"cases");
 const raw=new Uint16Array(ni);
 for(let l=0;l<16;l++)for(let i=0;i<cases[l].words.length;i++){let x=cases[l].words[i];for(let j=0;j<128;j++,x>>=1n)raw[128*i+j]|=Number(x&1n)<<l;}
 const ls=fullRaw.trimEnd().split("\n"),n=512,o=256,g=78469;ck(ls[0]===`${g} ${n+g}`&&ls[1]==="2 256 256"&&ls[2]==="1 256"&&ls[3]===""&&ls.length===g+4,"primitive shape");
 const primRows=new Uint32Array(g*3);let pa=0;
 for(let i=0;i<g;i++){const f=ls[i+4].split(" "),x=Number(f[2]),y=Number(f[3]),z=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&Number.isInteger(x)&&Number.isInteger(y)&&x>=0&&y>=0&&x<z&&y<z&&z===n+i&&["XOR","AND"].includes(f[5]),"primitive topology");primRows.set([x,y,t],3*i);pa+=t;}
 ck(pa===1443,"primitive ANDs");
 let gc=0,ac=0,at=0,base=0,scalar=0,full=0,enc=0,dec=0;
 const buf=emit?new Uint32Array(3*65536):null;let used=0;
 if(emit)emit.begin(ni,no);
 function flush(){if(emit&&used){emit.gates(buf.subarray(0,3*used));used=0;}}
 function gate(x,y,t){
  const u=Math.floor(x/R),v=Math.floor(y/R),w=ni+2+gc;
  if(!Number.isSafeInteger(x)||!Number.isSafeInteger(y)||u<0||v<0||u>=w||v>=w||t<0||t>1||gc>=80000000)throw Error("physical topology");
  if(buf){buf[3*used]=u;buf[3*used+1]=v;buf[3*used+2]=t;if(++used===65536)flush();}
  gc++;ac+=t;return w*R+(t?(x%R)&(y%R):(x%R)^(y%R));
 }
 const xor=(x,y)=>gate(x,y,0),and=(x,y)=>gate(x,y,1),add=(x,y)=>x.map((z,i)=>xor(z,y[i])),zero=Array(128).fill(0),one=zero.slice();one[0]=R+mask;
 const take=()=>{const v=Array.from({length:128},(_,i)=>(at+i+2)*R+raw[at+i]);at+=128;return v;};
 const rs=Array.from({length:k},()=>take().concat(take())),alpha=Array.from({length:a},take),rows=Array.from({length:q},()=>Array.from({length:L},take));
 ck(at===ni,"input consumption");
 function apply(p,v){const w=v.slice();for(const [i,j] of p.gate_pairs)w.push(xor(w[i],w[j]));return p.outputs.map(i=>i<0?0:w[i]);}
 function encode(x){enc++;const v=apply(crt.input,x);return crt.local.flatMap(b=>apply(b.a,v.slice(b.offset,b.offset+b.bits)));}
 function decode(x){dec++;return apply(crt.out,crt.local.flatMap(b=>apply(b.d,x.slice(b.start,b.start+b.terms))));}
 function bmul(x,y){base++;const a=encode(x),b=encode(y);return decode(a.map((v,i)=>and(v,b[i])));}
 function smul(x,y){scalar++;base+=2;const e=encode(y);return [x.slice(0,128),x.slice(128)].flatMap(v=>decode(encode(v).map((w,i)=>and(w,e[i]))));}
 function fmul(x,y){full++;const w=new Float64Array(n+g);w.set(x);w.set(y,256);for(let i=0;i<g;i++)w[n+i]=gate(w[primRows[3*i]],w[primRows[3*i+1]],primRows[3*i+2]);return Array.from(w.subarray(w.length-o));}
 // High-to-low static prefix tree: keep exact low-bit indexing and prune only absent public slots.
 const weights=Array(q);let rowWeightProducts=0;
 function visit(w,d,start){
  if(d<0){weights[start]=w;return;}
  const h=1<<d,r=alpha[d],both=start+h<q,root=w===one;
  if(root){const lo=add(one,r);visit(lo,d-1,start);if(both)visit(r,d-1,start+h);return;}
  rowWeightProducts++;
  if(both){const hi=bmul(w,r);visit(add(w,hi),d-1,start);visit(hi,d-1,start+h);}
  else visit(bmul(w,add(one,r)),d-1,start);
 }
 visit(one,a-1,0);ck(weights.every(x=>x.length===128),"weights");
 const ew=weights.map(encode),sums=[];
 // Each CRT term's products are accumulated in GF(2); decode only the sum.
 for(let j=0;j<L;j++){
  let acc=null;
  for(let i=0;i<q;i++){const e=encode(rows[i][j]);base++;const p=e.map((v,z)=>and(v,ew[i][z]));acc=acc===null?p:add(acc,p);}
  sums.push(decode(acc));
 }
 let lane=sums,first=true;
 for(let i=0;i<k;i++){
  const next=[];
  for(let j=0;j<lane.length;j+=2){
   const lo=lane[j],hi=lane[j+1],diff=hi?add(lo,hi):lo;
   next.push(first?add(lo.concat(zero),smul(rs[i],diff)):add(lo,fmul(rs[i],diff)));
  }
  lane=next;first=false;
 }
 ck(lane.length===1&&lane[0].length===256,"fold output");const out=lane[0];
 ck(ac===base*675+full*1443,"nonlinear count");
 for(let l=0;l<16;l++){
  for(let j=0;j<L;j++)for(let i=0;i<128;i++)ck(((sums[j][i]%R)>>l&1)===Number(cases[l].sums[j]>>BigInt(i)&1n),"column parity");
  for(let i=0;i<256;i++)ck(((out[i]%R)>>l&1)===Number(cases[l].expected>>BigInt(i)&1n),"enforced parity");
 }
 const pack=(n,fn)=>{const b=new Uint8Array(Math.ceil(n/8));for(let i=0;i<n;i++)b[i>>3]|=fn(i)<<(i&7);return b;};
 const fixtures=cases.map((_,l)=>({input:pack(ni,i=>raw[i]>>l&1),output:pack(no,i=>(out[i]%R)>>l&1)}));
 flush();if(emit)emit.end({inputs:ni,outputs:out.map(x=>Math.floor(x/R)),gates:gc,ands:ac,fixtures});
 const oldFull=2**k-1,oldScalar=L,oldBase=q*L+(2**a-1),oldAnds=oldFull*1443+oldScalar*1350+oldBase*675;
 return {receipt:{schema:"pqgc01b-enforced-sum/v37",level,q,L,k,a,inputs:ni,outputs:no,gates:gc,ands:ac,xors:gc-ac,serialized_bytes:24+4*no+12*gc,conditional_ciphertext_bytes:16*ac,row_weight_products:rowWeightProducts,base_calls:base,scalar_calls:scalar,full_calls:full,crt_encodes:enc,crt_decodes:dec,crt_encode_xors:crt.encodeXors,crt_decode_xors:crt.decodeXors,fixtures:16,column_bit_checks:16*128*L,output_bit_checks:4096,assertions,old_factored_ledger:{base_only:oldBase,full:oldFull,scalar:oldScalar,ands:oldAnds},conditional_saving_bytes:16*(oldAnds-ac)},fixtures};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [mode,dir,full]=process.argv.slice(2);if(!["0","1","2","all","fixtures"].includes(mode)||!dir||(!full&&mode!=="fixtures"))throw Error("usage: enforced_sum_v37.mjs 0|1|2|all|fixtures OUT_DIR GF256_BRISTOL");mkdirSync(dir,{recursive:true});
 if(new Uint8Array(new Uint32Array([1]).buffer)[0]!==1)throw Error("little endian required");
 const x=fixtures37(loadBinding(),claimFixtures(loadConnectedFixtures().rows),claimBinding,claimReference),sha=b=>createHash("sha256").update(b).digest("hex"),hex=b=>Buffer.from(b).toString("hex");
 if(mode==="all"||mode==="fixtures")writeFileSync(join(dir,"v37-connected-fixtures.json"),JSON.stringify({schema:"pqgc01b-v37-connected-fixtures/v1",rows:x.rows.map((r,i)=>({trial:i,accept:r.accept,input_hex:hex(r.input),output_hex:hex(r.output),old_input_hex:hex(r.oldInput),input_sha256:sha(r.input),expected_output_sha256:sha(r.output)}))},null,2)+"\n");
 if(mode!=="fixtures"){
 const crt=crtPlan37(mixed675(),compileLinear),raw=readFileSync(full,"utf8"),results=[];
 for(const m of x.plan.modules.filter(m=>mode==="all"||m.level===Number(mode))){let fd,bytes=0;const name="enforced-l"+m.level;
  const write=b=>{let at=0;while(at<b.length){const n=writeSync(fd,b,at,b.length-at);if(n<=0)throw Error("short write");at+=n;}bytes+=b.length;};
  const sink={begin(ni,no){fd=openSync(join(dir,name+".pqgcpb"),"w");write(Buffer.alloc(24+4*no));},gates(g){write(Buffer.from(g.buffer,g.byteOffset,g.byteLength));},end(r){const h=Buffer.alloc(24+4*r.outputs.length);h.write("PQGCPB01");[r.inputs,r.outputs.length,r.gates,r.ands].forEach((v,i)=>h.writeUInt32LE(v,8+4*i));r.outputs.forEach((v,i)=>h.writeUInt32LE(v,24+4*i));if(bytes!==h.length+12*r.gates||writeSync(fd,h,0,h.length,0)!==h.length)throw Error("header/size");closeSync(fd);}};
  const z=buildLane37(m,x.cases[m.level],crt,raw,sink);writeFileSync(join(dir,name+"-fixtures.json"),JSON.stringify({schema:"pqgc01b-enforced-sum-fixtures/v37",mode:name,rows:z.fixtures.map((f,i)=>({trial:i,input_hex:hex(f.input),output_hex:hex(f.output),input_sha256:sha(f.input),expected_output_sha256:sha(f.output)}))},null,2)+"\n");results.push(z.receipt);
 }
 console.log(JSON.stringify(mode==="all"?results:results[0],null,2));
 }
}
