import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {loadBinding} from "./bind_residual_v33.mjs";
import {loadConnectedFixtures} from "./connected_fixtures_v35.mjs";
import {claimBinding,claimReference,claimFixtures} from "./running_claim_v36.mjs";
import {binding37,fixtures37,laneReference} from "./enforced_sum_v37.mjs";
export function binding38(res,old,capRows){
 const start=old.globalInputs,levels=[];let at=start;
 const range=(s,n)=>Array.from({length:n},(_,i)=>s+i);
 const uses=new Uint8Array(start+303872);uses.fill(1,0,start);
 let checkCount=0;const ck=(x,m)=>{if(!x)throw Error(m);checkCount++;};
 for(const a of capRows.filter(x=>x.profile==="slim")){
  const m=old.modules[a.level],r=res.modules[a.level],C=a.cap_depth,K=a.cap_nodes,p=a.path_depth,q=a.q,d=a.d,leaf=a.leaf_bytes;
  ck(q===m.q&&leaf===16*m.L&&K===2**C&&p===d-C,"level shape");
  const capStart=at;at+=K*256;const pathStart=at;at+=q*p*256;let queryAt=r.query_start;
  const slots=a.summand_depths.flatMap(c=>Array.from({length:2**c},(_,j)=>({c,j}))).map((z,i)=>{
   const low=d-z.c,slot={i,c:z.c,j:z.j,low,queryStart:queryAt,rowStart:m.rowStart+i*leaf*8,pathStart:pathStart+i*p*256,capBits:C-z.c};queryAt+=low;
   ck(low>=p&&slot.queryStart+low<=19396&&slot.rowStart+leaf*8<=start,"input range");
   for(const id of range(slot.rowStart,leaf*8).concat(range(slot.queryStart,low),range(slot.pathStart,p*256)))uses[id]++;
   return slot;
  });
  ck(slots.length===q&&queryAt===r.query_start+r.query_bits&&slots.slice(0,K).every((x,i)=>x.c===C&&x.j===i),"query order");
  for(let i=capStart;i<capStart+K*256;i++)uses[i]++;
  levels.push({level:a.level,q,d,C,K,p,leafBytes:leaf,capStart,pathStart,queryBits:r.query_bits,capSelectAnds:a.cap_select_ands,slots});
 }
 ck(at===1241540&&at===uses.length,"global shape");
 let aliases=0;for(let i=0;i<uses.length;i++){ck(uses[i]===1||(i<start&&uses[i]===2),"binding coverage");if(uses[i]===2)aliases++;}
 ck(aliases===908740,"alias count");
 return {schema:"pqgc01b-merkle-binding/v38",oldInputs:start,inputs:at,sharedRowBits:907520,sharedQueryBits:1220,capBits:32768,siblingBits:271104,aliasChecks:checkCount,levels};
}
export function bits38(){
 const bit=(b,i)=>b[i>>3]>>(i&7)&1,set=(b,i,v)=>{if(v)b[i>>3]|=1<<(i&7);else b[i>>3]&=~(1<<(i&7));};
 const bytes=(b,s,n)=>{const x=new Uint8Array(n);const j=s>>3,k=s&7;for(let i=0;i<n;i++)x[i]=k?((b[j+i]>>k)|(b[j+i+1]<<(8-k)))&255:b[j+i];return x;};
 function put(b,s,x){for(let i=0;i<x.length*8;i++)set(b,s+i,bit(x,i));}
 function word(b,s,n=128){let x=0n;for(let i=0;i<n;i++)x|=BigInt(bit(b,s+i))<<BigInt(i);return x;}
 function putWord(b,s,x,n=128){for(let i=0;i<n;i++)set(b,s+i,Number(x>>BigInt(i)&1n));}
 const equal=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
 return {bit,set,bytes,put,word,putWord,equal};
}
export function hashes38(lib){
 const parent=lib.shape(true,64,64,4),toBytes=w=>Uint8Array.from(w.flatMap(x=>[x&255,x>>>8&255,x>>>16&255,x>>>24]));
 function join(a,b){const z=new Uint8Array(a.length+b.length);z.set(a);z.set(b,a.length);return z;}
 const pair=(x,y,dir)=>dir?join(y,x):join(x,y),hashPair=x=>toBytes(lib.reference(parent,x));
 function leaf(x){let cv=new Uint8Array(0),at=0;for(const s of lib.leafShapes(x.length)){const b=x.slice(at,at+s.live);at+=s.live;cv=toBytes(lib.reference(s,s.iv?b:join(cv,b)));}if(at!==x.length)throw Error("leaf consumption");return cv;}
 return {parent,join,pair,hashPair,leaf};
}
export function query38(s,slot,b){
 const {bit}=bits38();let low=0;for(let i=0;i<slot.low;i++)low|=bit(b,slot.queryStart+i)<<i;return (slot.j<<slot.low)|low;
}
export function referenceLevel38(lib,s,b){
 const {bytes,equal}=bits38(),h=hashes38(lib),pairs=[],caps=Array.from({length:s.K},(_,i)=>bytes(b,s.capStart+256*i,32));
 let independent=true,shared=true;
 for(const slot of s.slots){
  let idx=query38(s,slot,b),cv=h.leaf(bytes(b,slot.rowStart,s.leafBytes)),pair;
  for(let j=0;j<s.p;j++){pair=h.pair(cv,bytes(b,slot.pathStart+256*j,32),idx&1);idx>>=1;if(j+1<s.p)cv=h.hashPair(pair);}
  pairs.push(pair);
  if(!equal(h.hashPair(pair),caps[idx]))independent=false;
  if(slot.i<s.K){if(idx!==slot.i||!equal(h.hashPair(pair),caps[slot.i]))shared=false;}
  else if(!equal(pair,pairs[idx]))shared=false;
 }
 if(shared&&!independent)throw Error("shared implies independent");
 return {pairs,shared:+shared,independent:+independent};
}
export function makeFixtures38(lib,binding,oldPlan,oldFx,claimBinding,claimReference,laneReference){
 const {bit,set,bytes,put,word,putWord,equal}=bits38(),h=hashes38(lib),p=claimBinding(),positive=[],levelCases=[[],[],[]],combined=[];
 let st=0xc0de038b;function rand(){st^=st<<13;st^=st>>>17;st^=st<<5;return st>>>0;}
 const rndCV=()=>Uint8Array.from({length:32},()=>rand()&255);
 function repair(b,oldInput,target,levels){
  for(const l of levels){
   const m=oldPlan.modules[l],w=[];
   for(let i=0;i<m.inputs.length;i+=128){let x=0n;for(let k=0;k<128;k++)x|=BigInt(bit(b,m.inputs[i+k]))<<BigInt(k);w.push(x);}
   putWord(oldInput,oldPlan.removedStart+256*l,laneReference(m,w).value,256);
  }
  const w=()=>Array.from({length:133},(_,i)=>{let x=0n;for(let j=0;j<128;j++)x|=BigInt(bit(oldInput,p.claim_inputs[i*128+j]))<<BigInt(j);return x;});
  const delta=claimReference(w()).claim^target,old=word(oldInput,p.mutation_start,256);
  putWord(oldInput,p.mutation_start,old^delta,256);putWord(b,p.mutation_start-768,old^delta,256);
  if(claimReference(w()).claim!==target)throw Error("arithmetic repair");
 }
 let repeated=0;
 for(let t=0;t<8;t++){
  const f=oldFx.rows[2*t],b=new Uint8Array(Math.ceil(binding.inputs/8));b.set(f.input);const old=f.oldInput.slice();
  for(const s of binding.levels){
   const leaves=new Map(),seen=new Map(),layers=[leaves];
   for(const slot of s.slots){const i=query38(s,slot,b);let row=bytes(b,slot.rowStart,s.leafBytes);
    if(seen.has(i)){const x=seen.get(i);put(b,slot.rowStart,x);row=x;repeated++;}
    else{seen.set(i,row);leaves.set(i,h.leaf(row));}
   }
   for(let j=0;j<s.p;j++){
    const prev=layers[j],next=new Map(),parents=[...new Set([...prev.keys()].map(i=>i>>1))];
    for(const i of parents){const a=2*i,z=a+1;if(!prev.has(a))prev.set(a,rndCV());if(!prev.has(z))prev.set(z,rndCV());next.set(i,h.hashPair(h.join(prev.get(a),prev.get(z))));}layers.push(next);
   }
   if(layers[s.p].size!==s.K)throw Error("cap coverage");
   for(let i=0;i<s.K;i++)put(b,s.capStart+256*i,layers[s.p].get(i));
   for(const slot of s.slots){let i=query38(s,slot,b);for(let j=0;j<s.p;j++){put(b,slot.pathStart+256*j,layers[j].get(i^1));i>>=1;}}
  }
  const target=word(f.output,1,256);repair(b,old,target,[0,1,2]);positive.push({input:b,oldInput:old,output:f.output.slice(),target});
 }
 const kinds=["row","sibling","cap","query-path","secondary-row","cap","top-sibling","query-cap"];
 let queryMutations=0;
 for(const s of binding.levels)for(let t=0;t<8;t++){
  const f=positive[t],good=f.input,bad=good.slice(),kind=kinds[t],z=s.slots[t===4||t===7?s.K:0];let pos;
  if(kind==="row"||kind==="secondary-row")pos=z.rowStart+(t*17)% (s.leafBytes*8);
  else if(kind==="cap")pos=s.capStart+(t% s.K)*256+t;
  else if(kind==="sibling"||kind==="top-sibling")pos=z.pathStart+(kind==="top-sibling"?(s.p-1)*256:0)+t;
  else {pos=z.queryStart+(kind==="query-cap"?s.p:0);queryMutations++;if(pos>=z.queryStart+z.low)throw Error("query mutation range");}
  set(bad,pos,1-bit(bad,pos));levelCases[s.level].push({input:good,accept:1,kind:"honest",mutation:null},{input:bad,accept:0,kind,mutation:pos});
 }
 let repairedRows=0;
 for(let t=0;t<8;t++){
  const f=positive[t],out=f.output.slice();if((out[0]&1)!==1)throw Error("positive arithmetic");
  combined.push({input:f.input,oldInput:f.oldInput,output:out,arithmetic:1,auth:1,kind:"honest",level:null});
  const l=t%3,arithmeticOnly=t===3||t===7,b=(arithmeticOnly?f.input:levelCases[l][2*t+1].input).slice(),old=f.oldInput.slice();
  if(arithmeticOnly){const pos=p.mutation_start-768+t*19;set(b,pos,1-bit(b,pos));set(old,pos+768,1-bit(old,pos+768));}
  else if(kinds[t]==="row"||kinds[t]==="secondary-row"){repair(b,old,f.target,[l]);repairedRows++;}
  const reject=out.slice();reject[0]^=1;
  combined.push({input:b,oldInput:old,output:reject,arithmetic:+!arithmeticOnly,auth:+arithmeticOnly,kind:arithmeticOnly?"arithmetic":kinds[t],level:arithmeticOnly?null:l});
 }
 if(combined.some(f=>f.input.at(-1)>>4||f.oldInput.at(-1)>>4||f.output.at(-1)>>1))throw Error("padding");
 return {positive,levelCases,combined,repeated,queryMutations,repairedRows};
}
export function compiler38(lib){
 const cache=new Map();
 function template(s){const k=JSON.stringify(s);if(cache.has(k))return cache.get(k);const c=lib.compile(s),p=lib.parse(c.text),n=p.gates.length,rows=new Uint32Array(3*n);for(let i=0;i<n;i++){const [a,b,w,t]=p.gates[i];if(w!==p.ni+2+i)throw Error("template topology");rows[3*i]=a;rows[3*i+1]=b;rows[3*i+2]=+t;}const z={ni:p.ni,no:p.no,gates:n,ands:c.ands,rows,out:p.out};cache.set(k,z);return z;}
 function builder(ni,max){
  let n=0,ands=0;const rows=new Uint32Array(max*3),first=ni+2;
  function gate(a,b,t){const w=first+n;if(n>=max||a<0||b<0||a>=w||b>=w||!Number.isInteger(a)||!Number.isInteger(b)||(t!==0&&t!==1))throw Error("topology");rows[3*n]=a;rows[3*n+1]=b;rows[3*n+2]=t;n++;ands+=t;return w;}
  const xor=(a,b)=>gate(a,b,0),and=(a,b)=>gate(a,b,1);
  const range=(s,n)=>Array.from({length:n},(_,i)=>s+i);
  function apply(t,inputs){if(inputs.length!==t.ni)throw Error("arity");const w=new Uint32Array(t.ni+2+t.gates);w[1]=1;w.set(inputs,2);for(let i=0;i<t.gates;i++)w[t.ni+2+i]=gate(w[t.rows[3*i]],w[t.rows[3*i+1]],t.rows[3*i+2]);return t.out.map(x=>w[x]);}
  function finish(out){return {ni,no:out.length,gates:n,ands,xors:n-ands,rows:rows.subarray(0,3*n),out};}
  return {xor,and,range,apply,finish};
 }
 const parent=template(lib.shape(true,64,64,4));
 function prefix(s){
  const {leafBytes,p}=s,ni=8*leafBytes+p+256*p,ts=lib.leafShapes(leafBytes).map(template),max=ts.reduce((n,t)=>n+t.gates,0)+(p-1)*parent.gates+1024*p;
  const b=builder(ni,max),{range,xor,and,apply}=b;let cv=[],at=2;
  for(const t of ts){const len=t.ni-(cv.length?256:0);cv=apply(t,cv.concat(range(at,len)));at+=len;}
  if(at!==2+8*leafBytes)throw Error("leaf size");
  let pair=[];
  for(let j=0;j<p;j++){const d=at+j,sib=range(at+p+j*256,256),left=[],right=[];for(let k=0;k<256;k++){const t=and(xor(cv[k],sib[k]),d);left.push(xor(cv[k],t));right.push(xor(sib[k],t));}pair=left.concat(right);if(j+1<p)cv=apply(parent,pair);}
  const z=b.finish(pair);if(z.gates!==max||z.ands!==ts.reduce((n,t)=>n+t.ands,0)+(p-1)*parent.ands+256*p)throw Error("prefix ledger");return z;
 }
 function top(s,registered){
  const {K,q}=s,extra=s.slots.reduce((n,x)=>n+x.capBits,0),ni=256*K+512*q+extra,max=registered.shared.total_gates;
  const b=builder(ni,max),{range,xor,and,apply}=b;
  const cap=Array.from({length:K},(_,i)=>range(2+256*i,256)),pairs=Array.from({length:q},(_,i)=>range(2+256*K+512*i,512));
  let at=2+256*K+512*q;const memo=new Map();
  function reduce(a,f){while(a.length>1){const n=[];for(let i=0;i<a.length;i+=2)n.push(i+1<a.length?f(a[i],a[i+1]):a[i]);a=n;}return a[0];}
  const or=(a,b)=>xor(xor(a,b),and(a,b)),eq=(a,b)=>xor(reduce(a.map((x,i)=>xor(x,b[i])),or),1);
  const accepts=[];
  for(const slot of s.slots){const i=slot.i;
   if(i<K){if(slot.capBits!==0)throw Error("rep selector");accepts.push(eq(apply(parent,pairs[i]),cap[i]));continue;}
   let cur=pairs.slice(slot.j*2**slot.capBits,(slot.j+1)*2**slot.capBits);
   for(let j=0;j<slot.capBits;j++){const d=at++,next=[];for(let k=0;k<cur.length;k+=2){const a=cur[k],z=cur[k+1];next.push(a.map((x,l)=>{let t,key=j===0?x+"/"+z[l]:null;if(key!==null&&memo.has(key))t=memo.get(key);else{t=xor(x,z[l]);if(key!==null)memo.set(key,t);}return xor(x,and(t,d));}));}cur=next;}
   if(cur.length!==1)throw Error("top selection");accepts.push(eq(pairs[i],cur[0]));
  }
  if(at!==ni+2)throw Error("top arity");const z=b.finish([reduce(accepts,and)]);
  if(z.gates!==registered.shared.total_gates||z.ands!==registered.shared.and_gates)throw Error("top V26 parity");
  return z;
 }
 return {prefix,top};
}
export function evaluate38(p,input,workspace){
 if(input.length!==p.ni)throw Error("input");
 const v=workspace||new Uint16Array(p.ni+2+p.gates);v[0]=0;v[1]=65535;v.set(input,2);
 const a=p.rows,first=p.ni+2;
 for(let i=0,j=0;i<p.gates;i++,j+=3)v[first+i]=a[j+2]?v[a[j]]&v[a[j+1]]:v[a[j]]^v[a[j+1]];
 return Uint16Array.from(p.out,x=>v[x]);
}
export function runLevel38(lib,s,cases,reg,emit){
 const {bit}=bits38(),c=compiler38(lib),prefix=c.prefix(s),top=c.top(s,reg);
 const refs=cases.map(x=>referenceLevel38(lib,s,x.input));
 if(refs.some((r,i)=>r.shared!==cases[i].accept||r.independent!==cases[i].accept))throw Error("reference acceptance "+s.level);
 const packIds=ids=>{const a=new Uint16Array(ids.length);for(let i=0;i<ids.length;i++){let n=0;for(let l=0;l<16;l++)n|=bit(cases[l].input,ids[i])<<l;a[i]=n;}return a;};
 const range=(x,n)=>Array.from({length:n},(_,i)=>x+i),topInput=new Uint16Array(top.ni),work=new Uint16Array(prefix.ni+2+prefix.gates);
 let pairChecks=0,at=256*s.K;
 topInput.set(packIds(range(s.capStart,at)));
 const fragmentRows=[];
 for(const slot of s.slots){
  const ids=range(slot.rowStart,s.leafBytes*8).concat(range(slot.queryStart,s.p),range(slot.pathStart,s.p*256));
  const input=packIds(ids),out=evaluate38(prefix,input,work);
  for(let j=0;j<512;j++)for(let l=0;l<16;l++){if((out[j]>>l&1)!==bit(refs[l].pairs[slot.i],j))throw Error("physical pair parity");pairChecks++;}
  topInput.set(out,at);at+=512;
  if(slot.i===0){for(let l=0;l<16;l++){const packed=(n,f)=>{const b=new Uint8Array(Math.ceil(n/8));for(let i=0;i<n;i++)b[i>>3]|=f(i)<<(i&7);return b;};fragmentRows.push({input:packed(prefix.ni,i=>input[i]>>l&1),output:packed(512,i=>out[i]>>l&1)});}}
 }
 for(const slot of s.slots){const b=packIds(range(slot.queryStart+s.p,slot.capBits));topInput.set(b,at);at+=b.length;}
 if(at!==top.ni)throw Error("top binding");
 const out=evaluate38(top,topInput),actual=Array.from({length:16},(_,l)=>out[0]>>l&1);
 if(actual.some((x,i)=>x!==cases[i].accept))throw Error("physical top parity");
 const stats=p=>({inputs:p.ni,outputs:p.no,gates:p.gates,ands:p.ands,xors:p.xors,bytes:24+4*p.no+12*p.gates});
 const receipt={level:s.level,q:s.q,leafBytes:s.leafBytes,pathDepth:s.p,capNodes:s.K,prefix:stats(prefix),top:stats(top),expandedGates:s.q*prefix.gates+top.gates,expandedAnds:s.q*prefix.ands+top.ands,leafCompressions:s.q*Math.ceil(s.leafBytes/64),lowerParentCompressions:s.q*(s.p-1),topParentCompressions:s.K,parsedPairBitChecks:pairChecks,accepted:actual.filter(x=>x===1).length,rejected:actual.filter(x=>x===0).length,negativeKinds:cases.filter(x=>!x.accept).map(x=>x.kind)};
 if(emit)emit(s,prefix,top,fragmentRows,cases,refs);return {receipt,actual};
}
export function load38(){const lib=hashShapeLibrary(),read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8")),res=loadBinding(),cap=read("./cap_endpoints_v25_receipt.json").rows,reg=read("./top_share_v26_receipt.json").rows.filter(x=>x.profile==="slim"),oldPlan=binding37(res),binding=binding38(res,oldPlan,cap),old=fixtures37(res,claimFixtures(loadConnectedFixtures().rows),claimBinding,claimReference),f=makeFixtures38(lib,binding,oldPlan,old,claimBinding,claimReference,laneReference);return {lib,reg,binding,f};}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){const out=process.argv[2],mode=process.argv[3]||"all",x=load38(),sha=b=>createHash("sha256").update(b).digest("hex"),hex=b=>Buffer.from(b).toString("hex");if(!["all","0","1","2","fixtures"].includes(mode))throw Error("mode");if(out)mkdirSync(out,{recursive:true});
function net(name,p){const h=Buffer.alloc(24+4*p.no);h.write("PQGCPB01");[p.ni,p.no,p.gates,p.ands].forEach((v,i)=>h.writeUInt32LE(v,8+4*i));p.out.forEach((v,i)=>h.writeUInt32LE(v,24+4*i));const raw=Buffer.concat([h,Buffer.from(p.rows.buffer,p.rows.byteOffset,p.rows.byteLength)]);writeFileSync(join(out,name+".pqgcpb"),raw);}
function emit(s,p,t,fr,cases,refs){const name="merkle-l"+s.level;net(name+"-prefix",p);net(name+"-top",t);writeFileSync(join(out,name+"-prefix-fixtures.json"),JSON.stringify({schema:"pqgc01b-merkle-prefix-fixtures/v38",mode:name+"-prefix",rows:fr.map((r,i)=>({trial:i,input_hex:hex(r.input),output_hex:hex(r.output),input_sha256:sha(r.input),expected_output_sha256:sha(r.output)}))},null,2)+"\n");const {bytes}=bits38();writeFileSync(join(out,name+"-native-fixtures.json"),JSON.stringify({schema:"pqgc01b-merkle-native-fixtures/v38",level:s.level,rows:cases.map((r,i)=>({trial:i,accept:r.accept,kind:r.kind,input_sha256:sha(r.input),cap_hex:hex(bytes(r.input,s.capStart,s.K*32)),path_hex:hex(bytes(r.input,s.pathStart,s.q*s.p*32)),rows_hex:s.slots.map(z=>hex(bytes(r.input,z.rowStart,s.leafBytes))),queries:s.slots.map(z=>query38(s,z,r.input)),expected_pairs_hex:refs[i].pairs.map(hex)}))},null,2)+"\n");}
if(out&&(mode==="all"||mode==="fixtures")){writeFileSync(join(out,"v38-connected-fixtures.json"),JSON.stringify({schema:"pqgc01b-v38-connected-fixtures/v1",rows:x.f.combined.map((r,i)=>({trial:i,kind:r.kind,level:r.level,arithmetic:r.arithmetic,auth:r.auth,input_hex:hex(r.input),old_input_hex:hex(r.oldInput),output_hex:hex(r.output),input_sha256:sha(r.input),expected_output_sha256:sha(r.output)}))},null,2)+"\n");}
if(mode!=="fixtures"){const arms=x.binding.levels.filter(s=>mode==="all"||s.level===Number(mode)).map(s=>runLevel38(x.lib,s,x.f.levelCases[s.level],x.reg[s.level],out?emit:null).receipt);console.log(JSON.stringify(arms,null,2));}}
