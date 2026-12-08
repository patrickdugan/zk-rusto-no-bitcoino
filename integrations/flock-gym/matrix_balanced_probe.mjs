import {writeFileSync} from "node:fs";
function compile() {
 const N=16384, ZERO=0xffffffff, IV=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a], PERM=[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8], LANES=[[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],[0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]];
 let assertions=0;
 function ck(ok,msg){if(!ok)throw Error(msg);assertions++;}
 class Dag{
  constructor(n){this.n=n;this.g=[];this.memo=new Map();}
  xor(a,b){if(a===ZERO)return b;if(b===ZERO)return a;if(a===b)return ZERO;if(a>b)[a,b]=[b,a];const k=a*2**26+b;if(a>=2**26||b>=2**26)throw Error("wire limit");let id=this.memo.get(k);if(id!==undefined)return id;id=this.n+this.g.length;this.g.push([a,b]);this.memo.set(k,id);return id;}
  sum(...v){return v.reduce((a,b)=>this.xor(a,b),ZERO);}
 }
 function prune(d,outputs){
  const live=new Uint8Array(d.n+d.g.length);
  for(const o of outputs)for(const w of o)if(w!==ZERO)live[w]=1;
  for(let i=d.g.length-1;i>=0;i--)if(live[d.n+i]){const [a,b]=d.g[i];live[a]=live[b]=1;}
  const ids=new Uint32Array(live.length);ids.fill(ZERO);for(let i=0;i<d.n;i++)ids[i]=i;
  const gates=[];for(let i=0;i<d.g.length;i++)if(live[d.n+i]){const [a,b]=d.g[i];ids[d.n+i]=d.n+gates.length;gates.push([ids[a],ids[b]]);}
  return {n:d.n,gates,outputs:outputs.map(o=>o.map(w=>w===ZERO?ZERO:ids[w]))};
 }
 function transpose(f,sets,share){
  if(share){
   const d=new Dag(f.n);
   const out=sets.map(s=>transOne(f,s,d));return prune(d,out);
  }
  const gates=[],outputs=[];
  for(const s of sets){
   const d=new Dag(f.n),p=prune(d,[transOne(f,s,d)]);
   const offset=gates.length,remap=w=>w===ZERO||w<f.n?w:w+offset;
   gates.push(...p.gates.map(([a,b])=>[remap(a),remap(b)]));outputs.push(p.outputs[0].map(remap));
  }
  return {n:f.n,gates,outputs};
 }
 function transOne(f,s,d){
  const adj=new Uint32Array(f.n+f.gates.length);adj.fill(ZERO);
  function push(i,w){if(i!==ZERO)adj[i]=d.xor(adj[i],w);}
  s.forEach((node,i)=>push(node,i));
  for(let i=f.gates.length-1;i>=0;i--){const w=adj[f.n+i];if(w!==ZERO){const [a,b]=f.gates[i];push(a,w);push(b,w);}}
  return Array.from(adj.subarray(0,f.n));
 }
 function evaluate(p,inputs){
  const w=inputs.slice();for(const [a,b] of p.gates){if(a>=w.length||b>=w.length)throw Error("topology");w.push(w[a]^w[b]);}
  return p.outputs.map(o=>o.map(i=>i===ZERO?0n:w[i]));
 }
 function stats(p){const ds=Array(p.n).fill(0);for(const [a,b] of p.gates)ds.push(1+Math.max(ds[a],ds[b]));let depth=0;for(const o of p.outputs)for(const x of o)if(x!==ZERO)depth=Math.max(depth,ds[x]);return {word_xors:p.gates.length,bit_xors:128*p.gates.length,depth,nonfree_gates:0,serialized_bytes:40+8*p.gates.length+4*p.outputs.reduce((s,o)=>s+o.length,0)};}
 let state=0xc0de011b;function rnd(){state^=state<<13;state^=state>>>17;state^=state<<5;return state>>>0;}
 const field=()=>BigInt(rnd())|(BigInt(rnd())<<32n)|(BigInt(rnd())<<64n)|(BigInt(rnd())<<96n);
 // Complete basis-pair transpose checks for independently chosen small DAGs.
 let microcases=0,basisPairs=0;
 for(const n of [1,2,3,7,16,31])for(let t=0;t<6;t++){
  const d=new Dag(n);
  for(let i=0;i<6*n;i++){const m=n+d.g.length;d.xor(rnd()%m,rnd()%m);}
  const m=n+d.g.length;
  const outputs=Array.from({length:2},()=>Array.from({length:n},(_,i)=>i%5===0?ZERO:rnd()%m));
  const f=prune(d,outputs),p=transpose(f,f.outputs,true),q=transpose(f,f.outputs,false);
  for(let j=0;j<n;j++){
   const x=Array.from({length:n},(_,i)=>i===j?1n:0n),a=evaluate(f,x),b=evaluate(p,x),c=evaluate(q,x);
   ck(b.every((v,k)=>v.every((w,i)=>w===c[k][i])),"shared/unshared");
   for(let i=0;i<n;i++){
    const y=Array.from({length:n},(_,k)=>k===i?1n:0n),at=evaluate(p,y);
    for(let k=0;k<2;k++){ck(a[k][i]===at[k][j],"transpose basis pair");basisPairs++;}
   }
  }
  microcases++;
 }
 // Exact Option-F layout, including all auxiliary carry products as independent
 // input slots. This builds the binary A and B linear maps, not BLAKE3 itself.
 const d=new Dag(N), A=Array(N).fill(ZERO),B=Array(N).fill(ZERO);
 const c1rows=g=>g<2?30:g<4?29:31;
 const base=[1408];for(let g=0;g<56;g++)base.push(base[g]+122+31+c1rows(g));
 const pin=base[56];ck(pin===11706,"pin");
 const word=b=>Array.from({length:32},(_,i)=>b+i);
 const kword=k=>Array.from({length:32},(_,i)=>((k>>>i)&1)?pin:ZERO);
 const wx=(a,b)=>a.map((x,i)=>d.xor(x,b[i]));
 const rot=(a,k)=>a.map((_,i)=>a[(i+k)%32]);
 function put(i,a,b){ck(A[i]===ZERO&&B[i]===ZERO,"row duplicate");A[i]=a;B[i]=b;}
 function add(x,y,b){
  const out=[];let c=ZERO;
  for(let i=0;i<32;i++){
   const a=d.xor(x[i],c),v=d.xor(y[i],c);out.push(d.sum(x[i],y[i],c));
   if(i<31){put(b+i,a,v);c=d.xor(c,b+i);}
  }return out;
 }
 function fused(x,y,m,b,r){
  const out=[];let c=ZERO;
  for(let i=0;i<31;i++)put(b+i,d.xor(x[i],m[i]),d.xor(y[i],m[i]));
  for(let i=0;i<32;i++){
   const p=d.sum(x[i],y[i],m[i]),bw=i?d.xor(b+i-1,m[i-1]):ZERO;
   out.push(d.sum(p,bw,c));
   if(i>=1&&i<=30){put(r+i-1,d.xor(p,c),d.xor(bw,c));c=d.xor(c,r+i-1);}
  }return out;
 }
 function constadd(k,y,b,n){
  const t=31-n;let c=ZERO;const kw=kword(k),out=[];
  ck(t>=1&&((k>>> (t-1))&1)===1&&(k&((1<<(t-1))-1))===0,"constant carry seed");
  for(let i=0;i<32;i++){
   if(i===t)c=y[t-1];
   out.push(d.sum(y[i],kw[i],c));
   if(i>=t&&i<31){put(b+i-t,d.xor(kw[i],c),d.xor(y[i],c));c=d.xor(c,b+i-t);}
  }return out;
 }
 put(pin,pin,pin);
 for(const [b,l] of [[0,256],[512,512],[1024,128]])for(let i=0;i<l;i++)put(b+i,b+i,pin);
 let s=Array.from({length:16},(_,i)=>i<8?word(i*32):i<12?kword(IV[i-8]):word(1024+(i-12)*32));
 let perm=Array.from({length:16},(_,i)=>i);
 for(let r=0;r<7;r++){
  for(let j=0;j<8;j++){
   const g=r*8+j,[a,b,c,e]=LANES[j],x=s[a],y=s[b],z=s[c],w=s[e],mx=word(512+32*perm[2*j]),my=word(512+32*perm[2*j+1]),p=base[g],n=c1rows(g);
   const a1=fused(x,y,mx,p,p+31),d1=rot(wx(w,a1),16),c1=g<4?constadd(IV[g],d1,p+61,n):add(z,d1,p+61),b1=rot(wx(y,c1),12);
   const a2=fused(a1,b1,my,p+61+n,p+92+n),d2=rot(wx(d1,a2),8),c2=add(c1,d2,p+122+n),b2=rot(wx(b1,c2),7);
   s[a]=a2;s[b]=b2;s[c]=c2;s[e]=d2;
  }perm=PERM.map(i=>perm[i]);
 }
 for(let j=0;j<8;j++)for(let i=0;i<32;i++){
  put(256+32*j+i,d.xor(s[j][i],s[j+8][i]),pin);
  put(1152+32*j+i,d.xor(s[j+8][i],32*j+i),pin);
 }
 const forward=prune(d,[A,B]), separate=transpose(forward,forward.outputs,false),shared=transpose(forward,forward.outputs,true);
 const fstats=stats(forward),sepstats=stats(separate),shstats=stats(shared);
 ck(forward.outputs.every(x=>x.length===N),"outputs");
 const best=shstats.word_xors<=sepstats.word_xors?shared:separate;
 // Exact adjoint dot checks for random binary z and independent 128-bit
 // row weights; also verify both transposed schedules on identical inputs.
 for(let t=0;t<12;t++){
  const z=Array.from({length:N},(_,i)=>t===0?0n:t===1?1n:t===2?BigInt(i===pin):BigInt(rnd()&1)),u=Array.from({length:N},field);
  const f=evaluate(forward,z),a=evaluate(shared,u),b=evaluate(separate,u);
  for(let k=0;k<2;k++){
   ck(a[k].every((v,i)=>v===b[k][i]),"full transpose schedule parity");
   let l=0n,r=0n;for(let i=0;i<N;i++){if(f[k][i]===1n)l^=u[i];if(z[i]===1n)r^=a[k][i];}
   ck(l===r,"full adjoint dot identity");
  }
 }
 return {forward,best,receipt:{schema:"pqgc01b-expression-transpose/v1",matrix_width:N,pin,assertions,microcases,complete_small_basis_pairs:basisPairs,full_dot_cases:24,forward:fstats,separate:sepstats,shared:shstats,selected:best===shared?"shared":"separate",v10_word_xors:10471560,scope:"Source-derived Option-F expression DAG, auxiliary slots independent. Local transpose identity and parity checks; native exact all-row/all-column checks against upstream matrices required."}};
}
function write(p,path){
 const len=40+8*p.gates.length+4*(p.outputs[0].length+p.outputs[1].length);
 const b=Buffer.alloc(len);b.write("PQGCDAG1",0,"ascii");
 [p.n,p.gates.length,p.outputs[0].length,p.outputs[1].length].forEach((v,i)=>b.writeBigUInt64LE(BigInt(v),8+8*i));
 let off=40;for(const [a,c] of p.gates){b.writeUInt32LE(a,off);b.writeUInt32LE(c,off+4);off+=8;}
 for(const o of p.outputs)for(const w of o){b.writeUInt32LE(w,off);off+=4;}
 if(off!==len)throw Error("serialization");writeFileSync(path,b);
}

function balanced(forward,reference){
 const ZERO=0xffffffff,N=forward.n;
 let gates=[],depth=Array(N).fill(0),memo=new Map();
 function xor(a,b){if(a===ZERO)return b;if(b===ZERO)return a;if(a===b)return ZERO;if(a>b)[a,b]=[b,a];let key=a*2**26+b;if(memo.has(key))return memo.get(key);let id=N+gates.length;if(id>=2**26)throw Error("wire limit");gates.push([a,b]);depth.push(1+Math.max(depth[a],depth[b]));memo.set(key,id);return id;}
 function combine(xs){
  if(!xs||xs.length===0)return ZERO;
  const odd=new Set();for(const w of xs){if(w===ZERO)continue;if(odd.has(w))odd.delete(w);else odd.add(w);}
  const q=[...odd];const cmp=(a,b)=>depth[a]-depth[b]||a-b;
  // Greedy combine earliest-ready pairs, with deterministic tie-breaking.
  // Reinsert using binary search; q is bounded by forward fanout.
  q.sort(cmp);
  while(q.length>1){const a=q.shift(),b=q.shift(),c=xor(a,b);if(c===ZERO)continue;const i=q.indexOf(c);if(i>=0){q.splice(i,1);continue;}let lo=0,hi=q.length;while(lo<hi){const m=(lo+hi)>>1;if(cmp(q[m],c)<0)lo=m+1;else hi=m;}q.splice(lo,0,c);}
  return q.length?q[0]:ZERO;
 }
 let outputs=[];
 for(const o of forward.outputs){
  let pending=Array(N+forward.gates.length);
  function push(i,w){if(i===ZERO||w===ZERO)return;if(!pending[i])pending[i]=[];pending[i].push(w);}
  o.forEach((w,i)=>push(w,i));
  for(let i=forward.gates.length-1;i>=0;i--){const w=combine(pending[N+i]);const [a,b]=forward.gates[i];push(a,w);push(b,w);}
  outputs.push(Array.from({length:N},(_,i)=>combine(pending[i])));
 }
 // Reclaim XOR gates canceled during subsequent parity reductions.
 const live=new Uint8Array(N+gates.length);for(const o of outputs)for(const w of o)if(w!==ZERO)live[w]=1;
 for(let i=gates.length-1;i>=0;i--)if(live[N+i]){const [a,b]=gates[i];live[a]=live[b]=1;}
 const ids=new Uint32Array(live.length);ids.fill(ZERO);for(let i=0;i<N;i++)ids[i]=i;
 const compact=[];for(let i=0;i<gates.length;i++)if(live[N+i]){const [a,b]=gates[i];ids[N+i]=N+compact.length;compact.push([ids[a],ids[b]]);}
 outputs=outputs.map(o=>o.map(w=>w===ZERO?ZERO:ids[w]));
 const plan={n:N,gates:compact,outputs};
 function stats(p){const d=Array(p.n).fill(0);for(const [a,b] of p.gates){if(a>=d.length||b>=d.length||a===b)throw Error("topology");d.push(1+Math.max(d[a],d[b]));}let dep=0;for(const o of p.outputs)for(const w of o)if(w!==ZERO)dep=Math.max(dep,d[w]);return {word_xors:p.gates.length,bit_xors:p.gates.length*128,depth:dep,serialized_bytes:40+8*p.gates.length+4*p.outputs.reduce((s,o)=>s+o.length,0)};}
 function evaluate(p,u){let w=u.slice();for(const [a,b] of p.gates)w.push(w[a]^w[b]);return p.outputs.map(o=>o.map(v=>v===ZERO?0n:w[v]));}
 let seed=0xc0de012b;function rnd(){seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return seed>>>0;}
 let assertions=0;for(let t=0;t<16;t++){const u=Array.from({length:N},(_,i)=>t===0?0n:t===1?1n:t===2?BigInt(i===11706):(BigInt(rnd())|(BigInt(rnd())<<32n)|(BigInt(rnd())<<64n)|(BigInt(rnd())<<96n)));let a=evaluate(reference,u),b=evaluate(plan,u);for(let k=0;k<a.length;k++)for(let i=0;i<N;i++){if(a[k][i]!==b[k][i])throw Error("balanced parity");assertions++;}}
 return {plan,receipt:{schema:"pqgc01b-balanced-transpose/v1",matrix_width:N,baseline:stats(reference),balanced:stats(plan),numeric_cases:16,output_assertions:assertions,scope:"Exact static reverse accumulation using depth-aware XOR reductions; complete upstream symbolic parity is a separate hosted gate."}};
}
const r=compile();const b=balanced(r.forward,r.best);
if(process.argv[2]){write(r.forward,process.argv[2]+"/matrix_forward_dag.bin");write(r.best,process.argv[2]+"/matrix_transpose_dag.bin");write(b.plan,process.argv[2]+"/matrix_balanced_dag.bin");}
console.log(JSON.stringify(b.receipt,null,2));
