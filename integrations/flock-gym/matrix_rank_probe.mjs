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

function rankPlans(p){
 const N=p.n,Z=0xffffffff,vals=Array.from({length:N},(_,i)=>1n<<BigInt(i));
 for(const [a,b] of p.gates)vals.push(vals[a]^vals[b]);
 const A=p.outputs[0].map(w=>w===Z?0n:vals[w]),B=p.outputs[1].map(w=>w===Z?0n:vals[w]);
 function pivot(row){const s=row.toString(16);return 4*(s.length-1)+Math.floor(Math.log2(parseInt(s[0],16)));}
 function form(i){return i&1?B[i>>1]:A[i>>1];}
 const plans=[],sweep=[];
 for(let k=0;k<=5;k++){
  const width=64<<k,retain=k===0||k===2;
  let rank=0,active=0,elimination_xors=0,refs=0,max_terms=0,verified_forms=0;
  const blocks=[];
  for(let h=0;h<N/width;h++){
   const piv=new Map(),basis=[],basisForms=[],weights=[];
   for(let j=0;j<2*width;j++){
    const id=2*h*width+j,orig=form(id);
    let row=orig,expr=0n;
    while(row){
     const q=pivot(row),t=piv.get(q);
     if(!t){
      if(retain){const bit=1n<<BigInt(basis.length);piv.set(q,[row,expr^bit]);basis.push(id);basisForms.push(orig);weights.push([]);expr=bit;}
      else{piv.set(q,[row,0n]);basis.push(id);}
      break;
     }
     row^=t[0];if(retain)expr^=t[1];elimination_xors++;
    }
    if(retain){
     let reconstruct=0n,terms=0;
     while(expr){const bit=expr&-expr,b=bit.toString(2).length-1;reconstruct^=basisForms[b];weights[b].push(j);expr^=bit;terms++;}
     if(reconstruct!==orig)throw Error("exact basis relation");
     refs+=terms;max_terms=Math.max(max_terms,terms);verified_forms++;
    }
   }
   rank+=basis.length;if(basis.length)active++;
   if(retain)blocks.push({h,basis,weights});
  }
  const inner=2*64*((1<<k)-1),outerEq=(1<<(8-k))-2,scaled=64,body=rank+active+inner+outerEq+scaled+1;
  const row={k,width,rank,active,elimination_xors,inner_products:inner,outer_eq_products:outerEq,alpha_products:scaled,pin_products:1,body_products:body,old_body_products:22597,savings:22597-body};
  sweep.push(row);
  if(retain){
   if(verified_forms!==2*N||refs<rank)throw Error("coverage");
   const count={...row,coefficient_refs:refs,coefficient_word_xors:refs-rank,coefficient_bit_xors:128*(refs-rank),max_dependency_terms:max_terms,verified_forms};
   plans.push({k,width,blocks,receipt:count});
  }
 }
 const min=sweep.reduce((a,b)=>a.body_products<=b.body_products?a:b);if(min.k!==2)throw Error("registered slice selection");
 // Independently evaluate the coefficient contraction on small exact fields.
 // Real plan equality follows from full symbolic reconstruction; test all
 // slice forms with arbitrary 128-bit marginal words from the verified DAG.
 let st=0xc0de015b;const rnd=()=>{st^=st<<13;st^=st>>>17;st^=st<<5;return st>>>0};
 const field=()=>BigInt(rnd())|(BigInt(rnd())<<32n)|(BigInt(rnd())<<64n)|(BigInt(rnd())<<96n);
 const P=(1n<<128n)|0x87n;
 function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r}
 function eq(point){let a=[1n];for(const t of point){const h=a.map(x=>mul(x,t));a=a.map((x,i)=>x^h[i]).concat(h)}return a;}
 let numeric=0;
 for(let t=0;t<4;t++){
  const u=Array.from({length:N},(_,i)=>t===0?0n:t===1?BigInt(i===11706):field());
  const v=u.slice();for(const [a,b] of p.gates)v.push(v[a]^v[b]);
  const m=p.outputs.map(o=>o.map(w=>w===Z?0n:v[w]));
  const z=Array.from({length:64},field),point=Array.from({length:8},(_,i)=>t===2&&i===0?0n:t===3&&i===1?1n:field());
  const alpha=t===0?0n:t===1?1n:field(),beta=field(),pin=11706;
  const high=eq(point);let expected=0n;
  for(let h=0;h<256;h++){let w=0n;for(let s=0;s<64;s++){const c=64*h+s;let a=mul(alpha,m[0][c])^m[1][c];if(c===pin)a^=beta;w^=mul(a,z[s]);}expected^=mul(w,high[h]);}
  for(const pl of plans){
   const inner=eq(point.slice(0,pl.k)),outer=eq(point.slice(pl.k)),weights=[];
   for(let h=0;h<inner.length;h++)for(const zz of z){const b=mul(zz,inner[h]);weights.push(mul(alpha,b),b);}
   let actual=0n;
   for(const b of pl.blocks){let sum=0n;
    for(let i=0;i<b.basis.length;i++){
     const id=b.basis[i],q=b.weights[i].reduce((x,j)=>x^weights[j],0n);
     sum^=mul(m[id&1][id>>1],q);
    }
    if(Math.floor(pin/pl.width)===b.h)sum^=mul(beta,weights[2*(pin%pl.width)+1]);
    actual^=mul(sum,outer[b.h]);
   }
   if(actual!==expected)throw Error("numeric contraction parity");
   numeric++;
  }
 }
 return {plans,receipt:{schema:"pqgc01b-joint-slice-rank/v1",matrix_width:N,skip_width:64,sweep,selected_k:2,plans:plans.map(p=>p.receipt),numeric_contractions:numeric,scope:"Source-derived certified transpose; exact basis relations per slice, prospective multiplication and coefficient-XOR counts. Native owning-CSC certification required."}};
}
function writePlan(p,path){
 // Magic, width, blocks; for each block rank, followed by basis ID,
 // number of coefficient references, then local u32 indices.
 let len=24;
 for(const b of p.blocks){len+=4;for(const w of b.weights)len+=8+4*w.length;}
 const buf=Buffer.alloc(len);buf.write("PQGCRNK1",0,"ascii");buf.writeBigUInt64LE(BigInt(p.width),8);buf.writeBigUInt64LE(BigInt(p.blocks.length),16);
 let off=24;for(const b of p.blocks){buf.writeUInt32LE(b.basis.length,off);off+=4;for(let i=0;i<b.basis.length;i++){buf.writeUInt32LE(b.basis[i],off);buf.writeUInt32LE(b.weights[i].length,off+4);off+=8;for(const r of b.weights[i]){buf.writeUInt32LE(r,off);off+=4;}}}
 if(off!==len)throw Error("rank plan length");writeFileSync(path,buf);
}
const r=rankPlans(compile().best);
if(process.argv[2])for(const p of r.plans)writePlan(p,process.argv[2]+"/matrix_rank_"+p.width+".bin");
console.log(JSON.stringify(r.receipt,null,2));
