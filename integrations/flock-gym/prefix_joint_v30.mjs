import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
export function jointPrefix(cols){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++;};
 function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
 function inv(a){ck(a!==0n,"nonzero inverse");let r=1n,e=M-1n;while(e){if(e&1n)r=mul(r,a);a=mul(a,a);e>>=1n;}return r;}
 function subspace(a,k){let r=1n;for(let i=0;i<1<<k;i++)r=mul(r,a^BigInt(i));return r;}
 ck(cols.length===9&&cols.every(x=>x.length===11),"native columns");
 for(let k=0;k<9;k++){const d=inv(subspace(1n<<BigInt(k),k));for(let b=0;b<11;b++)ck(cols[k][b]===mul(subspace(1n<<BigInt(b),k),d),"independent native normalized column");}
 const coeff=[];
 for(let j=0;j<8;j++){
   const tab=Array.from({length:8},(_,q)=>{const x=(j<<5)|(q<<2),c=Array.from({length:4},(_,i)=>{let v=1n;for(let b=0;b<11;b++)if(x>>b&1)v^=cols[i+2][b];return v});const v=[1n];for(let s=1;s<16;s++){const b=s&-s;v.push(mul(v[s^b],c[Math.log2(b)]));}return v.slice(1)});
   const original=tab.map(v=>v.slice());
   for(let b=0;b<3;b++)for(let q=0;q<8;q++)if(q>>b&1)for(let i=0;i<15;i++)tab[q][i]^=tab[q^(1<<b)][i];
   for(let q=0;q<8;q++)for(let i=0;i<15;i++){let v=0n;for(let s=q;;s=(s-1)&q){v^=tab[s][i];if(!s)break;}ck(v===original[q][i],"ANF inverse");}
   coeff.push(...tab);
 }
 const pack=v=>v.reduce((z,x,i)=>z|(x<<BigInt(128*i)),0n);
 const packed=coeff.map(pack),order=packed.map((x,i)=>i).sort((a,b)=>coeff[a].filter(x=>x).length-coeff[b].filter(x=>x).length||a-b);
 const basis=[],piv=new Map(),refs=[];
 for(const i of order){let x=packed[i],e=0n;while(x){const b=x&-x,p=piv.get(b);if(p){x^=p.x;e^=p.e}else{let z=1n<<BigInt(basis.length);basis.push(i);piv.set(b,{x,e:e^z});e=z;break;}}refs[i]=e;}
 for(let i=0;i<64;i++){let x=0n;for(let j=0;j<basis.length;j++)if(refs[i]>>BigInt(j)&1n)x^=packed[basis[j]];ck(x===packed[i],"binary coefficient certificate");}
 const fb=[],fp=new Map(),fr=[];
 for(const i of order){
   let x=coeff[i].slice(),e=Array(15).fill(0n);
   for(let j=0;j<15;j++){if(!x[j])continue;const p=fp.get(j);
    if(p){const k=x[j];x=x.map((v,h)=>v^mul(k,p.x[h]));e=e.map((v,h)=>v^mul(k,p.e[h]));}
    else{let norm=inv(x[j]),row=x.map(v=>mul(v,norm));let ex=e.map(v=>mul(v,norm));ex[fb.length]^=norm;fp.set(j,{x:row,e:ex});e.fill(0n);e[fb.length]=1n;fb.push(i);break;}
   }fr[i]=e;
 }
 for(let i=0;i<64;i++)for(let j=0;j<15;j++){let v=0n;for(let k=0;k<fb.length;k++)v^=mul(fr[i][k],coeff[fb[k]][j]);ck(v===coeff[i][j],"full-field coefficient certificate");}
 const mapCache=new Map();
 function map(c){if(mapCache.has(c))return mapCache.get(c);let rows=Array(128).fill(0n),x=c;for(let j=0;j<128;j++){for(let i=0;i<128;i++)if(x>>BigInt(i)&1n)rows[i]|=1n<<BigInt(j);x=mul(x,2n);}mapCache.set(c,rows);return rows;}
 const forms=v=>{const r=Array(128).fill(0n);for(let j=0;j<v.length;j++){if(!v[j])continue;const a=map(v[j]),shift=BigInt(128*j);for(let i=0;i<128;i++)r[i]^=a[i]<<shift;}return r;};
 const all=coeff.map(forms),full=all.flat(),reduced=basis.flatMap(i=>all[i]),fieldBasis=fb.flatMap(i=>all[i]),fieldRefs=fr.flatMap(v=>forms(v.slice(0,fb.length)));
 function compile(rows,n,width,capture){
  const mask=(1n<<BigInt(width))-1n,nb=Math.ceil(n/width),tab=Array.from({length:nb},()=>new Map()),memo=new Map(),rowMemo=new Map();
  const pairs=[];let count=0;
  const xor=(a,b)=>{if(a===b)return -1;if(a===-1)return b;if(b===-1)return a;if(a>b)[a,b]=[b,a];if(a>=2**24||b>=2**24)throw Error("wire cap");const key=a*2**24+b;let w=memo.get(key);if(w!==undefined)return w;w=n+count++;memo.set(key,w);if(capture)pairs.push([a,b]);return w;};
  function local(k,m){if(!m)return -1;const t=tab[k];if(t.has(m))return t.get(m);const bit=m&-m,idx=k*width+Math.log2(bit);const id=m===bit?idx:xor(idx,local(k,m^bit));t.set(m,id);return id;}
  const outputs=rows.map(row=>{
   if(!row)return -1;if(rowMemo.has(row))return rowMemo.get(row);
   let ws=[],r=row;for(let k=0;r;k++,r>>=BigInt(width)){const m=Number(r&mask);if(m)ws.push(local(k,m));}
   while(ws.length>1){const next=[];for(let i=0;i<ws.length;i+=2)next.push(i+1<ws.length?xor(ws[i],ws[i+1]):ws[i]);ws=next;}
   const w=ws[0];rowMemo.set(row,w);return w;
  });
  return {width,gates:count,distinct_nonzero_rows:rowMemo.size,...(capture?{pairs,outputs}:{})};
 }
 const pop=x=>{let n=0;while(x){x&=x-1n;n++;}return n;};
 const combine=refs.reduce((s,x)=>s+Math.max(0,pop(x)-1)*128,0);
 const sweep=[];
 for(const width of [6,8,10,12]){
   const a=compile(full,1920,width,false),b=compile(reduced,1920,width,false),c=compile(fieldBasis,1920,width,false),d=compile(fieldRefs,128*fb.length,width,false);
   sweep.push({width,direct_xors:a.gates,binary_basis_xors:b.gates,binary_recombine_xors:combine,binary_total_xors:b.gates+combine,field_basis_xors:c.gates,field_recombine_xors:d.gates,field_total_xors:c.gates+d.gates,direct_distinct_rows:a.distinct_nonzero_rows,binary_distinct_rows:b.distinct_nonzero_rows});
 }
 const winner=sweep.reduce((a,b)=>b.binary_total_xors<a.binary_total_xors?b:a);
 ck(sweep.every(x=>x.direct_xors>=winner.binary_total_xors&&x.field_total_xors>=winner.binary_total_xors),"binary candidate wins");
 const plan=compile(reduced,1920,winner.width,true);
 ck(plan.gates===winner.binary_basis_xors&&plan.pairs.length===plan.gates,"selected plan count");
 // Independent symbolic replay of actual emitted gate pairs.
 const expr=Array.from({length:1920},(_,i)=>1n<<BigInt(i));const dep=Array(1920).fill(0);
 for(const [a,b] of plan.pairs){ck(Number.isInteger(a)&&Number.isInteger(b)&&a>=0&&b>=0&&a<expr.length&&b<expr.length,"joint topology");expr.push(expr[a]^expr[b]);dep.push(1+Math.max(dep[a],dep[b]));}
 const bOut=plan.outputs.map((w,i)=>{const x=w<0?0n:expr[w];ck(x===reduced[i],"basis output parity");return x;});
 let recombinationChecks=0,depth=0;
 for(let i=0;i<64;i++)for(let bit=0;bit<128;bit++){
   let x=0n,max=0,count=0;for(let j=0;j<basis.length;j++)if(refs[i]>>BigInt(j)&1n){x^=bOut[128*j+bit];const w=plan.outputs[128*j+bit];if(w>=0)max=Math.max(max,dep[w]);count++;}
   ck(x===all[i][bit],"joint recombined output parity");recombinationChecks++;depth=Math.max(depth,max+Math.max(0,count-1));
 }
 // Numerical check on independent arbitrary shared monomial coordinates.
 let st=0xc0de030bn;const rand=()=>{st=(st*6364136223846793005n+1442695040888963407n)&M;return st;};
 const lanes=16,packedInputs=new Uint32Array(1920),xs=[];
 for(let i=0;i<lanes;i++){const v=Array.from({length:15},(_,j)=>i===0?0n:i===1?1n:i===2?M:i===3?1n<<BigInt(j*7):rand());xs.push(v);for(let j=0;j<15;j++)for(let b=0;b<128;b++)packedInputs[128*j+b]|=Number(v[j]>>BigInt(b)&1n)<<i;}
 const w=new Uint32Array(1920+plan.gates);w.set(packedInputs);for(let i=0;i<plan.pairs.length;i++){const [a,b]=plan.pairs[i];w[1920+i]=w[a]^w[b];}
 let numeric=0;
 for(let i=0;i<64;i++)for(let lane=0;lane<lanes;lane++){
   let actual=0n,expected=0n;
   for(let b=0;b<128;b++){let v=0;for(let j=0;j<basis.length;j++)if(refs[i]>>BigInt(j)&1n){const k=plan.outputs[128*j+b];v^=k<0?0:w[k];}if(v>>lane&1)actual|=1n<<BigInt(b);}
   for(let j=0;j<15;j++)expected^=mul(coeff[i][j],xs[lane][j]);ck(actual===expected,"numeric joint field parity");numeric++;
 }
 const oldXors=2857906,oldFull=11*77026,oldSelectorXors=8*7*256+8; // seven selected coefficient XORs and the affine one bit per slot
 const oldLinear=oldXors-oldFull-oldSelectorXors,optimizedLinear=2*winner.binary_total_xors;
 const newXors=oldFull+oldSelectorXors+optimizedLinear;
 const receipt={schema:"pqgc01b-prefix-joint-linear/v30",slots:8,coordinate_inputs:1920,coefficient_vectors:64,binary_rank:basis.length,field_rank:fb.length,binary_basis_ids:basis,binary_references:refs.map(x=>x.toString(16)),field_basis_ids:fb,field_references:fr.map(v=>v.map(x=>x.toString(16))),sweep,selected_width:winner.width,joint_basis_xors:plan.gates,joint_recombination_xors:combine,old_linear_xors_both_coordinates:oldLinear,new_linear_xors_both_coordinates:optimizedLinear,old_anf_xors:oldXors,new_anf_xors:newXors,old_anf_ands:30241,new_anf_ands:30241,new_expanded_gates:newXors+30241,depth_upper:depth,exact_basis_outputs:plan.outputs.length,exact_recombined_outputs:recombinationChecks,numeric_field_checks:numeric,assertions,scope:"Exact shared linear coefficient network for the registered eight-query V29 ANF interval. Full-field basis is a costed negative control. No whole-workload timing or ciphertext reduction beyond V29."};
 return {all,plan,refs,basis,receipt};
}
export function loadColumns(){const s=readFileSync(new URL("./residual_capture_v28.rs",import.meta.url),"utf8"),m=[...s.matchAll(/F128::new\(0x([0-9a-f]{16}),0x([0-9a-f]{16})\)/g)].map(x=>BigInt("0x"+x[2]+x[1]));if(m.length!==99)throw Error("native map size");return Array.from({length:9},(_,i)=>m.slice(i*11,i*11+11));}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)console.log(JSON.stringify(jointPrefix(loadColumns()).receipt,null,2));
