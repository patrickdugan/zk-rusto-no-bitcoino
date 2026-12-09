import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
import {loadColumns} from "./prefix_joint_v30.mjs";
export function scheduleJoint(reg,cols,chooseGroup,emit){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++;};
 const mul=(a,b)=>{let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;};
 const pop=x=>{x=BigInt(x);let n=0;while(x){x&=x-1n;n++;}return n;};
 const packed=v=>v.reduce((r,x,i)=>r|(x<<BigInt(128*i)),0n);
 const unpack=(v,n)=>Array.from({length:n},(_,i)=>(v>>BigInt(128*i))&M);
 const count=(x,n)=>{let a=0;for(let i=0;i<n;i++)if((x>>BigInt(128*i))&M)a++;return a};
 const bitIndex=b=>b.toString(2).length-1;
 function basis(vectors,n){
   const weights=vectors.map(v=>count(v,n)),order=vectors.map((_,i)=>i).sort((a,b)=>weights[a]-weights[b]||a-b),p=new Map(),b=[],refs=[];
   for(const i of order){let x=vectors[i],e=0n;while(x){const bit=x&-x,t=p.get(bit);if(t){x^=t.x;e^=t.e;}else{const q=1n<<BigInt(b.length);b.push(i);p.set(bit,{x,e:e^q});e=q;break;}}refs[i]=e;}
   for(let i=0;i<vectors.length;i++){let x=0n,z=refs[i];while(z){const q=z&-z;x^=vectors[b[bitIndex(q)]];z^=q;}ck(x===vectors[i],"basis reconstruction");}
   return {b,refs};
 }
 const mapCache=new Map();
 function fieldMap(c){
   const key=c.toString(16);if(mapCache.has(key))return mapCache.get(key);
   const rows=Array(128).fill(0n);let v=c;
   for(let j=0;j<128;j++){for(let i=0;i<128;i++)if(v>>BigInt(i)&1n)rows[i]|=1n<<BigInt(j);v=mul(v,2n);}
   mapCache.set(key,rows);return rows;
 }
 // Independently certify each 128-input local XOR program. Maps use
 // shared local subset and unordered pair caches only within a monomial.
 function wordNetwork(constants){
   const n=128,width=8,mask=255n,expr=Array.from({length:n},(_,i)=>1n<<BigInt(i)),pairs=[],memo=new Map(),tab=Array.from({length:16},()=>new Map()),rowMemo=new Map();
   function xor(a,b){
    if(a===b)return -1;if(a===-1)return b;if(b===-1)return a;if(a>b)[a,b]=[b,a];const key=a*2**24+b;
    if(memo.has(key))return memo.get(key);const w=expr.length;ck(a>=0&&b>=0&&a<w&&b<w&&w<2**24,"local gate topology");expr.push(expr[a]^expr[b]);pairs.push([a,b]);memo.set(key,w);return w;
   }
   function subset(k,m){
    if(!m)return -1;const t=tab[k];if(t.has(m))return t.get(m);const bit=m&-m,i=k*8+Math.log2(bit);const w=m===bit?i:xor(i,subset(k,m^bit));t.set(m,w);return w;
   }
   function row(r){
    if(!r)return -1;if(rowMemo.has(r))return rowMemo.get(r);
    let a=[];for(let k=0;k<16;k++){const m=Number((r>>BigInt(k*width))&mask);if(m)a.push(subset(k,m));}
    while(a.length>1){const b=[];for(let i=0;i<a.length;i+=2)b.push(i+1<a.length?xor(a[i],a[i+1]):a[i]);a=b;}
    const w=a[0];rowMemo.set(r,w);return w;
   }
   const outputs=constants.map(c=>{const r=fieldMap(c),w=r.map(row);for(let i=0;i<128;i++)ck((w[i]<0?0n:expr[w[i]])===r[i],"local exact output");return w;});
   return {pairs,outputs};
 }
 function synth(vectors,requested,words,mode){
   const lookup=new Map(vectors.map((v,i)=>[v,i])),b=basis(vectors,words);
   const rr=requested.map(v=>{const i=lookup.get(v);ck(i!==undefined,"requested coefficient present");return b.refs[i];});
   let used=0n;for(const e of rr)used|=e;
   const ids=b.b.map((_,j)=>j).filter(j=>used>>BigInt(j)&1n),selected=ids.map(j=>vectors[b.b[j]]);
   const refs=rr.map(e=>ids.reduce((z,j,k)=>z|((e>>BigInt(j)&1n)<<BigInt(k)),0n));
   for(let i=0;i<requested.length;i++){let z=0n,x=refs[i];while(x){const bit=x&-x;z^=selected[bitIndex(bit)];x^=bit;}ck(z===requested[i],"selected recombination");}
   const wordsOf=selected.map(v=>unpack(v,words)),plans=[];let localXors=0,scalarMaps=0,weight=0;
   for(let k=0;k<words;k++){
     const constants=[...new Set(wordsOf.map(x=>x[k]).filter(x=>x!==0n))];
     const p=wordNetwork(constants),ids=new Map(constants.map((v,i)=>[v,i]));
     const uses=wordsOf.map(x=>x[k]===0n?-1:ids.get(x[k]));
     ck(uses.every((i,j)=>i===-1?wordsOf[j][k]===0n:constants[i]===wordsOf[j][k]),"scalar map assignment");
     localXors+=p.pairs.length;scalarMaps+=constants.length;weight+=uses.filter(i=>i>=0).length;
     plans.push({...p,uses});
   }
   let basisCombine=0,refCombine=0;
   for(const v of selected){const w=count(v,words);ck(w>0,"nonzero basis");basisCombine+=128*(w-1);}
   for(const e of refs)refCombine+=128*Math.max(0,pop(e)-1);
   const stats={mode,basis_vectors:selected.length,basis_scalar_entries:weight,distinct_fixed_scalar_maps:scalarMaps,local_xors:localXors,basis_combine_xors:basisCombine,recombine_xors:refCombine,total_xors:localXors+basisCombine+refCombine};
   return {selected,refs,plans,stats};
 }
 const result=[];
 for(const r of reg.rows)for(const g of r.groups){
   const name=r.profile+"-l"+r.level;if(chooseGroup&&name!==chooseGroup)continue;
   const begin=assertions,t=g.end-g.start,words=(1<<t)-1,D=r.d-g.start,N=1<<D;
   ck(t>=2&&t<=5&&D<=9&&g.setup_products===words-t,"interval dimensions");
   const tab=Array.from({length:N},(_,q)=>{
      const a=Array(t).fill(1n);
      for(let k=0;k<t;k++)for(let b=0;b<D;b++)if(q>>b&1)a[k]^=cols[g.start+k][g.start+b];
      const v=[1n];for(let s=1;s<=words;s++){const bit=s&-s;v.push(mul(v[s^bit],a[Math.log2(bit)]));}
      return packed(v.slice(1));
   });
   const glob=tab.slice();for(let b=0;b<D;b++)for(let q=0;q<N;q++)if(q>>b&1)glob[q]^=glob[q^(1<<b)];
   const inverse=glob.slice();for(let b=0;b<D;b++)for(let q=0;q<N;q++)if(q>>b&1)inverse[q]^=inverse[q^(1<<b)];
   for(let q=0;q<N;q++)ck(inverse[q]===tab[q],"global ANF inverse");
   const locals=[],slotPlans=[];let selectors=0,old=0,now=0,projected=0,rankSum=0,monomialSum=0;
   for(const slot of g.slots){
      const m=slot.lo-g.start,H=slot.j<<m,n=1<<m;
      ck(m===slot.m&&m>=0&&m<=5&&slot.lo===r.d-slot.c&&H>=0&&H+n<=N,"slot dimensions");
      const local=Array.from({length:n},(_,q)=>{let x=0n;for(let s=H;;s=(s-1)&H){x^=glob[q|s];if(!s)break;}return x});
      for(let q=0;q<n;q++){let v=0n;for(let s=q;;s=(s-1)&q){v^=local[s];if(!s)break;}ck(v===tab[H|q],"local projection");projected++;}
      const z=local.slice(1),p=basis(z,words);ck(p.b.length===slot.rank,"local rank");
      const mono=new Set();function add(x){if(pop(x)<2||mono.has(x))return;mono.add(x);add(x^(x&-x));}for(let q=1;q<n;q++)if(z[q-1])add(q);
      ck(mono.size===slot.monomials,"monomial cost");
      const refs=Array.from({length:p.b.length},(_,j)=>Array.from({length:n-1},(_,i)=>i+1).filter(q=>p.refs[q-1]>>BigInt(j)&1n));
      ck(refs.every(x=>x.length>0),"nonzero selector");
      for(let q=0;q<n;q++){let v=local[0];for(let j=0;j<refs.length;j++){let bit=0;for(const s of refs[j])if((q&s)===s)bit^=1;if(bit)v^=z[p.b[j]];}ck(v===tab[H|q],"local rank selector parity");}
      const selX=refs.reduce((s,x)=>s+x.length-1,0),newAnd=256*p.b.length+mono.size;
      ck(newAnd>=slot.local_ands,"registered minimal nonlinear cost");
      selectors+=selX;old+=slot.local_ands;now+=newAnd;rankSum+=p.b.length;monomialSum+=mono.size;
      const start=locals.length;locals.push(local[0],...p.b.map(i=>z[i]));
      slotPlans.push({c:slot.c,j:slot.j,lo:slot.lo,m,coefficient_indices:Array.from({length:1+p.b.length},(_,i)=>start+i),selector_refs:refs,monomials:[...mono].sort((a,b)=>a-b)});
   }
   const unique=[...new Set(locals)],index=new Map(unique.map((x,i)=>[x,i])),gv=glob.filter(x=>x!==0n),union=[...new Set(gv.concat(unique))];
   for(const s of slotPlans)s.coefficient_indices=s.coefficient_indices.map(i=>index.get(locals[i]));
   const a=synth(unique,unique,words,"local-only"),b=synth(union,unique,words,"global-assisted"),win=a.stats.total_xors<=b.stats.total_xors?a:b;
   const outerXors=256*rankSum+selectors+g.slots.length,fullXors=g.setup_products*77026,fullAnds=g.setup_products*1443;
   const receipt={name,profile:r.profile,level:r.level,d:r.d,interval:[g.start,g.end],slots:g.slots.length,input_bits:256*t+slotPlans.reduce((s,x)=>s+x.lo,0),output_bits:256*g.slots.length,monomial_words:words,global_variable_bits:D,global_nonzero_coefficients:gv.length,requested_coefficient_vectors:locals.length,distinct_coefficient_vectors:unique.length,projected_patterns:projected,local_rank_sum:rankSum,selector_xors:selectors,monomial_ands:monomialSum,previous_slot_ands:old,new_slot_ands:now,nonlinear_premium_ands:now-old,setup_full_products:g.setup_products,full_ands:fullAnds,outer_ands:now,outer_xors:outerXors,full_xors:fullXors,candidates:[a.stats,b.stats],selected:win.stats.mode,linear_xors_both_coordinates:2*win.stats.total_xors,total_ands:fullAnds+now,total_xors:fullXors+outerXors+2*win.stats.total_xors,assertions:assertions-begin};
   result.push(receipt);
   if(emit)emit({receipt,slotPlans,unique,plan:win,t,words,start:g.start});
 }
 return {schema:"pqgc01b-schedule-joint-linear/v31",rows:result,assertions,scope:"Exact selected V29 interval coefficient networks for all registered slots, including full shared monomial and selector gate accounting. Fallback factors, other residual stages and complete verifier not synthesized."};
}
export function loadRegistration(){return JSON.parse(readFileSync(new URL("./prefix_batch_v29_receipt.json",import.meta.url),"utf8"));}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)console.log(JSON.stringify(scheduleJoint(loadRegistration(),loadColumns(),process.argv[2]||null,null),null,2));
