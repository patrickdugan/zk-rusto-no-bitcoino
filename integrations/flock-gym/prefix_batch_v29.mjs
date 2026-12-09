import {mixed675} from "./mixed675_probe.mjs";
import {restrictedProbe} from "./restricted_query_v28.mjs";
import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
export function prefixBatch(data,shapes,native){
 const P=(1n<<128n)|0x87n;
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++;};
 const pop=x=>{let n=0;while(x){x&=x-1;n++;}return n};
 function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
 const fcost=1443,slotsOf=s=>s.summand_depths.flatMap(c=>Array.from({length:1<<c},(_,j)=>({c,j,lo:s.d-c})));
 ck(native.head==="abf6b109225a0f7b4c8bb32158e34fc68de655f0"&&native.conclusion==="success"&&native.file_log_audit==="success","native archive");
 ck(native.comparison.matched_proof_arms===12&&native.comparison.exact_v26_replay,"native replay");
 const planMap=new Map(data.plans.map(p=>[`${p.lo}/${p.k}`,p]));
 const get=(lo,k)=>{const p=planMap.get(`${lo}/${k}`);if(!p)throw Error("missing V28 plan");return p.ands;};
 // Precompute normalized affine factors for all 11-bit query patterns.
 // Table values are compile-time GF128 constants; their derivation is
 // not charged to the dynamic circuit. Each nonempty S maps to prod a_k.
 const count=1<<11,coef=Array.from({length:count},()=>Array(64).fill(0n));
 for(let q=0;q<count;q++){
   const a=Array(6).fill(1n);
   for(let j=0;j<11;j++)if(q>>j&1)for(let k=0;k<6;k++)a[k]^=data.cols[j][k];
   coef[q][0]=1n;
   for(let s=1;s<64;s++){const b=s&-s;coef[q][s]=mul(coef[q][s^b],a[Math.log2(b)]);}
 }
 // An interval's output is multilinear in shared challenge monomials.
 // Rank-factor the coefficient differences over GF(2), retaining the
 // public truth table of basis selectors. This is an exact factorization.
 const memo=new Map();
 function candidate(d,slot,start,end){
   const lo=slot.lo,t=end-start,m=Math.max(0,lo-start);
   // Restrict to small dependence widths; use old V28 for other shapes.
   if(t<2||m>5)return null;
   const key=[d,slot.c,slot.j,start,end].join("/");
   if(memo.has(key))return memo.get(key);
   const subsets=Array.from({length:(1<<t)-1},(_,i)=>(i+1)<<start),n=1<<m;
   const flat=Array.from({length:n},(_,q)=>{
      const query=(slot.j<<lo)|(q<<start);
      return subsets.reduce((z,s,i)=>z|(coef[query][s]<<BigInt(128*i)),0n);
   });
   const base=flat[0],basis=[],piv=new Map(),selectors=[];
   for(let q=0;q<n;q++){
     const target=flat[q]^base;let x=target,e=0n;
     while(x){const p=x&-x,v=piv.get(p);
       if(v){x^=v.x;e^=v.e;}
       else{const b=1n<<BigInt(basis.length);basis.push(target);piv.set(p,{x,e:e^b});e=b;break;}
     }
     let recon=base;
     for(let i=0;i<basis.length;i++)if(e>>BigInt(i)&1n)recon^=basis[i];
     ck(recon===flat[q],"coefficient row reconstruction");
     selectors.push(e);
   }
   const anf=selectors.slice();
   for(let b=0;b<m;b++)for(let q=0;q<n;q++)if(q>>b&1)anf[q]^=anf[q^(1<<b)];
   ck(anf[0]===0n,"base offset");
   for(let q=0;q<n;q++){let v=0n;for(let s=q;;s=(s-1)&q){v^=anf[s];if(!s)break;}ck(v===selectors[q],"ANF selector parity");}
   const monomials=new Set();
   function add(s){if(pop(s)<2||monomials.has(s))return;monomials.add(s);add(s^(s&-s));}
   for(let q=1;q<n;q++)if(anf[q])add(q);
   const mux=256*(n-1),factored=256*basis.length+monomials.size;
   const strategy=factored<mux?"anf-rank":"mux";
   const local=Math.min(mux,factored);
   const baseline=Array.from({length:t},(_,i)=>2*get(lo,start+i)).reduce((a,b)=>a+b,0)+(t-1)*fcost;
   const r={start,end,m,t,rank:basis.length,monomials:monomials.size,mux_ands:mux,factored_ands:factored,local_ands:local,baseline_ands:baseline,saving:baseline-local,strategy,subsets,base,basis,anf,flat};
   memo.set(key,r);return r;
 }
 // All interval partitions of the fixed prefix (at most six coordinates).
 // Precomputation is charged once per used interval, separately per level.
 // A slot may use V28 for any interval that has no local gain.
 function partitions(f){
   if(f===0)return [[]];
   return Array.from({length:1<<(f-1)},(_,mask)=>{let a=0,p=[];for(let b=1;b<=f;b++)if(b===f||(mask>>(b-1)&1)){p.push([a,b]);a=b;}return p});
 }
 const rows=[],selection=[];
 for(const s of shapes){
   const f=[6,3,0][s.level],slots=slotsOf(s);
   ck(slots.length===s.q,"slot count");
   const baseline=slots.reduce((z,v)=>z+Array.from({length:f},(_,k)=>2*get(v.lo,k)).reduce((a,b)=>a+b,0)+Math.max(0,f-1)*fcost,0);
   const scores=[];
   for(const partition of partitions(f)){
     let saving=0,setup=0,uses=0,ranks=0,selectors=0;const groups=[];
     for(const [start,end] of partition){
       const use=[];let ss=0;
       for(const v of slots){
         const a=candidate(s.d,v,start,end);
         if(a&&a.saving>0){use.push({c:v.c,j:v.j,lo:v.lo,...Object.fromEntries(["m","rank","monomials","local_ands","baseline_ands","saving","strategy"].map(k=>[k,a[k]]))});ss+=a.saving;ranks+=a.rank;selectors+=a.local_ands;}
       }
       if(use.length){
         const products=(1<<(end-start))-1-(end-start),cost=fcost*products;
         setup+=cost;saving+=ss;uses+=use.length;
         groups.push({start,end,setup_products:products,local_gross_saving:ss,slots:use});
       }
     }
     scores.push({partition,gross_saving:saving,setup_ands:setup,net_saving:saving-setup,uses,groups,ranks,selectors});
   }
   scores.sort((a,b)=>b.net_saving-a.net_saving||a.setup_ands-b.setup_ands||a.uses-b.uses);
   const best=scores[0];
   ck(best.net_saving>=0&&baseline>=best.net_saving,"nonnegative savings");
   ck(best.groups.every(g=>g.slots.every(x=>x.saving>0)),"static selection");
   rows.push({profile:s.profile,level:s.level,q:s.q,d:s.d,fixed:f,baseline_prefix_ands:baseline,candidate_prefix_ands:baseline-best.net_saving,net_saving_ands:best.net_saving,conditional_table_savings_bytes:16*best.net_saving,setup_products:best.setup_ands/fcost,optimized_block_uses:best.uses,partition:best.partition,groups:best.groups,partition_sweep:scores.map(({groups,...x})=>x)});
   selection.push({s,best});
 }
 const totals={};
 for(const p of ["slim","fast"]){
   const rr=rows.filter(x=>x.profile===p);const sum=k=>rr.reduce((s,x)=>s+x[k],0);
   const previous=native.comparison.rows.find(x=>x.profile===p&&x.transcript==="chain"&&x.arithmetic==="rank256");
   ck(!!previous,"native reweight");
   totals[p]={baseline_prefix_ands:sum("baseline_prefix_ands"),candidate_prefix_ands:sum("candidate_prefix_ands"),net_saving_ands:sum("net_saving_ands"),conditional_table_savings_bytes:sum("conditional_table_savings_bytes"),prior_conditional_bytes:previous.conditional_restricted_query_candidate_bytes,conditional_candidate_bytes:previous.conditional_restricted_query_candidate_bytes-sum("conditional_table_savings_bytes")};
 }
 return {candidate,coef,selection,receipt:{schema:"pqgc01b-prefix-batch/v29",assertions,distinct_candidate_blocks:memo.size,rows,totals,scope:"Static interval partition and exact coefficient-rank/mux alternatives for the original residual prefix. Charges shared challenge-monomial products and all query-select ANDs. Fixed-coefficient linear maps not yet synthesized across the entire workload; no runtime-dependent sharing."}};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8"));const shapes=read("./cap_endpoints_v25_receipt.json").rows;console.log(JSON.stringify(prefixBatch(restrictedProbe(mixed675().terms,shapes),shapes,read("./native_v28_native_receipt.json")).receipt,null,2));}
