import {mixed675} from "./mixed675_probe.mjs";
import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
export function restrictedProbe(terms,shapes){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++};
 function mul(a,b){let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v;}
 function inv(a){let r=1n,e=M-1n;while(e){if(e&1n)r=mul(r,a);a=mul(a,a);e>>=1n;}return r;}
 const next=(x,d)=>mul(x,x)^mul(x,d);
 const den=[1n];let layer=Array.from({length:11},(_,i)=>1n<<BigInt(i+1));
 for(let i=0;i<10;i++){const v=layer.map(x=>next(x,den[i]));den.push(v[0]);layer=v.slice(1);}
 const dinv=den.map(x=>{const r=inv(x);ck(mul(x,r)===1n,"denominator");return r});
 const raw=Array.from({length:11},(_,j)=>{let x=1n<<BigInt(j),v=[];for(let k=0;k<9;k++){v.push(x);x=next(x,den[k]);}return v});
 const cols=raw.map(v=>v.map((x,k)=>mul(x,dinv[k])));
 const parity=x=>{let v=0;while(x){x&=x-1n;v^=1;}return v};
 function addTerm(groups,q,a,o){
   if(!q||!a||!o)return;
   let rows=groups.get(q);if(!rows){rows=Array(128).fill(0n);groups.set(q,rows);}
   for(let i=0;i<128;i++)if(o>>BigInt(i)&1n)rows[i]^=a;
 }
 function matrixFor(c){
   const rows=Array(128).fill(0n);let x=c;
   for(let j=0;j<128;j++){for(let i=0;i<128;i++)if(x>>BigInt(i)&1n)rows[i]|=1n<<BigInt(j);x=mul(x,2n);}
   return rows;
 }
 function factor(groups,retain){
   let total=0,nonzero=0;const parts=[];
   for(const [q,rows] of groups){
     const piv=new Map(),basis=[],coeff=[];
     for(const original of rows){
       let r=original,e=0n;
       while(r){const p=r&-r,t=piv.get(p);if(t){r^=t.r;e^=t.e;}else{const bit=1n<<BigInt(basis.length);basis.push(original);piv.set(p,{r,e:e^bit});e=bit;break;}}
       if(retain){let v=0n;for(let i=0;i<basis.length;i++)if(e>>BigInt(i)&1n)v^=basis[i];ck(v===original,"group row reconstruction");coeff.push(e);}
     }
     total+=basis.length;if(basis.length)nonzero++;if(retain&&basis.length)parts.push({q,basis,coeff});
   }return {total,nonzero,parts};
 }
 // Restricted carryless Karatsuba, with raw s_k(q) coefficients as
 // binary forms in query bits. Reduce and scale by the fixed denominator.
 // Build only when the raw degree is <=31; all-zero branches vanish.
 function karGroups(lo,k){
   const bs=Array(128).fill(0);
   for(let j=0;j<lo;j++)for(let i=0;i<128;i++)if(raw[j][k]>>BigInt(i)&1n)bs[i]^=1<<j;
   const degree=bs.findLastIndex(x=>x!==0);if(degree<0)return new Map();if(degree>31)return null;
   const groups=new Map();
   const image=[];let x=dinv[k];for(let i=0;i<255;i++){image.push(x);x=mul(x,2n);}
   const csum=p=>{let v=0n;for(let i=0;p;i++,p>>=1n)if(p&1n)v^=image[i];return v;};
   function rec(a,b,scale){
     if(!b.some(x=>x))return;
     if(a.length===1){addTerm(groups,b[0],a[0],csum(scale));return;}
     const h=a.length/2,l=a.slice(0,h),r=a.slice(h),u=b.slice(0,h),v=b.slice(h);
     rec(l,u,scale^(scale<<BigInt(h)));
     rec(r,v,(scale<<BigInt(h))^(scale<<BigInt(2*h)));
     rec(l.map((x,i)=>x^r[i]),u.map((x,i)=>x^v[i]),scale<<BigInt(h));
   }
   rec(Array.from({length:128},(_,i)=>1n<<BigInt(i)),bs,1n);return groups;
 }
 const all=new Map();
 function build(lo,k){
   const key=lo+"/"+k;if(all.has(key))return all.get(key);
   const d=cols.slice(0,lo).map(v=>v[k]);
   ck(d.every((x,j)=>(x===0n)===(j<k)),"normalized kernel");
   const direct=new Map();for(let j=0;j<lo;j++)if(d[j])direct.set(1<<j,matrixFor(d[j]));
   const crt=new Map();for(const t of terms){let mask=0;for(let j=0;j<lo;j++)if(parity(d[j]&t.m))mask|=1<<j;addTerm(crt,mask,t.m,t.o);}
   const kar=karGroups(lo,k);
   const candidates=[{name:"bit-select",groups:direct},{name:"restricted-crt675",groups:crt}];if(kar)candidates.push({name:"restricted-karatsuba",groups:kar});
   // Rank-factor each candidate and verify the entire output matrix for
   // every query basis bit. This is an exact tensor comparison.
   const costs=[];
   for(const c of candidates){
     for(let j=0;j<lo;j++){const want=d[j]?direct.get(1<<j):Array(128).fill(0n),got=Array(128).fill(0n);for(const [q,rows] of c.groups)if(q>>j&1)for(let i=0;i<128;i++)got[i]^=rows[i];ck(got.every((x,i)=>x===want[i]),"restricted bilinear matrix");}
     const f=factor(c.groups,false);costs.push({name:c.name,ands:f.total,parity_groups:f.nonzero});
   }
   let best=0;for(let i=1;i<costs.length;i++)if(costs[i].ands<costs[best].ands)best=i;
   const f=factor(candidates[best].groups,true);
   ck(f.total===costs[best].ands&&f.total<=675&&f.total<=128*Math.max(0,lo-k),"cost");
   const r={lo,k,variable_dimension:Math.max(0,lo-k),costs,selected:costs[best].name,ands:f.total,parts:f.parts};
   all.set(key,r);return r;
 }
 const rows=[];
 for(const s of shapes){
   const n=[9,6,3][s.level],r=3,fix=n-r,slots=s.summand_depths.flatMap(c=>Array.from({length:2**c},(_,j)=>({c,j})));
   ck(slots.length===s.q,"slot count");
   let calls=0,baseline=0,selected=0,constant=0,identities=fix?s.q:0;
   const detail=[];
   for(const c of s.summand_depths){
     const q=2**c,lo=s.d-c;
     for(let k=0;k<n;k++){
       const t=build(lo,k),mult=k<fix?1:2**(k-fix),cnt=q*mult;
       calls+=cnt;baseline+=1350*cnt;selected+=2*t.ands*cnt;if(!t.ands)constant+=cnt;
       detail.push({stratum_depth:c,low_bits:lo,k,kind:k<fix?"prefix":"suffix",calls:cnt,ands_per_base_product:t.ands,strategy:t.selected});
     }
   }
   const saved=baseline-selected+1443*identities;
   rows.push({profile:s.profile,level:s.level,d:s.d,q:s.q,log_cols:n,fixed:fix,residual_log:r,restricted_scalar_calls:calls,constant_scalar_calls:constant,identity_full_products:identities,baseline_scalar_ands:baseline,specialized_scalar_ands:selected,and_savings:saved,table_savings_bytes_16:16*saved,details:detail});
 }
 const shapesOut=[...all.values()].map(({parts,...r})=>r).sort((a,b)=>a.lo-b.lo||a.k-b.k);
 return {cols,raw,dinv,plans:[...all.values()],receipt:{schema:"pqgc01b-restricted-query-scalar/v28",rows,shapes:shapesOut,assertions,scope:"Static query-stratum affine scalar specialization. Full per-query affine constant term is linear; costs exclude XOR-only fixed maps. Native source-site coverage and full composition pending."}};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){const shapes=JSON.parse(readFileSync(new URL("./cap_endpoints_v25_receipt.json",import.meta.url),"utf8")).rows;console.log(JSON.stringify(restrictedProbe(mixed675().terms,shapes).receipt,null,2));}
