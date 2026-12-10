import {mixed675} from "./mixed675_probe.mjs";
import {restrictedProbe} from "./restricted_query_v28.mjs";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
function concreteRestricted(data,compileLinear,emit){
 const {cols,plans}=data,P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 const fixtures=[{d:11,c:6,j:37,k:0,prefix:true},{d:11,c:6,j:37,k:2,prefix:true},{d:11,c:6,j:37,k:4,prefix:true},{d:11,c:6,j:37,k:5,prefix:true},{d:10,c:2,j:2,k:3,prefix:false}];
 function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
 function choose(rows,n){let best=null;for(let w=2;w<=Math.min(10,n);w++){const p=compileLinear(rows,n,w,true);if(!best||p.xor_gates<best.xor_gates||(p.xor_gates===best.xor_gates&&p.depth<best.depth))best=p;}if(!best)throw Error("linear plan arity");return best;}
 function one(s){
   const lo=s.d-s.c,plan=plans.find(p=>p.lo===lo&&p.k===s.k);
   if(!plan||s.j>=2**s.c)throw Error("unregistered shape");
   let fixed=s.prefix?1n:0n;for(let j=0;j<s.c;j++)if(s.j>>j&1)fixed^=cols[lo+j][s.k];
   const ni=128+lo,g=[];let z=-1;
   function gate(a,b,t){const w=ni+g.length;if(a<0||b<0||a>=w||b>=w)throw Error("gate topology");g.push([a,b,w,t]);return w;}
   function zero(){if(z<0)z=gate(0,0,"XOR");return z;}
   function apply(p,inputs){const v=inputs.slice();for(const [a,b] of p.gate_pairs)v.push(gate(v[a],v[b],"XOR"));return p.outputs.map(i=>i<0?zero():v[i]);}
   const ai=Array.from({length:128},(_,i)=>i),qi=Array.from({length:lo},(_,i)=>128+i);
   const inputRows=plan.parts.flatMap(p=>p.basis),qrows=plan.parts.map(p=>BigInt(p.q));
   const dataRows=Array(128).fill(0n);let x=fixed;
   for(let j=0;j<128;j++){for(let i=0;i<128;i++)if(x>>BigInt(i)&1n)dataRows[i]|=1n<<BigInt(j);x=mul(x,2n);}
   const fixedOut=apply(choose(dataRows,128),ai),outRows=Array(128).fill(0n);
   let products=[];
   if(plan.ands){
     const a=apply(choose(inputRows,128),ai),q=apply(choose(qrows,lo),qi);
     let off=0;for(let j=0;j<plan.parts.length;j++){const p=plan.parts[j];for(let t=0;t<p.basis.length;t++)products.push(gate(a[off+t],q[j],"AND"));for(let i=0;i<128;i++)outRows[i]^=p.coeff[i]<<BigInt(off);off+=p.basis.length;}
     if(off!==plan.ands||products.length!==plan.ands)throw Error("AND budget");
   }
   const v=products.length?apply(choose(outRows,products.length),products):Array(128).fill(zero());
   const zz=zero(),sumWires=v.map((w,i)=>gate(w,fixedOut[i],"XOR"));
   for(const w of sumWires)gate(w,zz,"XOR");
   const raw=`${g.length} ${ni+g.length}\n2 128 ${lo}\n1 128\n\n`+g.map(([a,b,w,t])=>`2 1 ${a} ${b} ${w} ${t}`).join("\n")+"\n";
   const lines=raw.trimEnd().split("\n"),[ng,nw]=lines[0].split(" ").map(Number);
   if(lines[1]!==`2 128 ${lo}`||lines[2]!=="1 128"||lines[3]!==""||nw!==ni+ng)throw Error("header");
   const parsed=lines.slice(4).map((l,i)=>{const f=l.split(" "),[a,b,w]=f.slice(2,5).map(Number);if(f.length!==6||f[0]!=="2"||f[1]!=="1"||![a,b,w].every(Number.isInteger)||a<0||b<0||a>=w||b>=w||w!==ni+i||!["AND","XOR"].includes(f[5]))throw Error("parsed gate");return [a,b,w,f[5]==="AND"];});
   const ands=parsed.reduce((n,g)=>n+Number(g[3]),0);if(ands!==plan.ands||parsed.length!==ng)throw Error("parsed count");
   const depth=Array(ni).fill(0);for(const [a,b,w] of parsed)depth[w]=1+Math.max(depth[a],depth[b]);
   function evaluate(a,q){const v=new Uint8Array(nw);for(let i=0;i<128;i++)v[i]=Number(a>>BigInt(i)&1n);for(let i=0;i<lo;i++)v[128+i]=q>>i&1;for(const [a,b,w,t] of parsed)v[w]=t?v[a]&v[b]:v[a]^v[b];let out=0n;for(let i=0;i<128;i++)if(v[nw-128+i])out|=1n<<BigInt(i);return out;}
   function scalar(q){let w=fixed;for(let i=0;i<lo;i++)if(q>>i&1)w^=cols[i][s.k];return w;}
   let cases=0,st=0xc0de028bn;const rand=()=>{st=(st*6364136223846793005n+1442695040888963407n)&M;return st;};
   function check(a,q){if(evaluate(a,q)!==mul(a,scalar(q)))throw Error("affine multiplier parity");cases++;}
   for(let q=0;q<2**lo;q++){check(rand(),q);check(M,q);}
   for(let i=0;i<128;i++){check(1n<<BigInt(i),0);for(let j=0;j<lo;j++)check(1n<<BigInt(i),1<<j);}
   const receipt={...s,lo,selected:plan.selected,constant_hex:fixed.toString(16).padStart(32,"0"),inputs:ni,outputs:128,and_gates:ands,xor_gates:ng-ands,gates:ng,wires:nw,depth:Math.max(...depth.slice(-128)),parsed_cases:cases};
   if(emit)emit("q"+s.d+"_"+s.c+"_"+s.k,raw);
   return receipt;
 }
 return {schema:"pqgc01b-affine-restricted-bristol/v28",rows:fixtures.map(one),scope:"Concrete representative affine scalar multiplication circuits, including the fixed stratum offset and prefix one. Independent parsed evaluations on all low query values plus complete input-basis/low-bit tests."};
}
const d=process.argv[2];if(d)mkdirSync(d,{recursive:true});const shapes=JSON.parse(readFileSync(new URL("./cap_endpoints_v25_receipt.json",import.meta.url),"utf8")).rows;
console.log(JSON.stringify(concreteRestricted(restrictedProbe(mixed675().terms,shapes),compileLinear,d?(n,s)=>writeFileSync(d+"/"+n+".bristol",s):null),null,2));
