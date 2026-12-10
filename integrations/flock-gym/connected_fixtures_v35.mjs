import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
import {loadBinding} from "./bind_residual_v33.mjs";
export function connectedFixtures(plan,shapes,laneMajor=true){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n,zero=[0n,0n],one=[1n,0n],lengths=[15,10,10,7,7],groups=[0,1,1,2,2];
 let checks=0;const ck=(x,m)=>{if(!x)throw Error(m);checks++;};
 const mul=(a,b)=>{let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;};
 function inv(a){ck(a!==0n,"den");let r=1n,e=M-1n;while(e){if(e&1n)r=mul(r,a);a=mul(a,a);e>>=1n;}return r;}
 const ext=(a,b)=>{const p=mul(a[0],b[0]),q=mul(a[1],b[1]);return [p^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n),mul(a[0],b[1])^mul(a[1],b[0])^q];};
 const add=(a,b)=>[a[0]^b[0],a[1]^b[1]],scale=(a,b)=>[mul(a[0],b),mul(a[1],b)];
 const den=Array.from({length:9},(_,k)=>{let r=1n;for(let i=0;i<1<<k;i++)r=mul(r,(1n<<BigInt(k))^BigInt(i));return r;}),recip=den.map(inv);
 const cache=new Map();
 function normalized(q){if(cache.has(q))return cache.get(q);let x=BigInt(q),out=[];for(let k=0;k<9;k++){out.push(mul(x,recip[k]));x=mul(x,x)^mul(x,den[k]);}cache.set(q,out);return out;}
 function get(b,i){return b[i>>3]>>(i&7)&1;}
 function set(b,i,v){if(v)b[i>>3]|=1<<(i&7);else b[i>>3]&=~(1<<(i&7));}
 function word(b,ids){ck(ids.length===128,"word shape");let x=0n;for(let i=0;i<128;i++)if(get(b,ids[i]))x|=1n<<BigInt(i);return x;}
 const range=(a,n)=>Array.from({length:n},(_,i)=>a+i);
 function put(b,at,v){for(let i=0;i<128;i++)set(b,at+i,Number(v>>BigInt(i)&1n));}
 function reference(b){
   const residues=[];
   for(const mod of plan.modules){
     const s=shapes.find(x=>x.profile==="slim"&&x.level===mod.level),f=[6,3,0][mod.level],a=mod.alpha_bits/128;
     let at=0;const take=()=>{const v=word(b,mod.inputs.slice(at,at+128));at+=128;return v;};
     const alpha=Array.from({length:a},take),fixed=Array.from({length:f},()=>[take(),take()]);
     const slots=s.summand_depths.flatMap(c=>Array.from({length:1<<c},(_,j)=>({c,j,lo:s.d-c})));
     const out=Array.from({length:8},()=>[0n,0n]);
     for(let i=0;i<slots.length;i++){
       const v=slots[i];let q=0;for(let k=0;k<v.lo;k++)q|=get(b,mod.inputs[at++])<<k;
       const w=normalized((v.j<<v.lo)|q);
       let eq=1n;for(let k=0;k<a;k++)eq=mul(eq,alpha[k]^((i>>k&1)?0n:1n));
       let pre=one;for(let k=0;k<f;k++)pre=ext(pre,add(one,scale(fixed[k],1n^w[k])));
       for(let y=0;y<8;y++){let c=eq;for(let k=0;k<3;k++)if(y>>k&1)c=mul(c,w[f+k]);out[y]=add(out[y],scale(pre,c));}
     }
     ck(at===mod.inputs.length,"context input consumed");if(!f)ck(out.every(v=>v[1]===0n),"L2 base");residues.push(out);
   }
   let at=0;const take=()=>{const v=word(b,range(at,128));at+=128;return v;},vec=n=>Array.from({length:n},()=>[take(),take()]);
   const rho=Array.from({length:15},take),gamma=take(),initial=vec(6),L=[vec(4),vec(4)],Z=lengths.map(n=>Array.from({length:n},take)),betas=Array.from({length:5},take),bs=Array.from({length:3},take),Y=vec(8),claim=[take(),take()];
   ck(at===plan.outer_input_bits,"outer input consumed");
   const fixed=[initial.concat(L[0].slice(1),L[1].slice(1)),L[0].concat(L[1].slice(1)),L[1]],C=L.map(x=>add(one,ext(x[0],[1n,1n]))),S=[ext(C[0],C[1]),C[1],one];
   const pt=Array.from({length:15},(_,i)=>rho[(i+(laneMajor?9:0))%15]);
   let pre=one;for(let k=0;k<12;k++)pre=ext(pre,add(fixed[0][k],[1n^pt[k],0n]));
   const B=Array.from({length:8},(_,y)=>{let s=gamma;for(let j=0;j<3;j++)s=mul(s,pt[12+j]^((y>>j&1)?0n:1n));return scale(pre,s);});
   const V=B.map(v=>ext(v,S[0]));
   for(let j=0;j<5;j++){const g=groups[j],F=fixed[g],z=Z[j];let p=scale(S[g],betas[j]);for(let k=0;k<F.length;k++)p=ext(p,add(F[k],[1n^z[k],0n]));for(let y=0;y<8;y++){let v=p;for(let k=0;k<3;k++)v=scale(v,z[F.length+k]^((y>>k&1)?0n:1n));V[y]=add(V[y],v);}}
   for(let g=0;g<3;g++){const s=scale(S[g],bs[g]);for(let y=0;y<8;y++)V[y]=add(V[y],ext(residues[g][y],s));}
   const actual=V.reduce((a,v,i)=>add(a,ext(v,Y[i])),zero);
   const accept=+(actual[0]===claim[0]&&actual[1]===claim[1]);return {actual,accept,residues,basis:B};
 }
 let st=0xc0de133bn;const rand=()=>{st=(st*6364136223846793005n+1442695040888963407n)&M;return st;};
 const rows=[];
 for(let t=0;t<8;t++){
   const b=new Uint8Array(Math.ceil(plan.global_inputs/8));
   // Fixed fixture edges and independent arbitrary field inputs. Fill
   // the final partial word bitwise to keep canonical padding zero.
   for(let i=0;i<plan.global_inputs;i+=128){const x=t===0?0n:t===1?1n:t===2?M:t===3?1n<<BigInt((i/128)%128):rand();for(let j=0;j<128&&i+j<plan.global_inputs;j++)set(b,i+j,Number(x>>BigInt(j)&1n));}
   const ref=reference(b);put(b,plan.claim_start,ref.actual[0]);put(b,plan.claim_start+128,ref.actual[1]);
   const good=reference(b);ck(good.accept===1,"good");
   const result=r=>{const z=new Uint8Array(33);set(z,0,r.accept);put(z,1,r.actual[0]);put(z,129,r.actual[1]);return z;};
   rows.push({input:b.slice(),output:result(good),accept:1,residues:good.residues,basis:good.basis});
   const bad=b.slice();set(bad,plan.claim_start+t*19,1-get(bad,plan.claim_start+t*19));const wrong=reference(bad);ck(wrong.accept===0&&wrong.actual.every((x,i)=>x===good.actual[i]),"bad claim");
   rows.push({input:bad,output:result(wrong),accept:0,residues:wrong.residues,basis:wrong.basis});
 }
 ck(rows.every(r=>r.input.at(-1)>>4===0&&r.output.at(-1)<=1),"padding");
 return {rows,receipt:{schema:"pqgc01b-connected-basis-fixtures/v35",inputs:plan.global_inputs,outputs:257,fixtures:16,correct_claims:8,incorrect_claims:8,reference_contexts:48,checks}};
}
export function loadConnectedFixtures(){return connectedFixtures(loadBinding(),JSON.parse(readFileSync(new URL("./cap_endpoints_v25_receipt.json",import.meta.url),"utf8")).rows);}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)console.log(JSON.stringify(loadConnectedFixtures().receipt,null,2));
