function probe(){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;let state=0xc0de008bn;
 const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state};
 let count=0;function mul(a,b){count++;let o=0n;while(b){if(b&1n)o^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return o;}
 const zero=[0n,0n], add=(a,b)=>[a[0]^b[0],a[1]^b[1]], scale=(a,s)=>[mul(a[0],s),mul(a[1],s)];
 const xinv=z=>(z>>1n)^((z&1n)?(1n<<127n)|0x43n:0n);
 const product=(a,b)=>{const p0=mul(a[0],b[0]),p1=mul(a[1],b[1]),p2=mul(a[0]^a[1],b[0]^b[1]);return [p0^xinv(p1),p2^p0]};
 function eq128(point){let v=[1n];for(const r of point){const h=v.map(w=>mul(w,r));v=v.map((w,i)=>w^h[i]).concat(h);}return v;}
 function eq256(point){let v=[[1n,0n]];for(const r of point){const h=v.map(w=>product(w,r));v=v.map((w,i)=>add(w,h[i])).concat(h);}return v;}
 function reference(rows,lw,rw){return rows.reduce((v,row,i)=>add(v,scale(row.reduce((a,w,j)=>add(a,scale(lw[j],w)),zero),rw[i])),zero);}
 function factor(rows,lw,rw){const live=rows.reduce((a,row)=>Math.max(a,row.length),0),s=Array(live).fill(0n);rows.forEach((row,i)=>row.forEach((w,j)=>s[j]^=mul(w,rw[i])));return s.reduce((v,w,j)=>add(v,scale(lw[j],w)),zero);}
 let cases=0,assertions=0,base=0,newc=0;
 const ck=(b,m)=>{if(!b)throw Error(m);assertions++;};
 for(let d=0;d<=4;d++)for(let e=0;e<=4;e++)for(let t=0;t<4;t++){
   const L=1<<d,Q=(1<<e)-(t===1&&e>0?1:0),point=Array.from({length:d},(_,i)=>t===2&&i===0?[0n,0n]:t===3&&i===0?[1n,0n]:[rand(),rand()]),alpha=Array.from({length:e},(_,i)=>t===2&&i===0?0n:t===3&&i===0?1n:rand());
   const lw=eq256(point),rw=eq128(alpha);
   const rows=Array.from({length:Q},(_,i)=>Array.from({length:t===1?(i*5+L-1)%(L+1):t===2?0:L},rand));
   const words=rows.reduce((s,r)=>s+r.length,0),live=rows.reduce((a,r)=>Math.max(a,r.length),0);
   count=0;const a=reference(rows,lw,rw);const old=count;ck(old===2*words+2*Q,"old count");
   count=0;const b=factor(rows,lw,rw);const newer=count;ck(newer===words+2*live,"new count");ck(a[0]===b[0]&&a[1]===b[1],"factored parity");base+=old;newc+=newer;cases++;
 }
 return {schema:"pqgc01b-pcs-lane-factor/v1",cases,assertions,baseline_body_products:base,factored_body_products:newc,scope:"GHASH F128 and quadratic F256; exact contraction with fixed lengths, partial/ragged rows, zeros and one challenges; excludes common equality table cost"};
}
console.log(JSON.stringify(probe(),null,2));
