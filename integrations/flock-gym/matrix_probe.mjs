function probe(){
 const P=(1n<<128n)|0x87n,mask=(1n<<128n)-1n;let seed=0xc0de007bn;
 function rand(){seed=(seed*6364136223846793005n+1442695040888963407n)&mask;return seed;}
 function mul(a,b){let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v;}
 let count=0;const cm=(a,b)=>{count++;return mul(a,b);};
 function sparse(weights,point,live){
  let m=[...live];const levels=[m];for(let k=point.length;k>0;k--){const h=m.length/2;m=m.slice(0,h).map((x,i)=>x||m[i+h]);levels.unshift(m);}
  let v=weights.map((w,i)=>levels[0][i]?w:0n);
  for(let k=0;k<point.length;k++){const n=v.length,r=point[k],l=levels[k+1],out=Array(2*n).fill(0n);for(let i=0;i<n;i++){if(l[i+n]){out[i+n]=cm(v[i],r);if(l[i])out[i]=v[i]^out[i+n];}else if(l[i])out[i]=cm(v[i],1n^r);}v=out;}return v;
 }
 function dense(w,p){let v=w.slice();for(const r of p){const lo=v.map(x=>mul(x,1n^r)),hi=v.map(x=>mul(x,r));v=lo.concat(hi);}return v;}
 function groups(cols){const index=new Map(),g=[],ids=[];for(const s of cols){if(!s.length){ids.push(-1);continue;}const k=s.join(",");if(!index.has(k)){index.set(k,g.length);g.push(s);}ids.push(index.get(k));}return {g,ids};}
 const xor=xs=>xs.reduce((a,b)=>a^b,0n);
 function contract(A,B,w,z,rs,cs,alpha,beta,pin,mode){
  const n=A.length,L=w.length,ar=groups(A),br=groups(B),live=Array(n).fill(false),col=A.map((s,i)=>s.length>0||B[i].length>0||(beta!==null&&i===pin));for(const s of [...A,...B])for(const r of s)live[r]=true;
  const u=sparse(w,rs,live),av=ar.g.map(s=>xor(s.map(i=>u[i]))),bv=br.g.map(s=>xor(s.map(i=>u[i])));
  if(mode==="grouped"){
   const v=sparse(z,cs,col),aa=Array(av.length).fill(0n),bb=Array(bv.length).fill(0n);
   for(let i=0;i<n;i++){if(ar.ids[i]>=0)aa[ar.ids[i]]^=v[i];if(br.ids[i]>=0)bb[br.ids[i]]^=v[i];}
   const va=xor(av.map((x,i)=>cm(x,aa[i]))),vb=xor(bv.map((x,i)=>cm(x,bb[i])));
   return cm(alpha,va)^vb^(beta!==null?cm(beta,v[pin]):0n);
  }
  const ah=av.map(v=>cm(alpha,v)),h=sparse([1n],cs,Array(n/L).fill(true)),partial=Array(L).fill(0n),g=new Map();
  for(let i=0;i<n;i++)if(col[i]){
   const a=ar.ids[i],b=br.ids[i],s=i%L;
   if(beta!==null&&i===pin){partial[s]^=cm((a<0?0n:ah[a])^(b<0?0n:bv[b])^beta,h[Math.floor(i/L)]);continue;}
   const key=[s,a,b].join(",");if(!g.has(key))g.set(key,{s,a,b,v:0n});g.get(key).v^=h[Math.floor(i/L)];
  }
  for(const {s,a,b,v} of g.values())partial[s]^=cm((a<0?0n:ah[a])^(b<0?0n:bv[b]),v);
  return xor(partial.map((v,i)=>cm(v,z[i])));
 }
 let cases=0,assertions=0,oldCount=0,sparseCount=0,groupedCount=0;
 const ck=(ok,msg)=>{if(!ok)throw Error(msg);assertions++;};
 for(let d=0;d<=5;d++)for(let t=0;t<12;t++){
  const L=4,n=L*(1<<d),active=t%4===0?0:Math.max(1,Math.floor(n*(t%4)/4));
  const A=Array.from({length:n},(_,i)=>i>=active||t%3===0?[]:Array.from({length:(i%4)+1},(_,j)=>(i%7+3*j)%Math.max(active,1)));
  const B=Array.from({length:n},(_,i)=>i>=active||t%5===0?[]:[(i%5)%Math.max(active,1), (i%7+1)%Math.max(active,1)]);
  const point=()=>Array.from({length:d},(_,i)=>i%4===0&&t%3===0?0n:i%4===1&&t%3===0?1n:rand());
  const rs=point(),cs=point(),w=Array.from({length:L},rand),z=Array.from({length:L},rand),alpha=t%4===0?0n:t%4===1?1n:rand(),beta=t%2===0?null:rand(),pin=n-1;
  const u=dense(w,rs),v=dense(z,cs);
  const va=xor(A.map((s,i)=>mul(xor(s.map(j=>u[j])),v[i]))),vb=xor(B.map((s,i)=>mul(xor(s.map(j=>u[j])),v[i])));
  const ref=mul(alpha,va)^vb^(beta===null?0n:mul(beta,v[pin]));
  const live=Array.from({length:n},(_,i)=>i%3===0||i===n-1);count=0;const sv=sparse(w,rs,live);ck(sv.every((x,i)=>x===(live[i]?u[i]:0n)),"masked tensor");ck(count<=L*((1<<d)-1),"tensor count");
  count=0;const a=contract(A,B,w,z,rs,cs,alpha,beta,pin,"sparse");sparseCount+=count;ck(a===ref,"sparse parity");
  count=0;const b=contract(A,B,w,z,rs,cs,alpha,beta,pin,"grouped");groupedCount+=count;ck(b===ref,"grouped parity");
  oldCount+=L*((1<<d)-1)+n+((1<<d)-1)+n+L;cases++;
 }
 return {schema:"pqgc01b-static-matrix-contraction/v1",cases,assertions,baseline_reference_products:oldCount,support_pruned_products:sparseCount,grouped_bilinear_products:groupedCount,scope:"Synthetic GF128 column supports and pin terms; both rewrites recompute original matrix identity; no actual Flock matrix result until native profiling."};
}
console.log(JSON.stringify(probe(),null,2));
