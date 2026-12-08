function probe(){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 let state=0xc0de013bn,count=0;
 function rand(){state=(state*6364136223846793005n+1442695040888963407n)&M;return state;}
 function mul(a,b){count++;let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
 function plan(l,d,live){
  const size=1<<d,full=size-1,n=l*size;
  if(live.length!==n)throw Error("shape");
  function projection(mask){const s=new Uint8Array(n);for(let i=0;i<n;i++)if(live[i])s[i%l+l*((i/l|0)&mask)]=1;return s;}
  const counts=Array.from({length:size},(_,m)=>projection(m).reduce((a,b)=>a+b,0));
  const pop=x=>{let c=0;while(x){x&=x-1;c++;}return c;};
  const rem=Array(size).fill(0),next=Array(size).fill(-1);
  for(let s=full-1;s>=0;s--){let best=Infinity;for(let b=0;b<d;b++)if(!(s>>b&1)){const v=counts[s]+rem[s|1<<b];if(v<best){best=v;next[s]=b;}}rem[s]=best;}
  let best={prefix:0,cost:rem[0]};for(let s=1;s<size;s++){let k=pop(s),c=(1<<k)-2+counts[s]+rem[s];if(c<best.cost)best={prefix:s,cost:c};}
  const order=[];let s=best.prefix;while(s!==full){const b=next[s];order.push(b);s|=1<<b;}
  let baseline=0;for(let i=0;i<d;i++)baseline+=counts[(1<<i)-1];
  const direct=d===0?0:size-2+counts[full];
  return {...best,order,baseline,direct,active:counts[full],counts,projection};
 }
 function evalplan(l,point,live,seed,p){
  const d=point.length,size=1<<d,n=l*size;let mask=p.prefix,v=Array(n).fill(0n),pr=p.projection(mask);
  if(mask===0){for(let i=0;i<l;i++)if(pr[i])v[i]=seed[i];}
  else{
   const high=Array(size).fill(0n);let done=0;
   for(let b=0;b<d;b++)if(mask>>b&1){const r=point[b],bit=1<<b;if(done===0){high[0]=1n^r;high[bit]=r;}else for(let j=0;j<size;j++)if((j&done)===j){const h=mul(high[j],r);high[j]^=h;high[j|bit]=h;}done|=bit;}
   for(let i=0;i<n;i++)if(pr[i])v[i]=mul(seed[i%l],high[i/l|0]);
  }
  for(const b of p.order){const bit=1<<b;const next=p.projection(mask|bit);for(let i=0;i<n;i++)if(pr[i]){
    const j=i+l*bit,lo=next[i],hi=next[j],old=v[i];
    if(hi){v[j]=mul(old,point[b]);v[i]=lo?old^v[j]:0n;}else if(lo)v[i]=mul(old,1n^point[b]);else throw Error("projection");
   }mask|=bit;pr=next;}
  return v;
 }
 function dense(l,point,live,seed){let out=[];for(let h=0;h<1<<point.length;h++){let e=1n;for(let b=0;b<point.length;b++)e=mul(e,(h>>b&1)?point[b]:1n^point[b]);for(let i=0;i<l;i++)out.push(live[h*l+i]?mul(seed[i],e):0n);}return out;}
 let cases=0,assertions=0,exhaustive=0,oldTotal=0,newTotal=0;
 function ck(x,m){if(!x)throw Error(m);assertions++;}
 for(let d=0;d<=5;d++)for(const l of [1,4,8])for(let t=0;t<8;t++){
  const n=l*(1<<d),live=Array.from({length:n},(_,i)=>t===0?false:t===1?true:t===2?i<n*0.714:t===3?i%3===0:(rand()>>17n)%5n<3n);
  const p=plan(l,d,live),seed=Array.from({length:l},rand),point=Array.from({length:d},(_,i)=>t===4&&i===0?0n:t===5&&i===0?1n:rand());
  const full=(1<<d)-1;
  let exact=Infinity;
  function search(mask,c){if(mask===full){exact=Math.min(exact,c);exhaustive++;return;}for(let b=0;b<d;b++)if(!(mask>>b&1))search(mask|1<<b,c+p.counts[mask]);}
  search(0,0);for(let s=1;s<=full;s++){let k=0;for(let b=0;b<d;b++)if(s>>b&1)k++;search(s,(1<<k)-2+p.counts[s]);}
  ck(p.cost===exact,"DP exhaustive optimality");ck(p.cost<=p.baseline,"baseline");
  const a=dense(l,point,live,seed);count=0;const b=evalplan(l,point,live,seed,p);
  ck(count===p.cost,"multiplication count");ck(a.every((v,i)=>v===b[i]),"tensor parity");
  if(d>0){const all={...p,prefix:full,order:[]};count=0;const c=evalplan(l,point,live,seed,all);ck(count===p.direct,"direct count");ck(a.every((v,i)=>v===c[i]),"direct parity");}
  oldTotal+=p.baseline;newTotal+=p.cost;cases++;
 }
 const p=plan(64,8,Array.from({length:16384},(_,i)=>i<11707));
 return {schema:"pqgc01b-row-tensor-dp/v1",cases,assertions,exhaustive_candidate_orders:exhaustive,synthetic_baseline_products:oldTotal,synthetic_dp_products:newTotal,layout_prediction:{active_rows:p.active,baseline_products:p.baseline,shared_all_products:p.direct,dp_products:p.cost,shared_prefix_mask:p.prefix,remaining_order:p.order},scope:"Exact sparse tensor identity and minimum multiplication count within shared-prefix plus one-coordinate expansion family; contiguous layout prediction requires actual CSC native verification."};
}
console.log(JSON.stringify(probe(),null,2));
