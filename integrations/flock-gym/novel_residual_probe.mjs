function probe(){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 let count=0,state=0xc0de009cn;
 const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state;};
 function mul(a,b){count++;let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v;}
 const add=(a,b)=>[a[0]^b[0],a[1]^b[1]],scale=(a,b)=>[mul(a[0],b),mul(a[1],b)],invx=x=>(x>>1n)^((x&1n)?((1n<<127n)|0x43n):0n);
 const product=(a,b)=>{let p0=mul(a[0],b[0]),p1=mul(a[1],b[1]),p2=mul(a[0]^a[1],b[0]^b[1]);return [p0^invx(p1),p2^p0];};
 const same=(a,b)=>a[0]===b[0]&&a[1]===b[1];
 let assertions=0,cases=0,oldTotal=0,newTotal=0;const ck=(ok,m)=>{if(!ok)throw Error(m);assertions++;};
 for(let d=0;d<=7;d++)for(let trial=0;trial<8;trial++){
  const Q=trial===0?0:trial+1;
  const qs=Array.from({length:Q},(_,i)=>({weight:trial===1?0n:trial===2?1n:rand(),prefix:[rand(),rand()],suffix:Array.from({length:d},(_,j)=>trial===3&&j===0?0n:trial===4&&j===0?1n:rand())}));
  count=0;
  const a=Array.from({length:1<<d},(_,y)=>qs.reduce((v,q)=>{let tail=[1n,0n];for(let j=0;j<d;j++)if(y>>j&1)tail=product(tail,[q.suffix[j],0n]);return add(v,scale(product(q.prefix,tail),q.weight));},[0n,0n]));
  const old=count;
  count=0;const b=Array.from({length:1<<d},()=>[0n,0n]);
  for(const q of qs){const v=[scale(q.prefix,q.weight)];for(const w of q.suffix){const h=v.map(x=>scale(x,w));v.push(...h);}for(let i=0;i<v.length;i++)b[i]=add(b[i],v[i]);}
  ck(a.every((x,i)=>same(x,b[i])),"residual parity");
  ck(old===Q*(5*(1<<d)+(d===0?0:3*d*(1<<(d-1)))),"old count");
  ck(count===Q*2*(1<<d),"new count");
  oldTotal+=old;newTotal+=count;cases++;
 }
 return {schema:"pqgc01b-novel-residual-monomials/v1",cases,assertions,baseline_body_products:oldTotal,seeded_monomial_products:newTotal,scope:"Exact GF256 residual suffix contraction; base multiplication counts exclude common prefix and query weights; fixtures include zero/one and empty queries."};
}
console.log(JSON.stringify(probe(),null,2));
