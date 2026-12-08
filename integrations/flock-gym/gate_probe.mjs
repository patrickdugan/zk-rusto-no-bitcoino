// PQGC-01B: dependency-free counted primitive reference, Node.js >= 20.
// Reproduce: node integrations/flock-gym/gate_probe.mjs
function probe(){
  let gates=0, cases=0;
  const ck=(ok,msg)=>{if(!ok)throw Error(msg);cases++};
  const and=(a,b)=>{gates++;return a&b};
  const poly=(1n<<128n)|0x87n, mask=(1n<<128n)-1n;
  function reduce(z){for(let i=254;i>=128;i--)if((z>>BigInt(i))&1n)z^=poly<<BigInt(i-128);return z;}
  function carryless(a,b,n){
    if(n===1)return BigInt(and(Number(a),Number(b)));
    const h=n/2,s=BigInt(h),m=(1n<<s)-1n;
    const a0=a&m,a1=a>>s,b0=b&m,b1=b>>s;
    const p=carryless(a0,b0,h),q=carryless(a1,b1,h),r=carryless(a0^a1,b0^b1,h);
    return p^((r^p^q)<<s)^(q<<(2n*s));
  }
  const mul=(a,b)=>reduce(carryless(a,b,128));
  function ref(a,b){let r=0n;for(let i=0;i<128;i++){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=poly;}return r;}
  function invx(a){return (a>>1n)^((a&1n)?((1n<<127n)|0x43n):0n);}
  function ext(a,b){const p=mul(a[0],b[0]),q=mul(a[1],b[1]),r=mul(a[0]^a[1],b[0]^b[1]);return [p^invx(q),r^p];}
  let seed=0x123456789abcdefn;
  function rand(){seed=(seed*6364136223846793005n+1442695040888963407n)&mask;return seed;}
  for(let i=0;i<64;i++){
    const a=[rand(),rand()],b=[rand(),rand()];
    gates=0;ck(mul(a[0],b[0])===ref(a[0],b[0]),"GF128 parity");ck(gates===2187,"GF128 cost");
    gates=0;const out=ext(a,b),p=ref(a[0],b[0]),q=ref(a[1],b[1]);
    ck(out[0]===(p^ref(q,(1n<<127n)|0x43n))&&out[1]===(ref(a[0],b[1])^ref(a[1],b[0])^q),"GF256 parity");
    ck(gates===6561,"GF256 cost");
  }
  function add(a,b,zeroLow=false,constant=false){
    let r=0,c=0,variable=false;
    if(zeroLow&&((b&1)!==0))throw Error("expected zero low bit");
    for(let i=0;i<32;i++){
      const x=(a>>>i)&1,y=(b>>>i)&1;
      r|=(x^y^c)<<i;
      if(i===31)break;
      if(constant&&!variable){c=x?y:0;if(x)variable=true;}
      else if(i===0&&zeroLow)c=0;
      else c=x^and(x^y,x^c);
    }return r>>>0;
  }
  function fused(a,b,c){
    let m=0;for(let i=0;i<31;i++){const x=(a>>>i)&1,y=(b>>>i)&1,z=(c>>>i)&1;m|=(z^and(x^z,y^z))<<i;}
    return add((a^b^c)>>>0,(m<<1)>>>0,true);
  }
  for(let i=0;i<128;i++){
    const a=Number(rand()&0xffffffffn),b=Number(rand()&0xffffffffn),c=Number(rand()&0xffffffffn);
    gates=0;ck(add(a,b)===((a+b)>>>0),"ADD parity");ck(gates===31,"ADD cost");
    gates=0;ck(fused(a,b,c)===((a+b+c)>>>0),"ADD3 parity");ck(gates===61,"ADD3 cost");
  }
  const iv=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const perm=[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];
  const rot=(x,n)=>((x>>>n)|(x<<(32-n)))>>>0;
  function blake3Single(bytes){
    let m=Array(16).fill(0);bytes.forEach((x,i)=>m[i>>2]|=x<<((i&3)*8));m=m.map(x=>x>>>0);
    const v=[...iv,...iv.slice(0,4),0,0,bytes.length,11];
    function g(a,b,c,d,x,y,special){
      v[a]=fused(v[a],v[b],x);v[d]=rot(v[d]^v[a],16);
      v[c]=add(v[c],v[d],false,special);v[b]=rot(v[b]^v[c],12);
      v[a]=fused(v[a],v[b],y);v[d]=rot(v[d]^v[a],8);
      v[c]=add(v[c],v[d]);v[b]=rot(v[b]^v[c],7);
    }
    const idx=[[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],[0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]];
    for(let r=0;r<7;r++){idx.forEach((ix,j)=>g(...ix,m[2*j],m[2*j+1],r===0&&j<4));m=perm.map(i=>m[i]);}
    return v.slice(0,8).map((x,i)=>(x^v[i+8])>>>0).flatMap(x=>[x&255,(x>>>8)&255,(x>>>16)&255,x>>>24]).map(x=>x.toString(16).padStart(2,"0")).join("");
  }
  for(const [input,want] of [[[],"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"],[[97,98,99],"6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"]]){
    gates=0;ck(blake3Single(input)===want,"BLAKE3 KAT");ck(gates===10298,"BLAKE3 cost");
  }
  const costs={gf128_variable_mul:2187,gf256_variable_mul:6561,gf256_by_gf128_variable_mul:4374,blake3_compression:10298,add32:31,add32_three:61};
  const budget=6250000;
  return {schema:"pqgc01b-primitive-probe/v1",assertions_passed:cases,primitive_nonfree_ands:costs,budget_100MB_at_16B:budget,exclusive_budget_ceiling:{gf128_mul:Math.floor(budget/2187),gf256_mul:Math.floor(budget/6561),blake3_compression:Math.floor(budget/10298)},scope:"Counted primitive reference paths only; GF256-by-GF128 derived from two base products; BLAKE3 KATs single-block only; no native verifier run, no serialized garbling, no complete SNARK or PQ security claim."};
}
console.log(JSON.stringify(probe(),null,2));
