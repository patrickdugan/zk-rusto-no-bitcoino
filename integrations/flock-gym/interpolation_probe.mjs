// Pinned PHI_8_TABLE basis from succinctlabs/flock@d5050a6baaccec3270c0609dd74c9f8d75dd5f24.
function probe(basis){
  const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
  function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
  function inv(a){if(a===0n)throw Error("zero inverse");let r=1n,x=a,e=M-1n;while(e){if(e&1n)r=mul(r,x);x=mul(x,x);e>>=1n;}return r;}
  let seed=0xC0DE001Bn;
  function rand(){seed=(seed*6364136223846793005n+1442695040888963407n)&M;return seed;}
  const nodes=[0n];for(const b of basis)nodes.push(...nodes.map(x=>x^b));
  const den=[],denInv=[],maps=[];
  function Z(j,x){for(let k=0;k<j;k++)x=mul(x,x)^mul(den[k],x);return x;}
  for(let j=0;j<basis.length;j++){den.push(Z(j,basis[j]));denInv.push(inv(den[j]));maps.push(Array.from({length:128},(_,i)=>mul(Z(j,1n<<BigInt(i)),denInv[j])));}
  function linear(j,x){let v=0n,i=0;while(x){if(x&1n)v^=maps[j][i];x>>=1n;i++;}return v;}
  let count=0;
  const cmul=(a,b)=>{count++;return mul(a,b);};
  function weights(d,offset,z){
    const out=Array(1<<d).fill(0n);
    function rec(j,a,at,w,root){if(j===0){out[at]=w;return;}const t=linear(j-1,z^a);const hi=root?t:cmul(w,t);rec(j-1,a,at,w^hi,false);rec(j-1,a^basis[j-1],at+(1<<(j-1)),hi,false);}
    rec(d,offset,0,1n,true);return out;
  }
  function evalTree(d,a,z,values,at=0){
    if(d===0)return values[at];
    const l=evalTree(d-1,a,z,values,at),h=evalTree(d-1,a^basis[d-1],z,values,at+(1<<(d-1)));
    return l^cmul(linear(d-1,z^a),l^h);
  }
  function refWeights(d,a,z){
    const ns=nodes.slice(0,1<<d).map(x=>x^a), n=ns.length;
    let denom=1n;for(let i=1;i<n;i++)denom=mul(denom,nodes[i]);const invd=inv(denom);
    const pre=[1n],suf=Array(n+1);suf[n]=1n;
    for(let i=0;i<n;i++)pre.push(mul(pre[i],z^ns[i]));
    for(let i=n-1;i>=0;i--)suf[i]=mul(suf[i+1],z^ns[i]);
    return ns.map((_,i)=>mul(mul(pre[i],suf[i+1]),invd));
  }
  let assertions=0,weightCases=0,evalCases=0,nodeCases=0,linearCases=0,combinedCases=0;
  function ck(ok,msg){if(!ok)throw Error(msg);assertions++}
  const dot=(a,b)=>a.reduce((r,x,i)=>r^mul(x,b[i]),0n);
  for(let j=0;j<8;j++)for(let k=0;k<16;k++){const x=rand(),y=rand();ck(linear(j,x)===mul(Z(j,x),denInv[j]),"linear map");ck(linear(j,x^y)===(linear(j,x)^linear(j,y)),"linearity");linearCases++;}
  for(let d=0;d<=7;d++){
    const n=1<<d;for(const a of [0n,basis[d]]){
      for(let j=0;j<n;j++){const z=a^nodes[j];count=0;let w=weights(d,a,z);ck(w.every((x,i)=>x===(i===j?1n:0n)),"node indicator");ck(count===Math.max(n-2,0),"node weight count");nodeCases++;}
      for(let j=0;j<6;j++){
        const z=rand(), values=Array.from({length:n},rand);const ref=refWeights(d,a,z);
        count=0;const w=weights(d,a,z);ck(w.every((x,i)=>x===ref[i]),"weights vs product");ck(w.reduce((x,y)=>x^y,0n)===1n,"sum weights");ck(count===Math.max(n-2,0),"weight count");weightCases++;
        count=0;const v=evalTree(d,a,z,values);ck(v===dot(ref,values),"eval vs product");ck(count===n-1,"eval count");evalCases++;
      }
    }
    if(d<7){for(let j=0;j<6;j++){
      const z=rand(), vals=Array.from({length:n},rand);const ref=refWeights(d+1,0n,z);
      count=0;const value=cmul(linear(d,z),evalTree(d,basis[d],z,vals));
      ck(value===dot(ref.slice(n),vals),"combined vs product");ck(count===n,"combined count");combinedCases++;
      for(const at of [0,n-1,n,2*n-1]){let v=cmul(linear(d,nodes[at]),evalTree(d,basis[d],nodes[at],vals));ck(v===(at<n?0n:vals[at-n]),"combined node");}
    }}
  }
  return {schema:"pqgc01b-additive-interpolation/v1",assertions,weightCases,evalCases,nodeCases,linearCases,combinedCases,k6:{weights_variable_muls:62,lambda_evaluation_variable_muls:63,combined_evaluation_variable_muls:64,runtime_inversions:0,weights_ands:62*2187,lambda_evaluation_ands:63*2187,combined_evaluation_ands:64*2187},scope:"GHASH F128 and pinned phi8 basis; linear maps compiled from fixed columns; counted field products use Karatsuba primitive cost; not synthesized netlist or full verifier."};
}
const basis=[0x1n,0xdcb364640a222fe6b8330483c2e9849n,0x3d5bd35c94646a247573da4a5f7710edn,0x6d58c4e181f9199f41a12db1f974f3acn,0xa72ec17764d7ced55e2f716f4ede412fn,0x4d52354a3a3d8c865cb10fbabcf00118n,0x553e92e8bc0ae9a795ed1f57f3632d4dn,0x93252331bf042b11512625b1f09fa87en];
console.log(JSON.stringify(probe(basis),null,2));
