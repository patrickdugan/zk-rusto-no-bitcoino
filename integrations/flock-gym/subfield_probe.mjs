// Reproduce with Node >=20. Pinned Flock PHI_8_TABLE basis.
export function probe(emitTerms=false) {
  const poly=(1n<<128n)|0x87n, mask=(1n<<128n)-1n;
  const phiBasis=[0x1n,0xdcb364640a222fe6b8330483c2e9849n,0x3d5bd35c94646a247573da4a5f7710edn,0x6d58c4e181f9199f41a12db1f974f3acn,0xa72ec17764d7ced55e2f716f4ede412fn,0x4d52354a3a3d8c865cb10fbabcf00118n,0x553e92e8bc0ae9a795ed1f57f3632d4dn,0x93252331bf042b11512625b1f09fa87en];
  function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=poly;}return r;}
  function reduce8(x){for(let i=14;i>=8;i--)if(x&(1<<i))x^=0x11b<<(i-8);return x;}
  function mul8(a,b){let p=0;for(let i=0;i<8;i++)if((b>>i)&1)p^=a<<i;return reduce8(p);}
  function inv8(a){if(!a)throw Error("zero inverse");let p=1;for(let i=0;i<254;i++)p=mul8(p,a);return p;}
  function embed(a){let v=0n;for(let i=0;i<8;i++)if(a>>i&1)v^=phiBasis[i];return v;}
  let asserts=0;function ck(ok,msg){if(!ok)throw Error(msg);asserts++;}
  // Exhaustively certify the subfield embedding on GF(2)-basis products.
  for(let i=0;i<8;i++)for(let j=0;j<8;j++)ck(mul(phiBasis[i],phiBasis[j])===embed(mul8(1<<i,1<<j)),"embedding");
  // Coordinate conversion: 16 coefficients in the embedded byte field,
  // polynomial basis 1,x,...,x^15 (x = GHASH generator).
  const piv=Array(128).fill(0n), coord=Array(128).fill(0n);
  for(let j=0;j<16;j++)for(let k=0;k<8;k++){
    let v=mul(phiBasis[k],1n<<BigInt(j)),w=1n<<BigInt(8*j+k);
    for(let i=127;i>=0;i--)if((v>>BigInt(i))&1n){if(piv[i]){v^=piv[i];w^=coord[i];}else{piv[i]=v;coord[i]=w;break;}}
    ck(v!==0n,"extension basis rank");
  }
  function coords(v){let w=0n;for(let i=127;i>=0;i--)if((v>>BigInt(i))&1n){v^=piv[i];w^=coord[i];}if(v)throw Error("rank");return w;}
  function eval8(c,t){let v=0;for(let i=15;i>=0;i--)v=mul8(v,t)^Number((c>>BigInt(i*8))&255n);return v;}
  const evalMasks=Array.from({length:31},()=>Array(8).fill(0n));
  for(let i=0;i<128;i++){const c=coords(1n<<BigInt(i));for(let t=0;t<31;t++){const v=eval8(c,t);for(let j=0;j<8;j++)if(v>>j&1)evalMasks[t][j]|=1n<<BigInt(i);}}
  // Lagrange basis polynomials over GF256, evaluated at GHASH x.
  // Degree <= 30 products reconstruct exactly before reduction in GF128.
  const lag=[];
  for(let i=0;i<31;i++){
    let p=[1],den=1;
    for(let j=0;j<31;j++)if(j!==i){const q=Array(p.length+1).fill(0);p.forEach((v,k)=>{q[k]^=mul8(v,j);q[k+1]^=v;});p=q;den=mul8(den,i^j);}
    p=p.map(x=>mul8(x,inv8(den)));
    for(let j=0;j<31;j++){let v=0;for(let k=p.length-1;k>=0;k--)v=mul8(v,j)^p[k];ck(v===(i===j?1:0),"Lagrange delta");}
    let z=0n;for(let k=p.length-1;k>=0;k--)z=mul(z,2n)^embed(p[k]);lag.push(z);
  }
  // Bilinear Karatsuba decomposition for eight coefficient bits. Its leaves
  // have a single AND of input parities; all routing and AES reduction linear.
  function kar(a){
    if(a.length===1)return [{m:a[0],p:1}];
    const h=a.length/2,lo=a.slice(0,h),hi=a.slice(h);
    return [...kar(lo).map(t=>({m:t.m,p:t.p^(t.p<<h)})),
      ...kar(hi).map(t=>({m:t.m,p:(t.p<<h)^(t.p<<(2*h))})),
      ...kar(lo.map((x,i)=>x^hi[i])).map(t=>({m:t.m,p:t.p<<h}))];
  }
  const byteTerms=kar(Array.from({length:8},(_,i)=>1<<i)).map(t=>({m:t.m,o:reduce8(t.p)}));
  ck(byteTerms.length===27,"27 byte ANDs");
  function parity8(x){x^=x>>4;x^=x>>2;x^=x>>1;return x&1;}
  const byteActive=Array.from({length:256},(_,a)=>byteTerms.map(t=>parity8(a&t.m)));
  for(let a=0;a<256;a++)for(let b=0;b<256;b++){
    let r=0;for(let t=0;t<27;t++)if(byteActive[a][t]&byteActive[b][t])r^=byteTerms[t].o;
    ck(r===mul8(a,b),"byte exhaustive");
  }
  // Compose all fixed maps into one symmetric bilinear XOR-AND-XOR circuit.
  const termsByMask=new Map();
  for(let t=0;t<31;t++)for(const bt of byteTerms){let m=0n;for(let j=0;j<8;j++)if(bt.m>>j&1)m^=evalMasks[t][j];const o=mul(lag[t],embed(bt.o));termsByMask.set(m,(termsByMask.get(m)??0n)^o);}
  const terms=[...termsByMask.entries()].filter(([m,o])=>m!==0n&&o!==0n).map(([m,o])=>({m,o}));
  ck(terms.length<=837,"AND budget");
  function pop(x){let n=0;while(x){x&=x-1n;n++;}return n;}
  function circuit(a,b){let r=0n;for(const t of terms)if((pop(a&t.m)&1)&(pop(b&t.m)&1))r^=t.o;return r;}
  // Because this map is bilinear, checking every ordered basis pair proves
  // equality of the constructed circuit for all 2^256 input pairs.
  const active=Array.from({length:128},(_,i)=>terms.filter(t=>(t.m>>BigInt(i))&1n));
  const powers=[1n];for(let k=1;k<=254;k++)powers.push(mul(powers[k-1],2n));
  for(let i=0;i<128;i++)for(let j=0;j<128;j++){
    let r=0n;for(const t of active[i])if((t.m>>BigInt(j))&1n)r^=t.o;
    ck(r===powers[i+j],"complete bilinear basis");
  }
  let seed=0xc0de005bn;function rand(){seed=(seed*6364136223846793005n+1442695040888963407n)&mask;return seed;}
  for(let i=0;i<128;i++){const a=rand(),b=rand();ck(circuit(a,b)===mul(a,b),"random GHASH");}
  for(const a of [0n,1n,mask,1n<<127n])for(const b of [0n,1n,mask,1n<<127n])ck(circuit(a,b)===mul(a,b),"edge GHASH");
  // Each distinct input parity mask requires popcount-1 XORs for each input.
  // Each output bit XORs the contributing AND terms. No cross-mask CSE.
  const inputXors=2*terms.reduce((s,t)=>s+pop(t.m)-1,0);
  const outFan=Array(128).fill(0);for(const t of terms)for(let i=0;i<128;i++)if((t.o>>BigInt(i))&1n)outFan[i]++;
  const outputXors=outFan.reduce((s,n)=>s+Math.max(0,n-1),0);
  const receipt = {schema:"pqgc01b-gf128-subfield-bilinear/v1",assertions:asserts,byte_field_pairs:65536,field_basis_pairs:16384,random_field_pairs:128,edge_field_pairs:16,extension_basis_rank:128,interpolation_points:31,byte_multiplication_ands:27,premerge_rank_terms:837,nonfree_ands:terms.length,input_xors_without_cse:inputXors,output_xors_without_cse:outputXors,total_xors_without_cse:inputXors+outputXors,previous_karatsuba_ands:2187,scope:"Explicit bilinear XOR-AND-XOR reference over pinned GHASH and phi8 basis; complete ordered basis-pair equivalence certificate for this circuit; no full verifier or garbling measurement."};
  return emitTerms ? {receipt,terms,evalMasks,byteTerms,lag,embed,mul} : receipt;
}
import { pathToFileURL } from "node:url";
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(probe(),null,2));
}
