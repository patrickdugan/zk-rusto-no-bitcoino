import {byteTerms24} from "./byte_crt24.mjs";
import {pathToFileURL} from "node:url";
export function mixed705(byte){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n,PHI=[1n,0xdcb364640a222fe6b8330483c2e9849n,0x3d5bd35c94646a247573da4a5f7710edn,0x6d58c4e181f9199f41a12db1f974f3acn,0xa72ec17764d7ced55e2f716f4ede412fn,0x4d52354a3a3d8c865cb10fbabcf00118n,0x553e92e8bc0ae9a795ed1f57f3632d4dn,0x93252331bf042b11512625b1f09fa87en];
 let assertions=0;function ck(v,m){if(!v)throw Error(m);assertions++}
 function mul(a,b){let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v}
 function sm(a,b,n,p){let v=0;for(let i=0;i<n;i++)if(b>>i&1)v^=a<<i;for(let i=2*n-2;i>=n;i--)if(v>>i&1)v^=p<<(i-n);return v}
 const m4=(a,b)=>sm(a,b,4,0x13),m8=(a,b)=>sm(a,b,8,0x11b);
 const inv=a=>{if(!a)throw Error("inverse zero");let r=1;for(let i=0;i<14;i++)r=m4(r,a);return r};
 function pow8(a,n){let v=1;while(n){if(n&1)v=m8(v,a);a=m8(a,a);n>>=1;}return v}
 function phi8(a){let v=0n;for(let i=0;i<8;i++)if(a>>i&1)v^=PHI[i];return v}
 const theta=Array.from({length:254},(_,i)=>i+2).find(a=>(pow8(a,4)^a^1)===0);
 ck(theta!==undefined,"GF16 root");const fb=[1,theta,m8(theta,theta),pow8(theta,3)];
 const embed4=a=>fb.reduce((s,v,i)=>s^((a>>i&1)?v:0),0);
 const sub=Array.from({length:16},(_,i)=>embed4(i)),subSet=new Set(sub);
 ck(subSet.size===16,"GF16 embedding rank");
 for(let a=0;a<16;a++)for(let b=0;b<16;b++)ck(m8(embed4(a),embed4(b))===embed4(m4(a,b)),"GF16 homomorphism");
 for(let a=0;a<8;a++)for(let b=0;b<8;b++)ck(mul(PHI[a],PHI[b])===phi8(m8(1<<a,1<<b)),"GF256 embedding");
 const g4=sub.map(phi8);
 const basis=Array.from({length:128},(_,i)=>mul(g4[1<<(i%4)],1n<<BigInt(i>>2)));
 const piv=Array(128).fill(0n),co=Array(128).fill(0n);
 for(let i=0;i<128;i++){
  let v=basis[i],w=1n<<BigInt(i);
  for(let j=127;j>=0;j--)if(v>>BigInt(j)&1n){if(piv[j]){v^=piv[j];w^=co[j]}else{piv[j]=v;co[j]=w;break;}}
  ck(v!==0n,"extension rank");
 }
 function coords(v){let w=0n;for(let j=127;j>=0;j--)if(v>>BigInt(j)&1n){v^=piv[j];w^=co[j]}if(v)throw Error("coordinates");return Array.from({length:32},(_,i)=>Number(w>>BigInt(4*i)&15n))}
 // Enumerate monic irreducible quadratics T²+bT+c, find roots in AES GF256.
 const quads=[];
 outer: for(let b=1;b<16;b++)for(let c=1;c<16;c++){
  if(Array.from({length:16},(_,x)=>m4(x,x)^m4(b,x)^c).includes(0))continue;
  const root=Array.from({length:256},(_,x)=>x).find(x=>!subSet.has(x)&&(m8(x,x)^m8(embed4(b),x)^embed4(c))===0);
  ck(root!==undefined,"quadratic root");
  const inverse=Array(256).fill(-1);
  for(let a=0;a<16;a++)for(let d=0;d<16;d++){const v=embed4(a)^m8(embed4(d),root);ck(inverse[v]<0,"quadratic basis");inverse[v]=a+16*d;}
  quads.push({b,c,root,inverse});
  if(quads.length===23)break outer;
 }
 // The deterministic prefix contains 23 distinct quadratics.
 ck(quads.length===23,"quadratic count");
 const points=Array.from({length:16},(_,i)=>i);
 function residue(p,q){let r=p.slice();while(r.length<2)r.push(0);for(let j=r.length-1;j>=2;j--){const t=r[j];r[j-1]^=m4(t,q.b);r[j-2]^=m4(t,q.c);}return r.slice(0,2);}
 function at(p,x){let v=0;for(let j=p.length-1;j>=0;j--)v=m4(v,x)^p[j];return v}
 function places(p,degree){return [...points.map(x=>at(p,x)),p[degree]||0,...quads.flatMap(q=>residue(p,q))]}
 const dim=63,cols=Array.from({length:dim},(_,i)=>places(Array.from({length:dim},(_,j)=>+(i===j)),62));
 const mat=Array.from({length:dim},(_,i)=>Array.from({length:2*dim},(_,j)=>j<dim?cols[j][i]:+(j-dim===i)));
 for(let j=0;j<dim;j++){
  const p=mat.findIndex((r,i)=>i>=j&&r[j]!==0);ck(p>=j,"CRT rank");[mat[j],mat[p]]=[mat[p],mat[j]];
  const v=inv(mat[j][j]);mat[j]=mat[j].map(x=>m4(x,v));
  for(let i=0;i<dim;i++)if(i!==j){const a=mat[i][j];if(a)mat[i]=mat[i].map((x,k)=>x^m4(a,mat[j][k]));}
 }
 for(let j=0;j<dim;j++){const p=mat.map(r=>r[dim+j]);const v=places(p,62);ck(v.every((x,i)=>x===+(i===j)),"CRT inverse");}
 function interpolate(v){let x=0n;for(let i=dim-1;i>=0;i--){let a=0;for(let j=0;j<dim;j++)a^=m4(mat[i][dim+j],v[j]);x=mul(x,2n)^g4[a];}return x;}
 // Four-bit Karatsuba and reduction in GF16.
 function kar(a){if(a.length===1)return [{m:a[0],p:1}];let h=a.length/2,l=a.slice(0,h),r=a.slice(h);return [...kar(l).map(t=>({m:t.m,p:t.p^(t.p<<h)})),...kar(r).map(t=>({m:t.m,p:(t.p<<h)^(t.p<<(2*h))})),...kar(l.map((x,i)=>x^r[i])).map(t=>({m:t.m,p:t.p<<h}))];}
 const four=kar([1,2,4,8]).map(t=>{let p=t.p;for(let i=6;i>=4;i--)if(p>>i&1)p^=0x13<<(i-4);return {m:t.m,o:p}});
 const parity=x=>{x^=x>>4;x^=x>>2;x^=x>>1;return x&1};
 ck(four.length===9&&byte.length===24,"local ranks");
 for(let a=0;a<16;a++)for(let b=0;b<16;b++){let v=0;for(const t of four)if(parity(a&t.m)&&parity(b&t.m))v^=t.o;ck(v===m4(a,b),"GF16 circuit");}
 const nplaces=40;
 // 17 degree-one and 23 degree-two places, 252 coordinate bits.
 const blocks=Array.from({length:nplaces},(_,i)=>({bits:i<17?4:8,terms:i<17?four:byte}));
 const evalRows=[],outputImages=[];
 for(const b of blocks){b.offset=evalRows.length;evalRows.push(...Array(b.bits).fill(0n));}
 ck(evalRows.length===252,"evaluation width");
 for(let i=0;i<128;i++){
  const r=places(coords(1n<<BigInt(i)),31);
  for(let j=0;j<nplaces;j++){
   const b=blocks[j],value=j<17?r[j]:embed4(r[17+2*(j-17)])^m8(embed4(r[18+2*(j-17)]),quads[j-17].root);
   for(let k=0;k<b.bits;k++)if(value>>k&1)evalRows[b.offset+k]|=1n<<BigInt(i);
  }
 }
 for(let j=0;j<nplaces;j++){
  const b=blocks[j];
  for(let k=0;k<b.bits;k++){
   const v=Array(dim).fill(0);
   if(j<17)v[j]=1<<k;else{const w=quads[j-17].inverse[1<<k];v[17+2*(j-17)]=w&15;v[18+2*(j-17)]=w>>4;}
   outputImages.push(interpolate(v));
  }
 }
 const terms=[];
 for(const b of blocks)for(const t of b.terms){let m=0n,o=0n;for(let i=0;i<b.bits;i++){if(t.m>>i&1)m^=evalRows[b.offset+i];if(t.o>>i&1)o^=outputImages[b.offset+i];}ck(m!==0n&&o!==0n,"nonzero term");terms.push({m,o});}
 ck(terms.length===705,"705 ANDs");
 const powers=[1n];for(let i=1;i<=254;i++)powers.push(mul(powers[i-1],2n));
 const active=Array.from({length:128},(_,i)=>terms.filter(t=>t.m>>BigInt(i)&1n));
 for(let i=0;i<128;i++)for(let j=0;j<128;j++){let v=0n;for(const t of active[i])if(t.m>>BigInt(j)&1n)v^=t.o;ck(v===powers[i+j],"ordered GHASH basis");}
 let state=0xc0de018bn;const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state;};
 const par=x=>{let p=0;while(x){x&=x-1n;p^=1;}return p};
 for(let t=0;t<144;t++){const ed=[0n,1n,M,1n<<127n],a=t<16?ed[t>>2]:rand(),b=t<16?ed[t&3]:rand();let v=0n;for(const k of terms)if(par(a&k.m)&&par(b&k.m))v^=k.o;ck(v===mul(a,b),"field parity");}
 return {terms,blocks,evalRows,outputImages,receipt:{schema:"pqgc01b-gf128-crt705/v1",gf16_modulus:19,gf16_aes_generator:theta,degree:32,finite_places:16,infinity_places:1,quadratic_places:quads.map(({b,c,root})=>({b,c,root})),extension_basis_rank:128,crt_rank:63,gf16_ands:9,gf256_ands:24,nonfree_ands:705,field_basis_pairs:16384,random_and_edge_pairs:144,assertions,scope:"Exact mixed-degree GF16 interpolation in pinned GHASH basis; all ordered bilinear basis pairs checked."}};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)console.log(JSON.stringify(mixed705(byteTerms24().terms).receipt,null,2));
