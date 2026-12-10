import {pathToFileURL} from "node:url";
export function mixed1443(){
 const P=(1n<<128n)|0x87n,B=(1n<<128n)-1n,M=(1n<<256n)-1n,U=1n<<128n;
 const gf4=(a,b)=>{let x=(b&1?a:0)^(b&2?a<<1:0);return x&4?x^7:x;};
 const inv=a=>{if(!a)throw Error("zero inverse");return gf4(a,a)};
 let assertions=0;function ck(x,msg){if(!x)throw Error(msg);assertions++;}
 function baseMul(a,b){let x=0n;while(b){if(b&1n)x^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return x;}
 function mul(a,b){const a0=a&B,a1=a>>128n,b0=b&B,b1=b>>128n;const p=baseMul(a0,b0),q=baseMul(a1,b1);const c0=p^((q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n));const c1=baseMul(a0,b1)^baseMul(a1,b0)^q;return c0|(c1<<128n);}
 function power(a,n){let v=1n;while(n){if(n&1n)v=mul(v,a);a=mul(a,a);n>>=1n;}return v}
 // Reuse the exact GF(4) subfield generator from the pinned AES embedding.
 const phi=[1n,0xdcb364640a222fe6b8330483c2e9849n,0x3d5bd35c94646a247573da4a5f7710edn,0x6d58c4e181f9199f41a12db1f974f3acn,0xa72ec17764d7ced55e2f716f4ede412fn,0x4d52354a3a3d8c865cb10fbabcf00118n,0x553e92e8bc0ae9a795ed1f57f3632d4dn,0x93252331bf042b11512625b1f09fa87en];
 const omega=phi.reduce((v,x,i)=>v^((188>>i&1)?x:0n),0n);
 ck((mul(omega,omega)^omega^1n)===0n,"GF4 root");
 const K=[0n,1n,omega,omega^1n];
 for(let i=0;i<4;i++)for(let j=0;j<4;j++)ck(mul(K[i],K[j])===K[gf4(i,j)],"embedding");
 function mod(p,q){const r=p.slice(),d=q.length-1;while(r.length<d)r.push(0);for(let j=r.length-1;j>=d;j--){const t=r[j];for(let k=0;k<d;k++)r[j-d+k]^=gf4(t,q[k]);r[j]=0;}return r.slice(0,d);}
 function at(p,x){let v=0;for(let j=p.length-1;j>=0;j--)v=gf4(v,x)^p[j];return v;}
 function coeff(n,d){return Array.from({length:d},(_,i)=>n>>(2*i)&3);}
 function irreducible(d){const r=[];for(let n=0;n<4**d;n++){const p=[...coeff(n,d),1];let bad=false;for(let k=1;k<=Math.floor(d/2)&&!bad;k++)for(let j=0;j<4**k;j++){const q=[...coeff(j,k),1];if(mod(p,q).every(x=>x===0)){bad=true;break;}}if(!bad)r.push(p);}return r;}
 const irr2=irreducible(2),irr3=irreducible(3),irr4=irreducible(4);
 ck(irr2.length===6&&irr3.length===20&&irr4.length===60,"irreducible census");
 const places=[{kind:"finite",x:0,d:1},{kind:"finite",x:1,d:1},{kind:"infinity",d:1},...irr2.map(q=>({kind:"residue",q,d:2})),...irr3.map(q=>({kind:"residue",q,d:3})),...irr4.slice(0,45).map(q=>({kind:"residue",q,d:4}))];
 const dim=255;
 ck(places.reduce((s,p)=>s+p.d,0)===dim,"degree budget");
 function evalPlaces(p,degree,places){return places.flatMap(q=>q.kind==="finite"?[at(p,q.x)]:q.kind==="infinity"?[p[degree]||0]:mod(p,q.q));}
 function inverse(places,dim){const cols=Array.from({length:dim},(_,i)=>evalPlaces(Array.from({length:dim},(_,j)=>+(i===j)),dim-1,places));const mat=Array.from({length:dim},(_,i)=>Array.from({length:2*dim},(_,j)=>j<dim?cols[j][i]:+(j-dim===i)));for(let i=0;i<dim;i++){const p=mat.findIndex((r,j)=>j>=i&&r[i]);ck(p>=i,"CRT rank");[mat[i],mat[p]]=[mat[p],mat[i]];const f=inv(mat[i][i]);mat[i]=mat[i].map(x=>gf4(x,f));for(let j=0;j<dim;j++)if(j!==i){const c=mat[j][i];if(c)mat[j]=mat[j].map((x,k)=>x^gf4(c,mat[i][k]));}}const v=mat.map(r=>r.slice(dim));for(let j=0;j<dim;j++){const x=evalPlaces(v.map(r=>r[j]),dim-1,places);ck(x.every((n,i)=>n===+(i===j)),"CRT inverse");}return v;}
 function reconstruct(m,v){return m.map(r=>r.reduce((a,x,i)=>a^gf4(x,v[i]),0));}
 const scalar=[{m:1,o:3},{m:2,o:1},{m:3,o:2}];
 function karQuad(q){const [c,b]=q;return scalar.flatMap(t=>[{m:t.m,o:t.o|t.o<<2},{m:t.m<<2,o:gf4(c,t.o)|gf4(b^1,t.o)<<2},{m:t.m^(t.m<<2),o:t.o<<2}]);}
 const local3=[...Array.from({length:4},(_,x)=>({kind:"finite",x,d:1})),{kind:"infinity",d:1}];
 const local4=[...local3,{kind:"residue",q:irr2[0],d:2}];
 const inv3=inverse(local3,5),inv4=inverse(local4,7);
 const par=x=>{x^=x>>4;x^=x>>2;x^=x>>1;return x&1};
 function pack(v){return v.reduce((a,x,i)=>a|(x<<(2*i)),0);}
 function localTerms(q){
  const d=q.length-1;
  if(d===2)return karQuad(q);
  const pl=d===3?local3:local4,iv=d===3?inv3:inv4,dim=2*d-1,terms=[];
  const evals=Array.from({length:2*d},(_,i)=>evalPlaces(coeff(1<<i,d),d-1,pl));
  let off=0;
  for(const p of pl){const local=p.d===1?scalar:karQuad(p.q);
   for(const t of local){let m=0;for(let i=0;i<2*d;i++)if(par(pack(evals[i].slice(off,off+p.d))&t.m))m|=1<<i;
    const v=Array(dim).fill(0);for(let j=0;j<p.d;j++)v[off+j]=t.o>>(2*j)&3;
    const o=pack(mod(reconstruct(iv,v),q));terms.push({m,o});
   }off+=p.d;
  }
  return terms;
 }
 function localMul(a,b,q){let d=q.length-1,p=Array(2*d-1).fill(0);for(let i=0;i<d;i++)for(let j=0;j<d;j++)p[i+j]^=gf4(a>>(2*i)&3,b>>(2*j)&3);return pack(mod(p,q));}
 const blocks=places.map(p=>({bits:2*p.d,terms:p.d===1?scalar:localTerms(p.q)}));
 let localPairs=0,localTermsCount=0;
 for(let j=0;j<blocks.length;j++){const b=blocks[j],p=places[j],size=1<<b.bits,active=Array.from({length:size},(_,a)=>b.terms.map(t=>par(a&t.m)));ck(b.terms.length===[0,3,9,15,24][p.d],"local cost");
 for(let a=0;a<size;a++)for(let c=0;c<size;c++){let v=0;for(let t=0;t<b.terms.length;t++)if(active[a][t]&active[c][t])v^=b.terms[t].o;ck(v===(p.d===1?gf4(a,c):localMul(a,c,p.q)),"local multiplication");localPairs++;}
 localTermsCount+=b.terms.length;
 }
 ck(localTermsCount===1443,"1443 ANDs");
 // u generates the entire extension: x=(u²+u)^-1.
 // Check the pinned relation and actual 256-dimensional coordinate rank.
 ck((mul(U,U)^U)===((1n<<127n)|0x43n),"extension relation");
 ck(mul(mul(U,U)^U,2n)===1n,"generator relation");
 const powersU=[1n];for(let i=1;i<=254;i++)powersU.push(mul(powersU[i-1],U));
 const piv=Array(256).fill(0n),co=Array(256).fill(0n);
 for(let i=0;i<256;i++){let v=mul(K[1<<(i%2)],powersU[i>>1]),w=1n<<BigInt(i);for(let j=255;j>=0;j--)if(v>>BigInt(j)&1n){if(piv[j]){v^=piv[j];w^=co[j]}else{piv[j]=v;co[j]=w;break;}}ck(v!==0n,"F256 basis");}
 function coords(v){let w=0n;for(let j=255;j>=0;j--)if(v>>BigInt(j)&1n){v^=piv[j];w^=co[j];}ck(v===0n,"basis conversion");return Array.from({length:128},(_,i)=>Number(w>>BigInt(2*i)&3n));}
 const inverseGlobal=inverse(places,dim);
 const evalRows=Array(2*dim).fill(0n),outputImages=[];
 for(let i=0;i<256;i++){const v=evalPlaces(coords(1n<<BigInt(i)),127,places);for(let k=0;k<dim;k++)for(let b=0;b<2;b++)if(v[k]>>b&1)evalRows[2*k+b]|=1n<<BigInt(i);}
 for(let i=0;i<2*dim;i++){const v=Array(dim).fill(0);v[i>>1]=1<<(i%2);const w=reconstruct(inverseGlobal,v);let x=0n;for(let j=dim-1;j>=0;j--)x=mul(x,U)^K[w[j]];outputImages.push(x);}
 const terms=[];let off=0;
 for(const b of blocks){b.offset=off;for(const t of b.terms){let m=0n,o=0n;for(let i=0;i<b.bits;i++){if(t.m>>i&1)m^=evalRows[off+i];if(t.o>>i&1)o^=outputImages[off+i];}ck(m!==0n&&o!==0n,"term");terms.push({m,o});}off+=b.bits;}
 ck(off===510&&terms.length===1443,"global shape");
 // Expected products use the actual tower coordinates, not the CRT basis.
 // Precompute monomial GHASH powers and their x^-1 multiples.
 const pows=[1n];for(let i=1;i<=254;i++)pows.push(baseMul(pows[i-1],2n));
 const active=Array.from({length:256},(_,i)=>terms.filter(t=>t.m>>BigInt(i)&1n));
 for(let i=0;i<256;i++)for(let j=0;j<256;j++){let v=0n;for(const t of active[i])if(t.m>>BigInt(j)&1n)v^=t.o;const p=pows[(i%128)+(j%128)];const expected=i<128&&j<128?p:i>=128&&j>=128?((p>>1n)^((p&1n)?((1n<<127n)|0x43n):0n))|(p<<128n):p<<128n;ck(v===expected,"ordered F256 basis");}
 let state=0xc0de020bn;const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state;};
 const parity=x=>{let p=0;while(x){x&=x-1n;p^=1;}return p};
 for(let i=0;i<144;i++){const ed=[0n,1n,M,1n<<255n],a=i<16?ed[i>>2]:rand(),b=i<16?ed[i&3]:rand();let v=0n;for(const t of terms)if(parity(t.m&a)&&parity(t.m&b))v^=t.o;ck(v===mul(a,b),"full field");}
 return {terms,blocks,evalRows,outputImages,receipt:{schema:"pqgc01b-f256-crt1443/v1",base_field:"GF(4)",omega:omega.toString(16),representation_degree:128,crt_dimension:255,place_counts:{linear:3,quadratic:6,cubic:20,quartic:45},irreducible_census:{degree2:6,degree3:20,degree4:60},places,local_field_pairs:localPairs,nonfree_ands:1443,field_basis_pairs:65536,random_and_edge_pairs:144,assertions,scope:"Exact mixed-degree GF4 CRT over the pinned F256 tower, canonical c0/c1 coordinates, exhaustive local products and complete ordered binary basis pairs."}};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)console.log(JSON.stringify(mixed1443().receipt,null,2));
