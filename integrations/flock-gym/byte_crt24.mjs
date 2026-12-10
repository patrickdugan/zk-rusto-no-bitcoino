// Mixed degree CRT multiplication over GF(4) inside AES GF(256).
export function byteTerms24(){
 const gf2=(a,b)=>{let p=0;for(let i=0;i<2;i++)if(b>>i&1)p^=a<<i;return (p&4)?p^7:p};
 const inv=a=>{if(!a)throw Error("zero");return gf2(a,a)};
 function aes(a,b){let p=0;for(let i=0;i<8;i++)if(b>>i&1)p^=a<<i;for(let i=14;i>=8;i--)if(p>>i&1)p^=0x11b<<(i-8);return p;}
 let assertions=0;function ck(ok,m){if(!ok)throw Error(m);assertions++}
 const omega=Array.from({length:254},(_,i)=>i+2).find(a=>(aes(a,a)^a^1)===0);
 const emb=a=>(a&1?1:0)^(a&2?omega:0);
 const power=[1];for(let i=1;i<7;i++)power.push(aes(power[i-1],2));
 const basis=Array.from({length:8},(_,i)=>aes(emb(1<<(i%2)),power[i>>1]));
 const coords=Array(256).fill(-1);
 for(let i=0;i<256;i++){let x=0;for(let b=0;b<8;b++)if(i>>b&1)x^=basis[b];ck(coords[x]<0,"basis");coords[x]=i;}
 for(let a=0;a<4;a++)for(let b=0;b<4;b++)ck(aes(emb(a),emb(b))===emb(gf2(a,b)),"embedding");
 function places(p){
  const v=[];for(let x=0;x<4;x++){let a=0;for(let i=p.length-1;i>=0;i--)a=gf2(a,x)^p[i];v.push(a);}
  v.push(p[6]||0);
  let r=p.slice();while(r.length<7)r.push(0);for(let i=6;i>=2;i--){let t=r[i];r[i-2]^=gf2(t,2);r[i-1]^=t;r[i]=0;}
  return v.concat(r.slice(0,2));
 }
 for(let a=0;a<4;a++)ck((gf2(a,a)^a^2)!==0,"quadratic irreducible");
 const mat=Array.from({length:7},(_,i)=>Array.from({length:14},(_,j)=>j<7?places(Array.from({length:7},(_,k)=>+(k===j)))[i]:+(j-7===i)));
 for(let i=0;i<7;i++){let p=mat.findIndex((r,j)=>j>=i&&r[i]);ck(p>=i,"CRT rank");[mat[i],mat[p]]=[mat[p],mat[i]];const z=inv(mat[i][i]);mat[i]=mat[i].map(x=>gf2(x,z));for(let j=0;j<7;j++)if(j!==i){const f=mat[j][i];mat[j]=mat[j].map((x,k)=>x^gf2(f,mat[i][k]));}}
 const interp=v=>mat.reduce((o,r,i)=>{let z=0;for(let j=0;j<7;j++)z^=gf2(r[j+7],v[j]);return o^aes(emb(z),power[i]);},0);
 for(let j=0;j<7;j++){let v=Array(7).fill(0);v[j]=1;const p=mat.map(r=>r[j+7]);ck(places(p).every((x,i)=>x===v[i]),"CRT inverse");}
 function inputPlaces(a){
  const c=coords[a],p=Array.from({length:4},(_,i)=>(c>>(2*i))&3),v=places(p);v[4]=p[3];return v;
 }
 const gf4Terms=[{m:1,o:3},{m:2,o:1},{m:3,o:2}];
 const local=gf4Terms.flatMap(t=>[
  {m:t.m,out:[t.o,t.o]},
  {m:t.m<<2,out:[gf2(2,t.o),0]},
  {m:t.m^(t.m<<2),out:[0,t.o]}
 ]);
 let terms=[];
 function add(maskFn,output){
  let m=0;for(let i=0;i<8;i++)if(maskFn(inputPlaces(1<<i)))m|=1<<i;
  const o=interp(output);ck(m!==0&&o!==0,"nonzero term");terms.push({m,o});
 }
 function parity(v){v^=v>>4;v^=v>>2;v^=v>>1;return v&1;}
 for(let place=0;place<5;place++)for(const t of gf4Terms){let o=Array(7).fill(0);o[place]=t.o;add(v=>parity(v[place]&t.m),o);}
 for(const t of local){let o=Array(7).fill(0);o[5]=t.out[0];o[6]=t.out[1];add(v=>parity((v[5]|v[6]<<2)&t.m),o);}
 ck(terms.length===24,"rank 24");
 const active=Array.from({length:256},(_,a)=>terms.map(t=>parity(a&t.m)));
 for(let a=0;a<256;a++)for(let b=0;b<256;b++){let r=0;for(let j=0;j<24;j++)if(active[a][j]&active[b][j])r^=terms[j].o;ck(r===aes(a,b),`byte parity ${a},${b}`);}
 return {terms,receipt:{schema:"pqgc01b-gf256-crt24/v1",omega,coordinate_basis:basis,quadratic:[2,1,1],finite_places:4,infinity_places:1,quadratic_places:1,and_gates:24,exhaustive_byte_pairs:65536,assertions}};
}
import {pathToFileURL} from 'node:url';
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)console.log(JSON.stringify(byteTerms24().receipt,null,2));
