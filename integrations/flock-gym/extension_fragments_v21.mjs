import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {compileLinear} from "./subfield_xor_probe.mjs";
function composeFragments(baseNet,compileLinear){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 function mul(a,b){let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v;}
 function inv(a){let p=a,r=1n,e=(1n<<128n)-2n;while(e){if(e&1n)r=mul(r,p);p=mul(p,p);e>>=1n;}return r;}
 const shiftInv=q=>(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n);
 function tower(a,b){const a0=a&M,a1=a>>128n,b0=b&M,b1=b>>128n,q=mul(a1,b1);return (mul(a0,b0)^shiftInv(q))|((mul(a0,b1)^mul(a1,b0)^q)<<128n);}
 function parse(raw,ni,no,header){
   const lines=raw.trimEnd().split("\n"),[ng,nw]=lines[0].split(" ").map(Number);
   if(!Number.isSafeInteger(ng)||ng<no||ng>500000||nw!==ni+ng||lines[1]!==header||lines[2]!==`1 ${no}`||lines[3]!==""||lines.length!==ng+4)throw Error("bounded header");
   const gates=lines.slice(4).map((s,i)=>{const f=s.split(" "),[a,b,w]=f.slice(2,5).map(Number);if(f.length!==6||f[0]!=="2"||f[1]!=="1"||!["AND","XOR"].includes(f[5])||![a,b,w].every(Number.isInteger)||a<0||b<0||a>=w||b>=w||w!==ni+i)throw Error("topology");return {a,b,and:f[5]==="AND"};});
   return {ni,no,gates,nw};
 }
 const base=parse(baseNet,256,128,"2 128 128");if(base.gates.length!==24024||base.gates.filter(g=>g.and).length!==675)throw Error("V19 multiplier shape");
 class Builder{
  constructor(ni){this.ni=ni;this.g=[];this.z=null;}
  gate(a,b,and=false){const w=this.ni+this.g.length;if(a<0||b<0||a>=w||b>=w)throw Error("wire");this.g.push({a,b,and});return w;}
  zero(){if(this.z===null)this.z=this.gate(0,0);return this.z;}
  xor(a,b){return a.map((v,i)=>this.gate(v,b[i]));}
  product(a,b){if(a.length!==128||b.length!==128)throw Error("base arity");const v=a.concat(b);for(const g of base.gates)v.push(this.gate(v[g.a],v[g.b],g.and));return v.slice(-128);}
  linear(map,v){const w=v.slice();for(const [a,b] of map.gate_pairs)w.push(this.gate(w[a],w[b]));return map.outputs.map(x=>x<0?this.zero():w[x]);}
  emit(out,header){const z=this.zero();for(const w of out)this.gate(w,z);return `${this.g.length} ${this.ni+this.g.length}\n${header}\n1 ${out.length}\n\n`+this.g.map(({a,b,and},i)=>`2 1 ${a} ${b} ${this.ni+i} ${and?"AND":"XOR"}`).join("\n")+"\n";}
 }
 const t=new Builder(512),range=(n,o=0)=>Array.from({length:n},(_,i)=>i+o);
 const a0=range(128),a1=range(128,128),b0=range(128,256),b1=range(128,384);
 const p0=t.product(a0,b0),p1=t.product(a1,b1),p2=t.product(t.xor(a0,a1),t.xor(b0,b1));
 const xinv=range(128).map(i=>i===127?p1[0]:([0,1,6].includes(i)?t.gate(p1[i+1],p1[0]):p1[i+1]));
 const towerNet=t.emit(t.xor(p0,xinv).concat(t.xor(p2,p0)),"2 256 256");
 // Itoh-Tsujii: retain exactly the needed a^(2^k-1) powers.
 const chain=[[1,1],[2,1],[3,3],[6,1],[7,7],[14,14],[28,28],[56,7],[63,63],[126,1]];
 const maps=new Map();
 for(const k of [...new Set(chain.map(x=>x[1]).concat([1]))]){
   const rows=Array(128).fill(0n);
   for(let i=0;i<128;i++){let v=1n<<BigInt(i);for(let j=0;j<k;j++)v=mul(v,v);for(let j=0;j<128;j++)if(v>>BigInt(j)&1n)rows[j]|=1n<<BigInt(i);}
   let best=null;for(let w=2;w<=12;w++){const p=compileLinear(rows,128,w,true);if(!best||p.xor_gates<best.xor_gates||(p.xor_gates===best.xor_gates&&p.depth<best.depth))best=p;}
   maps.set(k,best);
 }
 const b=new Builder(128),states=new Map([[1,range(128)]]);
 for(const [i,j] of chain){if(!states.has(i)||!states.has(j)||states.has(i+j))throw Error("chain");states.set(i+j,b.product(b.linear(maps.get(j),states.get(i)),states.get(j)));}
 const invNet=b.emit(b.linear(maps.get(1),states.get(127)),"1 128");
 let seed=0xc0de021bn;const rand=()=>{seed=(seed*6364136223846793005n+1442695040888963407n)&M;return seed;};
 function evalNet(p,inputs){const v=new Uint8Array(p.nw);let off=0;for(const [a,n] of inputs){for(let i=0;i<n;i++)v[off+i]=Number(a>>BigInt(i)&1n);off+=n;}if(off!==p.ni)throw Error("input count");for(let i=0;i<p.gates.length;i++){const g=p.gates[i];v[p.ni+i]=g.and?v[g.a]&v[g.b]:v[g.a]^v[g.b];}let o=0n;for(let i=0;i<p.no;i++)if(v[p.nw-p.no+i])o|=1n<<BigInt(i);return o;}
 function stats(p){const d=Array(p.ni).fill(0);let and=0;for(const g of p.gates){d.push(1+Math.max(d[g.a],d[g.b]));and+=Number(g.and);}return {inputs:p.ni,outputs:p.no,gates:p.gates.length,wires:p.nw,and_gates:and,xor_gates:p.gates.length-and,logic_depth:Math.max(...d.slice(-p.no))};}
 const tp=parse(towerNet,512,256,"2 256 256"),ip=parse(invNet,128,128,"1 128");
 const tstat=stats(tp),istat=stats(ip);if(tstat.and_gates!==2025||istat.and_gates!==6750)throw Error("AND budget");
 let tc=0,ic=0;
 function ct(a,b){if(evalNet(tp,[[a,256],[b,256]])!==tower(a,b))throw Error("tower parsed parity");tc++;}
 function ci(a){const v=evalNet(ip,[[a,128]]);if(v!==inv(a)||mul(a,v)!==(a===0n?0n:1n))throw Error("inverse parsed parity");ic++;}
 const mask=(1n<<256n)-1n,edges=[0n,1n,1n<<128n,mask,1n<<255n];
 for(const a of edges)for(const b of edges)ct(a,b);
 for(let i=0;i<64;i++){ct(rand()|(rand()<<128n),rand()|(rand()<<128n));ct(1n<<BigInt((i*29)%256),1n<<BigInt((i*73+11)%256));}
 for(const a of [0n,1n,M,1n<<127n])ci(a);
 for(let i=0;i<128;i++)ci(1n<<BigInt(i));
 for(let i=0;i<16;i++)ci(rand());
 return {towerNet,invNet,receipt:{schema:"pqgc01b-extension-fragments/v21",tower:{...tstat,parsed_cases:tc},inverse:{...istat,parsed_cases:ic,multiplications:chain.length,frobenius_map_calls:chain.length+1,chain:chain.map(([i,j])=>({left:i,right:j,result:i+j})),maps:[...maps].map(([k,p])=>({power:k,width:p.width,xors:p.xor_gates,depth:p.depth,symbolic_outputs:p.symbolic_outputs}))},scope:"Concrete tower and deterministic totalized inversion circuits composed from certified V19 multiplication and fixed Frobenius maps; parsed evaluation against independent field arithmetic."}};
}
if(process.argv.length!==4)throw Error("usage: gf128_mixed675.bristol output_dir");
const r=composeFragments(readFileSync(process.argv[2],"utf8"),compileLinear);mkdirSync(process.argv[3],{recursive:true});writeFileSync(join(process.argv[3],"f256_tower2025.bristol"),r.towerNet);writeFileSync(join(process.argv[3],"inverse6750.bristol"),r.invNet);console.log(JSON.stringify(r.receipt,null,2));
