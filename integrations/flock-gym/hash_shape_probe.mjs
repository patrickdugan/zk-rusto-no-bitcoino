import {writeFileSync,mkdirSync} from "node:fs";
import {pathToFileURL} from "node:url";
export function hashShapeLibrary(){
 const IV=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],PERM=[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8],LANES=[[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],[0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]];
 function validate(s){
  if(typeof s.iv!=="boolean"||!Number.isInteger(s.live)||s.live<0||s.live>64||!Number.isInteger(s.len)||s.len<0||s.len>64||!Number.isInteger(s.flags)||s.flags<0||s.flags>255||typeof s.counter!=="string"||!/^[0-9a-f]{16}$/.test(s.counter)||!["low","full"].includes(s.out))throw Error("invalid shape");
 }
 function compile(s){
  validate(s);
  const n=(s.iv?0:256)+8*s.live,base=n+2,g=[],depth=Array(base).fill(0);
  const gate=(a,b,t)=>{const id=base+g.length;g.push([a,b,id,t]);depth.push(1+Math.max(depth[a],depth[b]));return id};
  const xor=(a,b)=>a===0?b:b===0?a:a===b?0:a<2&&b<2?a^b:gate(a,b,"XOR");
  const and=(a,b)=>a===0||b===0?0:a===1?b:b===1||a===b?a:gate(a,b,"AND");
  const wx=(a,b)=>a.map((v,i)=>xor(v,b[i])),rot=(a,k)=>a.map((_,i)=>a[(i+k)%32]);
  const constant=v=>Array.from({length:32},(_,i)=>(v>>>i)&1),word=b=>Array.from({length:32},(_,i)=>2+b+i);
  const cword=w=>w.every(x=>x<2)?w.reduce((a,b,i)=>(a|(b<<i))>>>0,0):null;
  function add(a,b){
   const ac=cword(a),bc=cword(b);if(ac!==null&&bc!==null)return constant((ac+bc)>>>0);
   let c=0,out=[];for(let i=0;i<32;i++){const x=a[i],y=b[i];out.push(xor(xor(x,y),c));if(i<31)c=xor(x,and(xor(x,y),xor(x,c)));}return out;
  }
  function fused(a,b,c){
   // Combine two known words before adding the remaining operand.
   const x=[a,b,c],cs=x.map(cword),known=cs.map((v,i)=>v===null?-1:i).filter(i=>i>=0);
   if(known.length>=2){const [i,j]=known,k=3-i-j;return add(x[k],constant((cs[i]+cs[j])>>>0));}
   // With a single known word, use it as the third operand, avoiding
   // unnecessary nonlinear work when the word is all zero.
   if(known.length===1){const i=known[0],other=[0,1,2].filter(j=>j!==i);[a,b,c]=[x[other[0]],x[other[1]],x[i]];if(cs[i]===0)return add(a,b);}
   const p=wx(wx(a,b),c),bw=[0];
   for(let i=0;i<31;i++)bw.push(xor(c[i],and(xor(a[i],c[i]),xor(b[i],c[i]))));
   return add(p,bw);
  }
  const cv=s.iv?IV.map(constant):Array.from({length:8},(_,i)=>word(32*i));
  const off=s.iv?0:256;
  let m=Array.from({length:16},(_,i)=>Array.from({length:32},(_,j)=>32*i+j<s.live*8?2+off+32*i+j:0));
  const counter=BigInt("0x"+s.counter),v=[...cv,...IV.slice(0,4).map(constant),constant(Number(counter&0xffffffffn)),constant(Number(counter>>32n)),constant(s.len),constant(s.flags)];
  for(let r=0;r<7;r++){
   for(let j=0;j<8;j++){const [a,b,c,d]=LANES[j];v[a]=fused(v[a],v[b],m[2*j]);v[d]=rot(wx(v[d],v[a]),16);v[c]=add(v[c],v[d]);v[b]=rot(wx(v[b],v[c]),12);v[a]=fused(v[a],v[b],m[2*j+1]);v[d]=rot(wx(v[d],v[a]),8);v[c]=add(v[c],v[d]);v[b]=rot(wx(v[b],v[c]),7);}
   m=PERM.map(i=>m[i]);
  }
  const out=Array.from({length:8},(_,i)=>wx(v[i],v[i+8])).flat();
  if(s.out==="full")out.push(...Array.from({length:8},(_,i)=>wx(v[i+8],cv[i])).flat());
  // Strip unused gates and renumber topologically, preserving constants.
  const live=new Uint8Array(base+g.length);for(const x of out)live[x]=1;
  for(let i=g.length-1;i>=0;i--)if(live[g[i][2]]){live[g[i][0]]=1;live[g[i][1]]=1;}
  const remap=Array(base+g.length).fill(-1);for(let i=0;i<base;i++)remap[i]=i;
  const gates=[];let ands=0;
  for(const [a,b,w,t] of g)if(live[w]){remap[w]=base+gates.length;gates.push([remap[a],remap[b],remap[w],t]);ands+=Number(t==="AND");}
  const outputs=out.map(x=>remap[x]);
  const text=`PQGCSH1 ${n} ${outputs.length} ${gates.length} ${ands}\n`+gates.map(r=>r.join(" ")).join("\n")+(gates.length?"\n":"")+outputs.join(" ")+"\n";
  return {text,inputs:n,outputs:outputs.length,gates:gates.length,ands,xors:gates.length-ands,depth:Math.max(...out.map(w=>depth[w]))};
 }
 function parse(text){
  const l=text.trimEnd().split("\n"),h=l[0].split(" "),[ni,no,ng,nf]=h.slice(1).map(Number);
  if(h.length!==5||h[0]!=="PQGCSH1"||![ni,no,ng,nf].every(Number.isInteger)||ni<0||ni>768||![256,512].includes(no)||ng<0||ng>100000||nf<0||nf>ng||l.length!==ng+2)throw Error("shape header");
  const base=ni+2;
  const gates=l.slice(1,-1).map((s,i)=>{const f=s.split(" "),[a,b,w]=f.slice(0,3).map(Number);if(f.length!==4||![a,b,w].every(Number.isInteger)||a<0||b<0||a>=w||b>=w||w!==base+i||!["AND","XOR"].includes(f[3]))throw Error("shape gate");return [a,b,w,f[3]==="AND"];});
  if(gates.reduce((s,r)=>s+Number(r[3]),0)!==nf)throw Error("shape count");
  const out=l.at(-1).split(" ").map(Number);if(out.length!==no||out.some(x=>!Number.isInteger(x)||x<0||x>=base+ng))throw Error("shape outputs");
  return {ni,no,base,gates,out};
 }
 function reference(s,bytes){
  if(bytes.length!==(s.iv?0:32)+s.live)throw Error("reference size");
  const word=(b,i)=>((b[i]||0)|((b[i+1]||0)<<8)|((b[i+2]||0)<<16)|((b[i+3]||0)<<24))>>>0;
  const cv=s.iv?IV.slice():Array.from({length:8},(_,i)=>word(bytes,i*4)),off=s.iv?0:32;
  let m=Array.from({length:16},(_,i)=>word(bytes,off+4*i));
  const counter=BigInt("0x"+s.counter),v=[...cv,...IV.slice(0,4),Number(counter&0xffffffffn),Number(counter>>32n),s.len,s.flags];
  const rot=(v,k)=>((v>>>k)|(v<<(32-k)))>>>0;
  for(let r=0;r<7;r++){
   for(let j=0;j<8;j++){const [a,b,c,d]=LANES[j];v[a]=(v[a]+v[b]+m[2*j])>>>0;v[d]=rot(v[d]^v[a],16);v[c]=(v[c]+v[d])>>>0;v[b]=rot(v[b]^v[c],12);v[a]=(v[a]+v[b]+m[2*j+1])>>>0;v[d]=rot(v[d]^v[a],8);v[c]=(v[c]+v[d])>>>0;v[b]=rot(v[b]^v[c],7);}
   m=PERM.map(i=>m[i]);
  }
  const o=Array.from({length:8},(_,i)=>(v[i]^v[i+8])>>>0);
  if(s.out==="full")o.push(...Array.from({length:8},(_,i)=>(v[i+8]^cv[i])>>>0));return o;
 }
 function evaluate(p,bytes){
  const v=new Uint8Array(p.base+p.gates.length);v[1]=1;
  if(bytes.length*8!==p.ni)throw Error("input size");
  for(let i=0;i<bytes.length;i++)for(let j=0;j<8;j++)v[2+8*i+j]=(bytes[i]>>j)&1;
  for(const [a,b,w,t] of p.gates)v[w]=t?v[a]&v[b]:v[a]^v[b];
  const o=[];for(let i=0;i<p.no;i+=32){let x=0;for(let j=0;j<32;j++)x|=v[p.out[i+j]]<<j;o.push(x>>>0);}return o;
 }
 function check(s,p,cases=8){
  const parsed=parse(p.text);let st=0xc0de022b;
  function rnd(){st^=st<<13;st^=st>>>17;st^=st<<5;return st>>>0;}
  let assertions=0;
  for(let i=0;i<cases;i++){const b=Array.from({length:p.inputs/8},()=>i===0?0:i===1?255:i===2?0xaa:i===3?0x55:rnd()&255);const a=reference(s,b),c=evaluate(parsed,b);if(a.length!==c.length||a.some((x,j)=>x!==c[j]))throw Error("specialized compression parity");assertions+=a.length;}
  return assertions;
 }
 const ctr=x=>BigInt(x).toString(16).padStart(16,"0");
 const shape=(iv,live,len,flags,counter=0n,out="low")=>({iv,live,len,flags,counter:ctr(counter),out});
 function leafShapes(n){
  if(!Number.isSafeInteger(n)||n<=0||n>1048576)throw Error("leaf length");
  const chunks=Math.max(1,Math.ceil(n/1024)),out=[];
  for(let c=0;c<chunks;c++){
   const bytes=Math.min(1024,Math.max(0,n-1024*c)),blocks=Math.max(1,Math.ceil(bytes/64));
   for(let b=0;b<blocks;b++){const len=Math.min(64,Math.max(0,bytes-64*b));out.push(shape(b===0,len,len,(b===0?1:0)|(b===blocks-1?2:0),BigInt(c)));}
  }
  for(let i=1;i<chunks;i++)out.push(shape(true,64,64,4));
  return out;
 }
 function chainShape(counter,len,flags){
  if(!/^[0-9a-f]{16}$/.test(counter))throw Error("counter");
  const c=BigInt("0x"+counter);
  if(flags===64){if(c!==0n||len!==64)throw Error("absorb");return shape(false,64,64,64,0n,"full");}
  if(flags!==128||len>64||len<0)throw Error("chain flags/length");
  if(c===0n)return shape(false,len,len,128,0n,"full");
  const bytes=Number((c>>32n)&255n),bits=Number(c&0xffffffffn);
  if(bytes<16||bytes>64||bits>128||len!==64||c!==(0xf10c500000000000n|(BigInt(bytes)<<32n)|BigInt(bits)))throw Error("fused counter");
  return shape(false,bytes-8,64,128,c,"full");
 }
 return {compile,parse,reference,evaluate,check,shape,leafShapes,chainShape};
}
export function probe(emit){const lib=hashShapeLibrary(),specs=[["parent",{"iv":true,"live":64,"len":64,"flags":4,"counter":"0000000000000000","out":"low"}],["leaf64",{"iv":true,"live":64,"len":64,"flags":3,"counter":"0000000000000000","out":"low"}],["leaf32",{"iv":true,"live":32,"len":32,"flags":3,"counter":"0000000000000000","out":"low"}],["chunk-start",{"iv":true,"live":64,"len":64,"flags":1,"counter":"0000000000000000","out":"low"}],["chunk-middle",{"iv":false,"live":64,"len":64,"flags":0,"counter":"0000000000000000","out":"low"}],["chunk-end",{"iv":false,"live":64,"len":64,"flags":2,"counter":"0000000000000000","out":"low"}],["absorb",{"iv":false,"live":64,"len":64,"flags":64,"counter":"0000000000000000","out":"full"}],["squeeze0",{"iv":false,"live":0,"len":0,"flags":128,"counter":"0000000000000000","out":"full"}],["squeeze16",{"iv":false,"live":16,"len":16,"flags":128,"counter":"0000000000000000","out":"full"}],["squeeze32",{"iv":false,"live":32,"len":32,"flags":128,"counter":"0000000000000000","out":"full"}],["squeeze48",{"iv":false,"live":48,"len":48,"flags":128,"counter":"0000000000000000","out":"full"}],["fused-empty",{"iv":false,"live":8,"len":64,"flags":128,"counter":"f10c501000000010","out":"full"}],["standalone-pow",{"iv":true,"live":40,"len":64,"flags":11,"counter":"0000000000000000","out":"low"}]];let assertions=0;const rows=specs.map(([name,s])=>{const p=lib.compile(s);assertions+=lib.check(s,p,16);if(emit)emit(name,p.text);const {text,...rest}=p;return {name,shape:s,...rest,parsed_cases:16}});return {schema:"pqgc01b-specialized-b3/v22",assertions,rows,scope:"Exact constant-shape compression netlists, independent parsed wrapping-u32 reference; static IV, counter, length, flags and mandated padding only."};}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){const d=process.argv[2];if(d)mkdirSync(d,{recursive:true});console.log(JSON.stringify(probe(d?(n,t)=>writeFileSync(d+"/"+n+".pqgcsh",t):null),null,2));}
