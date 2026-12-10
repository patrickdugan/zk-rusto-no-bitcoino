import {mixed1443} from "./mixed1443_probe.mjs";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {writeFileSync} from "node:fs";
function concrete1443(data,compileLinear){
 const {blocks,evalRows,outputImages,terms}=data;
 const P=(1n<<128n)|0x87n,B=(1n<<128n)-1n,M=(1n<<256n)-1n;
 function baseMul(a,b){let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v;}
 function mul(a,b){const a0=a&B,a1=a>>128n,b0=b&B,b1=b>>128n,q=baseMul(a1,b1);return (baseMul(a0,b0)^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n))|((baseMul(a0,b1)^baseMul(a1,b0)^q)<<128n);}
 function choose(rows,n){let best=null;for(let w=2;w<=Math.min(n,12);w++){const p=compileLinear(rows,n,w,true);if(!best||p.xor_gates<best.xor_gates||(p.xor_gates===best.xor_gates&&p.depth<best.depth))best=p;}return best}
 const outRows=Array.from({length:256},(_,i)=>outputImages.reduce((v,o,j)=>v^((o>>BigInt(i)&1n)?1n<<BigInt(j):0n),0n));
 const input=choose(evalRows,256),output=choose(outRows,510),locals=new Map();
 const localKey=b=>JSON.stringify([b.bits,b.terms]);
 for(const b of blocks)if(!locals.has(localKey(b))){
   const ir=b.terms.map(t=>BigInt(t.m)),orr=Array.from({length:b.bits},(_,i)=>b.terms.reduce((v,t,j)=>v^((t.o>>i&1)?1n<<BigInt(j):0n),0n));
   locals.set(localKey(b),{bits:b.bits,a:choose(ir,b.bits),b:choose(orr,b.terms.length),ir,orr});
 }
 const gates=[];let zw=-1;
 function gate(a,b,op){const w=512+gates.length;if(a<0||b<0||a>=w||b>=w)throw Error("gate topology");gates.push([a,b,w,op]);return w}
 function zero(){if(zw<0)zw=gate(0,0,"XOR");return zw}
 function apply(p,v){const w=v.slice();for(const [a,b] of p.gate_pairs)w.push(gate(w[a],w[b],"XOR"));return p.outputs.map(i=>i<0?zero():w[i])}
 const a=apply(input,Array.from({length:256},(_,i)=>i)),b=apply(input,Array.from({length:256},(_,i)=>256+i));
 const products=[];let verified=0;
 // The compiler's linear maps are independently parity-checked. Verify the
 // composed ordered bilinear terms before any output copies.
 for(const block of blocks){
   const p=locals.get(localKey(block)),lo=block.offset,hi=lo+block.bits;
   const a0=apply(p.a,a.slice(lo,hi)),b0=apply(p.a,b.slice(lo,hi));
   const ands=a0.map((w,i)=>gate(w,b0[i],"AND"));products.push(...apply(p.b,ands));
   for(let j=0;j<block.terms.length;j++){
     let m=0n,o=0n;
     for(let i=0;i<block.bits;i++){
       if(p.ir[j]>>BigInt(i)&1n)m^=evalRows[lo+i];
       if(p.orr[i]>>BigInt(j)&1n)o^=outputImages[lo+i];
     }
     if(m!==terms[verified].m||o!==terms[verified].o)throw Error("staged bilinear term");
     verified++;
   }
 }
 if(products.length!==510||verified!==1443)throw Error("stage counts");
 const o=apply(output,products),z=zero();
 for(const w of o)gate(w,z,"XOR");
 const bristol=`${gates.length} ${512+gates.length}\n2 256 256\n1 256\n\n`+gates.map(([a,b,w,op])=>`2 1 ${a} ${b} ${w} ${op}`).join("\n")+"\n";
 // Parse exported netlist afresh; evaluate without referring to construction.
 const lines=bristol.trimEnd().split("\n"),[ng,nw]=lines[0].split(" ").map(Number);
 if(nw!==512+ng||lines[1]!=="2 256 256"||lines[2]!=="1 256"||lines[3]!=="")throw Error("header");
 const parsed=lines.slice(4).map((l,i)=>{const f=l.split(" "),[a,b,w]=f.slice(2,5).map(Number);if(f.length!==6||f[0]!=="2"||f[1]!=="1"||!["AND","XOR"].includes(f[5])||![a,b,w].every(Number.isInteger)||a<0||b<0||a>=w||b>=w||w!==i+512)throw Error("parse");return [a,b,w,f[5]==="AND"?1:0]});
 if(parsed.length!==ng)throw Error("gate length");
 const ands=parsed.reduce((v,r)=>v+r[3],0);if(ands!==1443)throw Error("AND count");
 const depth=Array(512).fill(0);for(const [a,b,w] of parsed)depth[w]=1+Math.max(depth[a],depth[b]);
 function evalParsed(a,b){const v=new Uint8Array(nw);for(let i=0;i<256;i++){v[i]=Number(a>>BigInt(i)&1n);v[i+256]=Number(b>>BigInt(i)&1n);}for(const [a,b,w,t] of parsed)v[w]=t?v[a]&v[b]:v[a]^v[b];let o=0n;for(let i=0;i<256;i++)if(v[nw-256+i])o|=1n<<BigInt(i);return o}
 let state=0xc0de020c2026n;const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state};
 let checks=0;function check(a,b){if(evalParsed(a,b)!==mul(a,b))throw Error("parsed parity");checks++;}
 for(let i=0;i<256;i++){check(rand(),rand());check(1n<<BigInt(i),1n<<BigInt(i));check(1n<<BigInt(i),1n<<BigInt((i*29+11)%256));}
 for(const a of [0n,1n,M,1n<<255n])for(const b of [0n,1n,M,1n<<255n])check(a,b);
 const compact=p=>({width:p.width,xors:p.xor_gates,depth:p.depth});
 return {bristol,receipt:{schema:"pqgc01b-f256-crt1443-bristol/v1",inputs:512,outputs:256,bit_order:"LSB first c0 then c1 per operand, a then b",gates:ng,wires:nw,and_gates:ands,xor_gates:ng-ands,logic_depth:Math.max(...depth.slice(-256)),input_map:compact(input),output_map:compact(output),local_maps:[...locals.values()].map(p=>({bits:p.bits,input:compact(p.a),output:compact(p.b)})),composed_bilinear_terms_verified:verified,parsed_evaluation_cases:checks,scope:"Concrete fixed mixed-degree CRT netlist with exact staged composition and independent parsed evaluation; no actual garbling yet."}}
}
const r=concrete1443(mixed1443(),compileLinear);
if(process.argv[2])writeFileSync(process.argv[2],r.bristol);
console.log(JSON.stringify(r.receipt,null,2));
