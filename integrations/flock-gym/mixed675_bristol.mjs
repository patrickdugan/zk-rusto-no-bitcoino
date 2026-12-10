import {mixed675} from "./mixed675_probe.mjs";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {writeFileSync} from "node:fs";
function concrete675(data,compileLinear){
 const {blocks,evalRows,outputImages,terms}=data;
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 function mul(a,b){let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v;}
 function choose(rows,n){let best=null;for(let w=2;w<=Math.min(n,12);w++){const p=compileLinear(rows,n,w,true);if(!best||p.xor_gates<best.xor_gates||(p.xor_gates===best.xor_gates&&p.depth<best.depth))best=p;}return best}
 const outRows=Array.from({length:128},(_,i)=>outputImages.reduce((v,o,j)=>v^((o>>BigInt(i)&1n)?1n<<BigInt(j):0n),0n));
 const input=choose(evalRows,128),output=choose(outRows,254),locals=new Map();
 const localKey=b=>JSON.stringify([b.bits,b.terms]);
 for(const b of blocks)if(!locals.has(localKey(b))){
   const ir=b.terms.map(t=>BigInt(t.m)),orr=Array.from({length:b.bits},(_,i)=>b.terms.reduce((v,t,j)=>v^((t.o>>i&1)?1n<<BigInt(j):0n),0n));
   locals.set(localKey(b),{bits:b.bits,a:choose(ir,b.bits),b:choose(orr,b.terms.length),ir,orr});
 }
 const gates=[];let zw=-1;
 function gate(a,b,op){const w=256+gates.length;if(a<0||b<0||a>=w||b>=w)throw Error("gate topology");gates.push([a,b,w,op]);return w}
 function zero(){if(zw<0)zw=gate(0,0,"XOR");return zw}
 function apply(p,v){const w=v.slice();for(const [a,b] of p.gate_pairs)w.push(gate(w[a],w[b],"XOR"));return p.outputs.map(i=>i<0?zero():w[i])}
 const a=apply(input,Array.from({length:128},(_,i)=>i)),b=apply(input,Array.from({length:128},(_,i)=>128+i));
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
 if(products.length!==254||verified!==675)throw Error("stage counts");
 const o=apply(output,products),z=zero();
 for(const w of o)gate(w,z,"XOR");
 const bristol=`${gates.length} ${256+gates.length}\n2 128 128\n1 128\n\n`+gates.map(([a,b,w,op])=>`2 1 ${a} ${b} ${w} ${op}`).join("\n")+"\n";
 // Parse exported netlist afresh; evaluate without referring to construction.
 const lines=bristol.trimEnd().split("\n"),[ng,nw]=lines[0].split(" ").map(Number);
 if(nw!==256+ng||lines[1]!=="2 128 128"||lines[2]!=="1 128"||lines[3]!=="")throw Error("header");
 const parsed=lines.slice(4).map((l,i)=>{const f=l.split(" "),[a,b,w]=f.slice(2,5).map(Number);if(f.length!==6||f[0]!=="2"||f[1]!=="1"||!["AND","XOR"].includes(f[5])||![a,b,w].every(Number.isInteger)||a<0||b<0||a>=w||b>=w||w!==i+256)throw Error("parse");return [a,b,w,f[5]==="AND"?1:0]});
 if(parsed.length!==ng)throw Error("gate length");
 const ands=parsed.reduce((v,r)=>v+r[3],0);if(ands!==675)throw Error("AND count");
 const depth=Array(256).fill(0);for(const [a,b,w] of parsed)depth[w]=1+Math.max(depth[a],depth[b]);
 function evalParsed(a,b){const v=new Uint8Array(nw);for(let i=0;i<128;i++){v[i]=Number(a>>BigInt(i)&1n);v[i+128]=Number(b>>BigInt(i)&1n);}for(const [a,b,w,t] of parsed)v[w]=t?v[a]&v[b]:v[a]^v[b];let o=0n;for(let i=0;i<128;i++)if(v[nw-128+i])o|=1n<<BigInt(i);return o}
 let state=0xc0de018c2026n;const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state};
 let checks=0;function check(a,b){if(evalParsed(a,b)!==mul(a,b))throw Error("parsed parity");checks++;}
 for(let i=0;i<128;i++){check(rand(),rand());check(1n<<BigInt(i),1n<<BigInt(i));check(1n<<BigInt(i),1n<<BigInt((i*29+11)%128));}
 for(const a of [0n,1n,M,1n<<127n])for(const b of [0n,1n,M,1n<<127n])check(a,b);
 const compact=p=>({width:p.width,xors:p.xor_gates,depth:p.depth});
 return {bristol,receipt:{schema:"pqgc01b-gf128-crt675-bristol/v1",inputs:256,outputs:128,bit_order:"least significant bit first, a then b",gates:ng,wires:nw,and_gates:ands,xor_gates:ng-ands,logic_depth:Math.max(...depth.slice(-128)),input_map:compact(input),output_map:compact(output),local_maps:[...locals.values()].map(p=>({bits:p.bits,input:compact(p.a),output:compact(p.b)})),composed_bilinear_terms_verified:verified,parsed_evaluation_cases:checks,scope:"Concrete fixed mixed-degree CRT netlist with exact staged composition and independent parsed evaluation; no actual garbling yet."}}
}
const r=concrete675(mixed675(),compileLinear);
if(process.argv[2])writeFileSync(process.argv[2],r.bristol);
console.log(JSON.stringify(r.receipt,null,2));
