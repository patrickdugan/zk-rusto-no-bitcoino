import { probe } from "./subfield_crt24_probe.mjs";
import { compileLinear } from "./subfield_xor_probe.mjs";
import { writeFileSync } from "node:fs";
function bristolProbe(data,compileLinear){
 const {terms,evalMasks,byteTerms,lag,embed,mul}=data;
 const inRows=evalMasks.flat();
 const byteIn=byteTerms.map(t=>BigInt(t.m));
 const byteOut=Array.from({length:8},(_,i)=>byteTerms.reduce((m,t,j)=>m^((t.o>>i&1)?1n<<BigInt(j):0n),0n));
 const outRows=Array(128).fill(0n);
 for(let k=0;k<31;k++)for(let j=0;j<8;j++){const o=mul(lag[k],embed(1<<j));for(let i=0;i<128;i++)if((o>>BigInt(i))&1n)outRows[i]|=1n<<BigInt(8*k+j);}
 function choose(rows,n){let best=null;for(let width=2;width<=Math.min(12,n);width++){const q=compileLinear(rows,n,width,true);if(!best||q.xor_gates<best.xor_gates||(q.xor_gates===best.xor_gates&&q.depth<best.depth))best=q;}return best;}
 const a=compileLinear(inRows,128,6,true),b=choose(byteIn,8),c=choose(byteOut,24),d=compileLinear(outRows,248,6,true);
 // Symbolically compose the exact staged linear maps around every AND.
 const composed=new Map();
 for(let k=0;k<31;k++)for(let j=0;j<24;j++){
   let m=0n,o=0n;
   for(let i=0;i<8;i++)if((byteIn[j]>>BigInt(i))&1n)m^=inRows[k*8+i];
   for(let i=0;i<128;i++){let v=0;for(let h=0;h<8;h++)if(((byteOut[h]>>BigInt(j))&1n)&&((outRows[i]>>BigInt(k*8+h))&1n))v^=1;if(v)o|=1n<<BigInt(i);}
   composed.set(m,(composed.get(m)??0n)^o);
 }
 const canon=[...composed].filter(([m,o])=>m&&o);
 if(canon.length!==744||canon.length!==terms.length||terms.some(t=>composed.get(t.m)!==t.o))throw Error("staged composition");
 const gates=[];let zero=-1;
 function gate(op,x,y){const w=256+gates.length;if(x<0||y<0||x>=w||y>=w)throw Error("wire");gates.push([x,y,w,op]);return w;}
 function z(){if(zero===-1)zero=gate("XOR",0,0);return zero;}
 function apply(comp,inputs){let map=inputs.slice();for(const [x,y] of comp.gate_pairs)map.push(gate("XOR",map[x],map[y]));return comp.outputs.map(i=>i<0?z():map[i]);}
 const aa=apply(a,Array.from({length:128},(_,i)=>i)),bb=apply(a,Array.from({length:128},(_,i)=>i+128));
 const products=[];
 for(let i=0;i<31;i++){const x=apply(b,aa.slice(8*i,8*i+8)),y=apply(b,bb.slice(8*i,8*i+8));const q=x.map((w,j)=>gate("AND",w,y[j]));products.push(...apply(c,q));}
 const out=apply(d,products);const zw=z();for(const w of out)gate("XOR",w,zw);
 const bristol=`${gates.length} ${256+gates.length}\n2 128 128\n1 128\n\n`+gates.map(([a,b,w,op])=>`2 1 ${a} ${b} ${w} ${op}`).join("\n")+"\n";
 // Independently parse the emitted text; no reference to the construction's gate arrays.
 const lines=bristol.trim().split(/\n/),header=lines[0].split(" ").map(Number);
 if(lines[1]!=="2 128 128"||lines[2]!=="1 128"||lines[3]!=="")throw Error("header");
 const ng=header[0],nw=header[1],parsed=lines.slice(4).map((line,i)=>{const f=line.split(" ");if(f.length!==6||f[0]!=="2"||f[1]!=="1"||!["XOR","AND"].includes(f[5]))throw Error("format");const [a,b,w]=f.slice(2,5).map(Number);if(![a,b,w].every(Number.isInteger)||w!==256+i||a<0||b<0||a>=w||b>=w)throw Error("topology");return [a,b,w,f[5]==="AND"?1:0];});
 if(parsed.length!==ng||nw!==256+ng)throw Error("length");
 const and=parsed.reduce((s,t)=>s+t[3],0),xor=ng-and;
 if(and!==744)throw Error("gate counts");
 function evalParsed(x,y){const wires=new Uint8Array(nw);for(let i=0;i<128;i++){wires[i]=Number((x>>BigInt(i))&1n);wires[i+128]=Number((y>>BigInt(i))&1n);}for(const [a,b,w,op] of parsed)wires[w]=op?wires[a]&wires[b]:wires[a]^wires[b];let o=0n;for(let i=0;i<128;i++)if(wires[nw-128+i])o|=1n<<BigInt(i);return o;}
 const mask=(1n<<128n)-1n;
 let seed=0xc0de005b2026n;function rand(){seed=(seed*6364136223846793005n+1442695040888963407n)&mask;return seed;}
 let checks=0;
 function check(a,b){if(evalParsed(a,b)!==mul(a,b))throw Error("parsed evaluation mismatch");checks++;}
 for(let i=0;i<128;i++){check(rand(),rand());check(1n<<BigInt(i),1n<<BigInt(i));check(1n<<BigInt(i),1n<<BigInt((i*29+11)%128));}
 for(const x of [0n,1n,mask,1n<<127n])for(const y of [0n,1n,mask,1n<<127n])check(x,y);
 return {bristol,receipt:{schema:"pqgc01b-gf128-crt24-bristol/v1",inputs:256,outputs:128,bit_order:"least significant bit first, a then b",gates:ng,wires:nw,and_gates:and,xor_gates:xor,parsed_evaluation_cases:checks,composed_bilinear_terms_verified:canon.length,output_copy_xors:129,byte_input_width:b.width,byte_output_width:c.width,logic_depth_upper:a.depth+b.depth+1+c.depth+d.depth+1,scope:"Deterministic Bristol Fashion primitive; independent parser/evaluator checks, symbolically checked staged composition; no complete verifier or garbled ciphertext."}};
}
const result=bristolProbe(probe(true),compileLinear);
if(process.argv[2])writeFileSync(process.argv[2],result.bristol);
console.log(JSON.stringify(result.receipt,null,2));
