import { probe } from "./subfield_probe.mjs";
export function compileLinear(rows,n,width,capture=false){
 const expr=Array.from({length:n},(_,i)=>1n<<BigInt(i));
 const depth=Array(n).fill(0);
 const tables=Array.from({length:Math.ceil(n/width)},()=>new Map());
 let gates=0, maxDepth=0;
 const gate_pairs=[];
 function xor(a,b){if(a===-1)return b;if(b===-1)return a;if(a===b)return -1;const k=expr.length;expr.push(expr[a]^expr[b]);depth.push(1+Math.max(depth[a],depth[b]));gates++;if(capture)gate_pairs.push([a,b]);return k;}
 function local(k,m){if(!m)return -1;const t=tables[k];if(t.has(m))return t.get(m);const bit=m&-m,i=Math.log2(bit);let q;if(bit===m){q=k*width+i;if(q>=n)throw Error("bit out of range");}else q=xor(k*width+i,local(k,m^bit));t.set(m,q);return q;}
 const blockMask=(1n<<BigInt(width))-1n;
 const outputs=rows.map(row=>{let wires=[];for(let k=0;k<tables.length;k++){const m=Number((row>>BigInt(k*width))&blockMask);if(m)wires.push(local(k,m));}while(wires.length>1){const next=[];for(let i=0;i<wires.length;i+=2)next.push(i+1<wires.length?xor(wires[i],wires[i+1]):wires[i]);wires=next;}return wires.length?wires[0]:-1;});
 for(let i=0;i<rows.length;i++){const q=outputs[i];if((q===-1?0n:expr[q])!==rows[i])throw Error("linear symbolic parity");if(q>=0)maxDepth=Math.max(maxDepth,depth[q]);}
 return {width,xor_gates:gates,depth:maxDepth,symbolic_outputs:rows.length,...(capture?{gate_pairs,outputs}: {})};
}
function xorProbe(terms){
 const inputRows=terms.map(t=>t.m);
 const outputRows=Array.from({length:128},(_,i)=>{let m=0n;for(let j=0;j<terms.length;j++)if((terms[j].o>>BigInt(i))&1n)m|=1n<<BigInt(j);return m;});
 const input=[],output=[];
 for(let w=2;w<=12;w++){input.push(compileLinear(inputRows,128,w));output.push(compileLinear(outputRows,terms.length,w));}
 const choose=rs=>rs.reduce((a,b)=>b.xor_gates<a.xor_gates||(b.xor_gates===a.xor_gates&&b.depth<a.depth)?b:a);
 const a=choose(input),b=choose(output);
 return {schema:"pqgc01b-subfield-linear-cse/v1",nonfree_ands:terms.length,input_sweep:input,output_sweep:output,chosen_input:a,chosen_output:b,total_xors:2*a.xor_gates+b.xor_gates,logic_depth_upper:a.depth+1+b.depth,verified_linear_outputs:input.length*inputRows.length+output.length*outputRows.length,scope:"Deterministic block-subset XOR synthesis with symbolic checks on every output of every width; exact gate count for this construction; no global minimum claim."};
}
import { pathToFileURL } from "node:url";
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(xorProbe(probe(true).terms),null,2));
}
