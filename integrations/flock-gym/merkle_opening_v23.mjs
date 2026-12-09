import {writeFileSync,mkdirSync} from "node:fs";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
function merkleOpening(lib,leafBytes,depth){
 if(![32,128].includes(leafBytes)||depth!==4)throw Error("registered shape");
 // Dynamic input: leaf bytes, sibling hashes bottom-up, 4-bit query index
 // LSB first, expected root. The root and index must be bound externally.
 const ni=8*leafBytes+256*depth+depth+256,base=ni+2,gates=[],depths=Array(base).fill(0);
 const wire=(i,n)=>Array.from({length:n},(_,j)=>2+i+j);
 const gate=(a,b,op)=>{let w=base+gates.length;if(a<0||b<0||a>=w||b>=w)throw Error("topology");gates.push([a,b,w,op]);depths.push(1+Math.max(depths[a],depths[b]));return w};
 const xor=(a,b)=>gate(a,b,"XOR"),and=(a,b)=>gate(a,b,"AND"),or=(a,b)=>xor(xor(a,b),and(a,b));
 function reduceOr(x){while(x.length>1){const y=[];for(let i=0;i<x.length;i+=2)y.push(i+1<x.length?or(x[i],x[i+1]):x[i]);x=y;}return x[0];}
 const stats=[];
 function hash(shape,input){
   const p=lib.compile(shape),q=lib.parse(p.text);
   if(q.ni!==input.length||q.no!==256)throw Error("composition shape");
   const w=[0,1,...input];for(const [a,b,c,t] of q.gates){if(c!==w.length)throw Error("template topology");w.push(gate(w[a],w[b],t?"AND":"XOR"));}
   stats.push({shape,ands:p.ands,xors:p.xors});
   return q.out.map(i=>w[i]);
 }
 const leaf=wire(0,leafBytes*8);
 let cv=hash(lib.shape(true,Math.min(leafBytes,64),Math.min(leafBytes,64),leafBytes<=64?3:1),leaf.slice(0,512));
 if(leafBytes===128)cv=hash(lib.shape(false,64,64,2),cv.concat(leaf.slice(512)));
 const indexOff=leafBytes*8+256*depth,rootOff=indexOff+depth;
 for(let i=0;i<depth;i++){
   const sibling=wire(leafBytes*8+256*i,256),bit=wire(indexOff+i,1)[0],left=[],right=[];
   for(let j=0;j<256;j++){
     const t=and(xor(cv[j],sibling[j]),bit);
     left.push(xor(cv[j],t));right.push(xor(sibling[j],t));
   }
   cv=hash(lib.shape(true,64,64,4),left.concat(right));
 }
 const root=wire(rootOff,256),diff=cv.map((w,i)=>xor(w,root[i])),accept=xor(reduceOr(diff),1);
 const ands=gates.reduce((s,r)=>s+Number(r[3]==="AND"),0);
 const want=stats.reduce((s,r)=>s+r.ands,0)+256*depth+255;
 if(ands!==want)throw Error("gate ledger");
 const net=`PQGCMK1 ${leafBytes} ${depth} ${ni} 1 ${gates.length} ${ands}\n`+gates.map(r=>r.join(" ")).join("\n")+"\n"+accept+"\n";
 // Parse emitted artifact independently, including all constants and gate indices.
 const lines=net.trimEnd().split("\n"),h=lines[0].split(" ");
 if(h.length!==7||h[0]!=="PQGCMK1"||h.slice(1).map(Number).join(",")!==[leafBytes,depth,ni,1,gates.length,ands].join(",")||lines.length!==gates.length+2)throw Error("header");
 const parsed=lines.slice(1,-1).map((l,i)=>{const p=l.split(" "),[a,b,c]=p.slice(0,3).map(Number);if(p.length!==4||![a,b,c].every(Number.isInteger)||a<0||b<0||a>=c||b>=c||c!==base+i||!["AND","XOR"].includes(p[3]))throw Error("parsed topology");return [a,b,c,p[3]==="AND"];});
 const output=Number(lines.at(-1));if(output<base||output>=base+parsed.length)throw Error("output");
 if(parsed.reduce((s,r)=>s+Number(r[3]),0)!==ands)throw Error("parsed count");
 function wordsBytes(ws){return ws.flatMap(v=>[v&255,(v>>>8)&255,(v>>>16)&255,v>>>24]);}
 function reference(data,sibs,index){
   let c=wordsBytes(lib.reference(lib.shape(true,Math.min(data.length,64),Math.min(data.length,64),data.length<=64?3:1),data.slice(0,64)));
   if(data.length===128)c=wordsBytes(lib.reference(lib.shape(false,64,64,2),c.concat(data.slice(64))));
   for(let i=0;i<depth;i++){const m=index>>i&1?sibs[i].concat(c):c.concat(sibs[i]);c=wordsBytes(lib.reference(lib.shape(true,64,64,4),m));}return c;
 }
 const bits=b=>b.flatMap(x=>Array.from({length:8},(_,i)=>x>>i&1));
 function evaluate(data,sibs,index,root){
   const input=bits(data.concat(...sibs)).concat(Array.from({length:depth},(_,i)=>index>>i&1),bits(root));
   if(input.length!==ni)throw Error("inputs");
   const v=new Uint8Array(base+parsed.length);v[1]=1;v.set(input,2);
   for(const [a,b,c,t] of parsed)v[c]=t?v[a]&v[b]:v[a]^v[b];return v[output];
 }
 let st=0xc0de023b;function rnd(){st^=st<<13;st^=st>>>17;st^=st<<5;return st>>>0;}
 let cases=0,accepted=0,rejected=0;
 function check(data,sibs,i,root,expected){const ref=Number(reference(data,sibs,i).every((v,j)=>v===root[j]));if(ref!==expected||evaluate(data,sibs,i,root)!==ref)throw Error("opening parity");cases++;accepted+=ref;rejected+=1-ref;}
 for(let t=0;t<16;t++){
   const data=Array.from({length:leafBytes},()=>t===0?0:t===1?255:rnd()&255);
   const sibs=Array.from({length:depth},()=>Array.from({length:32},()=>rnd()&255)),i=t;
   const root=reference(data,sibs,i);
   check(data,sibs,i,root,1);
   const badData=data.slice();badData[t%data.length]^=1;check(badData,sibs,i,root,0);
   const badSibs=sibs.map(s=>s.slice());badSibs[t%depth][t%32]^=1;check(data,badSibs,i,root,0);
   check(data,sibs,i^(1<<(t%depth)),root,0);
   const badRoot=root.slice();badRoot[t%32]^=1;check(data,sibs,i,badRoot,0);
 }
 return {net,receipt:{leaf_bytes:leafBytes,path_depth:depth,input_bits:ni,output_bits:1,gates:gates.length,and_gates:ands,xor_gates:gates.length-ands,logic_depth:depths[accept],hash_compressions:stats.length,hash_ands:stats.reduce((s,r)=>s+r.ands,0),index_mux_ands:256*depth,root_eq_ands:255,ciphertext_bytes_16:ands*16,generic_reference_ands:10298*stats.length+256*depth+255,parsed_cases:cases,accepted,rejected,templates:stats}};
}
const arms=[32,128].map(n=>merkleOpening(hashShapeLibrary(),n,4));const d=process.argv[2];if(d){mkdirSync(d,{recursive:true});for(const a of arms)writeFileSync(d+"/merkle"+a.receipt.leaf_bytes+"-d4.pqgcmk",a.net);}
console.log(JSON.stringify({schema:"pqgc01b-merkle-opening/v23",arms:arms.map(x=>x.receipt),scope:"Synthetic fixed-depth BLAKE3 non-root leaf and ordered Merkle inclusion circuit; query index and expected root are explicit dynamic inputs requiring external binding."},null,2));
