import {readFileSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import {compileLinear} from "./subfield_xor_probe.mjs";
const check=(x,m)=>{if(!x)throw Error(m)};
const dir=process.argv[2];check(typeof dir==="string","usage: expand_prefix_v29.mjs DIR F256_BRISTOL");
const fullPath=process.argv[3];check(typeof fullPath==="string","full multiplier path");
const fullRaw=readFileSync(fullPath,"utf8"),lines=fullRaw.trimEnd().split("\n"),head=lines[0].split(" ").map(Number);
check(head[0]===78469&&head[1]===78981&&lines[1]==="2 256 256"&&lines[2]==="1 256"&&lines[3]===""&&lines.length===78473,"F256 shape");
const frows=lines.slice(4).map((s,i)=>{const f=s.split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]);check(f.length===6&&f[0]==="2"&&f[1]==="1"&&Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&a>=0&&b>=0&&a<w&&b<w&&w===512+i&&["XOR","AND"].includes(f[5]),"F256 row");return [a,b,f[5]==="AND"?1:0]});
check(frows.reduce((n,r)=>n+r[2],0)===1443,"F256 count");
const receipt=JSON.parse(readFileSync(new URL("./prefix_block_v29_receipt.json",import.meta.url),"utf8"));
check(receipt.rows.length===3&&receipt.slots===8,"registered comparison");
const out=[];
for(const r of receipt.rows){
 const raw=readFileSync(join(dir,"prefix-"+r.mode+".json"),"utf8");
 check(raw.length===r.serialized_program_bytes,"macro byte count");
 const p=JSON.parse(raw),ni=r.inputs,no=r.outputs,ng=r.expanded_gates,nf=r.and_gates;
 check(p.schema==="pqgc01b-prefix-batch-macro/v29"&&p.mode===r.mode&&p.inputs===ni&&p.outputs.length===no&&p.ops.length===r.macro_ops&&p.virtual_wires===r.virtual_wires&&ng<=5500000,"macro shape");
 const offset=24+4*no,buf=Buffer.allocUnsafe(offset+12*ng);
 buf.write("PQGCPB01",0,"ascii");[ni,no,ng,nf].forEach((x,i)=>buf.writeUInt32LE(x,8+4*i));
 const wires=new Uint32Array(p.virtual_wires);
 for(let i=0;i<ni+2;i++)wires[i]=i;
 let gc=0,ac=0,next=ni+2;
 function gate(a,b,t){const w=ni+2+gc;check(gc<ng&&Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&a>=0&&b>=0&&a<w&&b<w&&(t===0||t===1),"physical topology");const i=offset+12*gc;buf.writeUInt32LE(a,i);buf.writeUInt32LE(b,i+4);buf.writeUInt32LE(t,i+8);gc++;ac+=t;return w;}
 for(const o of p.ops){
   check(o.out===next&&Number.isSafeInteger(o.len)&&o.len>0&&next+o.len<=wires.length&&o.inputs.every(x=>Number.isSafeInteger(x)&&x>=0&&x<next),"macro topology");
   const w=o.inputs.map(i=>wires[i]);let v;
   if(o.kind==="L"){
      check(o.inputs.length>0&&o.inputs.length<=2048&&o.rows.length===o.len&&o.width===Math.min(8,o.inputs.length)&&o.rows.every(x=>/^[0-9a-f]+$/.test(x)),"linear shape");
      const masks=o.rows.map(x=>BigInt("0x"+x));check(masks.every(x=>x>>BigInt(w.length)===0n),"linear mask");
      const pl=compileLinear(masks,w.length,o.width,true);
      for(const [a,b] of pl.gate_pairs)w.push(gate(w[a],w[b],0));
      v=pl.outputs.map(i=>i<0?0:w[i]);
   }else if(o.kind==="F"){
      check(w.length===512&&o.len===256,"full product shape");
      for(const [a,b,t] of frows)w.push(gate(w[a],w[b],t));
      v=w.slice(-256);
   }else{
      check((o.kind==="X"||o.kind==="A")&&w.length===2&&o.len===1,"binary gate shape");
      v=[gate(w[0],w[1],o.kind==="A"?1:0)];
   }
   check(v.length===o.len,"output arity");wires.set(v,next);next+=o.len;
 }
 check(next===p.virtual_wires&&gc===ng&&ac===nf,"exact expansion counts");
 check(p.outputs.every(i=>Number.isSafeInteger(i)&&i>=0&&i<next),"output IDs");
 for(let i=0;i<no;i++)buf.writeUInt32LE(wires[p.outputs[i]],24+4*i);
 // A second pass over emitted bytes verifies gate topology and count.
 let ands=0;
 for(let i=0;i<ng;i++){const o=offset+12*i,a=buf.readUInt32LE(o),b=buf.readUInt32LE(o+4),t=buf.readUInt32LE(o+8);check(a<ni+2+i&&b<ni+2+i&&t<=1,"serialized gate");ands+=t;}
 check(ands===nf&&Array.from({length:no},(_,i)=>buf.readUInt32LE(24+4*i)).every(i=>i<ni+2+ng),"serialized ledger");
 writeFileSync(join(dir,"prefix-"+r.mode+".pqgcpb"),buf);
 out.push({mode:r.mode,inputs:ni,outputs:no,gates:ng,nonfree_gates:nf,serialized_bytes:buf.length});
}
console.log(JSON.stringify({schema:"pqgc01b-prefix-expanded/v29",rows:out},null,2));
