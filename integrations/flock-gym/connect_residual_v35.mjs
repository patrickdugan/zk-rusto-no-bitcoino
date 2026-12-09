import {readFileSync,writeFileSync,openSync,closeSync,readSync,writeSync,fstatSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {loadBinding} from "./bind_residual_v33.mjs";
import {originalBasisBinding} from "./original_basis_v34.mjs";
import {loadConnectedFixtures} from "./connected_fixtures_v35.mjs";
const check=(x,m)=>{if(!x)throw Error(m)};
const dir=process.argv[2];
check(typeof dir==="string","usage: connect_residual_v33.mjs NETLIST_DIR");
const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8"));
const plan=loadBinding(),f=loadConnectedFixtures(),binding=originalBasisBinding();
check(JSON.stringify(plan)===JSON.stringify(read("./bind_residual_v33_receipt.json")),"binding certificate");
check(JSON.stringify(f.receipt)===JSON.stringify(read("./connected_fixtures_v35_receipt.json")),"fixture certificate");
check(plan.gates===68279189&&plan.ands===2130525&&plan.global_inputs===18884&&plan.outputs===257,"registered physical dimensions");
const ni=plan.global_inputs,no=plan.outputs,base=ni+2,ng=binding.combined_gates,offset=24+4*no;
const outputPath=join(dir,"connected.pqgcpb"),outfd=openSync(outputPath,"w"),blank=Buffer.alloc(offset);
check(writeSync(outfd,blank)===blank.length,"header reservation");
const v=new Uint16Array(base+ng);v[1]=65535;
for(let i=0;i<ni;i++){let x=0;for(let l=0;l<16;l++)x|=((f.rows[l].input[i>>3]>>(i&7))&1)<<l;v[i+2]=x;}
let total=0,totalAnds=0,topologyChecks=0;const stages=[];
function readExact(fd,b,pos){let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,pos+at);check(n>0,"short read");at+=n;}}
function writeExact(fd,b){let at=0;while(at<b.length){const n=writeSync(fd,b,at,b.length-at);check(n>0,"short write");at+=n;}}
function module(name,inputs,wantG,wantA,wantO){
 const path=join(dir,name+".pqgcpb"),fd=openSync(path,"r"),h=Buffer.alloc(24);
 try{
  readExact(fd,h,0);check(h.subarray(0,8).toString("ascii")==="PQGCPB01","module magic");
  const n=h.readUInt32LE(8),o=h.readUInt32LE(12),g=h.readUInt32LE(16),a=h.readUInt32LE(20);
  check(n===inputs.length&&o===wantO&&g===wantG&&a===wantA,"exact module shape");
  const off=24+4*o;check(fstatSync(fd).size===off+12*g,"exact module file length");
  const ob=Buffer.alloc(4*o);readExact(fd,ob,24);
  const begin=total,first=base+begin,lim=n+2;
  const local=x=>x<2?x:x<lim?inputs[x-2]:first+(x-lim);
  check(inputs.every(x=>Number.isSafeInteger(x)&&x>=0&&x<first),"module input topology");
  const chunk=Buffer.alloc(12*65536);let counted=0;
  for(let at=0;at<g;){
   const count=Math.min(65536,g-at),b=chunk.subarray(0,12*count);
   readExact(fd,b,off+12*at);
   for(let j=0;j<count;j++){
    const x=b.readUInt32LE(12*j),y=b.readUInt32LE(12*j+4),t=b.readUInt32LE(12*j+8),i=at+j,w=first+i;
    check(x<lim+i&&y<lim+i&&t<=1,"local serialized topology");
    const u=local(x),z=local(y);check(u<w&&z<w,"global serialized topology");
    b.writeUInt32LE(u,12*j);b.writeUInt32LE(z,12*j+4);
    v[w]=t?v[u]&v[z]:v[u]^v[z];counted+=t;topologyChecks++;
   }
   writeExact(outfd,b);at+=count;
  }
  check(counted===a,"module AND count");
  const outputs=Array.from({length:o},(_,i)=>{const x=ob.readUInt32LE(4*i);check(x<lim+g,"module output range");return local(x);});
  total+=g;totalAnds+=a;stages.push({name,inputs:n,outputs:o,gates:g,ands:a,first_gate_wire:first});
  return outputs;
 }finally{closeSync(fd);}
}
const basis=module("lane",binding.basis_inputs.map(x=>x+2),1250883,26673,2048);
for(let l=0;l<16;l++)for(let i=0;i<2048;i++)check((v[basis[i]]>>l&1)===Number(f.rows[l].basis[i>>8][(i>>7)&1]>>BigInt(i&127)&1n),"connected original B output");
const residues=[];
for(const m of plan.modules){
 const outputs=module(m.name,m.inputs.map(x=>x+2),m.gates,m.ands,m.outputs);
 // Every canonical residue word must match the independent field
 // reference, including the zero high coordinate of L2.
 for(let l=0;l<16;l++)for(let i=0;i<2048;i++)check((v[outputs[i]]>>l&1)===Number(f.rows[l].residues[m.level][i>>8][(i>>7)&1]>>BigInt(i&127)&1n),"connected induced output");
 residues.push(outputs);
}
const tailInputs=plan.tail_map.map(x=>x.input!==undefined?(x.input<2048?basis[x.input]:x.input+2):residues[x.module][x.output]);
const outputs=module("direct",tailInputs,plan.tail_gates,plan.tail_ands,no);
check(total===ng&&totalAnds===binding.combined_ands&&topologyChecks===ng,"connected totals");
for(let l=0;l<16;l++)for(let i=0;i<no;i++)check((v[outputs[i]]>>l&1)===((f.rows[l].output[i>>3]>>(i&7))&1),"connected final output");
const h=Buffer.alloc(offset);h.write("PQGCPB01",0,"ascii");[ni,no,total,totalAnds].forEach((x,i)=>h.writeUInt32LE(x,8+4*i));outputs.forEach((x,i)=>h.writeUInt32LE(x,24+4*i));
check(writeSync(outfd,h,0,h.length,0)===h.length&&fstatSync(outfd).size===offset+12*ng,"connected header and size");closeSync(outfd);
const sha=b=>createHash("sha256").update(b).digest("hex"),hex=b=>Buffer.from(b).toString("hex");
writeFileSync(join(dir,"connected-fixtures.json"),JSON.stringify({schema:"pqgc01b-final-tail-fixtures/v33",mode:"connected",rows:f.rows.map((r,i)=>({trial:i,accept:r.accept,input_hex:hex(r.input),output_hex:hex(r.output),input_sha256:sha(r.input),expected_output_sha256:sha(r.output)}))},null,2)+"\n");
console.log(JSON.stringify({schema:"pqgc01b-connected-basis-expansion/v35",inputs:ni,outputs:no,gates:ng,ands:totalAnds,xors:ng-totalAnds,ciphertext_bytes_16:16*totalAnds,serialized_bytes:offset+12*ng,topology_checks:topologyChecks,basis_output_bit_checks:16*2048,induced_output_bit_checks:16*3*2048,final_output_bit_checks:16*no,correct_claims:8,incorrect_claims:8,stages,scope:"Original B, three V32 induced contexts, direct V33 tail. Transcript/claim inputs still supplied."},null,2));
