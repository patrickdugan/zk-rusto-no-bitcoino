import {readFileSync,writeFileSync,openSync,closeSync,readSync,writeSync,fstatSync,renameSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {claimBinding} from "./running_claim_v36.mjs";
const check=(x,m)=>{if(!x)throw Error(m)};
const dir=process.argv[2];check(typeof dir==="string","usage: connect_claim_v36.mjs NETLIST_DIR");
const p=claimBinding(),receipt=JSON.parse(readFileSync(new URL("./running_claim_v36_receipt.json",import.meta.url),"utf8"));
const ni=p.global_inputs,no=257,ng=receipt.connected.gates,base=ni+2,offset=24+4*no;
check(ni===30916&&ng===72617850&&receipt.connected.ands===2221902,"registered dimensions");
const rows=JSON.parse(readFileSync(join(dir,"v36-connected-fixtures.json"),"utf8")).rows,claims=JSON.parse(readFileSync(join(dir,"bound-claim-fixtures.json"),"utf8")).rows;
check(rows.length===16&&claims.length===16,"fixture arity");
const sha=b=>createHash("sha256").update(b).digest("hex");
const bytes=(s,n)=>{check(typeof s==="string"&&s.length===2*n&&/^[0-9a-f]+$/.test(s),"fixture encoding");return Buffer.from(s,"hex");};
const v=new Uint16Array(base+ng);v[1]=65535;
const input=rows.map((r,i)=>{check(r.trial===i&&r.accept===+(i%2===0),"fixture order");const b=bytes(r.input_hex,Math.ceil(ni/8));check((b.at(-1)>>4)===0&&sha(b)===r.input_sha256,"fixture input");return b;});
for(let i=0;i<ni;i++)for(let l=0;l<16;l++)v[i+2]|=((input[l][i>>3]>>(i&7))&1)<<l;
const outputPath=join(dir,"v36-connected.pqgcpb"),outfd=openSync(outputPath,"w"),blank=Buffer.alloc(offset);
check(writeSync(outfd,blank)===blank.length,"header reservation");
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

const running=module("running",p.claim_inputs.map(i=>i+2),3087778,64704,256);
for(let l=0;l<16;l++){
 const r=claims[l],a=bytes(r.input_hex,2128),b=bytes(r.output_hex,32);
 check(sha(a)===r.input_sha256&&sha(b)===r.expected_output_sha256,"running fixture digest");
 for(let i=0;i<p.claim_inputs.length;i++)check((a[i>>3]>>(i&7)&1)===(input[l][p.claim_inputs[i]>>3]>>(p.claim_inputs[i]&7)&1),"aliased running input");
 for(let i=0;i<256;i++)check((v[running[i]]>>l&1)===(b[i>>3]>>(i&7)&1),"running output");
}
const oldInputs=p.old_input_map.map(x=>x.input!==undefined?x.input+2:running[x.claim]);
const outputs=module("v35-connected",oldInputs,69530072,2157198,257);
check(total===ng&&totalAnds===receipt.connected.ands&&topologyChecks===ng,"linked totals");
for(let l=0;l<16;l++){const b=bytes(rows[l].output_hex,33);check(sha(b)===rows[l].expected_output_sha256,"output digest");for(let i=0;i<no;i++)check((v[outputs[i]]>>l&1)===(b[i>>3]>>(i&7)&1),"linked output");}
const h=Buffer.alloc(offset);h.write("PQGCPB01",0,"ascii");[ni,no,total,totalAnds].forEach((x,i)=>h.writeUInt32LE(x,8+4*i));outputs.forEach((x,i)=>h.writeUInt32LE(x,24+4*i));
check(writeSync(outfd,h,0,h.length,0)===h.length&&fstatSync(outfd).size===offset+12*ng,"header and file size");closeSync(outfd);
renameSync(outputPath,join(dir,"connected.pqgcpb"));
writeFileSync(join(dir,"connected-fixtures.json"),readFileSync(join(dir,"v36-connected-fixtures.json")));
console.log(JSON.stringify({schema:"pqgc01b-connected-claim-expansion/v36",inputs:ni,outputs:no,gates:ng,ands:totalAnds,xors:ng-totalAnds,ciphertext_bytes_16:16*totalAnds,serialized_bytes:offset+12*ng,topology_checks:topologyChecks,running_input_bit_checks:16*17024,running_output_bit_checks:4096,final_output_bit_checks:4112,correct_claims:8,incorrect_claims:8,stages,scope:"Running claim and verified V35 residual circuit. Enforced sums and transcript outputs remain supplied."},null,2));
