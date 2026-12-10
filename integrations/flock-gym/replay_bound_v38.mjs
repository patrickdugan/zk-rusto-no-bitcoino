import {readFileSync,openSync,readSync,fstatSync,closeSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {load38,runLevel38,bits38} from "./merkle_binding_v38.mjs";
const dir=process.argv[2];if(!dir)throw Error("usage: replay_bound_v38.mjs NETLIST_DIR");
const x=load38(),cases=x.f.combined,{bit}=bits38(),ni=x.binding.oldInputs,ng=144752989,no=257;
const check=(v,m)=>{if(!v)throw Error(m);};
const expected=JSON.parse(readFileSync(join(dir,"v38-connected-fixtures.json"),"utf8")).rows;
const sha=b=>createHash("sha256").update(b).digest("hex");
check(expected.length===16&&cases.length===16,"fixtures");
for(let l=0;l<16;l++){check(sha(cases[l].input)===expected[l].input_sha256&&sha(cases[l].output)===expected[l].expected_output_sha256,"exact fixtures");check(expected[l].old_input_hex===Buffer.from(cases[l].oldInput).toString("hex"),"old native input");}
const levels=x.binding.levels.map(s=>runLevel38(x.lib,s,cases.map(r=>({input:r.input,accept:r.auth===0&&r.level===s.level?0:1,kind:r.kind})),x.reg[s.level]));
const v=new Uint16Array(ni+2+ng);v[1]=65535;
for(let i=0;i<ni;i++){let n=0;for(let l=0;l<16;l++)n|=bit(cases[l].input,i)<<l;v[i+2]=n;}
const fd=openSync(join(dir,"v37-connected.pqgcpb"),"r"),h=Buffer.alloc(24+4*no),digest=createHash("sha256");
function readExact(b,pos){let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,pos+at);check(n>0,"short read");at+=n;}}
let count=0;
try{
 readExact(h,0);digest.update(h);check(h.subarray(0,8).toString("ascii")==="PQGCPB01"&&h.readUInt32LE(8)===ni&&h.readUInt32LE(12)===no&&h.readUInt32LE(16)===ng&&h.readUInt32LE(20)===7264311,"registered V37 shape");check(fstatSync(fd).size===h.length+12*ng,"V37 length");
 const b=Buffer.alloc(12*65536);
 for(let at=0;at<ng;){const n=Math.min(65536,ng-at),z=b.subarray(0,n*12);readExact(z,h.length+at*12);digest.update(z);for(let j=0;j<n;j++){const a=z.readUInt32LE(j*12),c=z.readUInt32LE(j*12+4),t=z.readUInt32LE(j*12+8),w=ni+2+at+j;check(a<w&&c<w&&t<=1,"serialized topology");v[w]=t?v[a]&v[c]:v[a]^v[c];count+=t;}at+=n;}
}finally{closeSync(fd);}
const hash=digest.digest("hex");check(hash==="61bf81c9135f67cbafc7b317b571a88672c24df217a559810866ba597a4b0328"&&count===7264311,"verified prior netlist");
const wires=Array.from({length:no},(_,i)=>h.readUInt32LE(24+4*i));check(wires.every(w=>w<ni+2+ng),"outputs");
let arith=0,auth=0,all=0,isolatedRowReject=0;
for(let l=0;l<16;l++){
 const f=cases[l],a=v[wires[0]]>>l&1,m=levels[0].actual[l]&levels[1].actual[l]&levels[2].actual[l],both=a&m;
 check(a===f.arithmetic&&m===f.auth&&both===bit(f.output,0),"combined acceptance");
 for(let i=1;i<no;i++)check((v[wires[i]]>>l&1)===bit(f.output,i),"computed claim diagnostic");
 arith+=a;auth+=m;all+=both;if(f.kind==="row"||f.kind==="secondary-row"){check(a===1&&m===0,"arithmetic-only accepted row mutation");isolatedRowReject++;}
}
console.log(JSON.stringify({schema:"pqgc01b-v38-connected-modular-replay/v1",v37_netlist_sha256:hash,arithmetic_gate_checks:ng,merkle_expanded_gate_checks:levels.reduce((n,x)=>n+x.receipt.expandedGates,0),shared_input_bits:908740,arithmetic_accepts:arith,merkle_accepts:auth,combined_accepts:all,combined_rejects:16-all,repaired_row_mutations_rejected:isolatedRowReject,diagnostic_bit_checks:16*256,scope:"Exact modular physical gate replay on identical input bytes. Three Merkle level outputs and V37 acceptance conjoined; no single flat V38 file or whole-circuit garbling."},null,2));
