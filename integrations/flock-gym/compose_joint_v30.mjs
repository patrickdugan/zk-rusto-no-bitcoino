import {readFileSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {jointPrefix,loadColumns} from "./prefix_joint_v30.mjs";
export function composeJoint(raw,fullRaw,joint,old,emit){
 const ck=(x,m)=>{if(!x)throw Error(m);checks++};let checks=0;
 const ni=1064,no=2048,ng=joint.receipt.new_expanded_gates,nf=30241,offset=24+4*no;
 ck(old.mode==="anf"&&old.inputs===ni&&old.outputs===no&&old.and_gates===nf&&old.xor_gates===joint.receipt.old_anf_xors,"old receipt");
 ck(raw.length===old.serialized_program_bytes,"old macro bytes");
 const p=JSON.parse(raw);
 ck(p.schema==="pqgc01b-prefix-batch-macro/v29"&&p.mode==="anf"&&p.inputs===ni&&p.ops.length===old.macro_ops&&p.virtual_wires===old.virtual_wires&&p.outputs.length===no,"old macro shape");
 const lines=fullRaw.trimEnd().split("\n");
 ck(lines[0]==="78469 78981"&&lines[1]==="2 256 256"&&lines[2]==="1 256"&&lines[3]===""&&lines.length===78473,"F256 header");
 const full=lines.slice(4).map((s,i)=>{const f=s.split(" "),[a,b,w]=f.slice(2,5).map(Number);ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===512+i&&["AND","XOR"].includes(f[5]),"F256 topology");return [a,b,+(f[5]==="AND")];});
 ck(full.reduce((s,r)=>s+r[2],0)===1443,"F256 count");
 const range=(n,l)=>Array.from({length:l},(_,i)=>n+i);
 const eq=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
 const mon=Array(16);for(let i=0;i<4;i++)mon[1<<i]=range(2+256*i,256);
 let fi=0;
 for(let s=1;s<16;s++){if(mon[s])continue;const b=s&-s,o=p.ops[fi++];ck(o.kind==="F"&&o.len===256&&eq(o.inputs,mon[s^b].concat(mon[b])),"fixed shared monomial schedule");mon[s]=range(o.out,256);}
 ck(fi===11,"monomial count");
 const coords=[0,1].map(c=>mon.slice(1).flatMap(v=>v.slice(c*128,(c+1)*128)));
 const wire=new Uint32Array(p.virtual_wires),gates=new Uint32Array(3*ng),outputs=new Uint32Array(no);
 for(let i=0;i<ni+2;i++)wire[i]=i;
 let gc=0,ac=0,next=ni+2,lc=0,fc=0,outerX=0,outerA=0;
 function gate(a,b,t){const w=ni+2+gc;if(gc>=ng||a>=w||b>=w||a<0||b<0||!Number.isInteger(a)||!Number.isInteger(b)||!(t===0||t===1))throw Error("physical gate");gates[3*gc]=a;gates[3*gc+1]=b;gates[3*gc+2]=t;gc++;ac+=t;return w;}
 const shared=[];
 function jointMap(c){
  const begin=gc,w=coords[c].map(i=>wire[i]);
  for(const [a,b] of joint.plan.pairs)w.push(gate(w[a],w[b],0));
  const basis=joint.plan.outputs.map(i=>i<0?0:w[i]);
  ck(gc-begin===joint.receipt.joint_basis_xors,"joint basis budget");
  const start=gc,v=[];
  for(let k=0;k<64;k++)for(let b=0;b<128;b++){
    let x=-1;for(let j=0;j<joint.basis.length;j++)if(joint.refs[k]>>BigInt(j)&1n){const y=basis[128*j+b];x=x<0?y:gate(x,y,0);}
    v.push(x<0?0:x);
  }
  ck(gc-start===joint.receipt.joint_recombination_xors&&v.length===8192,"joint recombine budget");
  return v;
 }
 for(const o of p.ops){
  ck(o.out===next&&Number.isSafeInteger(o.len)&&o.len>0&&next+o.len<=wire.length&&o.inputs.every(i=>Number.isSafeInteger(i)&&i>=0&&i<next),"macro topology");
  let v;
  if(o.kind==="F"){
   ck(fc<11&&o.inputs.length===512&&o.len===256&&lc===0,"full product location");fc++;
   const w=o.inputs.map(i=>wire[i]);for(const [a,b,t] of full)w.push(gate(w[a],w[b],t));v=w.slice(-256);
  }else if(o.kind==="L"){
   const c=lc%2,k=Math.floor(lc/2);ck(fc===11&&k<64&&o.len===128&&o.width===8&&eq(o.inputs,coords[c]),"coordinate identity");
   ck(o.rows.length===128&&o.rows.every((x,i)=>/^[0-9a-f]+$/.test(x)&&BigInt("0x"+x)===joint.all[k][i]),"exact original coefficient mask");
   if(!shared[c])shared[c]=jointMap(c);v=shared[c].slice(128*k,128*(k+1));lc++;
  }else{
   ck((o.kind==="X"||o.kind==="A")&&o.inputs.length===2&&o.len===1,"outer binary op");
   const t=+(o.kind==="A");v=[gate(wire[o.inputs[0]],wire[o.inputs[1]],t)];if(t)outerA++;else outerX++;
  }
  ck(v.length===o.len,"mapped output length");wire.set(v,next);next+=o.len;
 }
 ck(lc===128&&fc===11&&gc===ng&&ac===nf&&next===p.virtual_wires&&outerA===8*1796&&outerX===8*7*256+8,"exact composed gate ledger");
 ck(p.outputs.every(i=>Number.isSafeInteger(i)&&i>=0&&i<next),"mapped output IDs");
 outputs.set(p.outputs.map(i=>wire[i]));
 // Independent packed bit evaluation of expanded circuit, no macro evaluator.
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
 function inv(a){let r=1n,e=M-1n;while(e){if(e&1n)r=mul(r,a);a=mul(a,a);e>>=1n;}return r;}
 function subspace(x,k){let r=1n;for(let i=0;i<1<<k;i++)r=mul(r,x^BigInt(i));return r;}
 function ext(a,b){const p=mul(a[0],b[0]),q=mul(a[1],b[1]);return [p^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n),mul(a[0],b[1])^mul(a[1],b[0])^q];}
 const norm=Array.from({length:4},(_,i)=>inv(subspace(1n<<BigInt(i+2),i+2)));
 let st=0xc0de029bn;const rand=()=>{st=(st*6364136223846793005n+1442695040888963407n)&M;return st;};
 const v=new Uint32Array(ni+2+ng);v[1]=65535;const expected=[];
 for(let lane=0;lane<16;lane++){
   const ps=Array.from({length:4},()=>lane===0?[0n,0n]:lane===1?[1n,0n]:lane===2?[0n,1n]:lane===3?[M,M]:[rand(),rand()]);
   const qs=Array.from({length:8},(_,j)=>(lane*7+j*11)%32);let at=2;
   for(const x of ps)for(const y of x)for(let b=0;b<128;b++)v[at++]|=Number(y>>BigInt(b)&1n)<<lane;
   for(const q of qs)for(let b=0;b<5;b++)v[at++]|=(q>>b&1)<<lane;ck(at===ni+2,"fixture input");
   const z=[];for(let j=0;j<8;j++){let a=[1n,0n];for(let k=0;k<4;k++){const c=1n^mul(subspace(BigInt((j<<5)|qs[j]),k+2),norm[k]);a=ext(a,[1n^mul(ps[k][0],c),mul(ps[k][1],c)]);}z.push(...a);}expected.push(z);
 }
 let parsedAnds=0;
 for(let i=0;i<ng;i++){const a=gates[3*i],b=gates[3*i+1],t=gates[3*i+2],w=ni+2+i;if(a>=w||b>=w||t>1)throw Error("expanded topology");parsedAnds+=t;v[w]=t?v[a]&v[b]:v[a]^v[b];}
 ck(parsedAnds===nf&&outputs.every(x=>x<v.length),"expanded ledger");
 let bits=0;for(let l=0;l<16;l++)for(let i=0;i<no;i++){ck((v[outputs[i]]>>l&1)===Number(expected[l][i>>7]>>BigInt(i&127)&1n),"expanded fixture output");bits++;}
 if(emit)emit({inputs:ni,outputs,gates,ands:nf});
 return {schema:"pqgc01b-prefix-joint-expanded/v30",mode:"joint",inputs:ni,outputs:no,gates:ng,nonfree_gates:nf,xor_gates:ng-nf,serialized_bytes:offset+12*ng,original_linear_maps_matched:lc,shared_coordinate_networks:shared.length,full_products:fc,outer_ands:outerA,outer_xors:outerX,parsed_cases:16,output_bit_assertions:bits,assertions:checks};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){const dir=process.argv[2],f=process.argv[3];if(!dir||!f)throw Error("usage: compose_joint_v30.mjs DIR F256_BRISTOL");const r=jointPrefix(loadColumns()),want=JSON.parse(readFileSync(new URL("./prefix_joint_v30_receipt.json",import.meta.url),"utf8"));if(JSON.stringify(r.receipt)!==JSON.stringify(want))throw Error("joint certificate mismatch");const old=JSON.parse(readFileSync(new URL("./prefix_block_v29_receipt.json",import.meta.url),"utf8")).rows.find(x=>x.mode==="anf");const result=composeJoint(readFileSync(join(dir,"prefix-anf.json"),"utf8"),readFileSync(f,"utf8"),r,old,({inputs,outputs,gates,ands})=>{const offset=24+4*outputs.length,buf=Buffer.allocUnsafe(offset+4*gates.length);buf.write("PQGCPB01",0,"ascii");[inputs,outputs.length,gates.length/3,ands].forEach((x,i)=>buf.writeUInt32LE(x,8+4*i));outputs.forEach((x,i)=>buf.writeUInt32LE(x,24+4*i));gates.forEach((x,i)=>buf.writeUInt32LE(x,offset+4*i));writeFileSync(join(dir,"prefix-joint.pqgcpb"),buf);});console.log(JSON.stringify(result,null,2));}
