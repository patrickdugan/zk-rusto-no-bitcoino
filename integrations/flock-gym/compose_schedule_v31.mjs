import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {loadColumns} from "./prefix_joint_v30.mjs";
import {scheduleJoint,loadRegistration} from "./schedule_joint_v31.mjs";
export function composeSchedule(data,fullRaw,emit){
 const {receipt:r,slotPlans,plan,t,words,start}=data;
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++;};
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 function mul(a,b){let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v;}
 function inv(a){if(!a)throw Error("zero denom");let r=1n,e=M-1n;while(e){if(e&1n)r=mul(r,a);a=mul(a,a);e>>=1n;}return r;}
 function subspace(a,k){let r=1n;for(let i=0;i<1<<k;i++)r=mul(r,a^BigInt(i));return r;}
 function ext(a,b){const p=mul(a[0],b[0]),q=mul(a[1],b[1]);return [p^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n),mul(a[0],b[1])^mul(a[1],b[0])^q];}
 const ni=r.input_bits,no=r.output_bits,nf=r.total_ands,ng=nf+r.total_xors;
 ck(r.profile==="slim"&&["slim-l0","slim-l1"].includes(r.name)&&slotPlans.length===r.slots&&no===256*r.slots&&ni===256*t+slotPlans.reduce((s,x)=>s+x.lo,0),"registered batch");
 ck(ng<=6500000&&nf>0&&plan.plans.length===words,"gate budget");
 const lines=fullRaw.trimEnd().split("\n");ck(lines[0]==="78469 78981"&&lines[1]==="2 256 256"&&lines[2]==="1 256"&&lines[3]===""&&lines.length===78473,"F256 header");
 const full=lines.slice(4).map((s,i)=>{const f=s.split(" "),[a,b,w]=f.slice(2,5).map(Number);ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===512+i&&["AND","XOR"].includes(f[5]),"F256 topology");return [a,b,+(f[5]==="AND")];});
 ck(full.reduce((s,x)=>s+x[2],0)===1443,"F256 AND count");
 const gates=new Uint32Array(3*ng),outs=new Uint32Array(no);
 const range=(a,n)=>Array.from({length:n},(_,i)=>a+i);
 let gc=0,ac=0;
 function gate(a,b,t){
   const w=ni+2+gc;
   if(gc>=ng||!Number.isInteger(a)||!Number.isInteger(b)||a<0||b<0||a>=w||b>=w||!(t===0||t===1))throw Error("gate topology");
   gates[3*gc]=a;gates[3*gc+1]=b;gates[3*gc+2]=t;gc++;ac+=t;return w;
 }
 const xor=(a,b)=>gate(a,b,0),and=(a,b)=>gate(a,b,1);
 function sum(ws){if(!ws.length)return 0;let x=ws[0];for(let i=1;i<ws.length;i++)x=xor(x,ws[i]);return x;}
 function product(a,b){const w=a.concat(b);for(const [x,y,t] of full)w.push(gate(w[x],w[y],t));return w.slice(-256);}
 const mon=Array(1<<t);
 for(let i=0;i<t;i++)mon[1<<i]=range(2+256*i,256);
 let products=0;
 for(let s=1;s<mon.length;s++){if(mon[s])continue;const b=s&-s;mon[s]=product(mon[s^b],mon[b]);products++;}
 ck(products===r.setup_full_products&&gc===products*78469&&ac===r.full_ands,"full setup count");
 const linearStart=gc;
 function coordinate(c){
   const maps=[];
   for(let k=0;k<words;k++){
     const p=plan.plans[k],w=mon[k+1].slice(128*c,128*(c+1));
     for(const [a,b] of p.pairs){if(a<0||b<0||a>=w.length||b>=w.length)throw Error("local plan topology");w.push(xor(w[a],w[b]));}
     maps.push(p.outputs.map(v=>v.map(i=>i<0?0:w[i])));
   }
   const base=plan.selected.map((_,i)=>{
     const use=plan.plans.map((p,k)=>p.uses[i]<0?null:maps[k][p.uses[i]]).filter(x=>x!==null);
     ck(use.length>0,"nonempty basis output");
     return Array.from({length:128},(_,b)=>sum(use.map(x=>x[b])));
   });
   return plan.refs.map(e=>{
     const terms=[];for(let i=0;i<base.length;i++)if(e>>BigInt(i)&1n)terms.push(base[i]);
     return Array.from({length:128},(_,b)=>sum(terms.map(x=>x[b])));
   });
 }
 const l0=coordinate(0),l1=coordinate(1);
 ck(gc-linearStart===r.linear_xors_both_coordinates&&ac===r.full_ands,"linear budget");
 const outerStart=gc,outerAndStart=ac;
 let at=2+256*t,oi=0;
 for(const slot of slotPlans){
   const low=range(at,slot.lo);at+=slot.lo;
   const m=new Map();
   for(let i=0;i<slot.m;i++)m.set(1<<i,low[start+i]);
   for(const s of slot.monomials){const b=s&-s;ck(m.has(s^b)&&m.has(b)&&!m.has(s),"selector monomial schedule");m.set(s,and(m.get(s^b),m.get(b)));}
   const coeff=slot.coefficient_indices.map(i=>{ck(i>=0&&i<l0.length,"coefficient ID");return l0[i].concat(l1[i]);});
   ck(coeff.length===1+slot.selector_refs.length,"selector arity");
   let value=coeff[0].slice();value[0]=xor(value[0],1);
   for(let j=0;j<slot.selector_refs.length;j++){
     const ref=slot.selector_refs[j];ck(ref.length>0&&ref.every(k=>m.has(k)),"selector references");
     const b=sum(ref.map(k=>m.get(k)));
     value=value.map((x,k)=>xor(x,and(coeff[j+1][k],b)));
   }
   outs.set(value,oi);oi+=256;
 }
 ck(at===ni+2&&oi===no&&gc===ng&&ac===nf,"composed counts");
 ck(ac-outerAndStart===r.outer_ands&&gc-outerStart-(ac-outerAndStart)===r.outer_xors,"outer budget");
 // Re-evaluate the full physical circuit with independent subspace
 // polynomial and ordinary tower field arithmetic.
 const norm=Array.from({length:t},(_,i)=>inv(subspace(1n<<BigInt(start+i),start+i)));
 const sc=new Map();
 function scalar(q,k){const key=q+"/"+k;if(!sc.has(key))sc.set(key,1n^mul(subspace(BigInt(q),start+k),norm[k]));return sc.get(key);}
 const lanes=16,v=new Uint32Array(ni+2+ng);v[1]=(1<<lanes)-1;
 let st=0xc0de031bn;const rand=()=>{st=(st*6364136223846793005n+1442695040888963407n)&M;return st;};const expect=[];
 for(let lane=0;lane<lanes;lane++){
   const ps=Array.from({length:t},()=>lane===0?[0n,0n]:lane===1?[1n,0n]:lane===2?[0n,1n]:lane===3?[M,M]:[rand(),rand()]);
   const qs=slotPlans.map((s,j)=>(lane*7+j*11)%2**s.lo);
   let at=2;
   for(const p of ps)for(const x of p)for(let b=0;b<128;b++)v[at++]|=Number(x>>BigInt(b)&1n)<<lane;
   for(let j=0;j<qs.length;j++)for(let b=0;b<slotPlans[j].lo;b++)v[at++]|=(qs[j]>>b&1)<<lane;
   ck(at===ni+2,"fixture arity");
   const out=[];
   for(let j=0;j<slotPlans.length;j++){
     const s=slotPlans[j],q=(s.j<<s.lo)|qs[j];let x=[1n,0n];
     for(let k=0;k<t;k++){const z=scalar(q,k);x=ext(x,[1n^mul(ps[k][0],z),mul(ps[k][1],z)]);}
     out.push(...x);
   }
   expect.push(out);
 }
 let checkedAnd=0;
 for(let i=0;i<ng;i++){
   const a=gates[3*i],b=gates[3*i+1],t=gates[3*i+2],w=ni+2+i;
   if(a>=w||b>=w||t>1)throw Error("physical replay topology");
   checkedAnd+=t;v[w]=t?v[a]&v[b]:v[a]^v[b];
 }
 ck(checkedAnd===nf&&outs.every(i=>i<v.length),"physical replay ledger");
 let bits=0;
 for(let l=0;l<lanes;l++)for(let i=0;i<no;i++){ck((v[outs[i]]>>l&1)===Number(expect[l][i>>7]>>BigInt(i&127)&1n),"independent full interval output");bits++;}
 if(emit){
   const fixtures=Array.from({length:lanes},(_,l)=>{
     const input=new Uint8Array(Math.ceil(ni/8)),output=new Uint8Array(Math.ceil(no/8));
     for(let i=0;i<ni;i++)input[i>>3]|=(v[i+2]>>l&1)<<(i&7);
     for(let i=0;i<no;i++)output[i>>3]|=(v[outs[i]]>>l&1)<<(i&7);
     return {input,output};
   });
   emit(r.name,{inputs:ni,outputs:outs,gates,ands:nf,fixtures});
 }
 return {schema:"pqgc01b-schedule-expanded/v31",name:r.name,interval:r.interval,slots:r.slots,inputs:ni,outputs:no,gates:ng,nonfree_gates:nf,xor_gates:ng-nf,serialized_bytes:24+4*no+12*ng,full_products:products,selected_linear_maps:r.selected,parsed_cases:lanes,output_bit_assertions:bits,assertions};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){const [name,dir,fullPath]=process.argv.slice(2);if(!name||!dir||!fullPath)throw Error("usage: compose_schedule_v31.mjs GROUP DIR F256_BRISTOL");mkdirSync(dir,{recursive:true});const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8"));let expanded;const r=scheduleJoint(loadRegistration(),loadColumns(),name,data=>{expanded=composeSchedule(data,readFileSync(fullPath,"utf8"),(name,{inputs,outputs,gates,ands,fixtures})=>{const off=24+4*outputs.length,buf=Buffer.allocUnsafe(off+4*gates.length);buf.write("PQGCPB01",0,"ascii");[inputs,outputs.length,gates.length/3,ands].forEach((v,i)=>buf.writeUInt32LE(v,8+4*i));outputs.forEach((v,i)=>buf.writeUInt32LE(v,24+4*i));gates.forEach((v,i)=>buf.writeUInt32LE(v,off+4*i));writeFileSync(join(dir,name+".pqgcpb"),buf);const sha=b=>createHash("sha256").update(b).digest("hex");writeFileSync(join(dir,name+"-fixtures.json"),JSON.stringify({schema:"pqgc01b-schedule-fixtures/v31",name,inputs,outputs:outputs.length,rows:fixtures.map((f,i)=>({trial:i,input_sha256:sha(f.input),expected_output_sha256:sha(f.output)}))},null,2)+"\n");});});if(JSON.stringify(r)!==JSON.stringify(read("schedule_joint_v31_"+name+"_receipt.json")))throw Error("joint schedule receipt mismatch");if(!expanded)throw Error("missing expanded group");console.log(JSON.stringify(expanded,null,2));}
