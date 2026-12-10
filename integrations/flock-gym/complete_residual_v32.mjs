import {readFileSync,writeFileSync,mkdirSync,openSync,closeSync,writeSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {mixed675} from "./mixed675_probe.mjs";
import {restrictedProbe} from "./restricted_query_v28.mjs";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {scheduleJoint,loadRegistration} from "./schedule_joint_v31.mjs";
import {composeSchedule} from "./compose_schedule_v31.mjs";
import {loadColumns} from "./prefix_joint_v30.mjs";
export function completeResidual(shape,restricted,compileLinear,baseRaw,fullRaw,shared,old,registration,schedule,emit){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++;};
 function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
 function inv(a){ck(a!==0n,"nonzero denom");let r=1n,e=M-1n;while(e){if(e&1n)r=mul(r,a);a=mul(a,a);e>>=1n;}return r;}
 function ext(a,b){const p=mul(a[0],b[0]),q=mul(a[1],b[1]);return [p^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n),mul(a[0],b[1])^mul(a[1],b[0])^q];}
 const scale=(a,b)=>[mul(a[0],b),mul(a[1],b)];
 const add=(a,b)=>[a[0]^b[0],a[1]^b[1]];
 const level=shape.level,q=shape.q,f=[6,3,0][level],n=f+3,a=Math.ceil(Math.log2(q)),lanes=16,mask=(1<<lanes)-1,R=65536;
 const name="slim-residual-l"+level;
 const slots=shape.summand_depths.flatMap(c=>Array.from({length:1<<c},(_,j)=>({c,j,lo:shape.d-c})));
 const ni=128*a+256*f+slots.reduce((s,x)=>s+x.lo,0),no=2048;
 ck(shape.profile==="slim"&&q===slots.length&&old.level===level&&old.q===q&&old.log_cols===n&&old.fixed===f&&old.residual_log===3&&old.eq_products===2**a-1,"source shape");
 ck(registration.profile==="slim"&&registration.level===level&&registration.q===q,"prefix shape");
 const spec=restricted.receipt.rows.find(x=>x.profile==="slim"&&x.level===level);
 ck(spec&&spec.restricted_scalar_calls===old.restricted_scalar_calls,"restricted source counts");
 const selected=registration.groups[0]||null,groupSlots=selected?selected.slots:[];
 ck(registration.groups.length<=1&&Boolean(selected)===Boolean(shared)&&Boolean(shared)===Boolean(schedule),"selected module");
 if(shared){
   ck(schedule.slots===groupSlots.length&&schedule.interval.join(",")===[selected.start,selected.end].join(",")&&shared.inputs===schedule.input_bits&&shared.outputs.length===schedule.output_bits&&shared.ands===schedule.total_ands&&shared.gates.length===3*(schedule.total_ands+schedule.total_xors),"shared module shape");
 }
 const fixtures=[];let st=0xc0de032bn;
 const rand=()=>{st=(st*6364136223846793005n+1442695040888963407n)&M;return st;};
 const den=Array.from({length:n},(_,k)=>{let v=1n;for(let j=0;j<1<<k;j++)v=mul(v,(1n<<BigInt(k))^BigInt(j));return v;});
 const norms=den.map(inv);
 const wCache=new Map();
 function referenceW(query){
   if(wCache.has(query))return wCache.get(query);
   let x=BigInt(query);const w=[];
   for(let k=0;k<n;k++){const y=mul(x,norms[k]);let z=0n;for(let b=0;b<shape.d;b++)if(query>>b&1)z^=restricted.cols[b][k];ck(y===z,"independent normalized query");w.push(y);x=mul(x,x)^mul(x,den[k]);}
   wCache.set(query,w);return w;
 }
 const rawInputs=new Uint16Array(ni);
 for(let lane=0;lane<lanes;lane++){
   const alpha=Array.from({length:a},(_,k)=>lane===0?0n:lane===1?1n:lane===2?BigInt(k&1):lane===3?M:rand());
   const fixed=Array.from({length:f},()=>lane===0?[0n,0n]:lane===1?[1n,0n]:lane===2?[0n,1n]:lane===3?[M,M]:[rand(),rand()]);
   const qs=slots.map((s,j)=>lane===0?0:lane===1?2**s.lo-1:((lane*37+j*73+lane*j*17)%(2**s.lo)));
   let at=0;
   for(const x of alpha)for(let b=0;b<128;b++)rawInputs[at++]|=Number(x>>BigInt(b)&1n)<<lane;
   for(const p of fixed)for(const x of p)for(let b=0;b<128;b++)rawInputs[at++]|=Number(x>>BigInt(b)&1n)<<lane;
   for(let j=0;j<q;j++)for(let b=0;b<slots[j].lo;b++)rawInputs[at++]|=(qs[j]>>b&1)<<lane;
   ck(at===ni,"fixture inputs");
   const out=Array.from({length:8},()=>[0n,0n]);
   for(let i=0;i<q;i++){
     const s=slots[i],query=(s.j<<s.lo)|qs[i],w=referenceW(query);
     let weight=1n;for(let b=0;b<a;b++)weight=mul(weight,(i>>b&1)?alpha[b]:(1n^alpha[b]));
     let prefix=[1n,0n];
     for(let k=0;k<f;k++){const p=scale(fixed[k],1n^w[k]);p[0]^=1n;prefix=ext(prefix,p);}
     for(let y=0;y<8;y++){let coeff=weight;for(let k=0;k<3;k++)if(y>>k&1)coeff=mul(coeff,w[f+k]);out[y]=add(out[y],scale(prefix,coeff));}
   }
   if(f===0)ck(out.every(x=>x[1]===0n),"reference base coordinate");
   fixtures.push(out.flat());
 }
 function parse(raw,ni,no,ng,nf){
   const lines=raw.trimEnd().split("\n"),h=lines[0].split(" ").map(Number);
   ck(h[0]===ng&&h[1]===ni+ng&&lines[1]===(ni===256?"2 128 128":"2 256 256")&&lines[2]==="1 "+no&&lines[3]===""&&lines.length===ng+4,"primitive header");
   const g=new Uint32Array(3*ng);let count=0;
   for(let i=0;i<ng;i++){const x=lines[i+4].split(" "),a=Number(x[2]),b=Number(x[3]),w=Number(x[4]),t=+(x[5]==="AND");ck(x.length===6&&x[0]==="2"&&x[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===ni+i&&["AND","XOR"].includes(x[5]),"primitive topology");g[3*i]=a;g[3*i+1]=b;g[3*i+2]=t;count+=t;}
   ck(count===nf,"primitive count");return {g,ni,no,ng,nf};
 }
 const bp=parse(baseRaw,256,128,24024,675),ep=parse(fullRaw,512,256,78469,1443);
 let gc=0,ac=0,at=2,phase="weights";const phases={};
 const id=x=>Math.floor(x/R),value=x=>x%R;
 const w0=0,w1=R+mask;
 const gateBuffer=emit?new Uint32Array(3*65536):null;let used=0;
 if(emit)emit.begin(name,ni,no);
 function flush(){if(emit&&used){emit.gates(gateBuffer.subarray(0,3*used));used=0;}}
 function gate(x,y,t){
   const u=id(x),v=id(y),w=ni+2+gc;
   if(u<0||v<0||u>=w||v>=w||!Number.isSafeInteger(x)||!Number.isSafeInteger(y)||(t!==0&&t!==1)||gc>=70000000)throw Error("composed topology/cap");
   if(gateBuffer){gateBuffer[3*used]=u;gateBuffer[3*used+1]=v;gateBuffer[3*used+2]=t;if(++used===65536)flush();}
   gc++;ac+=t;const p=phases[phase]||(phases[phase]={ands:0,xors:0});if(t)p.ands++;else p.xors++;
   return w*R+(t?(value(x)&value(y)):(value(x)^value(y)));
 }
 const xor=(x,y)=>gate(x,y,0),and=(x,y)=>gate(x,y,1);
 function inputs(len){const a=Array.from({length:len},()=>{const i=at++;return i*R+rawInputs[i-2];});return a;}
 const alpha=Array.from({length:a},()=>inputs(128)),fixed=Array.from({length:f},()=>inputs(256)),queryBits=slots.map(s=>inputs(s.lo));ck(at===ni+2,"physical input map");
 function prim(p,input){ck(input.length===p.ni,"primitive arity");const w=new Float64Array(p.ni+p.ng);w.set(input);for(let i=0;i<p.ng;i++)w[p.ni+i]=gate(w[p.g[3*i]],w[p.g[3*i+1]],p.g[3*i+2]);return Array.from(w.subarray(w.length-p.no));}
 const baseMul=(x,y)=>prim(bp,x.concat(y)),fullMul=(x,y)=>prim(ep,x.concat(y)),vadd=(x,y)=>x.map((w,i)=>xor(w,y[i]));
 function addOne(x){const z=x.slice();z[0]=xor(z[0],w1);return z;}
 // LowToHigh equality butterfly. First multiplication by one is a wire identity.
 let weights=[Array.from({length:128},(_,i)=>i===0?w1:w0)];let eqProducts=0;
 for(let b=0;b<a;b++){const hi=weights.map(x=>{if(b===0)return alpha[b];eqProducts++;return baseMul(x,alpha[b]);});weights=weights.map((x,i)=>vadd(x,hi[i])).concat(hi);}
 ck(weights.length===2**a&&eqProducts===old.eq_products-1,"eq butterfly products");
 phase="shared_prefix";
 const sharedBy=new Map();
 if(shared){
   const indices=new Map(slots.map((s,i)=>[s.c+"/"+s.j,i]));
   const input=fixed.slice(selected.start,selected.end).flat();
   for(const s of groupSlots){const i=indices.get(s.c+"/"+s.j);ck(i!==undefined&&slots[i].lo===s.lo,"selected query binding");input.push(...queryBits[i]);}
   ck(input.length===shared.inputs,"shared inputs");
   const w=new Float64Array(shared.inputs+2+shared.gates.length/3);w[0]=w0;w[1]=w1;w.set(input,2);
   for(let i=0;i<shared.gates.length/3;i++){const a=shared.gates[3*i],b=shared.gates[3*i+1],t=shared.gates[3*i+2],j=shared.inputs+2+i;ck(a<j&&b<j&&t<=1,"shared physical topology");w[j]=gate(w[a],w[b],t);}
   for(let j=0;j<groupSlots.length;j++){const s=groupSlots[j];sharedBy.set(s.c+"/"+s.j,Array.from(shared.outputs.slice(256*j,256*(j+1)),i=>{ck(i<w.length,"shared output range");return w[i];}));}
   ck(phases.shared_prefix.ands===schedule.total_ands&&phases.shared_prefix.xors===schedule.total_xors,"exact V31 gates");
 }
 const planCache=new Map(),fixedCache=new Map(),M128=(1n<<128n)-1n;
 function fixedPlan(c){
   if(fixedCache.has(c))return fixedCache.get(c);
   const rows=Array(128).fill(0n);let x=c;
   for(let j=0;j<128;j++){for(let i=0;i<128;i++)if(x>>BigInt(i)&1n)rows[i]|=1n<<BigInt(j);x=mul(x,2n);}
   const p=compileLinear(rows,128,8,true);
   if(fixedCache.size>=64)fixedCache.delete(fixedCache.keys().next().value);
   fixedCache.set(c,p);return p;
 }
 function apply(p,input){const w=input.slice();for(const [a,b] of p.gate_pairs)w.push(xor(w[a],w[b]));return p.outputs.map(i=>i<0?w0:w[i]);}
 function prepare(lo,k){
   const key=lo+"/"+k;if(planCache.has(key))return planCache.get(key);
   const p=restricted.plans.find(x=>x.lo===lo&&x.k===k);ck(!!p,"registered restricted plan");
   if(!p.ands){const r={ands:0};planCache.set(key,r);return r;}
   const basis=p.parts.flatMap(x=>x.basis),qrows=p.parts.map(x=>BigInt(x.q)),orows=Array(128).fill(0n),refs=[];
   let off=0;for(let j=0;j<p.parts.length;j++){const r=p.parts[j];for(let i=0;i<128;i++)orows[i]^=r.coeff[i]<<BigInt(off);for(let b=0;b<r.basis.length;b++)refs.push(j);off+=r.basis.length;}
   ck(off===p.ands&&basis.length===off,"restricted basis count");
   const r={ands:p.ands,refs,basis:compileLinear(basis,128,8,true),query:compileLinear(qrows,lo,Math.min(8,lo),true),output:compileLinear(orows,off,Math.min(8,off),true)};
   planCache.set(key,r);return r;
 }
 function scalar(s,k,prefix){let x=prefix?1n:0n;for(let j=0;j<s.c;j++)if(s.j>>j&1)x^=restricted.cols[s.lo+j][k];return x&M128;}
 function restrictOne(a,p,bits,c){
   let fix=c===0n?null:c===1n?a:apply(fixedPlan(c),a);
   if(!p.ands)return fix||Array(128).fill(w0);
   const b=apply(p.basis,a),z=b.map((w,i)=>and(w,bits[p.refs[i]])),v=apply(p.output,z);
   return fix?vadd(v,fix):v;
 }
 const out=Array.from({length:8},()=>Array(f?256:128).fill(w0));
 let restrictedSites=0,fullSites=0,weightSites=0,baseOnlySites=0;
 for(let i=0;i<q;i++){
   const s=slots[i],key=s.c+"/"+s.j,sel=sharedBy.get(key),b= queryBits[i],qmaps=new Map();
   function scaling(x,k,prefix,baseOnly){
     const p=prepare(s.lo,k);let y=qmaps.get(k);
     if(!y){y=p.ands?apply(p.query,b):[];qmaps.set(k,y);}
     const c=scalar(s,k,prefix);restrictedSites++;
     if(baseOnly){baseOnlySites++;return restrictOne(x,p,y,c);}
     return restrictOne(x.slice(0,128),p,y,c).concat(restrictOne(x.slice(128),p,y,c));
   }
   phase="remaining_prefix";let prefix=null;
   for(let k=0;k<f;){
     let factor;
     if(sel&&k===selected.start){factor=sel;k=selected.end;}
     else{factor=addOne(scaling(fixed[k],k,true,false));k++;}
     if(prefix===null)prefix=factor;else{prefix=fullMul(prefix,factor);fullSites++;}
   }
   phase="row_weight";
   let seed;
   if(f){ck(prefix!==null,"prefix result");seed=baseMul(prefix.slice(0,128),weights[i]).concat(baseMul(prefix.slice(128),weights[i]));weightSites++;}
   else seed=weights[i];
   phase="suffix";
   const terms=[seed];
   for(let k=0;k<3;k++){const m=terms.length;for(let j=0;j<m;j++)terms.push(scaling(terms[j],f+k,false,!f));}
   ck(terms.length===8,"suffix order");
   phase="accumulation";
   for(let y=0;y<8;y++)out[y]=vadd(out[y],terms[y]);
 }
 const sharedSites=selected?groupSlots.length*(selected.end-selected.start):0;
 const sharedFull=selected?groupSlots.length*(selected.end-selected.start-1):0;
 ck(restrictedSites===old.restricted_scalar_calls-sharedSites,"remaining restricted call count");
 ck(fullSites===q*Math.max(0,f-1)-sharedFull,"remaining full call count");
 ck(weightSites===(f?q:0)&&baseOnlySites===(f?0:7*q),"row and base-only counts");
 const physical=out.flatMap(x=>f?x:x.concat(Array(128).fill(w0)));
 ck(physical.length===no,"canonical output layout");
 const priorAnds=675*old.eq_products+1443*q*Math.max(0,f-1)+1350*q+spec.specialized_scalar_ands-registration.net_saving_ands+(schedule?schedule.nonlinear_premium_ands:0);
 const savings=675+(f?0:1350*q+spec.specialized_scalar_ands/2);
 ck(ac===priorAnds-savings,"exact V31-to-V32 nonlinear ledger");
 let outputChecks=0;
 for(let lane=0;lane<lanes;lane++)for(let j=0;j<no;j++){ck((value(physical[j])>>lane&1)===Number(fixtures[lane][j>>7]>>BigInt(j&127)&1n),"complete residual output");outputChecks++;}
 const pack=(n,get)=>{const b=new Uint8Array(Math.ceil(n/8));for(let i=0;i<n;i++)b[i>>3]|=get(i)<<(i&7);return b;};
 const packed=Array.from({length:lanes},(_,l)=>({input:pack(ni,i=>rawInputs[i]>>l&1),output:pack(no,i=>value(physical[i])>>l&1)}));
 flush();if(emit)emit.end(name,{inputs:ni,outputs:physical.map(id),gates:gc,ands:ac,fixtures:packed});
 return {schema:"pqgc01b-complete-induced-residual/v32",name,level,q,log_cols:n,fixed:f,alpha_words:a,inputs:ni,outputs:no,gate_count:gc,nonfree_gates:ac,xor_gates:gc-ac,serialized_bytes:24+4*no+12*gc,ciphertext_bytes_16:16*ac,prior_v31_ands:priorAnds,additional_saving_ands:savings,additional_saving_bytes:16*savings,remaining_restricted_sites:restrictedSites,remaining_full_sites:fullSites,weight_sites:weightSites,base_only_suffix_sites:baseOnlySites,eq_products:eqProducts,shared_slots:groupSlots.length,high_coordinate_zero:f===0,phases,parsed_fixture_lanes:lanes,output_bit_assertions:outputChecks,assertions,scope:"Complete induced_basis_at_residual output for this fixed Slim source context, including alpha equality weights, all prefix factors and eight suffix sums. Input challenges and query bits require enclosing transcript binding. Excludes OOD and outer consistency scaling, and final verifier acceptance."};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){const [levelArg,dir,bp,ep]=process.argv.slice(2),level=Number(levelArg);if(![0,1,2].includes(level)||!dir||!bp||!ep)throw Error("usage: complete_residual_v32.mjs LEVEL OUT_DIR GF128_BRISTOL F256_BRISTOL");mkdirSync(dir,{recursive:true});const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8"));const shapes=read("./cap_endpoints_v25_receipt.json").rows,shape=shapes.find(x=>x.profile==="slim"&&x.level===level),reg=loadRegistration(),r=reg.rows.find(x=>x.profile==="slim"&&x.level===level),old=read("./native_v28_native_receipt.json").comparison.rows.find(x=>x.profile==="slim"&&x.transcript==="chain"&&x.arithmetic==="rank256").levels[level];const data=restrictedProbe(mixed675().terms,shapes);if(JSON.stringify(data.receipt)!==JSON.stringify(read("./restricted_query_v28_receipt.json")))throw Error("restricted replay");const base=readFileSync(bp,"utf8"),full=readFileSync(ep,"utf8");let shared=null,schedule=null;if(level<2){const name="slim-l"+level,cert=scheduleJoint(reg,loadColumns(),name,x=>{schedule=x.receipt;const c=composeSchedule(x,full,(_,net)=>{shared=net;});if(JSON.stringify(c)!==JSON.stringify(read("compose_schedule_v31_"+name+"_receipt.json")))throw Error("V31 expansion replay");});if(JSON.stringify(cert)!==JSON.stringify(read("schedule_joint_v31_"+name+"_receipt.json")))throw Error("V31 schedule replay");}if(new Uint8Array(new Uint32Array([1]).buffer)[0]!==1)throw Error("little endian runner required");let fd,bytes=0;const sink={begin(name,ni,no){fd=openSync(join(dir,name+".pqgcpb"),"w");const h=Buffer.alloc(24+4*no);if(writeSync(fd,h)!==h.length)throw Error("header write");bytes=h.length;},gates(g){const b=Buffer.from(g.buffer,g.byteOffset,g.byteLength);if(writeSync(fd,b)!==b.length)throw Error("gate write");bytes+=b.length;},end(name,x){const h=Buffer.alloc(24+4*x.outputs.length);h.write("PQGCPB01",0,"ascii");[x.inputs,x.outputs.length,x.gates,x.ands].forEach((v,i)=>h.writeUInt32LE(v,8+4*i));x.outputs.forEach((v,i)=>h.writeUInt32LE(v,24+4*i));if(bytes!==h.length+12*x.gates||writeSync(fd,h,0,h.length,0)!==h.length)throw Error("file length/header");closeSync(fd);const sha=b=>createHash("sha256").update(b).digest("hex");writeFileSync(join(dir,name+"-fixtures.json"),JSON.stringify({schema:"pqgc01b-residual-fixtures/v32",name,rows:x.fixtures.map((f,i)=>({trial:i,input_sha256:sha(f.input),expected_output_sha256:sha(f.output)}))},null,2)+"\n");}};console.log(JSON.stringify(completeResidual(shape,data,compileLinear,base,full,shared,old,r,schedule,sink),null,2));}
