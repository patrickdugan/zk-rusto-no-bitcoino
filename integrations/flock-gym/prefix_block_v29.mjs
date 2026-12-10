import {mixed675} from "./mixed675_probe.mjs";
import {restrictedProbe} from "./restricted_query_v28.mjs";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
function concretePrefixBatch(data,register,full,compileLinear,fullRaw,emit){
 const MASK=(1n<<128n)-1n,P=(1n<<128n)|0x87n;
 const qCount=8,lo=5,start=2,t=4,n=256*t+lo*qCount,base=n+2,patterns=1<<(lo-start);
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++;};
 function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
 function ext(a,b){const [a0,a1]=a,[b0,b1]=b,p=mul(a0,b0),q=mul(a1,b1);return [p^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n),mul(a0,b1)^mul(a1,b0)^q];}
 const scale=(x,c)=>[mul(x[0],c),mul(x[1],c)];
 const scalar=(j,l,k)=>{let x=1n,q=(j<<lo)|l;for(let b=0;b<11;b++)if(q>>b&1)x^=data.cols[b][k];return x};
 const row=register.rows.find(r=>r.profile==="slim"&&r.level===0),group=row.groups.find(r=>r.start===2&&r.end===6);
 ck(group.setup_products===11&&group.slots.slice(0,qCount).every((s,i)=>s.c===6&&s.j===i&&s.m===3&&s.strategy==="mux"&&s.baseline_ands===5865&&s.local_ands===1792),"registered batch");
 ck(full.and_gates===1443&&full.gates===78469&&full.xor_gates===77026,"certified extension primitive");
 const maps=new Map();
 function fixedMap(c){
  const key=c.toString(16);if(maps.has(key))return maps.get(key);
  const rows=Array(128).fill(0n);let v=c;
  for(let j=0;j<128;j++){for(let i=0;i<128;i++)if(v>>BigInt(i)&1n)rows[i]|=1n<<BigInt(j);v=mul(v,2n);}
  maps.set(key,rows);return rows;
 }
 function build(mode){
  let next=base;const ops=[];
  const range=(at,len)=>Array.from({length:len},(_,i)=>at+i);
  const ps=Array.from({length:t},(_,k)=>range(2+256*k,256)),qs=Array.from({length:qCount},(_,j)=>range(2+256*t+lo*j,lo));
  function op(kind,inputs,len,extra={}){
   ck(inputs.every(x=>Number.isSafeInteger(x)&&x>=0&&x<next),"builder topology");
   const out=next;next+=len;ops.push({kind,inputs,out,len,...extra});return range(out,len);
  }
  function lin(input,rows){return op("L",input,rows.length,{width:Math.min(8,input.length),rows:rows.map(x=>x.toString(16))});}
  const xor=(x,y)=>op("X",[x,y],1)[0],and=(x,y)=>op("A",[x,y],1)[0],prod=(a,b)=>op("F",a.concat(b),256);
  function addOne(a){const v=a.slice();v[0]=xor(v[0],1);return v;}
  function restricted(k,j){
   const plan=data.plans.find(p=>p.lo===lo&&p.k===k),constant=scalar(j,0,k);
   const qrows=plan.parts.map(p=>BigInt(p.q)),qsLocal=qrows.length?lin(qs[j],qrows):[];
   const basis=plan.parts.flatMap(p=>p.basis),rows=Array(128).fill(0n);
   let off=0;for(const p of plan.parts){for(let i=0;i<128;i++)rows[i]^=p.coeff[i]<<BigInt(off);off+=p.basis.length;}
   ck(off===plan.ands,"restricted rank");
   const a=ps[k-start],out=[];
   for(let c=0;c<2;c++){
    const x=a.slice(128*c,128*(c+1)),constantOut=lin(x,fixedMap(constant));
    if(!off){out.push(...constantOut);continue;}
    const ins=lin(x,basis),products=[];let off2=0;
    for(let i=0;i<plan.parts.length;i++){for(let j=0;j<plan.parts[i].basis.length;j++)products.push(and(ins[off2++],qsLocal[i]));}
    const v=lin(products,rows);out.push(...v.map((w,i)=>xor(w,constantOut[i])));
   }
   return addOne(out);
  }
  const outputs=[];
  if(mode==="baseline"){
   for(let j=0;j<qCount;j++){
    let a=restricted(start,j);
    for(let k=start+1;k<start+t;k++)a=prod(a,restricted(k,j));
    outputs.push(...a);
   }
  }else{
   const mon=Array(1<<t);for(let i=0;i<t;i++)mon[1<<i]=ps[i];
   for(let s=1;s<mon.length;s++){if(mon[s])continue;const bit=s&-s;mon[s]=prod(mon[s^bit],mon[bit]);}
   const coords=[0,1].map(c=>mon.slice(1).flatMap(v=>v.slice(c*128,(c+1)*128)));
   for(let j=0;j<qCount;j++){
    const tableCoefficients=[];
    for(let q=0;q<patterns;q++){
     const cs=Array.from({length:t},(_,k)=>scalar(j,q<<start,k+start)),coef=Array(1<<t).fill(1n);
     for(let s=1;s<coef.length;s++){const bit=s&-s;coef[s]=mul(coef[s^bit],cs[Math.log2(bit)]);}
     tableCoefficients.push(coef);
    }
    if(mode==="anf"){
     // Coefficientwise Boolean Möbius transform; each branch coefficient
     // is a scalar field value and XOR implements addition.
     const original=tableCoefficients.map(x=>x.slice());
     for(let b=0;b<lo-start;b++)for(let q=0;q<patterns;q++)if(q>>b&1)for(let s=0;s<1<<t;s++)tableCoefficients[q][s]^=tableCoefficients[q^(1<<b)][s];
     for(let q=0;q<patterns;q++)for(let s=0;s<1<<t;s++){let v=0n;for(let m=q;;m=(m-1)&q){v^=tableCoefficients[m][s];if(!m)break;}ck(v===original[q][s],"ANF coefficient");}
    }
    const table=tableCoefficients.map(coef=>{
     const rows=Array(128).fill(0n);
     for(let s=1;s<coef.length;s++){const map=fixedMap(coef[s]),shift=BigInt(128*(s-1));for(let i=0;i<128;i++)rows[i]^=map[i]<<shift;}
     const v=lin(coords[0],rows).concat(lin(coords[1],rows));
     return coef[0]===1n?addOne(v):v;
    });
    if(mode==="anf"){
     const mons=Array(patterns).fill(0);mons[0]=1;
     for(let q=1;q<patterns;q++){const bit=q&-q;mons[q]=q===bit?qs[j][start+Math.log2(bit)]:and(mons[q^bit],qs[j][start+Math.log2(bit)]);}
     let v=table[0];
     for(let q=1;q<patterns;q++)v=v.map((x,k)=>xor(x,and(table[q][k],mons[q])));
     outputs.push(...v);
    }else{
     let cur=table;
     for(let b=0;b<lo-start;b++){
      const nxt=[];
      for(let i=0;i<cur.length;i+=2){const a=cur[i],z=cur[i+1];nxt.push(a.map((x,k)=>xor(x,and(xor(x,z[k]),qs[j][start+b]))));}
      cur=nxt;
     }
     ck(cur.length===1,"mux output");outputs.push(...cur[0]);
    }
   }
  }
  return {schema:"pqgc01b-prefix-batch-macro/v29",mode,inputs:n,outputs,virtual_wires:next,ops};
 }
 const ncases=16,ones=(1<<ncases)-1;let st=0xc0de029bn;
 const rand=()=>{st=(st*6364136223846793005n+1442695040888963407n)&MASK;return st;};
 function subspace(x,k){let v=1n;for(let i=0;i<1<<k;i++)v=mul(v,x^BigInt(i));return v;}
 function inv(a){let r=1n,e=MASK-1n;while(e){if(e&1n)r=mul(r,a);a=mul(a,a);e>>=1n;}return r;}
 const norm=Array.from({length:t},(_,i)=>inv(subspace(1n<<BigInt(start+i),start+i)));
 const fixtures=Array.from({length:ncases},(_,i)=>{
  const ps=Array.from({length:t},(_,k)=>i===0?[0n,0n]:i===1?[1n,0n]:i===2?[0n,1n]:i===3?[MASK,MASK]:[rand(),rand()]);
  const qs=Array.from({length:qCount},(_,j)=>(i*7+j*11)%32);
  const expected=qs.map((l,j)=>{
   let z=[1n,0n];for(let k=0;k<t;k++){
    const x=scale(ps[k],1n^mul(subspace(BigInt((j<<lo)|l),start+k),norm[k]));
    x[0]^=1n;z=ext(z,x);
   }return z;
  });
  return {ps,qs,expected};
 });
 const packInputs=Array(n).fill(0);
 for(let l=0;l<ncases;l++){const x=fixtures[l];let at=0;for(const p of x.ps)for(const v of p)for(let b=0;b<128;b++)packInputs[at++]|=Number(v>>BigInt(b)&1n)<<l;for(const q of x.qs)for(let b=0;b<lo;b++)packInputs[at++]|=(q>>b&1)<<l;ck(at===n,"input fixture");}
 const preChecks=assertions;
 function parseFull(raw){
  if(!raw)return null;
  const lines=raw.trimEnd().split("\n"),h=lines[0].split(" ").map(Number);
  ck(h[0]===full.gates&&h[1]===full.gates+512&&lines[1]==="2 256 256"&&lines[2]==="1 256"&&lines[3]===""&&lines.length===full.gates+4,"full netlist header");
  const rows=lines.slice(4).map((s,i)=>{const f=s.split(" "),[a,b,w]=f.slice(2,5).map(Number);ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&w===512+i&&a>=0&&b>=0&&a<w&&b<w&&["XOR","AND"].includes(f[5]),"full netlist topology");return [a,b,w,f[5]==="AND"];});
  ck(rows.filter(r=>r[3]).length===1443,"full netlist AND count");return rows;
 }
 const fullRows=parseFull(fullRaw);assertions=0;
 function audit(raw,mode){
  const p=JSON.parse(raw);ck(p.schema==="pqgc01b-prefix-batch-macro/v29"&&p.mode===mode&&p.inputs===n&&p.virtual_wires<=1000000&&p.ops.length<=60000&&p.outputs.length===qCount*256,"program header");
  let next=base,andCount=0,xorCount=0,linCount=0,fullCount=0,linearOutputs=0;
  const v=new Uint32Array(p.virtual_wires);v[1]=ones;v.set(packInputs,2);
  function readField(ins,at,l){let out=0n;for(let b=0;b<128;b++)if(v[ins[at+b]]>>l&1)out|=1n<<BigInt(b);return out;}
  for(const o of p.ops){
   ck(o.out===next&&Number.isSafeInteger(o.len)&&o.len>0&&next+o.len<=v.length&&o.inputs.every(x=>Number.isSafeInteger(x)&&x>=0&&x<next),"parsed topology");
   if(o.kind==="L"){
    ck(o.inputs.length>0&&o.inputs.length<=2048&&o.rows.length===o.len&&o.width===Math.min(8,o.inputs.length)&&o.rows.every(x=>/^[0-9a-f]+$/.test(x)),"linear shape");
    const masks=o.rows.map(x=>BigInt("0x"+x));ck(masks.every(x=>x>>BigInt(o.inputs.length)===0n),"linear input mask");
    const pl=compileLinear(masks,o.inputs.length,o.width,true),w=o.inputs.map(i=>v[i]);
    for(const [a,b] of pl.gate_pairs)w.push(w[a]^w[b]);for(let j=0;j<o.len;j++)v[next+j]=pl.outputs[j]<0?0:w[pl.outputs[j]];
    xorCount+=pl.xor_gates;linCount++;linearOutputs+=o.len;
   }else if(o.kind==="F"){
    ck(o.inputs.length===512&&o.len===256,"full product shape");
    for(let l=0;l<ncases;l++){const z=ext([readField(o.inputs,0,l),readField(o.inputs,128,l)],[readField(o.inputs,256,l),readField(o.inputs,384,l)]);for(let c=0;c<2;c++)for(let b=0;b<128;b++)v[next+c*128+b]|=Number(z[c]>>BigInt(b)&1n)<<l;}
    if(fullRows){const w=new Uint32Array(512+fullRows.length);w.set(o.inputs.map(i=>v[i]));for(const [a,b,k,t] of fullRows)w[k]=t?w[a]&w[b]:w[a]^w[b];for(let k=0;k<256;k++)if(w[w.length-256+k]!==v[next+k])throw Error("expanded F256 parity");}
    andCount+=1443;xorCount+=77026;fullCount++;
   }else{
    ck((o.kind==="X"||o.kind==="A")&&o.inputs.length===2&&o.len===1,"binary op shape");
    const [a,b]=o.inputs;if(o.kind==="A"){v[next]=v[a]&v[b];andCount++;}else{v[next]=v[a]^v[b];xorCount++;}
   }
   next+=o.len;
  }
  ck(next===p.virtual_wires&&p.outputs.every(x=>Number.isSafeInteger(x)&&x>=0&&x<next),"parsed output");
  for(let l=0;l<ncases;l++)for(let j=0;j<qCount;j++)for(let c=0;c<2;c++)for(let b=0;b<128;b++)ck((v[p.outputs[256*j+128*c+b]]>>l&1)===Number(fixtures[l].expected[j][c]>>BigInt(b)&1n),"composed block reference");
  return {mode,inputs:n,outputs:p.outputs.length,virtual_wires:p.virtual_wires,macro_ops:p.ops.length,full_products:fullCount,linear_maps:linCount,linear_outputs_checked:linearOutputs,and_gates:andCount,xor_gates:xorCount,expanded_gates:andCount+xorCount,ciphertext_bytes_16:16*andCount,parsed_cases:ncases,output_bit_assertions:ncases*p.outputs.length,serialized_program_bytes:raw.length};
 }
 const out=[];
 for(const mode of ["baseline","shared","anf"]){const raw=JSON.stringify(build(mode))+"\n",r=audit(raw,mode);out.push(r);if(emit)emit(mode,raw);}
 ck(out[0].and_gates===qCount*5865&&out[1].and_gates===11*1443+qCount*1792&&out[2].and_gates===11*1443+qCount*1796,"registered AND budget");
 return {schema:"pqgc01b-concrete-prefix-batch/v29",profile:"slim",level:0,stratum_depth:6,first_stratum:0,slots:qCount,prefix_interval:[2,6],rows:out,fixture_setup_assertions:preChecks,parsed_macro_assertions:assertions,and_savings:out[0].and_gates-out[1].and_gates,table_savings_bytes_16:16*(out[0].and_gates-out[1].and_gates),anf_and_savings:out[0].and_gates-out[2].and_gates,anf_table_savings_bytes_16:16*(out[0].and_gates-out[2].and_gates),scope:"Eight actual-schedule slots, baseline versus shared table and direct Boolean ANF; parsed macro circuit executes exact XOR/AND networks and certified full F256 products. Hosted replay additionally evaluates the full emitted F256 netlist at every product site; no actual garbling measurement."};
}
const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8"));const shapes=read("./cap_endpoints_v25_receipt.json").rows;const d=process.argv[2];if(d)mkdirSync(d,{recursive:true});const raw=process.argv[3]?readFileSync(process.argv[3],"utf8"):null;
console.log(JSON.stringify(concretePrefixBatch(restrictedProbe(mixed675().terms,shapes),read("./prefix_batch_v29_receipt.json"),read("./mixed1443_bristol_receipt.json"),compileLinear,raw,d?(n,s)=>writeFileSync(d+"/prefix-"+n+".json",s):null),null,2));
