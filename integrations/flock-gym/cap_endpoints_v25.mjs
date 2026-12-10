import {writeFileSync,mkdirSync} from "node:fs";
function capEndpointProbe(emit){
 const specs=[{profile:"slim",level:0,d:11,q:119,leaf_bytes:736},{profile:"slim",level:1,d:10,q:60,leaf_bytes:256},{profile:"slim",level:2,d:9,q:41,leaf_bytes:256},{profile:"fast",level:0,d:10,q:244,leaf_bytes:736},{profile:"fast",level:1,d:8,q:119,leaf_bytes:256},{profile:"fast",level:2,d:7,q:60,leaf_bytes:256}];
 function schedule(q,d){
  if(!Number.isInteger(q)||q<1||q>2**d||d>20)throw Error("registered schedule bound");
  const C=Math.floor(Math.log2(q)),depths=[],slots=[];
  for(let c=C;c>=0;c--)if((q>>c)&1){depths.push(c);for(let j=0;j<2**c;j++)slots.push({c,stratum:j});}
  if(slots.length!==q)throw Error("schedule count");return {C,depths,slots};
 }
 function build(s,shared){
  const {C,depths,slots}=schedule(s.q,s.d),capCount=2**C,p=s.d-C,ni=256*capCount+384*s.q,base=ni+2,g=[],memo=new Map();
  const gate=(a,b,op)=>{let w=base+g.length;if(a<0||b<0||a>=w||b>=w||g.length>=2000000)throw Error("topology");g.push([a,b,w,op]);return w};
  const xor=(a,b)=>gate(a,b,"XOR"),and=(a,b)=>gate(a,b,"AND"),or=(a,b)=>xor(xor(a,b),and(a,b));
  function reduce(x,op){if(!x.length)throw Error("empty");while(x.length>1){let y=[];for(let i=0;i<x.length;i+=2)y.push(i+1<x.length?op(x[i],x[i+1]):x[i]);x=y;}return x[0];}
  const cap=Array.from({length:capCount},(_,i)=>Array.from({length:256},(_,b)=>2+i*256+b));
  let muxAnds=0,muxXors=0,reused=0;
  function select(range,bit,first){
    const next=[];
    for(let j=0;j<range.length;j+=2){
      const a=range[j],b=range[j+1],v=[];
      for(let k=0;k<256;k++){
        let diff,key=first&&shared?`${a[k]}/${b[k]}`:null;
        if(key!==null&&memo.has(key)){diff=memo.get(key);reused++;}
        else{diff=xor(a[k],b[k]);muxXors++;if(key!==null)memo.set(key,diff);}
        v.push(xor(a[k],and(diff,bit)));muxAnds++;muxXors++;
      }next.push(v);
    }return next;
  }
  const accepts=[],wiring=[];
  for(let i=0;i<slots.length;i++){
    const {c,stratum}=slots[i],wbase=2+256*capCount+384*i,ep=wbase+128,lo=s.d-c,extra=C-c,start=stratum*2**extra;
    // Full F128 sampled words and 256-bit path endpoints are shared inputs.
    // Only the cap-selection bits are consumed here. Low path bits must
    // drive the sibling ordering in the enclosing hash module.
    const qwire=Array.from({length:s.d},(_,j)=>j<lo?wbase+j:(stratum>>(j-lo))&1);
    let choices=cap.slice(start,start+2**extra);
    for(let j=0;j<extra;j++)choices=select(choices,qwire[p+j],j===0);
    if(choices.length!==1)throw Error("selector arity");
    const eq=xor(reduce(choices[0].map((w,j)=>xor(w,ep+j)),or),1);
    accepts.push(eq);wiring.push({slot:i,stratum_depth:c,stratum,query_wires_lsb:qwire,path_wires_lsb:qwire.slice(0,p),cap_wires_lsb:qwire.slice(p),endpoint_wires_start:ep});
  }
  const accept=reduce(accepts,and),ands=g.reduce((n,r)=>n+Number(r[3]==="AND"),0),wanted=256*depths.reduce((v,c)=>v+capCount-2**c,0);
  if(muxAnds!==wanted||ands!==wanted+255*s.q+s.q-1)throw Error("cost mismatch");
  const raw=`PQGCCP1 ${s.d} ${C} ${s.q} ${ni} 1 ${g.length} ${ands}\n`+g.map(r=>r.join(" ")).join("\n")+"\n"+accept+"\n";
  const report={...s,cap_depth:C,summand_depths:depths,path_depth:p,cap_nodes:capCount,path_siblings:p*s.q,static_cap_slots:capCount,dynamic_cap_slots:s.q-capCount,input_bits:ni,output_bits:1,gates:g.length,and_gates:ands,xor_gates:g.length-ands,cap_select_ands:muxAnds,cap_select_xors:muxXors,shared_cap_diff_xors:memo.size,reused_cap_diff_xors:reused,endpoint_eq_ands:255*s.q,accept_reduce_ands:s.q-1,full_cap_mux_reference_ands:256*s.q*(capCount-1),path_order_ands:256*s.q*p,ciphertext_bytes_16:16*ands};
  return {raw,report,wiring};
 }
 function parse(raw,s){
  const ls=raw.trimEnd().split("\n"),h=ls[0].split(" "),[d,C,q,ni,no,ng,nf]=h.slice(1).map(Number);
  if(h.length!==8||h[0]!=="PQGCCP1"||d!==s.d||q!==s.q||C!==Math.floor(Math.log2(q))||ni!==256*2**C+384*q||no!==1||ng<1||ng>2000000||nf<0||nf>ng||ls.length!==ng+2)throw Error("header");
  const a=new Uint32Array(ng),b=new Uint32Array(ng),t=new Uint8Array(ng);let count=0;
  for(let i=0;i<ng;i++){const f=ls[i+1].split(" "),x=Number(f[0]),y=Number(f[1]),z=Number(f[2]);if(f.length!==4||![x,y,z].every(Number.isInteger)||x<0||y<0||x>=z||y>=z||z!==ni+2+i||!["AND","XOR"].includes(f[3]))throw Error("gate");a[i]=x;b[i]=y;t[i]=Number(f[3]==="AND");count+=t[i];}
  const out=Number(ls.at(-1));if(count!==nf||!Number.isInteger(out)||out<0||out>=ni+2+ng)throw Error("output");return {ni,a,b,t,out};
 }
 const bits=b=>b.flatMap(x=>Array.from({length:8},(_,j)=>(x>>j)&1));
 function evaluate(p,input){const v=new Uint8Array(p.ni+2+p.a.length);v[1]=1;v.set(bits(input),2);for(let i=0;i<p.a.length;i++)v[p.ni+2+i]=p.t[i]?v[p.a[i]]&v[p.b[i]]:v[p.a[i]]^v[p.b[i]];return v[p.out];}
 let seed=0xc0de025b;const rnd=()=>{seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return seed>>>0;};
 const hex=b=>b.map(x=>x.toString(16).padStart(2,"0")).join("");
 const rows=[];
 for(const s of specs){
  const {C,slots}=schedule(s.q,s.d),capCount=2**C,p=s.d-C,compiled=build(s,true),baseline=build(s,false);
  const a=parse(compiled.raw,s),b=parse(baseline.raw,s),fixtures=[];
  if(compiled.report.and_gates!==baseline.report.and_gates||compiled.report.xor_gates!==baseline.report.xor_gates-compiled.report.reused_cap_diff_xors)throw Error("shared diff cost");
  const capBytes=32*capCount,firstDynamic=slots.findIndex(v=>v.c<C);
  function index(data,i){const {c,stratum}=slots[i],off=capBytes+48*i,w=data[off]|data[off+1]<<8|data[off+2]<<16;return (stratum<<(s.d-c))|(w&((1<<(s.d-c))-1));}
  function ref(data){for(let i=0;i<s.q;i++){const j=index(data,i)>>p,off=capBytes+48*i+16;for(let k=0;k<32;k++)if(data[off+k]!==data[32*j+k])return 0;}return 1;}
  function check(name,x,expect){const y=ref(x);if(y!==expect||evaluate(a,x)!==y||evaluate(b,x)!==y)throw Error("endpoint parity "+s.profile+"/"+s.level+"/"+name);fixtures.push({name,accept:y,input_hex:hex(x)});}
  for(let caseId=0;caseId<4;caseId++){
   const input=Array.from({length:a.ni/8},()=>caseId===0?0:caseId===1?255:rnd()&255);
   // For the first three cases make distinct cap values even on otherwise
   // constant data. The fourth case intentionally has repeated cap values.
   for(let i=0;i<capCount;i++){if(caseId===3)input.fill(0x5a,32*i,32*i+32);else input[32*i]=i;}
   for(let i=0;i<s.q;i++){const j=index(input,i)>>p;input.splice(capBytes+48*i+16,32,...input.slice(32*j,32*j+32));}
   check("honest",input,1);
   let x=input.slice();x[capBytes+16+caseId]^=1;check("endpoint",x,0);
   x=input.slice();x[32*caseId+caseId]^=1;check("cap",x,0);
   x=input.slice();x[capBytes+48*firstDynamic+Math.floor(p/8)]^=1<<(p%8);check("dynamic_cap_bit",x,caseId===3?1:0);
   x=input.slice();x[capBytes]^=1;check("path_bit_only",x,1);
   x=input.slice();x[capBytes+15]^=128;check("unused_word_bit",x,1);
  }
  const r={...compiled.report,baseline_distinct_diff_xors:baseline.report.cap_select_xors,baseline_xor_gates:baseline.report.xor_gates,parsed_cases:fixtures.length,parsed_evaluations:fixtures.length*2,accepted:fixtures.filter(x=>x.accept).length,rejected:fixtures.filter(x=>!x.accept).length,netlist_bytes:compiled.raw.length};
  rows.push(r);
  if(emit&&s.profile==="slim"&&s.level===0)emit("slim-l0",compiled.raw,JSON.stringify({schema:"pqgc01b-cap-endpoints-fixtures/v25",profile:s.profile,level:s.level,cases:fixtures},null,2)+"\n",JSON.stringify({schema:"pqgc01b-cap-query-wiring/v25",...s,cap_depth:C,slots:compiled.wiring},null,2)+"\n");
 }
 const totals={};for(const profile of ["slim","fast"]){const rr=rows.filter(x=>x.profile===profile),q=rr.reduce((s,x)=>s+x.q,0);const sum=k=>rr.reduce((s,x)=>s+x[k],0);const extra= sum("and_gates")+sum("path_order_ands")+rr.length-1;totals[profile]={queries:q,path_siblings:sum("path_siblings"),cap_select_ands:sum("cap_select_ands"),generic_cap_select_ands:sum("full_cap_mux_reference_ands"),endpoint_eq_ands:sum("endpoint_eq_ands"),accept_reduce_ands:q-1,path_order_ands:sum("path_order_ands"),explicit_cap_path_overhead_ands:extra,explicit_cap_path_overhead_bytes_16:16*extra,reused_cap_diff_xors:sum("reused_cap_diff_xors")};}
 return {schema:"pqgc01b-cap-endpoints/v25",rows,totals,scope:"Actual pinned m22 Fast/Slim schedule shapes; exact endpoint selection/equality circuits with shared cap differences. Hash endpoints and F128 query words require enclosing wire binding. No path hashing, transcript or complete verifier in these modules."};
}
const d=process.argv[2];if(d)mkdirSync(d,{recursive:true});const r=capEndpointProbe(d?(name,net,fixtures,wiring)=>{writeFileSync(d+"/"+name+".pqgccp",net);writeFileSync(d+"/"+name+"-fixtures.json",fixtures);writeFileSync(d+"/"+name+"-wiring.json",wiring);}:null);console.log(JSON.stringify(r,null,2));
