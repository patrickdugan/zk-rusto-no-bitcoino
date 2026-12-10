import {writeFileSync,mkdirSync,readFileSync} from "node:fs";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
function topShareProbe(lib,shapes,emit){
 const parentShape=lib.shape(true,64,64,4),parent=lib.compile(parentShape),parsedParent=lib.parse(parent.text);
 if(parent.ands!==10177||parsedParent.ni!==512||parsedParent.no!==256)throw Error("parent template");
 const bytes=words=>words.flatMap(x=>[x&255,x>>>8&255,x>>>16&255,x>>>24]);
 const bits=b=>b.flatMap(x=>Array.from({length:8},(_,j)=>x>>j&1));
 const hex=x=>x.map(b=>b.toString(16).padStart(2,"0")).join("");
 const refHash=pair=>bytes(lib.reference(parentShape,pair));
 function make(s,share){
  const {d,q,cap_depth:C,cap_nodes:K,path_depth:p,summand_depths:depths}=s;
  const slots=depths.flatMap(c=>Array.from({length:2**c},(_,stratum)=>({c,stratum})));
  if(slots.length!==q||K!==2**C||p!==d-C||p<=0||slots.slice(0,K).some((v,i)=>v.c!==C||v.stratum!==i))throw Error("schedule");
  const ni=256*K+640*q,base=ni+2,ops=[],memo=new Map();let next=base,andCount=0,xorCount=0,hashCount=0;
  const cap=Array.from({length:K},(_,i)=>Array.from({length:256},(_,b)=>2+256*i+b));
  const start=i=>2+256*K+640*i;
  const pairs=Array.from({length:q},(_,i)=>Array.from({length:512},(_,j)=>start(i)+128+j));
  function gate(a,b,t){const w=next++;if(a<0||b<0||a>=w||b>=w)throw Error("topology");ops.push([t,a,b,w]);if(t==="A")andCount++;else xorCount++;return w;}
  const xor=(a,b)=>gate(a,b,"X"),and=(a,b)=>gate(a,b,"A"),or=(a,b)=>xor(xor(a,b),and(a,b));
  function reduce(a,f){if(!a.length)throw Error("empty reduction");while(a.length>1){const b=[];for(let i=0;i<a.length;i+=2)b.push(i+1<a.length?f(a[i],a[i+1]):a[i]);a=b;}return a[0];}
  function hash(i){const at=start(i)+128,w=next;next+=256;if(at+512>w)throw Error("parent arity");ops.push(["P",at,w]);hashCount++;return Array.from({length:256},(_,j)=>w+j);}
  function select(table,slot,i){
   const extra=C-slot.c,from=slot.stratum*2**extra;let cur=table.slice(from,from+2**extra);
   for(let k=0;k<extra;k++){
    const b=start(i)+p+k,n=[];
    for(let j=0;j<cur.length;j+=2){
     const a=cur[j],z=cur[j+1];n.push(a.map((x,l)=>{let diff;const key=k===0?`${x}/${z[l]}`:null;if(key!==null&&memo.has(key))diff=memo.get(key);else{diff=xor(x,z[l]);if(key!==null)memo.set(key,diff);}return xor(x,and(diff,b));}));
    }cur=n;
   }if(cur.length!==1)throw Error("mux");return cur[0];
  }
  function eq(a,b){if(a.length!==b.length)throw Error("equality width");return xor(reduce(a.map((x,i)=>xor(x,b[i])),or),1);}
  const ok=[];
  for(let i=0;i<q;i++){
   if(!share||i<K)ok.push(eq(hash(i),select(cap,slots[i],i)));
   else ok.push(eq(pairs[i],select(pairs.slice(0,K),slots[i],i)));
  }
  const out=reduce(ok,and),ands=andCount+hashCount*parent.ands,xors=xorCount+hashCount*parent.xors;
  const expected=(share?K:q)*parent.ands+(share?2:1)*s.cap_select_ands+(share?K*255+(q-K)*511:q*255)+q-1;
  if(ands!==expected||hashCount!==(share?K:q))throw Error("gate ledger");
  const raw=`PQGCTS1 ${d} ${C} ${q} ${share?1:0} ${ni} ${ops.length} ${next} ${ands} ${xors}\n`+ops.map(x=>x.join(" ")).join("\n")+"\n"+out+"\n";
  return {raw,stats:{hashes:hashCount,outer_ands:andCount,outer_xors:xorCount,and_gates:ands,xor_gates:xors,total_gates:ands+xors,macro_ops:ops.length,input_bits:ni,output_bits:1,virtual_wires:next,netlist_bytes:raw.length}};
 }
 function parse(raw,s,share){
  const l=raw.trimEnd().split("\n"),h=l[0].split(" "),[d,C,q,mode,ni,nops,nw,na,nx]=h.slice(1).map(Number);
  if(h.length!==10||h[0]!=="PQGCTS1"||![d,C,q,mode,ni,nops,nw,na,nx].every(Number.isSafeInteger)||d!==s.d||C!==s.cap_depth||q!==s.q||mode!==+share||ni!==256*s.cap_nodes+640*q||nops<1||nops>2000000||nw>3000000||l.length!==nops+2)throw Error("header");
  let w=ni+2,pc=0,ac=0,xc=0;const op=new Uint8Array(nops),a=new Uint32Array(nops),b=new Uint32Array(nops),o=new Uint32Array(nops);
  for(let i=0;i<nops;i++){
   const f=l[i+1].split(" ");
   if(f[0]==="P"){
    const at=Number(f[1]),out=Number(f[2]);if(f.length!==3||!Number.isSafeInteger(at)||at<2||at+512>w||out!==w)throw Error("parent macro");op[i]=2;a[i]=at;o[i]=out;w+=256;pc++;
   }else{
    const x=Number(f[1]),y=Number(f[2]),z=Number(f[3]);if(f.length!==4||![x,y,z].every(Number.isSafeInteger)||x<0||y<0||x>=w||y>=w||z!==w||!["A","X"].includes(f[0]))throw Error("gate");op[i]=+(f[0]==="A");a[i]=x;b[i]=y;o[i]=z;w++;if(op[i])ac++;else xc++;
   }
  }
  const out=Number(l.at(-1));if(w!==nw||ac+pc*parent.ands!==na||xc+pc*parent.xors!==nx||pc!==(share?s.cap_nodes:q)||!Number.isSafeInteger(out)||out<2||out>=w)throw Error("parsed ledger");
  return {ni,nw,op,a,b,o,out};
 }
 // Cache only in this test oracle across identical 64-byte values; the
 // emitted fixed circuit contains and charges every parent macro.
 const checkedHashes=new Map();let actualParentEvaluations=0;
 function checkHash(pair){
  const k=hex(pair);let h=checkedHashes.get(k);
  if(!h){h=bytes(lib.evaluate(parsedParent,pair));const expected=refHash(pair);if(h.some((x,i)=>x!==expected[i]))throw Error("parsed parent parity");checkedHashes.set(k,h);actualParentEvaluations++;}
  return h;
 }
 function evalPlan(p,input){
  const v=new Uint8Array(p.nw);v[1]=1;v.set(bits(input),2);
  for(let i=0;i<p.op.length;i++){
   const t=p.op[i],a=p.a[i],o=p.o[i];
   if(t===2){const pair=Array.from({length:64},(_,j)=>{let x=0;for(let k=0;k<8;k++)x|=v[a+j*8+k]<<k;return x;});v.set(bits(checkHash(pair)),o);}
   else v[o]=t?v[a]&v[p.b[i]]:v[a]^v[p.b[i]];
  }return v[p.out];
 }
 let st=0xc0de026b;const rand=()=>{st^=st<<13;st^=st>>>17;st^=st<<5;return st>>>0;};
 const rows=[];
 for(const s of shapes){
  const K=s.cap_nodes,p=s.path_depth,C=s.cap_depth,q=s.q,capBytes=32*K;
  const slots=s.summand_depths.flatMap(c=>Array.from({length:2**c},(_,j)=>({c,j})));
  const baseline=make(s,false),shared=make(s,true),a=parse(baseline.raw,s,false),b=parse(shared.raw,s,true);
  function ix(data,i){const off=capBytes+80*i,{c,j}=slots[i],w=data[off]|data[off+1]<<8|data[off+2]<<16;return ((j<<(s.d-c))|(w&((1<<(s.d-c))-1)))>>p;}
  function pair(data,i){return data.slice(capBytes+80*i+16,capBytes+80*i+80);}
  function same(x,y){return x.length===y.length&&x.every((v,i)=>v===y[i]);}
  function ref(data,mode){for(let i=0;i<q;i++){const x=ix(data,i),v=pair(data,i);if(mode&&i>=K){if(!same(v,pair(data,x)))return 0;}else if(!same(refHash(v),data.slice(32*x,32*x+32)))return 0;}return 1;}
  const fixtures=[];
  function check(name,x,expected){const ra=ref(x,false),rb=ref(x,true);if(ra!==expected||rb!==expected||evalPlan(a,x)!==ra||evalPlan(b,x)!==rb)throw Error("shared top parity "+s.profile+"/"+s.level+"/"+name);fixtures.push({name,accept:expected,input_hex:hex(x)});}
  for(let c=0;c<2;c++){
   const pairs=Array.from({length:K},(_,i)=>Array.from({length:64},(_,j)=>c===1?0x5a:j===0?i:rand()&255));
   const input=Array.from({length:a.ni/8},()=>rand()&255);
   for(let j=0;j<K;j++)input.splice(32*j,32,...refHash(pairs[j]));
   for(let i=0;i<q;i++)input.splice(capBytes+80*i+16,64,...pairs[ix(input,i)]);
   check("honest",input,1);
   let x=input.slice();x[capBytes+16]^=1;check("representative_pair",x,0);
   x=input.slice();x[capBytes+80*K+16]^=1;check("secondary_pair",x,0);
   x=input.slice();x[0]^=1;check("cap",x,0);
   x=input.slice();x[capBytes+80*K+(p>>3)]^=1<<(p%8);check("dynamic_cap_bit",x,c===1?1:0);
   x=input.slice();x[capBytes]^=1;check("path_bit_only",x,1);
  }
  const saved=baseline.stats.and_gates-shared.stats.and_gates;
  rows.push({profile:s.profile,level:s.level,d:s.d,q,K,baseline:baseline.stats,shared:shared.stats,hashes_saved:q-K,and_savings:saved,ciphertext_savings_bytes_16:16*saved,parsed_cases:fixtures.length,parsed_evaluations:2*fixtures.length,accepted:fixtures.filter(v=>v.accept).length,rejected:fixtures.filter(v=>!v.accept).length});
  if(emit&&s.profile==="slim"&&s.level===0)emit(baseline.raw,shared.raw,parent.text,JSON.stringify({schema:"pqgc01b-top-share-fixtures/v26",profile:s.profile,level:s.level,cases:fixtures},null,2)+"\n");
 }
 // A deliberately colliding abstract hash illustrates the exact logical
 // distinction: equality of digests alone does not imply equal preimages.
 const toy=(a,b)=>a^b,canonical=[1,2],different=[0,3];
 if(toy(...canonical)!==toy(...different)||canonical.every((x,i)=>x===different[i]))throw Error("toy logic control");
 const totals={};for(const profile of ["slim","fast"]){const a=rows.filter(x=>x.profile===profile);totals[profile]={hashes_saved:a.reduce((n,x)=>n+x.hashes_saved,0),and_savings:a.reduce((n,x)=>n+x.and_savings,0),ciphertext_savings_bytes_16:a.reduce((n,x)=>n+x.ciphertext_savings_bytes_16,0)};}
 return {schema:"pqgc01b-top-sharing/v26",parent_template:{ands:parent.ands,xors:parent.xors},rows,totals,distinct_parsed_parent_evaluations:actualParentEvaluations,toy_collision_logic_control:true,scope:"Fixed top-stage sharing candidate, conditional on exact ordered-child consistency. Shared acceptance implies independent acceptance; converse can fail only with distinct parent preimages of the same cap digest. No dynamic skips, no complete verifier."};
}
const shapes=JSON.parse(readFileSync(new URL("./cap_endpoints_v25_receipt.json",import.meta.url),"utf8")).rows;
const d=process.argv[2];if(d)mkdirSync(d,{recursive:true});const emit=d?(a,b,p,f)=>{writeFileSync(d+"/baseline.pqgcts",a);writeFileSync(d+"/shared.pqgcts",b);writeFileSync(d+"/parent.pqgcsh",p);writeFileSync(d+"/fixtures.json",f);}:null;
console.log(JSON.stringify(topShareProbe(hashShapeLibrary(),shapes,emit),null,2));
