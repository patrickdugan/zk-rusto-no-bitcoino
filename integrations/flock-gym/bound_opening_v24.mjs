import {writeFileSync,mkdirSync} from "node:fs";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
function boundOpening(lib,leafBytes,emit){
 if(![256,736].includes(leafBytes))throw Error("registered leaf");
 const depth=4,domain=Array.from({length:48},(_,i)=>(19+73*i)&255),ni=(32+32+8+leafBytes+128)*8,base=ni+2,limit=1500000;
 const g=[],dep=Array(base).fill(0),stats=[];
 const wire=(off,n)=>Array.from({length:n},(_,i)=>2+8*off+i);
 const bits=b=>b.flatMap(x=>Array.from({length:8},(_,i)=>x>>i&1));
 const bytes=w=>w.flatMap(x=>[x&255,x>>>8&255,x>>>16&255,x>>>24]);
 const header=(op,len)=>[op,0,0,0,0,0,0,0,...Array.from({length:8},(_,i)=>Number((BigInt(len)>>BigInt(8*i))&255n))];
 const gate=(a,b,op)=>{const w=base+g.length;if(a<0||b<0||a>=w||b>=w||g.length>=limit)throw Error("topology");g.push([a,b,w,op]);dep.push(1+Math.max(dep[a],dep[b]));return w};
 const xor=(a,b)=>gate(a,b,"XOR"),and=(a,b)=>gate(a,b,"AND"),or=(a,b)=>xor(xor(a,b),and(a,b));
 function reduceOr(x){while(x.length>1){const y=[];for(let i=0;i<x.length;i+=2)y.push(i+1<x.length?or(x[i],x[i+1]):x[i]);x=y;}return x[0];}
 const templates=new Map();
 function hash(s,input){
  const k=JSON.stringify(s);let t=templates.get(k);if(!t){const p=lib.compile(s);t={p,q:lib.parse(p.text)};templates.set(k,t);}
  const {p,q}=t;if(q.ni!==input.length)throw Error("arity");const w=[0,1,...input];
  for(const [a,b,c,v] of q.gates){if(c!==w.length)throw Error("template index");w.push(gate(w[a],w[b],v?"AND":"XOR"));}
  stats.push({shape:s,ands:p.ands,xors:p.xors});return q.out.map(i=>w[i]);
 }
 const cv=wire(0,256),root=wire(32,256),nonce=wire(64,64),leaf=wire(72,8*leafBytes);
 const fusedShape=lib.chainShape("f10c504000000002",64,128);
 const fused=hash(fusedShape,cv.concat(bits(header(5,32)),root,nonce));
 // Native has_leading_zero_bits: MSB-first within serialized byte 16.
 const powOk=xor(or(fused[16*8+7],fused[16*8+6]),1);
 // n=4: consume word 0 and words 2,3, then one ordinary continuation
 // from high half. The low half of the continuation is the new CV.
 const next=hash(lib.shape(false,0,0,128,0n,"full"),fused.slice(256));
 const q=next.slice(0,3).concat([1]); // synthetic d=4,c=1,stratum=1
 let h=[];
 for(let off=0;off<leafBytes;off+=64){
  const n=Math.min(64,leafBytes-off),first=off===0,last=off+n===leafBytes;
  const s=lib.shape(first,n,n,(first?1:0)|(last?2:0));
  h=hash(s,h.concat(leaf.slice(8*off,8*(off+n))));
 }
 for(let i=0;i<depth;i++){
  const sib=wire(72+leafBytes+32*i,256),left=[],right=[];
  for(let j=0;j<256;j++){const t=and(xor(h[j],sib[j]),q[i]);left.push(xor(h[j],t));right.push(xor(sib[j],t));}
  h=hash(lib.shape(true,64,64,4),left.concat(right));
 }
 const rootOk=xor(reduceOr(h.map((x,i)=>xor(x,root[i]))),1),accept=and(powOk,rootOk);
 // Output: acceptance, first 3 challenge words, final CV. Its low 128 bits
 // are challenge word 4, so the same wire values are returned once.
 const outputs=[accept,...fused.slice(0,128),...fused.slice(256),...next.slice(0,256)];
 const ands=g.reduce((n,x)=>n+Number(x[3]==="AND"),0),hashAnds=stats.reduce((n,x)=>n+x.ands,0);
 if(outputs.length!==641||ands!==hashAnds+1024+255+2)throw Error("ledger");
 const raw=`PQGCTB1 ${leafBytes} 4 ${ni} ${outputs.length} ${g.length} ${ands}\n`+g.map(x=>x.join(" ")).join("\n")+"\n"+outputs.join(" ")+"\n";
 // Independent bounded parser. Do not evaluate the builder's gate objects.
 const lines=raw.trimEnd().split("\n"),head=lines[0].split(" ");
 if(head[0]!=="PQGCTB1"||head.length!==7||head.slice(1).map(Number).join(",")!==[leafBytes,4,ni,641,g.length,ands].join(",")||lines.length!==g.length+2)throw Error("header");
 const a=new Uint32Array(g.length),b=new Uint32Array(g.length),ty=new Uint8Array(g.length);let nf=0;
 for(let i=0;i<g.length;i++){const p=lines[i+1].split(" "),x=Number(p[0]),y=Number(p[1]),z=Number(p[2]);if(p.length!==4||![x,y,z].every(Number.isInteger)||x<0||y<0||x>=z||y>=z||z!==base+i||!["AND","XOR"].includes(p[3]))throw Error("parser");a[i]=x;b[i]=y;ty[i]=Number(p[3]==="AND");nf+=ty[i];}
 const out=lines.at(-1).split(" ").map(Number);if(nf!==ands||out.length!==641||out.some(x=>!Number.isInteger(x)||x<0||x>=base+g.length))throw Error("output");
 function evalNet(input){if(input.length*8!==ni)throw Error("input");const v=new Uint8Array(base+g.length);v[1]=1;v.set(bits(input),2);for(let i=0;i<a.length;i++)v[base+i]=ty[i]?v[a[i]]&v[b[i]]:v[a[i]]^v[b[i]];return out.map(x=>v[x]);}
 // Independent wrapping-u32 reference. All payloads and nonce are synthetic.
 function hashLeaf(data){let v=[];for(let off=0;off<data.length;off+=64){const n=Math.min(64,data.length-off),first=off===0,last=off+n===data.length;v=bytes(lib.reference(lib.shape(first,n,n,(first?1:0)|(last?2:0)),v.concat(data.slice(off,off+n))));}return v;}
 const parent=(l,r)=>bytes(lib.reference(lib.shape(true,64,64,4),l.concat(r)));
 const initial=bytes(lib.reference(lib.shape(true,64,64,64),header(1,48).concat(domain)));
 function transcript(c,r,n){
  const z=bytes(lib.reference(fusedShape,c.concat(header(5,32),r,n))),w=bytes(lib.reference(lib.shape(false,0,0,128,0n,"full"),z.slice(32)));
  return {ok:(z[16]&192)===0,index:8|(w[0]&7),data:z.slice(0,16).concat(z.slice(32),w.slice(0,32))};
 }
 function reference(input){const c=input.slice(0,32),r=input.slice(32,64),n=input.slice(64,72),data=input.slice(72,72+leafBytes),sibs=Array.from({length:4},(_,i)=>input.slice(72+leafBytes+32*i,72+leafBytes+32*(i+1)));const t=transcript(c,r,n);let v=hashLeaf(data);for(let i=0;i<4;i++)v=t.index>>i&1?parent(sibs[i],v):parent(v,sibs[i]);const member=v.every((x,i)=>x===r[i]);return {out:[Number(t.ok&&member),...bits(t.data)],pow:t.ok,member,index:t.index};}
 const nonceBytes=n=>Array.from({length:8},(_,i)=>Number((BigInt(n)>>BigInt(8*i))&255n));
 const hex=x=>x.map(b=>b.toString(16).padStart(2,"0")).join("");
 const pack=x=>Array.from({length:Math.ceil(x.length/8)},(_,i)=>x.slice(i*8,i*8+8).reduce((v,b,k)=>v|(b<<k),0));
 let seed=0xc0de024b;const rnd=()=>{seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;return seed>>>0};
 const cases=[];
 function check(name,input,accept,extra={}){const r=reference(input),v=evalNet(input);if(r.out[0]!==accept||v.some((x,i)=>x!==r.out[i]))throw Error("bound fragment "+name);if(extra.pow!==undefined&&r.pow!==extra.pow)throw Error("pow isolation");if(extra.member!==undefined&&r.member!==extra.member)throw Error("membership isolation");cases.push({name,accept,proof_pow_ok:r.pow,membership_ok:r.member,query:r.index,input_hex:hex(input),output_hex:hex(pack(r.out))});}
 for(let t=0;t<4;t++){
  const leaves=Array.from({length:16},(_,j)=>Array.from({length:leafBytes},(_,i)=>t===0?(i+j)&255:t===1?(255-i+j)&255:rnd()&255));
  const levels=[leaves.map(hashLeaf)];while(levels.at(-1).length>1){const l=levels.at(-1),p=[];for(let i=0;i<l.length;i+=2)p.push(parent(l[i],l[i+1]));levels.push(p);}
  const r=levels[4][0],path=i=>{const s=[];for(let j=0;j<4;j++){s.push(...levels[j][i^1]);i>>=1;}return s;};
  const choose=(pred)=>{for(let i=0;i<256;i++){const n=nonceBytes(i),q=transcript(initial,r,n);if(pred(q))return {n,q};}throw Error("synthetic fixture search bound");};
  const good=choose(q=>q.ok),bad=choose(q=>!q.ok),other=choose(q=>q.ok&&q.index!==good.q.index);
  const input=(n,i)=>initial.concat(r,n,leaves[i],path(i));
  const honest=input(good.n,good.q.index);check("honest",honest,1,{pow:true,member:true});
  let m=honest.slice();m[72+t]^=1;check("leaf",m,0,{pow:true,member:false});
  m=honest.slice();m[72+leafBytes+t*32]^=1;check("sibling",m,0,{pow:true,member:false});
  m=honest.slice();m[32+t]^=1;check("root",m,0);
  check("invalid_pow_valid_opening",input(bad.n,bad.q.index),0,{pow:false,member:true});
  check("valid_pow_wrong_query",input(other.n,good.q.index),0,{pow:true,member:false});
 }
 const receipt={leaf_bytes:leafBytes,path_depth:4,pending_bytes:48,pow_bits:2,query_words:4,query_word_index:3,stratum_bits:1,stratum:1,input_bits:ni,output_bits:641,gates:g.length,and_gates:ands,xor_gates:g.length-ands,logic_depth:outputs.reduce((n,x)=>Math.max(n,dep[x]),0),hash_compressions:stats.length,hash_ands:hashAnds,index_mux_ands:1024,root_eq_ands:255,pow_and_accept_ands:2,ciphertext_bytes_16:16*ands,parsed_cases:cases.length,output_bit_assertions:641*cases.length,accepted:cases.filter(c=>c.accept).length,rejected:cases.filter(c=>!c.accept).length,initial_cv_hex:hex(initial),domain_hex:hex(domain),templates:stats};
 if(emit)emit(leafBytes,raw,JSON.stringify({schema:"pqgc01b-bound-opening-fixtures/v24",leaf_bytes:leafBytes,domain_hex:hex(domain),cases},null,2)+"\n");
 return receipt;
}
const d=process.argv[2];if(d)mkdirSync(d,{recursive:true});const emit=d?(n,net,fixtures)=>{writeFileSync(d+"/bound"+n+".pqgctb",net);writeFileSync(d+"/bound"+n+"-fixtures.json",fixtures);const r=JSON.parse(fixtures);writeFileSync(d+"/bound"+n+"-fixtures.tsv",r.cases.map(c=>[c.name,c.accept,Number(c.proof_pow_ok),Number(c.membership_ok),c.query,c.input_hex,c.output_hex].join("\t")).join("\n")+"\n");}:null;
console.log(JSON.stringify({schema:"pqgc01b-bound-opening/v24",arms:[256,736].map(n=>boundOpening(hashShapeLibrary(),n,emit))},null,2));
