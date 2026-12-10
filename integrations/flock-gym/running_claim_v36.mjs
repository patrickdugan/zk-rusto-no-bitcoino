import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {loadConnectedFixtures} from "./connected_fixtures_v35.mjs";
function claimField(){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 function bm(a,b){let c=0n;while(b){if(b&1n)c^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return c;}
 function sm(a,b){return bm(a&M,b)|(bm(a>>128n,b)<<128n);}
 function fm(a,b){const a0=a&M,a1=a>>128n,b0=b&M,b1=b>>128n,q=bm(a1,b1);return (bm(a0,b0)^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n))|((bm(a0,b1)^bm(a1,b0)^q)<<128n);}
 return {bm,sm,fm,M};
}
export function claimReference(w){
 const {bm,sm,fm}=claimField();
 if(w.length!==133)throw Error("claim word shape");
 let at=0;const take=()=>w[at++],ext=()=>take()|(take()<<128n);
 const gamma=take(),q=take(),y=Array.from({length:5},take),beta=Array.from({length:5},take),enforced=Array.from({length:3},ext),bs=Array.from({length:3},take),r=Array.from({length:14},ext),msg=Array.from({length:21},()=>[ext(),ext()]);
 if(at!==133)throw Error("arity");
 let claim=bm(gamma,q)^bm(y[0],beta[0]),tx=0;
 const from=(m,c)=>[m[0],c^m[1],m[1]];
 let quad=from(msg[tx++],claim);const checkpoints=[];
 function evalRound(i){claim=quad[0]^fm(r[i],quad[1])^fm(fm(r[i],r[i]),quad[2]);checkpoints.push(claim);quad=from(msg[tx++],claim);}
 function introduce(v,b,isBase){const rhs=from(msg[tx++],v);quad=quad.map((x,i)=>x^sm(rhs[i],b));claim^=isBase?bm(v,b):sm(v,b);if(quad[1]!== (claim^quad[2]))throw Error("quad invariant");}
 for(let i=0;i<6;i++)evalRound(i);
 for(let i=1;i<3;i++)introduce(y[i],beta[i],true);
 introduce(enforced[0],bs[0],false);
 for(let i=6;i<10;i++)evalRound(i);
 for(let i=3;i<5;i++)introduce(y[i],beta[i],true);
 introduce(enforced[1],bs[1],false);
 for(let i=10;i<14;i++)evalRound(i);
 claim^=sm(enforced[2],bs[2]);
 if(tx!==21||checkpoints.length!==14)throw Error("source schedule");
 return {claim,checkpoints};
}
export function claimBinding(){
 const old=18884,claimStart=14976,range=(s,n)=>Array.from({length:n},(_,i)=>s+i),word=i=>range(i*128,128),extra=i=>range(old+i*128,128);
 const inputIds=[...word(15),...range(claimStart,128),...range(claimStart+128,128),...Array.from({length:4},(_,i)=>extra(i)).flat(),...range(93*128,5*128),...range(old+4*128,6*128),...range(98*128,3*128),...range(16*128,28*128),...range(old+10*128,84*128)];
 const global=old+94*128;
 if(inputIds.length!==133*128||new Set(inputIds).size!==inputIds.length||inputIds.some(i=>i<0||i>=global))throw Error("binding");
 const oldInputs=Array.from({length:old},(_,i)=>i>=claimStart&&i<claimStart+256?{claim:i-claimStart}:{input:i});
 const uses=new Uint8Array(global);for(const i of inputIds)uses[i]++;for(const x of oldInputs)if(x.input!==undefined)uses[x.input]++;
 if(uses.some(x=>x===0||x>2))throw Error("unbound/duplicate");
 return {schema:"pqgc01b-running-claim-binding/v36",old_inputs:old,global_inputs:global,claim_start:claimStart,claim_inputs:inputIds,old_input_map:oldInputs,mutation_start:old+86*128,mutation_width:256,last_message_start:old+90*128,scope:"Final message is part of the proof transcript but not used arithmetically. All challenge and beta aliases reuse V35 wires. Enforced values, raw proof messages, rho/gamma, q_eval and transcript outputs remain supplied."};
}
export function claimFixtures(oldRows){
 const {M}=claimField(),p=claimBinding(),rows=[];
 let state=0xc0de036b2026n;const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state;};
 const get=(b,i)=>b[i>>3]>>(i&7)&1,set=(b,i,v)=>{if(v)b[i>>3]|=1<<(i&7);else b[i>>3]&=~(1<<(i&7));};
 const word=(b,ids)=>ids.reduce((x,id,i)=>x|(BigInt(get(b,id))<<BigInt(i)),0n);
 const put=(b,at,x,n=128)=>{for(let j=0;j<n;j++)set(b,at+j,Number(x>>BigInt(j)&1n));};
 function words(b){return Array.from({length:133},(_,i)=>word(b,p.claim_inputs.slice(i*128,(i+1)*128)));}
 for(let t=0;t<8;t++){
  const old=oldRows[2*t],b=new Uint8Array(Math.ceil(p.global_inputs/8));b.set(old.input);
  for(let i=p.old_inputs;i<p.global_inputs;i+=128)put(b,i,t===0?0n:t===1?1n:t===2?M:rand());
  put(b,p.claim_start,rand());put(b,p.claim_start+128,rand());
  const target=word(old.output,Array.from({length:256},(_,i)=>i+1));
  const before=claimReference(words(b)).claim;
  const cur=word(b,Array.from({length:256},(_,i)=>p.mutation_start+i));
  put(b,p.mutation_start,cur^before^target,256);
  const good=claimReference(words(b));if(good.claim!==target)throw Error("positive correction");
  const bad=b.slice();set(bad,p.mutation_start+t*19,1-get(bad,p.mutation_start+t*19));
  const badRef=claimReference(words(bad));if(badRef.claim!==(target^(1n<<BigInt(t*19))))throw Error("negative correction");
  const out=old.output.slice();out[0]^=1;
  rows.push({input:b,output:old.output.slice(),accept:1,claim:good.claim,words:words(b)},{input:bad,output:out,accept:0,claim:badRef.claim,words:words(bad)});
 }
 if(rows.some(x=>x.input.at(-1)>>4||x.output.at(-1)>1))throw Error("padding");
 return rows;
}
export function buildClaim(baseRaw,fullRaw,cases){
 const {fm,M}=claimField(),ni=133*128,no=256,lanes=16,cap=4000000;
 if(!cases){let st=0x366c0den;const rand=()=>{st=(st*6364136223846793005n+1442695040888963407n)&M;return st;};cases=Array.from({length:16},(_,l)=>Array.from({length:133},(_,i)=>l===0?0n:l===1?1n:l===2?M:l===3?BigInt(i&1):rand()));cases[5]=cases[4].slice();cases[5][129]^=1n;cases[7]=cases[6].slice();cases[7][125]^=1n;}
 if(cases.length!==16||cases.some(x=>x.length!==133))throw Error("fixtures");
 const ref=cases.map(claimReference);
 let assertions=0;const ck=(b,m)=>{if(!b)throw Error(m);assertions++;};
 const v=new Uint16Array(ni+2+cap),gates=new Uint32Array(3*cap);v[1]=65535;
 for(let l=0;l<lanes;l++)for(let i=0;i<133;i++)for(let k=0;k<128;k++)v[2+i*128+k]|=Number(cases[l][i]>>BigInt(k)&1n)<<l;
 function parse(raw,n,o,g,a){const ls=raw.trimEnd().split("\n");ck(ls[0]===`${g} ${n+g}`&&ls[1]===`2 ${n/2} ${n/2}`&&ls[2]===`1 ${o}`&&ls[3]===""&&ls.length===g+4,"header");const out=new Uint32Array(g*3);let count=0;for(let i=0;i<g;i++){const f=ls[i+4].split(" "),x=Number(f[2]),y=Number(f[3]),z=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&Number.isInteger(x)&&Number.isInteger(y)&&x>=0&&y>=0&&x<z&&y<z&&z===n+i&&["XOR","AND"].includes(f[5]),"gate");out.set([x,y,t],3*i);count+=t;}ck(count===a,"ands");return {n,o,g,out};}
 const bp=parse(baseRaw,256,128,24024,675),ep=parse(fullRaw,512,256,78469,1443);
 let gc=0,ac=0,base=0,full=0,scalar=0;
 function gate(a,b,t){const w=ni+2+gc;if(gc>=cap||a<0||b<0||a>=w||b>=w||!Number.isInteger(a)||!Number.isInteger(b)||t>1)throw Error("topology");gates.set([a,b,t],3*gc);v[w]=t?v[a]&v[b]:v[a]^v[b];gc++;ac+=t;return w;}
 const add=(a,b)=>a.map((x,i)=>gate(x,b[i],0)),zero=Array(128).fill(0),range=(a,n)=>Array.from({length:n},(_,i)=>a+i);let at=0;
 const take=()=>{const a=range(2+128*at,128);at++;return a;},ext=()=>take().concat(take());
 const gamma=take(),q=take(),y=Array.from({length:5},take),betas=Array.from({length:5},take),E=Array.from({length:3},ext),bs=Array.from({length:3},take),r=Array.from({length:14},ext),msg=Array.from({length:21},()=>[ext(),ext()]);
 ck(at===133,"input layout");
 function prim(p,a){const w=new Uint32Array(p.n+p.g);w.set(a);for(let i=0;i<p.g;i++)w[p.n+i]=gate(w[p.out[3*i]],w[p.out[3*i+1]],p.out[3*i+2]);return Array.from(w.subarray(w.length-p.o));}
 const bmul=(a,b)=>{base++;return prim(bp,a.concat(b));},fmul=(a,b)=>{full++;return prim(ep,a.concat(b));},scale=(a,b)=>{scalar++;return bmul(a.slice(0,128),b).concat(bmul(a.slice(128),b));};
 // Exact linear map r -> r^2+r, from all ordered canonical basis images.
 const cols=Array.from({length:256},(_,i)=>{const a=1n<<BigInt(i);return fm(a,a)^a;});
 const linearRows=Array.from({length:256},(_,j)=>range(0,256).filter(i=>cols[i]>>BigInt(j)&1n));
 function sqplus(a){return linearRows.map(ids=>ids.length?ids.slice(1).reduce((x,i)=>gate(x,a[i],0),a[ids[0]]):0);}
 let claim=add(bmul(gamma,q),bmul(y[0],betas[0])).concat(zero),tx=0,[c,a]=msg[tx++];const checkpoints=[];
 function evalRound(i){claim=add(add(c,fmul(r[i],claim)),fmul(sqplus(r[i]),a));checkpoints.push(claim);[c,a]=msg[tx++];}
 function introduce(e,b,baseOnly){const m=msg[tx++];c=add(c,scale(m[0],b));a=add(a,scale(m[1],b));claim=add(claim,baseOnly?bmul(e,b).concat(zero):scale(e,b));}
 for(let i=0;i<6;i++)evalRound(i);
 for(let i=1;i<3;i++)introduce(y[i],betas[i],true);
 introduce(E[0],bs[0],false);
 for(let i=6;i<10;i++)evalRound(i);
 for(let i=3;i<5;i++)introduce(y[i],betas[i],true);
 introduce(E[1],bs[1],false);
 for(let i=10;i<14;i++)evalRound(i);
 claim=add(claim,scale(E[2],bs[2]));
 ck(tx===21&&full===28&&scalar===15&&base===36&&ac===64704,"exact ledger");
 const replay=new Uint16Array(ni+2+gc);replay.set(v.subarray(0,ni+2));let ands=0;
 for(let i=0;i<gc;i++){const x=gates[3*i],y=gates[3*i+1],t=gates[3*i+2],w=ni+2+i;ck(x<w&&y<w&&t<=1,"replay topology");replay[w]=t?replay[x]&replay[y]:replay[x]^replay[y];ands+=t;}
 ck(ands===ac,"replay count");
 for(let l=0;l<lanes;l++)for(let j=0;j<256;j++){for(let k=0;k<14;k++)ck((replay[checkpoints[k][j]]>>l&1)===Number(ref[l].checkpoints[k]>>BigInt(j)&1n),"checkpoint parity");ck((replay[claim[j]]>>l&1)===Number(ref[l].claim>>BigInt(j)&1n),"final parity");}
 const pack=(n,fn)=>{const a=new Uint8Array(Math.ceil(n/8));for(let i=0;i<n;i++)a[i>>3]|=fn(i)<<(i&7);return a;};
 const fixtures=ref.map((x,l)=>({input:pack(ni,i=>replay[i+2]>>l&1),output:pack(no,i=>replay[claim[i]]>>l&1)}));
 return {receipt:{schema:"pqgc01b-running-claim/v36",inputs:ni,outputs:no,gates:gc,ands:ac,xors:gc-ac,serialized_bytes:24+4*no+12*gc,conditional_ciphertext_bytes:16*ac,full_calls:full,scalar_calls:scalar,base_calls:base,rounds:14,messages:21,arithmetic_live_messages:20,folds:6,checkpoint_bit_checks:16*14*256,final_bit_checks:16*256,assertions},gates:gates.subarray(0,gc*3),outputs:claim,fixtures};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [dir,bp,ep]=process.argv.slice(2);if(!dir||!bp||!ep)throw Error("usage: running_claim_v36.mjs OUT_DIR GF128_BRISTOL F256_BRISTOL");
 if(new Uint8Array(new Uint32Array([1]).buffer)[0]!==1)throw Error("little endian required");mkdirSync(dir,{recursive:true});
 const b=readFileSync(bp,"utf8"),e=readFileSync(ep,"utf8"),rows=claimFixtures(loadConnectedFixtures().rows),iso=buildClaim(b,e),x=buildClaim(b,e,rows.map(r=>r.words));
 if(JSON.stringify(iso.receipt)!==JSON.stringify(x.receipt))throw Error("shape drift");
 const h=Buffer.alloc(24+4*x.outputs.length);h.write("PQGCPB01");[x.receipt.inputs,x.outputs.length,x.receipt.gates,x.receipt.ands].forEach((v,i)=>h.writeUInt32LE(v,8+4*i));x.outputs.forEach((v,i)=>h.writeUInt32LE(v,24+4*i));const raw=Buffer.concat([h,Buffer.from(x.gates.buffer,x.gates.byteOffset,x.gates.byteLength)]);if(raw.length!==x.receipt.serialized_bytes)throw Error("length");writeFileSync(join(dir,"running.pqgcpb"),raw);
 const sha=b=>createHash("sha256").update(b).digest("hex"),hex=b=>Buffer.from(b).toString("hex");
 for(const [name,arm] of [["isolated",iso],["bound",x]])writeFileSync(join(dir,name+"-claim-fixtures.json"),JSON.stringify({schema:"pqgc01b-running-claim-fixtures/v36",mode:name,rows:arm.fixtures.map((f,i)=>({trial:i,input_hex:hex(f.input),output_hex:hex(f.output),input_sha256:sha(f.input),expected_output_sha256:sha(f.output)}))},null,2)+"\n");
 writeFileSync(join(dir,"v36-connected-fixtures.json"),JSON.stringify({schema:"pqgc01b-final-tail-fixtures/v33",mode:"connected",rows:rows.map((f,i)=>({trial:i,accept:f.accept,input_hex:hex(f.input),output_hex:hex(f.output),input_sha256:sha(f.input),expected_output_sha256:sha(f.output)}))},null,2)+"\n");console.log(JSON.stringify(x.receipt,null,2));
}
