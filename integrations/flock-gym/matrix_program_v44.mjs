import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {createHash} from "node:crypto";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {PHI_BASIS42,mul42,inv42,word42} from "./zerocheck_v42.mjs";
import {packWords43} from "./lincheck_v43.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);},ZERO=0xffffffff,MASK=(1n<<128n)-1n;
export const M44={inputWords:93,inputBytes:1488,usedWords:84,ignoredWords:[83,84,85,86,87,88,89,90,91],width:16384,pin:11706,
 dagSha256:"1b741f942170b0470dd9e0f5fad73d99f7ced0a946b130253b85b48a961830d8",
 rankSha256:"0b8ab4a7108e19b66013d204c1050de28f8ec42c797152e92e47c28aa8b73609",
 primitiveSha256:"50d3d96ac630ad9b3aaf227c871db3ee83ae017de43232a2e0df79c0788868b0",
 prefixSha256:"16f92736cc2e24b38e5f8eb77d1fe90f0d1821dc08d27b4c88bd03355efa0fcc"};
export const sha44=b=>createHash("sha256").update(b).digest("hex");
export function packet44(bytes){ck(bytes.length===1488,"matrix packet byte length");return Array.from({length:93},(_,i)=>word42(bytes,16*i));}
export function packetBytes44(words){ck(words.length===93,"matrix packet word length");return packWords43(words);}

export function readDag44(bytes){
 ck(bytes.length===835872&&sha44(bytes)===M44.dagSha256,"registered balanced matrix plan");
 ck(bytes.subarray(0,8).toString()==="PQGCDAG1","matrix DAG header");
 const [n,g,oa,ob]=[8,16,24,32].map(i=>Number(bytes.readBigUInt64LE(i)));
 ck(n===16384&&g===88095&&oa===16384&&ob===16384,"matrix DAG geometry");
 let at=40;const gates=[],outputs=[];
 for(let i=0;i<g;i++){const a=bytes.readUInt32LE(at),b=bytes.readUInt32LE(at+4);at+=8;ck(a<n+i&&b<n+i&&a!==b,"matrix DAG topology");gates.push([a,b]);}
 for(let k=0;k<2;k++){const out=[];for(let i=0;i<n;i++){const x=bytes.readUInt32LE(at);at+=4;ck(x===ZERO||x<n+g,"matrix DAG output");out.push(x);}outputs.push(out);}
 ck(at===bytes.length,"matrix DAG trailing bytes");
 const live=new Uint8Array(n);for(const [a,b]of gates){if(a<n)live[a]=1;if(b<n)live[b]=1;}for(const out of outputs)for(const i of out)if(i<n)live[i]=1;
 ck(live.every((x,i)=>x===+(i<=11706)),"owning matrix row support");
 return {n,gates,outputs,live};
}

export function readRank44(bytes){
 ck(bytes.length===437312&&sha44(bytes)===M44.rankSha256,"registered rank256 plan");
 ck(bytes.subarray(0,8).toString()==="PQGCRNK1"&&bytes.readBigUInt64LE(8)===256n&&bytes.readBigUInt64LE(16)===64n,"matrix rank header");
 let at=24,basis=0,refs=0;const read=()=>{ck(at+4<=bytes.length,"rank plan truncation");const v=bytes.readUInt32LE(at);at+=4;return v;},blocks=[];
 for(let h=0;h<64;h++){const n=read();ck(n<=512,"rank basis bound");const terms=[],seen=new Set();for(let i=0;i<n;i++){const id=read(),k=read();ck(id>=512*h&&id<512*(h+1)&&!seen.has(id)&&k>0&&k<=512,"rank basis shape");seen.add(id);const rr=[];for(let j=0;j<k;j++){const q=read();ck(q<512&&(j===0||q>rr[j-1]),"rank coefficient order");rr.push(q);}terms.push({id,refs:rr});refs+=k;}basis+=n;blocks.push(terms);}
 ck(at===bytes.length&&basis===19156&&refs===70946,"rank exact size/count");
 return {width:256,blocks,basis,refs};
}

// The schedule depends on public matrix support. Coordinates retain their
// original bit positions even when the expansion order changes.
export function tensorPlan44(live,l=64,d=8){
 const n=l*(1<<d),size=1<<d,full=size-1;ck(live.length===n,"tensor support width");
 const projection=mask=>{const v=new Uint8Array(n);for(let i=0;i<n;i++)if(live[i])v[i%l+l*((Math.floor(i/l))&mask)]=1;return v;};
 const counts=Array.from({length:size},(_,s)=>projection(s).reduce((a,b)=>a+b,0)),rem=Array(size).fill(0),next=Array(size).fill(-1);
 for(let s=full-1;s>=0;s--){let best=Infinity;for(let b=0;b<d;b++)if(!(s&(1<<b))){const v=counts[s]+rem[s|(1<<b)];if(v<best){best=v;next[s]=b;}}rem[s]=best;}
 const pop=x=>{let n=0;for(;x;x&=x-1)n++;return n;};let prefix=0,cost=rem[0];
 for(let s=1;s<size;s++){const c=(1<<pop(s))-2+counts[s]+rem[s];if(c<cost){cost=c;prefix=s;}}
 let mask=prefix,proj=projection(mask);const initial=Array.from(proj,(_,i)=>i).filter(i=>proj[i]),steps=[];
 while(mask!==full){const b=next[mask],after=projection(mask|(1<<b)),parents=[];for(let i=0;i<n;i++)if(proj[i])parents.push([i,!!after[i],!!after[i+l*(1<<b)]]);steps.push({bit:b,parents});mask|=1<<b;proj=after;}
 ck(prefix===248&&cost===11801&&steps.map(s=>s.bit).join()==="1,2,0","registered tensor DP schedule");
 return {prefix,cost,initial,steps,prefixProducts:(1<<pop(prefix))-2};
}

export function compileMatrix44(dagBytes,rankBytes){
 const dag=readDag44(dagBytes),rank=readRank44(rankBytes),tensor=tensorPlan44(dag.live),ops=[],constants=[],constantIds=new Map(),linearMaps=[],mapIds=new Map();
 const emit=(op,a,b)=>{const i=93+ops.length;ops.push([op,a,b]);return i;};
 const constant=v=>{v&=MASK;const key=v.toString(16);if(!constantIds.has(key)){const pool=constants.length;constants.push(Buffer.from(packWords43([v])).toString("hex"));constantIds.set(key,emit(3,pool,0));}return constantIds.get(key);};
 const zero=constant(0n),one=constant(1n);
 const add=(a,b)=>a===zero?b:b===zero?a:a===b?zero:emit(0,a,b);
 const mul=(a,b)=>a===zero||b===zero?zero:a===one?b:b===one?a:emit(1,a,b);
 const sum=xs=>xs.reduce(add,zero);
 function linear(fn,value,name){
  let id=mapIds.get(name);
  if(id===undefined){const cols=Array.from({length:128},(_,i)=>fn(1n<<BigInt(i))),rows=Array.from({length:128},(_,j)=>cols.reduce((r,c,i)=>r^((c>>BigInt(j)&1n)?1n<<BigInt(i):0n),0n));let best;
   for(let w=2;w<=12;w++){const p=compileLinear(rows,128,w,true);if(!best||p.xor_gates<best.xor_gates||(p.xor_gates===best.xor_gates&&p.depth<best.depth))best=p;}
   id=linearMaps.length;mapIds.set(name,id);linearMaps.push({name,rows:best.gate_pairs.map(([a,b])=>[a+2,b+2]),outputs:best.outputs.map(i=>i<0?0:i+2)});
  }
  return emit(2,id,value);
 }
 const products=()=>ops.reduce((a,o)=>a+ +(o[0]===1),0),alpha=0,beta=1,zskip=2,x=Array.from({length:8},(_,i)=>3+i),rr=Array.from({length:8},(_,i)=>11+i),partial=Array.from({length:64},(_,i)=>19+i);
 const den=[];function vanish(j,z){for(let k=0;k<j;k++)z=mul42(z,z)^mul42(den[k],z);return z;}for(let j=0;j<6;j++)den.push(vanish(j,PHI_BASIS42[j]));
 const T=(j,z)=>mul42(vanish(j,z),inv42(den[j])),tz=Array.from({length:6},(_,j)=>linear(v=>T(j,v),zskip,"phi8-T"+j)),atCache=new Map();
 function at(j,a){const k=j+"/"+a;if(!atCache.has(k))atCache.set(k,add(tz[j],constant(T(j,a))));return atCache.get(k);}
 const weights=[];function fill(d,a,w,root){if(!d){weights.push(w);return;}const t=at(d-1,a),hi=root?t:mul(w,t);fill(d-1,a,add(w,hi),false);fill(d-1,a^PHI_BASIS42[d-1],hi,false);}
 fill(6,0n,one,true);const skipProducts=products();ck(weights.length===64&&skipProducts===62,"Phi8 weight count");
 const u=Array(dag.n).fill(zero),high=Array(256).fill(zero);let done=0;
 for(let b=0;b<8;b++)if(tensor.prefix&(1<<b)){const bit=1<<b;if(!done){high[0]=add(one,x[b]);high[bit]=x[b];}else for(let i=0;i<256;i++)if((i&done)===i){const hi=mul(high[i],x[b]);high[i]=add(high[i],hi);high[i|bit]=hi;}done|=bit;}
 for(const i of tensor.initial)u[i]=mul(weights[i%64],high[Math.floor(i/64)]);
 for(const step of tensor.steps){const r=x[step.bit],shift=64*(1<<step.bit);for(const [i,lo,hi]of step.parents){const w=u[i];if(hi){const h=mul(w,r);u[i+shift]=h;u[i]=lo?add(w,h):zero;}else{ck(lo,"tensor live child");u[i]=mul(w,add(one,r));}}}
 const rowProducts=products()-skipProducts;ck(rowProducts===11801,"matrix row tensor count");
 const dw=u.slice();for(const [a,b]of dag.gates)dw.push(add(dw[a],dw[b]));
 const [av,bv]=dag.outputs.map(out=>out.map(i=>i===ZERO?zero:dw[i]));
 const col=[];for(const v of partial)col.push(mul(alpha,v),v);
 for(const r of rr.slice(0,2)){const n=col.length;for(let i=0;i<n;i++){const h=mul(col[i],r);col[i]=add(col[i],h);col.push(h);}}
 const outer=[add(one,rr[2]),rr[2]];for(const r of rr.slice(3)){const n=outer.length;for(let i=0;i<n;i++){const h=mul(outer[i],r);outer[i]=add(outer[i],h);outer.push(h);}}
 ck(col.length===512&&outer.length===64,"rank tensor geometry");
 let rhs=zero,coefficientXors=0,active=0;const pinBlock=Math.floor(M44.pin/256);
 for(let h=0;h<64;h++){
  const terms=rank.blocks[h];if(!terms.length&&h!==pinBlock)continue;active++;let value=zero;
  for(const t of terms){const coefficient=sum(t.refs.map(i=>col[i]));coefficientXors+=t.refs.length-1;const m=(t.id&1?bv:av)[Math.floor(t.id/2)];value=add(value,mul(m,coefficient));}
  if(h===pinBlock)value=add(value,mul(beta,col[2*(M44.pin%256)+1]));
  rhs=add(rhs,mul(value,outer[h]));
 }
 const allProducts=products(),rankProducts=allProducts-skipProducts-rowProducts;
 ck(rankProducts===19712&&allProducts===31575&&active===45&&coefficientXors===51790,"rank matrix product counts");
 const before=ops.length,live=new Uint8Array(93+before);live[rhs]=1;live[92]=1;
 for(let i=before-1;i>=0;i--)if(live[93+i]){const [op,a,b]=ops[i];if(op<2){live[a]=1;live[b]=1;}else if(op===2)live[b]=1;}
 const ids=new Uint32Array(live.length);ids.fill(ZERO);for(let i=0;i<93;i++)ids[i]=i;const kept=[];
 for(let i=0;i<before;i++)if(live[93+i]){const [op,a,b]=ops[i];ids[93+i]=93+kept.length;kept.push(op<2?[op,ids[a],ids[b]]:op===2?[op,a,ids[b]]:[op,a,b]);}
 const program={schema:"pqgc01b-matrix-word-program/v44",input_words:93,constants,linear_maps:linearMaps,ops:kept,rhs_word:ids[rhs],target_word:92,diagnostic_words:[]};
 const counts=[0,0,0,0],fans=Array(93+kept.length).fill(0);for(let i=0;i<kept.length;i++){const [op,a,b]=kept[i];counts[op]++;if(op<2){ck(a<93+i&&b<93+i,"word topology");fans[a]++;fans[b]++;}else if(op===2){ck(b<93+i,"linear input topology");fans[b]++;}}fans[program.rhs_word]++;fans[92]++;
 const maxFanout=fans.reduce((a,b)=>Math.max(a,b),0),usedInputs=Array.from(live.subarray(0,93),(_,i)=>i).filter(i=>live[i]);
 ck(counts[1]===31575&&usedInputs.length===84&&M44.ignoredWords.every(i=>!live[i])&&maxFanout<65535,"matrix live input and product scope");
 let linearGates=0;for(const [op,a]of kept)if(op===2)linearGates+=linearMaps[a].rows.length;
 const matrixGates=counts[0]*128+counts[1]*24024+linearGates+383,ands=counts[1]*675+127;
 const receipt={schema:"pqgc01b-matrix-program-construction/v44",inputWords:93,usedInputWords:usedInputs,ignoredInputWords:M44.ignoredWords,programOperations:kept.length,removedDeadWordOperations:before-kept.length,opcodeCounts:{xor:counts[0],multiply:counts[1],linear:counts[2],constant:counts[3]},maxWordFanout:maxFanout,primitiveProducts:counts[1],skipProducts,rowProducts,rankProducts,coefficientWordXors:coefficientXors,balancedDagWordXors:88095,activeRankSlices:active,linearGates,equalityGates:383,equalityAnds:127,standaloneGates:matrixGates,standaloneAnds:ands,standaloneCiphertextBytes:16*ands,connectedGates:40837988+matrixGates+1,connectedAnds:5152946+ands+1,connectedCiphertextBytes:16*(5152946+ands+1),tensor:{prefix:tensor.prefix,order:tensor.steps.map(x=>x.bit),prefixProducts:tensor.prefixProducts,initialProducts:tensor.initial.length,stepProducts:tensor.steps.map(x=>x.parents.length)},planHashes:{balancedDag:M44.dagSha256,rank256:M44.rankSha256,primitive:M44.primitiveSha256,prefixV43:M44.prefixSha256},scope:"Real matrix RHS via certified static transpose and rank contraction, followed by equality to the V43 target. The nine pin metadata words are ignored exactly as in ordinary MatrixAssertion::check. Physical execution and native parity are separate gates."};
 return {program,receipt};
}

export function evaluateProgram44(program,input){
 ck(program.schema==="pqgc01b-matrix-word-program/v44"&&program.input_words===93&&input.length===93,"matrix interpreter geometry");
 const words=input.slice(),constants=program.constants.map(h=>word42(Buffer.from(h,"hex"),0));
 for(const [op,a,b]of program.ops){let v;if(op===0)v=words[a]^words[b];else if(op===1)v=mul42(words[a],words[b]);else if(op===3)v=constants[a];else{ck(op===2,"matrix opcode");const p=program.linear_maps[a],bits=[0,1,...Array.from({length:128},(_,i)=>Number(words[b]>>BigInt(i)&1n))];for(const [x,y]of p.rows)bits.push(bits[x]^bits[y]);v=p.outputs.reduce((n,w,i)=>n^(BigInt(bits[w])<<BigInt(i)),0n);}words.push(v);}
 const rhs=words[program.rhs_word],target=words[program.target_word];return {rhs,target,equal:rhs===target};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [dir,dag,rank]=process.argv.slice(2);ck(dir&&dag&&rank&&process.argv.length===5,"usage: matrix_program_v44.mjs OUT_DIR BALANCED_DAG RANK256");mkdirSync(dir,{recursive:true});const {program,receipt}=compileMatrix44(readFileSync(dag),readFileSync(rank)),bytes=Buffer.from(JSON.stringify(program)+"\n");
 writeFileSync(join(dir,"matrix-program-v44.json"),bytes);console.log(JSON.stringify({...receipt,programBytes:bytes.length,programSha256:sha44(bytes)},null,2));
}
