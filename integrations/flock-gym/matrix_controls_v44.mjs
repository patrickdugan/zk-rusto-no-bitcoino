// Independent oracle for the ordinary fixed MatrixAssertion::check.
// It builds the dense row tensor and reverses the original forward graph.
// The production contraction uses a balanced transpose and joint rank bases.
import {readFileSync,statSync} from "node:fs";
import {createHash} from "node:crypto";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {independentField42 as F} from "./zerocheck_controls_v42.mjs";

const ck=(ok,message)=>{if(!ok)throw Error(message);};
const sha=bytes=>createHash("sha256").update(bytes).digest("hex");
const same=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
const N=16384,ZERO=0xffffffff,MASK=(1n<<128n)-1n,PIN=11706;
const fields=(a,n,label)=>ck(Array.isArray(a)&&a.length===n&&a.every(x=>typeof x==="bigint"&&x>=0n&&x<=MASK),"F128 vector "+label);
const multiply=(a,b)=>a===0n||b===0n?0n:F.mul(a,b);
const dot=(a,b)=>{ck(a.length===b.length,"inner-product shape");return a.reduce((v,x,i)=>v^multiply(x,b[i]),0n);};
const PHI=F.phi.slice(0,64),DENOM_INV=F.inverse(PHI.slice(1).reduce(F.mul,1n));

export const MATRIX_AUDIT44=Object.freeze({
 upstream:"d5050a6baaccec3270c0609dd74c9f8d75dd5f24",
 packetWords:93,packetBytes:1488,nativeReadWords:84,ignoredWords:[83,84,85,86,87,88,89,90,91],
 matrixWidth:N,constPin:PIN,connectedPacketBitStart:54089,connectedPacketBitEnd:65993,
 programBytes:3477253,programSha256:"0f2206c6b6a86360848d158052c1ff1d53a9cd3d8d9bfa9c5599b972bc51ea01",
 plans:{
  forward:{file:"matrix_forward_dag.bin",bytes:601592,sha256:"637fad2439ed52ce9309361d2de1d42be211829642fad8bb5dcb0a65b65314f6",gates:58810},
  balanced:{file:"matrix_balanced_dag.bin",bytes:835872,sha256:"1b741f942170b0470dd9e0f5fad73d99f7ced0a946b130253b85b48a961830d8",gates:88095},
  rank:{file:"matrix_rank_256.bin",bytes:437312,sha256:"0b8ab4a7108e19b66013d204c1050de28f8ec42c797152e92e47c28aa8b73609",width:256,basis:19156,refs:70946}
 }
});

function boundedRead(path,limit){ck(statSync(path).size<=limit,"file size bound: "+path);const bytes=readFileSync(path);ck(bytes.length<=limit,"read size bound: "+path);return bytes;}
function checkDigest(bytes,want,label){ck(typeof want==="string"&&/^[0-9a-f]{64}$/.test(want),"registered digest: "+label);ck(sha(bytes)===want,"public source digest: "+label);}

export function decodeMatrix44(input){
 ck(input instanceof Uint8Array&&input.length===1488,"matrix packet byte length");
 const w=F.parseWords(Buffer.from(input).toString("hex"),93);
 return {alpha:w[0],beta:w[1],skip:w[2],row:w.slice(3,11),column:w.slice(11,19),partial:w.slice(19,83),pinPoint:w.slice(83,91),pinEval:w[91],target:w[92]};
}
export function encodeMatrix44(q){
 fields([q.alpha,q.beta,q.skip,q.pinEval,q.target],5,"matrix scalars");
 fields(q.row,8,"row coordinates");fields(q.column,8,"column coordinates");fields(q.partial,64,"partial witness");fields(q.pinPoint,8,"pin point");
 return F.wordsBytes([q.alpha,q.beta,q.skip,...q.row,...q.column,...q.partial,...q.pinPoint,q.pinEval,q.target]);
}

export function parseMatrixDag44(input,expectedHash){
 const b=Buffer.from(input);ck(b.length>=40&&b.length<=4*1024*1024&&b.subarray(0,8).toString("ascii")==="PQGCDAG1","DAG header/size");
 const n=b.readBigUInt64LE(8),g64=b.readBigUInt64LE(16),a=b.readBigUInt64LE(24),c=b.readBigUInt64LE(32);
 ck(n===16384n&&a===n&&c===n&&g64<=150000n,"DAG dimensions");
 const g=Number(g64);ck(b.length===40+8*g+8*N,"DAG exact length");
 const left=new Uint32Array(g),right=new Uint32Array(g),outputs=[new Uint32Array(N),new Uint32Array(N)];let pos=40;
 for(let i=0;i<g;i++){
  const a=b.readUInt32LE(pos),c=b.readUInt32LE(pos+4);pos+=8;
  ck(a<N+i&&c<N+i&&a!==c,"DAG topology");left[i]=a;right[i]=c;
 }
 for(const ids of outputs)for(let i=0;i<N;i++){
  const id=b.readUInt32LE(pos);pos+=4;ck(id===ZERO||id<N+g,"DAG output range");ids[i]=id;
 }
 if(expectedHash!==undefined)checkDigest(b,expectedHash,"DAG");
 return {n:N,gates:g,left,right,outputs,sha256:sha(b),bytes:b.length};
}

export function parseMatrixRank44(input,expectedHash){
 const b=Buffer.from(input);ck(b.length>=24&&b.length<=2*1024*1024&&b.subarray(0,8).toString("ascii")==="PQGCRNK1","rank header/size");
 const width64=b.readBigUInt64LE(8),count64=b.readBigUInt64LE(16);
 ck((width64===64n||width64===256n)&&count64===16384n/width64,"rank dimensions");
 const width=Number(width64),count=Number(count64),blocks=[];let pos=24,basis=0,refs=0;
 const read=()=>{ck(pos+4<=b.length,"rank truncation");const v=b.readUInt32LE(pos);pos+=4;return v;};
 for(let h=0;h<count;h++){
  const r=read();ck(r<=2*width,"rank basis bound");const used=new Set(),terms=[];
  for(let i=0;i<r;i++){
   const id=read(),n=read();ck(id>=2*h*width&&id<2*(h+1)*width&&n>0&&n<=2*width,"rank basis/reference range");
   ck(!used.has(id),"rank duplicate basis");used.add(id);const rr=[];
   for(let j=0;j<n;j++){const ref=read();ck(ref<2*width&&(j===0||rr[j-1]<ref),"rank coefficient order/range");rr.push(ref);}
   refs+=n;ck(refs<=150000,"rank reference cap");terms.push({id,refs:rr});
  }
  basis+=r;blocks.push(terms);
 }
 ck(pos===b.length,"rank trailing bytes");if(expectedHash!==undefined)checkDigest(b,expectedHash,"rank");
 return {width,blocks,basis,refs,sha256:sha(b),bytes:b.length};
}

export function parseMatrixProgram44(input,expectedHash){
 const b=Buffer.from(input);ck(b.length>0&&b.length<=8*1024*1024,"matrix program size bound");
 const p=JSON.parse(b);ck(p.schema==="pqgc01b-matrix-word-program/v44"&&p.input_words===93,"matrix program schema");
 ck(Array.isArray(p.constants)&&p.constants.length<=1024&&p.constants.every(h=>typeof h==="string"&&/^[0-9a-f]{32}$/.test(h)),"matrix constants");
 ck(Array.isArray(p.linear_maps)&&p.linear_maps.length<=64,"matrix linear-map count");
 const integer=x=>Number.isSafeInteger(x)&&x>=0;
 for(const m of p.linear_maps){
  ck(typeof m.name==="string"&&m.name.length<=64&&Array.isArray(m.rows)&&m.rows.length<=65536,"matrix linear-map shape");
  for(let i=0;i<m.rows.length;i++){const row=m.rows[i];ck(Array.isArray(row)&&row.length===2&&row.every(x=>integer(x)&&x<130+i)&&row[0]!==row[1],"matrix linear-map topology");}
  ck(Array.isArray(m.outputs)&&m.outputs.length===128&&m.outputs.every(x=>integer(x)&&x<130+m.rows.length),"matrix linear-map output");
 }
 ck(Array.isArray(p.ops)&&p.ops.length<=250000,"matrix operation cap");
 for(let i=0;i<p.ops.length;i++){
  const row=p.ops[i];ck(Array.isArray(row)&&row.length===3&&row.every(integer),"matrix operation record");
  const [op,a,c]=row;
  if(op<2)ck(a<93+i&&c<93+i,"matrix word topology");
  else if(op===2)ck(a<p.linear_maps.length&&c<93+i,"matrix linear operation");
  else ck(op===3&&a<p.constants.length&&c===0,"matrix constant operation");
 }
 ck(integer(p.rhs_word)&&p.rhs_word>=93&&p.rhs_word<93+p.ops.length&&p.target_word===92&&Array.isArray(p.diagnostic_words)&&p.diagnostic_words.length===0,"matrix endpoints");
 if(expectedHash!==undefined)checkDigest(b,expectedHash,"matrix program");
 return p;
}

function applyLinear(map,word){
 const values=[0,1,...Array.from({length:128},(_,i)=>Number(word>>BigInt(i)&1n))];
 for(const [a,b] of map.rows)values.push(values[a]^values[b]);
 return map.outputs.reduce((v,w,i)=>v^(BigInt(values[w])<<BigInt(i)),0n);
}

export async function auditMatrixProgram44(programPath,plans,native){
 const raw=boundedRead(programPath,8*1024*1024),program=parseMatrixProgram44(raw,MATRIX_AUDIT44.programSha256);
 ck(raw.length===MATRIX_AUDIT44.programBytes,"registered program length");
 const {compileMatrix44,evaluateProgram44}=await import("./matrix_program_v44.mjs");
 const rebuilt=compileMatrix44(plans.bytes.balanced,plans.bytes.rank),canonical=Buffer.from(JSON.stringify(rebuilt.program)+"\n");
 ck(same(raw,canonical),"public plans reproduce exact matrix program");
 const counts=[0,0,0,0],live=new Uint8Array(93+program.ops.length),fans=new Uint32Array(live.length);let linearGates=0;
 live[program.rhs_word]=1;live[program.target_word]=1;fans[program.rhs_word]++;fans[program.target_word]++;
 for(let i=program.ops.length-1;i>=0;i--){
  ck(live[93+i]===1,"matrix program contains no dead operation");const [op,a,b]=program.ops[i];counts[op]++;
  if(op<2){live[a]=1;live[b]=1;fans[a]++;fans[b]++;}
  else if(op===2){live[b]=1;fans[b]++;linearGates+=program.linear_maps[a].rows.length;}
 }
 const used=Array.from({length:93},(_,i)=>i).filter(i=>live[i]);
 ck(same(used,[...Array.from({length:83},(_,i)=>i),92]),"exact program read words");
 ck(same(counts,[167204,31575,6,54])&&program.ops.length===198839&&linearGates===18461,"matrix program exact operation counts");
 let maxFanout=0;for(const value of fans)maxFanout=Math.max(maxFanout,value);
 const denominator=[];
 const vanishing=(j,z)=>{for(let k=0;k<j;k++)z=F.mul(z,z)^F.mul(denominator[k],z);return z;};
 for(let j=0;j<6;j++)denominator.push(vanishing(j,F.basis[j]));
 let linearBasisChecks=0;
 for(let j=0;j<6;j++){
  const map=program.linear_maps[j],inverse=F.inverse(denominator[j]);ck(map.name==="phi8-T"+j,"Phi8 map identity");
  for(let bit=0;bit<128;bit++){
   const input=1n<<BigInt(bit),want=F.mul(vanishing(j,input),inverse);
   ck(applyLinear(map,input)===want,"Phi8 fixed linear map basis "+j+"/"+bit);linearBasisChecks++;
  }
  ck(applyLinear(map,0n)===0n,"Phi8 map zero");
 }
 const rows=[];
 for(const row of native.cases){
  const words=F.parseWords(row.input_words,93),value=evaluateProgram44(program,words);
  ck(value.rhs===F.parseWords(row.rhs,1)[0]&&value.target===words[92]&&value.equal===row.accept,"program native case parity: "+row.kind);
  rows.push({kind:row.kind,accepted:value.equal,rhsSha256:sha(F.wordBytes(value.rhs))});
 }
 const hostile=[];
 const rejects=(name,fn)=>{let rejected=false;try{fn();}catch{rejected=true;}ck(rejected,"hostile program accepted: "+name);hostile.push(name);};
 const change=fn=>{const p=JSON.parse(raw);fn(p);return Buffer.from(JSON.stringify(p)+"\n");};
 rejects("program_invalid_json",()=>parseMatrixProgram44(raw.subarray(0,raw.length-2)));
 rejects("program_word_count",()=>parseMatrixProgram44(change(p=>p.input_words=94)));
 rejects("program_target_mapping",()=>parseMatrixProgram44(change(p=>p.target_word=91)));
 rejects("program_noncanonical_constant",()=>parseMatrixProgram44(change(p=>p.constants[0]="0")));
 rejects("program_unknown_opcode",()=>parseMatrixProgram44(change(p=>p.ops[0][0]=4)));
 const firstXor=program.ops.findIndex(o=>o[0]===0),firstLinear=program.ops.findIndex(o=>o[0]===2);
 rejects("program_forward_word_reference",()=>parseMatrixProgram44(change(p=>p.ops[firstXor][1]=93+firstXor)));
 rejects("program_linear_map_range",()=>parseMatrixProgram44(change(p=>p.ops[firstLinear][1]=p.linear_maps.length)));
 rejects("program_linear_map_forward_reference",()=>parseMatrixProgram44(change(p=>p.linear_maps[1].rows[0][0]=130)));
 rejects("program_output_range",()=>parseMatrixProgram44(change(p=>p.rhs_word=93+p.ops.length)));
 const substitution=change(p=>p.ops[firstXor][1]=0);parseMatrixProgram44(substitution);
 rejects("program_wellformed_source_substitution",()=>parseMatrixProgram44(substitution,MATRIX_AUDIT44.programSha256));
 const gates=counts[0]*128+counts[1]*24024+linearGates+383,ands=counts[1]*675+127;
 ck(gates===779978756&&ands===21313252&&rebuilt.receipt.standaloneGates===gates&&rebuilt.receipt.standaloneAnds===ands,"independent matrix physical expansion count");
 return {program,construction:rebuilt.receipt,receipt:{programBytes:raw.length,programSha256:sha(raw),operations:program.ops.length,opcodeCounts:{xor:counts[0],multiply:counts[1],linear:counts[2],constant:counts[3]},usedInputWords:used,ignoredInputWords:MATRIX_AUDIT44.ignoredWords,noDeadOperations:true,maxWordFanout:maxFanout,linearGates,linearBasisChecks,canonicalRegenerationMatched:true,nativeCaseParity:rows,hostileProgramControls:hostile,standaloneGates:gates,standaloneAnds:ands,standaloneCiphertextBytes:16*ands,connectedGates:40837988+gates+1,connectedAnds:5152946+ands+1,connectedCiphertextBytes:16*(5152946+ands+1)}};
}

export function productWeightsMatrix44(z){
 fields([z],1,"matrix skip point");const pre=Array(65),post=Array(65);pre[0]=1n;post[64]=1n;
 for(let i=0;i<64;i++)pre[i+1]=multiply(pre[i],z^PHI[i]);
 for(let i=63;i>=0;i--)post[i]=multiply(z^PHI[i],post[i+1]);
 return PHI.map((_,i)=>multiply(multiply(pre[i],post[i+1]),DENOM_INV));
}

function denseEquality(point){
 fields(point,8,"equality point");
 return Array.from({length:256},(_,h)=>point.reduce((v,x,i)=>multiply(v,(h>>i&1)?x:1n^x),1n));
}

function literalAdjoint(plan,outputIds,rowWeights){
 const adj=Array(N+plan.gates).fill(0n);
 for(let i=0;i<N;i++)if(outputIds[i]!==ZERO)adj[outputIds[i]]^=rowWeights[i];
 for(let i=plan.gates-1;i>=0;i--){const value=adj[N+i];adj[plan.left[i]]^=value;adj[plan.right[i]]^=value;}
 return adj.slice(0,N);
}

// Caches only oracle values. Their keys include every field used to derive
// each value. Target, partial witness and unused packet fields stay separate.
export function createMatrixOracle44(forward){
 ck(forward.n===N&&forward.sha256===MATRIX_AUDIT44.plans.forward.sha256,"registered forward graph");
 const rowCache=new Map(),combCache=new Map();
 const remember=(cache,key,value,limit)=>{cache.set(key,value);if(cache.size>limit)cache.delete(cache.keys().next().value);return value;};
 return q=>{
  encodeMatrix44(q);
  const rowKey=F.wordsHex([q.skip,...q.row]);let marginals=rowCache.get(rowKey);
  if(!marginals){
   const lambda=productWeightsMatrix44(q.skip),high=denseEquality(q.row);
   const u=Array.from({length:N},(_,i)=>multiply(lambda[i%64],high[i>>6]));
   marginals=remember(rowCache,rowKey,forward.outputs.map(ids=>literalAdjoint(forward,ids,u)),4);
  }
  const combKey=rowKey+F.wordsHex([q.alpha,q.beta,...q.column]);let comb=combCache.get(combKey);
  if(!comb){
   const high=denseEquality(q.column),a=marginals[0],b=marginals[1];comb=Array(64).fill(0n);
   for(let col=0;col<N;col++){
    let value=multiply(q.alpha,a[col])^b[col];if(col===PIN)value^=q.beta;
    comb[col%64]^=multiply(value,high[col>>6]);
   }
   remember(combCache,combKey,comb,12);
  }
  const rhs=dot(comb,q.partial);return {comb:comb.slice(),rhs,accepted:rhs===q.target};
 };
}

function liveInputs(plan){
 const live=new Uint8Array(N+plan.gates);for(const ids of plan.outputs)for(const id of ids)if(id!==ZERO)live[id]=1;
 for(let i=plan.gates-1;i>=0;i--)if(live[N+i]){live[plan.left[i]]=1;live[plan.right[i]]=1;}
 return live.slice(0,N);
}

function sparseTensorAudit(live){
 const projections=Array.from({length:256},(_,mask)=>{
  const ids=new Set();for(let i=0;i<N;i++)if(live[i])ids.add(i%64+64*((i>>6)&mask));return ids;
 });
 const counts=projections.map(s=>s.size),remaining=Array(256).fill(0),next=Array(256).fill(-1);
 for(let mask=254;mask>=0;mask--){let best=Infinity;for(let bit=0;bit<8;bit++)if(!(mask>>bit&1)){
  const cost=counts[mask]+remaining[mask|1<<bit];if(cost<best){best=cost;next[mask]=bit;}
 }remaining[mask]=best;}
 const pop=x=>{let n=0;while(x){x&=x-1;n++;}return n;};
 let prefix=0,cost=remaining[0];for(let mask=1;mask<256;mask++){
  const candidate=(1<<pop(mask))-2+counts[mask]+remaining[mask];if(candidate<cost){prefix=mask;cost=candidate;}
 }
 let mask=prefix;const order=[],parents=[];
 while(mask!==255){const bit=next[mask];order.push(bit);parents.push(counts[mask]);mask|=1<<bit;}
 const shared=(1<<pop(prefix))-2,seed=counts[prefix];
 ck(prefix===248&&same(order,[1,2,0])&&shared===30&&seed===1472&&same(parents,[1472,2944,5883])&&cost===11801,"actual row-support tensor schedule");
 return {liveRows:counts[255],prefixMask:prefix,prefixBits:[3,4,5,6,7],remainingOrder:order,sharedEqualityProducts:shared,seedProducts:seed,expansionProducts:parents,totalProducts:cost,baselineProducts:16320,sharedAllProducts:11961,optimalityScope:"Minimum within the shared-prefix and one-coordinate expansion family."};
}

export function auditMatrixPlans44(planDir){
 const bytes=Object.fromEntries(Object.entries(MATRIX_AUDIT44.plans).map(([kind,p])=>[kind,boundedRead(join(planDir,p.file),4*1024*1024)]));
 const forward=parseMatrixDag44(bytes.forward,MATRIX_AUDIT44.plans.forward.sha256),balanced=parseMatrixDag44(bytes.balanced,MATRIX_AUDIT44.plans.balanced.sha256),rank=parseMatrixRank44(bytes.rank,MATRIX_AUDIT44.plans.rank.sha256);
 for(const [key,plan] of Object.entries({forward,balanced,rank}))ck(plan.bytes===MATRIX_AUDIT44.plans[key].bytes,"registered plan size "+key);
 ck(forward.gates===58810&&balanced.gates===88095&&rank.width===256&&rank.basis===19156&&rank.refs===70946,"registered public plan counts");
 const live=liveInputs(balanced);ck(live.every((used,i)=>used===Number(i<11707)),"balanced transpose live input rows");
 const tensor=sparseTensorAudit(live),active=rank.blocks.flatMap((terms,h)=>terms.length||h===45?[h]:[]);
 ck(same(active,[0,...Array.from({length:44},(_,i)=>i+2)]),"rank active slices");
 const count={phi8Weights:62,rowTensor:tensor.totalProducts,rankBasis:rank.basis,alphaSeed:64,innerTensor:384,outerEquality:62,activeSlices:active.length,pin:1};
 const rankBody=count.rankBasis+count.alphaSeed+count.innerTensor+count.outerEquality+count.activeSlices+count.pin;
 ck(rankBody===19712&&count.phi8Weights+count.rowTensor+rankBody===31575,"matrix field-product decomposition");
 return {forward,balanced,rank,bytes,receipt:{schema:"pqgc01b-matrix-plan-audit/v44",plans:Object.fromEntries(Object.entries({forward,balanced,rank}).map(([k,p])=>[k,{bytes:p.bytes,sha256:p.sha256}])),tensor,rank:{width:256,basis:rank.basis,refs:rank.refs,coefficientWordXors:rank.refs-rank.basis,activeSlices:active,alphaBeforeInnerTensor:true,interleaving:"even: alpha*z; odd: z",innerCoordinates:[0,1],outerCoordinates:[2,3,4,5,6,7],outerInitialPairUsesNoProduct:true,pinColumn:PIN,pinBlock:45,pinLocalColumn:186,pinCoefficientIndex:373,pinCoefficientUsesUnscaledZ:true},fieldProducts:{...count,rankBody,total:31575},balancedWordXors:balanced.gates,balancedBitXors:128*balanced.gates,coefficientBitXors:128*(rank.refs-rank.basis)}};
}

function parserControls(plans){
 const names=[];
 const rejects=(name,fn)=>{let rejected=false;try{fn();}catch{rejected=true;}ck(rejected,"hostile input accepted: "+name);names.push(name);};
 for(const [name,value] of [["short_packet",new Uint8Array(1487)],["long_packet",new Uint8Array(1489)]])rejects(name,()=>decodeMatrix44(value));
 for(const kind of ["forward","balanced"]){
  const original=plans.bytes[kind],digest=MATRIX_AUDIT44.plans[kind].sha256;
  rejects(kind+"_short_header",()=>parseMatrixDag44(original.subarray(0,39)));
  let b=Buffer.from(original);b[0]^=1;rejects(kind+"_magic",()=>parseMatrixDag44(b));
  b=Buffer.from(original);b.writeBigUInt64LE(150001n,16);rejects(kind+"_gate_cap",()=>parseMatrixDag44(b));
  b=Buffer.from(original);b.writeUInt32LE(N,40);rejects(kind+"_forward_reference",()=>parseMatrixDag44(b));
  b=Buffer.from(original);b.writeUInt32LE(b.readUInt32LE(40),44);rejects(kind+"_duplicate_operands",()=>parseMatrixDag44(b));
  rejects(kind+"_trailing_bytes",()=>parseMatrixDag44(Buffer.concat([original,Buffer.from([0])])));
  b=Buffer.from(original);b.writeUInt32LE(ZERO,b.length-8*N);parseMatrixDag44(b);
  rejects(kind+"_wellformed_source_substitution",()=>parseMatrixDag44(b,digest));
 }
 const original=plans.bytes.rank;
 let b=Buffer.from(original);b[0]^=1;rejects("rank_magic",()=>parseMatrixRank44(b));
 b=Buffer.from(original);b.writeBigUInt64LE(512n,8);rejects("rank_width",()=>parseMatrixRank44(b));
 b=Buffer.from(original);b.writeUInt32LE(513,24);rejects("rank_basis_bound",()=>parseMatrixRank44(b));
 b=Buffer.from(original);b.writeUInt32LE(512,28);rejects("rank_wrong_block_basis",()=>parseMatrixRank44(b));
 b=Buffer.from(original);b.writeUInt32LE(0,32);rejects("rank_empty_coefficient",()=>parseMatrixRank44(b));
 b=Buffer.from(original);b.writeUInt32LE(512,36);rejects("rank_reference_range",()=>parseMatrixRank44(b));
 rejects("rank_truncation",()=>parseMatrixRank44(original.subarray(0,original.length-1)));
 rejects("rank_trailing_bytes",()=>parseMatrixRank44(Buffer.concat([original,Buffer.from([0])])));
 b=Buffer.from(original);b.writeUInt32LE(1,36);parseMatrixRank44(b);
 rejects("rank_wellformed_source_substitution",()=>parseMatrixRank44(b,MATRIX_AUDIT44.plans.rank.sha256));
 return names;
}

function nativeGeometry(n){
 ck(n.schema==="pqgc01b-native-lincheck/v43"&&n.matrix_check===true,"native ordinary matrix success");
 ck(n.m===22&&n.k_skip===6&&n.n_log===8&&n.col_vars===14&&n.rounds===8&&n.n_skip===64,"native fixed matrix dimensions");
 ck(same(n.counts,[256])&&same(n.circuit_cols,[N])&&same(n.const_pin_cols,[PIN]),"native slot and pin geometry");
 ck(n.eta===null&&n.slot_offset===0&&n.slot_prefix===0&&n.slot_prefix_bits===0&&n.checks_linear_rows===false&&same(n.zeroed_word_cols,[])&&n.n_linear===0,"native matrix branch geometry");
}

export function auditNativeMatrix44(nativeDir,plans){
 const raw=boundedRead(join(nativeDir,"lincheck43.json"),1024*1024),native=JSON.parse(raw);nativeGeometry(native);
 const packet=F.wordsBytes(F.parseWords(native.matrix_words,93)),q=decodeMatrix44(packet),oracle=createMatrixOracle44(plans.forward),honest=oracle(q);
 ck(same(honest.comb,F.parseWords(native.matrix_comb_partial,64)),"independent native comb64");
 ck(honest.rhs===F.parseWords(native.matrix_rhs,1)[0]&&honest.accepted,"independent native matrix RHS and target");
 const caseBytes=boundedRead(join(nativeDir,"matrix44-cases.json"),262144),cases=JSON.parse(caseBytes);
 ck(cases.schema==="pqgc01b-native-matrix-cases/v44"&&cases.packet_words===93&&cases.native_read_words===84&&same(cases.ignored_packet_words,MATRIX_AUDIT44.ignoredWords),"native matrix cases schema");
 ck(Array.isArray(cases.cases)&&cases.cases.length===21&&cases.native_calls===27,"native matrix case count");
 const names=new Set(),rows=[];let accepted=0,ignored=0,wordChecks=64;
 for(const row of cases.cases){
  ck(typeof row.kind==="string"&&!names.has(row.kind),"unique native matrix case");names.add(row.kind);
  const words=F.parseWords(row.input_words,93),input=F.wordsBytes(words),point=decodeMatrix44(input),value=oracle(point);
  ck(same(value.comb,F.parseWords(row.comb_partial,64)),"native case comb64: "+row.kind);
  ck(value.rhs===F.parseWords(row.rhs,1)[0]&&point.target===F.parseWords(row.target,1)[0]&&value.accepted===row.accept,"native case endpoint: "+row.kind);
  if(row.kind.startsWith("ignored_packet_word_")){
   const index=Number(row.kind.slice("ignored_packet_word_".length));ck(MATRIX_AUDIT44.ignoredWords.includes(index),"registered ignored word");
   const expected=F.parseWords(native.matrix_words,93);expected[index]^=1n;
   ck(same(words,expected)&&same(value.comb,honest.comb)&&value.rhs===honest.rhs&&value.accepted,"ordinary matrix ignores packet word "+index);ignored++;
  }
  if(row.kind==="beta_zero"){
   const coefficient=denseEquality(q.column)[PIN>>6],want=Array(64).fill(0n);want[PIN%64]=multiply(q.beta,coefficient);
   ck(same(value.comb.map((v,i)=>v^honest.comb[i]),want),"pin contribution occupies comb58");
   ck((value.rhs^honest.rhs)===multiply(want[58],q.partial[58]),"pin contribution beta*eq(rr)[182]*z_partial58");
  }
  accepted+=Number(value.accepted);wordChecks+=64;
  rows.push({kind:row.kind,inputSha256:sha(input),combSha256:sha(F.wordsBytes(value.comb)),rhsSha256:sha(F.wordBytes(value.rhs)),targetRecomputed:row.target_recomputed,accepted:value.accepted});
 }
 ck(accepted===17&&ignored===9,"native acceptance and ignored-field invariance counts");
 const certificateBytes=boundedRead(join(nativeDir,"matrix44-certification.json"),65536),certificate=JSON.parse(certificateBytes);
 ck(certificate.schema==="pqgc01b-native-matrix-certification/v44"&&certificate.ordinary_matrix_check_preserved===true,"native matrix certification schema");
 for(const [name,value] of Object.entries({width:N,forward_word_xors:58810,forward_symbolic_rows:32768,balanced_word_xors:88095,balanced_symbolic_columns:32768,rank_width:256,rank_basis:19156,rank_refs:70946,rank_symbolic_forms:32768,malformed_plan_controls:9,matrix_cases:21,native_calls:27,accepted_cases:17,rejected_cases:4,ignored_word_invariance_cases:9}))ck(certificate[name]===value,"native matrix certification: "+name);
 return {q,packet,oracle,honest,cases:cases.cases,receipt:{nativeCaptureSha256:sha(raw),nativeCasesSha256:sha(caseBytes),nativeCertificateSha256:sha(certificateBytes),cases:rows,caseCount:rows.length,acceptedCases:accepted,rejectedCases:rows.length-accepted,ignoredWordInvarianceCases:ignored,nativeCalls:27,combWordChecks:wordChecks,forwardSymbolicRows:32768,balancedSymbolicColumns:32768,rankSymbolicForms:32768,nativeMalformedPlanControls:9,allNativeCombWordsMatched:true,allNativeRhsAndAcceptanceMatched:true,pinContributionMatched:true,ordinaryCheckPreserved:true}};
}

export async function matrixControls44(nativeDir,planDir,programPath){
 const plans=auditMatrixPlans44(planDir),native=auditNativeMatrix44(nativeDir,plans),hostile=parserControls(plans);
 const program=programPath?await auditMatrixProgram44(programPath,plans,native):null;
 for(let i=0;i<64;i++)ck(productWeightsMatrix44(PHI[i]).every((x,j)=>x===BigInt(i===j)),"matrix Phi8 node indicator "+i);
 const sources=["matrix_controls_v44.mjs","matrix_program_v44.mjs","zerocheck_controls_v42.mjs","dag_contract.rs","rank_contract.rs","tensor_contract.rs","matrix_dag_probe.mjs","matrix_balanced_probe.mjs","matrix_rank_probe.mjs","matrix_capture_v44.rs","native_matrix_v44.rs","capture_native_v44_receipt.py"];
 return {schema:"pqgc01b-matrix-controls/v44",scope:"Ordinary fixed MatrixAssertion::check evaluated through an independent dense tensor and literal adjoint of the native-certified forward graph. Physical gate execution is recorded separately.",sourceSha256:Object.fromEntries(sources.map(name=>[name,sha(readFileSync(new URL(name,import.meta.url)))])),packet:{words:93,bytes:1488,nativeReadWords:84,ignoredWords:MATRIX_AUDIT44.ignoredWords,connectedBitStart:54089,connectedBitEnd:65993,mapping:[{name:"alpha",first:0,count:1},{name:"beta",first:1,count:1},{name:"Phi8 skip point",first:2,count:1},{name:"row coordinates",first:3,count:8},{name:"reversed lincheck column coordinates",first:11,count:8},{name:"partial witness",first:19,count:64},{name:"unused pin point",first:83,count:8},{name:"unused pin evaluation",first:91,count:1},{name:"target",first:92,count:1}]},plans:plans.receipt,native:native.receipt,program:program?.receipt??null,hostileParserControls:hostile,phi8NodeIndicators:64,assertions:{exactOrdinaryCheckEquality:true,forwardOracleIndependentOfBalancedAndRank:true,allPublicPlansPinned:true,nativeAllFormsCertified:true,allNativeComb64AndRhsMatched:true,allNineUnusedPacketWordsInvariant:true,constantPinLocalizedAndMatched:true,sourceSubstitutionRejected:true,phi8SNodeDomainVerified:true,reportedMatrixEvaluationsUnusedByOrdinaryCheck:true},limits:["The matrix packet is a verifier intermediate. Standalone equality accepts a recomputed target for changed inputs; the connected V43 derivation binds those inputs.","Nine packet words describe pin bookkeeping used by other verifier routes. Ordinary MatrixAssertion::check leaves them unused.","The public plans belong to this fixed matrix geometry and require the pinned sources plus owning-CSC certificates.","These controls and native receipts are diagnostics. Physical execution and proof obligations outside the matrix check have separate records."]};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 ck(process.argv.length===4||process.argv.length===5,"usage: matrix_controls_v44.mjs NATIVE_DIR PLAN_DIR [PROGRAM_JSON]");
 console.log(JSON.stringify(await matrixControls44(...process.argv.slice(2)),null,2));
}
