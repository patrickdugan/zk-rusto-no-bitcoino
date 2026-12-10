// Independent arithmetic oracle for the pinned Phi8 zerocheck verifier.
// Product-form Lagrange weights, literal round formulas, and Fermat inversion
// keep these controls independent of the affine and batch-inverse circuit.
import {readFileSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {join} from "node:path";
import {Z42,PHI_BASIS42,FRIENDLY42,input42,words42,referenceZerocheck42} from "./zerocheck_v42.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);};
const MASK=(1n<<128n)-1n,P=(1n<<128n)|0x87n;
const sha=b=>createHash("sha256").update(b).digest("hex");
const BASIS=[
 0x00000000000000000000000000000001n,0x0dcb364640a222fe6b8330483c2e9849n,
 0x3d5bd35c94646a247573da4a5f7710edn,0x6d58c4e181f9199f41a12db1f974f3acn,
 0xa72ec17764d7ced55e2f716f4ede412fn,0x4d52354a3a3d8c865cb10fbabcf00118n,
 0x553e92e8bc0ae9a795ed1f57f3632d4dn,0x93252331bf042b11512625b1f09fa87en
];
const FRIENDLY=[
 0x1cf7a0fe8922c83fd8a5ae31928b4da1n,0xffdb65d9987f058ca0415e708193f42an,
 0x44020450758a036626cb812e5dc6f8a5n,0xffffffffffffffffffffffffffffff83n,
 0x5555555555555555555555555555557fn,0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeee9an,
 0xd3d3d3d3d3d3d3d3d3d3d3d3d3d3d3b9n
];
const PHI=Array.from({length:256},(_,a)=>BASIS.reduce((v,b,i)=>v^((a>>i&1)?b:0n),0n));
const numHex=x=>x.toString(16).padStart(32,"0");
function mul(a,b){let z=0n;while(b){if(b&1n)z^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return z;}
const inverseCache=new Map([[0n,0n],[1n,1n]]);
function inverse(x){if(inverseCache.has(x))return inverseCache.get(x);let p=x,e=MASK-1n,v=1n;while(e){if(e&1n)v=mul(v,p);p=mul(p,p);e>>=1n;}inverseCache.set(x,v);return v;}
const wordBytes=x=>Uint8Array.from({length:16},(_,i)=>Number(x>>BigInt(8*i)&255n));
const wordsBytes=a=>Uint8Array.from(a.flatMap(x=>[...wordBytes(x)]));
const wordsHex=a=>Buffer.from(wordsBytes(a)).toString("hex");
function parseWords(s,n){ck(typeof s==="string"&&s.length===32*n&&/^[0-9a-f]*$/.test(s),"canonical F128 word encoding");const bytes=Buffer.from(s,"hex");return Array.from({length:n},(_,i)=>{let v=0n;for(let j=0;j<16;j++)v|=BigInt(bytes[16*i+j])<<BigInt(8*j);return v;});}
const eqWords=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
function fieldWords(a,n,name){ck(Array.isArray(a)&&a.length===n&&a.every(x=>typeof x==="bigint"&&x>=0n&&x<=MASK),"field vector: "+name);}

// The denominators depend only on the public node set. Prefix/suffix products
// evaluate the textbook product excluding node i, including at every node.
const denominators=[6,7].map(d=>PHI.slice(1,1<<d).reduce(mul,1n));
const denominatorInverses=denominators.map(inverse),weightCache=new Map();
function productWeights(z,combined){
 const key=String(z)+"/"+Number(combined);if(weightCache.has(key))return weightCache.get(key);
 const nodes=combined?PHI.slice(0,128):PHI.slice(64,128),n=nodes.length,pre=Array(n+1),suf=Array(n+1);
 pre[0]=1n;suf[n]=1n;
 for(let i=0;i<n;i++)pre[i+1]=mul(pre[i],z^nodes[i]);
 for(let i=n-1;i>=0;i--)suf[i]=mul(z^nodes[i],suf[i+1]);
 const invd=denominatorInverses[+combined],out=nodes.map((_,i)=>mul(mul(pre[i],suf[i+1]),invd));
 const selected=combined?out.slice(64):out;weightCache.set(key,selected);return selected;
}
function interpolation(values,z,combined=false){fieldWords(values,64,"interpolation values");const w=productWeights(z,combined);return values.reduce((v,x,i)=>v^mul(w[i],x),0n);}

export function zerocheckOracle42(q){
 for(const [name,n] of [["ab",64],["c",64],["pairs",32],["final",3],["outer",9],["rho",16]])fieldWords(q[name],n,name);
 fieldWords([q.z],1,"z");
 const abLambda=interpolation(q.ab,q.z),computedC=interpolation(q.c,q.z),combined=interpolation(q.ab.map((a,i)=>a^q.c[i]),q.z,true);
 const rRest=FRIENDLY.concat(q.outer),running=[combined^computedC],g0=[],inverses=[];
 for(let i=0;i<16;i++){
  const eq=rRest[i],onePlusEq=1n^eq,g1=q.pairs[2*i],gInf=q.pairs[2*i+1],rho=q.rho[i],onePlusRho=1n^rho;
  const reciprocal=inverse(onePlusEq),g=mul(running[i]^mul(eq,g1),reciprocal);
  inverses.push(reciprocal);g0.push(g);
  running.push(mul(g,onePlusRho)^mul(g1,rho)^mul(mul(gInf,rho),onePlusRho));
 }
 const finalProduct=mul(q.final[0],q.final[1]),cOk=computedC===q.final[2],abOk=running[16]===finalProduct;
 return {abLambda,computedC,combined,running,g0,inverses,finalProduct,cOk,abOk,ok:cOk&&abOk,claim:{z:q.z,mlv:q.rho.slice(),rRest,a:q.final[0],b:q.final[1],c:q.final[2]}};
}

function auditPublicConstants(nativePath){
 const raw=readFileSync(nativePath),p=JSON.parse(raw);
 ck(p.schema==="pqgc01b-zerocheck-public/v42","native public schema");
 ck(eqWords(parseWords(p.phi8_basis,8),BASIS),"native Phi8 basis");
 ck(eqWords(parseWords(p.friendly,7),FRIENDLY),"native friendly constants");
 const pairs=[denominators[0],denominatorInverses[0],denominators[1],denominatorInverses[1]];
 ck(eqWords(parseWords(p.denominator_pairs,4),pairs),"native interpolation denominator constants");
 ck(FRIENDLY[0]===PHI[0xf7]&&FRIENDLY[1]===PHI[0x53]&&FRIENDLY[2]===PHI[0xb5],"friendly subfield embedding");
 for(let i=0;i<4;i++){const g=1n<<BigInt(1<<i);ck(FRIENDLY[3+i]===mul(g,inverse(g^1n)),"friendly GHASH ratio");}
 return {upstream:"d5050a6baaccec3270c0609dd74c9f8d75dd5f24",phi8Basis:BASIS.map(numHex),friendly:FRIENDLY.map(numHex),denominatorPairs:pairs.map(numHex),nativePublicSha256:sha(raw),nativePublicConstantsMatched:true};
}

function auditNativeArithmetic(nativePath){
 const raw=readFileSync(nativePath),n=JSON.parse(raw);
 ck(n.schema==="pqgc01b-native-zerocheck/v42"&&n.m===22&&n.k_skip===6&&n.n_inner===7&&n.rounds===16,"native zerocheck geometry");
 const q={ab:parseWords(n.round1_ab,64),c:parseWords(n.round1_c,64),pairs:parseWords(n.round_pairs,32),final:[...parseWords(n.final_a,1),...parseWords(n.final_b,1),...parseWords(n.final_c,1)],z:parseWords(n.z,1)[0],outer:parseWords(n.r_outer,9),rho:parseWords(n.round_rhos,16)},o=zerocheckOracle42(q);
 ck(o.ok,"native proof arithmetic acceptance");
 for(const [name,want] of [["computed_c",[o.computedC]],["combined_at_z",[o.combined]],["running_claims",o.running],["g0s",o.g0],["round_inverses",o.inverses],["final_product",[o.finalProduct]],["claim_z",[q.z]],["claim_mlv",q.rho],["claim_r_rest",o.claim.rRest],["claim_a",[q.final[0]]],["claim_b",[q.final[1]]],["claim_c",[q.final[2]]]])ck(eqWords(parseWords(n[name],want.length),want),"independent native arithmetic: "+name);
 ck(eqWords(parseWords(n.r_all,22),parseWords(n.r_skip,6).concat(o.claim.rRest)),"native equality-point assembly");
 const nodes=parseWords(n.node_points,128),nodeC=parseWords(n.node_c,128),nodeCombined=parseWords(n.node_combined,128),combinedValues=q.ab.map((v,i)=>v^q.c[i]);
 ck(eqWords(nodes,PHI.slice(0,128)),"native node order");
 for(let i=0;i<128;i++){
  ck(interpolation(q.c,nodes[i])===nodeC[i]&&interpolation(combinedValues,nodes[i],true)===nodeCombined[i],"native interpolation at node "+i);
  if(i<64)ck(nodeCombined[i]===0n,"zero prescribed on S");
  else ck(nodeC[i]===q.c[i-64]&&nodeCombined[i]===combinedValues[i-64],"Lambda indicator selection");
 }
 const points=parseWords(n.extra_probe_points,6),extraC=parseWords(n.extra_probe_c,6),extraCombined=parseWords(n.extra_probe_combined,6);
 ck(eqWords(points,[q.z,2n,3n,1n<<127n,MASK,PHI[128]]),"native generic probe points");
 for(let i=0;i<6;i++)ck(interpolation(q.c,points[i])===extraC[i]&&interpolation(combinedValues,points[i],true)===extraCombined[i],"native generic interpolation probe "+i);
 ck(parseWords(n.zero_inverse,1)[0]===0n&&parseWords(n.eq_one_g0,1)[0]===0n&&inverse(0n)===0n,"native totalized zero inverse");
 const zeroMask=o.inverses.reduce((mask,v,i)=>mask|(v===0n?1<<i:0),0);
 ck(n.zero_denominator_mask===zeroMask,"native denominator-zero mask");
 return {input:q,oracle:o,receipt:{nativeCaptureSha256:sha(raw),nativeArithmeticAccepted:true,nativeScalarDiagnostics:52,nativeClaimWords:36,nodePoints:128,genericPoints:6,interpolationValueChecks:268,zeroDenominatorMask:zeroMask,nativeZeroInverseMatched:true,claimWordSha256:sha(wordsBytes([q.z,...q.rho,...o.claim.rRest,...q.final]))}};
}

function cloneInput(q){return {ab:q.ab.slice(),c:q.c.slice(),pairs:q.pairs.slice(),final:q.final.slice(),z:q.z,outer:q.outer.slice(),rho:q.rho.slice()};}
function repairedPoint(q,z){
 const a=cloneInput(q);a.z=z;a.final=[1n,0n,0n];const r=zerocheckOracle42(a);
 a.final=[1n,r.running[16],r.computedC];ck(zerocheckOracle42(a).ok,"repaired standalone arithmetic fixture");return a;
}
export function zerocheckEdgeCases42(q){
 const cases=[{name:"native_honest",input:cloneInput(q),accepted:true}];
 for(const [name,mutate] of [
  ["final_c_one_bit",x=>{x.final[2]^=1n;}],
  ["final_a_one_bit",x=>{x.final[0]^=1n;}],
  ["round1_ab_one_bit",x=>{x.ab[0]^=1n;}],
  ["last_infinity_message_one_bit",x=>{x.pairs[31]^=1n;}]
 ]){const x=cloneInput(q);mutate(x);ck(!zerocheckOracle42(x).ok,"native one-bit arithmetic control: "+name);cases.push({name,input:x,accepted:false});}
 for(const [name,z] of [["s_first_node",PHI[0]],["s_last_node",PHI[63]],["lambda_first_node",PHI[64]],["lambda_last_node",PHI[127]],["outside_phi8_node",PHI[128]]])cases.push({name,input:repairedPoint(q,z),accepted:true});
 // Native inv(0)=0 discards the numerator at r_eq=1. Each vector below has
 // numerator one in that round and rho zero, and the native final check accepts.
 // This detects an added equation (1+r_eq)*g0=numerator at the zero divisor.
 for(let j=0;j<10;j++){
  const a={ab:Array(64).fill(0n),c:Array(64).fill(0n),pairs:Array(32).fill(0n),final:[0n,1n,0n],z:2n,outer:Array(9).fill(0n),rho:Array(16).fill(0n)};
  const indices=j===9?Array.from({length:9},(_,i)=>i):[j];
  for(const i of indices){a.outer[i]=1n;a.pairs[2*(7+i)]=1n;}
  const r=zerocheckOracle42(a);ck(r.ok&&indices.every(i=>r.inverses[7+i]===0n&&r.g0[7+i]===0n&&r.running[7+i]===0n),"zero divisor with nonzero numerator");
  cases.push({name:j===9?"all_outer_denominators_zero":"outer_denominator_zero_"+j,input:a,accepted:true,zeroMask:indices.reduce((m,i)=>m|(1<<(7+i)),0)});
 }
 ck(cases.length===20,"edge fixture count");return cases;
}

function encodeInput(q){return wordsBytes([...q.ab,...q.c,...q.pairs,...q.final,...q.outer,q.z,...q.rho]);}
function decodeInput(bytes){
 ck(bytes.length===3024,"standalone oracle input width");const w=parseWords(Buffer.from(bytes).toString("hex"),189);
 return {ab:w.slice(0,64),c:w.slice(64,128),pairs:w.slice(128,160),final:w.slice(160,163),outer:w.slice(163,172),z:w[172],rho:w.slice(173)};
}
function outputOracle(q,o){
 const claim=[q.z,...q.rho,...o.claim.rRest,q.final[0],q.final[1],o.computedC];
 const words=[o.computedC,o.combined,...o.running,...o.g0,o.finalProduct,...o.inverses,...claim];
 ck(words.length===88,"independent arithmetic output words");const out=new Uint8Array(Math.ceil(11267/8));
 [o.ok,o.cOk,o.abOk].forEach((x,i)=>{out[0]|=+x<<i;});
 for(let j=0;j<88;j++)for(let i=0;i<128;i++){const at=3+128*j+i;out[at>>3]|=Number(words[j]>>BigInt(i)&1n)<<(at&7);}
 return out;
}
const sameBytes=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
function referenceControl(q){
 const bytes=encodeInput(q),o=zerocheckOracle42(q),r=referenceZerocheck42(bytes),expected=outputOracle(q,o);
 ck(r.ok===o.ok&&r.cEqual===o.cOk&&r.abEqual===o.abOk&&sameBytes(r.output,expected),"independent full arithmetic output");
 ck(sameBytes(input42(parseWords(Buffer.from(bytes).toString("hex"),189)),bytes)&&eqWords(words42(bytes),parseWords(Buffer.from(bytes).toString("hex"),189)),"standalone field serialization parity");
 return {input:bytes,expected,oracle:o};
}
function replayArithmetic42(path,expectedHash,inputs){
 ck(/^[0-9a-f]{64}$/.test(expectedHash)&&inputs.length>0&&inputs.every(x=>x.length===3024),"arithmetic replay arguments");
 const outputs=[];let gateChecks=0,andChecks=0;
 for(let first=0;first<inputs.length;first+=16){
  const lanes=inputs.slice(first,first+16),mask=(1<<lanes.length)-1,fd=openSync(path,"r"),head=Buffer.alloc(24+4*11267),digest=createHash("sha256");
  let gates=0,count=0,w;
  function exact(bytes,offset){let at=0;while(at<bytes.length){const n=readSync(fd,bytes,at,bytes.length-at,offset+at);ck(n>0,"short arithmetic netlist read");at+=n;}}
  try{
   exact(head,0);digest.update(head);
   ck(head.subarray(0,8).toString("ascii")==="PQGCPB01"&&head.readUInt32LE(8)===24192&&head.readUInt32LE(12)===11267&&head.readUInt32LE(20)===144498,"registered standalone arithmetic header");
   gates=head.readUInt32LE(16);ck(gates===5218269&&fstatSync(fd).size===head.length+12*gates,"bounded arithmetic netlist size");
   w=new Uint16Array(24192+2+gates);w[1]=mask;
   for(let i=0;i<24192;i++){let v=0;for(let l=0;l<lanes.length;l++)v|=((lanes[l][i>>3]>>(i&7))&1)<<l;w[i+2]=v;}
   const buf=Buffer.alloc(12*65536);
   for(let at=0;at<gates;){const n=Math.min(65536,gates-at),b=buf.subarray(0,12*n);exact(b,head.length+12*at);digest.update(b);
    for(let j=0;j<n;j++){const a=b.readUInt32LE(12*j),c=b.readUInt32LE(12*j+4),t=b.readUInt32LE(12*j+8),id=24194+at+j;ck(a<id&&c<id&&t<=1,"arithmetic gate topology");w[id]=t?w[a]&w[c]:w[a]^w[c];count+=t;}
    at+=n;
   }
   ck(fstatSync(fd).size===head.length+12*gates,"arithmetic netlist unchanged");
  }finally{closeSync(fd);}
  ck(digest.digest("hex")===expectedHash&&count===144498,"arithmetic netlist hash and AND count");
  const ids=Array.from({length:11267},(_,i)=>head.readUInt32LE(24+4*i));ck(ids.every(x=>x<w.length),"arithmetic output wire bounds");
  for(let l=0;l<lanes.length;l++){const a=new Uint8Array(Math.ceil(11267/8));for(let i=0;i<11267;i++)a[i>>3]|=((w[ids[i]]>>l)&1)<<(i&7);outputs.push(a);}
  gateChecks+=gates;andChecks+=count;
 }
 return {outputs,gateChecks,andChecks};
}

export function zerocheckControls42(nativeDir,arithmeticDir,netlistHash){
 ck(Z42.inputs===24192&&Z42.inputWords===189&&Z42.outputs===11267&&Z42.outerWord===163&&Z42.zWord===172&&Z42.rhoWord===173&&Z42.diagnosticWords===52&&Z42.claimWords===36,"registered arithmetic API");
 ck(eqWords(PHI_BASIS42,BASIS)&&eqWords(FRIENDLY42,FRIENDLY),"circuit public constants match independent pinned values");
 const constants=auditPublicConstants(join(nativeDir,"zerocheck42-public.json")),native=auditNativeArithmetic(join(nativeDir,"zerocheck42.json"));
 const edges=zerocheckEdgeCases42(native.input).map(x=>({...x,...referenceControl(x.input)}));
 for(const x of edges)ck(x.oracle.ok===x.accepted,"edge case acceptance: "+x.name);
 const points=PHI.slice(0,128).concat([native.input.z,2n,3n,1n<<127n,MASK,PHI[128]]);
 for(const z of points){const q=cloneInput(native.input);q.z=z;referenceControl(q);}
 const stored=JSON.parse(readFileSync(join(arithmeticDir,"zerocheck-fixtures.json"),"utf8"));
 ck(stored.schema==="pqgc01b-zerocheck-fixtures/v42"&&stored.mode==="zerocheck"&&stored.rows.length===16,"stored arithmetic fixture schema");
 const saved=stored.rows.map((x,i)=>{
  ck(x.trial===i&&typeof x.kind==="string"&&[0,1].includes(x.accept),"stored fixture identity");
  const words=parseWords(x.input_hex,189),input=wordsBytes(words),expected=Uint8Array.from(Buffer.from(x.output_hex,"hex"));
  ck(expected.length===1409&&/^[0-9a-f]{2818}$/.test(x.output_hex)&&expected.at(-1)<8,"stored canonical output encoding");
  ck(sha(input)===x.input_sha256&&sha(expected)===x.expected_output_sha256,"stored fixture content hashes");
  const checked=referenceControl(decodeInput(input));
  ck(sameBytes(expected,checked.expected)&&+checked.oracle.ok===x.accept&&+checked.oracle.cOk===x.c_equal&&+checked.oracle.abOk===x.ab_equal,"stored fixture independent arithmetic parity");
  return {name:x.kind,...checked};
 });
 const all=edges.concat(saved),physical=replayArithmetic42(join(arithmeticDir,"zerocheck.pqgcpb"),netlistHash,all.map(x=>x.input));
 for(let i=0;i<all.length;i++)ck(sameBytes(physical.outputs[i],all[i].expected),"physical arithmetic edge parity: "+all[i].name);
 const cFlip=edges.find(x=>x.name==="final_c_one_bit"),honest=edges[0];
 ck(!cFlip.oracle.cOk&&cFlip.oracle.abOk&&eqWords(cFlip.oracle.running,honest.oracle.running)&&eqWords(cFlip.oracle.g0,honest.oracle.g0),"final C equality isolates the unobserved proof field");
 let outputDifference=0;for(let i=0;i<11267;i++)outputDifference+=((cFlip.expected[i>>3]^honest.expected[i>>3])>>(i&7))&1;
 ck(outputDifference===2,"final C changes only acceptance and C-equality output flags");
 const names=["zerocheck_v42.mjs","batch_inverse_v42.mjs"],sources=Object.fromEntries(names.map(name=>[name,sha(readFileSync(new URL(name,import.meta.url)))]));
 return {schema:"pqgc01b-zerocheck-controls/v42",scope:"Fixed Phi8 zerocheck arithmetic. Independent product-weight interpolation, literal native round formulas, Fermat totalized inverse, exact public constants, and physical standalone edge replay.",inputs:24192,outputs:11267,gates:5218269,ands:144498,netlistSha256:netlistHash,sourceSha256:sources,publicConstants:constants,native:native.receipt,referencePointCases:points.length,referencePointOutputBitChecks:points.length*11267,savedFixtureCases:saved.length,physicalCases:all.length,physicalGateChecks:physical.gateChecks,physicalAndChecks:physical.andChecks,physicalOutputBitChecks:all.length*11267,physicalAccepted:all.filter(x=>x.oracle.ok).length,edges:edges.map((x,i)=>({name:x.name,accepted:x.oracle.ok,cEqual:x.oracle.cOk,abEqual:x.oracle.abOk,zeroDenominatorMask:x.oracle.inverses.reduce((m,v,j)=>m|(v===0n?1<<j:0),0),inputSha256:sha(x.input),outputSha256:sha(physical.outputs[i])})),savedFixtureKinds:saved.map(x=>x.name),assertions:{nativePublicConstantsMatched:true,nativeAllIntermediateValuesMatched:true,all128NodesAndSixGenericPointsMatched:true,allSavedFixturesMatchedIndependentOracle:true,allPhysicalEdgeOutputsMatched:true,allNineZeroDivisorPositionsChecked:true,allZeroDivisorsTogetherChecked:true,nonzeroNumeratorWithZeroDivisorMatchesNative:true,finalCMutationChangesOnlyTwoArithmeticFlags:true,allFourArithmeticMutationsRejected:true}};
}

export const independentField42={mul,inverse,interpolation,productWeights,phi:PHI,basis:BASIS,friendly:FRIENDLY,wordBytes,wordsBytes,wordsHex,parseWords};
export const independentNativeAudit42={publicConstants:auditPublicConstants,arithmetic:auditNativeArithmetic};

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 ck(process.argv.length===5,"usage: zerocheck_controls_v42.mjs NATIVE_DIR ARITHMETIC_DIR EXPECTED_NETLIST_SHA256");
 console.log(JSON.stringify(zerocheckControls42(...process.argv.slice(2)),null,2));
}
