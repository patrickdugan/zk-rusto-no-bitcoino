// Independent checks of the fixed union lincheck derivation. The oracle uses
// product-form Lagrange weights and the literal native three-product update.
// The exported inputs to the ordinary matrix check remain a pending obligation.
import {readFileSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {createHash} from "node:crypto";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {independentField42 as F} from "./zerocheck_controls_v42.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);};
const MASK=(1n<<128n)-1n,NI=16256,NO=20864,INPUT_WORDS=127,OUTPUT_WORDS=163;
const sha=b=>createHash("sha256").update(b).digest("hex");
const same=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
const nodeSet=F.phi.slice(0,64),denominator=nodeSet.slice(1).reduce(F.mul,1n),inverseDenominator=F.inverse(denominator),weightCache=new Map();
function fields(a,n,name){ck(Array.isArray(a)&&a.length===n&&a.every(x=>typeof x==="bigint"&&x>=0n&&x<=MASK),"F128 vector "+name);}

export function productWeights43(z){
 fields([z],1,"interpolation point");if(weightCache.has(z))return weightCache.get(z);
 const pre=Array(65),post=Array(65);pre[0]=1n;post[64]=1n;
 for(let i=0;i<64;i++)pre[i+1]=F.mul(pre[i],z^nodeSet[i]);
 for(let i=63;i>=0;i--)post[i]=F.mul(z^nodeSet[i],post[i+1]);
 const weights=nodeSet.map((_,i)=>F.mul(F.mul(pre[i],post[i+1]),inverseDenominator));
 weightCache.set(z,weights);return weights;
}
function dot(a,b){ck(a.length===b.length,"inner product width");return a.reduce((v,x,i)=>v^F.mul(x,b[i]),0n);}
export function decodeLincheck43(bytes){
 ck(bytes.length===2032,"lincheck oracle input bytes");const w=F.parseWords(Buffer.from(bytes).toString("hex"),INPUT_WORDS);
 return {pairs:w.slice(0,16),partial:w.slice(16,80),claim:w.slice(80,116),alpha:w[116],beta:w[117],rhos:w.slice(118,126),skip:w[126]};
}
export function encodeLincheck43(q){return F.wordsBytes([...q.pairs,...q.partial,...q.claim,q.alpha,q.beta,...q.rhos,q.skip]);}
function clone(q){return {pairs:q.pairs.slice(),partial:q.partial.slice(),claim:q.claim.slice(),alpha:q.alpha,beta:q.beta,rhos:q.rhos.slice(),skip:q.skip};}

export function lincheckOracle43(q){
 for(const [key,n] of [["pairs",16],["partial",64],["claim",36],["rhos",8]])fields(q[key],n,key);
 fields([q.alpha,q.beta,q.skip],3,"scalar inputs");
 const unpinTarget=F.mul(q.alpha,q.claim[33])^q.claim[34],running=[unpinTarget^q.beta],e0s=[],c1s=[];
 for(let i=0;i<8;i++){
  const e1=q.pairs[2*i],inf=q.pairs[2*i+1],r=q.rhos[i],e0=running[i]^e1,c1=e0^e1^inf;
  e0s.push(e0);c1s.push(c1);running.push(F.mul(F.mul(inf,r),r)^F.mul(c1,r)^e0);
 }
 const rr=q.rhos.slice().reverse(),xInner=[q.claim[1],...q.claim.slice(10,17)],xOuter=q.claim.slice(2,10),lambda=productWeights43(q.skip),w=dot(lambda,q.partial);
 const abClaim=[q.skip,rr[0],...xOuter,...rr.slice(1),w],cClaim=[q.claim[0],...q.claim.slice(17,33),q.claim[35]];
 const matrix=[q.alpha,q.beta,q.claim[0],...xInner,...rr,...q.partial,...xOuter,1n,running[8]];
 const words=[...running,w,...rr,...xInner,...xOuter,...abClaim,...cClaim,...matrix];
 ck(xInner.length===8&&xOuter.length===8&&abClaim.length===18&&cClaim.length===18&&matrix.length===93&&words.length===OUTPUT_WORDS,"lincheck output geometry");
 return {unpinTarget,running,e0s,c1s,rr,xInner,xOuter,lambda,w,abClaim,cClaim,matrix,words,output:F.wordsBytes(words)};
}

export function auditNativeLincheck43(path){
 const raw=readFileSync(path),n=JSON.parse(raw);ck(n.schema==="pqgc01b-native-lincheck/v43","native lincheck schema");
 const input=F.wordsBytes(F.parseWords(n.input_words,INPUT_WORDS)),q=decodeLincheck43(input),o=lincheckOracle43(q);
 ck(same(F.parseWords(n.output_words,OUTPUT_WORDS),o.words),"native complete lincheck output");
 const checks=[
  ["round_pairs",q.pairs],["z_partial",q.partial],["input_claim",q.claim],["x_ab_z",[q.claim[0]]],
  ["x_inner_rest",o.xInner],["x_outer",o.xOuter],["alpha",[q.alpha]],["beta",[q.beta]],["pin_eval",[1n]],
  ["unpin_target",[o.unpinTarget]],["target",[o.running[0]]],["running_claims",o.running],["round_e0s",o.e0s],["round_c1s",o.c1s],
  ["round_rhos",q.rhos],["rr",o.rr],["lambda",o.lambda],["claim_skip",[q.skip]],["claim_rr",o.rr],["claim_w",[o.w]],
  ["outgoing_ab",o.abClaim],["outgoing_c",o.cClaim],["ring_ab",o.abClaim],["ring_c",o.cClaim]
 ];
 for(const [key,want] of checks)ck(same(F.parseWords(n[key],want.length),want),"independent native value "+key);
 if(n.matrix_words!==undefined)ck(same(F.parseWords(n.matrix_words,93),o.matrix),"native canonical matrix assertion");
 const nodes=F.parseWords(n.node_points,64),values=F.parseWords(n.node_w,64);ck(same(nodes,nodeSet)&&same(values,q.partial),"native interpolation node indicators");
 for(let i=0;i<64;i++){
  const weights=productWeights43(nodes[i]);ck(weights.every((w,j)=>w===BigInt(i===j)),"product-weight node indicator "+i);
  ck(dot(weights,q.partial)===values[i],"native interpolation node value "+i);
 }
 const points=F.parseWords(n.extra_probe_points,6),extra=F.parseWords(n.extra_probe_w,6);
 ck(same(points,[q.skip,2n,3n,1n<<127n,MASK,F.phi[128]]),"native extra interpolation points");
 for(let i=0;i<points.length;i++)ck(dot(productWeights43(points[i]),q.partial)===extra[i],"native generic interpolation "+i);
 const comb=F.parseWords(n.matrix_comb_partial,64),rhs=F.parseWords(n.matrix_rhs,1)[0];
 ck(dot(comb,q.partial)===rhs&&rhs===o.running[8],"native real matrix endpoint");
 return {input,q,oracle:o,receipt:{nativeCaptureSha256:sha(raw),completeOutputWords:OUTPUT_WORDS,namedFieldWordChecks:checks.reduce((s,x)=>s+x[1].length,0),nodePoints:64,genericPoints:6,allNodeIndicatorsMatched:true,realMatrixEndpointScalarMatched:true,realMatrixEndpointScope:"Captured native comb contraction is an oracle value. The V43 physical circuit exports the obligation for a later matrix discharge.",inputSha256:sha(input),outputSha256:sha(o.output)}};
}

export function lincheckEdgeCases43(q){
 const cases=[{name:"native_honest",q:clone(q)}],add=(name,fn)=>{const x=clone(q);fn(x);cases.push({name,q:x});};
 for(const [name,key,value] of [["alpha_zero","alpha",0n],["alpha_one","alpha",1n],["beta_zero","beta",0n],["beta_one","beta",1n]])add(name,x=>{x[key]=value;});
 for(let i=0;i<8;i++)for(const value of [0n,1n])add("rho_"+i+"_"+value,x=>{x.rhos[i]=value;});
 for(let i=0;i<16;i++)add("round_message_bit_"+i,x=>{x.pairs[i]^=1n;});
 for(const i of [0,63])add("partial_bit_"+i,x=>{x.partial[i]^=1n;});
 for(const [name,i] of [["zc_a",33],["zc_b",34],["zc_mlv0",1],["zc_mlv1",2],["zc_mlv8",9],["zc_mlv9",10],["zc_mlv15",16],["zc_rest0",17],["zc_rest15",32],["zc_skip",0],["zc_c",35]])add(name+"_bit",x=>{x.claim[i]^=1n;});
 for(const v of [0n,1n])cases.push({name:"all_inputs_"+v,q:{pairs:Array(16).fill(v),partial:Array(64).fill(v),claim:Array(36).fill(v),alpha:v,beta:v,rhos:Array(8).fill(v),skip:v}});
 for(let i=0;i<64;i++)add("phi8_node_"+i,x=>{x.skip=nodeSet[i];});
 for(const [name,z] of [["outside_2",2n],["outside_3",3n],["outside_top_bit",1n<<127n],["outside_all_ones",MASK],["phi8_128",F.phi[128]]])add(name,x=>{x.skip=z;});
 return cases;
}

export function replayLincheck43(path,expectedHash,inputs){
 ck(/^[0-9a-f]{64}$/.test(expectedHash)&&inputs.length>0&&inputs.every(x=>x.length===2032),"lincheck physical replay arguments");
 const outputs=[];let gateChecks=0,andChecks=0,registeredGates=null;
 for(let first=0;first<inputs.length;first+=16){
  const lanes=inputs.slice(first,first+16),mask=(1<<lanes.length)-1,fd=openSync(path,"r"),head=Buffer.alloc(24+4*NO),digest=createHash("sha256");let gates,count=0,w;
  function exact(bytes,offset){let at=0;while(at<bytes.length){const n=readSync(fd,bytes,at,bytes.length-at,offset+at);ck(n>0,"short lincheck netlist read");at+=n;}}
  try{
   exact(head,0);digest.update(head);ck(head.subarray(0,8).toString("ascii")==="PQGCPB01"&&head.readUInt32LE(8)===NI&&head.readUInt32LE(12)===NO&&head.readUInt32LE(20)===54000,"lincheck registered header");
   gates=head.readUInt32LE(16);ck(gates>1900000&&gates<3000000&&fstatSync(fd).size===head.length+12*gates,"lincheck netlist size bound");if(registeredGates===null)registeredGates=gates;else ck(registeredGates===gates,"stable lincheck gate count");
   w=new Uint16Array(NI+2+gates);w[1]=mask;
   for(let i=0;i<NI;i++){let v=0;for(let l=0;l<lanes.length;l++)v|=(lanes[l][i>>3]>>(i&7)&1)<<l;w[i+2]=v;}
   const buffer=Buffer.alloc(12*65536);
   for(let at=0;at<gates;){const n=Math.min(65536,gates-at),b=buffer.subarray(0,12*n);exact(b,head.length+12*at);digest.update(b);
    for(let i=0;i<n;i++){const a=b.readUInt32LE(12*i),c=b.readUInt32LE(12*i+4),t=b.readUInt32LE(12*i+8),id=NI+2+at+i;ck(a<id&&c<id&&t<=1,"lincheck gate topology");w[id]=t?w[a]&w[c]:w[a]^w[c];count+=t;}at+=n;
   }
   ck(fstatSync(fd).size===head.length+12*gates,"lincheck file size remains fixed");
  }finally{closeSync(fd);}
  ck(digest.digest("hex")===expectedHash&&count===54000,"lincheck netlist digest and AND count");
  const ids=Array.from({length:NO},(_,i)=>head.readUInt32LE(24+4*i));ck(ids.every(x=>x<w.length),"lincheck output wire range");
  for(let l=0;l<lanes.length;l++){const out=new Uint8Array(NO/8);for(let i=0;i<NO;i++)out[i>>3]|=((w[ids[i]]>>l)&1)<<(i&7);outputs.push(out);}
  gateChecks+=gates;andChecks+=count;
 }
 return {outputs,gates:registeredGates,gateChecks,andChecks};
}

export async function lincheckControls43(nativeDir,workDir,netlistHash){
 const {L43,referenceLincheck43}=await import("./lincheck_v43.mjs");
 ck(L43.inputs===NI&&L43.inputWords===INPUT_WORDS&&L43.outputs===NO&&L43.outputWords===OUTPUT_WORDS,"lincheck registered API");
 const native=auditNativeLincheck43(join(nativeDir,"lincheck43.json")),edges=lincheckEdgeCases43(native.q).map(x=>({...x,input:encodeLincheck43(x.q),oracle:lincheckOracle43(x.q)}));
 for(const x of edges){const r=referenceLincheck43(x.input);ck(same(r.output,x.oracle.output),"independent reference output "+x.name);}
 const stored=JSON.parse(readFileSync(join(workDir,"lincheck-fixtures.json"),"utf8"));ck(Array.isArray(stored.rows)&&stored.rows.length>0&&stored.rows.length<=32,"saved lincheck fixtures");
 const saved=stored.rows.map((x,i)=>{
  ck(x.trial===i&&typeof x.kind==="string","saved lincheck fixture identity");const input=F.wordsBytes(F.parseWords(x.input_hex,INPUT_WORDS)),oracle=lincheckOracle43(decodeLincheck43(input)),expected=F.wordsBytes(F.parseWords(x.output_hex,OUTPUT_WORDS));
  ck(same(oracle.output,expected)&&same(referenceLincheck43(input).output,expected),"saved lincheck independent parity "+i);
  ck(x.input_sha256===sha(input)&&x.expected_output_sha256===sha(expected),"saved lincheck fixture hashes");return {name:"saved_"+x.kind,input,oracle};
 });
 const all=edges.concat(saved),physical=replayLincheck43(join(workDir,"lincheck.pqgcpb"),netlistHash,all.map(x=>x.input));
 for(let i=0;i<all.length;i++)ck(same(physical.outputs[i],all[i].oracle.output),"physical independent lincheck output "+all[i].name);
 const honest=native.oracle,c=edges.find(x=>x.name==="zc_c_bit").oracle;
 const changed=c.words.flatMap((v,i)=>v===honest.words[i]?[]:[i]);ck(same(changed,[69])&&c.words[69]===(honest.words[69]^1n),"C value has exactly its address claim alias");
 for(let i=0;i<8;i++){
  const zero=edges.find(x=>x.name==="rho_"+i+"_0").oracle,one=edges.find(x=>x.name==="rho_"+i+"_1").oracle;
  ck(zero.running[i+1]===(zero.running[i]^native.q.pairs[2*i]),"rho zero selects q0");
  ck(one.running[i+1]===native.q.pairs[2*i],"rho one selects q1");
 }
 const defects=[];
 function differs(name,actual){ck(!same(actual,honest.output),"registered defect must alter full output: "+name);defects.push(name);}
 let bad=clone(native.q);bad.beta=0n;differs("omitted_full_count_beta",lincheckOracle43(bad).output);
 bad=clone(native.q);bad.rhos.reverse();differs("challenge_order_reversed_before_rounds",lincheckOracle43(bad).output);
 bad=clone(native.q);bad.pairs=bad.pairs.flatMap((v,i)=>i%2?[]:[bad.pairs[i+1],v]);differs("one_and_infinity_swapped",lincheckOracle43(bad).output);
 bad=clone(native.q);bad.claim[33]=bad.claim[35];differs("A_detached_to_C_claim",lincheckOracle43(bad).output);
 ck(F.interpolation(native.q.partial,native.q.skip)!==honest.w,"wrong Lambda interpolation domain differs");defects.push("Lambda_domain_instead_of_S");
 const wrong=honest.words.slice();wrong.splice(10,8,...native.q.rhos);differs("outgoing_round_order_not_reversed",F.wordsBytes(wrong));
 const sourceNames=["lincheck_v43.mjs","zerocheck_controls_v42.mjs"],sources=Object.fromEntries(sourceNames.map(n=>[n,sha(readFileSync(new URL(n,import.meta.url)))]));
 return {schema:"pqgc01b-lincheck-controls/v43",scope:"Exact fixed Phi8 union lincheck derivation and all scalar inputs needed by the ordinary native matrix check. Captured matrix RHS is an oracle diagnostic; physical matrix discharge remains pending.",inputs:NI,outputs:NO,inputWords:INPUT_WORDS,outputWords:OUTPUT_WORDS,gates:physical.gates,ands:54000,newAcceptanceGates:0,netlistSha256:netlistHash,sourceSha256:sources,native:native.receipt,edgeCases:edges.length,savedFixtureCases:saved.length,physicalCases:all.length,physicalGateChecks:physical.gateChecks,physicalAndChecks:physical.andChecks,physicalOutputBitChecks:all.length*NO,defectsDetected:defects,edges:edges.map((x,i)=>({name:x.name,inputSha256:sha(x.input),outputSha256:sha(physical.outputs[i])})),savedFixtureKinds:saved.map(x=>x.name),assertions:{allNativeOutputWordsMatched:true,all64InterpolationNodesMatched:true,nativeGenericPointsMatched:true,rhoZeroAndOneMatchNativeEveryRound:true,allSavedFixturesMatchIndependentOracle:true,allPhysicalOutputsMatchIndependentOracle:true,roundChallengeReversalExplicit:true,semanticToAddressPermutationExplicit:true,matrixAssertionIncludesAll93Words:true,CValueChangesOnlyCClaimOutput:true,noArithmeticAcceptanceFlagAdded:true}};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 ck(process.argv.length===5,"usage: lincheck_controls_v43.mjs NATIVE_DIR WORK_DIR EXPECTED_NETLIST_SHA256");
 console.log(JSON.stringify(await lincheckControls43(...process.argv.slice(2)),null,2));
}
