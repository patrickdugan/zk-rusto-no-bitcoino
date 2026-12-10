// V44 native fixture builder. The trace extraction and alias checks below
// preserve the V43 replay checks through the complete transcript histogram.
// Physical matrix and connected execution are separate consumers of these files.
import {readFileSync,writeFileSync,mkdirSync,existsSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {join,dirname,basename} from "node:path";
import {createHash} from "node:crypto";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {loadBinding} from "./bind_residual_v33.mjs";
import {binding37} from "./enforced_sum_v37.mjs";
import {binding38} from "./merkle_binding_v38.mjs";
import {utilities39} from "./inner_transcript_v39.mjs";
import {IV40} from "./merged_transcript_v40.mjs";
import {referenceConnected42} from "./connect_zerocheck_v42.mjs";
import {Z42,PHI_BASIS42,FRIENDLY42,phi42,mul42,inv42,word42,packOutput42,interpolateReference42} from "./zerocheck_v42.mjs";
import {schedule43,lincheckInput43,referenceConnected43,CONNECTED43} from "./connect_lincheck_v43.mjs";
import {L43} from "./lincheck_v43.mjs";
import {decodeLincheck43,lincheckOracle43,productWeights43} from "./lincheck_controls_v43.mjs";

import {M44,packet44,evaluateProgram44} from "./matrix_program_v44.mjs";

const [dir,programPath,outDir]=process.argv.slice(2);
if(!dir||!programPath||!outDir||process.argv.length!==5)throw Error("usage: replay_native_v44.mjs NATIVE_DIR PROGRAM_JSON OUT_DIR");
const ck=(x,m)=>{if(!x)throw Error(m);},sha=x=>createHash("sha256").update(x).digest("hex");
const sc=schedule43(),s=sc.prior,ts=s.transcript,ss=ts.suffix,lib=hashShapeLibrary(),{bit,put,cat,equal}=utilities39();
const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8")),res=loadBinding();
const b=binding38(res,binding37(res),read("./cap_endpoints_v25_receipt.json").rows);
const tr=CONNECTED43;
ck(s.inputBytes===20744&&s.inputBytes*8===tr.inputs&&s.outputs===45129&&tr.inputs===165952&&tr.outputs===65993&&tr.gates===40837988&&tr.ands===5152946&&ts.outputBits===33861&&s.offsets.transcriptAccept===33861&&s.offsets.arithmetic===33862&&ts.offsets.prefixCV===28101&&ts.offsets.prefixAux===28357,"registered connected geometry");
ck(sc.inputBytes===s.inputBytes&&sc.inputs===s.inputs&&sc.outputs===tr.outputs&&sc.offsets.lincheck===45129&&sc.offsets.matrix===54089&&sc.upstreamAcceptanceBit===0&&sc.newAcceptanceBits===0&&sc.matrixDischargePending===true,"registered lincheck connected geometry");
let bindingBits=0;for(const x of s.bindings){ck((x.kind==="input"||x.kind==="transcript")&&Number.isInteger(x.start)&&x.start>=0&&Number.isInteger(x.count)&&x.count>0&&x.count%128===0&&x.start+x.count<=(x.kind==="input"?s.inputs:ts.outputBits),"arithmetic binding bounds");bindingBits+=x.count;}ck(bindingBits===Z42.inputs,"arithmetic binding coverage");
let lincheckBindingBits=0;for(const x of sc.bindings){ck((x.kind==="input"||x.kind==="prior")&&Number.isInteger(x.start)&&x.start>=0&&Number.isInteger(x.count)&&x.count>0&&x.count%128===0&&x.start+x.count<=(x.kind==="input"?sc.inputs:s.outputs),"lincheck binding bounds");lincheckBindingBits+=x.count;}ck(lincheckBindingBits===L43.inputs&&lincheckBindingBits===16256,"lincheck binding coverage");

function boundedAt(base,name,limit,exact=false){
 const fd=openSync(join(base,name),"r");try{const n=fstatSync(fd).size;ck(Number.isSafeInteger(n)&&n>=0&&n<=limit&&(!exact||n===limit),"file size "+name);const a=Buffer.alloc(n);let at=0;while(at<n){const k=readSync(fd,a,at,n-at,at);ck(k>0,"short read "+name);at+=k;}ck(fstatSync(fd).size===n,"file changed "+name);return a;}finally{closeSync(fd);}
}
const bounded=(name,limit)=>boundedAt(dir,name,limit),data=(name,n)=>boundedAt(dir,name,n,true);
function unhex(x,n){ck(Number.isSafeInteger(n)&&n>=0&&typeof x==="string"&&x.length===2*n&&/^[0-9a-f]*$/.test(x),"trace encoding");return Buffer.from(x,"hex");}
function parseTrace(raw,n){ck(raw.length>0&&raw[raw.length-1]===10&&raw.every(x=>x===9||x===10||(x>=32&&x<=126)),"trace framing");const rows=raw.toString("ascii").slice(0,-1).split("\n");ck(rows.length===n&&rows.every(x=>x.length<16384),"trace row bounds");return rows.map(x=>x.split("\t"));}
function exactObject(actual,expected,name){ck(actual&&typeof actual==="object"&&!Array.isArray(actual)&&Object.keys(actual).length===Object.keys(expected).length&&Object.entries(expected).every(([k,v])=>actual[k]===v),name);}

const rawPrefix=bounded("trace41-prefix.tsv",32768),rawTrace=bounded("trace40.tsv",100000);
const prefixShape=JSON.parse(bounded("prefix-shape.json",4096).toString("utf8"));
exactObject(prefixShape,{schema:"pqgc01b-native-prefix-shape/v41",m:22,n_log:8,k_skip:6,boolean_types:1,element_types:0,zeroed_word_cols:0,count:256,cap_hashes:64,registry_digest:ts.config.registry_digest_hex,counts_hex:ts.config.counts_hex},"registered native prefix geometry");
for(const k of ["m","n_log","k_skip","boolean_types","element_types","zeroed_word_cols","count","cap_hashes"])ck(prefixShape[k]===ts.config[k],"registered public configuration "+k);
exactObject(JSON.parse(bounded("merged-shape.json",4096).toString("utf8")),{n_rs:2,n_pd:0,dense_log:15,n_log:8,k_cols:7,rho_rotation:6,scalar_groups:0,ring_switch_bits:3,batch_bits:6,merged_round_bits:2,multipoint_gamma_bits:8,multipoint_round_bits:2,anchor_round_bits:2},"registered native merged geometry");

const rawZerocheck=bounded("zerocheck42.json",32768),rawPublic=bounded("zerocheck42-public.json",4096),zc=JSON.parse(rawZerocheck.toString("utf8")),publicZc=JSON.parse(rawPublic.toString("utf8"));
const zWidths={round1_ab:64,round1_c:64,round_pairs:32,final_a:1,final_b:1,final_c:1,r_skip:6,r_outer:9,r_all:22,z:1,computed_c:1,combined_at_z:1,running_claims:17,g0s:16,round_inverses:16,round_rhos:16,final_product:1,claim_z:1,claim_mlv:16,claim_r_rest:16,claim_a:1,claim_b:1,claim_c:1,node_points:128,node_c:128,node_combined:128,extra_probe_points:6,extra_probe_c:6,extra_probe_combined:6,zero_inverse:1,eq_one_g0:1};
const zKeys=["schema","m","k_skip","n_inner","rounds","grinding_nonces","lambda_node_index","combined_node_index","zero_denominator_mask","extra_probe_names",...Object.keys(zWidths)];
ck(zc&&typeof zc==="object"&&!Array.isArray(zc)&&Object.keys(zc).length===zKeys.length&&zKeys.every(k=>Object.hasOwn(zc,k))&&zc.schema==="pqgc01b-native-zerocheck/v42"&&zc.m===22&&zc.k_skip===6&&zc.n_inner===7&&zc.rounds===16,"native zerocheck schema/geometry");
ck(typeof zc.final_c==="string"&&/^[0-9a-f]{32}$/.test(zc.final_c),"native final C encoding");
const zBytes=Object.fromEntries(Object.entries(zWidths).map(([name,n])=>[name,unhex(zc[name],16*n)])),zNonces=unhex(zc.grinding_nonces,144);
ck(equal(zBytes.final_c,zBytes.claim_c),"native final C claim alias");
ck(Number.isInteger(zc.lambda_node_index)&&zc.lambda_node_index>=-1&&zc.lambda_node_index<64&&Number.isInteger(zc.combined_node_index)&&zc.combined_node_index>=-1&&zc.combined_node_index<128&&Number.isInteger(zc.zero_denominator_mask)&&zc.zero_denominator_mask>=0&&zc.zero_denominator_mask<65536,"native zerocheck branch bounds");
ck(Array.isArray(zc.extra_probe_names)&&JSON.stringify(zc.extra_probe_names)===JSON.stringify(["actual_z","ghash_2","ghash_3","ghash_top_bit","ghash_all_ones","phi8_128"]),"native interpolation probe names");
const zWords=name=>Array.from({length:zWidths[name]},(_,i)=>word42(zBytes[name],16*i));
ck(publicZc&&typeof publicZc==="object"&&Object.keys(publicZc).length===4&&publicZc.schema==="pqgc01b-zerocheck-public/v42","native public zerocheck schema");
const publicBasis=unhex(publicZc.phi8_basis,128),publicFriendly=unhex(publicZc.friendly,112),publicDen=unhex(publicZc.denominator_pairs,64);
for(let i=0;i<8;i++)ck(word42(publicBasis,16*i)===PHI_BASIS42[i],"native Phi8 basis");
for(let i=0;i<7;i++)ck(word42(publicFriendly,16*i)===FRIENDLY42[i],"native friendly challenge");
for(let i=0;i<2;i++){let den=1n;for(let j=1;j<(1<<(6+i));j++)den=mul42(den,phi42(j));ck(word42(publicDen,32*i)===den&&word42(publicDen,32*i+16)===inv42(den),"native subspace denominator");}
const rawLincheck=bounded("lincheck43.json",65536),lc=JSON.parse(rawLincheck.toString("utf8"));
const lWidths={input_words:127,output_words:163,matrix_words:93,round_pairs:16,z_partial:64,matrix_evals:2,input_claim:36,x_ab_z:1,x_inner_rest:8,x_outer:8,v_a:1,v_b:1,alpha:1,beta:1,pin_eval:1,unpin_target:1,target:1,running_claims:9,round_e0s:8,round_c1s:8,round_rhos:8,rr:8,lambda:64,claim_skip:1,claim_rr:8,claim_w:1,assertion_target:1,assertion_z:1,assertion_x_inner:8,assertion_rr:8,assertion_z_partial:64,assertion_alpha:1,assertion_beta:1,assertion_pin_point:8,assertion_pin_eval:1,assertion_matrix_evals:2,matrix_comb_partial:64,matrix_rhs:1,outgoing_ab:18,outgoing_c:18,ring_ab:18,ring_c:18,node_points:64,node_w:64,extra_probe_points:6,extra_probe_w:6};
const lGeometry={schema:"pqgc01b-native-lincheck/v43",m:22,k_skip:6,n_log:8,col_vars:14,rounds:8,n_skip:64,boolean_types:1,element_types:0,counts:[256],circuit_cols:[16384],const_pin_cols:[11706],matrix_rows:[16384,16384,16384],matrix_cols:[16384,16384,16384],matrix_nnz:[27251212,17191286,16384],useful_bits:11707,slot_offset:0,slot_prefix:0,slot_prefix_bits:0,checks_linear_rows:false,zeroed_word_cols:[],n_linear:0,nonce_count:11,eta:null,matrix_check:true};
const lKeys=[...Object.keys(lGeometry),...Object.keys(lWidths),"grinding_nonces","node_index","extra_probe_names"];
ck(lc&&typeof lc==="object"&&!Array.isArray(lc)&&Object.keys(lc).length===lKeys.length&&lKeys.every(k=>Object.hasOwn(lc,k))&&Object.entries(lGeometry).every(([k,v])=>JSON.stringify(lc[k])===JSON.stringify(v)),"registered native lincheck geometry");
function lincheckHex(name,bytes){const value=lc[name];ck(typeof value==="string"&&value.length===2*bytes&&/^[0-9a-f]*$/.test(value),"native lincheck encoding "+name);return Buffer.from(value,"hex");}
const lBytes=Object.fromEntries(Object.entries(lWidths).map(([name,n])=>[name,lincheckHex(name,16*n)])),lNonces=lincheckHex("grinding_nonces",88),lWords=name=>Array.from({length:lWidths[name]},(_,i)=>word42(lBytes[name],16*i));
ck(Number.isInteger(lc.node_index)&&lc.node_index>=-1&&lc.node_index<64,"native lincheck node bounds");
ck(JSON.stringify(lc.extra_probe_names)===JSON.stringify(["actual_skip","ghash_2","ghash_3","ghash_top_bit","ghash_all_ones","phi8_128"]),"native lincheck probe names");
const rawNativeControls=bounded("lincheck43-native-controls.json",4096),nativeControls=JSON.parse(rawNativeControls.toString("utf8"));
exactObject(nativeControls,{schema:"pqgc01b-native-lincheck-controls/v43",reported_pair_mutation_bit:0,reported_pair_mutation_accepted:true,outgoing_claims_unchanged:true,reported_pair_length_rejected:true,capture_sites:1,matrix_sites:1,outgoing_sites:1,ring_sites:1},"native reported matrix pair controls");
let trace=parseTrace(rawPrefix,92),pos=0,traceByteChecks=0,statementCapAliasChecks=0;
const input=new Uint8Array(s.inputBytes),by=Object.fromEntries(s.sources.map(x=>[x.name,x])),sourceSeen=new Map();
let sourceEnd=0;for(const x of s.sources){ck(x.offset===sourceEnd&&Number.isSafeInteger(x.bytes)&&x.bytes>0,"source layout");sourceEnd+=x.bytes;ck(x.oldStart===null||(Number.isSafeInteger(x.oldStart)&&x.oldStart>=0&&x.oldStart+x.bytes*8<=b.inputs),"source old input bounds");}ck(sourceEnd===s.inputBytes&&by.cap0.bytes===2048,"source width");
function snapshot(name){const t=trace[pos++];ck(t?.length===4&&t[0]===name,"snapshot "+name);const cv=unhex(t[1],32);ck(t[2].length<128&&t[3].length<=128&&t[2].length%2===0&&t[3].length%32===0,"snapshot bounds");return {cv,buf:unhex(t[2],t[2].length/2),run:unhex(t[3],t[3].length/2)};}
function marker(name,label){const t=trace[pos++];ck(t?.[0]===name&&t.length===(label?2:1)&&(!label||t[1]===label),"marker "+name);}
function installSource(name,bytes){
 const x=by[name],seen=sourceSeen.get(name)||0;ck(x&&bytes.length===x.bytes,"native source width "+name);
 if(seen){ck(name==="cap0"&&seen===1&&equal(input.subarray(x.offset,x.offset+x.bytes),bytes),"native source alias "+name);statementCapAliasChecks+=bytes.length;}
 else input.set(bytes,x.offset);
 sourceSeen.set(name,seen+1);
}
function ops(list){return list.map(o=>{
 const t=trace[pos++];ck(t?.[0]===o.op,"op order "+o.name+" at "+pos);
 if(o.op==="domain"||o.op==="label"){ck(t.length===2&&t[1]===o.name,"domain/label");return {op:o.op,name:o.name};}
 if(o.op==="sample"){ck(t.length===3&&t[1]===String(o.n),"sample arity");return {op:o.op,n:o.n,bytes:unhex(t[2],16*o.n)};}
 if(o.op==="pow"){ck(t.length===5&&t[1]===String(o.bits)&&t[2]===String(o.n),"pow geometry");const nonce=unhex(t[3],8);installSource(o.nonce,nonce);return {op:o.op,n:o.n,bits:o.bits,nonce,bytes:unhex(t[4],16*o.n)};}
 ck(t.length===2,"observation arity");const bytes=unhex(t[1],o.constant!==undefined?o.constant.length/2:o.derived?16:by[o.name].bytes);
 if(o.constant!==undefined)ck(equal(bytes,Buffer.from(o.constant,"hex")),"public statement bytes "+o.name);else if(!o.derived)installSource(o.name,bytes);
 return {op:o.op,bytes};
});}
const prefixStart=snapshot("start");ck(equal(prefixStart.cv,IV40)&&!prefixStart.buf.length&&!prefixStart.run.length,"constant IV prefix start");
const prefixEvents=ops(ts.ops),prefixEnd=snapshot("end");ck(pos===trace.length&&!prefixEnd.buf.length&&!prefixEnd.run.length,"complete prefix boundary");
trace=parseTrace(rawTrace,574);pos=0;
const start=snapshot("start");ck(!start.buf.length&&!start.run.length,"merged start boundary");
const prefixBefore=ops(ss.prefix.slice(0,-2));marker("fork","flock-par-assist-v1");const seeds=ops(ss.prefix.slice(-2)),childInit=snapshot("child_init"),childEvents=ops(ss.child.slice(0,-2)),handoff=snapshot("parent_resume"),suffixEvents=ops(ss.suffix.ops);
marker("join");const closes=ops(ss.child.slice(-2)),parentJoin=snapshot("parent_join"),joinEvents=ops([{op:"scalar",derived:true,name:"child_close_0"},{op:"scalar",derived:true,name:"child_close_1"}]),end=snapshot("end");
installSource("final_c",zBytes.final_c);
ck(by.final_c.offset===20728&&by.final_c.bytes===16&&by.final_c.oldStart===null,"single new final C source");
ck(pos===trace.length&&sourceSeen.size===s.sources.length&&s.sources.every(x=>sourceSeen.get(x.name)===(x.name==="cap0"?2:1))&&statementCapAliasChecks===2048,"full native event/source coverage");

let proofAliasBytes=0;
function proofAlias(name,bytes){const x=by[name];ck(x&&x.bytes===bytes.length&&equal(input.subarray(x.offset,x.offset+x.bytes),bytes),"zerocheck proof alias "+name);proofAliasBytes+=bytes.length;}
proofAlias("zc_round1_ab",zBytes.round1_ab);proofAlias("zc_round1_c",zBytes.round1_c);proofAlias("zc_final_a",zBytes.final_a);proofAlias("zc_final_b",zBytes.final_b);
for(let i=0;i<16;i++){proofAlias("zc_one_"+i,zBytes.round_pairs.subarray(32*i,32*i+16));proofAlias("zc_inf_"+i,zBytes.round_pairs.subarray(32*i+16,32*i+32));}
const nonceNames=["nonce_zc_initial","nonce_zc_skip",...Array.from({length:16},(_,i)=>"nonce_zc_r_"+i)];nonceNames.forEach((name,i)=>proofAlias(name,zNonces.subarray(8*i,8*i+8)));ck(proofAliasBytes===2736,"zerocheck proof alias coverage");
let lincheckProofAliasBytes=0;
function lincheckProofAlias(name,bytes){const x=by[name];ck(x&&x.bytes===bytes.length&&equal(input.subarray(x.offset,x.offset+x.bytes),bytes),"lincheck proof alias "+name);lincheckProofAliasBytes+=bytes.length;}
for(let i=0;i<8;i++){lincheckProofAlias("lc_one_"+i,lBytes.round_pairs.subarray(32*i,32*i+16));lincheckProofAlias("lc_inf_"+i,lBytes.round_pairs.subarray(32*i+16,32*i+32));}
lincheckProofAlias("lc_z_partial",lBytes.z_partial);
const lcNonceNames=["nonce_lc_alpha","nonce_lc_beta",...Array.from({length:8},(_,i)=>"nonce_lc_r_"+i),"nonce_lc_skip"];
lcNonceNames.forEach((name,i)=>lincheckProofAlias(name,lNonces.subarray(8*i,8*i+8)));ck(lincheckProofAliasBytes===1368,"lincheck proof alias coverage");

const nativeRef=referenceConnected42(lib,s,input),transcriptRef=nativeRef.transcript,mergedRef=transcriptRef.suffix;
ck(nativeRef.ok&&transcriptRef.predicates.length===109&&transcriptRef.prefix.predicates.length===29&&mergedRef.predicates.length===80,"actual native transcript and zerocheck");
function checkEvents(a,e){ck(a.length===e.length,"event arity");for(let i=0;i<a.length;i++){const x=a[i],y=e[i];ck(x.op===y.op,"event type");if(x.op==="domain"||x.op==="label")ck(x.name===y.name,"event domain/label");else{ck(equal(x.bytes,y.bytes),"native event bytes "+i);traceByteChecks+=x.bytes.length;if(x.op==="pow"){ck(x.bits===y.bits&&x.n===y.n&&equal(x.nonce,y.nonce),"native nonce/challenge");traceByteChecks+=8;}if(x.op==="sample")ck(x.n===y.n,"native sample width");}}}
function checkState(a,e,name){for(const k of ["cv","buf","run"]){ck(equal(a[k],e[k]),"native "+name+" "+k);traceByteChecks+=a[k].length;}}
checkEvents(prefixEvents,transcriptRef.prefix.events);checkEvents(prefixBefore.concat(seeds),mergedRef.prefixEvents);checkEvents(childEvents,mergedRef.childEvents);checkEvents(suffixEvents,mergedRef.suffix.events);checkEvents(closes,mergedRef.closeEvents);checkEvents(joinEvents,mergedRef.closeEvents.map(x=>({op:"scalar",bytes:x.bytes})));
checkState(prefixStart,transcriptRef.prefix.start,"constant start");checkState(prefixEnd,transcriptRef.prefix.end,"prefix end");checkState(start,prefixEnd,"prefix to merged tuple");checkState(start,mergedRef.start,"merged start");checkState(childInit,mergedRef.childInit,"child init");checkState(handoff,mergedRef.handoff,"handoff");checkState(parentJoin,{cv:mergedRef.suffix.cv,buf:new Uint8Array(0),run:new Uint8Array(0)},"parent join");checkState(end,mergedRef.end,"joined pending state");
ck(equal(mergedRef.rho,data("rho.bin",240)),"actual rho from all 15 derived coordinates");
const prefixWords=prefixEvents.filter(x=>x.op==="pow"||x.op==="sample").reduce((n,x)=>n+x.n,0);ck(prefixWords===43,"prefix sampled words");

let challengeAliasBytes=0;
function challengeAlias(name,bytes){const value=transcriptRef.prefix.sampled.get(name);ck(value&&equal(value,bytes),"zerocheck challenge alias "+name);challengeAliasBytes+=bytes.length;}
challengeAlias("zc_initial",zBytes.r_skip);challengeAlias("zc_outer",zBytes.r_outer);challengeAlias("zc_skip",zBytes.z);for(let i=0;i<16;i++)challengeAlias("zc_r_"+i,zBytes.round_rhos.subarray(16*i,16*i+16));ck(challengeAliasBytes===512,"zerocheck challenge alias coverage");
ck(equal(zBytes.r_all,cat(zBytes.r_skip,publicFriendly,zBytes.r_outer)),"native full equality point");
const capturedArithmeticInput=cat(zBytes.round1_ab,zBytes.round1_c,zBytes.round_pairs,zBytes.final_a,zBytes.final_b,zBytes.final_c,zBytes.r_outer,zBytes.z,zBytes.round_rhos);
ck(capturedArithmeticInput.length===Z42.inputBytes&&equal(capturedArithmeticInput,nativeRef.arithmeticInput),"native standalone arithmetic input aliases");
const nativeDiagnostics=["computed_c","combined_at_z","running_claims","g0s","final_product","round_inverses"].flatMap(zWords),nativeSemanticClaim=["claim_z","claim_mlv","claim_r_rest","claim_a","claim_b","claim_c"].flatMap(zWords);
ck(nativeDiagnostics.length===52&&nativeSemanticClaim.length===36,"native arithmetic output word count");
const nativeArithmeticOutput=packOutput42([true,true,true],nativeDiagnostics.concat(nativeSemanticClaim));ck(equal(nativeArithmeticOutput,nativeRef.arithmetic.output),"native 52 diagnostics and 36 claim words");
ck(equal(zBytes.claim_z,zBytes.z)&&equal(zBytes.claim_mlv,zBytes.round_rhos)&&equal(zBytes.claim_r_rest,zBytes.r_all.subarray(96))&&equal(zBytes.claim_a,zBytes.final_a)&&equal(zBytes.claim_b,zBytes.final_b)&&equal(zBytes.claim_c,zBytes.computed_c),"native semantic claim aliases");
const actualZ=zWords("z")[0],nodes=Array.from({length:128},(_,i)=>phi42(i)),rest=zWords("r_all").slice(6),zeroMask=rest.reduce((mask,x,i)=>mask|((x===1n?1:0)<<i),0);
ck(zc.lambda_node_index===nodes.slice(64).findIndex(x=>x===actualZ)&&zc.combined_node_index===nodes.findIndex(x=>x===actualZ)&&zc.zero_denominator_mask===zeroMask,"native interpolation/inverse branches");
ck(zWords("zero_inverse")[0]===0n&&zWords("eq_one_g0")[0]===0n&&inv42(0n)===0n,"native zero inverse behavior");
const abValues=zWords("round1_ab"),cValues=zWords("round1_c"),combinedValues=Array(64).fill(0n).concat(abValues.map((x,i)=>x^cValues[i]));let interpolationChecks=0;
function checkInterpolation(points,expectedC,expectedCombined){for(let i=0;i<points.length;i++){ck(interpolateReference42(cValues,6,phi42(64),points[i])===expectedC[i],"native C interpolation probe");ck(interpolateReference42(combinedValues,7,0n,points[i])===expectedCombined[i],"native combined interpolation probe");interpolationChecks+=2;}}
ck(zWords("node_points").every((x,i)=>x===nodes[i]),"native Phi8 node order");checkInterpolation(nodes,zWords("node_c"),zWords("node_combined"));
const extras=[actualZ,2n,3n,1n<<127n,(1n<<128n)-1n,phi42(128)];ck(zWords("extra_probe_points").every((x,i)=>x===extras[i]),"native extra probe points");checkInterpolation(extras,zWords("extra_probe_c"),zWords("extra_probe_combined"));ck(interpolationChecks===268,"native interpolation probe coverage");

let lincheckChallengeAliasBytes=0;
function lincheckChallengeAlias(name,bytes){const value=transcriptRef.prefix.sampled.get(name);ck(value&&equal(value,bytes),"lincheck challenge alias "+name);lincheckChallengeAliasBytes+=bytes.length;}
lincheckChallengeAlias("lc_alpha",lBytes.alpha);lincheckChallengeAlias("lc_beta",lBytes.beta);
for(let i=0;i<8;i++)lincheckChallengeAlias("lc_r_"+i,lBytes.round_rhos.subarray(16*i,16*i+16));lincheckChallengeAlias("lc_skip",lBytes.claim_skip);
ck(lincheckChallengeAliasBytes===176,"lincheck challenge alias coverage");
const nativeZerocheckClaim=cat(zBytes.claim_z,zBytes.claim_mlv,zBytes.claim_r_rest,zBytes.claim_a,zBytes.claim_b,zBytes.claim_c);
ck(nativeZerocheckClaim.length===576&&equal(lBytes.input_claim,nativeZerocheckClaim),"native lincheck zerocheck claim alias");
ck(equal(lBytes.matrix_words,lBytes.output_words.subarray(70*16)),"native lincheck matrix output alias");
ck(equal(lBytes.ring_ab,lBytes.outgoing_ab)&&equal(lBytes.ring_c,lBytes.outgoing_c),"native lincheck ring aliases");
const capturedLincheckInput=cat(lBytes.round_pairs,lBytes.z_partial,lBytes.input_claim,lBytes.alpha,lBytes.beta,lBytes.round_rhos,lBytes.claim_skip);
ck(capturedLincheckInput.length===2032&&equal(capturedLincheckInput,lBytes.input_words),"native lincheck concatenated input aliases");
const nativeConnected=referenceConnected43(lib,sc,input),nativeLincheckInput=lincheckInput43(sc,input,nativeRef.output),lcOracle=lincheckOracle43(decodeLincheck43(capturedLincheckInput));
ck(nativeConnected.upstreamOk&&equal(nativeConnected.prior.output,nativeRef.output),"native retained V42 outputs");
ck(equal(nativeLincheckInput,capturedLincheckInput)&&equal(nativeConnected.lincheckInput,capturedLincheckInput),"native lincheck bound input");
ck(equal(nativeConnected.lincheck.output,lBytes.output_words)&&equal(lcOracle.output,lBytes.output_words),"native complete 163 lincheck output words");
const lcNativeFields=[
 ["x_ab_z",[nativeSemanticClaim[0]]],["x_inner_rest",lcOracle.xInner],["x_outer",lcOracle.xOuter],
 ["v_a",[nativeSemanticClaim[33]]],["v_b",[nativeSemanticClaim[34]]],["pin_eval",[1n]],
 ["unpin_target",[lcOracle.unpinTarget]],["target",[lcOracle.running[0]]],["running_claims",lcOracle.running],
 ["round_e0s",lcOracle.e0s],["round_c1s",lcOracle.c1s],["rr",lcOracle.rr],["lambda",lcOracle.lambda],
 ["claim_rr",lcOracle.rr],["claim_w",[lcOracle.w]],["outgoing_ab",lcOracle.abClaim],["outgoing_c",lcOracle.cClaim],
 ["assertion_target",[lcOracle.running[8]]],["assertion_z",[nativeSemanticClaim[0]]],["assertion_x_inner",lcOracle.xInner],
 ["assertion_rr",lcOracle.rr],["assertion_z_partial",lWords("z_partial")],["assertion_alpha",lWords("alpha")],
 ["assertion_beta",lWords("beta")],["assertion_pin_point",lcOracle.xOuter],["assertion_pin_eval",[1n]],
 ["assertion_matrix_evals",lWords("matrix_evals")],["matrix_words",lcOracle.matrix]
];
let lincheckNamedWordChecks=0;for(const [name,want] of lcNativeFields){const actual=lWords(name);ck(actual.length===want.length&&actual.every((x,i)=>x===want[i]),"native lincheck field "+name);lincheckNamedWordChecks+=want.length;}
const lcSkip=lWords("claim_skip")[0],lcNodes=Array.from({length:64},(_,i)=>phi42(i)),lcPartial=lWords("z_partial"),lcComb=lWords("matrix_comb_partial");
ck(lc.node_index===lcNodes.findIndex(x=>x===lcSkip),"native lincheck at-node branch");
const dot=(a,b)=>a.reduce((sum,x,i)=>sum^mul42(x,b[i]),0n);
ck(dot(lcComb,lcPartial)===lWords("matrix_rhs")[0]&&lWords("matrix_rhs")[0]===lcOracle.running[8],"native captured real matrix endpoint");
ck(lWords("node_points").every((x,i)=>x===lcNodes[i])&&lWords("node_w").every((x,i)=>x===lcPartial[i]),"native lincheck node indicators");
let lincheckInterpolationChecks=0;
for(let i=0;i<64;i++){const weights=productWeights43(lcNodes[i]);ck(weights.every((x,j)=>x===BigInt(i===j))&&dot(weights,lcPartial)===lWords("node_w")[i],"native lincheck product-form node");lincheckInterpolationChecks++;}
const lcExtras=[lcSkip,2n,3n,1n<<127n,(1n<<128n)-1n,phi42(128)];
ck(lWords("extra_probe_points").every((x,i)=>x===lcExtras[i]),"native lincheck extra points");
for(let i=0;i<6;i++){ck(dot(productWeights43(lcExtras[i]),lcPartial)===lWords("extra_probe_w")[i],"native lincheck generic interpolation");lincheckInterpolationChecks++;}
ck(lincheckInterpolationChecks===70,"native lincheck interpolation coverage");

const shapeKey=x=>{ck(x&&/^[0-9a-f]{16}$/.test(x.counter)&&Number.isInteger(x.len)&&x.len>=0&&x.len<=64&&(x.flags===64||x.flags===128),"hash shape bounds");return [x.counter,x.len,x.flags].join(":");};
function histogram(rows,native=false){const out=new Map();for(const row of rows){const x=native?row:row.shape,k=shapeKey(x),count=native?row.count:1;ck(Number.isSafeInteger(count)&&count>0&&count<=518,"hash count bounds");if(native)ck(Object.keys(row).length===4&&!out.has(k),"unique native hash shape");out.set(k,(out.get(k)||0)+count);}return out;}
function sameHistogram(a,e,name){ck(a.size===e.size&&[...a].every(([k,v])=>e.get(k)===v),name);}
const capturedHashRows=JSON.parse(bounded("prefix-hash-shapes.json",8192).toString("utf8"));ck(Array.isArray(capturedHashRows)&&capturedHashRows.length===8,"prefix native histogram bounds");
const capturedHist=histogram(capturedHashRows,true),prefixHist=histogram(transcriptRef.prefix.rows),suffixRows=[...mergedRef.rows,...mergedRef.suffix.rows],fullRows=[...transcriptRef.prefix.rows,...suffixRows],fullHist=histogram(fullRows);
ck(transcriptRef.prefix.rows.length===117&&suffixRows.length===401&&fullRows.length===518,"full hash row coverage");sameHistogram(capturedHist,prefixHist,"independent native prefix histogram parity");
const archived=read("./native_v23_hash_receipt.json").rows.filter(x=>x.profile==="slim"&&x.transcript==="chain"&&x.blocks===256);ck(archived.length===3,"archived native fixture count");
for(const row of archived){ck(row.fs_chain_compressions===518&&row.pow_calls===109,"archived full transcript counts");sameHistogram(fullHist,histogram(row.chain_shapes,true),"complete archived hash histogram parity");}


function sliceBits44(bytes,start,count){const out=new Uint8Array(Math.ceil(count/8));for(let i=0;i<count;i++)put(out,i,bit(bytes,start+i));return out;}
function matrixOutput44(value){const out=new Uint8Array(17);put(out,0,+value.equal);for(let i=0;i<128;i++)put(out,1+i,Number(value.rhs>>BigInt(i)&1n));return out;}
function fixtureRow44(kind,input,output,trial){return {trial,kind,input_hex:Buffer.from(input).toString("hex"),output_hex:Buffer.from(output).toString("hex"),input_sha256:sha(input),expected_output_sha256:sha(output)};}
function saveFixtures44(name,mode,rows,inputBits,outputBits){
 const bytes=Buffer.from(JSON.stringify({schema:"pqgc01b-matrix-fixtures/v44",mode,input_bits:inputBits,output_bits:outputBits,rows},null,2)+"\n");
 ck(bytes.length<=4*1024*1024,"fixture file size");const path=join(outDir,name);
 if(existsSync(path))ck(equal(boundedAt(outDir,name,4*1024*1024),bytes),"existing fixture bytes "+name);else writeFileSync(path,bytes);
 return {file:name,bytes:bytes.length,sha256:sha(bytes),mode,input_bits:inputBits,output_bits:outputBits,rows:rows.map(({input_hex,output_hex,...row})=>row)};
}
mkdirSync(outDir,{recursive:true});
const programRegistration=read("./matrix_program_v44_receipt.json"),rawProgram=boundedAt(dirname(programPath),basename(programPath),8*1024*1024);
ck(rawProgram.length===programRegistration.programBytes&&sha(rawProgram)===programRegistration.programSha256,"registered matrix word program");
const program=JSON.parse(rawProgram.toString("utf8"));
ck(program.schema==="pqgc01b-matrix-word-program/v44"&&program.input_words===93&&program.target_word===92,"matrix word program geometry");
const nativeRegistration=read("./native_v44_capture_receipt.json"),rawMatrixCases=bounded("matrix44-cases.json",262144),nativeMatrixCases=JSON.parse(rawMatrixCases.toString("utf8"));
ck(sha(rawMatrixCases)===nativeRegistration.captures["matrix44-cases.json"].sha256&&rawMatrixCases.length===nativeRegistration.captures["matrix44-cases.json"].bytes,"registered native matrix capture");
ck(nativeMatrixCases.schema==="pqgc01b-native-matrix-cases/v44"&&nativeMatrixCases.packet_words===93&&nativeMatrixCases.native_read_words===84&&Array.isArray(nativeMatrixCases.cases)&&nativeMatrixCases.cases.length===21,"native matrix case geometry");
const nativeMatrixRows=[],nativeMatrixResults=[];
for(let i=0;i<nativeMatrixCases.cases.length;i++){
 const row=nativeMatrixCases.cases[i],registered=nativeRegistration.cases[i],input=unhex(row.input_words,1488),rhs=unhex(row.rhs,16),target=unhex(row.target,16),comb=unhex(row.comb_partial,1024),value=evaluateProgram44(program,packet44(input));
 ck(row.kind===registered.kind&&sha(input)===registered.input_sha256&&sha(rhs)===registered.rhs_sha256&&sha(target)===registered.target_sha256&&sha(comb)===registered.comb_partial_sha256,"native matrix row digests "+row.kind);
 ck(typeof row.accept==="boolean"&&value.equal===row.accept&&row.accept===registered.accept&&value.rhs===word42(rhs,0)&&value.target===word42(target,0),"native matrix program parity "+row.kind);
 if(i===0)ck(equal(input,lBytes.matrix_words)&&equal(rhs,lBytes.matrix_rhs)&&equal(comb,lBytes.matrix_comb_partial),"native matrix honest aliases");
 const output=matrixOutput44(value);nativeMatrixRows.push(fixtureRow44(row.kind,input,output,i));nativeMatrixResults.push({kind:row.kind,matrix_equal:+value.equal,input_sha256:sha(input),rhs_sha256:sha(rhs),output_sha256:sha(output)});
}
ck(nativeMatrixResults.filter(x=>x.matrix_equal).length===17,"native matrix accepted count");
const allFixtures=saveFixtures44("matrix-all-fixtures.json","matrix",nativeMatrixRows,11904,129);
const standaloneSelection=[0,1,2,5],standaloneRows=standaloneSelection.map((index,trial)=>({...nativeMatrixRows[index],trial}));
const standaloneFixtures=saveFixtures44("matrix-fixtures.json","matrix",standaloneRows,11904,129);
const mutations=[["final_c","final_c",false],["lincheck_round_regrind","lc_one_0",true],["lincheck_partial_regrind","lc_z_partial",true]];
function changedBits(a,b){let n=0;for(let i=0;i<a.length;i++){let x=a[i]^b[i];while(x){x&=x-1;n++;}}return n;}
function mutationMetadata(base,changed,name,grind){
 const sources=[];let nonceSources=0,nonceBits=0,proofBits=0;
 for(const source of s.sources){const a=base.subarray(source.offset,source.offset+source.bytes),b=changed.subarray(source.offset,source.offset+source.bytes);if(equal(a,b))continue;const bits=changedBits(a,b);
  if(source.name===name){ck(bits===1&&a[0]!==b[0]&&equal(a.subarray(1),b.subarray(1)),"one native proof bit changed");proofBits+=bits;}
  else{ck(grind&&source.name.startsWith("nonce_")&&!source.name.startsWith("nonce_zc_")&&source.name!=="nonce_lc_alpha"&&source.name!=="nonce_lc_beta","only later nonce repair");if(name==="lc_z_partial")ck(!source.name.startsWith("nonce_lc_r_"),"partial mutation preserves round nonces");nonceSources++;nonceBits+=bits;}sources.push({name:source.name,bits});
 }
 ck(proofBits===1&&((grind&&nonceSources>0)||(!grind&&nonceSources===0)),"native mutation coverage");return {source:name,proofBits,regrind:grind,nonceSources,nonceBits,changedSources:sources};
}
function caseInvariants(connected,base,kind){
 const ref=connected.prior;ck(equal(ref.transcript.suffix.start.cv,ref.transcript.prefix.cv),"derived prefix boundary mutation");
 if(kind==="final_c")ck(!connected.upstreamOk&&ref.transcript.ok&&!ref.arithmetic.cEqual&&ref.arithmetic.abEqual&&equal(ref.transcript.output,base.prior.transcript.output)&&equal(connected.lincheck.output,base.lincheck.output),"final C transcript and lincheck isolation");
 else{ck(connected.upstreamOk&&ref.transcript.predicates.length===109&&ref.transcript.predicates.every(Boolean)&&equal(ref.arithmetic.output,base.prior.arithmetic.output),"reground lincheck retains V42 acceptance");ck(connected.lincheck.cClaim.every((x,i)=>x===base.lincheck.cClaim[i])&&!connected.lincheck.abClaim.every((x,i)=>x===base.lincheck.abClaim[i]),"reground lincheck address claims");
  if(kind==="lincheck_round_regrind")ck(connected.lincheck.running[8]!==base.lincheck.running[8],"reground pending matrix target changed");
  else ck(connected.lincheck.running.every((x,i)=>x===base.lincheck.running[i])&&changedBits(connected.lincheck.output.subarray(70*16),base.lincheck.output.subarray(70*16))===1,"reground partial retains target with one matrix bit");
 }
}
const cases=[{kind:"honest",input,ref:nativeRef,connected:nativeConnected,mutation:null}];
for(const [kind,name,grind] of mutations){
 const a=input.slice();a[by[name].offset]^=1;const connected=referenceConnected43(lib,sc,a,grind),mutation=mutationMetadata(input,a,name,grind);caseInvariants(connected,nativeConnected,kind);
 cases.push({kind,input:a,ref:connected.prior,connected,mutation});
}


ck(sc.offsets.matrix===54089&&sc.outputs===65993&&sc.outputs-sc.offsets.matrix===93*128,"matrix source bit range");
const connectedRows=[],connectedResults=[],expectedFlags=[[1,1,1],[0,1,0],[1,0,0],[1,0,0]];
for(let i=0;i<cases.length;i++){
 const row=cases[i],packet=sliceBits44(row.connected.output,54089,93*128),value=evaluateProgram44(program,packet44(packet));
 ck(equal(packet,row.connected.lincheck.output.subarray(70*16)),"connected matrix packet alias "+row.kind);
 if(i<2)ck(equal(packet,lBytes.matrix_words)&&value.rhs===lWords("matrix_rhs")[0],"honest and final C native matrix aliases");
 const upstream=+row.connected.upstreamOk,matrix=+value.equal,combined=upstream&matrix;
 ck([upstream,matrix,combined].every((x,j)=>x===expectedFlags[i][j]),"connected matrix acceptance "+row.kind);
 const output=new Uint8Array(Math.ceil(66123/8));
 for(let j=0;j<65993;j++)put(output,j,bit(row.connected.output,j));
 put(output,65993,matrix);put(output,65994,combined);
 for(let j=0;j<128;j++)put(output,65995+j,Number(value.rhs>>BigInt(j)&1n));
 ck(equal(sliceBits44(output,0,65993),row.connected.output)&&equal(sliceBits44(output,54089,93*128),packet),"all prior output bits retained "+row.kind);
 ck(equal(sliceBits44(output,65993,1),matrixOutput44(value).subarray(0,1).map(x=>x&1)),"connected matrix equality bit "+row.kind);
 const rhsBytes=new Uint8Array(16);for(let j=0;j<128;j++)put(rhsBytes,j,Number(value.rhs>>BigInt(j)&1n));
 ck(equal(sliceBits44(output,65995,128),rhsBytes),"connected RHS bit layout "+row.kind);
 connectedRows.push(fixtureRow44(row.kind,row.input,output,i));
 connectedResults.push({trial:i,kind:row.kind,upstream_accept:upstream,matrix_equal:matrix,combined_accept:combined,pow:+row.ref.transcript.ok,c_equal:+row.ref.arithmetic.cEqual,ab_equal:+row.ref.arithmetic.abEqual,mutation:row.mutation,input_sha256:sha(row.input),v43_output_sha256:sha(row.connected.output),matrix_packet_sha256:sha(packet),rhs_sha256:sha(rhsBytes),output_sha256:sha(output)});
}
const connectedFixtures=saveFixtures44("matrix-connected-fixtures.json","matrix-connected",connectedRows,165952,66123);
const sourceNames=["replay_native_v44.mjs","replay_native_v43.mjs","matrix_program_v44.mjs","connect_lincheck_v43.mjs","connect_zerocheck_v42.mjs","lincheck_controls_v43.mjs"];
console.log(JSON.stringify({
 schema:"pqgc01b-native-matrix-replay/v44",upstream:"d5050a6baaccec3270c0609dd74c9f8d75dd5f24",passed:true,
 programSha256:sha(rawProgram),nativeMatrixCasesSha256:sha(rawMatrixCases),nativeTraceRows:666,nativeOps:657,nativePowChecks:109,nativeStateSnapshots:7,
 prefixTraceRows:92,prefixOps:90,prefixPowChecks:29,prefixHashRows:117,suffixHashRows:401,fullHashRows:518,prefixSampledWords:prefixWords,
 independentPrefixHistogramParity:true,archivedHashHistogramParity:true,archivedNativeProfilesChecked:archived.length,nativeTraceByteChecks:traceByteChecks,statementCapAliasByteChecks:statementCapAliasChecks,
 nativeSourceCount:s.sources.length,externalIncomingCvBits:0,connectedInputBits:165952,prefixOutputBits:65993,connectedOutputBits:66123,matrixInputBits:11904,matrixOutputBits:129,newExternalInputBits:0,
 matrixPacketStartBit:54089,matrixPacketEndBitExclusive:65993,matrixEqualBit:65993,combinedAcceptBit:65994,matrixRhsStartBit:65995,
 nativeZerocheckProofAliasBytes:proofAliasBytes,nativeZerocheckChallengeAliasBytes:challengeAliasBytes,nativeInterpolationValueChecks:interpolationChecks,nativePublicConstantsParity:true,
 nativeLincheckProofAliasBytes:lincheckProofAliasBytes,nativeLincheckChallengeAliasBytes:lincheckChallengeAliasBytes,nativeLincheckZerocheckClaimAliasBytes:nativeZerocheckClaim.length,nativeLincheckNamedWordChecks:lincheckNamedWordChecks,nativeLincheckInterpolationValueChecks:lincheckInterpolationChecks,
 nativeLincheckInputWords:127,nativeLincheckOutputWords:163,nativeMatrixPacketWords:93,nativeMatrixReadWords:84,ignoredPacketWords:M44.ignoredWords,nativeMatrixCombWords:64,nativeMatrixNnz:lc.matrix_nnz,
 nativeCaseCount:21,nativeAcceptedCases:17,nativeRejectedCases:4,nativeMatrixCases:nativeMatrixResults,
 standaloneSelection:standaloneSelection.map(i=>nativeMatrixRows[i].kind),standaloneFlags:standaloneSelection.map(i=>nativeMatrixResults[i].matrix_equal),connectedCases:connectedResults,
 native_lincheck_sha256:sha(rawLincheck),native_lincheck_controls_sha256:sha(rawNativeControls),native_zerocheck_sha256:sha(rawZerocheck),native_public_constants_sha256:sha(rawPublic),prefix_trace_sha256:sha(rawPrefix),merged_trace_sha256:sha(rawTrace),native_trace_sha256:sha(cat(rawPrefix,rawTrace)),
 fixtures:{all:allFixtures,standalone:standaloneFixtures,connected:connectedFixtures},sources:Object.fromEntries(sourceNames.map(name=>[name,sha(readFileSync(new URL("./"+name,import.meta.url)))])),
 assertions:{nativeAliasesPreserved:true,allNativeMatrixRhsMatched:true,allNativeMatrixDecisionsMatched:true,packetDerivedFromV43OutputBits:true,allV43OutputBitsPreservedInFixtures:true,all109PowChecksPassAfterRegrind:true,earlierNoncesPreserved:true,oneSelectedProofBitPerMutation:true,finalCLeavesMatrixPacketUnchanged:true,roundAndPartialRegrindsFailMatrixEquality:true},
 scope:"Native source extraction, full V43 trace and alias checks, and matrix fixture construction. Matrix equality and prior V43 acceptance produce a combined output; ring-switch and merged/assist arithmetic remain pending. Physical execution uses these exact fixture files in the separate V44 runner."
},null,2));
