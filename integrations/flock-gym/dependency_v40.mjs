// V40 transcript dependency controls and concrete framing mutants.
// Reads the deterministic synthetic fixture; it checks transcript behavior only.
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {schedule40,reference40} from "./merged_transcript_v40.mjs";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);};
const sha=b=>createHash("sha256").update(b).digest("hex");
const eq=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
const hex=b=>Buffer.from(b).toString("hex");
function replaceOnce(s,a,b){const i=s.indexOf(a);ck(i>=0&&s.indexOf(a,i+a.length)<0,"unique framing anchor: "+a.slice(0,80));return s.slice(0,i)+b+s.slice(i+a.length);}
function outputBitDifference(a,b){ck(a.length===b.length,"equal output widths");let count=0;for(let i=0;i<a.length;i++){let n=a[i]^b[i];while(n){n&=n-1;count++;}}return count;}

export async function dependency40(fixturesPath){
 const stored=JSON.parse(readFileSync(fixturesPath,"utf8"));
 ck(stored.schema==="pqgc01b-merged-transcript-fixtures/v40"&&stored.rows.length===4,"registered fixture schema");
 const good=stored.rows[0];ck(good.kind==="honest"&&good.accept===1,"honest fixture position");
 const s=schedule40(),lib=hashShapeLibrary(),input=Uint8Array.from(Buffer.from(good.input_hex,"hex")),expected=Uint8Array.from(Buffer.from(good.output_hex,"hex"));
 ck(input.length===s.inputBytes&&expected.length===Math.ceil(s.outputBits/8),"fixture widths");
 ck(sha(input)===good.input_sha256&&sha(expected)===good.expected_output_sha256,"fixture content hashes");
 ck((expected.at(-1)>>(s.outputBits%8))===0,"canonical unused output bits");
 const base=reference40(lib,s,input);
 ck(base.ok&&base.predicates.length===80&&base.predicates.every(Boolean)&&eq(base.output,expected),"honest reference matches stored full output");
 ck(base.end.buf.length===0&&base.end.run.length===32&&eq(base.end.cv,base.suffix.cv),"native late-join state shape");
 const sourceBy=Object.fromEntries(s.sources.map(x=>[x.name,x]));
 const controls=[
  ["dual_0","child"],["nonce_assist_gamma","child"],["assist_one_7","child"],
  ["anchor_v","child"],["anchor_inf_31","child"],["merged_one_0","parent"],
  ["merged_inf_14","parent"],["nonce_merged_r_8","parent"],["ring_values_0","parent"],["cap1","inner"]
 ];
 const rows=controls.map(([name,region])=>{
  const changed=input.slice(),offset=sourceBy[name].offset;changed[offset]^=1;
  const r=reference40(lib,s,changed);
  const same={rho:eq(r.rho,base.rho),handoff:eq(r.handoff.cv,base.handoff.cv),innerOutput:eq(r.suffix.output,base.suffix.output),pendingRun:eq(r.end.run,base.end.run)};
  ck(!r.ok,"one-bit source mutation must reject: "+name);
  if(region==="child")ck(same.rho&&same.handoff&&same.innerOutput&&!same.pendingRun,"assist child isolation and late-join influence: "+name);
  if(region==="parent")ck(!same.rho&&!same.handoff&&!same.innerOutput&&!same.pendingRun,"parent challenge propagation: "+name);
  if(region==="inner")ck(same.rho&&same.handoff&&!same.innerOutput&&same.pendingRun,"inner branch isolation: "+name);
  return {source:name,region,byteOffset:offset,bitWithinByte:0,inputSha256:sha(changed),outputSha256:sha(r.output),accepted:r.ok,powPassed:r.predicates.filter(Boolean).length,powChecks:r.predicates.length,sameAsHonest:same};
 });

 // These executable mutants deliberately reproduce four plausible framing
 // errors. Comparing all registered output bits catches the two mutations
 // whose PoW acceptance alone remains true.
 const sourceUrl=new URL("./merged_transcript_v40.mjs",import.meta.url),raw=readFileSync(sourceUrl,"utf8");
 const variants=[];
 variants.push(["rho_rotate_left_5",replaceOnce(raw,
  'const rho=cat(...Array.from({length:15},(_,i)=>sampled.get("merged_r_"+((i+6)%15))));',
  'const rho=cat(...Array.from({length:15},(_,i)=>sampled.get("merged_r_"+((i+5)%15))));')]);
 let batch=replaceOnce(raw,
  'const parent=state(input.slice(0,32)),start=snap(parent),prefixEvents=engine(parent,s.prefix),handoff=snap(parent);',
  `const parent=state(input.slice(0,32)),start=snap(parent),prefixEvents=engine(parent,s.prefix.slice(0,-2));
  engine(parent,[{op:"sample",name:"fork_seed_batched",n:2}]);
  const pair=sampled.get("fork_seed_batched");
  sampled.set("fork_seed_0",pair.slice(0,16));sampled.set("fork_seed_1",pair.slice(16,32));
  const handoff=snap(parent);`);
 batch=replaceOnce(batch,'ck(rows.length===88&&','ck(rows.length===87&&');
 batch=replaceOnce(batch,'ck(rows.length===205&&','ck(rows.length===204&&');
 variants.push(["fork_seed_sample_vec_2",batch]);

 const suffixRaw=readFileSync(new URL("./inner_transcript_v39.mjs",import.meta.url),"utf8");
 const begin=suffixRaw.indexOf("export function reference39("),end=suffixRaw.indexOf("export function fixtures39(",begin);
 ck(begin>=0&&end>begin,"suffix reference extraction");
 let earlyFunction=suffixRaw.slice(begin,end);
 earlyFunction=replaceOnce(earlyFunction,'export function reference39(lib,s,input,grind=false){','function prematureSuffix40(lib,s,input,grind=false,joined=[]){');
 earlyFunction=replaceOnce(earlyFunction,'buf=new Uint8Array(0),run=[],gamma','buf=new Uint8Array(0),run=joined.slice(),gamma');
 let early=replaceOnce(raw,
  'const suffix=reference39(lib,s.suffix,suffixInput,grind);',
  'const suffix=prematureSuffix40(lib,s.suffix,suffixInput,grind,[sampled.get("child_close_0"),sampled.get("child_close_1")]);');
 early+='\n'+earlyFunction;
 variants.push(["child_merge_before_inner",early]);
 variants.push(["discard_pending_join_run",replaceOnce(raw,
  'const pending=cat(sampled.get("child_close_0"),sampled.get("child_close_1")),ok=',
  'const pending=new Uint8Array(32),ok=')]);
 const framing=[];
 for(const [name,code] of variants){
  const absolute=code.replace(/from "(\.\/[^\"]+)"/g,(_m,path)=>'from '+JSON.stringify(new URL(path,sourceUrl).href));
  const module=await import('data:text/javascript;base64,'+Buffer.from(absolute).toString('base64'));
  const r=module.reference40(lib,s,input.slice()),different=outputBitDifference(r.output,expected);
  ck(different>0,"full-output oracle detects framing mutant: "+name);
  if(name==="rho_rotate_left_5")ck(r.ok&&!eq(r.rho,base.rho)&&eq(r.handoff.cv,base.handoff.cv),"rho mutant changes only coordinate interpretation");
  if(name==="fork_seed_sample_vec_2")ck(eq(r.rho,base.rho)&&!eq(r.handoff.cv,base.handoff.cv)&&!eq(r.end.run,base.end.run),"batched fork changes parent handoff and child seed");
  if(name==="child_merge_before_inner")ck(eq(r.rho,base.rho)&&eq(r.handoff.cv,base.handoff.cv)&&!eq(r.suffix.output,base.suffix.output)&&eq(r.end.run,base.end.run),"early merge changes inner transcript");
  if(name==="discard_pending_join_run")ck(r.ok&&eq(r.end.cv,base.end.cv)&&!eq(r.end.run,base.end.run),"CV-only endpoint misses pending child digest");
  framing.push({mutation:name,fullOutputMismatchDetected:true,differentOutputBits:different,powAccepted:r.ok,outputSha256:sha(r.output),pendingRunSha256:sha(r.end.run)});
 }
 return {schema:"pqgc01b-v40-transcript-dependency/v1",scope:"Deterministic synthetic transcript reference controls and executable framing mutants; no native arithmetic coverage",inputBits:s.inputBytes*8,outputBits:s.outputBits,compactExternalBits:s.compactExternalBits,honestInputSha256:sha(input),honestOutputSha256:sha(expected),mergedTranscriptSourceSha256:sha(raw),honest:{powPassed:80,powChecks:80,endPendingBytes:base.end.buf.length,endScalarRunWords:base.end.run.length/16,parentCvEqualsInnerEnd:hex(base.end.cv)===hex(base.suffix.cv)},singleBitControls:rows,framingMutants:framing,assertions:{allSingleBitControlsRejected:rows.every(x=>!x.accepted),childMessagesPreserveParentAndInner:true,parentMessagesReachBothBranches:true,innerMessagesPreserveChild:true,allFramingMutantsDetected:framing.every(x=>x.fullOutputMismatchDetected),acceptOnlyMissesRhoRotationAndDiscardedRun:true}};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 ck(process.argv.length===3,"usage: dependency_v40.mjs MERGED_TRANSCRIPT_FIXTURES_JSON");
 console.log(JSON.stringify(await dependency40(process.argv[2]),null,2));
}
