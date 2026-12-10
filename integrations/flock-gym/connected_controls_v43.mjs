// Connected controls keep V42 acceptance and the pending matrix obligation
// distinct, including a changed lincheck round with all nonces repaired.
import {readFileSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {createHash} from "node:crypto";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {lincheckOracle43,decodeLincheck43} from "./lincheck_controls_v43.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);},NI=165952,NO=65993,NG=40837988,NA=5152946,OLD_NO=45129;
const sha=b=>createHash("sha256").update(b).digest("hex");
const same=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
const bit=(a,i)=>a[i>>3]>>(i&7)&1;
function range(a,start,count){const out=new Uint8Array(Math.ceil(count/8));for(let i=0;i<count;i++)out[i>>3]|=bit(a,start+i)<<(i&7);return out;}
function independentInput(input,priorOutput){
 const chunks=[];for(let i=0;i<8;i++)chunks.push(input.slice(2752+40*i,2768+40*i),input.slice(2768+40*i,2784+40*i));
 chunks.push(input.slice(3072,4096),range(priorOutput,40521,36*128),range(priorOutput,32453,11*128));
 const bytes=Uint8Array.from(chunks.flatMap(x=>Array.from(x)));ck(bytes.length===2032,"independent lincheck source width");return bytes;
}

function replay(path,expectedHash,inputs){
 ck(inputs.length>0&&inputs.length<=16&&inputs.every(x=>x.length===NI/8)&&/^[0-9a-f]{64}$/.test(expectedHash),"connected replay arguments");
 const fd=openSync(path,"r"),head=Buffer.alloc(24+4*NO),digest=createHash("sha256"),mask=(1<<inputs.length)-1,w=new Uint16Array(NI+2+NG);let ands=0;
 const exact=(bytes,offset)=>{let at=0;while(at<bytes.length){const n=readSync(fd,bytes,at,bytes.length-at,offset+at);ck(n>0,"short connected netlist read");at+=n;}};
 try{
  exact(head,0);digest.update(head);ck(head.subarray(0,8).toString("ascii")==="PQGCPB01"&&[NI,NO,NG,NA].every((v,i)=>head.readUInt32LE(8+4*i)===v)&&fstatSync(fd).size===head.length+12*NG,"connected registered header and size");
  w[1]=mask;for(let i=0;i<NI;i++){let value=0;for(let l=0;l<inputs.length;l++)value|=bit(inputs[l],i)<<l;w[i+2]=value;}
  const buffer=Buffer.alloc(12*65536);
  for(let at=0;at<NG;){const n=Math.min(65536,NG-at),b=buffer.subarray(0,12*n);exact(b,head.length+12*at);digest.update(b);
   for(let i=0;i<n;i++){const a=b.readUInt32LE(12*i),c=b.readUInt32LE(12*i+4),t=b.readUInt32LE(12*i+8),id=NI+2+at+i;ck(a<id&&c<id&&t<=1,"connected gate topology");w[id]=t?w[a]&w[c]:w[a]^w[c];ands+=t;}at+=n;
  }
  ck(fstatSync(fd).size===head.length+12*NG,"connected netlist file remains fixed");
 }finally{closeSync(fd);}
 ck(ands===NA&&digest.digest("hex")===expectedHash,"connected digest and AND count");
 const ids=Array.from({length:NO},(_,i)=>head.readUInt32LE(24+4*i));ck(ids.every(id=>id<w.length),"connected output wire bound");
 return inputs.map((_,l)=>{const out=new Uint8Array(Math.ceil(NO/8));for(let i=0;i<NO;i++)out[i>>3]|=((w[ids[i]]>>l)&1)<<(i&7);return out;});
}

export async function connectedControls43(workDir,netlistHash){
 const {schedule43,referenceConnected43}=await import("./connect_lincheck_v43.mjs"),s=schedule43(),lib=hashShapeLibrary();
 ck(s.inputs===NI&&s.outputs===NO&&s.inputBytes===NI/8,"connected API shape");
 const stored=JSON.parse(readFileSync(join(workDir,"lincheck-transcript-fixtures.json"),"utf8"));ck(Array.isArray(stored.rows)&&stored.rows.length>0,"saved connected fixtures");
 const seed=Uint8Array.from(Buffer.from(stored.rows[0].input_hex,"hex"));ck(seed.length===NI/8,"seed input width");
 const by=Object.fromEntries(s.sources.map(x=>[x.name,x])),baseline=referenceConnected43(lib,s,seed.slice());
 ck(baseline.upstreamOk&&baseline.prior.arithmetic.ok&&baseline.prior.transcript.ok,"upstream honest fixture");
 const cases=[{name:"honest_upstream",input:seed.slice(),ref:baseline}],changed=[];
 for(const [name,source] of [["lincheck_round_repaired","lc_one_0"],["lincheck_partial_repaired","lc_z_partial"]]){
  const input=seed.slice();input[by[source].offset]^=1;const ref=referenceConnected43(lib,s,input,true);
  ck(ref.upstreamOk&&ref.prior.arithmetic.ok&&ref.prior.transcript.ok&&ref.prior.transcript.predicates.length===109&&ref.prior.transcript.predicates.every(Boolean),"repaired lincheck mutation keeps all V42 predicates: "+name);
  ck(same(ref.prior.arithmetic.output,baseline.prior.arithmetic.output),"repaired lincheck mutation preserves all zerocheck outputs");
  const nonceNames=[],nonceByteSet=new Set();for(const x of s.sources)if(x.name.startsWith("nonce_")){let different=false;for(let i=0;i<x.bytes;i++){nonceByteSet.add(x.offset+i);different ||= input[x.offset+i]!==seed[x.offset+i];}if(different)nonceNames.push(x.name);}
  let changedBits=0,nonceBits=0;for(let i=0;i<NI;i++)if(bit(input,i)!==bit(seed,i)){changedBits++;if(nonceByteSet.has(i>>3))nonceBits++;else ck(i===by[source].offset*8,"proof change is the selected single bit");}
  ck(changedBits===nonceBits+1,"mutation has one proof bit and repaired nonce bits");
  if(name==="lincheck_round_repaired")ck(ref.lincheck.running[8]!==baseline.lincheck.running[8],"changed round changes pending matrix target");
  else ck(same(ref.lincheck.running,baseline.lincheck.running)&&ref.lincheck.w!==baseline.lincheck.w,"partial change preserves round target and changes outgoing witness value");
  ck(ref.lincheck.matrix.at(-1)===ref.lincheck.running[8],"pending target exported to canonical matrix assertion");
  changed.push({name,proofSource:source,proofBitsChanged:1,nonceBitsChanged:nonceBits,nonceSourcesChanged:nonceNames.length,all109PowPredicatesPass:true,allZerocheckOutputsUnchanged:true,upstreamAcceptance:1,pendingTargetChanged:ref.lincheck.running[8]!==baseline.lincheck.running[8],pendingMatrixDischarge:true});cases.push({name,input,ref});
 }
 const cInput=seed.slice();cInput[by.final_c.offset]^=1;const cRef=referenceConnected43(lib,s,cInput);
 ck(!cRef.upstreamOk&&cRef.prior.transcript.ok&&!cRef.prior.arithmetic.cEqual&&same(cRef.lincheck.output,baseline.lincheck.output),"final C rejection propagates through existing V42 acceptance");cases.push({name:"final_c_existing_rejection",input:cInput,ref:cRef});
 for(const x of cases){
  const independent=lincheckOracle43(decodeLincheck43(x.ref.lincheckInput));ck(same(independent.output,x.ref.lincheck.output),"connected lincheck independent oracle "+x.name);
  ck(same(independentInput(x.input,x.ref.prior.output),x.ref.lincheckInput),"fixed proof, zerocheck and challenge source aliases");
  ck(bit(x.ref.output,0)===+x.ref.upstreamOk&&same(range(x.ref.output,0,OLD_NO),x.ref.prior.output),"V42 output vector passes through unchanged");
  ck(same(range(x.ref.output,OLD_NO,20864),independent.output),"connected appended arithmetic words");
 }
 const outputs=replay(join(workDir,"lincheck-transcript.pqgcpb"),netlistHash,cases.map(x=>x.input));
 for(let i=0;i<cases.length;i++){
  ck(same(outputs[i],cases[i].ref.output),"physical connected full output "+cases[i].name);
  const fromPhysical=lincheckOracle43(decodeLincheck43(independentInput(cases[i].input,range(outputs[i],0,OLD_NO))));
  ck(same(fromPhysical.output,range(outputs[i],OLD_NO,20864)),"physical upstream-derived lincheck arithmetic "+cases[i].name);
 }
 return {schema:"pqgc01b-connected-lincheck-controls/v43",scope:"Exact shared-wire lincheck derivation. Connected bit zero remains V42 acceptance; changed lincheck messages can preserve it while changing the exported matrix obligation.",netlistSha256:netlistHash,inputs:NI,outputs:NO,gates:NG,ands:NA,newAcceptanceGates:0,sourceSha256:{"connect_lincheck_v43.mjs":sha(readFileSync(new URL("./connect_lincheck_v43.mjs",import.meta.url)))},physicalCases:cases.length,physicalGateChecks:NG,physicalAndChecks:NA,physicalOutputBitChecks:cases.length*NO,controls:changed,cases:cases.map((x,i)=>({name:x.name,upstreamAcceptance:+x.ref.upstreamOk,inputSha256:sha(x.input),outputSha256:sha(outputs[i])})),assertions:{repairedRoundKeepsUpstreamAcceptance:true,repairedRoundChangesPendingMatrixTarget:true,repairedPartialKeepsTargetAndChangesWitnessValue:true,all109PowPredicatesPassedAfterRepair:true,allZerocheckOutputWordsPreservedAfterRepair:true,finalCExistingRejectionPropagates:true,original45129OutputBitsPassThrough:true,appendedLincheckWordsMatchIndependentOracle:true,fixedSourceAliasesVerified:true,lincheckInputReconstructedFromPhysicalPriorOutputs:true,allPhysicalOutputsMatch:true,matrixDischargePending:true}};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 ck(process.argv.length===4,"usage: connected_controls_v43.mjs WORK_DIR EXPECTED_CONNECTED_SHA256");console.log(JSON.stringify(await connectedControls43(...process.argv.slice(2)),null,2));
}
