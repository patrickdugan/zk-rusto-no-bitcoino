import {readFileSync,writeFileSync,mkdirSync,openSync,readSync,closeSync,fstatSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
import {schedule41,reference41,fixtures41} from "./full_transcript_v41.mjs";
import {Z42,referenceZerocheck42,bit42,put42,sink42} from "./zerocheck_v42.mjs";
const ck=(x,m)=>{if(!x)throw Error(m);};
export const V41_HASH42="3e5827bdeb45043bccd6f7e9fb9bddaa53d8848097e87383faa707822d519a7a";
export const ARITH_HASH42="4c31cecb3ce90c34d0613a14d816203310c454e9429e25240da748a642457d79";
export const CONNECTED42={inputs:165952,outputs:45129,gates:38871941,ands:5098946};
export function schedule42(){
 const transcript=schedule41(),by=Object.fromEntries(transcript.sources.map(x=>[x.name,x])),challenge={};let at=transcript.offsets.prefixAux;
 for(const x of transcript.aux){challenge[x.name]={start:at,count:x.n*128};at+=x.n*128;}ck(at===transcript.outputBits,"prefix output span");
 const bindings=[],src=name=>{const x=by[name];ck(x,"shared proof source");bindings.push({name,kind:"input",start:x.offset*8,count:x.bytes*8});},sample=name=>{const x=challenge[name];ck(x,"derived challenge");bindings.push({name,kind:"transcript",...x});};
 src("zc_round1_ab");src("zc_round1_c");for(let i=0;i<16;i++){src("zc_one_"+i);src("zc_inf_"+i);}src("zc_final_a");src("zc_final_b");bindings.push({name:"final_c",kind:"input",start:transcript.inputBytes*8,count:128});sample("zc_outer");sample("zc_skip");for(let i=0;i<16;i++)sample("zc_r_"+i);
 ck(bindings.reduce((n,x)=>n+x.count,0)===Z42.inputs,"arithmetic binding width");const sources=transcript.sources.concat({name:"final_c",offset:transcript.inputBytes,bytes:16,oldStart:null});
 return {schema:"pqgc01b-zerocheck-transcript-schedule/v42",transcript,sources,bindings,inputs:CONNECTED42.inputs,inputBytes:20744,outputs:CONNECTED42.outputs,outputIds:transcript.outputIds,compactExternalBits:1344576,offsets:{transcriptAccept:33861,arithmetic:33862},scope:"Shared V41 proof observations and circuit-derived challenges feed exact Phi8 zerocheck arithmetic. The final-C proof field adds16 bytes and is compared with its derived interpolant."};
}
export function arithmeticInput42(s,input,transcriptOutput){
 ck(input.length===s.inputBytes&&transcriptOutput.length===Math.ceil(s.transcript.outputBits/8),"connected source widths");const a=new Uint8Array(Z42.inputBytes);let at=0;
 for(const x of s.bindings){const from=x.kind==="input"?input:transcriptOutput;for(let j=0;j<x.count;j++)put42(a,at++,bit42(from,x.start+j));}ck(at===Z42.inputs,"all arithmetic input wires");return a;
}
export function referenceConnected42(lib,s,input,grind=false){
 ck(input.length===s.inputBytes,"V42 input width");const transcript=reference41(lib,s.transcript,input.subarray(0,s.transcript.inputBytes),grind),arithmeticInput=arithmeticInput42(s,input,transcript.output),arithmetic=referenceZerocheck42(arithmeticInput),ok=transcript.ok&&arithmetic.ok,output=new Uint8Array(Math.ceil(s.outputs/8));
 for(let i=0;i<s.transcript.outputBits;i++)put42(output,i,bit42(transcript.output,i));put42(output,0,+ok);put42(output,s.offsets.transcriptAccept,+transcript.ok);for(let i=0;i<Z42.outputs;i++)put42(output,s.offsets.arithmetic+i,bit42(arithmetic.output,i));return {ok,output,transcript,arithmetic,arithmeticInput};
}
export function fixturesConnected42(lib,s){
 const seed=fixtures41(lib,s.transcript)[0],input=new Uint8Array(s.inputBytes);input.set(seed.input);const by=Object.fromEntries(s.sources.map(x=>[x.name,x]));let r=referenceConnected42(lib,s,input);
 function set(name,x){for(let i=0;i<16;i++)input[by[name].offset+i]=Number(x>>BigInt(8*i)&255n);}
 set("zc_final_a",1n);set("zc_final_b",r.arithmetic.claims.at(-1));set("final_c",r.arithmetic.computedC);r=referenceConnected42(lib,s,input,true);ck(r.ok,"synthetic transcript and zerocheck acceptance");const out=[{kind:"honest",input,ref:r}];
 for(const [kind,name] of [["final_c","final_c"],["zerocheck_final_a","zc_final_a"],["prefix_nonce","nonce_zc_initial"]]){let a,ref;for(let j=0;j<8;j++){a=input.slice();a[by[name].offset]^=1<<j;ref=referenceConnected42(lib,s,a);if(!ref.ok)break;}ck(!ref.ok,"single-bit connected rejection");out.push({kind,input:a,ref});}
 ck(out[1].ref.transcript.ok&&!out[1].ref.arithmetic.cEqual&&out[1].ref.arithmetic.abEqual&&Buffer.from(out[1].ref.transcript.output).equals(Buffer.from(r.transcript.output)),"final C leaves all transcript outputs unchanged");return out;
}

export function buildConnected42(s,transcriptPath,arithmeticPath,fixtures,emit){
 const ni=s.inputs,lanes=fixtures.length;ck(lanes>0&&lanes<=16&&fixtures.every(x=>x.input.length===s.inputBytes),"connected fixture bounds");const R=2**lanes,one=R+(R-1),buffer=emit?new Uint32Array(3*65536):null;let used=0,gates=0,ands=0;
 if(emit)emit.begin(ni,s.outputs);function flush(){if(emit&&used){emit.gates(buffer.subarray(0,3*used));used=0;}}
 function gate(a,b,t){const x=Math.floor(a/R),y=Math.floor(b/R),w=ni+2+gates;ck(Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&x>=0&&y>=0&&x<w&&y<w&&(t===0||t===1)&&gates<40000000,"connected topology");if(buffer){buffer.set([x,y,t],3*used);if(++used===65536)flush();}gates++;ands+=t;return w*R+(t?(a%R)&(b%R):(a%R)^(b%R));}
 const input=new Float64Array(ni);for(let i=0;i<ni;i++){let v=0;for(let l=0;l<lanes;l++)v|=bit42(fixtures[l].input,i)<<l;input[i]=(i+2)*R+v;}
 function instantiate(path,spec,inputs){
  ck(inputs.length===spec.inputs,"component input binding");const fd=openSync(path,"r"),h=Buffer.alloc(24+4*spec.outputs),hash=createHash("sha256"),w=new Float64Array(spec.inputs+2+spec.gates);w[1]=one;w.set(inputs,2);let counted=0;
  function exact(b,offset){let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,offset+at);ck(n>0,"short component read");at+=n;}}
  try{exact(h,0);hash.update(h);ck(h.subarray(0,8).toString("ascii")==="PQGCPB01"&&[spec.inputs,spec.outputs,spec.gates,spec.ands].every((x,i)=>h.readUInt32LE(8+4*i)===x)&&fstatSync(fd).size===h.length+12*spec.gates,"component registered header/size");const b=Buffer.alloc(12*65536);
   for(let at=0;at<spec.gates;){const n=Math.min(65536,spec.gates-at),q=b.subarray(0,12*n);exact(q,h.length+12*at);hash.update(q);for(let i=0;i<n;i++){const a=q.readUInt32LE(12*i),b=q.readUInt32LE(12*i+4),t=q.readUInt32LE(12*i+8),id=spec.inputs+2+at+i;ck(a<id&&b<id&&t<=1,"component topology");w[id]=gate(w[a],w[b],t);counted+=t;}at+=n;}
   ck(fstatSync(fd).size===h.length+12*spec.gates,"component unchanged during read");
  }finally{closeSync(fd);}
  ck(counted===spec.ands&&hash.digest("hex")===spec.sha256,"component digest/count");return Array.from({length:spec.outputs},(_,i)=>{const id=h.readUInt32LE(24+4*i);ck(id<w.length,"component output bound");return w[id];});
 }
 const tr=instantiate(transcriptPath,{inputs:165824,outputs:33861,gates:33653671,ands:4954447,sha256:V41_HASH42},input.subarray(0,165824)),bound=[];
 for(const x of s.bindings){const from=x.kind==="input"?input:tr;for(let i=0;i<x.count;i++)bound.push(from[x.start+i]);}
 const ar=instantiate(arithmeticPath,{inputs:24192,outputs:11267,gates:5218269,ands:144498,sha256:ARITH_HASH42},bound),out=[gate(tr[0],ar[0],1),...tr.slice(1),tr[0],...ar];
 ck(out.length===s.outputs&&gates===CONNECTED42.gates&&ands===CONNECTED42.ands,"connected exact counts");let transcriptOutputBitChecks=0,arithmeticOutputBitChecks=0,outputBitChecks=0;
 for(let l=0;l<lanes;l++){
  for(let i=0;i<tr.length;i++){ck(((tr[i]%R)>>l&1)===bit42(fixtures[l].ref.transcript.output,i),"physical transcript output");transcriptOutputBitChecks++;}
  for(let i=0;i<ar.length;i++){ck(((ar[i]%R)>>l&1)===bit42(fixtures[l].ref.arithmetic.output,i),"physical zerocheck output");arithmeticOutputBitChecks++;}
  for(let i=0;i<out.length;i++){ck(((out[i]%R)>>l&1)===bit42(fixtures[l].ref.output,i),"physical connected output");outputBitChecks++;}
 }
 flush();if(emit)emit.end({inputs:ni,outputs:out.map(x=>Math.floor(x/R)),gates,ands});
 return {schema:"pqgc01b-zerocheck-transcript-circuit/v42",inputs:ni,outputs:out.length,gates,ands,xors:gates-ands,serialized_bytes:24+4*out.length+12*gates,conditional_ciphertext_bytes:16*ands,transcriptGates:33653671,transcriptAnds:4954447,zerocheckGates:5218269,zerocheckAnds:144498,conjunctionAnds:1,transcriptNetlistSha256:V41_HASH42,zerocheckNetlistSha256:ARITH_HASH42,sharedProofBits:162*128,derivedChallengeBits:26*128,newFinalCProofBits:128,auxiliaryWitnessBits:0,gateChecks:gates,transcriptOutputBitChecks,arithmeticOutputBitChecks,outputBitChecks,fixtures:lanes,accepted:fixtures.filter(x=>x.ref.ok).length};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [dir,tr,ar]=process.argv.slice(2);ck(dir&&tr&&ar&&process.argv.length===5,"usage: connect_zerocheck_v42.mjs OUT_DIR V41_NETLIST ZEROCHECK_NETLIST");mkdirSync(dir,{recursive:true});const lib=hashShapeLibrary(),s=schedule42(),fx=fixturesConnected42(lib,s),r=buildConnected42(s,tr,ar,fx,sink42(join(dir,"zerocheck-transcript.pqgcpb"))),sha=x=>createHash("sha256").update(x).digest("hex"),hex=x=>Buffer.from(x).toString("hex");
 writeFileSync(join(dir,"zerocheck-transcript-fixtures.json"),JSON.stringify({schema:"pqgc01b-zerocheck-transcript-fixtures/v42",mode:"zerocheck-transcript",rows:fx.map((x,i)=>({trial:i,kind:x.kind,accept:+x.ref.ok,pow:+x.ref.transcript.ok,c_equal:+x.ref.arithmetic.cEqual,ab_equal:+x.ref.arithmetic.abEqual,input_hex:hex(x.input),output_hex:hex(x.ref.output),input_sha256:sha(x.input),expected_output_sha256:sha(x.ref.output)}))},null,2)+"\n");
 writeFileSync(join(dir,"schedule-v42.json"),JSON.stringify(s,null,2)+"\n");console.log(JSON.stringify(r,null,2));
}
