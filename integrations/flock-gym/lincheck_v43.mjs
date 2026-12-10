import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {PHI_BASIS42,phi42,mul42,inv42,word42,bit42,parsePrimitive42,sink42,interpolateReference42} from "./zerocheck_v42.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);},MASK=(1n<<128n)-1n;
export const L43={inputs:16256,inputWords:127,inputBytes:2032,outputs:20864,outputWords:163,outputBytes:2608,proofWords:80,claimWord:80,alphaWord:116,betaWord:117,roundWord:118,skipWord:126,diagnosticWords:34,addressWords:36,matrixWords:93,matrixOutputWord:70,arithmeticAcceptanceBits:0};
export const LAYOUT43={running:{word:0,count:9},w:{word:9,count:1},rr:{word:10,count:8},xInner:{word:18,count:8},xOuter:{word:26,count:8},abClaim:{word:34,count:18},cClaim:{word:52,count:18},matrix:{word:70,count:93}};

export function packWords43(words){
 ck(Array.isArray(words)&&words.every(x=>typeof x==="bigint"&&x>=0n&&x<=MASK),"canonical F128 words");
 const bytes=new Uint8Array(16*words.length);words.forEach((x,j)=>{for(let i=0;i<16;i++)bytes[16*j+i]=Number(x>>BigInt(8*i)&255n);});return bytes;
}
export function input43(words){ck(words.length===L43.inputWords,"127 lincheck input words");return packWords43(words);}
export function words43(input){ck(input.length===L43.inputBytes,"lincheck input width");return Array.from({length:L43.inputWords},(_,i)=>word42(input,16*i));}

// Literal native quadratic updates and product-form interpolation form the
// oracle. The circuit uses two products per round and an affine tree.
export function referenceLincheck43(input){
 const words=words43(input),pairs=Array.from({length:8},(_,i)=>words.slice(2*i,2*i+2)),partial=words.slice(16,80),zc=words.slice(80,116),mlv=zc.slice(1,17),rest=zc.slice(17,33),alpha=words[116],beta=words[117],rhos=words.slice(118,126),skip=words[126];
 const xInner=[mlv[0],...mlv.slice(9)],xOuter=mlv.slice(1,9),rr=rhos.slice().reverse();
 let current=mul42(alpha,zc[33])^zc[34]^beta;const running=[current],e0s=[],c1s=[];
 for(let i=0;i<8;i++){const [e1,inf]=pairs[i],e0=current^e1,c1=e0^e1^inf,r=rhos[i];e0s.push(e0);c1s.push(c1);current=mul42(mul42(inf,r),r)^mul42(c1,r)^e0;running.push(current);}
 const w=interpolateReference42(partial,6,0n,skip),abClaim=[skip,rr[0],...xOuter,...rr.slice(1),w],cClaim=[zc[0],...rest,zc[35]],matrix=[alpha,beta,zc[0],...xInner,...rr,...partial,...xOuter,1n,current];
 const outputWords=[...running,w,...rr,...xInner,...xOuter,...abClaim,...cClaim,...matrix];
 ck(xInner.length===8&&xOuter.length===8&&abClaim.length===18&&cClaim.length===18&&matrix.length===93&&outputWords.length===163,"lincheck output layout");
 return {running,e0s,c1s,w,rr,xInner,xOuter,abClaim,cClaim,matrix,partial,zc,alpha,beta,rhos,skip,output:packWords43(outputWords),matrixDischargePending:true};
}

export function fixturesLincheck43(){
 let state=0xc0de0431acbeefn;const random=()=>{state=(state*6364136223846793005n+1442695040888963407n)&MASK;return state;};
 function make(kind,edit=()=>{}){const words=Array.from({length:127},random);edit(words);const input=input43(words);return {kind,input,ref:referenceLincheck43(input)};}
 const out=[make("generic")];
 for(const i of [0,1,31,63,64])out.push(make("phi8_"+i,w=>w[126]=phi42(i)));
 out.push(make("all_zero",w=>w.fill(0n)),make("alpha_zero",w=>w[116]=0n),make("beta_zero",w=>w[117]=0n),make("rounds_at_zero",w=>w.fill(0n,118,126)),make("rounds_at_one",w=>w.fill(1n,118,126)),make("constant_partial",w=>w.fill(7n,16,80)),make("basis_partial",w=>{w.fill(0n,16,80);w[16]=1n;}),make("zero_partial",w=>w.fill(0n,16,80)),make("top_bit_challenges",w=>w.fill(1n<<127n,116,127)),make("second_generic"));
 ck(out.length===16,"lincheck fixture lanes");return out;
}

export function buildLincheck43(baseRaw,fixtures,emit){
 const p=parsePrimitive42(baseRaw,256,128,24024,675),lanes=fixtures.length;ck(lanes>0&&lanes<=16&&fixtures.every(x=>x.input.length===L43.inputBytes),"lincheck fixture bounds");
 const ni=L43.inputs,R=2**lanes,one=R+(R-1),buffer=emit?new Uint32Array(3*65536):null;let used=0,gates=0,ands=0,products=0,linearGates=0;
 if(emit)emit.begin(ni,L43.outputs);
 function flush(){if(emit&&used){emit.gates(buffer.subarray(0,3*used));used=0;}}
 function gate(a,b,t){const x=Math.floor(a/R),y=Math.floor(b/R),w=ni+2+gates;ck(Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&x>=0&&y>=0&&x<w&&y<w&&(t===0||t===1)&&gates<3000000,"lincheck gate topology");if(buffer){buffer.set([x,y,t],3*used);if(++used===65536)flush();}gates++;ands+=t;return w*R+(t?(a%R)&(b%R):(a%R)^(b%R));}
 const xor=(a,b)=>gate(a,b,0),add=(a,b)=>a.map((x,i)=>xor(x,b[i])),constant=x=>Array.from({length:128},(_,i)=>x>>BigInt(i)&1n?one:0),plusConstant=(a,x)=>a.map((v,i)=>x>>BigInt(i)&1n?xor(v,one):v);
 const inputs=new Float64Array(ni);for(let i=0;i<ni;i++){let value=0;for(let l=0;l<lanes;l++)value|=bit42(fixtures[l].input,i)<<l;inputs[i]=(i+2)*R+value;}
 const field=i=>Array.from(inputs.subarray(128*i,128*(i+1))),pairs=Array.from({length:8},(_,i)=>[field(2*i),field(2*i+1)]),partial=Array.from({length:64},(_,i)=>field(16+i)),zc=Array.from({length:36},(_,i)=>field(80+i)),alpha=field(116),beta=field(117),rhos=Array.from({length:8},(_,i)=>field(118+i)),skip=field(126);
 function mul(a,b){products++;const wires=new Float64Array(p.ni+p.ng);wires.set(a);wires.set(b,128);for(let i=0;i<p.ng;i++)wires[p.ni+i]=gate(wires[p.gates[3*i]],wires[p.gates[3*i+1]],p.gates[3*i+2]);return Array.from(wires.subarray(wires.length-128));}
 const maps=new Map();
 function linear(fn,value,key){let plan=maps.get(key);if(!plan){const cols=Array.from({length:128},(_,i)=>fn(1n<<BigInt(i))),rows=Array.from({length:128},(_,j)=>cols.reduce((v,c,i)=>v^((c>>BigInt(j)&1n)?1n<<BigInt(i):0n),0n));for(let width=2;width<=12;width++){const candidate=compileLinear(rows,128,width,true);if(!plan||candidate.xor_gates<plan.xor_gates||(candidate.xor_gates===plan.xor_gates&&candidate.depth<plan.depth))plan=candidate;}maps.set(key,plan);}const wires=value.slice();for(const [a,b] of plan.gate_pairs)wires.push(xor(wires[a],wires[b]));linearGates+=plan.xor_gates;return plan.outputs.map(i=>i<0?0:wires[i]);}
 let current=add(add(mul(alpha,zc[33]),zc[34]),beta);const running=[current],beforeRounds=products;
 for(let i=0;i<8;i++){const [e1,inf]=pairs[i],r=rhos[i],quadratic=linear(x=>mul42(x,x)^x,r,"square-plus");current=add(add(add(current,e1),mul(current,r)),mul(inf,quadratic));running.push(current);}
 const roundProducts=products-beforeRounds,den=[];
 function W(j,x){for(let k=0;k<j;k++)x=mul42(x,x)^mul42(den[k],x);return x;}
 for(let j=0;j<6;j++)den.push(W(j,PHI_BASIS42[j]));
 const T=(j,x)=>mul42(W(j,x),inv42(den[j])),tz=Array.from({length:6},(_,j)=>linear(x=>T(j,x),skip,"T/"+j)),cache=new Map();
 function at(j,offset){const key=j+"/"+offset.toString(16);if(!cache.has(key))cache.set(key,plusConstant(tz[j],T(j,offset)));return cache.get(key);}
 function interpolate(d,offset,begin=0){if(d===0)return partial[begin];const lo=interpolate(d-1,offset,begin),hi=interpolate(d-1,offset^PHI_BASIS42[d-1],begin+(1<<(d-1)));return add(lo,mul(at(d-1,offset),add(lo,hi)));}
 const beforeInterpolation=products,w=interpolate(6,0n),interpolationProducts=products-beforeInterpolation,rr=rhos.slice().reverse(),mlv=zc.slice(1,17),xInner=[mlv[0],...mlv.slice(9)],xOuter=mlv.slice(1,9),abClaim=[skip,rr[0],...xOuter,...rr.slice(1),w],cClaim=[zc[0],...zc.slice(17,33),zc[35]],matrix=[alpha,beta,zc[0],...xInner,...rr,...partial,...xOuter,constant(1n),current];
 const output=[...running,w,...rr,...xInner,...xOuter,...abClaim,...cClaim,...matrix].flat();
 ck(output.length===L43.outputs&&products===80&&roundProducts===16&&interpolationProducts===63&&ands===54000,"lincheck registered arithmetic count");
 let outputBitChecks=0;for(let l=0;l<lanes;l++)for(let i=0;i<output.length;i++){ck(((output[i]%R)>>l&1)===bit42(fixtures[l].ref.output,i),"lincheck oracle parity "+l+"/"+i);outputBitChecks++;}
 flush();if(emit)emit.end({inputs:ni,outputs:output.map(x=>Math.floor(x/R)),gates,ands});
 return {schema:"pqgc01b-lincheck-arithmetic/v43",inputs:ni,outputs:output.length,gates,ands,xors:gates-ands,serialized_bytes:24+4*output.length+12*gates,conditional_ciphertext_bytes:16*ands,initialProducts:1,roundProducts,interpolationProducts,primitiveProducts:products,linearGates,compiledLinearMaps:[...maps].map(([name,p])=>({name,xors:p.xor_gates,width:p.width,depth:p.depth})),gateChecks:gates,outputBitChecks,fixtures:lanes,arithmeticAcceptanceBits:0,matrixAssertionWords:93,matrixDischargePending:true,scope:"Fixed Phi8 union lincheck replay, reversed semantic challenges, AB/C address claims and all scalar inputs needed by the ordinary native matrix check. Native MatrixAssertion::check remains a separate obligation."};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [dir,base]=process.argv.slice(2);ck(dir&&base&&process.argv.length===4,"usage: lincheck_v43.mjs OUT_DIR F128_BRISTOL");mkdirSync(dir,{recursive:true});const fixtures=fixturesLincheck43(),receipt=buildLincheck43(readFileSync(base,"utf8"),fixtures,sink42(join(dir,"lincheck.pqgcpb"))),sha=x=>createHash("sha256").update(x).digest("hex"),hex=x=>Buffer.from(x).toString("hex");
 writeFileSync(join(dir,"lincheck-fixtures.json"),JSON.stringify({schema:"pqgc01b-lincheck-fixtures/v43",mode:"lincheck",matrixDischargePending:true,rows:fixtures.map((x,i)=>({trial:i,kind:x.kind,input_hex:hex(x.input),output_hex:hex(x.ref.output),input_sha256:sha(x.input),expected_output_sha256:sha(x.ref.output)}))},null,2)+"\n");console.log(JSON.stringify(receipt,null,2));
}
