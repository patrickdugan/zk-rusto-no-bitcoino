import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
export function buildOriginalBasis(baseRaw,fullRaw,laneMajor){
 const ni=5120,no=2048,lanes=16,P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++;};
 const bm=(a,b)=>{let c=0n;while(b){if(b&1n)c^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return c;};
 const fm=(a,b)=>{const a0=a&M,a1=a>>128n,b0=b&M,b1=b>>128n,q=bm(a1,b1);return (bm(a0,b0)^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n))|((bm(a0,b1)^bm(a1,b0)^q)<<128n);};
 const sm=(a,b)=>bm(a&M,b)|(bm(a>>128n,b)<<128n);
 // Literal native per-output loop. The rotation is fixed by the commitment layout.
 function reference(w){
  const pt=Array.from({length:15},(_,i)=>w[(i+(laneMajor?9:0))%15]);
  const r=Array.from({length:12},(_,i)=>w[16+2*i]|(w[17+2*i]<<128n));
  let prefix=1n;for(let i=0;i<12;i++)prefix=fm(prefix,1n^pt[i]^r[i]);
  return Array.from({length:8},(_,y)=>{let suffix=1n;for(let j=0;j<3;j++)suffix=bm(suffix,pt[12+j]^((y>>j&1)?0n:1n));return sm(prefix,bm(w[15],suffix));});
 }
 let state=0xc0de034b2026n;const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state;};
 const words=Array.from({length:lanes},(_,l)=>Array.from({length:40},(_,i)=>l===0?0n:l===1?1n:l===2?M:l===3?BigInt(i%2):rand()));
 words[4][15]=0n;
 words[5][16]=1n^words[5][laneMajor?9:0];words[5][17]=0n;
 for(let j=0;j<3;j++)words[6][(12+j+(laneMajor?9:0))%15]=BigInt(j&1);
 words[8]=words[7].slice();words[8][15]^=1n;
 words[10]=words[9].slice();words[10][(12+(laneMajor?9:0))%15]^=1n;
 words[12]=words[11].slice();words[12][17]^=1n<<73n;
 const expected=words.map(reference);
 for(const i of [0,4,5])ck(expected[i].every(v=>v===0n),"zero edge");
 for(const [a,b] of [[7,8],[9,10],[11,12]])ck(expected[a].some((v,i)=>v!==expected[b][i]),"nondegenerate mutation");
 const input=new Uint16Array(ni);for(let l=0;l<lanes;l++)for(let i=0;i<40;i++)for(let k=0;k<128;k++)input[128*i+k]|=Number(words[l][i]>>BigInt(k)&1n)<<l;
 function parse(raw,n,o,g,a){
  const ls=raw.trimEnd().split("\n");ck(ls[0]===`${g} ${n+g}`&&ls[1]===`2 ${n/2} ${n/2}`&&ls[2]===`1 ${o}`&&ls[3]===""&&ls.length===g+4,"primitive header");
  const out=new Uint32Array(g*3);let count=0;
  for(let i=0;i<g;i++){const f=ls[i+4].split(" "),x=Number(f[2]),y=Number(f[3]),z=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&Number.isInteger(x)&&Number.isInteger(y)&&x>=0&&y>=0&&x<z&&y<z&&z===n+i&&["XOR","AND"].includes(f[5]),"primitive gate");out.set([x,y,t],3*i);count+=t;}
  ck(count===a,"primitive ANDs");return {n,o,g,out};
 }
 const base=parse(baseRaw,256,128,24024,675),full=parse(fullRaw,512,256,78469,1443);
 const ng=1250883,gates=new Uint32Array(3*ng),v=new Uint16Array(ni+2+ng);v[1]=65535;v.set(input,2);
 let at=0,ands=0,fullCalls=0,baseCalls=0,scalarCalls=0;
 function gate(a,b,t){const w=ni+2+at;if(at>=ng||a<0||b<0||a>=w||b>=w||!Number.isInteger(a)||!Number.isInteger(b)||(t!==0&&t!==1))throw Error("physical topology");gates[3*at]=a;gates[3*at+1]=b;gates[3*at+2]=t;v[w]=t?v[a]&v[b]:v[a]^v[b];at++;ands+=t;return w;}
 const range=(s,n)=>Array.from({length:n},(_,i)=>s+i),word=i=>range(2+128*i,128);
 function prim(p,ids){if(ids.length!==p.n)throw Error("primitive arity");const w=new Uint32Array(p.n+p.g);w.set(ids);for(let i=0;i<p.g;i++)w[p.n+i]=gate(w[p.out[3*i]],w[p.out[3*i+1]],p.out[3*i+2]);return Array.from(w.subarray(w.length-p.o));}
 const xor=(a,b)=>a.map((x,i)=>gate(x,b[i],0));
 const fmul=(a,b)=>{fullCalls++;return prim(full,a.concat(b));};
 const bmul=(a,b)=>{baseCalls++;return prim(base,a.concat(b));};
 const scale=(a,b)=>{scalarCalls++;return bmul(a.slice(0,128),b).concat(bmul(a.slice(128),b));};
 const pt=Array.from({length:15},(_,i)=>word((i+(laneMajor?9:0))%15));
 const factors=Array.from({length:12},(_,i)=>{const low=xor(word(16+2*i),pt[i]);low[0]=gate(low[0],1,0);return low.concat(word(17+2*i));});
 let prefix=factors[0];for(let i=1;i<12;i++)prefix=fmul(prefix,factors[i]);
 let out=[scale(prefix,word(15))];for(let j=0;j<3;j++){const hi=out.map(x=>scale(x,pt[12+j]));out=out.map((x,i)=>xor(x,hi[i])).concat(hi);}
 const outputs=out.flat();ck(outputs.length===no&&at===ng&&fullCalls===11&&scalarCalls===8&&baseCalls===16&&ands===26673,"exact circuit ledger");
 // Independently replay serialized triples into fresh wire storage.
 const replay=new Uint16Array(v.length);replay[1]=65535;replay.set(input,2);let counted=0;
 for(let i=0;i<ng;i++){const a=gates[3*i],b=gates[3*i+1],t=gates[3*i+2],w=ni+2+i;if(a>=w||b>=w||t>1)throw Error("replay topology");replay[w]=t?replay[a]&replay[b]:replay[a]^replay[b];counted+=t;}
 ck(counted===ands,"replay count");
 for(let l=0;l<lanes;l++)for(let i=0;i<no;i++){const want=Number(expected[l][i>>8]>>BigInt(i&255)&1n),w=outputs[i];ck((replay[w]>>l&1)===want&&(v[w]>>l&1)===want,"native-shaped reference parity");}
 const pack=(n,bit)=>{const a=new Uint8Array(Math.ceil(n/8));for(let i=0;i<n;i++)a[i>>3]|=bit(i)<<(i&7);return a;};
 const fixtures=words.map((_,l)=>({input:pack(ni,i=>input[i]>>l&1),output:pack(no,i=>replay[outputs[i]]>>l&1)}));
 return {receipt:{schema:"pqgc01b-original-basis/v34",lane_major:laneMajor,rotation:laneMajor?9:0,inputs:ni,outputs:no,full_calls:fullCalls,scalar_calls:scalarCalls,base_calls:baseCalls,gates:ng,ands,xors:ng-ands,serialized_bytes:24+4*no+12*ng,conditional_ciphertext_bytes:16*ands,fixture_cases:lanes,output_bit_assertions:lanes*no,assertions,source_count_prediction:{full:12,scalar:8,base_only:32,native_base:84,prior_ands:49716},candidate_saving_bytes:368688},gates,outputs,fixtures};
}
export function originalBasisBinding(){
 const N=18884,range=(s,n)=>Array.from({length:n},(_,i)=>s+i);
 // First 2048 external bits formerly supplied B. Replace with dense rho and gamma.
 // All other V33 input IDs remain stable.
 const bInputs=range(0,2048).concat(range(16*128,12*128),range(30*128,6*128),range(38*128,6*128));
 const v33Inputs=Array.from({length:N},(_,i)=>i<2048?{module:0,output:i}:{input:i});
 if(bInputs.length!==5120||new Set(bInputs).size!==5120)throw Error("B arity/alias");
 const uses=new Uint8Array(N);for(const i of bInputs)uses[i]++;for(const x of v33Inputs)if(x.input!==undefined)uses[x.input]++;
 for(let i=0;i<N;i++){const n=i<2048?1:bInputs.includes(i)?2:1;if(uses[i]!==n)throw Error("external coverage");}
 return {schema:"pqgc01b-original-basis-binding/v34",global_inputs:N,basis_inputs:bInputs,prior_connected_inputs:v33Inputs,outputs:257,assertions:N+2,combined_gates:68279189+1250883,combined_ands:2130525+26673,combined_ciphertext_bytes:16*(2130525+26673),scope:"Wire binding plan only; V33 physical netlist not regenerated here. Shared original challenge wires and raw rho/gamma still require upstream transcript binding."};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [mode,dir,bp,ep]=process.argv.slice(2);if(!["dense","lane"].includes(mode)||!dir||!bp||!ep)throw Error("usage: original_basis_v34.mjs dense|lane OUT_DIR GF128_BRISTOL F256_BRISTOL");
 if(new Uint8Array(new Uint32Array([1]).buffer)[0]!==1)throw Error("little-endian runner required");mkdirSync(dir,{recursive:true});
 const x=buildOriginalBasis(readFileSync(bp,"utf8"),readFileSync(ep,"utf8"),mode==="lane");const h=Buffer.alloc(24+4*x.outputs.length);h.write("PQGCPB01");[x.receipt.inputs,x.outputs.length,x.receipt.gates,x.receipt.ands].forEach((v,i)=>h.writeUInt32LE(v,8+4*i));x.outputs.forEach((v,i)=>h.writeUInt32LE(v,24+4*i));const raw=Buffer.concat([h,Buffer.from(x.gates.buffer)]);if(raw.length!==x.receipt.serialized_bytes)throw Error("length");writeFileSync(join(dir,mode+".pqgcpb"),raw);
 const sha=b=>createHash("sha256").update(b).digest("hex"),hex=b=>Buffer.from(b).toString("hex");writeFileSync(join(dir,mode+"-fixtures.json"),JSON.stringify({schema:"pqgc01b-original-basis-fixtures/v34",mode,netlist_sha256:sha(raw),rows:x.fixtures.map((f,i)=>({trial:i,input_hex:hex(f.input),output_hex:hex(f.output),input_sha256:sha(f.input),expected_output_sha256:sha(f.output)}))},null,2)+"\n");console.log(JSON.stringify(x.receipt,null,2));
}
