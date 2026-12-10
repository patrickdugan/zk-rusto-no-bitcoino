import {readFileSync,writeFileSync,mkdirSync,openSync,writeSync,closeSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {batchInverse42} from "./batch_inverse_v42.mjs";
const ck=(x,m)=>{if(!x)throw Error(m);};
export const Z42={inputs:24192,inputWords:189,outputs:11267,inputBytes:3024,proofWords:163,outerWord:163,zWord:172,rhoWord:173,flags:3,diagnosticWords:52,claimWords:36};
export const PHI_BASIS42=[0x1n,0x0dcb364640a222fe6b8330483c2e9849n,0x3d5bd35c94646a247573da4a5f7710edn,0x6d58c4e181f9199f41a12db1f974f3acn,0xa72ec17764d7ced55e2f716f4ede412fn,0x4d52354a3a3d8c865cb10fbabcf00118n,0x553e92e8bc0ae9a795ed1f57f3632d4dn,0x93252331bf042b11512625b1f09fa87en];
const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n,invCache=new Map();
export function mul42(a,b){let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v;}
export function inv42(a){if(invCache.has(a))return invCache.get(a);let p=a,v=1n,e=M-1n;while(e){if(e&1n)v=mul42(v,p);p=mul42(p,p);e>>=1n;}invCache.set(a,v);return v;}
export function phi42(i){ck(Number.isInteger(i)&&i>=0&&i<256,"Phi8 index");let x=0n;for(let j=0;j<8;j++)if(i>>j&1)x^=PHI_BASIS42[j];return x;}
export const FRIENDLY42=[phi42(0xf7),phi42(0x53),phi42(0xb5),...[2n,4n,16n,256n].map(x=>mul42(x,inv42(1n^x)))];
export const bit42=(a,i)=>a[i>>3]>>(i&7)&1;
export function put42(a,i,v){a[i>>3]=(a[i>>3]&~(1<<(i&7)))|((v&1)<<(i&7));}
export function word42(a,offset=0){let x=0n;for(let i=15;i>=0;i--)x=(x<<8n)|BigInt(a[offset+i]);return x;}
export function input42(words){ck(words.length===189&&words.every(x=>typeof x==="bigint"&&x>=0n&&x<=M),"189 canonical field words");const b=new Uint8Array(3024);words.forEach((x,j)=>{for(let i=0;i<16;i++)b[16*j+i]=Number(x>>BigInt(8*i)&255n);});return b;}
export function words42(input){ck(input.length===3024,"zerocheck input width");return Array.from({length:189},(_,i)=>word42(input,16*i));}
export function packOutput42(flags,words){ck(flags.length===3&&words.length===88,"zerocheck output fields");const a=new Uint8Array(Math.ceil(Z42.outputs/8));flags.forEach((x,i)=>put42(a,i,+x));for(let j=0;j<words.length;j++)for(let i=0;i<128;i++)put42(a,3+128*j+i,Number(words[j]>>BigInt(i)&1n));return a;}

// Product-form Lagrange evaluation is independent of the circuit's affine tree.
export function interpolateReference42(values,dimension,offset,z){
 const n=1<<dimension;ck(values.length===n,"interpolant width");const nodes=Array.from({length:n},(_,i)=>phi42(i)^offset),prefix=[1n],suffix=Array(n+1);suffix[n]=1n;
 for(let i=0;i<n;i++)prefix.push(mul42(prefix[i],z^nodes[i]));for(let i=n-1;i>=0;i--)suffix[i]=mul42(suffix[i+1],z^nodes[i]);
 let den=1n;for(let i=1;i<n;i++)den=mul42(den,phi42(i));let value=0n;for(let i=0;i<n;i++)value^=mul42(values[i],mul42(prefix[i],suffix[i+1]));return mul42(value,inv42(den));
}
export function referenceZerocheck42(input){
 const w=words42(input),ab=w.slice(0,64),c=w.slice(64,128),pairs=Array.from({length:16},(_,i)=>[w[128+2*i],w[129+2*i]]),a=w[160],b=w[161],claimedC=w[162],outer=w.slice(163,172),z=w[172],rhos=w.slice(173),rest=FRIENDLY42.concat(outer);
 const computedC=interpolateReference42(c,6,phi42(64),z),combined=interpolateReference42(Array(64).fill(0n).concat(ab.map((x,i)=>x^c[i])),7,0n,z);
 let running=combined^computedC;const claims=[running],g0s=[],inverses=[];
 for(let i=0;i<16;i++){const [g1,inf]=pairs[i],inverse=inv42(1n^rest[i]),g0=mul42(running^mul42(rest[i],g1),inverse),rho=rhos[i];inverses.push(inverse);g0s.push(g0);running=mul42(g0,1n^rho)^mul42(g1,rho)^mul42(mul42(inf,rho),1n^rho);claims.push(running);}
 const product=mul42(a,b),cEqual=computedC===claimedC,abEqual=running===product,ok=cEqual&&abEqual,claim=[z,...rhos,...rest,a,b,computedC],diagnostics=[computedC,combined,...claims,...g0s,product,...inverses];
 return {ok,cEqual,abEqual,computedC,combined,claims,g0s,product,inverses,claim,rest,z,rhos,output:packOutput42([ok,cEqual,abEqual],diagnostics.concat(claim))};
}
export function fixturesZerocheck42(){
 let state=0xc0de042cafe123n;const random=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state;};
 function good(kind,edit=()=>{}){const w=Array.from({length:189},random);edit(w);w[160]=1n;const r=referenceZerocheck42(input42(w));w[161]=r.claims.at(-1);w[162]=r.computedC;const input=input42(w),ref=referenceZerocheck42(input);ck(ref.ok,"synthetic valid arithmetic");return {kind,input,ref};}
 const base=good("honest"),out=[base];
 for(const [kind,index] of [["final_c",162],["final_a",160]]){const input=base.input.slice();input[index*16]^=1;const ref=referenceZerocheck42(input);ck(!ref.ok,"one-bit arithmetic rejection");out.push({kind,input,ref});}
 out.push(good("all_outer_denominators_zero",w=>w.fill(1n,163,172)),good("one_outer_denominator_zero",w=>w[167]=1n));
 for(const [kind,z] of [["node_s_first",0n],["node_s_last",phi42(63)],["node_lambda_first",phi42(64)],["node_lambda_last",phi42(127)],["outside_phi128",phi42(128)]])out.push(good(kind,w=>w[172]=z));
 out.push(good("zero_c_vector",w=>w.fill(0n,64,128)),good("mixed_zero_denominators",w=>{w[163]=w[167]=w[171]=1n;}));
 const zero=Array(189).fill(0n);zero[161]=1n;zero[163]=1n;zero[128+2*7]=1n;const input=input42(zero),ref=referenceZerocheck42(input);ck(ref.ok&&ref.g0s[7]===0n&&ref.inverses[7]===0n,"native zero denominator convention");out.push({kind:"zero_denominator_nonzero_numerator",input,ref});
 out.push(good("random_second"),good("random_third"));const bad=base.input.slice();bad[(128+2*15)*16]^=1;const br=referenceZerocheck42(bad);ck(!br.ok,"round message rejection");out.push({kind:"last_round_one",input:bad,ref:br});ck(out.length===16,"fixture lanes");return out;
}

export function parsePrimitive42(raw,ni,no,ng,na){
 const ls=raw.trimEnd().split("\n"),header=ni===256?"2 128 128":"1 128";ck(ls[0]===`${ng} ${ni+ng}`&&ls[1]===header&&ls[2]===`1 ${no}`&&ls[3]===""&&ls.length===ng+4,"primitive bounded header");const gates=new Uint32Array(3*ng);let ands=0;
 for(let i=0;i<ng;i++){const f=ls[i+4].split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&["XOR","AND"].includes(f[5])&&Number.isInteger(a)&&Number.isInteger(b)&&a>=0&&b>=0&&a<w&&b<w&&w===ni+i,"primitive topology");gates.set([a,b,t],3*i);ands+=t;}ck(ands===na,"primitive AND count");return {ni,no,ng,na,gates};
}
export function sink42(path){let fd,bytes=0;function write(b){let at=0;while(at<b.length){const n=writeSync(fd,b,at,b.length-at);ck(n>0,"short netlist write");at+=n;}bytes+=b.length;}return {begin(ni,no){fd=openSync(path,"w");write(Buffer.alloc(24+4*no));},gates(g){write(Buffer.from(g.buffer,g.byteOffset,g.byteLength));},end(r){const h=Buffer.alloc(24+4*r.outputs.length);h.write("PQGCPB01");[r.inputs,r.outputs.length,r.gates,r.ands].forEach((x,i)=>h.writeUInt32LE(x,8+4*i));r.outputs.forEach((x,i)=>h.writeUInt32LE(x,24+4*i));ck(bytes===h.length+12*r.gates&&writeSync(fd,h,0,h.length,0)===h.length,"netlist header/size");closeSync(fd);}};}

export function buildZerocheck42(baseRaw,inverseRaw,fixtures,emit){
 const bp=parsePrimitive42(baseRaw,256,128,24024,675),ip=parsePrimitive42(inverseRaw,128,128,259409,6750),lanes=fixtures.length;ck(lanes>=1&&lanes<=16,"fixture lane bound");const R=2**lanes,mask=R-1,one=R+mask,ni=Z42.inputs;let gates=0,ands=0,products=0,inverseCalls=0,linearGates=0,zeroAnds=0,eqAnds=0;
 const buffer=emit?new Uint32Array(3*65536):null;let used=0;if(emit)emit.begin(ni,Z42.outputs);
 function flush(){if(emit&&used){emit.gates(buffer.subarray(0,3*used));used=0;}}
 function gate(a,b,t){const x=Math.floor(a/R),y=Math.floor(b/R),w=ni+2+gates;ck(Number.isSafeInteger(a)&&Number.isSafeInteger(b)&&x>=0&&y>=0&&x<w&&y<w&&(t===0||t===1)&&gates<12000000,"arithmetic topology");if(buffer){buffer.set([x,y,t],3*used);if(++used===65536)flush();}gates++;ands+=t;return w*R+(t?(a%R)&(b%R):(a%R)^(b%R));}
 const xor=(a,b)=>gate(a,b,0),and=(a,b)=>gate(a,b,1),or=(a,b)=>xor(xor(a,b),and(a,b)),add=(a,b)=>a.map((v,i)=>xor(v,b[i]));
 const constant=x=>Array.from({length:128},(_,i)=>x>>BigInt(i)&1n?one:0),plusConst=(a,x)=>a.map((v,i)=>x>>BigInt(i)&1n?xor(v,one):v);
 const inputs=new Float64Array(ni);for(let i=0;i<ni;i++){let v=0;for(let l=0;l<lanes;l++)v|=bit42(fixtures[l].input,i)<<l;inputs[i]=(i+2)*R+v;}
 const field=i=>Array.from(inputs.subarray(128*i,128*(i+1))),ab=Array.from({length:64},(_,i)=>field(i)),c=Array.from({length:64},(_,i)=>field(64+i)),pairs=Array.from({length:16},(_,i)=>[field(128+2*i),field(129+2*i)]),a=field(160),b=field(161),claimedC=field(162),outer=Array.from({length:9},(_,i)=>field(163+i)),z=field(172),rhos=Array.from({length:16},(_,i)=>field(173+i));
 function primitive(p,a){ck(a.length===p.ni,"primitive width");const w=new Float64Array(p.ni+p.ng);w.set(a);for(let i=0;i<p.ng;i++)w[p.ni+i]=gate(w[p.gates[3*i]],w[p.gates[3*i+1]],p.gates[3*i+2]);return Array.from(w.subarray(w.length-p.no));}
 const mul=(a,b)=>{products++;return primitive(bp,a.concat(b));},inverse=a=>{inverseCalls++;return primitive(ip,a);};
 function reduce(a,op){while(a.length>1){const next=[];for(let i=0;i<a.length;i+=2)next.push(i+1<a.length?op(a[i],a[i+1]):a[i]);a=next;}return a[0];}
 function isZero(a){const before=ands,v=xor(reduce(a,or),one);zeroAnds+=ands-before;return v;}
 function equal(a,b){const before=ands,v=reduce(add(a,b).map(x=>xor(x,one)),and);eqAnds+=ands-before;return v;}
 const maps=new Map();
 function linear(fn,v,key){let p=maps.get(key);if(!p){const cols=Array.from({length:128},(_,i)=>fn(1n<<BigInt(i))),rows=Array.from({length:128},(_,j)=>cols.reduce((a,c,i)=>a^((c>>BigInt(j)&1n)?1n<<BigInt(i):0n),0n));let best;for(let width=2;width<=12;width++){const q=compileLinear(rows,128,width,true);if(!best||q.xor_gates<best.xor_gates||(q.xor_gates===best.xor_gates&&q.depth<best.depth))best=q;}p=best;maps.set(key,p);}const w=v.slice();for(const [a,b] of p.gate_pairs)w.push(xor(w[a],w[b]));linearGates+=p.xor_gates;return p.outputs.map(i=>i<0?0:w[i]);}
 const scale=(v,k)=>linear(x=>mul42(x,k),v,"scale/"+k.toString(16)),den=[];
 function W(j,x){for(let k=0;k<j;k++)x=mul42(x,x)^mul42(den[k],x);return x;}
 for(let j=0;j<7;j++)den.push(W(j,PHI_BASIS42[j]));
 const T=(j,x)=>mul42(W(j,x),inv42(den[j])),tz=Array.from({length:7},(_,j)=>linear(x=>T(j,x),z,"T/"+j)),tcache=new Map();
 function at(j,offset){const key=j+"/"+offset.toString(16);if(!tcache.has(key))tcache.set(key,plusConst(tz[j],T(j,offset)));return tcache.get(key);}
 function interp(values,d,offset,begin=0){if(d===0)return values[begin];const lo=interp(values,d-1,offset,begin),hi=interp(values,d-1,offset^PHI_BASIS42[d-1],begin+(1<<(d-1)));return add(lo,mul(at(d-1,offset),add(lo,hi)));}
 const beforeInterpolation=products,abLambda=interp(ab,6,PHI_BASIS42[6]),computedC=interp(c,6,PHI_BASIS42[6]),combined=mul(tz[6],add(abLambda,computedC)),interpolationProducts=products-beforeInterpolation;
 const beforeBatch=products,batch=batchInverse42(outer.map(v=>plusConst(v,1n)),{mul,inverse,isZero,toggleLow:(v,f)=>[xor(v[0],f),...v.slice(1)]}),batchProducts=products-beforeBatch;
 const rest=FRIENDLY42.map(constant).concat(outer),inverses=FRIENDLY42.map(x=>constant(inv42(1n^x))).concat(batch.values);let running=add(combined,computedC);const claims=[running],g0s=[],beforeRounds=products;
 for(let i=0;i<16;i++){const [g1,inf]=pairs[i],g0=i<7?scale(add(running,scale(g1,FRIENDLY42[i])),inv42(1n^FRIENDLY42[i])):mul(add(running,mul(rest[i],g1)),inverses[i]);g0s.push(g0);const rho=rhos[i],sqplus=linear(x=>mul42(x,x)^x,rho,"square-plus");running=add(add(g0,mul(rho,add(g0,g1))),mul(sqplus,inf));claims.push(running);}
 const product=mul(a,b),roundProducts=products-beforeRounds,cEqual=equal(computedC,claimedC),abEqual=equal(running,product),ok=and(cEqual,abEqual);
 const claim=[z,...rhos,...rest,a,b,computedC],diagnostics=[computedC,combined,...claims,...g0s,product,...inverses],out=[ok,cEqual,abEqual,...diagnostics.flat(),...claim.flat()];ck(out.length===Z42.outputs&&diagnostics.length===52&&claim.length===36,"arithmetic output layout");
 ck(interpolationProducts===127&&batchProducts===24&&roundProducts===51&&products===202&&inverseCalls===1&&zeroAnds===1143&&eqAnds===254&&ands===144498,"registered arithmetic ledger");let outputBitChecks=0;
 for(let l=0;l<lanes;l++)for(let i=0;i<out.length;i++){ck(((out[i]%R)>>l&1)===bit42(fixtures[l].ref.output,i),"arithmetic output parity "+l+"/"+i);outputBitChecks++;}
 flush();if(emit)emit.end({inputs:ni,outputs:out.map(x=>Math.floor(x/R)),gates,ands});
 return {schema:"pqgc01b-zerocheck-arithmetic/v42",inputs:ni,outputs:out.length,gates,ands,xors:gates-ands,serialized_bytes:24+4*out.length+12*gates,conditional_ciphertext_bytes:16*ands,interpolationProducts,roundProducts,batchProducts,primitiveProducts:products,inverseCalls,inverseAnds:6750,zeroDetectionAnds:zeroAnds,equalityAnds:eqAnds,conjunctionAnds:1,linearGates,compiledLinearMaps:[...maps].map(([name,p])=>({name,xors:p.xor_gates,width:p.width,depth:p.depth})),gateChecks:gates,outputBitChecks,fixtures:lanes,accepted:fixtures.filter(x=>x.ref.ok).length,scope:"Fixed Phi8 zerocheck arithmetic, exact native inv(0)=0, computed batch inverses, proof final-C equality and final AB equality. Transcript binding is composed separately."};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const [dir,base,inv]=process.argv.slice(2);ck(dir&&base&&inv&&process.argv.length===5,"usage: zerocheck_v42.mjs OUT_DIR F128_BRISTOL INVERSE6750_BRISTOL");mkdirSync(dir,{recursive:true});const fx=fixturesZerocheck42(),r=buildZerocheck42(readFileSync(base,"utf8"),readFileSync(inv,"utf8"),fx,sink42(join(dir,"zerocheck.pqgcpb"))),sha=x=>createHash("sha256").update(x).digest("hex"),hex=x=>Buffer.from(x).toString("hex");
 writeFileSync(join(dir,"zerocheck-fixtures.json"),JSON.stringify({schema:"pqgc01b-zerocheck-fixtures/v42",mode:"zerocheck",rows:fx.map((x,i)=>({trial:i,kind:x.kind,accept:+x.ref.ok,c_equal:+x.ref.cEqual,ab_equal:+x.ref.abEqual,input_hex:hex(x.input),output_hex:hex(x.ref.output),input_sha256:sha(x.input),expected_output_sha256:sha(x.ref.output)}))},null,2)+"\n");console.log(JSON.stringify(r,null,2));
}
