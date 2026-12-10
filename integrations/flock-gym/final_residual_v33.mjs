import {readFileSync,writeFileSync,mkdirSync,openSync,closeSync,writeSync} from "node:fs";
import {join} from "node:path";
import {createHash} from "node:crypto";
import {pathToFileURL} from "node:url";
export function finalResidual(cols,baseRaw,fullRaw,mode,emit){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n,lanes=16,R=65536,mask=R-1;
 let assertions=0;const ck=(x,m)=>{if(!x)throw Error(m);assertions++;};
 function mul(a,b){let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
 function ext(a,b){const p=mul(a[0],b[0]),q=mul(a[1],b[1]);return [p^(q>>1n)^((q&1n)?((1n<<127n)|0x43n):0n),mul(a[0],b[1])^mul(a[1],b[0])^q];}
 const plus=(a,b)=>[a[0]^b[0],a[1]^b[1]],scale=(a,b)=>[mul(a[0],b),mul(a[1],b)],one=[1n,0n],zero=[0n,0n];
 // Fixed m22 Slim geometry: initial=6; two recursive levels=4,4.
 // One initial OOD point (15), two split0 points (10), two split1 points (7).
 const lengths=[15,10,10,7,7],groupIds=[0,1,1,2,2],ni=159*128,no=257;
 const layout={basis_words:16,induced_l0_words:16,induced_l1_words:16,induced_l2_base_words:8,initial_challenge_words:12,recursive_challenge_words:16,ood_point_words:49,ood_beta_words:5,consistency_beta_words:3,final_yr_words:16,claim_words:2};
 ck(Object.values(layout).reduce((a,b)=>a+b,0)*128===ni,"input layout");
 ck(["direct","grouped","dot-first"].includes(mode),"mode");
 function dot(x,y){return x.reduce((a,v,i)=>plus(a,ext(v,y[i])),zero);}
 function ref(w){
   let at=0;const take=n=>{let x=w.slice(at,at+n);at+=n;return x;},vec=n=>Array.from({length:n},()=>take(2));
   const B=vec(8),I=[vec(8),vec(8),take(8).map(x=>[x,0n])],initial=vec(6),L=[vec(4),vec(4)],Z=lengths.map(take),betas=take(5),bs=take(3),Y=vec(8),claim=take(2);
   ck(at===159,"reference arity");
   const original=initial.concat(L[0].slice(1),L[1].slice(1)),fixed=[original,L[0].concat(L[1].slice(1)),L[1]],C=L.map(v=>plus(one,ext(v[0],[1n,1n]))),S=[ext(C[0],C[1]),C[1],one];
   let out=B.map(v=>ext(v,S[0]));
   for(let j=0;j<5;j++){
      const g=groupIds[j],z=Z[j],F=fixed[g];ck(z.length===F.length+3,"OOD shape");
      let p=scale(S[g],betas[j]);for(let k=0;k<F.length;k++)p=ext(p,plus(F[k],[1n^z[k],0n]));
      for(let y=0;y<8;y++){let v=p;for(let k=0;k<3;k++)v=scale(v,z[F.length+k]^((y>>k&1)?0n:1n));out[y]=plus(out[y],v);}
   }
   for(let g=0;g<3;g++){const s=scale(S[g],bs[g]);for(let y=0;y<8;y++)out[y]=plus(out[y],ext(I[g][y],s));}
   const actual=dot(out,Y);
   return {actual,accept:+(actual[0]===claim[0]&&actual[1]===claim[1]),basis:out};
 }
 // Eight paired honest/incorrect-claim cases. All dynamic inputs retained.
 let state=0xc0de033bn;const rand=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state;};
 const cases=[];
 for(let t=0;t<8;t++){
   const w=Array.from({length:159},(_,i)=>t===0?0n:t===1?1n:t===2?BigInt(i&1):t===3?M:rand());
   const r=ref(w);w[157]=r.actual[0];w[158]=r.actual[1];const honest=ref(w);ck(honest.accept===1,"honest claim");cases.push({input:w.slice(),out:honest});
   const m=w.slice();m[157+(t&1)]^=1n<<BigInt((t*17)%128);const bad=ref(m);ck(bad.accept===0&&bad.actual.every((x,i)=>x===honest.actual[i]),"wrong claim");cases.push({input:m,out:bad});
 }
 const input=new Uint16Array(ni);
 for(let l=0;l<lanes;l++)for(let i=0;i<159;i++)for(let b=0;b<128;b++)input[128*i+b]|=Number(cases[l].input[i]>>BigInt(b)&1n)<<l;
 function parse(raw,inputs,outputs,gates,ands){
   const lines=raw.trimEnd().split("\n"),h=lines[0].split(" ").map(Number);
   ck(h[0]===gates&&h[1]===inputs+gates&&lines[1]===(inputs===256?"2 128 128":"2 256 256")&&lines[2]==="1 "+outputs&&lines[3]===""&&lines.length===gates+4,"primitive header");
   const g=new Uint32Array(3*gates);let ac=0;
   for(let i=0;i<gates;i++){const f=lines[i+4].split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===inputs+i&&["AND","XOR"].includes(f[5]),"primitive topology");g[3*i]=a;g[3*i+1]=b;g[3*i+2]=t;ac+=t;}
   ck(ac===ands,"primitive AND count");return {g,inputs,outputs,gates};
 }
 const bp=parse(baseRaw,256,128,24024,675),ep=parse(fullRaw,512,256,78469,1443);
 let gc=0,ac=0,at=0,phase="scales";const phases={},calls={base:0,full:0,scalar:0};
 const w0=0,w1=R+mask,id=x=>Math.floor(x/R),val=x=>x%R,zero128=()=>Array(128).fill(w0),zero256=()=>Array(256).fill(w0);
 const buf=emit?new Uint32Array(3*65536):null;let used=0;
 if(emit)emit.begin(mode,ni,no);
 function flush(){if(emit&&used){emit.gates(buf.subarray(0,3*used));used=0;}}
 function gate(x,y,t){const a=id(x),b=id(y),w=ni+2+gc;if(!Number.isSafeInteger(x)||!Number.isSafeInteger(y)||a<0||b<0||a>=w||b>=w||!(t===0||t===1)||gc>=25000000)throw Error("gate topology/cap");if(buf){buf[3*used]=a;buf[3*used+1]=b;buf[3*used+2]=t;if(++used===65536)flush();}
   gc++;ac+=t;const p=phases[phase]||(phases[phase]={ands:0,xors:0});if(t)p.ands++;else p.xors++;return w*R+(t?val(x)&val(y):val(x)^val(y));}
 const xor=(a,b)=>gate(a,b,0),and=(a,b)=>gate(a,b,1),or=(a,b)=>xor(xor(a,b),and(a,b)),vadd=(a,b)=>a.map((w,i)=>xor(w,b[i]));
 function take(n){const a=Array.from({length:n},(_,i)=>(at+2+i)*R+input[at+i]);at+=n;return a;}
 const B=Array.from({length:8},()=>take(256)),I=[Array.from({length:8},()=>take(256)),Array.from({length:8},()=>take(256)),Array.from({length:8},()=>take(128).concat(zero128()))],initial=Array.from({length:6},()=>take(256)),L=[Array.from({length:4},()=>take(256)),Array.from({length:4},()=>take(256))],Z=lengths.map(n=>Array.from({length:n},()=>take(128))),betas=Array.from({length:5},()=>take(128)),bs=Array.from({length:3},()=>take(128)),Y=Array.from({length:8},()=>take(256)),claim=take(256);
 ck(at===ni,"physical input map");
 function prim(p,input){const w=new Float64Array(p.inputs+p.gates);w.set(input);for(let i=0;i<p.gates;i++)w[p.inputs+i]=gate(w[p.g[3*i]],w[p.g[3*i+1]],p.g[3*i+2]);return Array.from(w.subarray(w.length-p.outputs));}
 function bmul(a,b){calls.base++;return prim(bp,a.concat(b));}
 function fmul(a,b){calls.full++;return prim(ep,a.concat(b));}
 function smul(a,b,baseOnly=false){calls.scalar++;const low=bmul(a.slice(0,128),b);return low.concat(baseOnly?zero128():bmul(a.slice(128),b));}
 function addOne(x){const y=x.slice();y[0]=xor(y[0],w1);return y;}
 function coordinate(r){
   const a=r.slice(0,128),b=r.slice(128),x=b.slice(1).concat([w0]);
   for(const k of [0,1,6,127])x[k]=xor(x[k],b[0]);
   return addOne(vadd(a,x).concat(a));
 }
 const C=L.map(v=>coordinate(v[0])),fixed=[initial.concat(L[0].slice(1),L[1].slice(1)),L[0].concat(L[1].slice(1)),L[1]];
 // A prefix with arbitrary extension seed, then a LowToHigh
 // characteristic-two equality butterfly for the final three variables.
 function ood(j,seed,scaled){
    const g=groupIds[j],z=Z[j],F=fixed[g];let p=seed;
    for(let k=0;k<F.length;k++){
       const factor=addOne(vadd(F[k],z[k].concat(zero128())));
       if(k===0&&!scaled)p=smul(factor,betas[j]);else p=fmul(p,factor);
    }
    let a=[p];
    for(let k=0;k<3;k++){const hi=a.map(v=>smul(v,z[F.length+k]));a=a.map((v,i)=>vadd(v,hi[i])).concat(hi);}
    ck(a.length===8,"OOD suffix");
    return a;
 }
 function addVec(a,b){return a.map((v,i)=>vadd(v,b[i]));}
 function productVec(a,b){return a.map(v=>fmul(v,b));}
 function dotVec(a){let z=zero256();for(let i=0;i<8;i++)z=vadd(z,fmul(a[i],Y[i]));return z;}
 let actual;
 if(mode==="direct"){
   const S0=fmul(C[0],C[1]),S=[S0,C[1],null];
   phase="initial_basis";let v=productVec(B,S0);
   phase="ood";
   for(let j=0;j<5;j++){const g=groupIds[j],s=g===2?null:smul(S[g],betas[j]);v=addVec(v,ood(j,s,g!==2));}
   phase="consistency";
   for(let g=0;g<3;g++){const s=g===2?null:smul(S[g],bs[g]);const t=I[g].map(x=>g===2?smul(x,bs[g],true):fmul(x,s));v=addVec(v,t);}
   phase="final_dot";actual=dotVec(v);
 }else{
   phase="consistency";const G=[B,Array.from({length:8},zero256),Array.from({length:8},zero256)];
   for(let g=0;g<3;g++)G[g]=addVec(G[g],I[g].map(v=>smul(v,bs[g],g===2)));
   phase="ood";
   for(let j=0;j<5;j++){const g=groupIds[j];G[g]=addVec(G[g],ood(j,null,false));}
   if(mode==="grouped"){
      phase="outer_horner";const v=addVec(productVec(addVec(productVec(G[0],C[0]),G[1]),C[1]),G[2]);
      phase="final_dot";actual=dotVec(v);
   }else{
      phase="final_dot";const d=G.map(dotVec);
      phase="outer_horner";actual=vadd(fmul(vadd(fmul(d[0],C[0]),d[1]),C[1]),d[2]);
   }
 }
 phase="acceptance";let diff=vadd(actual,claim);
 while(diff.length>1){const n=[];for(let i=0;i<diff.length;i+=2)n.push(i+1<diff.length?or(diff[i],diff[i+1]):diff[i]);diff=n;}
 const out=[xor(diff[0],w1),...actual];ck(out.length===no,"output arity");
 for(let l=0;l<lanes;l++){const r=cases[l].out;ck((val(out[0])>>l&1)===r.accept,"claim predicate");for(let i=0;i<256;i++)ck((val(out[1+i])>>l&1)===Number(r.actual[i>>7]>>BigInt(i&127)&1n),"computed claim output");}
 ck(ac===675*calls.base+1443*calls.full+255,"nonlinear ledger");
 const pack=(n,fn)=>{const b=new Uint8Array(Math.ceil(n/8));for(let i=0;i<n;i++)b[i>>3]|=fn(i)<<(i&7);return b;};
 const fixtures=cases.map((c,l)=>({accept:c.out.accept,input:pack(ni,i=>input[i]>>l&1),output:pack(no,i=>val(out[i])>>l&1)}));
 flush();if(emit)emit.end(mode,{inputs:ni,outputs:out.map(id),gates:gc,ands:ac,fixtures});
 return {schema:"pqgc01b-final-residual-tail/v33",mode,inputs:ni,outputs:no,layout,ood_points:lengths,ood_groups:groupIds,coordinate_levels:[4,4],initial_challenges:6,gate_count:gc,nonfree_gates:ac,xor_gates:gc-ac,serialized_bytes:24+4*no+12*gc,ciphertext_bytes_16:16*ac,calls,phases,parsed_cases:lanes,honest_accepts:8,wrong_claim_rejects:8,output_bit_assertions:lanes*no,assertions,scope:"Final arithmetic tail over supplied B residual and induced context vectors; challenges and final proof words must bind to enclosing verifier. Output acceptance is the residual claim equality only, plus diagnostic computed claim."};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){const [mode,dir,bp,ep]=process.argv.slice(2);if(!["direct","grouped","dot-first"].includes(mode)||!dir||!bp||!ep)throw Error("usage: final_residual_v33.mjs MODE OUT_DIR GF128_BRISTOL F256_BRISTOL");mkdirSync(dir,{recursive:true});let fd,bytes=0;if(new Uint8Array(new Uint32Array([1]).buffer)[0]!==1)throw Error("little-endian runner required");const sink={begin(name,ni,no){fd=openSync(join(dir,name+".pqgcpb"),"w");const h=Buffer.alloc(24+4*no);if(writeSync(fd,h)!==h.length)throw Error("header write");bytes=h.length;},gates(g){const b=Buffer.from(g.buffer,g.byteOffset,g.byteLength);if(writeSync(fd,b)!==b.length)throw Error("gate write");bytes+=b.length;},end(name,x){const h=Buffer.alloc(24+4*x.outputs.length);h.write("PQGCPB01",0,"ascii");[x.inputs,x.outputs.length,x.gates,x.ands].forEach((v,i)=>h.writeUInt32LE(v,8+4*i));x.outputs.forEach((v,i)=>h.writeUInt32LE(v,24+4*i));if(bytes!==h.length+12*x.gates||writeSync(fd,h,0,h.length,0)!==h.length)throw Error("file length/header");closeSync(fd);const hex=b=>Buffer.from(b).toString("hex");const sha=b=>createHash("sha256").update(b).digest("hex");writeFileSync(join(dir,name+"-fixtures.json"),JSON.stringify({schema:"pqgc01b-final-tail-fixtures/v33",mode:name,rows:x.fixtures.map((f,i)=>({trial:i,accept:f.accept,input_hex:hex(f.input),output_hex:hex(f.output),input_sha256:sha(f.input),expected_output_sha256:sha(f.output)}))},null,2)+"\n");}};console.log(JSON.stringify(finalResidual(null,readFileSync(bp,"utf8"),readFileSync(ep,"utf8"),mode,sink),null,2));}
