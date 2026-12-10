import {writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {createHash} from "node:crypto";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {mul42,inv42,word42} from "./zerocheck_v42.mjs";
import {packWords43} from "./lincheck_v43.mjs";
import {RS45,buildEqLiteral} from "./ring_switch_program_v45.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);},MASK=(1n<<128n)-1n;

// Fixed registered union geometry for mixed-boolean-256 (Slim/chain):
// n_log = 8 (256 rows), col_log = 7 (128 cols), dense_log = 15 (22 - 7),
// useful_bits = 11707 -> used_cols = ceil(11707/128) = 92 full-height cols of 256, 36 empty cols.
export const MA46={
  denseLog:15,
  rowLog:8,
  colLog:7,
  rhoRotateLeft:6,
  usedCols:92,
  totalCols:128,
  colHeight:256,
  boundsCount:93,
  // Standalone input word layout (735 words):
  //   0..2:     merged_gamma[2]
  //   2..17:    merged_r[15]
  //   17..18:   assist_gamma[1]
  //   18..33:   assist_r[15]
  //   33..65:   anchor_r[32]
  //   65..73:   ab_z_row[8]
  //   73..80:   ab_z_col[7]
  //   80..88:   c_z_row[8]
  //   88..95:   c_z_col[7]
  //   95..97:   ring_sumcheck_claim[2]
  //   97..225:  eq_r_dprime_0[128]
  //   225..353: eq_r_dprime_1[128]
  //   353..383: merged_msgs[15*2]  (one_0, inf_0, ..., one_14, inf_14)
  //   383..639: dual[256]          (claim0[128], claim1[128])
  //   639..669: assist_msgs[15*2]  (one_0, inf_0, ..., one_14, inf_14)
  //   669..670: anchor_v[1]
  //   670..734: anchor_msgs[32*2]  (one_0, inf_0, ..., one_31, inf_31)
  //   734..735: q_eval[1]
  inputWords:735,
  inputBytes:735*16,
  exportWords:9, // [merged_target, merged_running, mp_target, mp_running, g_at, anchor_running, anchor_expect, assist_v, merged_rhs]
  connectedInputBits:165952,
  parentOutputBits:RS45.connectedOutputBits, // 132175
  parentAcceptanceBit:RS45.outputOffsets.combinedAccept, // 66126
  connectedOutputBits:RS45.connectedOutputBits+5+9*128, // 133332
  outputOffsets:{
    anchorEq:132175,
    multipointEq:132176,
    assistAccept:132177,
    mergedEq:132178,
    combinedAccept:132179,
    mergedTarget:132180,
    mergedRunning:132308,
    mpTarget:132436,
    mpRunning:132564,
    gAt:132692,
    anchorRunning:132820,
    anchorExpect:132948,
    assistV:133076,
    mergedRhs:133204,
  },
};

export const sha46=b=>createHash("sha256").update(b).digest("hex");

export function sq46(x){return mul42(x,x);}
export function frobPow46(x,j){
  let v=x;
  const k=((j%128)+128)%128;
  for(let i=0;i<k;i++)v=mul42(v,v);
  return v;
}
let cachedFrobInvTabs=null;
export function frobInv46(x){
  if(!cachedFrobInvTabs){
    const cols=Array.from({length:128},(_,b)=>frobPow46(1n<<BigInt(b),127));
    cachedFrobInvTabs=Array.from({length:16},(_,k)=>{
      const t=Array(256).fill(0n);
      for(let v=1;v<256;v++){
        const lsb=v&-v,bi=Math.clz32(lsb)^31;
        t[v]=t[v^lsb]^cols[8*k+bi];
      }
      return t;
    });
  }
  let v=0n,u=x;
  for(let k=0;k<16;k++){v^=cachedFrobInvTabs[k][Number(u&255n)];u>>=8n;}
  return v;
}

// Exact Moore inverse matrix matching ring_switch::moore_inverse().
// In F_2[X]/(X^128 + X^7 + X^2 + X + 1), p'(X) = X^6 + 1, so the trace-dual
// basis of {1, X, ..., X^127} is d_127 = (X^6 + 1)^-1, d_t = X*d_{t+1} + c_t*d_127
// for c_t = 1 iff t in {0, 1, 6}, and M^-1[j*128 + t] = d_t^(2^j).
// Verified directly via Tr(d_t * X^b) == delta_{t,b} for all 16,384 (t, b) pairs.
let cachedMooreInv=null;
export function mooreInverse46(){
  if(cachedMooreInv)return cachedMooreInv;
  const N=128,X=2n,d127=inv42((1n<<6n)^1n);
  const q=Array(N).fill(0n);
  q[N-1]=1n;
  for(let t=N-2;t>=0;t--)q[t]=mul42(X,q[t+1])^((t===0||t===1||t===6)?1n:0n);
  const dt=q.map(v=>mul42(d127,v));
  // Verify exact trace duality Tr(dt[t] * X^b) === delta_{t,b} for all 16,384 pairs.
  let trMask=0n;
  for(let k=0;k<N;k++){
    let acc=0n,cur=1n<<BigInt(k);
    for(let j=0;j<N;j++){acc^=cur;cur=mul42(cur,cur);}
    ck(acc===0n||acc===1n,"F128 trace in F2");
    if(acc===1n)trMask|=1n<<BigInt(k);
  }
  for(let t=0;t<N;t++){
    for(let b=0;b<N;b++){
      let v=mul42(dt[t],1n<<BigInt(b))&trMask,p=0n;
      while(v){p^=1n;v&=v-1n;}
      ck(p===(t===b?1n:0n),"Moore inverse trace-dual identity");
    }
  }
  const inv=Array(N*N).fill(0n);
  for(let t=0;t<N;t++){
    let cur=dt[t];
    for(let j=0;j<N;j++){
      inv[j*N+t]=cur;
      cur=mul42(cur,cur);
    }
  }
  cachedMooreInv=inv;
  return inv;
}

// Exact jagged params and boundaries matching jagged.rs
export function jaggedParams46(){
  const heights=Array.from({length:MA46.totalCols},(_,y)=>y<MA46.usedCols?MA46.colHeight:0);
  const colPrefixSums=[0];
  let acc=0;
  for(const h of heights){acc+=h;colPrefixSums.push(acc);}
  const bounds=[];
  for(let y=0;y<heights.length;y++){
    const tc=colPrefixSums[y],tn=colPrefixSums[y+1];
    const last=bounds[bounds.length-1];
    if(last&&last.tc===tc&&last.tn===tn)last.run++;
    else bounds.push({tc,tn,run:1});
  }
  ck(bounds.length===MA46.boundsCount&&acc===92*256,"fixed union jagged boundaries");
  return {n:MA46.rowLog,k:MA46.colLog,m:MA46.denseLog,heights,colPrefixSums,bounds};
}

// Exact sparse transitions matching jagged::assist_sparse_transitions()
export function assistSparseTransitions46(){
  const table=[];
  for(let cd=0;cd<4;cd++){
    const c=cd&1,d=(cd>>1)&1;
    const rows=[];
    for(let s=0;s<4;s++){
      const carry=s&1,comp=(s>>1)&1;
      const entries=[];
      for(let a=0;a<2;a++){
        const sum=a+carry+c;
        const b=sum&1;
        const newCarry=sum>>1;
        const newComp=b===d?comp:d;
        const out=newCarry|(newComp<<1);
        entries.push([a+2*b,out]);
      }
      rows.push(entries);
    }
    table.push(rows);
  }
  return table;
}

// Exact AssistBlocks matching jagged::AssistBlocks::new
export function assistBlocks46(bounds,m){
  const starts=[Array.from({length:bounds.length},(_,i)=>i)];
  const parent=[],cd=[];
  for(let layer=0;layer<=m;layer++){
    const cur=starts[layer],next=[],par=[],tag=[];
    let lastTc=-1,lastTn=-1;
    for(let b=0;b<cur.length;b++){
      const {tc,tn}=bounds[cur[b]];
      tag.push(((tc>>layer)&1)+2*((tn>>layer)&1));
      const htc=tc>>>(layer+1),htn=tn>>>(layer+1);
      if(htc!==lastTc||htn!==lastTn){
        next.push(cur[b]);
        lastTc=htc;lastTn=htn;
      }
      par.push(next.length-1);
    }
    starts.push(next);parent.push(par);cd.push(tag);
  }
  ck(starts[m+1].length===1,"AssistBlocks single root");
  return {starts,parent,cd};
}

export function foldRoundClaimLiteral(claim,gOne,gInf,r){
  const g0=claim^gOne;
  return g0^mul42(gOne^g0^gInf,r)^mul42(gInf,mul42(r,r));
}

// Completely independent literal field oracle matching pcs.rs + jagged.rs + ring_switch.rs
export function mergedAssistOracle46(words,opts={}){
  ck(words.length===MA46.inputWords,"735 merged-assist input words");
  const mergedGamma=words.slice(0,2);
  const mergedR=words.slice(2,17);
  const assistGamma=words[17];
  const assistR=words.slice(18,33);
  const anchorR=words.slice(33,65);
  const zRows=[words.slice(65,73),words.slice(80,88)];
  const zCols=[words.slice(73,80),words.slice(88,95)];
  const sc=[words[95],words[96]];
  const eqRs=[words.slice(97,225),words.slice(225,353)];
  const mergedMsgs=Array.from({length:15},(_,i)=>[words[353+2*i],words[353+2*i+1]]);
  const dual=words.slice(383,639);
  const assistMsgs=Array.from({length:15},(_,i)=>[words[639+2*i],words[639+2*i+1]]);
  const anchorV=words[669];
  const anchorMsgs=Array.from({length:32},(_,i)=>[words[670+2*i],words[670+2*i+1]]);
  const qEval=words[734];

  // 1. Batched merged target and 15 merged rounds
  const mergedTarget=mul42(mergedGamma[0],sc[0])^mul42(mergedGamma[1],sc[1]);
  let mergedRunning=mergedTarget;
  const mergedRunningTrace=[mergedRunning];
  for(let i=0;i<15;i++){
    mergedRunning=foldRoundClaimLiteral(mergedRunning,mergedMsgs[i][0],mergedMsgs[i][1],mergedR[i]);
    mergedRunningTrace.push(mergedRunning);
  }
  const rho=Array.from({length:15},(_,i)=>mergedR[(i+MA46.rhoRotateLeft)%15]);

  // 2. Ring map coefficients via literal moore_inverse * (gamma * eq_r_dprime)
  const minv=mooreInverse46();
  const coeffs=[[],[]];
  for(let c=0;c<2;c++){
    const scaled=eqRs[c].map(x=>mul42(mergedGamma[c],x));
    for(let j=0;j<128;j++){
      let acc=0n;
      for(let t=0;t<128;t++)acc^=mul42(minv[j*128+t],scaled[t]);
      coeffs[c].push(acc);
    }
  }

  // 3. Multipoint target and 15 multipoint rounds
  const gpow=Array(256);
  let gp=1n;
  for(let k=0;k<256;k++){gpow[k]=gp;gp=mul42(gp,assistGamma);}
  let mpTarget=0n;
  for(let k=0;k<256;k++)mpTarget^=mul42(gpow[k],dual[k]);
  let mpRunning=mpTarget;
  const mpRunningTrace=[mpRunning];
  for(let i=0;i<15;i++){
    mpRunning=foldRoundClaimLiteral(mpRunning,assistMsgs[i][0],assistMsgs[i][1],assistR[i]);
    mpRunningTrace.push(mpRunning);
  }

  // 4. Twisted eq factor g_at = sum_j gpow[j] * eq(rho^(2^-j), assistR)
  const rhoPows=[rho.slice()];
  for(let j=1;j<128;j++)rhoPows.push(rhoPows[j-1].map(frobInv46));
  let gAt=0n;
  for(let j=0;j<128;j++){
    let prod=gpow[j];
    for(let i=0;i<15;i++){
      const xi=assistR[i],y=rhoPows[j][i];
      prod=mul42(prod,mul42(xi,y)^mul42(1n^xi,1n^y));
    }
    gAt^=prod;
  }

  // 5. Anchor rounds (32 rounds)
  let anchorRunning=anchorV;
  const anchorRunningTrace=[anchorRunning];
  for(let i=0;i<32;i++){
    anchorRunning=foldRoundClaimLiteral(anchorRunning,anchorMsgs[i][0],anchorMsgs[i][1],anchorR[i]);
    anchorRunningTrace.push(anchorRunning);
  }

  // 6. Anchor endpoint (literal frobenius_statements with zero-skip & equal-row merge)
  const params=opts.params||jaggedParams46();
  const zeroedCols=opts.zeroedCols||[[],[]];
  const m=params.m;
  const bounds=params.bounds;
  const sparse=assistSparseTransitions46();
  // Literal eq_cols per bound: eq((tc, tn), anchorR)
  const eqCols=bounds.map(({tc,tn})=>{
    let acc=1n;
    for(let l=0;l<=m;l++){
      const rc=anchorR[2*l],rd=anchorR[2*l+1];
      const bc=(tc>>l)&1,bd=(tn>>l)&1;
      acc=mul42(acc,bc?rc:(1n^rc));
      acc=mul42(acc,bd?rd:(1n^rd));
    }
    return acc;
  });

  const anchorC=[mul42(gpow[0],gAt),mul42(gpow[128],gAt)];
  // Follow frobenius_statements literally: drop zero coeff, merge identical z_row
  const mergedSts=[];
  for(let i=0;i<2;i++){
    if(anchorC[i]===0n)continue;
    const eqCol=buildEqLiteral(zCols[i]);
    for(const z of zeroedCols[i])eqCol[z]=0n;
    const colW=[];
    let y=0;
    for(const b of bounds){
      let w=0n;
      for(let k=0;k<b.run;k++)w^=eqCol[y+k];
      y+=b.run;
      colW.push(mul42(w,anchorC[i]));
    }
    const existing=mergedSts.find(st=>st.zRow.every((x,k)=>x===zRows[i][k]));
    if(existing){
      for(let b=0;b<bounds.length;b++)existing.colW[b]^=colW[b];
    }else{
      mergedSts.push({zRow:zRows[i],colW});
    }
  }

  let anchorExpect=0n;
  for(const st of mergedSts){
    let w=0n;
    for(let b=0;b<bounds.length;b++)w^=mul42(st.colW[b],eqCols[b]);
    let g=[0n,0n,1n,0n];
    for(let l=m;l>=0;l--){
      const zr=l<st.zRow.length?st.zRow[l]:0n;
      const pt=l<assistR.length?assistR[l]:0n;
      const eq4=buildEqLiteral([zr,pt]);
      const rc=anchorR[2*l],rd=anchorR[2*l+1];
      const e=[mul42(1n^rc,1n^rd),mul42(rc,1n^rd),mul42(1n^rc,rd),mul42(rc,rd)];
      const prev=[0n,0n,0n,0n];
      for(let cd=0;cd<4;cd++){
        for(let s=0;s<4;s++){
          const [i0,o0]=sparse[cd][s][0],[i1,o1]=sparse[cd][s][1];
          prev[s]^=mul42(e[cd],mul42(eq4[i0],g[o0])^mul42(eq4[i1],g[o1]));
        }
      }
      g=prev;
    }
    anchorExpect^=mul42(w,g[0]);
  }

  const anchorEq=anchorRunning===anchorExpect;
  const multipointEq=mpRunning===anchorV;
  const assistAccept=anchorEq&&multipointEq;

  // 7. Recombine v = sum_{i,j} coeffs[i][j] * dual[i][j]^(2^j)
  let assistV=0n;
  for(let c=0;c<2;c++){
    for(let j=0;j<128;j++){
      if(coeffs[c][j]===0n)continue;
      assistV^=mul42(coeffs[c][j],frobPow46(dual[128*c+j],j));
    }
  }
  const mergedRhs=mul42(qEval,assistV);
  const mergedEq=mergedRunning===mergedRhs;

  const exportWords=[mergedTarget,mergedRunning,mpTarget,mpRunning,gAt,anchorRunning,anchorExpect,assistV,mergedRhs];
  ck(exportWords.length===MA46.exportWords,"merged-assist export count");
  return {
    mergedTarget,mergedRunning,mergedRunningTrace,rho,coeffs,gpow,
    mpTarget,mpRunning,mpRunningTrace,gAt,anchorC,
    anchorRunning,anchorRunningTrace,eqCols,anchorExpect,
    anchorEq,multipointEq,assistAccept,assistV,mergedRhs,mergedEq,
    exportWords,
  };
}

// Compile Stage 2 merged_assist word program.
// Reuses the exact same 4 opcodes [0=XOR, 1=MUL, 2=LINEAR, 3=CONST].
export function compileMergedAssist46(){
  const ni=MA46.inputWords,ops=[],constants=[],constantIds=new Map(),linearMaps=[],mapIds=new Map();
  const emit=(op,a,b)=>{const id=ni+ops.length;ops.push([op,a,b]);return id;};
  const constant=v=>{
    v&=MASK;
    const key=v.toString(16);
    if(!constantIds.has(key)){
      const pool=constants.length;
      constants.push(Buffer.from(packWords43([v])).toString("hex"));
      constantIds.set(key,emit(3,pool,0));
    }
    return constantIds.get(key);
  };
  const zero=constant(0n),one=constant(1n);
  const add=(a,b)=>a===zero?b:b===zero?a:a===b?zero:emit(0,a,b);
  const mul=(a,b)=>a===zero||b===zero?zero:a===one?b:b===one?a:emit(1,a,b);
  const sum=xs=>xs.reduce(add,zero);
  function linear(fn,value,name){
    if(value===zero)return zero;
    let id=mapIds.get(name);
    if(id===undefined){
      const cols=Array.from({length:128},(_,i)=>fn(1n<<BigInt(i)));
      const rows=Array.from({length:128},(_,j)=>cols.reduce((r,c,i)=>r^(((c>>BigInt(j))&1n)?(1n<<BigInt(i)):0n),0n));
      let best;
      for(let w=2;w<=8;w++){
        const p=compileLinear(rows,128,w,true);
        if(!best||p.xor_gates<best.xor_gates||(p.xor_gates===best.xor_gates&&p.depth<best.depth))best=p;
      }
      id=linearMaps.length;
      mapIds.set(name,id);
      linearMaps.push({name,rows:best.gate_pairs.map(([a,b])=>[a+2,b+2]),outputs:best.outputs.map(i=>i<0?0:i+2)});
    }
    return emit(2,id,value);
  }
  const products=()=>ops.reduce((a,o)=>a+(o[0]===1?1:0),0);
  const sqPlus=r=>linear(x=>mul42(x,x)^x,r,"sq-plus");
  const sq=x=>linear(v=>mul42(v,v),x,"frob-1");
  const frobInv=x=>linear(frobInv46,x,"frob-inv-1");
  const frobPow=(j,x)=>j===0?x:linear(v=>frobPow46(v,j),x,"frob-"+j);
  const foldRound=(claim,gOne,gInf,r)=>add(add(add(claim,gOne),mul(claim,r)),mul(gInf,sqPlus(r)));

  const mergedGamma=[0,1];
  const mergedR=Array.from({length:15},(_,i)=>2+i);
  const assistGamma=17;
  const assistR=Array.from({length:15},(_,i)=>18+i);
  const anchorR=Array.from({length:32},(_,i)=>33+i);
  const zRows=[Array.from({length:8},(_,i)=>65+i),Array.from({length:8},(_,i)=>80+i)];
  const zCols=[Array.from({length:7},(_,i)=>73+i),Array.from({length:7},(_,i)=>88+i)];
  const sc=[95,96];
  const eqRs=[Array.from({length:128},(_,i)=>97+i),Array.from({length:128},(_,i)=>225+i)];
  const mergedMsgs=Array.from({length:15},(_,i)=>[353+2*i,353+2*i+1]);
  const dual=Array.from({length:256},(_,i)=>383+i);
  const assistMsgs=Array.from({length:15},(_,i)=>[639+2*i,639+2*i+1]);
  const anchorV=669;
  const anchorMsgs=Array.from({length:32},(_,i)=>[670+2*i,670+2*i+1]);
  const qEval=734;

  const stageMuls={};
  let prevMuls=0;
  const mark=name=>{const now=products();stageMuls[name]=now-prevMuls;prevMuls=now;};

  // 1. Merged target & 15 rounds
  const mergedTarget=add(mul(mergedGamma[0],sc[0]),mul(mergedGamma[1],sc[1]));
  let mergedRunning=mergedTarget;
  for(let i=0;i<15;i++)mergedRunning=foldRound(mergedRunning,mergedMsgs[i][0],mergedMsgs[i][1],mergedR[i]);
  const rho=Array.from({length:15},(_,i)=>mergedR[(i+MA46.rhoRotateLeft)%15]);
  mark("mergedRounds");

  // 2. Gamma powers (gpow[2k] = sq(gpow[k]) is 0-AND linear map -> 127 muls)
  const gpow=Array(256);
  gpow[0]=one;gpow[1]=assistGamma;
  for(let k=2;k<256;k++)gpow[k]=(k&1)===0?sq(gpow[k>>1]):mul(gpow[k-1],assistGamma);
  mark("gammaPowers");

  // 3. Multipoint target & 15 rounds
  const mpTarget=sum(Array.from({length:256},(_,k)=>mul(gpow[k],dual[k])));
  let mpRunning=mpTarget;
  for(let i=0;i<15;i++)mpRunning=foldRound(mpRunning,assistMsgs[i][0],assistMsgs[i][1],assistR[i]);
  mark("multipointRounds");

  // 4. Twisted eq factor g_at (1919 muls)
  const rhoPows=[rho.slice()];
  for(let j=1;j<128;j++)rhoPows.push(rhoPows[j-1].map(frobInv));
  const twistedTerms=[];
  for(let j=0;j<128;j++){
    let prod=gpow[j];
    for(let i=0;i<15;i++){
      const factor=add(one,add(assistR[i],rhoPows[j][i]));
      prod=mul(prod,factor);
    }
    twistedTerms.push(prod);
  }
  const gAt=sum(twistedTerms);
  mark("twistedEq");

  // 5. 32 Anchor rounds
  let anchorRunning=anchorV;
  for(let i=0;i<32;i++)anchorRunning=foldRound(anchorRunning,anchorMsgs[i][0],anchorMsgs[i][1],anchorR[i]);
  mark("anchorRounds");

  // 6. Anchor endpoint: e[layer][0..4] (16 muls), blocked eq descent, eq_col (252 muls), 4-state DP
  const params=jaggedParams46(),m=params.m,bounds=params.bounds;
  const blocks=assistBlocks46(bounds,m),sparse=assistSparseTransitions46();
  const eLayers=[];
  for(let l=0;l<=m;l++){
    const rc=anchorR[2*l],rd=anchorR[2*l+1],p=mul(rc,rd);
    eLayers.push([add(one,add(rc,add(rd,p))),add(rc,p),add(rd,p),p]);
  }
  mark("anchorELayers");

  // Factor common low 8 layers (all bounds have t_c, t_next divisible by 256 -> cd == 0 for layers 0..7)
  let eLow=eLayers[0][0];
  for(let l=1;l<8;l++)eLow=mul(eLow,eLayers[l][0]);
  // Descend AssistBlocks for layers 15..8
  let bVals=[one];
  for(let l=m;l>=8;l--){
    const par=blocks.parent[l],cd=blocks.cd[l];
    const next=[];
    for(let b=0;b<par.length;b++)next.push(mul(bVals[par[b]],eLayers[l][cd[b]]));
    bVals=next;
  }
  ck(bVals.length===bounds.length,"blocked eq count at layer 8");
  mark("anchorBlockedEq");

  // Column eq tables + bound dot for both claims
  const scale0=mul(eLow,gAt);
  const scale1=mul(gpow[128],scale0);
  const scales=[scale0,scale1];
  const claimW=[];
  for(let c=0;c<2;c++){
    let eq=[add(one,zCols[c][0]),zCols[c][0]];
    for(let d=1;d<7;d++){
      const n=eq.length,r=zCols[c][d];
      for(let i=0;i<n;i++){const hi=mul(eq[i],r);eq[i]=add(eq[i],hi);eq.push(hi);}
    }
    const boundW=[];
    let y=0;
    for(const b of bounds){boundW.push(sum(eq.slice(y,y+b.run)));y+=b.run;}
    const rawDot=sum(Array.from({length:bounds.length},(_,b)=>mul(boundW[b],bVals[b])));
    claimW.push(mul(scales[c],rawDot));
  }
  mark("anchorColWeights");

  // 4-state boundary DP: shared upper layers 15..8, then per-claim lower layers 7..0
  function dpLayer(g,eq4,e){
    // Precompute P[idx][state] = eq4[idx] * g[state] (zero entries fold automatically!)
    const P=Array.from({length:4},(_,idx)=>Array.from({length:4},(_,st)=>mul(eq4[idx],g[st])));
    const prev=[];
    for(let s=0;s<4;s++){
      const t=Array.from({length:4},(_,cd)=>{
        const [i0,o0]=sparse[cd][s][0],[i1,o1]=sparse[cd][s][1];
        return add(P[i0][o0],P[i1][o1]);
      });
      // Since sum_cd e[cd] == 1: sum e[cd]*t[cd] = t[0] + e[1]*(t[1]+t[0]) + e[2]*(t[2]+t[0]) + e[3]*(t[3]+t[0])
      prev.push(add(t[0],add(mul(e[1],add(t[1],t[0])),add(mul(e[2],add(t[2],t[0])),mul(e[3],add(t[3],t[0]))))));
    }
    return prev;
  }
  let gShared=[zero,zero,one,zero];
  for(let l=m;l>=8;l--){
    const eq4=l===m?[one,zero,zero,zero]:[add(one,assistR[l]),zero,assistR[l],zero];
    gShared=dpLayer(gShared,eq4,eLayers[l]);
  }
  const dpEnds=[];
  for(let c=0;c<2;c++){
    let g=gShared.slice();
    for(let l=7;l>=0;l--){
      const a=zRows[c][l],b=assistR[l],p=mul(a,b);
      const eq4=[add(one,add(a,add(b,p))),add(a,p),add(b,p),p];
      g=dpLayer(g,eq4,eLayers[l]);
    }
    dpEnds.push(g[0]);
  }
  const anchorExpect=add(mul(claimW[0],dpEnds[0]),mul(claimW[1],dpEnds[1]));
  mark("anchorDP");

  // 7. Recombine using trace-dual basis + Horner in X + Horner in Frobenius:
  //    minv[j*128 + t] = d_t^(2^j), where d_t = d_127 * q_t(X), q_127 = 1,
  //    q_t = X*q_{t+1} + [t in {0, 1, 6}], d_127 = (X^6 + 1)^-1.
  //    Going j = 127 down to 0 steps e^(2^-j) by sq (frob-1) and accumulates
  //    sum_j (s_j * dual[j])^(2^j) by Horner in sq (frob-1).
  //    Uses ONLY 3 tiny linear maps (mul-x: 4 XORs, mul-d127, frob-1) and 258 muls!
  const d127=inv42((1n<<6n)^1n);
  const mulX=val=>linear(x=>mul42(2n,x),val,"mul-x");
  const mulD127=val=>linear(x=>mul42(d127,x),val,"mul-d127");
  let assistV=zero;
  for(let c=0;c<2;c++){
    let curEq=eqRs[c].slice();
    let claimAcc=zero;
    for(let j=127;j>=0;j--){
      curEq=curEq.map(sq); // j=127: e^(2^1)=e^(2^-127); ...; j=0: e^(2^128)=e
      let a=zero,o=zero;
      for(let t=0;t<128;t++){
        a=add(mulX(a),curEq[t]);
        if(t===0||t===1||t===6||t===127)o=add(o,a);
      }
      const sj=mulD127(o);
      claimAcc=add(sq(claimAcc),mul(sj,dual[128*c+j]));
    }
    assistV=add(assistV,mul(mergedGamma[c],claimAcc));
  }
  mark("recombine");

  // 8. Merged endpoint: merged_running == q_eval * v
  const mergedRhs=mul(qEval,assistV);
  mark("mergedEndpoint");

  const exportWordIds=[mergedTarget,mergedRunning,mpTarget,mpRunning,gAt,anchorRunning,anchorExpect,assistV,mergedRhs];
  // Equalities: [0] anchor_eq, [1] multipoint_eq, [2] merged_eq
  const equalities=[[anchorRunning,anchorExpect],[mpRunning,anchorV],[mergedRunning,mergedRhs]];

  // Backward liveness pruning
  const before=ops.length,live=new Uint8Array(ni+before);
  for(const w of exportWordIds)live[w]=1;
  for(const [a,b] of equalities){live[a]=1;live[b]=1;}
  for(let i=before-1;i>=0;i--){
    if(!live[ni+i])continue;
    const [op,a,b]=ops[i];
    if(op===0||op===1){live[a]=1;live[b]=1;}
    else if(op===2)live[b]=1;
  }
  const ZERO=0xffffffff,ids=new Uint32Array(live.length).fill(ZERO);
  for(let i=0;i<ni;i++)ids[i]=i;
  const kept=[];
  for(let i=0;i<before;i++){
    if(!live[ni+i])continue;
    const [op,a,b]=ops[i];
    ids[ni+i]=ni+kept.length;
    if(op===0||op===1)kept.push([op,ids[a],ids[b]]);
    else if(op===2)kept.push([op,a,ids[b]]);
    else kept.push([op,a,b]);
  }
  const remappedEq=equalities.map(([a,b])=>[ids[a],ids[b]]);
  const remappedExports=exportWordIds.map(w=>ids[w]);

  const counts=[0,0,0,0];
  for(const [op] of kept)counts[op]++;
  let linearGates=0;
  for(const [op,a] of kept)if(op===2)linearGates+=linearMaps[a].rows.length;

  // Standalone: 3 equalities (383 gates, 127 ANDs each) + 1 AND (assist = eq0 & eq1)
  // Connected: + 2 ANDs (stage2_combined = stage1_accept & assist & merged)
  const standaloneGates=counts[0]*128+counts[1]*24024+linearGates+3*383+1;
  const standaloneAnds=counts[1]*675+3*127+1;

  const program={
    schema:"pqgc01b-merged-assist-word-program/v46",
    input_words:ni,
    constants,
    linear_maps:linearMaps,
    ops:kept,
    equalities:remappedEq,
    export_words:remappedExports,
  };
  const receipt={
    schema:"pqgc01b-merged-assist-program-construction/v46",
    inputWords:ni,
    exportWords:remappedExports.length,
    programOperations:kept.length,
    removedDeadWordOperations:before-kept.length,
    opcodeCounts:{xor:counts[0],multiply:counts[1],linear:counts[2],constant:counts[3]},
    linearMapCount:linearMaps.length,
    stageMuls,
    primitiveProducts:counts[1],
    linearGates,
    equalityGates:3*383,
    equalityAnds:3*127,
    assistConjunctionAnds:1,
    connectedConjunctionAnds:2,
    standaloneGates,
    standaloneAnds,
    standaloneCiphertextBytes:16*standaloneAnds,
    connectedInputs:MA46.connectedInputBits,
    connectedOutputs:MA46.connectedOutputBits,
    newExternalInputBits:0,
    parentAcceptanceBit:MA46.parentAcceptanceBit,
    predicateBits:{merged:MA46.outputOffsets.mergedEq,assist:MA46.outputOffsets.assistAccept},
    acceptanceBit:MA46.outputOffsets.combinedAccept,
  };
  return {program,receipt};
}

export function evaluateMergedAssist46(program,inputWords){
  ck(program.schema==="pqgc01b-merged-assist-word-program/v46"&&inputWords.length===program.input_words,"merged-assist interpreter geometry");
  const words=inputWords.slice();
  const constants=program.constants.map(h=>word42(Buffer.from(h,"hex"),0));
  // Compile each linear map's exact gate netlist into 16x256 byte lookup tables
  // by executing p.rows and p.outputs on the zero vector and all 128 unit basis vectors.
  const linTables=program.linear_maps.map(p=>{
    const runBits=vec=>{
      const bits=new Uint8Array(130+p.rows.length);
      bits[1]=1;
      for(let i=0;i<128;i++)bits[2+i]=Number((vec>>BigInt(i))&1n);
      for(let r=0;r<p.rows.length;r++)bits[130+r]=bits[p.rows[r][0]]^bits[p.rows[r][1]];
      let out=0n;
      for(let i=0;i<128;i++)if(bits[p.outputs[i]])out|=1n<<BigInt(i);
      return out;
    };
    const bias=runBits(0n);
    const cols=Array.from({length:128},(_,b)=>runBits(1n<<BigInt(b))^bias);
    const tabs=Array.from({length:16},(_,k)=>{
      const t=Array(256).fill(0n);
      for(let v=1;v<256;v++){
        const lsb=v&-v,bi=Math.clz32(lsb)^31;
        t[v]=t[v^lsb]^cols[8*k+bi];
      }
      return t;
    });
    return {bias,tabs};
  });
  for(const [op,a,b] of program.ops){
    let v;
    if(op===0)v=words[a]^words[b];
    else if(op===1)v=mul42(words[a],words[b]);
    else if(op===3)v=constants[a];
    else if(op===2){
      const {bias,tabs}=linTables[a];
      let x=words[b];
      v=bias;
      for(let k=0;k<16;k++){v^=tabs[k][Number(x&255n)];x>>=8n;}
    }else throw Error("unknown merged-assist opcode "+op);
    words.push(v);
  }
  const eqs=program.equalities.map(([a,b])=>words[a]===words[b]);
  const anchorEq=eqs[0],multipointEq=eqs[1],mergedEq=eqs[2];
  const assistAccept=anchorEq&&multipointEq;
  const exportWords=program.export_words.map(i=>words[i]);
  return {anchorEq,multipointEq,assistAccept,mergedEq,exportWords};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  const [dir]=process.argv.slice(2);
  ck(dir&&process.argv.length===3,"usage: merged_assist_program_v46.mjs OUT_DIR");
  mkdirSync(dir,{recursive:true});
  const {program,receipt}=compileMergedAssist46();
  const bytes=Buffer.from(JSON.stringify(program)+"\n");
  writeFileSync(join(dir,"merged-assist-program-v46.json"),bytes);
  console.log(JSON.stringify({...receipt,programBytes:bytes.length,programSha256:sha46(bytes)},null,2));
}
