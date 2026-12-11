import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {createHash} from "node:crypto";
import {compileLinear} from "./subfield_xor_probe.mjs";
import {PHI_BASIS42,phi42,mul42,inv42,word42} from "./zerocheck_v42.mjs";
import {packWords43} from "./lincheck_v43.mjs";
import {productWeights43} from "./lincheck_controls_v43.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);},MASK=(1n<<128n)-1n;
export const RS45={
  claims:2,
  claimInputWords:138, // [z_skip, x_outer_0, claim_value, s_hat_v[128], ring_r[7]]
  inputWords:276,
  inputBytes:276*16,
  exportWords:516, // [claim_rhs_0, claim_rhs_1, sc_0, sc_1, eq_0[128], eq_1[128], s_hat_u_0[128], s_hat_u_1[128]]
  standaloneOutputs:3+516*128, // [claim_eq_0, claim_eq_1, ring_switch_accept, ...exportWords]
  connectedInputBits:165952,
  parentOutputBits:66123,
  parentAcceptanceBit:65994,
  connectedOutputBits:66123+4+516*128, // 132175
  // Bit offsets in V44 connected output (66123 bits) and external input (165952 bits)
  v44Offsets:{
    abClaimBit:49481,
    cClaimBit:51785,
    ringR0Bit:17477,
    ringR1Bit:18373,
    ringValues0Byte:4104,
    ringValues1Byte:6160,
    transcriptAcceptBit:33861,
    v44AcceptBit:65994,
  },
  outputOffsets:{
    claimEq0:66123,
    claimEq1:66124,
    ringSwitchAccept:66125,
    combinedAccept:66126,
    claimRhs0:66127,
    claimRhs1:66255,
    sumcheckClaim0:66383,
    sumcheckClaim1:66511,
    eqRDprime0:66639,
    eqRDprime1:83023,
    sHatU0:99407,
    sHatU1:115791,
  },
};

export const sha45=b=>createHash("sha256").update(b).digest("hex");

// Independent literal reference matching crates/flock-core/src/pcs/ring_switch.rs
export function transpose128(sHatV){
  ck(sHatV.length===128,"transpose input length");
  const out=Array(128).fill(0n);
  for(let iSkip=0;iSkip<128;iSkip++){
    const elem=sHatV[iSkip];
    const bitMask=1n<<BigInt(iSkip);
    for(let b=0;b<128;b++){
      if((elem>>BigInt(b))&1n)out[b]|=bitMask;
    }
  }
  return out;
}

export function buildEqLiteral(r){
  const n=1<<r.length,out=Array(n).fill(1n);
  for(let idx=0;idx<n;idx++){
    let acc=1n;
    for(let j=0;j<r.length;j++){
      acc=mul42(acc,(idx>>j)&1?r[j]:(1n^r[j]));
    }
    out[idx]=acc;
  }
  return out;
}

export function ringSwitchClaimOracle(zSkip,xOuter0,claimVal,sHatV,ringR){
  ck(sHatV.length===128&&ringR.length===7,"ring-switch claim arity");
  const skipWeights=productWeights43(zSkip);
  const eqLo=1n^xOuter0,eqHi=xOuter0;
  const weights=Array.from({length:128},(_,i)=>mul42(skipWeights[i&63],(i>>6)&1?eqHi:eqLo));
  let claimRhs=0n;
  for(let i=0;i<128;i++)claimRhs^=mul42(weights[i],sHatV[i]);
  const claimEq=claimRhs===claimVal;
  const sHatU=transpose128(sHatV);
  const eqRDprime=buildEqLiteral(ringR);
  let sumcheckClaim=0n;
  for(let i=0;i<128;i++)sumcheckClaim^=mul42(sHatU[i],eqRDprime[i]);
  return {skipWeights,weights,claimRhs,claimVal,claimEq,sHatU,eqRDprime,sumcheckClaim};
}

export function ringSwitchOracle45(words){
  ck(words.length===RS45.inputWords,"276 ring-switch input words");
  const claims=[];
  for(let c=0;c<2;c++){
    const base=c*138;
    const zSkip=words[base],xOuter0=words[base+1],claimVal=words[base+2];
    const sHatV=words.slice(base+3,base+131),ringR=words.slice(base+131,base+138);
    claims.push(ringSwitchClaimOracle(zSkip,xOuter0,claimVal,sHatV,ringR));
  }
  const ringSwitchAccept=claims[0].claimEq&&claims[1].claimEq;
  const exportWords=[
    claims[0].claimRhs,claims[1].claimRhs,
    claims[0].sumcheckClaim,claims[1].sumcheckClaim,
    ...claims[0].eqRDprime,...claims[1].eqRDprime,
    ...claims[0].sHatU,...claims[1].sHatU,
  ];
  ck(exportWords.length===RS45.exportWords,"ring-switch export word count");
  return {claims,claimEq0:claims[0].claimEq,claimEq1:claims[1].claimEq,ringSwitchAccept,exportWords};
}

// Word-level compiler for Stage 1 ring_switch.
// Opcodes:
//   [0, a, b]     -> word XOR w[a] ^ w[b]
//   [1, a, b]     -> F128 MUL w[a] * w[b] (f128.bristol: 24024 gates, 675 ANDs)
//   [2, mapId, b] -> fixed 128->128 XOR linear map (0 ANDs)
//   [3, cid, 0]   -> fixed 128-bit constant (0 gates)
//   [4, tid, row] -> bit-transpose row `row` of transpose_blocks[tid] (0 gates, pure wire permutation)
export function compileRingSwitch45(){
  const ni=RS45.inputWords,ops=[],constants=[],constantIds=new Map(),linearMaps=[],mapIds=new Map(),transposeBlocks=[];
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
    let id=mapIds.get(name);
    if(id===undefined){
      const cols=Array.from({length:128},(_,i)=>fn(1n<<BigInt(i)));
      const rows=Array.from({length:128},(_,j)=>cols.reduce((r,c,i)=>r^(((c>>BigInt(j))&1n)?(1n<<BigInt(i)):0n),0n));
      let best;
      for(let w=2;w<=12;w++){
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

  // Phi8 normalized subspace polynomials T_0..T_5
  const den=[];
  function vanish(j,z){for(let k=0;k<j;k++)z=mul42(z,z)^mul42(den[k],z);return z;}
  for(let j=0;j<6;j++)den.push(vanish(j,PHI_BASIS42[j]));
  const T=(j,z)=>mul42(vanish(j,z),inv42(den[j]));

  const claimRhsWords=[],claimValWords=[],sumcheckWords=[],eqLists=[],sHatULists=[];
  const perClaimStats=[];

  for(let c=0;c<2;c++){
    const base=c*138;
    const zSkip=base,xOuter0=base+1,claimVal=base+2;
    const sHatV=Array.from({length:128},(_,i)=>base+3+i);
    const ringR=Array.from({length:7},(_,i)=>base+131+i);

    const p0=products();
    // 1. 64 Phi8 skip weights via affine tree (62 muls)
    const tz=Array.from({length:6},(_,j)=>linear(v=>T(j,v),zSkip,"phi8-T"+j));
    const atCache=new Map();
    function at(j,a){
      const k=j+"/"+a.toString(16);
      if(!atCache.has(k))atCache.set(k,add(tz[j],constant(T(j,a))));
      return atCache.get(k);
    }
    const skipWeights=[];
    function fill(d,a,w,root){
      if(!d){skipWeights.push(w);return;}
      const t=at(d-1,a),hi=root?t:mul(w,t);
      fill(d-1,a,add(w,hi),false);
      fill(d-1,a^PHI_BASIS42[d-1],hi,false);
    }
    fill(6,0n,one,true);
    const skipMuls=products()-p0;
    ck(skipWeights.length===64&&skipMuls===62,"Phi8 skip weight mul count");

    // 2. Factored claim inner product:
    //    sum_{k=0..63} skip_w[k]*v[k] + x_outer[0] * sum_{k=0..63} skip_w[k]*(v[k] + v[64+k])
    //    Exact identity in char 2, 129 muls per claim.
    const p1=products();
    const loTerms=[],diffTerms=[];
    for(let k=0;k<64;k++){
      loTerms.push(mul(skipWeights[k],sHatV[k]));
      diffTerms.push(mul(skipWeights[k],add(sHatV[k],sHatV[64+k])));
    }
    const claimRhs=add(sum(loTerms),mul(xOuter0,sum(diffTerms)));
    const claimCheckMuls=products()-p1;
    ck(claimCheckMuls===129,"claim check mul count");

    // 3. Pure bit-transpose of s_hat_v (0 gates, 0 ANDs)
    const tid=transposeBlocks.length;
    transposeBlocks.push(sHatV);
    const sHatU=Array.from({length:128},(_,b)=>emit(4,tid,b));

    // 4. LowToHigh eq(ring_r) over 7 coords (126 muls)
    const p2=products();
    let eq=[add(one,ringR[0]),ringR[0]];
    for(let d=1;d<7;d++){
      const n=eq.length,r=ringR[d];
      for(let i=0;i<n;i++){
        const hi=mul(eq[i],r);
        eq[i]=add(eq[i],hi);
        eq.push(hi);
      }
    }
    const eqMuls=products()-p2;
    ck(eq.length===128&&eqMuls===126,"eq tensor mul count");

    // 5. sumcheck_claim = dot(s_hat_u, eq_r_dprime) (128 muls)
    const p3=products();
    const scTerms=Array.from({length:128},(_,b)=>mul(sHatU[b],eq[b]));
    const sumcheckClaim=sum(scTerms);
    const scMuls=products()-p3;
    ck(scMuls===128,"sumcheck claim mul count");

    claimRhsWords.push(claimRhs);
    claimValWords.push(claimVal);
    sumcheckWords.push(sumcheckClaim);
    eqLists.push(eq);
    sHatULists.push(sHatU);
    perClaimStats.push({claim:c,skipMuls,claimCheckMuls,eqMuls,scMuls,totalMuls:skipMuls+claimCheckMuls+eqMuls+scMuls});
  }

  const exportWordIds=[
    claimRhsWords[0],claimRhsWords[1],
    sumcheckWords[0],sumcheckWords[1],
    ...eqLists[0],...eqLists[1],
    ...sHatULists[0],...sHatULists[1],
  ];
  const equalities=[[claimRhsWords[0],claimValWords[0]],[claimRhsWords[1],claimValWords[1]]];

  // Backward liveness pruning so zero dead ops exist.
  const before=ops.length,live=new Uint8Array(ni+before);
  for(const w of exportWordIds)live[w]=1;
  for(const [a,b] of equalities){live[a]=1;live[b]=1;}
  for(let i=before-1;i>=0;i--){
    if(!live[ni+i])continue;
    const [op,a,b]=ops[i];
    if(op===0||op===1){live[a]=1;live[b]=1;}
    else if(op===2)live[b]=1;
    else if(op===4){for(const w of transposeBlocks[a])live[w]=1;}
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
  const remappedBlocks=transposeBlocks.map(blk=>blk.map(w=>ids[w]));
  const remappedEq=equalities.map(([a,b])=>[ids[a],ids[b]]);
  const remappedExports=exportWordIds.map(w=>ids[w]);

  const counts=[0,0,0,0,0];
  for(const [op] of kept)counts[op]++;
  let linearGates=0;
  for(const [op,a] of kept)if(op===2)linearGates+=linearMaps[a].rows.length;

  // Standalone: 2 equalities (383 gates, 127 ANDs each) + 1 AND (ring_switch_accept)
  // Connected: + 1 AND (stage1_combined_accept = v44_accept AND ring_switch_accept)
  const standaloneGates=counts[0]*128+counts[1]*24024+linearGates+2*383+1;
  const standaloneAnds=counts[1]*675+2*127+1;
  const connectedGates=820816745+standaloneGates+1;
  const connectedAnds=26466199+standaloneAnds+1;

  ck(counts[1]===890&&standaloneAnds===601005&&connectedAnds===27067205,"exact Stage 1 ring-switch AND counts");

  const program={
    schema:"pqgc01b-ring-switch-word-program/v45",
    input_words:ni,
    constants,
    linear_maps:linearMaps,
    transpose_blocks:remappedBlocks,
    ops:kept,
    equalities:remappedEq,
    export_words:remappedExports,
  };
  const receipt={
    schema:"pqgc01b-ring-switch-program-construction/v45",
    inputWords:ni,
    exportWords:remappedExports.length,
    programOperations:kept.length,
    removedDeadWordOperations:before-kept.length,
    opcodeCounts:{xor:counts[0],multiply:counts[1],linear:counts[2],constant:counts[3],transpose:counts[4]},
    perClaimStats,
    primitiveProducts:counts[1],
    linearGates,
    equalityGates:2*383,
    equalityAnds:2*127,
    ringSwitchConjunctionAnds:1,
    connectedConjunctionAnds:1,
    standaloneGates,
    standaloneAnds,
    standaloneCiphertextBytes:16*standaloneAnds,
    connectedGates,
    connectedAnds,
    connectedCiphertextBytes:16*connectedAnds,
    connectedInputs:RS45.connectedInputBits,
    connectedOutputs:RS45.connectedOutputBits,
    newExternalInputBits:0,
    parentAcceptanceBit:RS45.parentAcceptanceBit,
    predicateBits:{ring_switch:RS45.outputOffsets.ringSwitchAccept},
    acceptanceBit:RS45.outputOffsets.combinedAccept,
  };
  return {program,receipt};
}

export function evaluateRingSwitch45(program,inputWords){
  ck(program.schema==="pqgc01b-ring-switch-word-program/v45"&&inputWords.length===program.input_words,"ring-switch interpreter geometry");
  const words=inputWords.slice();
  const constants=program.constants.map(h=>word42(Buffer.from(h,"hex"),0));
  for(const [op,a,b] of program.ops){
    let v;
    if(op===0)v=words[a]^words[b];
    else if(op===1)v=mul42(words[a],words[b]);
    else if(op===3)v=constants[a];
    else if(op===2){
      const p=program.linear_maps[a];
      const bits=[0,1,...Array.from({length:128},(_,i)=>Number((words[b]>>BigInt(i))&1n))];
      for(const [x,y] of p.rows)bits.push(bits[x]^bits[y]);
      v=p.outputs.reduce((n,w,i)=>n^(BigInt(bits[w])<<BigInt(i)),0n);
    }else if(op===4){
      const blk=program.transpose_blocks[a];
      v=0n;
      for(let iSkip=0;iSkip<128;iSkip++){
        if((words[blk[iSkip]]>>BigInt(b))&1n)v|=1n<<BigInt(iSkip);
      }
    }else{
      throw Error("unknown ring-switch opcode "+op);
    }
    words.push(v);
  }
  const eqs=program.equalities.map(([a,b])=>words[a]===words[b]);
  const ringSwitchAccept=eqs.every(Boolean);
  const exportWords=program.export_words.map(i=>words[i]);
  return {claimEq0:eqs[0],claimEq1:eqs[1],ringSwitchAccept,exportWords};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  const [dir]=process.argv.slice(2);
  ck(dir&&process.argv.length===3,"usage: ring_switch_program_v45.mjs OUT_DIR");
  mkdirSync(dir,{recursive:true});
  const {program,receipt}=compileRingSwitch45();
  const bytes=Buffer.from(JSON.stringify(program)+"\n");
  writeFileSync(join(dir,"ring-switch-program-v45.json"),bytes);
  console.log(JSON.stringify({...receipt,programBytes:bytes.length,programSha256:sha45(bytes)},null,2));
}
