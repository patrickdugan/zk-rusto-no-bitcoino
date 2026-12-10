// Fast algebraic self-test for Stage 1 (ring_switch) and Stage 2 (merged_assist)
// word programs against their independent literal field references.
import {
  RS45,
  compileRingSwitch45,
  ringSwitchOracle45,
  evaluateRingSwitch45,
} from "./ring_switch_program_v45.mjs";
import {
  MA46,
  compileMergedAssist46,
  mergedAssistOracle46,
  evaluateMergedAssist46,
} from "./merged_assist_program_v46.mjs";

const ck=(x,m)=>{if(!x)throw Error(m);};
const M=(1n<<128n)-1n;
let st=0x9e3779b97f4a7c15n;
const rand=()=>{
  st=(st*6364136223846793005n+1442695040888963407n)&M;
  const hi=st;
  st=(st*6364136223846793005n+1442695040888963407n)&M;
  return ((hi&((1n<<64n)-1n))<<64n)|(st&((1n<<64n)-1n));
};

// 1. Stage 1 ring_switch self-test (5 edge/generic cases)
const rs=compileRingSwitch45();
ck(rs.receipt.primitiveProducts===890&&rs.receipt.standaloneAnds===601005&&rs.receipt.connectedAnds===27067205,"Stage 1 counts");
for(let t=0;t<5;t++){
  const w=Array.from({length:RS45.inputWords},(_,i)=>t===0?0n:t===1?1n:t===2?M:t===3?(1n<<BigInt(i%128)):rand());
  const ora=ringSwitchOracle45(w);
  const ev=evaluateRingSwitch45(rs.program,w);
  ck(ora.claimEq0===ev.claimEq0&&ora.claimEq1===ev.claimEq1&&ora.ringSwitchAccept===ev.ringSwitchAccept,"Stage 1 flags "+t);
  ck(ora.exportWords.length===ev.exportWords.length&&ora.exportWords.every((x,i)=>x===ev.exportWords[i]),"Stage 1 exports "+t);
}

// 2. Stage 2 merged_assist self-test (6 edge/generic cases including zero gamma & coinciding z_rows)
const ma=compileMergedAssist46();
ck(ma.receipt.linearMapCount===5&&ma.receipt.primitiveProducts===3908&&ma.receipt.standaloneAnds===2638282,"Stage 2 counts");
for(let t=0;t<6;t++){
  const w=Array.from({length:MA46.inputWords},(_,i)=>t===0?0n:t===1?1n:t===2?M:rand());
  if(t===3)w[17]=0n; // assistGamma == 0
  if(t===4)for(let i=0;i<8;i++)w[80+i]=w[65+i]; // coinciding z_rows
  if(t===5)w[734]=0n; // q_eval == 0
  const ora=mergedAssistOracle46(w);
  const ev=evaluateMergedAssist46(ma.program,w);
  ck(ora.anchorEq===ev.anchorEq&&ora.multipointEq===ev.multipointEq&&ora.assistAccept===ev.assistAccept&&ora.mergedEq===ev.mergedEq,"Stage 2 flags "+t);
  ck(ora.exportWords.length===ev.exportWords.length&&ora.exportWords.every((x,i)=>x===ev.exportWords[i]),"Stage 2 exports "+t);
}

console.log("SELFTEST_V45_V46_PASS",JSON.stringify({
  stage1_muls:rs.receipt.primitiveProducts,
  stage1_ands:rs.receipt.standaloneAnds,
  stage2_muls:ma.receipt.primitiveProducts,
  stage2_ands:ma.receipt.standaloneAnds,
  stage2_linear_maps:ma.receipt.linearMapCount,
}));
