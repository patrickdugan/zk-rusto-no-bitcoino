import {readFileSync} from "node:fs";
function probe(caps,top,native,hash){
 const ck=(x,m)=>{if(!x)throw Error(m);checks++};let checks=0;
 // Every prior summand of depth e partitions a depth-c stratum into
 // 2^(e-c) subranges. Thus a new depth-c stratum has fewer occupied
 // depth-(C+1) positions than its capacity, independent of earlier choices.
 function witness(d,depths){
  const C=depths[0],B=C+1,p=d-B;
  if(p<0)throw Error("no lower height");
  const used=new Set(),slots=[];
  let summand=0;
  for(const c of depths){
   const width=2**(B-c),before=depths.slice(0,summand).reduce((n,e)=>n+2**(e-c),0);
   ck(before<width,"stratum capacity");
   for(let j=0;j<2**c;j++){
    const start=j*width,stop=start+width;
    let n=start;while(n<stop&&used.has(n))n++;
    ck(n<stop,"no free node in stratum");
    ck(!used.has(n),"distinct selected node");used.add(n);
    // Select the leftmost leaf of the chosen depth-B node. The low
    // d-c bits are a realizable challenge word's low-bit pattern.
    const index=n*2**p,word=index%(2**(d-c));
    ck(Math.floor(index/2**(d-c))===j,"stratum");
    ck(j*2**(d-c)+word===index,"word-to-query mapping");
    slots.push({c,stratum:j,word,index,node:n});
   }summand++;
  }
  const q=depths.reduce((n,c)=>n+2**c,0);
  ck(slots.length===q&&used.size===q,"complete schedule");
  const distinct=Array.from({length:d-C+1},(_,height)=>new Set(slots.map(s=>Math.floor(s.index/2**height))).size);
  for(let h=0;h<distinct.length-1;h++)ck(distinct[h]===q,"lower distinct positions");
  ck(distinct.at(-1)===2**C,"all cap nodes covered");
  return {d,cap_depth:C,path_depth:d-C,q,slots,unique_positions_by_height:distinct};
 }
 ck(native.head==="7162a831f7f09561af899ce19de0a1dcdce5fa5e"&&native.comparison.candidate_accepting_arms===12,"native archive");
 ck(caps.schema==="pqgc01b-cap-endpoints/v25"&&top.schema==="pqgc01b-top-sharing/v26","construction archives");
 ck(hash.head==="4c0bcba82e99dae9187fe38b809242b0d047553d","hash archive");
 const certificates=caps.rows.map(s=>({...witness(s.d,s.summand_depths),profile:s.profile,level:s.level,summand_depths:s.summand_depths}));
 // Exhaustively cover the entire family of canonical schedules with
 // nonempty paths for depths 1..8, not just the six observed schedules.
 let smallSchedules=0,smallSlots=0;
 for(let d=1;d<=8;d++)for(let q=1;q<2**d;q++){
  const ds=[];for(let c=d-1;c>=0;c--)if((q>>c)&1)ds.push(c);
  const w=witness(d,ds);ck(w.q===q,"small schedule q");smallSchedules++;smallSlots+=q;
 }
 // Independently check the complete set of reachable unique-count maxima
 // by exhaustive enumeration for tiny shapes. This is separate from the
 // constructive witness. Limit product of per-slot choice counts.
 let bruteSchedules=0,bruteAssignments=0;
 for(let d=1;d<=4;d++)for(let q=1;q<2**d;q++){
  const ds=[];for(let c=d-1;c>=0;c--)if((q>>c)&1)ds.push(c);
  const C=ds[0],B=C+1,choices=ds.flatMap(c=>Array.from({length:2**c},(_,j)=>Array.from({length:2**(B-c)},(_,i)=>j*2**(B-c)+i)));
  const n=choices.reduce((p,x)=>p*x.length,1);if(n>200000)continue;
  let max=0,seen=0;
  const count=Array(2**B).fill(0);
  function dfs(i,u){if(i===choices.length){max=Math.max(max,u);seen++;return;}for(const x of choices[i]){const add=count[x]===0?1:0;count[x]++;dfs(i+1,u+add);count[x]--;}}
  dfs(0,0);ck(seen===n&&max===q,"brute maximum");bruteAssignments+=seen;bruteSchedules++;
 }
 // Native shape-weighted gross opportunity, not a guaranteed saving.
 // 736-byte leaf: IV start, 10 full dynamic intermediate blocks,
 // 32-byte ending block. 256-byte leaf: IV start, 3 full dynamic blocks.
 const leaf={256:10177+3*10298,736:10177+10*10298+8618};
 const parent=10177,rows=[];
 const key=r=>[r.profile,r.transcript,r.arithmetic].join("/");
 const oldBy=new Map(hash.comparison.rows.map(r=>[key(r),r]));
 const nativeBy=new Map(native.rows.map(r=>[key(r),r]));
 for(const r of native.comparison.rows){
  const k=key(r),old=oldBy.get(k),nr=nativeBy.get(k);ck(!!old&&!!nr,"matched archives");
  ck(r.candidate_accepts_actual_proof&&r.levels.length===3,"native acceptance");
  const details=r.levels.map((l,i)=>{
   const s=caps.rows.find(x=>x.profile===r.profile&&x.level===i);ck(s.q===l.q&&s.d===l.d&&s.path_depth===l.unique_parent_nodes_by_height.length&&s.leaf_bytes===l.leaf_bytes,"native geometry");
   const low=l.unique_parent_nodes_by_height.slice(0,-1),below=low.reduce((n,x)=>n+l.q-x,0),leaves=l.q-l.unique_leaves,top=l.q-l.cap_nodes;
   ck(l.top_secondary_pair_matches===top&&l.top_secondary_conflicts===0,"native top consistency");
   ck(l.repeated_parent_positions===below+top,"partition repeats");
   const leafAnds=leaf[l.leaf_bytes];ck(!!leafAnds,"leaf shape");
   return {level:i,q:l.q,leaf_bytes:l.leaf_bytes,leaf_ands:leafAnds,repeated_leaves:leaves,repeated_parents_below_cap:below,already_shared_top_parents:top,gross_remaining_ands:leaves*leafAnds+below*parent};
  });
  const fullLeafAnds=details.reduce((n,l)=>n+l.q*l.leaf_ands,0);
  ck(fullLeafAnds===old.leaf_ands,"weighted leaf cost matches native hash ledger");
  ck(nr.merkle_pair_calls*parent===old.pair_ands,"parent cost matches native hash ledger");
  const sum=k=>details.reduce((n,l)=>n+l[k],0),gross=16*sum("gross_remaining_ands");
  const prior=r.conditional_proxy_plus_explicit_cap_path_bytes,saving=top.totals[r.profile].ciphertext_savings_bytes_16,candidate=r.conditional_candidate_proxy_bytes;
  ck(candidate===prior-saving&&sum("already_shared_top_parents")===top.totals[r.profile].hashes_saved,"V26 reweight");
  const target=1000000000;
  rows.push({profile:r.profile,transcript:r.transcript,arithmetic:r.arithmetic,levels:details,prior_conditional_bytes:prior,top_candidate_bytes:candidate,repeated_leaves:sum("repeated_leaves"),repeated_parents_below_cap:sum("repeated_parents_below_cap"),gross_remaining_table_savings_bytes:gross,optimistic_candidate_after_observed_hash_reuse_bytes:candidate-gross,remaining_above_1gb_bytes:candidate-gross-target,guaranteed_additional_hash_calls_saved:0});
 }
 return {schema:"pqgc01b-lower-sharing-boundary/v27",native_head:native.head,certificates,small_schedule_witnesses:smallSchedules,small_schedule_slots:smallSlots,exhaustive_tiny_schedules:bruteSchedules,exhaustive_tiny_assignments:bruteAssignments,rows,assertions:checks,scope:"Constructive maximum-distinct-position witness for the original fixed per-height node budget. No guaranteed additional count reduction below cap. Observed gross table opportunity assumes free perfect deduplication of repeated positions; excludes routing, consistency, and statement binding. Not a general lower bound on verifier circuit complexity."};
}
const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8"));
console.log(JSON.stringify(probe(read("./cap_endpoints_v25_receipt.json"),read("./top_share_v26_receipt.json"),read("./native_v26_receipt.json"),read("./native_v23_hash_receipt.json")),null,2));
