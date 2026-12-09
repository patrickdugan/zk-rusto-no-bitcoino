import {readFileSync} from "node:fs";
import {pathToFileURL} from "node:url";
export function bindingPlan(shapes,contexts,tail){
 const ck=(x,m)=>{if(!x)throw Error(m);checks++};let checks=0;
 ck(tail.mode==="direct"&&tail.inputs===20352&&tail.outputs===257,"tail layout");
 const range=(a,n)=>Array.from({length:n},(_,i)=>a+i);
 // Global bit order: tail words except induced vectors; then the
 // per-context alpha coordinates and low query bits. Use 0-based input IDs.
 const tailBits=20352,removedStart=16*128,removedEnd=56*128,removed=removedEnd-removedStart,outer=tailBits-removed;
 let next=outer;
 const modules=[];
 for(let level=0;level<3;level++){
   const s=shapes.find(x=>x.profile==="slim"&&x.level===level),a=contexts[level],f=a.fixed,alpha=128*a.alpha_words;
   ck(s.q===a.q&&a.level===level&&a.outputs===2048,"context geometry");
   const query=s.summand_depths.reduce((n,c)=>n+2**c*(s.d-c),0);
   ck(alpha+256*f+query===a.inputs,"context input shape");
   const alphaIds=range(next,alpha);next+=alpha;
   // Tail recursion words begin at 68 before omission, 28 after.
   // Skip coordinate-fold challenge 0 in each level, exactly as
   // residual_original_challenges([],levels,start_level).
   const fixed=level===0?range(30*128,6*128).concat(range(38*128,6*128)):level===1?range(38*128,6*128):[];
   ck(fixed.length===256*f&&fixed.every(i=>i<outer),"common challenge wires");
   const queryIds=range(next,query);next+=query;
   modules.push({name:a.name,level,inputs:alphaIds.concat(fixed,queryIds),alpha_bits:alpha,query_bits:query,alpha_start:alphaIds[0],query_start:queryIds[0],fixed_ranges:level===0?[[30*128,36*128],[38*128,44*128]]:level===1?[[38*128,44*128]]:[],outputs:a.outputs,gates:a.gate_count,ands:a.nonfree_gates});
 }
 const tailMap=Array.from({length:tailBits},(_,i)=>{
   if(i<removedStart)return {input:i};
   if(i<32*128)return {module:0,output:i-16*128};
   if(i<48*128)return {module:1,output:i-32*128};
   if(i<removedEnd){const bit=i-48*128;return {module:2,output:Math.floor(bit/128)*256+bit%128};}
   return {input:i-removed};
 });
 ck(next===18884&&outer===15232&&modules.every(m=>m.inputs.every(i=>i>=0&&i<next)),"global arity");
 ck(tailMap.length===tailBits&&tailMap.filter(x=>x.module===2).length===1024&&tailMap.filter(x=>x.module===2).every(x=>x.output%256<128),"L2 base-only binding");
 // Every external input is consumed; only the two shared recursive
 // challenge prefixes are deliberately reused across module boundaries.
 const uses=new Uint8Array(next);
 for(const x of tailMap)if(x.input!==undefined)uses[x.input]++;
 for(const m of modules)for(const x of m.inputs)uses[x]++;
 for(let i=0;i<next;i++){const expected=i>=38*128&&i<44*128?3:i>=30*128&&i<36*128?2:1;ck(uses[i]===expected,"input occurrence");}
 const gates=tail.gate_count+modules.reduce((n,x)=>n+x.gates,0),ands=tail.nonfree_gates+modules.reduce((n,x)=>n+x.ands,0);
 return {schema:"pqgc01b-connected-residual-binding/v33",global_inputs:next,outer_input_bits:outer,claim_start:outer-256,outputs:257,modules,tail_map:tailMap,tail_gates:tail.gate_count,tail_ands:tail.nonfree_gates,gates,ands,xors:gates-ands,ciphertext_bytes_16:16*ands,assertions:checks,scope:"Physical wire-binding plan for V32 induced modules followed by V33 final tail. Initial B residual, transcript challenges, OOD points, final proof words and running claim remain supplied. No full verifier acceptance."};
}
export function loadBinding(){const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8"));return bindingPlan(read("./cap_endpoints_v25_receipt.json").rows,[0,1,2].map(l=>read("./complete_residual_v32_l"+l+"_receipt.json")),read("./final_residual_v33_direct_receipt.json"));}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)console.log(JSON.stringify(loadBinding(),null,2));
