import {readFileSync,mkdirSync,writeFileSync} from "node:fs";
import {join,dirname} from "node:path";
import {fileURLToPath} from "node:url";
import {createHash} from "node:crypto";
import {hashShapeLibrary} from "./hash_shape_probe.mjs";
const here=dirname(fileURLToPath(import.meta.url)),lib=hashShapeLibrary();
const read=p=>JSON.parse(readFileSync(p,"utf8"));
const requireOk=(v,m)=>{if(!v)throw Error(m)};
function canonical(x){if(Array.isArray(x))return x.map(canonical);if(x!==null&&typeof x==="object")return Object.fromEntries(Object.keys(x).sort().map(k=>[k,canonical(x[k])]));return x}
const eq=(a,b)=>JSON.stringify(canonical(a))===JSON.stringify(canonical(b));
if(process.argv.length!==3)throw Error("usage: hash_shape_audit.mjs receipt_dir");
const root=process.argv[2],old=read(join(here,"native_v20_receipt.json"));
requireOk(old.head==="4b6f54eb4b55606e4231212a4f6029fe2df6b0f7"&&old.conclusion==="success"&&old.file_log_audit==="success","V20 archive");
requireOk(readFileSync(join(root,"hash-profile.exit"),"utf8").trim()==="0","native exit");
const lines=readFileSync(join(root,"hash-profile.log"),"utf8").split("\n");
requireOk(lines.includes("PQGC_HASH_SHAPE_CHECK leaves=72 parents=16 empty_rejected=1"),"native B3 tree checks");
const rows=lines.filter(s=>s.startsWith("PQGC_PROFILE ")).map(s=>JSON.parse(s.slice("PQGC_PROFILE ".length)));
requireOk(rows.length===12&&old.rows.length===12,"row count");
const key=r=>[r.profile,r.transcript,r.arithmetic].join("-");
const oldBy=new Map(old.rows.map(r=>[key(r),r])),by=new Map(rows.map(r=>[key(r),r]));
requireOk(oldBy.size===12&&by.size===12,"unique arms");
const cache=new Map(),reports=[],netdir=join(root,"specialized-netlists");mkdirSync(netdir,{recursive:true});
function get(s){
 const k=JSON.stringify(s);let hit=cache.get(k);
 if(!hit){
   requireOk(cache.size<4096,"shape count bound");
   const p=lib.compile(s),assertions=lib.check(s,p,8);
   requireOk(p.ands<=10298,"specialization must not increase AND count");
   const digest=createHash("sha256").update(p.text).digest("hex");
   const filename=digest+".pqgcsh";
   writeFileSync(join(netdir,filename),p.text);
   const {text,...stat}=p;
   hit={shape:s,...stat,assertions,filename,sha256:digest};cache.set(k,hit);
 }
 return hit;
}
function integer(x,lo,hi){return Number.isSafeInteger(x)&&x>=lo&&x<=hi}
function compute(r){
 requireOk(r.schema==="pqgc01b-native-hash-shapes/v22","schema");
 const o=oldBy.get(key(r));requireOk(!!o,"unknown arm");
 for(const [k,v] of Object.entries(o))if(k!=="schema"&&!k.endsWith("_us")&&!k.endsWith("_ms"))requireOk(eq(r[k],v),"V20 exact replay "+key(r)+" "+k);
 requireOk(eq(r,read(join(root,key(r)+".json"))),"file/log mismatch");
 requireOk(Array.isArray(r.leaf_shapes)&&r.leaf_shapes.length<=4096&&Array.isArray(r.chain_shapes)&&r.chain_shapes.length<=4096,"bounded shapes");
 let leafCalls=0,leafRows=0,leafAnd=0,chainRows=0,chainAnd=0,fused=0,pairsAnd=0,powAnd=0;
 const shapeRows=new Map();
 function charge(kind,s,count){
   const h=get(s),k=kind+"/"+h.sha256;
   let t=shapeRows.get(k);if(!t){t={kind,sha256:h.sha256,shape:s,ands_each:h.ands,rows:0};shapeRows.set(k,t)}
   t.rows+=count;
   return count*h.ands;
 }
 const seenLeaf=new Set();
 for(const {len,count} of r.leaf_shapes){
   requireOk(integer(len,1,1048576)&&integer(count,1,r.merkle_leaf_calls)&&!seenLeaf.has(len),"leaf metadata");seenLeaf.add(len);
   const seq=lib.leafShapes(len),expect=Math.max(1,Math.ceil(len/64))+Math.max(1,Math.ceil(len/1024))-1;
   requireOk(seq.length===expect,"leaf compression count");
   leafCalls+=count;leafRows+=expect*count;
   for(const s of seq)leafAnd+=charge("leaf",s,count);
 }
 requireOk(leafCalls===r.merkle_leaf_calls&&leafRows===r.merkle_leaf_compressions,"leaf ledger");
 const seenChain=new Set();
 for(const {counter,len,flags,count} of r.chain_shapes){
   const k=counter+"/"+len+"/"+flags;
   requireOk(!seenChain.has(k)&&integer(count,1,r.fs_chain_compressions),"chain metadata");seenChain.add(k);
   requireOk(integer(len,0,64)&&integer(flags,0,255),"chain bounds");
   const s=lib.chainShape(counter,len,flags);
   chainRows+=count;if(counter!=="0000000000000000")fused+=count;
   chainAnd+=charge("chain",s,count);
 }
 requireOk(chainRows===r.fs_chain_compressions&&fused===r.fused_pow,"chain ledger");
 pairsAnd=charge("pair",lib.shape(true,64,64,4),r.merkle_pair_calls);
 if(r.standalone_pow)powAnd=charge("pow",lib.shape(true,40,64,11),r.standalone_pow);
 const fallback=r.fs_tree_schedule_rows;
 const genericRows=leafRows+r.merkle_pair_calls+chainRows+r.standalone_pow+fallback;
 requireOk(genericRows===r.hash_compression_proxy&&genericRows*10298===r.hash_and_proxy,"generic hash ledger");
 const ands=leafAnd+pairsAnd+chainAnd+powAnd+fallback*10298;
 const savings=r.hash_and_proxy-ands;
 requireOk(savings>=0,"positive accounting");
 const base=r.conditional_extension_proxy_bytes_16;
 return {profile:r.profile,transcript:r.transcript,arithmetic:r.arithmetic,leaf_shapes:r.leaf_shapes,chain_shapes:r.chain_shapes,
   generic_hash_rows:genericRows,old_hash_ands:r.hash_and_proxy,specialized_hash_ands:ands,hash_and_savings:savings,
   leaf_ands:leafAnd,pair_ands:pairsAnd,chain_ands:chainAnd,standalone_pow_ands:powAnd,tree_generic_rows:fallback,
   specialized_hash_rows:genericRows-fallback,conditional_v20_proxy_bytes:base,conditional_specialized_proxy_bytes:base-16*savings,
   conditional_deterministic_inverse_proxy_bytes:base-16*savings+16*(6750-1057)*r.f128_inv_calls,
   shape_rows:[...shapeRows.values()]};
}
for(const r of rows)reports.push(compute(r));
for(const p of ["fast","slim"])for(const t of ["tree","chain"]){
 const g=reports.filter(r=>r.profile===p&&r.transcript===t);
 requireOk(g.length===3&&g.every(r=>eq(r.leaf_shapes,g[0].leaf_shapes)&&eq(r.chain_shapes,g[0].chain_shapes)&&r.specialized_hash_ands===g[0].specialized_hash_ands),"same-proof shape parity");
}
console.log(JSON.stringify({schema:"pqgc01b-hash-shape-comparison/v22",matched_proof_arms:12,exact_v20_replay:true,file_log_parity:true,native_nonroot_leaf_cases:72,native_parent_cases:16,native_empty_leaf_rejected:true,distinct_compiled_shapes:cache.size,parsed_word_assertions:[...cache.values()].reduce((s,r)=>s+r.assertions,0),netlists:[...cache.values()],rows:reports,scope:"Public shape-specialized construction counts on captured native workload. Tree transcript retains generic row costs. No complete verifier circuit, universal shape proof, or new actual hash garbling measurement."},null,2));
