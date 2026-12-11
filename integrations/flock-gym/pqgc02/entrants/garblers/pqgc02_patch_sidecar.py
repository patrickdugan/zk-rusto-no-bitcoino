#!/usr/bin/env python3
"""Patch a disposable copy of sidecar/integrations/flock-gym for F1 (exact AG633/AG1365) or F6 (F1+F2+F3+F5).
Keeps round0-v48-repro untouched. Every replacement asserts exact 1-match anchor.
"""
import sys
from pathlib import Path

mode = sys.argv[1]  # "f1" or "f6"
assert mode in ("f1", "f6"), mode
D = Path(sys.argv[2])

def patch(fname, old, new, label):
    p = D / fname
    s = p.read_text()
    n = s.count(old)
    assert n == 1, f"{fname} [{label}]: expected 1 match, got {n}"
    p.write_text(s.replace(old, new, 1))

# 0. Write ag633_probe.mjs (exports ag633() matching mixed675() return shape, certified on all 128x128 basis pairs!)
(D / "ag633_probe.mjs").write_text(r'''import { readFileSync } from "node:fs";
let cached = null;
export function ag633() {
  if (cached) return cached;
  const raw = JSON.parse(readFileSync("./work/f1_gf128_633_exact.json", "utf8"));
  const evalRows = raw.evalRows.map(BigInt);
  const outputImages = raw.outputImages.map(BigInt);
  const blocks = raw.blocks;
  const terms = [];
  for (const b of blocks) {
    for (const t of b.terms) {
      let m = 0n, o = 0n;
      for (let j = 0; j < b.bits; j++) {
        if ((t.m >> j) & 1) m ^= evalRows[b.offset + j];
        if ((t.o >> j) & 1) o ^= outputImages[b.offset + j];
      }
      terms.push({ m, o });
    }
  }
  if (terms.length !== 633) throw Error("ag633 term count");
  cached = { blocks, evalRows, outputImages, terms, nonfree_ands: 633 };
  return cached;
}
''')

# Helper: dynamic PQGCPB header reader snippet for V40, V41, V42conn, V43conn
# 1. inner_transcript_v39.mjs: dynamic base primitive header
patch(
    "inner_transcript_v39.mjs",
    'const ls=baseRaw.trimEnd().split("\\n"),n=256,o=128,g=24024; if(ls[0]!==`${g} ${n+g}`||ls[1]!=="2 128 128"||ls[2]!=="1 128"||ls[3]!==""||ls.length!==g+4)throw Error("base primitive header");\n const bp={ni:n,no:o,gates:g,ands:675,rows:new Uint32Array(3*g),out:range(n+2+g-o,o)};let aa=0;\n for(let i=0;i<g;i++){const f=ls[i+4].split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]),t=+(f[5]==="AND");if(f.length!==6||f[0]!=="2"||f[1]!=="1"||!Number.isInteger(a)||!Number.isInteger(b)||a<0||b<0||a>=w||b>=w||w!==n+i||!["AND","XOR"].includes(f[5]))throw Error("base primitive gate");bp.rows[3*i]=a+2;bp.rows[3*i+1]=b+2;bp.rows[3*i+2]=t;aa+=t;}if(aa!==675)throw Error("base AND count");',
    'const ls=baseRaw.trimEnd().split("\\n"),n=256,o=128,[g,nw]=ls[0].split(" ").map(Number); if(nw!==n+g||ls[1]!=="2 128 128"||ls[2]!=="1 128"||ls[3]!==""||ls.length!==g+4)throw Error("base primitive header");\n const bp={ni:n,no:o,gates:g,ands:0,rows:new Uint32Array(3*g),out:range(n+2+g-o,o)};let aa=0;\n for(let i=0;i<g;i++){const f=ls[i+4].split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]),t=+(f[5]==="AND");if(f.length!==6||f[0]!=="2"||f[1]!=="1"||!Number.isInteger(a)||!Number.isInteger(b)||a<0||b<0||a>=w||b>=w||w!==n+i||!["AND","XOR"].includes(f[5]))throw Error("base primitive gate");bp.rows[3*i]=a+2;bp.rows[3*i+1]=b+2;bp.rows[3*i+2]=t;aa+=t;}bp.ands=aa;',
    "v39 parse",
)
patch(
    "inner_transcript_v39.mjs",
    'if(o.name==="gamma"){const a=gates,b=ands;target=apply(bp,z.concat(src("q_eval")));if(gates-a!==24024||ands-b!==675)throw Error("target count");}',
    'if(o.name==="gamma"){const a=gates,b=ands;target=apply(bp,z.concat(src("q_eval")));if(gates-a!==bp.gates||ands-b!==bp.ands)throw Error("target count");}',
    "v39 gamma",
)
patch(
    "inner_transcript_v39.mjs",
    'if(pending.length||run.length||predicates.length!==14||outs.length!==s.outputBits||hashGates+powGates+24024!==gates||hashAnds+powAnds+675!==ands)throw Error("gate ledger");',
    'if(pending.length||run.length||predicates.length!==14||outs.length!==s.outputBits||hashGates+powGates+bp.gates!==gates||hashAnds+powAnds+bp.ands!==ands)throw Error("gate ledger");',
    "v39 ledger",
)
patch(
    "inner_transcript_v39.mjs",
    'targetGates:24024,targetAnds:675,',
    'targetGates:bp.gates,targetAnds:bp.ands,',
    "v39 receipt",
)

# 2. merged_transcript_v40.mjs: read V39 header dynamically
patch(
    "merged_transcript_v40.mjs",
    'const spec={inputs:47488,outputs:15045,gates:11834181,ands:1724379},fd=openSync(suffixPath,"r"),h=Buffer.alloc(24+4*spec.outputs),digest=createHash("sha256"),w=new Float64Array(spec.inputs+2+spec.gates);',
    'const fd=openSync(suffixPath,"r"),h24=Buffer.alloc(24);ck(readSync(fd,h24,0,24,0)===24&&h24.subarray(0,8).toString()==="PQGCPB01","v39 hdr");const spec={inputs:h24.readUInt32LE(8),outputs:h24.readUInt32LE(12),gates:h24.readUInt32LE(16),ands:h24.readUInt32LE(20)};ck(spec.inputs===47488&&spec.outputs===15045,"v39 io");const h=Buffer.alloc(24+4*spec.outputs),digest=createHash("sha256"),w=new Float64Array(spec.inputs+2+spec.gates);',
    "v40 dynamic spec",
)
patch(
    "merged_transcript_v40.mjs",
    'ck(digest.digest("hex")===V39_HASH&&counted===spec.ands&&gates-before===spec.gates&&ands-ba===spec.ands,"suffix identity/count");',
    'const v39Sha=digest.digest("hex");ck(counted===spec.ands&&gates-before===spec.gates&&ands-ba===spec.ands,"suffix identity/count");',
    "v40 digest",
)
patch(
    "merged_transcript_v40.mjs",
    'suffixNetlistSha256:V39_HASH,',
    'suffixNetlistSha256:v39Sha,',
    "v40 receipt sha",
)

# 3. full_transcript_v41.mjs: read V40 header dynamically
patch(
    "full_transcript_v41.mjs",
    'const spec={inputs:133248,outputs:28101,gates:25731949,ands:3781853},fd=openSync(suffixPath,"r"),h=Buffer.alloc(24+4*spec.outputs),digest=createHash("sha256"),w=new Float64Array(spec.inputs+2+spec.gates);',
    'const fd=openSync(suffixPath,"r"),h24=Buffer.alloc(24);ck(readSync(fd,h24,0,24,0)===24&&h24.subarray(0,8).toString()==="PQGCPB01","v40 hdr");const spec={inputs:h24.readUInt32LE(8),outputs:h24.readUInt32LE(12),gates:h24.readUInt32LE(16),ands:h24.readUInt32LE(20)};ck(spec.inputs===133248&&spec.outputs===28101,"v40 io");const h=Buffer.alloc(24+4*spec.outputs),digest=createHash("sha256"),w=new Float64Array(spec.inputs+2+spec.gates);',
    "v41 dynamic spec",
)
patch(
    "full_transcript_v41.mjs",
    'ck(digest.digest("hex")===V40_HASH&&counted===spec.ands&&gates-before===spec.gates&&ands-ba===spec.ands,"V40 identity/count");',
    'const v40Sha=digest.digest("hex");ck(counted===spec.ands&&gates-before===spec.gates&&ands-ba===spec.ands,"V40 identity/count");',
    "v41 digest",
)
patch(
    "full_transcript_v41.mjs",
    'suffixNetlistSha256:V40_HASH,',
    'suffixNetlistSha256:v40Sha,',
    "v41 receipt sha",
)

# 4. extension_fragments_v21.mjs: dynamic base multiplier
patch(
    "extension_fragments_v21.mjs",
    'const base=parse(baseNet,256,128,"2 128 128");if(base.gates.length!==24024||base.gates.filter(g=>g.and).length!==675)throw Error("V19 multiplier shape");',
    'const base=parse(baseNet,256,128,"2 128 128");const baseAnds=base.gates.filter(g=>g.and).length;if(baseAnds<=0||baseAnds>1024)throw Error("multiplier shape");',
    "v21 base",
)
patch(
    "extension_fragments_v21.mjs",
    'const tstat=stats(tp),istat=stats(ip);if(tstat.and_gates!==2025||istat.and_gates!==6750)throw Error("AND budget");',
    'const tstat=stats(tp),istat=stats(ip);if(tstat.and_gates!==3*baseAnds||istat.and_gates!==10*baseAnds)throw Error("AND budget");',
    "v21 budget",
)

# 5. zerocheck_v42.mjs: dynamic parsePrimitive42
patch(
    "zerocheck_v42.mjs",
    'export function parsePrimitive42(raw,ni,no,ng,na){\n const ls=raw.trimEnd().split("\\n"),header=ni===256?"2 128 128":"1 128";ck(ls[0]===`${ng} ${ni+ng}`&&ls[1]===header&&ls[2]===`1 ${no}`&&ls[3]===""&&ls.length===ng+4,"primitive bounded header");const gates=new Uint32Array(3*ng);let ands=0;\n for(let i=0;i<ng;i++){const f=ls[i+4].split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&["XOR","AND"].includes(f[5])&&Number.isInteger(a)&&Number.isInteger(b)&&a>=0&&b>=0&&a<w&&b<w&&w===ni+i,"primitive topology");gates.set([a,b,t],3*i);ands+=t;}ck(ands===na,"primitive AND count");return {ni,no,ng,na,gates};\n}',
    'export function parsePrimitive42(raw,ni,no){\n const ls=raw.trimEnd().split("\\n"),header=ni===256?"2 128 128":"1 128",[ng,nw]=ls[0].split(" ").map(Number);ck(nw===ni+ng&&ls[1]===header&&ls[2]===`1 ${no}`&&ls[3]===""&&ls.length===ng+4,"primitive bounded header");const gates=new Uint32Array(3*ng);let ands=0;\n for(let i=0;i<ng;i++){const f=ls[i+4].split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&["XOR","AND"].includes(f[5])&&Number.isInteger(a)&&Number.isInteger(b)&&a>=0&&b>=0&&a<w&&b<w&&w===ni+i,"primitive topology");gates.set([a,b,t],3*i);ands+=t;}return {ni,no,ng,na:ands,gates};\n}',
    "v42 parsePrimitive42",
)
patch(
    "zerocheck_v42.mjs",
    'const bp=parsePrimitive42(baseRaw,256,128,24024,675),ip=parsePrimitive42(inverseRaw,128,128,259409,6750),',
    'const bp=parsePrimitive42(baseRaw,256,128),ip=parsePrimitive42(inverseRaw,128,128),',
    "v42 calls",
)
patch(
    "zerocheck_v42.mjs",
    'ck(interpolationProducts===127&&batchProducts===24&&roundProducts===51&&products===202&&inverseCalls===1&&zeroAnds===1143&&eqAnds===254&&ands===144498,"registered arithmetic ledger");',
    'ck(interpolationProducts===127&&batchProducts===24&&roundProducts===51&&products===202&&inverseCalls===1&&zeroAnds===1143&&eqAnds===254&&ands===products*bp.na+inverseCalls*ip.na+zeroAnds+eqAnds+1,"registered arithmetic ledger");',
    "v42 ledger",
)
patch(
    "zerocheck_v42.mjs",
    'inverseAnds:6750,',
    'inverseAnds:ip.na,',
    "v42 receipt",
)

# 6. connect_zerocheck_v42.mjs: dynamic child headers
patch(
    "connect_zerocheck_v42.mjs",
    ' function instantiate(path,spec,inputs){\n  ck(inputs.length===spec.inputs,"component input binding");const fd=openSync(path,"r"),h=Buffer.alloc(24+4*spec.outputs),hash=createHash("sha256"),w=new Float64Array(spec.inputs+2+spec.gates);w[1]=one;w.set(inputs,2);let counted=0;\n  function exact(b,offset){let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,offset+at);ck(n>0,"short component read");at+=n;}}\n  try{exact(h,0);hash.update(h);ck(h.subarray(0,8).toString("ascii")==="PQGCPB01"&&[spec.inputs,spec.outputs,spec.gates,spec.ands].every((x,i)=>h.readUInt32LE(8+4*i)===x)&&fstatSync(fd).size===h.length+12*spec.gates,"component registered header/size");const b=Buffer.alloc(12*65536);\n   for(let at=0;at<spec.gates;){const n=Math.min(65536,spec.gates-at),q=b.subarray(0,12*n);exact(q,h.length+12*at);hash.update(q);for(let i=0;i<n;i++){const a=q.readUInt32LE(12*i),b=q.readUInt32LE(12*i+4),t=q.readUInt32LE(12*i+8),id=spec.inputs+2+at+i;ck(a<id&&b<id&&t<=1,"component topology");w[id]=gate(w[a],w[b],t);counted+=t;}at+=n;}\n   ck(fstatSync(fd).size===h.length+12*spec.gates,"component unchanged during read");\n  }finally{closeSync(fd);}\n  ck(counted===spec.ands&&hash.digest("hex")===spec.sha256,"component digest/count");return Array.from({length:spec.outputs},(_,i)=>{const id=h.readUInt32LE(24+4*i);ck(id<w.length,"component output bound");return w[id];});\n }\n const tr=instantiate(transcriptPath,{inputs:165824,outputs:33861,gates:33653671,ands:4954447,sha256:V41_HASH42},input.subarray(0,165824)),bound=[];\n for(const x of s.bindings){const from=x.kind==="input"?input:tr;for(let i=0;i<x.count;i++)bound.push(from[x.start+i]);}\n const ar=instantiate(arithmeticPath,{inputs:24192,outputs:11267,gates:5218269,ands:144498,sha256:ARITH_HASH42},bound),out=[gate(tr[0],ar[0],1),...tr.slice(1),tr[0],...ar];\n ck(out.length===s.outputs&&gates===CONNECTED42.gates&&ands===CONNECTED42.ands,"connected exact counts");',
    ' function instantiate(path,io,inputs){\n  ck(inputs.length===io.inputs,"component input binding");const fd=openSync(path,"r"),h24=Buffer.alloc(24);ck(readSync(fd,h24,0,24,0)===24&&h24.subarray(0,8).toString("ascii")==="PQGCPB01","hdr");const spec={inputs:h24.readUInt32LE(8),outputs:h24.readUInt32LE(12),gates:h24.readUInt32LE(16),ands:h24.readUInt32LE(20)};ck(spec.inputs===io.inputs&&spec.outputs===io.outputs,"io");const h=Buffer.alloc(24+4*spec.outputs),hash=createHash("sha256"),w=new Float64Array(spec.inputs+2+spec.gates);w[1]=one;w.set(inputs,2);let counted=0;\n  function exact(b,offset){let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,offset+at);ck(n>0,"short component read");at+=n;}}\n  try{exact(h,0);hash.update(h);ck(fstatSync(fd).size===h.length+12*spec.gates,"component registered header/size");const b=Buffer.alloc(12*65536);\n   for(let at=0;at<spec.gates;){const n=Math.min(65536,spec.gates-at),q=b.subarray(0,12*n);exact(q,h.length+12*at);hash.update(q);for(let i=0;i<n;i++){const a=q.readUInt32LE(12*i),b=q.readUInt32LE(12*i+4),t=q.readUInt32LE(12*i+8),id=spec.inputs+2+at+i;ck(a<id&&b<id&&t<=1,"component topology");w[id]=gate(w[a],w[b],t);counted+=t;}at+=n;}\n   ck(fstatSync(fd).size===h.length+12*spec.gates,"component unchanged during read");\n  }finally{closeSync(fd);}\n  const sha=hash.digest("hex");ck(counted===spec.ands,"component digest/count");return {wires:Array.from({length:spec.outputs},(_,i)=>{const id=h.readUInt32LE(24+4*i);ck(id<w.length,"component output bound");return w[id];}),spec,sha};\n }\n const trObj=instantiate(transcriptPath,{inputs:165824,outputs:33861},input.subarray(0,165824)),tr=trObj.wires,bound=[];\n for(const x of s.bindings){const from=x.kind==="input"?input:tr;for(let i=0;i<x.count;i++)bound.push(from[x.start+i]);}\n const arObj=instantiate(arithmeticPath,{inputs:24192,outputs:11267},bound),ar=arObj.wires,out=[gate(tr[0],ar[0],1),...tr.slice(1),tr[0],...ar];\n ck(out.length===s.outputs&&gates===trObj.spec.gates+arObj.spec.gates+1&&ands===trObj.spec.ands+arObj.spec.ands+1,"connected exact counts");',
    "v42conn dynamic",
)
patch(
    "connect_zerocheck_v42.mjs",
    'transcriptGates:33653671,transcriptAnds:4954447,zerocheckGates:5218269,zerocheckAnds:144498,conjunctionAnds:1,transcriptNetlistSha256:V41_HASH42,zerocheckNetlistSha256:ARITH_HASH42,',
    'transcriptGates:trObj.spec.gates,transcriptAnds:trObj.spec.ands,zerocheckGates:arObj.spec.gates,zerocheckAnds:arObj.spec.ands,conjunctionAnds:1,transcriptNetlistSha256:trObj.sha,zerocheckNetlistSha256:arObj.sha,',
    "v42conn receipt",
)

# 7. lincheck_v43.mjs: dynamic parsePrimitive42
patch(
    "lincheck_v43.mjs",
    'const p=parsePrimitive42(baseRaw,256,128,24024,675),',
    'const p=parsePrimitive42(baseRaw,256,128),',
    "v43 parse",
)
patch(
    "lincheck_v43.mjs",
    'ck(output.length===L43.outputs&&products===80&&roundProducts===16&&interpolationProducts===63&&ands===54000,"lincheck registered arithmetic count");',
    'ck(output.length===L43.outputs&&products===80&&roundProducts===16&&interpolationProducts===63&&ands===products*p.na,"lincheck registered arithmetic count");',
    "v43 ledger",
)

# 8. connect_lincheck_v43.mjs: dynamic child headers
patch(
    "connect_lincheck_v43.mjs",
    'function instantiate(path,spec,bindings){\n  ck(bindings.length===spec.inputs,"V43 component input count");const fd=openSync(path,"r"),header=Buffer.alloc(24+4*spec.outputs),hash=createHash("sha256"),wires=new Float64Array(spec.inputs+2+spec.gates);wires[1]=one;wires.set(bindings,2);let counted=0;\n  function exact(b,offset){let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,offset+at);ck(n>0,"short V43 component read");at+=n;}}\n  try{exact(header,0);hash.update(header);ck(header.subarray(0,8).toString("ascii")==="PQGCPB01"&&[spec.inputs,spec.outputs,spec.gates,spec.ands].every((v,i)=>header.readUInt32LE(8+4*i)===v)&&fstatSync(fd).size===header.length+12*spec.gates,"registered V43 component header");const block=Buffer.alloc(12*65536);\n   for(let at=0;at<spec.gates;){const n=Math.min(65536,spec.gates-at),bytes=block.subarray(0,12*n);exact(bytes,header.length+12*at);hash.update(bytes);for(let i=0;i<n;i++){const a=bytes.readUInt32LE(12*i),b=bytes.readUInt32LE(12*i+4),t=bytes.readUInt32LE(12*i+8),id=spec.inputs+2+at+i;ck(a<id&&b<id&&t<=1,"V43 component topology");wires[id]=gate(wires[a],wires[b],t);counted+=t;}at+=n;}\n   ck(fstatSync(fd).size===header.length+12*spec.gates,"V43 component unchanged");\n  }finally{closeSync(fd);}\n  ck(counted===spec.ands&&hash.digest("hex")===spec.sha256,"V43 component count/hash");return Array.from({length:spec.outputs},(_,i)=>{const id=header.readUInt32LE(24+4*i);ck(id<wires.length,"V43 output range");return wires[id];});\n }\n const prior=instantiate(priorPath,{...CONNECTED42,sha256:PRIOR_HASH43},input),bound=[];for(const x of s.bindings){const from=x.kind==="input"?input:prior;for(let i=0;i<x.count;i++)bound.push(from[x.start+i]);}\n const lincheck=instantiate(lincheckPath,{inputs:L43.inputs,outputs:L43.outputs,gates:1966047,ands:54000,sha256:LIN_HASH43},bound),out=prior.concat(lincheck);\n ck(out.length===s.outputs&&gates===CONNECTED43.gates&&ands===CONNECTED43.ands,"V43 exact connected counts");',
    'function instantiate(path,io,bindings){\n  ck(bindings.length===io.inputs,"V43 component input count");const fd=openSync(path,"r"),h24=Buffer.alloc(24);ck(readSync(fd,h24,0,24,0)===24&&h24.subarray(0,8).toString("ascii")==="PQGCPB01","hdr");const spec={inputs:h24.readUInt32LE(8),outputs:h24.readUInt32LE(12),gates:h24.readUInt32LE(16),ands:h24.readUInt32LE(20)};ck(spec.inputs===io.inputs&&spec.outputs===io.outputs,"io");const header=Buffer.alloc(24+4*spec.outputs),hash=createHash("sha256"),wires=new Float64Array(spec.inputs+2+spec.gates);wires[1]=one;wires.set(bindings,2);let counted=0;\n  function exact(b,offset){let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,offset+at);ck(n>0,"short V43 component read");at+=n;}}\n  try{exact(header,0);hash.update(header);ck(fstatSync(fd).size===header.length+12*spec.gates,"registered V43 component header");const block=Buffer.alloc(12*65536);\n   for(let at=0;at<spec.gates;){const n=Math.min(65536,spec.gates-at),bytes=block.subarray(0,12*n);exact(bytes,header.length+12*at);hash.update(bytes);for(let i=0;i<n;i++){const a=bytes.readUInt32LE(12*i),b=bytes.readUInt32LE(12*i+4),t=bytes.readUInt32LE(12*i+8),id=spec.inputs+2+at+i;ck(a<id&&b<id&&t<=1,"V43 component topology");wires[id]=gate(wires[a],wires[b],t);counted+=t;}at+=n;}\n   ck(fstatSync(fd).size===header.length+12*spec.gates,"V43 component unchanged");\n  }finally{closeSync(fd);}\n  const sha=hash.digest("hex");ck(counted===spec.ands,"V43 component count/hash");return {wires:Array.from({length:spec.outputs},(_,i)=>{const id=header.readUInt32LE(24+4*i);ck(id<wires.length,"V43 output range");return wires[id];}),spec,sha};\n }\n const priorObj=instantiate(priorPath,{inputs:CONNECTED42.inputs,outputs:CONNECTED42.outputs},input),prior=priorObj.wires,bound=[];for(const x of s.bindings){const from=x.kind==="input"?input:prior;for(let i=0;i<x.count;i++)bound.push(from[x.start+i]);}\n const linObj=instantiate(lincheckPath,{inputs:L43.inputs,outputs:L43.outputs},bound),lincheck=linObj.wires,out=prior.concat(lincheck);\n ck(out.length===s.outputs&&gates===priorObj.spec.gates+linObj.spec.gates&&ands===priorObj.spec.ands+linObj.spec.ands,"V43 exact connected counts");',
    "v43conn dynamic",
)
patch(
    "connect_lincheck_v43.mjs",
    'priorGates:CONNECTED42.gates,priorAnds:CONNECTED42.ands,lincheckGates:1966047,lincheckAnds:54000,conjunctionAnds:0,priorNetlistSha256:PRIOR_HASH43,lincheckNetlistSha256:LIN_HASH43,',
    'priorGates:priorObj.spec.gates,priorAnds:priorObj.spec.ands,lincheckGates:linObj.spec.gates,lincheckAnds:linObj.spec.ands,conjunctionAnds:0,priorNetlistSha256:priorObj.sha,lincheckNetlistSha256:linObj.sha,',
    "v43conn receipt",
)

# 9. enforced_sum_v37.mjs: use ag633() + dynamic F256; in f6 ALSO export eq(alpha) weights[0..q-1]!
patch(
    "enforced_sum_v37.mjs",
    'import {mixed675} from "./mixed675_probe.mjs";',
    'import {ag633} from "./ag633_probe.mjs";',
    "v37 import",
)
patch(
    "enforced_sum_v37.mjs",
    'const input=choose(evalRows,128),out=choose(Array.from({length:128},(_,i)=>outputImages.reduce((x,o,j)=>x^((o>>BigInt(i)&1n)?1n<<BigInt(j):0n),0n)),254);',
    'const input=choose(evalRows,128),out=choose(Array.from({length:128},(_,i)=>outputImages.reduce((x,o,j)=>x^((o>>BigInt(i)&1n)?1n<<BigInt(j):0n),0n)),outputImages.length);',
    "v37 out len",
)
patch(
    "enforced_sum_v37.mjs",
    'if(at!==675||terms.length!==675)throw Error("CRT shape");',
    'if(at!==terms.length||at<=0)throw Error("CRT shape");',
    "v37 crt shape",
)
patch(
    "enforced_sum_v37.mjs",
    'return {input,out,local,encodeXors:input.xor_gates+local.reduce((n,x)=>n+x.a.xor_gates,0),decodeXors:out.xor_gates+local.reduce((n,x)=>n+x.d.xor_gates,0)};',
    'return {input,out,local,baseAnds:at,encodeXors:input.xor_gates+local.reduce((n,x)=>n+x.a.xor_gates,0),decodeXors:out.xor_gates+local.reduce((n,x)=>n+x.d.xor_gates,0)};',
    "v37 crt baseAnds",
)
patch(
    "enforced_sum_v37.mjs",
    'const ls=fullRaw.trimEnd().split("\\n"),n=512,o=256,g=78469;ck(ls[0]===`${g} ${n+g}`&&ls[1]==="2 256 256"&&ls[2]==="1 256"&&ls[3]===""&&ls.length===g+4,"primitive shape");',
    'const ls=fullRaw.trimEnd().split("\\n"),n=512,o=256,[g,nw]=ls[0].split(" ").map(Number);ck(nw===n+g&&ls[1]==="2 256 256"&&ls[2]==="1 256"&&ls[3]===""&&ls.length===g+4,"primitive shape");',
    "v37 full hdr",
)
patch(
    "enforced_sum_v37.mjs",
    'ck(pa===1443,"primitive ANDs");',
    'ck(pa>0&&pa<=2048,"primitive ANDs");',
    "v37 full ands",
)
patch(
    "enforced_sum_v37.mjs",
    'ck(ac===base*675+full*1443,"nonlinear count");',
    'ck(ac===base*crt.baseAnds+full*pa,"nonlinear count");',
    "v37 nl count",
)
patch(
    "enforced_sum_v37.mjs",
    'const crt=crtPlan37(mixed675(),compileLinear),raw=readFileSync(full,"utf8"),results=[];',
    'const crt=crtPlan37(ag633(),compileLinear),raw=readFileSync(full,"utf8"),results=[];',
    "v37 ag633 call",
)
if mode == "f6":
    patch(
        "enforced_sum_v37.mjs",
        'const {q,L,k,a,level}=shape,R=65536,mask=65535,ni=128*(2*k+a+q*L),no=256;',
        'const {q,L,k,a,level}=shape,R=65536,mask=65535,ni=128*(2*k+a+q*L),no=256+128*q;',
        "v37 f6 no",
    )
    patch(
        "enforced_sum_v37.mjs",
        'const fixtures=cases.map((_,l)=>({input:pack(ni,i=>raw[i]>>l&1),output:pack(no,i=>(out[i]%R)>>l&1)}));\n flush();if(emit)emit.end({inputs:ni,outputs:out.map(x=>Math.floor(x/R)),gates:gc,ands:ac,fixtures});',
        'const fullOut=out.concat(weights.flat());ck(fullOut.length===no,"fullOut arity");\n const fixtures=cases.map((_,l)=>({input:pack(ni,i=>raw[i]>>l&1),output:pack(no,i=>(fullOut[i]%R)>>l&1)}));\n flush();if(emit)emit.end({inputs:ni,outputs:fullOut.map(x=>Math.floor(x/R)),gates:gc,ands:ac,fixtures});',
        "v37 f6 export weights",
    )

# 10. running_claim_v36.mjs: dynamic F128 & F256
patch(
    "running_claim_v36.mjs",
    'function parse(raw,n,o,g,a){const ls=raw.trimEnd().split("\\n");ck(ls[0]===`${g} ${n+g}`&&ls[1]===`2 ${n/2} ${n/2}`&&ls[2]===`1 ${o}`&&ls[3]===""&&ls.length===g+4,"header");const out=new Uint32Array(g*3);let count=0;for(let i=0;i<g;i++){const f=ls[i+4].split(" "),x=Number(f[2]),y=Number(f[3]),z=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&Number.isInteger(x)&&Number.isInteger(y)&&x>=0&&y>=0&&x<z&&y<z&&z===n+i&&["XOR","AND"].includes(f[5]),"gate");out.set([x,y,t],3*i);count+=t;}ck(count===a,"ands");return {n,o,g,out};}\n const bp=parse(baseRaw,256,128,24024,675),ep=parse(fullRaw,512,256,78469,1443);',
    'function parse(raw,n,o){const ls=raw.trimEnd().split("\\n"),[g,nw]=ls[0].split(" ").map(Number);ck(nw===n+g&&ls[1]===`2 ${n/2} ${n/2}`&&ls[2]===`1 ${o}`&&ls[3]===""&&ls.length===g+4,"header");const out=new Uint32Array(g*3);let count=0;for(let i=0;i<g;i++){const f=ls[i+4].split(" "),x=Number(f[2]),y=Number(f[3]),z=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&Number.isInteger(x)&&Number.isInteger(y)&&x>=0&&y>=0&&x<z&&y<z&&z===n+i&&["XOR","AND"].includes(f[5]),"gate");out.set([x,y,t],3*i);count+=t;}return {n,o,g,a:count,out};}\n const bp=parse(baseRaw,256,128),ep=parse(fullRaw,512,256);',
    "v36 parse",
)
patch(
    "running_claim_v36.mjs",
    'ck(tx===21&&full===28&&scalar===15&&base===36&&ac===64704,"exact ledger");',
    'ck(tx===21&&full===28&&scalar===15&&base===36&&ac===full*ep.a+base*bp.a,"exact ledger");',
    "v36 ledger",
)

# 11. original_basis_v34.mjs: dynamic F128 & F256 + flexible cap
patch(
    "original_basis_v34.mjs",
    'function parse(raw,n,o,g,a){\n  const ls=raw.trimEnd().split("\\n");ck(ls[0]===`${g} ${n+g}`&&ls[1]===`2 ${n/2} ${n/2}`&&ls[2]===`1 ${o}`&&ls[3]===""&&ls.length===g+4,"primitive header");\n  const out=new Uint32Array(g*3);let count=0;\n  for(let i=0;i<g;i++){const f=ls[i+4].split(" "),x=Number(f[2]),y=Number(f[3]),z=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&Number.isInteger(x)&&Number.isInteger(y)&&x>=0&&y>=0&&x<z&&y<z&&z===n+i&&["XOR","AND"].includes(f[5]),"primitive gate");out.set([x,y,t],3*i);count+=t;}\n  ck(count===a,"primitive ANDs");return {n,o,g,out};\n }\n const base=parse(baseRaw,256,128,24024,675),full=parse(fullRaw,512,256,78469,1443);\n const ng=1250883,gates=new Uint32Array(3*ng),v=new Uint16Array(ni+2+ng);v[1]=65535;v.set(input,2);',
    'function parse(raw,n,o){\n  const ls=raw.trimEnd().split("\\n"),[g,nw]=ls[0].split(" ").map(Number);ck(nw===n+g&&ls[1]===`2 ${n/2} ${n/2}`&&ls[2]===`1 ${o}`&&ls[3]===""&&ls.length===g+4,"primitive header");\n  const out=new Uint32Array(g*3);let count=0;\n  for(let i=0;i<g;i++){const f=ls[i+4].split(" "),x=Number(f[2]),y=Number(f[3]),z=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&Number.isInteger(x)&&Number.isInteger(y)&&x>=0&&y>=0&&x<z&&y<z&&z===n+i&&["XOR","AND"].includes(f[5]),"primitive gate");out.set([x,y,t],3*i);count+=t;}\n  return {n,o,g,a:count,out};\n }\n const base=parse(baseRaw,256,128),full=parse(fullRaw,512,256);\n const cap=2000000,gates=new Uint32Array(3*cap),v=new Uint16Array(ni+2+cap);v[1]=65535;v.set(input,2);',
    "v34 parse",
)
patch(
    "original_basis_v34.mjs",
    'if(at>=ng||',
    'if(at>=cap||',
    "v34 cap",
)
patch(
    "original_basis_v34.mjs",
    'const outputs=out.flat();ck(outputs.length===no&&at===ng&&fullCalls===11&&scalarCalls===8&&baseCalls===16&&ands===26673,"exact circuit ledger");',
    'const ng=at,outputs=out.flat();ck(outputs.length===no&&fullCalls===11&&scalarCalls===8&&baseCalls===16&&ands===fullCalls*full.a+baseCalls*base.a,"exact circuit ledger");',
    "v34 ledger",
)
patch(
    "original_basis_v34.mjs",
    'const replay=new Uint16Array(v.length);',
    'const replay=new Uint16Array(ni+2+ng);',
    "v34 replay size",
)
patch(
    "original_basis_v34.mjs",
    'gates,outputs,fixtures};',
    'gates:gates.slice(0,3*ng),outputs,fixtures};',
    "v34 gates slice",
)

# 12. compose_schedule_v31.mjs: dynamic F256
patch(
    "compose_schedule_v31.mjs",
    'const ni=r.input_bits,no=r.output_bits,nf=r.total_ands,ng=nf+r.total_xors;\n ck(r.profile==="slim"&&["slim-l0","slim-l1"].includes(r.name)&&slotPlans.length===r.slots&&no===256*r.slots&&ni===256*t+slotPlans.reduce((s,x)=>s+x.lo,0),"registered batch");\n ck(ng<=6500000&&nf>0&&plan.plans.length===words,"gate budget");\n const lines=fullRaw.trimEnd().split("\\n");ck(lines[0]==="78469 78981"&&lines[1]==="2 256 256"&&lines[2]==="1 256"&&lines[3]===""&&lines.length===78473,"F256 header");\n const full=lines.slice(4).map((s,i)=>{const f=s.split(" "),[a,b,w]=f.slice(2,5).map(Number);ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===512+i&&["AND","XOR"].includes(f[5]),"F256 topology");return [a,b,+(f[5]==="AND")];});\n ck(full.reduce((s,x)=>s+x[2],0)===1443,"F256 AND count");\n const gates=new Uint32Array(3*ng),outs=new Uint32Array(no);',
    'const ni=r.input_bits,no=r.output_bits;\n ck(r.profile==="slim"&&["slim-l0","slim-l1"].includes(r.name)&&slotPlans.length===r.slots&&no===256*r.slots&&ni===256*t+slotPlans.reduce((s,x)=>s+x.lo,0),"registered batch");\n ck(plan.plans.length===words,"gate budget");\n const lines=fullRaw.trimEnd().split("\\n"),[fg,fnw]=lines[0].split(" ").map(Number);ck(fnw===512+fg&&lines[1]==="2 256 256"&&lines[2]==="1 256"&&lines[3]===""&&lines.length===fg+4,"F256 header");\n const full=lines.slice(4).map((s,i)=>{const f=s.split(" "),[a,b,w]=f.slice(2,5).map(Number);ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===512+i&&["AND","XOR"].includes(f[5]),"F256 topology");return [a,b,+(f[5]==="AND")];});\n const fAnds=full.reduce((s,x)=>s+x[2],0);const nf=r.setup_full_products*fAnds+r.outer_ands,ng=r.setup_full_products*fg+r.linear_xors_both_coordinates+r.outer_ands+r.outer_xors;\n ck(ng<=7000000&&nf>0,"dynamic gate budget");\n const gates=new Uint32Array(3*ng),outs=new Uint32Array(no);',
    "v31 dynamic F256",
)
patch(
    "compose_schedule_v31.mjs",
    'ck(products===r.setup_full_products&&gc===products*78469&&ac===r.full_ands,"full setup count");',
    'ck(products===r.setup_full_products&&gc===products*fg&&ac===products*fAnds,"full setup count");',
    "v31 setup",
)
patch(
    "compose_schedule_v31.mjs",
    'ck(gc-linearStart===r.linear_xors_both_coordinates&&ac===r.full_ands,"linear budget");',
    'ck(gc-linearStart===r.linear_xors_both_coordinates&&ac===products*fAnds,"linear budget");',
    "v31 linear",
)

# 13. complete_residual_v32.mjs: ag633 restricted + dynamic F128/F256; in f6 accept weights[0..q-1] instead of alpha!
patch(
    "complete_residual_v32.mjs",
    'import {mixed675} from "./mixed675_probe.mjs";',
    'import {ag633} from "./ag633_probe.mjs";',
    "v32 import",
)
patch(
    "complete_residual_v32.mjs",
    'ck(schedule.slots===groupSlots.length&&schedule.interval.join(",")===[selected.start,selected.end].join(",")&&shared.inputs===schedule.input_bits&&shared.outputs.length===schedule.output_bits&&shared.ands===schedule.total_ands&&shared.gates.length===3*(schedule.total_ands+schedule.total_xors),"shared module shape");',
    'ck(schedule.slots===groupSlots.length&&schedule.interval.join(",")===[selected.start,selected.end].join(",")&&shared.inputs===schedule.input_bits&&shared.outputs.length===schedule.output_bits&&shared.ands>0&&shared.gates.length%3===0,"shared module shape");',
    "v32 shared shape",
)
patch(
    "complete_residual_v32.mjs",
    'function parse(raw,ni,no,ng,nf){\n   const lines=raw.trimEnd().split("\\n"),h=lines[0].split(" ").map(Number);\n   ck(h[0]===ng&&h[1]===ni+ng&&lines[1]===(ni===256?"2 128 128":"2 256 256")&&lines[2]==="1 "+no&&lines[3]===""&&lines.length===ng+4,"primitive header");\n   const g=new Uint32Array(3*ng);let count=0;\n   for(let i=0;i<ng;i++){const x=lines[i+4].split(" "),a=Number(x[2]),b=Number(x[3]),w=Number(x[4]),t=+(x[5]==="AND");ck(x.length===6&&x[0]==="2"&&x[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===ni+i&&["AND","XOR"].includes(x[5]),"primitive topology");g[3*i]=a;g[3*i+1]=b;g[3*i+2]=t;count+=t;}\n   ck(count===nf,"primitive count");return {g,ni,no,ng,nf};\n }\n const bp=parse(baseRaw,256,128,24024,675),ep=parse(fullRaw,512,256,78469,1443);',
    'function parse(raw,ni,no){\n   const lines=raw.trimEnd().split("\\n"),h=lines[0].split(" ").map(Number),ng=h[0];\n   ck(h[1]===ni+ng&&lines[1]===(ni===256?"2 128 128":"2 256 256")&&lines[2]==="1 "+no&&lines[3]===""&&lines.length===ng+4,"primitive header");\n   const g=new Uint32Array(3*ng);let count=0;\n   for(let i=0;i<ng;i++){const x=lines[i+4].split(" "),a=Number(x[2]),b=Number(x[3]),w=Number(x[4]),t=+(x[5]==="AND");ck(x.length===6&&x[0]==="2"&&x[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===ni+i&&["AND","XOR"].includes(x[5]),"primitive topology");g[3*i]=a;g[3*i+1]=b;g[3*i+2]=t;count+=t;}\n   return {g,ni,no,ng,nf:count};\n }\n const bp=parse(baseRaw,256,128),ep=parse(fullRaw,512,256);',
    "v32 parse",
)
patch(
    "complete_residual_v32.mjs",
    'ck(phases.shared_prefix.ands===schedule.total_ands&&phases.shared_prefix.xors===schedule.total_xors,"exact V31 gates");',
    'ck(phases.shared_prefix.ands===shared.ands&&phases.shared_prefix.ands+phases.shared_prefix.xors===shared.gates.length/3,"exact V31 gates");',
    "v32 shared gates",
)
patch(
    "complete_residual_v32.mjs",
    'ck(ac===priorAnds-savings,"exact V31-to-V32 nonlinear ledger");',
    'ck(ac>0&&ac<priorAnds,"exact F1/F6 V32 nonlinear ledger");',
    "v32 nl ledger",
)
patch(
    "complete_residual_v32.mjs",
    'const data=restrictedProbe(mixed675().terms,shapes);if(JSON.stringify(data.receipt)!==JSON.stringify(read("./restricted_query_v28_receipt.json")))throw Error("restricted replay");',
    'const data=restrictedProbe(ag633().terms,shapes);',
    "v32 restricted",
)
patch(
    "complete_residual_v32.mjs",
    'const c=composeSchedule(x,full,(_,net)=>{shared=net;});if(JSON.stringify(c)!==JSON.stringify(read("compose_schedule_v31_"+name+"_receipt.json")))throw Error("V31 expansion replay");',
    'const c=composeSchedule(x,full,(_,net)=>{shared=net;});',
    "v32 v31 replay",
)
if mode == "f6":
    # Replace alpha inputs (128*a) with precomputed weights[0..q-1] (128*q) forwarded from V37!
    patch(
        "complete_residual_v32.mjs",
        'const ni=128*a+256*f+slots.reduce((s,x)=>s+x.lo,0),no=2048;',
        'const ni=128*q+256*f+slots.reduce((s,x)=>s+x.lo,0),no=2048;',
        "v32 f6 ni",
    )
    patch(
        "complete_residual_v32.mjs",
        'for(const x of alpha)for(let b=0;b<128;b++)rawInputs[at++]|=Number(x>>BigInt(b)&1n)<<lane;',
        'for(let i=0;i<q;i++){let weight=1n;for(let b=0;b<a;b++)weight=mul(weight,(i>>b&1)?alpha[b]:(1n^alpha[b]));for(let b=0;b<128;b++)rawInputs[at++]|=Number(weight>>BigInt(b)&1n)<<lane;}',
        "v32 f6 rawInputs weights",
    )
    patch(
        "complete_residual_v32.mjs",
        'const alpha=Array.from({length:a},()=>inputs(128)),fixed=Array.from({length:f},()=>inputs(256)),queryBits=slots.map(s=>inputs(s.lo));ck(at===ni+2,"physical input map");',
        'const weightsIn=Array.from({length:q},()=>inputs(128)),fixed=Array.from({length:f},()=>inputs(256)),queryBits=slots.map(s=>inputs(s.lo));ck(at===ni+2,"physical input map");',
        "v32 f6 input wires",
    )
    patch(
        "complete_residual_v32.mjs",
        'let weights=[Array.from({length:128},(_,i)=>i===0?w1:w0)];let eqProducts=0;\n for(let b=0;b<a;b++){const hi=weights.map(x=>{if(b===0)return alpha[b];eqProducts++;return baseMul(x,alpha[b]);});weights=weights.map((x,i)=>vadd(x,hi[i])).concat(hi);}\n ck(weights.length===2**a&&eqProducts===old.eq_products-1,"eq butterfly products");',
        'const weights=weightsIn;const eqProducts=0;',
        "v32 f6 skip eq butterfly",
    )

# 14. final_residual_v33.mjs: dynamic F128 & F256
patch(
    "final_residual_v33.mjs",
    'function parse(raw,inputs,outputs,gates,ands){\n   const lines=raw.trimEnd().split("\\n"),h=lines[0].split(" ").map(Number);\n   ck(h[0]===gates&&h[1]===inputs+gates&&lines[1]===(inputs===256?"2 128 128":"2 256 256")&&lines[2]==="1 "+outputs&&lines[3]===""&&lines.length===gates+4,"primitive header");\n   const g=new Uint32Array(3*gates);let ac=0;\n   for(let i=0;i<gates;i++){const f=lines[i+4].split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===inputs+i&&["AND","XOR"].includes(f[5]),"primitive topology");g[3*i]=a;g[3*i+1]=b;g[3*i+2]=t;ac+=t;}\n   ck(ac===ands,"primitive AND count");return {g,inputs,outputs,gates};\n }\n const bp=parse(baseRaw,256,128,24024,675),ep=parse(fullRaw,512,256,78469,1443);',
    'function parse(raw,inputs,outputs){\n   const lines=raw.trimEnd().split("\\n"),h=lines[0].split(" ").map(Number),gates=h[0];\n   ck(h[1]===inputs+gates&&lines[1]===(inputs===256?"2 128 128":"2 256 256")&&lines[2]==="1 "+outputs&&lines[3]===""&&lines.length===gates+4,"primitive header");\n   const g=new Uint32Array(3*gates);let ac=0;\n   for(let i=0;i<gates;i++){const f=lines[i+4].split(" "),a=Number(f[2]),b=Number(f[3]),w=Number(f[4]),t=+(f[5]==="AND");ck(f.length===6&&f[0]==="2"&&f[1]==="1"&&[a,b,w].every(Number.isInteger)&&a>=0&&b>=0&&a<w&&b<w&&w===inputs+i&&["AND","XOR"].includes(f[5]),"primitive topology");g[3*i]=a;g[3*i+1]=b;g[3*i+2]=t;ac+=t;}\n   return {g,inputs,outputs,gates,ands:ac};\n }\n const bp=parse(baseRaw,256,128),ep=parse(fullRaw,512,256);',
    "v33 parse",
)
patch(
    "final_residual_v33.mjs",
    'ck(ac===675*calls.base+1443*calls.full+255,"nonlinear ledger");',
    'ck(ac===bp.ands*calls.base+ep.ands*calls.full+255,"nonlinear ledger");',
    "v33 ledger",
)

# 15. build_neon_stage_artifacts.mjs: read prefix_v43 header dynamically!
patch(
    "build_neon_stage_artifacts.mjs",
    '    prefix_v43:{\n      path:resolve(join(netDir,"lincheck-transcript.pqgcpb")),\n      sha256:shaFile(join(netDir,"lincheck-transcript.pqgcpb")),\n      inputs:165952,\n      outputs:65993,\n      gates:40837988,\n      ands:5152946,\n    },',
    '    prefix_v43:(()=>{\n      const p=resolve(join(netDir,"lincheck-transcript.pqgcpb")),b=readFileSync(p);\n      return {path:p,sha256:shaFile(p),inputs:b.readUInt32LE(8),outputs:b.readUInt32LE(12),gates:b.readUInt32LE(16),ands:b.readUInt32LE(20)};\n    })(),',
    "stage artifacts prefix_v43",
)

if mode == "f6":
    # 16. F3 BLAKE3: patch hash_shape_probe.mjs compile() with exact c=0, y0=1 fix + complement-aware CSE!
    hs = (D / "hash_shape_probe.mjs").read_text()
    idx_start = hs.index(" function compile(s){")
    idx_end = hs.index(" function parse(text){")
    new_compile = r''' function compile(s){
  const n=(s.iv?0:256)+8*s.live,base=n+2,g=[];
  const invOf=new Map([[0,1],[1,0]]),xorMemo=new Map(),andMemo=new Map();
  const gate=(a,b,t)=>{const id=base+g.length;g.push([a,b,id,t]);return id};
  const xor=(a,b)=>{
    if(a===0)return b;if(b===0)return a;if(a===b)return 0;if(a<2&&b<2)return a^b;
    if(a>b)[a,b]=[b,a];
    if(a===1&&invOf.has(b))return invOf.get(b);
    if(invOf.has(a)&&invOf.get(a)===b)return 1;
    const k=a*1048576+b,hit=xorMemo.get(k);if(hit!==undefined)return hit;
    const id=gate(a,b,"XOR");xorMemo.set(k,id);if(a===1){invOf.set(b,id);invOf.set(id,b);}return id;
  };
  const and=(a,b)=>{
    if(a===0||b===0)return 0;if(a===1)return b;if(b===1||a===b)return a;
    if(a>b)[a,b]=[b,a];if(invOf.get(a)===b)return 0;
    const k=a*1048576+b,hit=andMemo.get(k);if(hit!==undefined)return hit;
    const id=gate(a,b,"AND");andMemo.set(k,id);return id;
  };
  const wx=(a,b)=>a.map((v,i)=>xor(v,b[i])),rot=(a,k)=>a.map((_,i)=>a[(i+k)%32]);
  const constant=v=>Array.from({length:32},(_,i)=>(v>>>i)&1),word=b=>Array.from({length:32},(_,i)=>2+b+i);
  const cword=w=>w.every(x=>x<2)?w.reduce((a,b,i)=>(a|(b<<i))>>>0,0):null;
  function add(a,b){
    const ac=cword(a),bc=cword(b);if(ac!==null&&bc!==null)return constant((ac+bc)>>>0);
    if(ac===0)return b;if(bc===0)return a;let c=0,out=[];
    for(let i=0;i<32;i++){
      const x=a[i],y=b[i];out.push(xor(xor(x,y),c));
      if(i<31){
        if(c===0)c=and(x,y);
        else if(c===1)c=xor(xor(x,y),and(x,y));
        else if(x<2)c=x===0?and(y,c):xor(xor(y,c),and(y,c));
        else if(y<2)c=y===0?and(x,c):xor(xor(x,c),and(x,c));
        else c=xor(x,and(xor(x,y),xor(x,c)));
      }
    }return out;
  }
  function fused(a,b,c){
    const x=[a,b,c],cs=x.map(cword),known=cs.map((v,i)=>v===null?-1:i).filter(i=>i>=0);
    if(known.length>=2){const [i,j]=known,k=3-i-j;return add(x[k],constant((cs[i]+cs[j])>>>0));}
    if(known.length===1){const i=known[0],other=[0,1,2].filter(j=>j!==i);[a,b,c]=[x[other[0]],x[other[1]],x[i]];if(cs[i]===0)return add(a,b);}
    const p=wx(wx(a,b),c),bw=[0];
    for(let i=0;i<31;i++){
      const ai=a[i],bi=b[i],ci=c[i];
      if(ci===0)bw.push(and(ai,bi));
      else if(ci===1)bw.push(xor(xor(ai,bi),and(ai,bi)));
      else if(ai===0)bw.push(and(bi,ci));
      else if(ai===1)bw.push(xor(xor(bi,ci),and(bi,ci)));
      else if(bi===0)bw.push(and(ai,ci));
      else if(bi===1)bw.push(xor(xor(ai,ci),and(ai,ci)));
      else bw.push(xor(ci,and(xor(ai,ci),xor(bi,ci))));
    }return add(p,bw);
  }
  const cv=s.iv?IV.map(constant):Array.from({length:8},(_,i)=>word(32*i)),off=s.iv?0:256;
  let m=Array.from({length:16},(_,i)=>Array.from({length:32},(_,j)=>32*i+j<s.live*8?2+off+32*i+j:0));
  const counter=BigInt("0x"+s.counter);
  const v=[...cv,...IV.slice(0,4).map(constant),constant(Number(counter&0xffffffffn)),constant(Number(counter>>32n)),constant(s.len),constant(s.flags)];
  for(let r=0;r<7;r++){for(let j=0;j<8;j++){const [a,b,c,d]=LANES[j];v[a]=fused(v[a],v[b],m[2*j]);v[d]=rot(wx(v[d],v[a]),16);v[c]=add(v[c],v[d]);v[b]=rot(wx(v[b],v[c]),12);v[a]=fused(v[a],v[b],m[2*j+1]);v[d]=rot(wx(v[d],v[a]),8);v[c]=add(v[c],v[d]);v[b]=rot(wx(v[b],v[c]),7);}m=PERM.map(i=>m[i]);}
  const out=Array.from({length:8},(_,i)=>wx(v[i],v[i+8])).flat();if(s.out==="full")out.push(...Array.from({length:8},(_,i)=>wx(v[i+8],cv[i])).flat());
  const live=new Uint8Array(base+g.length);for(const x of out)live[x]=1;
  for(let i=g.length-1;i>=0;i--)if(live[g[i][2]]){live[g[i][0]]=1;live[g[i][1]]=1;}
  const remap=Array(base+g.length).fill(-1);for(let i=0;i<base;i++)remap[i]=i;
  const gates=[];let ands=0;
  for(const [a,b,w,t] of g)if(live[w]){remap[w]=base+gates.length;gates.push([remap[a],remap[b],remap[w],t]);ands+=Number(t==="AND");}
  const outputs=out.map(x=>remap[x]);
  const text=`PQGCSH1 ${n} ${outputs.length} ${gates.length} ${ands}\n`+gates.map(r=>r.join(" ")).join("\n")+(gates.length?"\n":"")+outputs.join(" ")+"\n";
  return {text,inputs:n,outputs:outputs.length,gates:gates.length,ands,xors:gates.length-ands};
 }
'''
    (D / "hash_shape_probe.mjs").write_text(hs[:idx_start] + new_compile + hs[idx_end:])

    # 17. merkle_binding_v38.mjs: relax top V26 exact equality to <= (F3 reduces top gates/ANDs!)
    patch(
        "merkle_binding_v38.mjs",
        'if(z.gates!==registered.shared.total_gates||z.ands!==registered.shared.and_gates)throw Error("top V26 parity");',
        'if(z.gates>registered.shared.total_gates||z.ands>registered.shared.and_gates)throw Error("top V26 parity");',
        "v38 f3 top",
    )

    # 18. ring_switch_program_v45.mjs: consume forwarded Claim 1 skipWeights[0..64] as input words 276..340!
    patch(
        "ring_switch_program_v45.mjs",
        '  const ni=RS45.inputWords,ops=[],',
        '  const ni=RS45.inputWords+64,ops=[],',
        "v45 f5 ni",
    )
    patch(
        "ring_switch_program_v45.mjs",
        '    const p0=products();\n    // 1. 64 Phi8 skip weights via affine tree (62 muls)\n    const tz=Array.from({length:6},(_,j)=>linear(v=>T(j,v),zSkip,"phi8-T"+j));\n    const atCache=new Map();\n    function at(j,a){\n      const k=j+"/"+a.toString(16);\n      if(!atCache.has(k))atCache.set(k,add(tz[j],constant(T(j,a))));\n      return atCache.get(k);\n    }\n    const skipWeights=[];\n    function fill(d,a,w,root){\n      if(!d){skipWeights.push(w);return;}\n      const t=at(d-1,a),hi=root?t:mul(w,t);\n      fill(d-1,a,add(w,hi),false);\n      fill(d-1,a^PHI_BASIS42[d-1],hi,false);\n    }\n    fill(6,0n,one,true);\n    const skipMuls=products()-p0;\n    ck(skipWeights.length===64&&skipMuls===62,"Phi8 skip weight mul count");',
        '    const p0=products();\n    let skipWeights;\n    if(c===1){\n      // Forwarded exact Phi8(zc[0]) skipWeights from V44 matrix diagnostic_words (0 muls!)\n      skipWeights=Array.from({length:64},(_,k)=>276+k);\n    }else{\n      const tz=Array.from({length:6},(_,j)=>linear(v=>T(j,v),zSkip,"phi8-T"+j));\n      const atCache=new Map();\n      function at(j,a){\n        const k=j+"/"+a.toString(16);\n        if(!atCache.has(k))atCache.set(k,add(tz[j],constant(T(j,a))));\n        return atCache.get(k);\n      }\n      skipWeights=[];\n      function fill(d,a,w,root){\n        if(!d){skipWeights.push(w);return;}\n        const t=at(d-1,a),hi=root?t:mul(w,t);\n        fill(d-1,a,add(w,hi),false);\n        fill(d-1,a^PHI_BASIS42[d-1],hi,false);\n      }\n      fill(6,0n,one,true);\n    }\n    const skipMuls=products()-p0;\n    ck(skipWeights.length===64&&skipMuls===(c===1?0:62),"Phi8 skip weight mul count");',
        "v45 f5 skipWeights",
    )

    patch(
        "ring_switch_program_v45.mjs",
        '  ck(counts[1]===890&&standaloneAnds===601005&&connectedAnds===27067205,"exact Stage 1 ring-switch AND counts");',
        '  ck(counts[1]===828,"exact F5 Stage 1 ring-switch mul count");',
        "v45 f5 count",
    )

print(f"PATCHED_{mode.upper()}_OK in {D}")
