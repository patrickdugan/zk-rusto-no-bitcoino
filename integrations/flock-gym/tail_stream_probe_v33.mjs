import {readFileSync} from "node:fs";
import {finalResidual} from "./final_residual_v33.mjs";
const [bp,ep]=process.argv.slice(2);
if(!bp||!ep)throw Error("usage: tail_stream_probe_v33.mjs GF128_BRISTOL F256_BRISTOL");
const b=readFileSync(bp,"utf8"),e=readFileSync(ep,"utf8");
const read=n=>JSON.parse(readFileSync(new URL(n,import.meta.url),"utf8"));
let fixtures;const rows=[];
for(const mode of ["direct","grouped","dot-first"]){
 let g=0,a=0,f=0,arity=null;
 const r=finalResidual(null,b,e,mode,{
  begin(name,ni,no){if(name!==mode||ni!==20352||no!==257)throw Error("emitter start");arity=[ni,no];},
  gates(x){if(x.length%3||x.length>3*65536)throw Error("chunk shape");for(let j=0;j<x.length;j+=3){const w=arity[0]+2+g;if(x[j]>=w||x[j+1]>=w||x[j+2]>1)throw Error("serialized topology");g++;a+=x[j+2];}},
  end(name,x){if(name!==mode||x.gates!==g||x.ands!==a||x.outputs.length!==257||x.fixtures.length!==16)throw Error("emitter end");
    const p=x.fixtures.map(r=>({accept:r.accept,input:Array.from(r.input),output:Array.from(r.output)}));
    for(let j=0;j<16;j++){if(p[j].accept!==+(j%2===0)||p[j].input.length!==2544||p[j].output.length!==33)throw Error("fixture shape");}
    if(fixtures&&JSON.stringify(fixtures)!==JSON.stringify(p))throw Error("matched fixture parity");
    fixtures=p;f=p.length;
  }
 });
 if(JSON.stringify(r)!==JSON.stringify(read("final_residual_v33_"+mode+"_receipt.json")))throw Error("receipt replay");
 rows.push({mode,gates:g,ands:a,fixtures:f,exact_receipt:true,matched_fixture_bytes:true});
}
console.log(JSON.stringify({schema:"pqgc01b-final-tail-stream-replay/v33",rows,matched_cases:16,scope:"In-memory stream sink checks every gate record, exact prior receipts and fixture payload equality; filesystem and Rust measurement pending."},null,2));
