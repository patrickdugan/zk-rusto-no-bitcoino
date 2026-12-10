function probe(){
 let state=0x10bc007;
 function rng(){state=(Math.imul(state,1664525)+1013904223)>>>0;return state;}
 const MASK=(1n<<128n)-1n;
 const randomField=()=>((BigInt(rng())<<96n)|(BigInt(rng())<<64n)|(BigInt(rng())<<32n)|BigInt(rng()))&MASK;
 function compile(n,supports,width,delta){
   const blocks=Math.ceil(n/width),stride=1<<width,cache=new Map(),gates=[],outputs=[];
   let prev=new Uint16Array(blocks),chain=0;
   const idx=(b,m)=>b*stride+m;
   function local(b,m){
     if(!m)throw Error("empty mask");
     if((m&(m-1))===0)return b*width+Math.log2(m);
     const k=idx(b,m);
     if(cache.has(k))return cache.get(k);
     const lo=m&-m,a=local(b,m^lo),c=local(b,lo),id=n+gates.length;
     gates.push([a,c]);cache.set(k,id);return id;
   }
   for(const rows of supports){
     const cur=new Uint16Array(blocks);
     for(const r of rows){if(r>=n)throw Error("index");cur[Math.floor(r/width)]^=1<<(r%width);}
     const dif=cur.map((v,i)=>v^prev[i]);
     const count=m=>m.reduce((s,v)=>s+Number(v!==0),0);
     const use=delta&&outputs.length>0&&chain<16&&count(dif)<Math.max(0,count(cur)-1);
     const refs=[];for(let b=0;b<blocks;b++){const m=use?dif[b]:cur[b];if(m)refs.push(local(b,m));}
     outputs.push({prev:use,refs});chain=use?chain+1:0;prev=cur;
   }
   return {gates,outputs};
 }
 function evalPlan(n,plan,values){
   let w=values.slice(),out=[];
   for(const [a,b] of plan.gates){if(a>=w.length||b>=w.length)throw Error("topology");w.push(w[a]^w[b]);}
   for(const g of plan.outputs)out.push(g.refs.reduce((v,i)=>v^w[i],g.prev?out[out.length-1]:0n));
   return out;
 }
 let assertions=0,cases=0,baseline=0,minsum=0,plans=0;
 function ck(x){if(!x)throw Error("mismatch");assertions++;}
 for(const n of [1,3,8,15,16,17,32,63,64,65,127,129]){
   for(let t=0;t<6;t++){
     const sup=[];let prev=[];
     for(let j=0;j<24;j++){
       let rows=[];
       if(j%6===0)rows=[];
       else if(j%6===1)rows=prev.slice();
       else if(t%2===0&&j%6>=3){rows=prev.slice();rows.push(rng()%n,rng()%n);}
       else for(let k=0;k<(rng()%(2*n+1));k++)rows.push(rng()%n);
       sup.push(rows);prev=rows;
     }
     const exact=sup.map(s=>s.reduce((v,i)=>v^(1n<<BigInt(i)),0n));
     const x=Array.from({length:n},randomField),ref=sup.map(s=>s.reduce((v,i)=>v^x[i],0n));
     const base=sup.reduce((v,s)=>v+Math.max(0,s.length-1),0);
     let best=base;
     for(const width of [4,8,12])for(const delta of [false,true]){
       const plan=compile(n,sup,width,delta);
       const syms=evalPlan(n,plan,Array.from({length:n},(_,i)=>1n<<BigInt(i)));
       ck(syms.length===exact.length&&syms.every((v,i)=>v===exact[i]));
       const actual=evalPlan(n,plan,x);ck(actual.every((v,i)=>v===ref[i]));
       const gates=plan.gates.length+plan.outputs.reduce((s,g)=>s+(g.prev?g.refs.length:Math.max(0,g.refs.length-1)),0);
       ck(gates>=0);best=Math.min(best,gates);plans++;
     }
     baseline+=base;minsum+=best;cases++;
   }
 }
 return {schema:"pqgc01b-matrix-xor-plan/v1",cases,plans,assertions,baseline_word_xors:baseline,best_per_fixture_word_xors:minsum,scope:"Synthetic exact symbolic support parity, fixed 128-bit words, duplicate and empty supports, 4/8/12-bit block subsets with optional bounded predecessor deltas; best includes direct baseline. Not a Flock matrix measurement."};
}
console.log(JSON.stringify(probe(),null,2));
