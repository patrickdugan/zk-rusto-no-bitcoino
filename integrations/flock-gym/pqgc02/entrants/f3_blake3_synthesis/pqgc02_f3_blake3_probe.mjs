// F3 Screen: Exact BLAKE3 gate synthesis comparison against hash_shape_probe.mjs across all 13 shapes + full V48 histogram!
import {hashShapeLibrary} from "../../hash_shape_probe.mjs";

function compileF3(s, opts = {}) {
  const IV=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const PERM=[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];
  const LANES=[[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],[0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]];
  const n=(s.iv?0:256)+8*s.live, base=n+2, g=[];
  // Track complement pairs and affine forms to detect x & (x^1) == 0, x & x == x, and CSE!
  const invOf = new Map([[0, 1], [1, 0]]);
  const xorMemo = new Map();
  const andMemo = new Map();
  const gate=(a,b,t)=>{const id=base+g.length;g.push([a,b,id,t]);return id};
  const xor=(a,b)=>{
    if(a===0)return b; if(b===0)return a; if(a===b)return 0;
    if(a<2&&b<2)return a^b;
    if(opts.cse){
      if(a>b)[a,b]=[b,a];
      if(a===1 && invOf.has(b))return invOf.get(b);
      if(invOf.has(a) && invOf.get(a)===b)return 1;
      const k = a * 1048576 + b;
      const hit = xorMemo.get(k);
      if(hit !== undefined) return hit;
      const id = gate(a,b,"XOR");
      xorMemo.set(k, id);
      if(a===1){ invOf.set(b, id); invOf.set(id, b); }
      return id;
    }
    return gate(a,b,"XOR");
  };
  const and=(a,b)=>{
    if(a===0||b===0)return 0; if(a===1)return b; if(b===1||a===b)return a;
    if(opts.cse){
      if(a>b)[a,b]=[b,a];
      if(invOf.get(a)===b)return 0; // x & (x^1) == 0 !!
      const k = a * 1048576 + b;
      const hit = andMemo.get(k);
      if(hit !== undefined) return hit;
      const id = gate(a,b,"AND");
      andMemo.set(k, id);
      return id;
    }
    return gate(a,b,"AND");
  };
  const wx=(a,b)=>a.map((v,i)=>xor(v,b[i]));
  const rot=(a,k)=>a.map((_,i)=>a[(i+k)%32]);
  const constant=v=>Array.from({length:32},(_,i)=>(v>>>i)&1);
  const word=b=>Array.from({length:32},(_,i)=>2+b+i);
  const cword=w=>w.every(x=>x<2)?w.reduce((a,b,i)=>(a|(b<<i))>>>0,0):null;

  function add(a,b){
    const ac=cword(a), bc=cword(b);
    if(ac!==null && bc!==null) return constant((ac+bc)>>>0);
    if(ac===0) return b;
    if(bc===0) return a;
    let c=0, out=[];
    for(let i=0;i<32;i++){
      const x=a[i], y=b[i];
      out.push(xor(xor(x,y),c));
      if(i<31){
        if(c===0) c = and(x, y); // Exact! When c=0, maj(x,y,0)=x&y, avoiding (x^1)&x!
        else if(c===1) c = xor(xor(x,y), and(x,y)); // maj(x,y,1) = x|y
        else if(x<2){ c = x===0 ? and(y,c) : xor(xor(y,c), and(y,c)); }
        else if(y<2){ c = y===0 ? and(x,c) : xor(xor(x,c), and(x,c)); }
        else c = xor(x, and(xor(x,y), xor(x,c)));
      }
    }
    return out;
  }

  function fused(a,b,c){
    const x=[a,b,c], cs=x.map(cword), known=cs.map((v,i)=>v===null?-1:i).filter(i=>i>=0);
    if(known.length>=2){const [i,j]=known,k=3-i-j;return add(x[k],constant((cs[i]+cs[j])>>>0));}
    if(known.length===1){const i=known[0],other=[0,1,2].filter(j=>j!==i);[a,b,c]=[x[other[0]],x[other[1]],x[i]];if(cs[i]===0)return add(a,b);}
    const p=wx(wx(a,b),c), bw=[0];
    for(let i=0;i<31;i++){
      const ai=a[i], bi=b[i], ci=c[i];
      if(ci===0) bw.push(and(ai,bi));
      else if(ci===1) bw.push(xor(xor(ai,bi), and(ai,bi)));
      else if(ai===0) bw.push(and(bi,ci));
      else if(ai===1) bw.push(xor(xor(bi,ci), and(bi,ci)));
      else if(bi===0) bw.push(and(ai,ci));
      else if(bi===1) bw.push(xor(xor(ai,ci), and(ai,ci)));
      else bw.push(xor(ci, and(xor(ai,ci), xor(bi,ci))));
    }
    return add(p, bw);
  }

  const cv=s.iv?IV.map(constant):Array.from({length:8},(_,i)=>word(32*i));
  const off=s.iv?0:256;
  let m=Array.from({length:16},(_,i)=>Array.from({length:32},(_,j)=>32*i+j<s.live*8?2+off+32*i+j:0));
  const counter=BigInt("0x"+s.counter);
  const v=[...cv,...IV.slice(0,4).map(constant),constant(Number(counter&0xffffffffn)),constant(Number(counter>>32n)),constant(s.len),constant(s.flags)];
  for(let r=0;r<7;r++){
    for(let j=0;j<8;j++){
      const [a,b,c,d]=LANES[j];
      v[a]=fused(v[a],v[b],m[2*j]);
      v[d]=rot(wx(v[d],v[a]),16);
      v[c]=add(v[c],v[d]);
      v[b]=rot(wx(v[b],v[c]),12);
      v[a]=fused(v[a],v[b],m[2*j+1]);
      v[d]=rot(wx(v[d],v[a]),8);
      v[c]=add(v[c],v[d]);
      v[b]=rot(wx(v[b],v[c]),7);
    }
    m=PERM.map(i=>m[i]);
  }
  const out=Array.from({length:8},(_,i)=>wx(v[i],v[i+8])).flat();
  if(s.out==="full")out.push(...Array.from({length:8},(_,i)=>wx(v[i+8],cv[i])).flat());
  const live=new Uint8Array(base+g.length);for(const x of out)live[x]=1;
  for(let i=g.length-1;i>=0;i--)if(live[g[i][2]]){live[g[i][0]]=1;live[g[i][1]]=1;}
  const remap=Array(base+g.length).fill(-1);for(let i=0;i<base;i++)remap[i]=i;
  const gates=[];let ands=0;
  for(const [a,b,w,t] of g)if(live[w]){remap[w]=base+gates.length;gates.push([remap[a],remap[b],remap[w],t]);ands+=Number(t==="AND");}
  const outputs=out.map(x=>remap[x]);
  const text=`PQGCSH1 ${n} ${outputs.length} ${gates.length} ${ands}\n`+gates.map(r=>r.join(" ")).join("\n")+(gates.length?"\n":"")+outputs.join(" ")+"\n";
  return {text,inputs:n,outputs:outputs.length,gates:gates.length,ands,xors:gates.length-ands};
}

const lib = hashShapeLibrary();
const specs=[
  ["parent",{"iv":true,"live":64,"len":64,"flags":4,"counter":"0000000000000000","out":"low"}],
  ["leaf64",{"iv":true,"live":64,"len":64,"flags":3,"counter":"0000000000000000","out":"low"}],
  ["leaf32",{"iv":true,"live":32,"len":32,"flags":3,"counter":"0000000000000000","out":"low"}],
  ["chunk-start",{"iv":true,"live":64,"len":64,"flags":1,"counter":"0000000000000000","out":"low"}],
  ["chunk-middle",{"iv":false,"live":64,"len":64,"flags":0,"counter":"0000000000000000","out":"low"}],
  ["chunk-end",{"iv":false,"live":64,"len":64,"flags":2,"counter":"0000000000000000","out":"low"}],
  ["chunk-end-32",{"iv":false,"live":32,"len":32,"flags":2,"counter":"0000000000000000","out":"low"}],
  ["absorb",{"iv":false,"live":64,"len":64,"flags":64,"counter":"0000000000000000","out":"full"}],
  ["squeeze0",{"iv":false,"live":0,"len":0,"flags":128,"counter":"0000000000000000","out":"full"}],
  ["squeeze16",{"iv":false,"live":16,"len":16,"flags":128,"counter":"0000000000000000","out":"full"}],
  ["squeeze32",{"iv":false,"live":32,"len":32,"flags":128,"counter":"0000000000000000","out":"full"}],
  ["squeeze48",{"iv":false,"live":48,"len":48,"flags":128,"counter":"0000000000000000","out":"full"}],
  ["fused-empty",{"iv":false,"live":8,"len":64,"flags":128,"counter":"f10c501000000010","out":"full"}],
];
console.log("Shape           | Old ANDs | F3 ANDs | Delta ANDs | Old XORs | F3 XORs | Parity");
console.log("----------------|----------|---------|------------|----------|---------|-------");
for (const [name, s] of specs) {
  const old = lib.compile(s);
  const f3 = compileF3(s, {cse: true});
  const ok = lib.check(s, f3, 16);
  console.log(`${name.padEnd(15)} | ${String(old.ands).padStart(8)} | ${String(f3.ands).padStart(7)} | ${String(f3.ands - old.ands).padStart(10)} | ${String(old.xors).padStart(8)} | ${String(f3.xors).padStart(7)} | ${ok} checks`);
}
