import {writeFileSync} from "node:fs";
function probe(emit){
 const IV=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],PERM=[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8],LANES=[[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15],[0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]];
 function compile(n){
  const input=256+640*n,base=input+2,gates=[],depth=Array(base).fill(0);
  const gate=(a,b,t)=>{const id=base+gates.length;gates.push([a,b,id,t]);depth.push(1+Math.max(depth[a],depth[b]));return id;};
  const xor=(a,b)=>a===0?b:b===0?a:a===b?0:a<2&&b<2?(a^b):gate(a,b,"XOR");
  const and=(a,b)=>a===0||b===0?0:a===1?b:b===1||a===b?a:gate(a,b,"AND");
  const wx=(a,b)=>a.map((v,i)=>xor(v,b[i])),rot=(a,k)=>a.map((_,i)=>a[(i+k)%32]),constant=v=>Array.from({length:32},(_,i)=>(v>>>i)&1),word=b=>Array.from({length:32},(_,i)=>2+b+i);
  function add(a,b){let c=0,out=[];for(let i=0;i<32;i++){const x=a[i],y=b[i];out.push(xor(xor(x,y),c));if(i<31)c=xor(x,and(xor(x,y),xor(x,c)));}return out;}
  function fused(a,b,c){const p=wx(wx(a,b),c),bw=[0];for(let i=0;i<31;i++)bw.push(xor(c[i],and(xor(a[i],c[i]),xor(b[i],c[i]))));return add(p,bw);}
  let cv=Array.from({length:8},(_,i)=>word(32*i)),out=[];
  for(let h=0;h<n;h++){
   const before=gates.reduce((s,x)=>s+(x[3]==="AND"),0),start=256+h*640,old=cv.slice();
   let m=Array.from({length:16},(_,i)=>word(start+i*32));
   let v=[...cv,...IV.slice(0,4).map(constant),...Array.from({length:4},(_,i)=>word(start+512+i*32))];
   for(let r=0;r<7;r++){
    for(let j=0;j<8;j++){const [a,b,c,d]=LANES[j];v[a]=fused(v[a],v[b],m[2*j]);v[d]=rot(wx(v[d],v[a]),16);v[c]=add(v[c],v[d]);v[b]=rot(wx(v[b],v[c]),12);v[a]=fused(v[a],v[b],m[2*j+1]);v[d]=rot(wx(v[d],v[a]),8);v[c]=add(v[c],v[d]);v[b]=rot(wx(v[b],v[c]),7);}
    m=PERM.map(i=>m[i]);
   }
   cv=Array.from({length:8},(_,i)=>wx(v[i],v[i+8]));const hi=Array.from({length:8},(_,i)=>wx(v[i+8],old[i]));
   out.push(...cv.flat(),...hi.flat());
   if(gates.reduce((s,x)=>s+(x[3]==="AND"),0)-before!==10298)throw Error("AND count per compression");
  }
  const text=`PQGCB3V1 ${n} ${input} ${out.length} ${gates.length}\n`+gates.map(([a,b,o,t])=>`${a} ${b} ${o} ${t}`).join("\n")+"\n"+out.join(" ")+"\n";
  return {text,input,outputs:out.length,and_gates:10298*n,xor_gates:gates.length-10298*n,total_gates:gates.length,wires:base+gates.length,depth:Math.max(...out.map(w=>depth[w]))};
 }
 function parse(text){
  const lines=text.trimEnd().split("\n"),[magic,n,ni,no,ng]=lines[0].split(" ");const rows=Number(n),input=Number(ni),output=Number(no),gates=Number(ng);
  if(magic!=="PQGCB3V1"||![1,4].includes(rows)||input!==256+640*rows||output!==512*rows||lines.length!==gates+2)throw Error("header");
  const base=input+2,ops=lines.slice(1,-1).map((s,i)=>{const [a,b,o,t]=s.split(" "),x=+a,y=+b,z=+o;if(x<0||y<0||x>=z||y>=z||z!==base+i||!["AND","XOR"].includes(t))throw Error("gate");return [x,y,z,t==="AND"];});
  const ids=lines.at(-1).split(" ").map(Number);if(ids.length!==output||ids.some(x=>x<0||x>=base+gates))throw Error("output");
  return {input,output,base,ops,ids};
 }
 const rotate=(x,n)=>((x>>>n)|(x<<(32-n)))>>>0;
 function reference(words,n){
  let cv=words.slice(0,8),out=[];
  for(let h=0;h<n;h++){
   const p=8+20*h,old=cv.slice();let m=words.slice(p,p+16),v=[...cv,...IV.slice(0,4),...words.slice(p+16,p+20)];
   function g(a,b,c,d,x,y){v[a]=(v[a]+v[b]+x)>>>0;v[d]=rotate(v[d]^v[a],16);v[c]=(v[c]+v[d])>>>0;v[b]=rotate(v[b]^v[c],12);v[a]=(v[a]+v[b]+y)>>>0;v[d]=rotate(v[d]^v[a],8);v[c]=(v[c]+v[d])>>>0;v[b]=rotate(v[b]^v[c],7);}
   for(let r=0;r<7;r++){LANES.forEach((ix,j)=>g(...ix,m[2*j],m[2*j+1]));m=PERM.map(i=>m[i]);}
   cv=Array.from({length:8},(_,i)=>(v[i]^v[i+8])>>>0);out.push(...cv,...Array.from({length:8},(_,i)=>(v[i+8]^old[i])>>>0));
  }return out;
 }
 function evalNet(p,words){const w=new Uint8Array(p.base+p.ops.length);w[1]=1;for(let i=0;i<words.length;i++)for(let j=0;j<32;j++)w[2+32*i+j]=(words[i]>>>j)&1;for(const [a,b,c,t] of p.ops)w[c]=t?w[a]&w[b]:w[a]^w[b];const out=[];for(let i=0;i<p.ids.length;i+=32){let x=0;for(let j=0;j<32;j++)x|=w[p.ids[i+j]]<<j;out.push(x>>>0);}return out;}
 let st=0xc0de016b;function rnd(){st^=st<<13;st^=st>>>17;st^=st<<5;return st>>>0;}
 const rows=[];let checks=0;
 for(const n of [1,4]){
  const p=compile(n),parsed=parse(p.text);let cases=0;
  for(let t=0;t<32;t++){
   const w=Array.from({length:8+20*n},(_,i)=>t===0?0:t===1?0xffffffff:t===2?0xaaaaaaaa:t===3?0x55555555:rnd());const a=reference(w,n),b=evalNet(parsed,w);if(!a.every((x,i)=>x===b[i]))throw Error("BLAKE3 compression parity");checks+=a.length;cases++;
  }
  if(n===1)for(const [bytes,want] of [[[],"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"],[[97,98,99],"6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"]]){
   const w=[...IV,...Array(16).fill(0),0,0,bytes.length,11];bytes.forEach((x,i)=>w[8+(i>>2)]|=x<<((i&3)*8));
   const a=evalNet(parsed,w);const hex=a.slice(0,8).flatMap(x=>[x&255,(x>>>8)&255,(x>>>16)&255,x>>>24]).map(x=>x.toString(16).padStart(2,"0")).join("");if(hex!==want)throw Error("BLAKE3 KAT");checks++;cases++;
  }
  const {text,...stats}=p;rows.push({compressions:n,...stats,expected_ciphertext_bytes:16*p.and_gates,parsed_cases:cases});
  if(emit)emit(n,text);
 }
 return {schema:"pqgc01b-b3-chain-netlist/v1",assertions:checks,rows,scope:"Generic BLAKE3 compression with dynamic chaining value, message and four parameter words; chained CV with all compression outputs exposed. Static backend false/true constants. Actual garbling pending."};
}
const r=probe(process.argv[2]?(n,s)=>writeFileSync(process.argv[2]+"/blake3_"+n+".pqgcb3",s):null);console.log(JSON.stringify(r,null,2));
