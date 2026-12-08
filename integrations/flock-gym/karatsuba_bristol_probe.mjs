import {writeFileSync} from "node:fs";
function baseline() {
  const gates=[];let zero=-1;
  function gate(op,a,b){const o=256+gates.length;gates.push([a,b,o,op]);return o;}
  function z(){if(zero<0)zero=gate("XOR",0,0);return zero;}
  function xor(a,b){if(a===-1)return b;if(b===-1)return a;if(a===b)return -1;return gate("XOR",a,b);}
  function clmul(a,b){
    if(a.length===1)return [gate("AND",a[0],b[0])];
    const n=a.length,h=n/2;
    const lo=clmul(a.slice(0,h),b.slice(0,h)),hi=clmul(a.slice(h),b.slice(h));
    const mid=clmul(a.slice(0,h).map((x,i)=>xor(x,a[h+i])),b.slice(0,h).map((x,i)=>xor(x,b[h+i])));
    const out=Array(2*n-1).fill(-1);
    for(let j=0;j<lo.length;j++){
      out[j]=xor(out[j],lo[j]);out[j+h]=xor(out[j+h],xor(xor(mid[j],lo[j]),hi[j]));out[j+2*h]=xor(out[j+2*h],hi[j]);
    }
    return out;
  }
  const a=Array.from({length:128},(_,i)=>i),b=a.map(i=>i+128),r=clmul(a,b);
  for(let i=254;i>=128;i--){const w=r[i];for(const j of [0,1,2,7])r[i-128+j]=xor(r[i-128+j],w);}
  const zw=z();for(let i=0;i<128;i++)gate("XOR",r[i]===-1?zw:r[i],zw);
  const bristol=`${gates.length} ${256+gates.length}\n2 128 128\n1 128\n\n`+gates.map(([a,b,w,op])=>`2 1 ${a} ${b} ${w} ${op}`).join("\n")+"\n";
  const lines=bristol.trim().split(/\n/),[ng,nw]=lines[0].split(" ").map(Number);
  const parsed=lines.slice(4).map((s,i)=>{const p=s.split(" ");const [a,b,w]=p.slice(2,5).map(Number);if(p.length!==6||p[0]!=="2"||p[1]!=="1"||w!==256+i||a<0||a>=w||b<0||b>=w||!["AND","XOR"].includes(p[5]))throw Error("bad gate");return [a,b,w,p[5]==="AND"?1:0]});
  if(parsed.length!==ng||nw!==256+ng)throw Error("header");
  const and=parsed.reduce((s,t)=>s+t[3],0);if(and!==2187)throw Error("AND count");
  const P=(1n<<128n)|0x87n,mask=(1n<<128n)-1n;
  function mul(x,y){let r=0n;while(y){if(y&1n)r^=x;y>>=1n;x<<=1n;if(x>>128n)x^=P;}return r;}
  function ev(x,y){const w=new Uint8Array(nw);for(let i=0;i<128;i++){w[i]=Number((x>>BigInt(i))&1n);w[i+128]=Number((y>>BigInt(i))&1n);}for(const [a,b,c,t] of parsed)w[c]=t?w[a]&w[b]:w[a]^w[b];let v=0n;for(let i=0;i<128;i++)if(w[nw-128+i])v|=1n<<BigInt(i);return v;}
  let seed=0xc0de005b2026n;function rand(){seed=(seed*6364136223846793005n+1442695040888963407n)&mask;return seed;}
  let checks=0;function ck(x,y){if(ev(x,y)!==mul(x,y))throw Error("baseline parity");checks++;}
  for(let i=0;i<128;i++){ck(rand(),rand());ck(1n<<BigInt(i),1n<<BigInt(i));ck(1n<<BigInt(i),1n<<BigInt((i*29+11)%128));}
  for(const x of [0n,1n,mask,1n<<127n])for(const y of [0n,1n,mask,1n<<127n])ck(x,y);
  return {bristol,receipt:{schema:"pqgc01b-gf128-karatsuba-bristol/v1",gates:ng,wires:nw,and_gates:and,xor_gates:ng-and,parsed_evaluation_cases:checks,scope:"Unoptimized recursive carryless Karatsuba reference circuit; same GHASH field and input/output order as staged subfield circuit."}};
}
const r=baseline();if(process.argv[2])writeFileSync(process.argv[2],r.bristol);console.log(JSON.stringify(r.receipt,null,2));
