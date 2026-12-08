import {readFileSync,writeFileSync} from "node:fs";
function reciprocal675(mulNet){
 const lines=mulNet.trimEnd().split("\n"),[n,w]=lines[0].split(" ").map(Number);
 if(lines[1]!=="2 128 128"||lines[2]!=="1 128"||lines[3]!==""||w!==n+256||lines.length!==n+4)throw Error("input netlist");
 const rows=lines.slice(4).map((s,i)=>{const a=s.split(" "),[x,y,z]=a.slice(2,5).map(Number);if(a.length!==6||a[0]!=="2"||a[1]!=="1"||!["AND","XOR"].includes(a[5])||z!==256+i||x<0||y<0||x>=z||y>=z)throw Error("topology");return [x,y,z,a[5]];});
 const gate=(a,b,op)=>{const i=rows.length+256;rows.push([a,b,i,op]);return i;};
 const or=(a,b)=>gate(gate(a,b,"XOR"),gate(a,b,"AND"),"XOR");
 function fold(v){while(v.length>1){const next=[];for(let i=0;i<v.length;i+=2)next.push(i+1<v.length?or(v[i],v[i+1]):v[i]);v=next;}return v[0];}
 const nzHigher=fold(Array.from({length:127},(_,i)=>w-127+i));
 const p0=w-128;
 const eqOne=gate(p0,gate(p0,nzHigher,"AND"),"XOR");
 const strictGates=rows.length;
 const nzOperands=fold(Array.from({length:256},(_,i)=>i));
 const reject=gate(nzOperands,eqOne,"XOR");
 // Return both predicates with explicit output copies, using an XOR-zero wire.
 const z=gate(0,0,"XOR");gate(eqOne,z,"XOR");gate(reject,z,"XOR");
 const wireCount=256+rows.length;
 const net=`${rows.length} ${wireCount}\n2 128 128\n1 2\n\n`+rows.map(([a,b,c,op])=>`2 1 ${a} ${b} ${c} ${op}`).join("\n")+"\n";
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 function mul(a,b){let v=0n;while(b){if(b&1n)v^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return v}
 function inv(a){let p=a,r=1n,e=(1n<<128n)-2n;while(e){if(e&1n)r=mul(r,p);p=mul(p,p);e>>=1n;}return r}
 // Parse the exported circuit independently and test both output semantics.
 const out=net.trimEnd().split("\n"),[ng,nw]=out[0].split(" ").map(Number);if(out[1]!=="2 128 128"||out[2]!=="1 2"||out[3]!==""||nw!==ng+256||out.length!==ng+4)throw Error("output header");
 const gates=out.slice(4).map((l,i)=>{const f=l.split(" "),[x,y,z]=f.slice(2,5).map(Number);if(f.length!==6||f[0]!=="2"||f[1]!=="1"||!["AND","XOR"].includes(f[5])||![x,y,z].every(Number.isInteger)||x<0||y<0||x>=z||y>=z||z!==i+256)throw Error("output parse");return [x,y,z,f[5]==="AND"?1:0]});
 let checks=0,strictAccept=0,totalAccept=0;
 function check(a,b){
  const v=new Uint8Array(nw);for(let i=0;i<128;i++){v[i]=Number(a>>BigInt(i)&1n);v[i+128]=Number(b>>BigInt(i)&1n);}
  for(const [x,y,z,t] of gates)v[z]=t?v[x]&v[y]:v[x]^v[y];
  const strict=mul(a,b)===1n,total=strict||(a===0n&&b===0n);
  if(v[nw-2]!==Number(strict)||v[nw-1]!==Number(!total))throw Error("reciprocal predicate");
  strictAccept+=Number(strict);totalAccept+=Number(total);checks++;
 }
 for(const a of [0n,1n,M,1n<<127n])for(const b of [0n,1n,M,1n<<127n])check(a,b);
 for(let i=0;i<128;i++){const a=1n<<BigInt(i),b=inv(a);check(a,b);check(a,b^1n);}
 let st=0xc0de020dn;const rand=()=>{st=(st*6364136223846793005n+1442695040888963407n)&M;return st};
 for(let i=0;i<32;i++){let a=rand(),b=inv(a);check(a,b);check(a,b^2n);check(0n,a);check(a,0n);}
 const ands=gates.reduce((s,r)=>s+r[3],0);
 if(ands!==1057)throw Error("AND budget");
 return {net,receipt:{schema:"pqgc01b-reciprocal675/v1",input_bits:256,outputs:["strict_accept","totalized_reject"],base_multiplication_ands:675,strict_predicate_ands:802,totalized_predicate_ands:1057,total_gates:ng,xor_gates:ng-ands,strict_prefix_gates:strictGates,parsed_cases:checks,strict_accepts:strictAccept,totalized_accepts:totalAccept,scope:"Exact relation y=x^-1 for nonzero x; totalized relation agrees with native inv(0)=0. Check bits must be bound to acceptance in a full verifier."}};
}
if(process.argv.length!==4)throw Error("usage: input multiplier.bristol output reciprocal.bristol");
const r=reciprocal675(readFileSync(process.argv[2],"utf8"));writeFileSync(process.argv[3],r.net);console.log(JSON.stringify(r.receipt,null,2));
