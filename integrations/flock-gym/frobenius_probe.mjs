function probe(){
const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
let seed=0xc0de014bn,count=0;
function rand(){seed=(seed*6364136223846793005n+1442695040888963407n)&M;return seed}
function mul(a,b){count++;let o=0n;while(b){if(b&1n)o^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return o}
function next(a,b,c,d,s){const z=a+(s&1)+c;if(b!==(z&1))throw Error("forced bit");return (z>>1)+2*(b===d?s>>1:d)}
function direct(eq,g,c,d){
const e=[mul(1n^c,1n^d),mul(c,1n^d),mul(1n^c,d),mul(c,d)];
return Array.from({length:4},(_,s)=>e.reduce((acc,w,cd)=>{
let v=0n;for(let a=0;a<2;a++){const b=(a+(s&1)+(cd&1))&1;v^=mul(eq[a+2*b],g[next(a,b,cd&1,cd>>1,s)])}
return acc^mul(w,v)
},0n))
}
function factor(eq,g,c,d){
const h=eq.map(x=>mul(x,c)),l=eq.map((x,i)=>x^h[i]);
const [u,v,w,x,y,z]=[l[0],l[3]^h[2],h[1],l[2],l[1]^h[0],h[3]];
const m0=g[0]^mul(d,g[0]^g[2]),m1=g[1]^mul(d,g[1]^g[3]);
return [mul(u,m0)^mul(v,g[0])^mul(w,m1),mul(x,g[0])^mul(y,m1)^mul(z,g[1]),mul(u,g[2])^mul(v,m0)^mul(w,g[3]),mul(x,m0)^mul(y,g[3])^mul(z,m1)]
}
let assertions=0,cases=0,old=0,newc=0;
function ck(v,m){if(!v)throw Error(m);assertions++}
function check(eq,g,c,d){count=0;let a=direct(eq,g,c,d);ck(count===52,"direct count");old+=count;count=0;let b=factor(eq,g,c,d);ck(count===18,"factor count");newc+=count;ck(a.every((v,i)=>v===b[i]),"transition parity");cases++}
for(let i=0;i<4;i++)for(let j=0;j<4;j++)for(let c of [0n,1n,rand()])for(let d of [0n,1n,rand()])check(Array.from({length:4},(_,k)=>BigInt(k===i)),Array.from({length:4},(_,k)=>BigInt(k===j)),c,d);
for(let i=0;i<128;i++)check(Array.from({length:4},rand),Array.from({length:4},rand),i%4===0?0n:i%4===1?1n:rand(),i%5===0?0n:i%5===1?1n:rand());
let eqchecks=0;
for(let i=0;i<128;i++){let x=i%4===0?0n:i%4===1?1n:rand(),y=i%5===0?0n:i%5===1?1n:rand();ck((mul(x,y)^mul(1n^x,1n^y))===(1n^x^y),"eq linear");eqchecks++}
return {schema:"pqgc01b-frobenius-boundary/v1",transition_cases:cases,eq_cases:eqchecks,assertions,baseline_transition_products:old,factored_transition_products:newc,per_layer_baseline:52,per_layer_factored:18,scope:"Exact GF128 parity of pinned four-state transition recurrence and characteristic-two equality factors; native same-proof comparison required."}
}
console.log(JSON.stringify(probe(),null,2));
