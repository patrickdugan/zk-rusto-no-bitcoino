function probe() {
 const P=(1n<<128n)|0x87n, MASK=(1n<<128n)-1n;
 function mul(a,b){let out=0n;while(b){if(b&1n)out^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return out;}
 let seed=0xc0de004bn;
 function rand(){seed=(seed*6364136223846793005n+1442695040888963407n)&MASK;return seed;}
 let c=0;
 function counted(a,b){c++;return mul(a,b)}
 function table(w,coords,fast){let out=w.slice();for(const r of coords){let hi=[];for(let i=0;i<out.length;i++){let v=out[i];let h=counted(v,r);hi.push(h);out[i]=fast?v^h:counted(v,1n^r);}out.push(...hi);}return out;}
 let cases=0,assertions=0;
 function ck(ok){if(!ok)throw Error("butterfly");assertions++}
 for(let d=0;d<=8;d++)for(let t=0;t<4;t++){
  let coords=Array.from({length:d},(_,i)=>(i+t)%5===0?0n:(i+t)%5===1?1n:rand());
  for(const order of [coords,coords.slice().reverse()])for(const n of [1,4,64]){
   let w=Array.from({length:n},(_,i)=>i%3===0?0n:i%3===1?1n:rand());
   c=0;let a=table(w,order,false);ck(c===2*n*((1<<d)-1));
   c=0;let b=table(w,order,true);ck(c===n*((1<<d)-1));ck(a.every((v,i)=>v===b[i]));cases++;
  }
 }
 return {schema:"pqgc01b-butterfly/v1",cases,assertions,scope:"Exact GHASH F128 scalar and batched-seed tensor expansion in both index orders; gate count for field multiplication only."}
}
console.log(JSON.stringify(probe(),null,2));
