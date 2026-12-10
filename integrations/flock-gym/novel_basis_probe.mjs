function probe(){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 let count=0;
 function mul(a,b){count++;let r=0n;while(b){if(b&1n)r^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return r;}
 function inv(a){if(a===0n)return 0n;let r=1n;for(let j=127;j>=0;j--){r=mul(r,r);if(j!==0)r=mul(r,a);}return r;}
 const next=(x,d)=>mul(x,x)^mul(x,d);
 function roots(n){let out=[1n];let layer=Array.from({length:n},(_,i)=>1n<<BigInt(i+1));for(let i=0;i<n;i++){const v=layer.map(x=>next(x,out[i]));out.push(v[0]);layer=v.slice(1);}return out;}
 const maxD=15,bits=64,den=roots(maxD),reciprocals=den.map(inv);
 let ckCount=0;function ck(ok,msg){if(!ok)throw Error(msg);ckCount++;}
 for(let k=0;k<=maxD;k++)ck(mul(den[k],reciprocals[k])===1n,"nonzero denominator");
 function reference(q,n){let w=[];let x=q;for(let k=0;k<n;k++){w.push(mul(x,reciprocals[k]));x=next(x,den[k]);}return w;}
 const cols=Array.from({length:bits},(_,i)=>reference(1n<<BigInt(i),maxD));
 function linear(q,n){const w=Array(n).fill(0n);for(let i=0;i<bits;i++)if((q>>BigInt(i))&1n)for(let k=0;k<n;k++)w[k]^=cols[i][k];return w;}
 let state=0xc0de009bn;
 function rand(){state=(state*6364136223846793005n+1442695040888963407n)&((1n<<64n)-1n);return state;}
 let cases=0;for(let n=0;n<=maxD;n++){
   for(const q of [0n,1n,(1n<<64n)-1n,1n<<63n,...Array.from({length:64},(_,i)=>1n<<BigInt(i)),...Array.from({length:16},rand)]){
     const a=reference(q,n),b=linear(q,n);ck(a.every((v,i)=>v===b[i]),"map");cases++;
   }
   for(let t=0;t<4;t++){const a=rand(),b=rand();const x=linear(a,n),y=linear(b,n),z=linear(a^b,n);ck(z.every((v,i)=>v===(x[i]^y[i])),"linear");}
 }
 const rows=[];
 for(let k=0;k<maxD;k++)for(let b=0;b<128;b++){let r=0n;for(let j=0;j<bits;j++)if((cols[j][k]>>BigInt(b))&1n)r|=1n<<BigInt(j);rows.push(r);}
 const pop=x=>{let n=0;while(x){x&=x-1n;n++;}return n};
 const stats=[3,6,9,15].map(n=>({log_cols:n,input_bits:64,output_bits:128*n,xor_gates_without_cse:rows.slice(0,128*n).reduce((s,r)=>s+Math.max(0,pop(r)-1),0),nonfree_gates:0,all_query_bits_retained:true}));
 return {schema:"pqgc01b-novel-basis-linear-map/v1",cases,assertions:ckCount,field:"GHASH polynomial basis",max_log_cols:maxD,query_bits:bits,stats,scope:"Independent standard-basis normalized subspace recurrence; fixed linear map on all 64 query bits, exact GF2-linearity and parity, no transcript or proof changes."};
}
console.log(JSON.stringify(probe(),null,2));
