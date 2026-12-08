import { probe } from "./subfield_probe.mjs";
import { compileLinear } from "./subfield_xor_probe.mjs";
function stagedProbe(data,compileLinear){
 const {terms,evalMasks,byteTerms,lag,embed,mul}=data;
 const inRows=evalMasks.flat();
 const byteIn=byteTerms.map(t=>BigInt(t.m));
 const byteOut=Array.from({length:8},(_,i)=>byteTerms.reduce((m,t,j)=>m^((t.o>>i&1)?1n<<BigInt(j):0n),0n));
 const outRows=Array(128).fill(0n);
 for(let k=0;k<31;k++)for(let j=0;j<8;j++){const o=mul(lag[k],embed(1<<j));for(let i=0;i<128;i++)if((o>>BigInt(i))&1n)outRows[i]|=1n<<BigInt(8*k+j);}
 function choose(rows,n){const sweep=[];for(let w=2;w<=Math.min(12,n);w++)sweep.push(compileLinear(rows,n,w));return sweep.reduce((a,b)=>b.xor_gates<a.xor_gates||(b.xor_gates===a.xor_gates&&b.depth<a.depth)?b:a);}
 const a=choose(inRows,128),b=choose(byteIn,8),c=choose(byteOut,27),d=choose(outRows,248);
 // Check that composing the staged maps gives exactly the same bilinear terms.
 const composed=new Map();
 for(let k=0;k<31;k++)for(let j=0;j<27;j++){let m=0n;for(let i=0;i<8;i++)if((byteIn[j]>>BigInt(i))&1n)m^=inRows[8*k+i];let o=0n;for(let i=0;i<128;i++){let p=0;for(let h=0;h<8;h++)if(((byteOut[h]>>BigInt(j))&1n)&&((outRows[i]>>BigInt(k*8+h))&1n))p^=1;if(p)o|=1n<<BigInt(i);}composed.set(m,(composed.get(m)??0n)^o);}
 const canon=[...composed].filter(([m,o])=>m&&o);
 if(canon.length!==terms.length||terms.some(t=>composed.get(t.m)!==t.o))throw Error("staged bilinear mismatch");
 return {schema:"pqgc01b-subfield-staged/v1",nonfree_ands:31*27,eval_map:a,byte_input_map:b,byte_output_map:c,interpolation_map:d,total_xors:2*a.xor_gates+62*b.xor_gates+31*c.xor_gates+d.xor_gates,logic_depth_upper:a.depth+b.depth+1+c.depth+d.depth,composed_bilinear_terms_verified:canon.length,scope:"Staged linear maps independently checked by symbolic parity and composition compared to all certified bilinear terms; exact XOR/AND counts for this construction."};
}
console.log(JSON.stringify(stagedProbe(probe(true),compileLinear),null,2));
