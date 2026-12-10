import {pathToFileURL} from 'node:url';

// Totalized field inverses with no supplied reciprocal witnesses. Values and
// flags are opaque: each callback may operate on BigInts or Boolean wire lists.
// toggleLow(x,z) adds z times the field identity to x. isZero(x) returns a bit.
export function batchInverse42(xs,ops){
 if(!Array.isArray(xs)||xs.length===0)throw Error('nonempty inverse batch required');
 for(const name of ['mul','inverse','isZero','toggleLow'])if(typeof ops?.[name]!=='function')throw Error('missing batch operation '+name);
 const zeroFlags=xs.map(x=>ops.isZero(x));
 const safe=xs.map((x,i)=>ops.toggleLow(x,zeroFlags[i]));
 const prefix=[safe[0]];
 for(let i=1;i<safe.length;i++)prefix.push(ops.mul(prefix[i-1],safe[i]));
 let running=ops.inverse(prefix.at(-1));
 const values=Array(xs.length);
 for(let i=xs.length-1;i>0;i--){
  values[i]=ops.mul(running,prefix[i-1]);
  running=ops.mul(running,safe[i]);
 }
 values[0]=running;
 for(let i=0;i<values.length;i++)values[i]=ops.toggleLow(values[i],zeroFlags[i]);
 return {values,zeroFlags};
}

export function probeBatchInverse42(){
 const P=(1n<<128n)|0x87n,M=(1n<<128n)-1n;
 let assertions=0,cases=0,outputs=0,maskedCases=0,boxedCases=0;
 const ck=(ok,message)=>{if(!ok)throw Error(message);assertions++;};
 // Independent schoolbook field arithmetic in the pinned GHASH basis.
 function mul(a,b){let value=0n;while(b){if(b&1n)value^=a;b>>=1n;a<<=1n;if(a>>128n)a^=P;}return value;}
 // Native F128::inv: product of x^(2^i), i=1..127, including x=0.
 function nativeInverse(x){let value=1n,current=mul(x,x);for(let i=1;i<128;i++){value=mul(value,current);current=mul(current,current);}return value;}
 // Existing V21 addition chain, used only as the callback under test.
 const chain=[[1,1],[2,1],[3,3],[6,1],[7,7],[14,14],[28,28],[56,7],[63,63],[126,1]];
 function circuitInverse(x){
  const powers=new Map([[1,x]]);
  for(const [i,j] of chain){let value=powers.get(i);for(let k=0;k<j;k++)value=mul(value,value);powers.set(i+j,mul(value,powers.get(j)));}
  const value=powers.get(127);return mul(value,value);
 }
 const expectedCache=new Map();
 function expected(x){if(!expectedCache.has(x))expectedCache.set(x,nativeInverse(x));return expectedCache.get(x);}
 function check(xs,boxed=false){
  const counts={products:0,inverses:0,zero_flags:0,low_bit_toggles:0};
  const wrap=x=>boxed?{field:x}:x,unwrap=x=>boxed?x.field:x;
  const inputs=xs.map(wrap);
  const ops={
   mul(a,b){counts.products++;return wrap(mul(unwrap(a),unwrap(b)));},
   inverse(a){counts.inverses++;return wrap(circuitInverse(unwrap(a)));},
   isZero(a){counts.zero_flags++;const bit=unwrap(a)===0n?1n:0n;return boxed?{bit}:bit;},
   toggleLow(a,z){counts.low_bit_toggles++;return wrap(unwrap(a)^(boxed?z.bit:z));},
  };
  const result=batchInverse42(inputs,ops);
  ck(counts.products===3*(xs.length-1),'batch product count');
  ck(counts.inverses===1,'one inverse');
  ck(counts.zero_flags===xs.length&&counts.low_bit_toggles===2*xs.length,'zero/toggle counts');
  for(let i=0;i<xs.length;i++){
   const got=unwrap(result.values[i]),flag=boxed?result.zeroFlags[i].bit:result.zeroFlags[i];
   ck(got===expected(xs[i]),'native totalized inverse parity');
   ck(flag===(xs[i]===0n?1n:0n),'exact zero flag');
   ck(mul(xs[i],got)===(xs[i]===0n?0n:1n),'inverse multiplication identity');
   ck(unwrap(inputs[i])===xs[i],'original input unchanged');outputs++;
  }
  cases++;if(boxed)boxedCases++;
 }
 let state=0xc0de042ba7c4n;
 const random=()=>{state=(state*6364136223846793005n+1442695040888963407n)&M;return state;};
 const nonzero=Array.from({length:9},()=>random()||1n);
 // Every zero-position pattern at the registered batch size. This includes
 // all-zero, every single-zero position, both ends and mixed zero sets.
 for(let mask=0;mask<512;mask++){check(nonzero.map((x,i)=>mask>>i&1?0n:x));maskedCases++;}
 for(const x of [0n,1n,M,1n<<127n])check(Array(9).fill(x));
 for(let i=0;i<32;i++)check(Array.from({length:9},random));
 for(let i=0;i<9;i++)check(nonzero.map((x,j)=>i===j?0n:x),true);
 check(Array(9).fill(0n),true);
 for(const n of [1,2,3,16,17]){check(Array(n).fill(0n));check(Array.from({length:n},(_,i)=>i%3===0?0n:random()));}
 let emptyRejected=false;try{batchInverse42([],{});}catch{emptyRejected=true;}ck(emptyRejected,'empty batch rejected');
 return {schema:'pqgc01b-batch-inverse/v42',field:'GF(2^128), modulus x^128+x^7+x^2+x+1, LSB first',registered_inputs:9,registered_products:24,registered_inverse_calls:1,registered_zero_flags:9,registered_low_bit_toggles:18,base_multiplication_ands:675,deterministic_inverse_ands:6750,zero_flag_ands_each:127,low_bit_toggle_ands:0,total_ands:24093,cases,outputs,exhaustive_zero_position_patterns:maskedCases,opaque_value_and_flag_cases:boxedCases,native_inv_zero:0,zero_semantics_preserved:true,original_inputs_unchanged:true,additional_witness_bits:0,assertions,scope:'Exact zero-safe batch algebra and callback counts; the physical V42 construction separately validates serialized gates and primitive composition.'};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)console.log(JSON.stringify(probeBatchInverse42(),null,2));
