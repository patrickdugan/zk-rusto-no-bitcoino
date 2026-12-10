//! Fixture-only parity with the pinned original Flock induced residual routine.
use flock_core::{field::{F128,F256},pcs::ligerito::pqgc_v32_residual};
use sha2::{Sha256,Digest};
fn f(v:u128)->F128{F128::new(v as u64,(v>>64)as u64)}
fn bits(v:u128)->impl Iterator<Item=bool>{(0..128).map(move|i|v>>i&1!=0)}
fn digest(v:&[bool])->String{
    let mut b=vec![0u8;v.len().div_ceil(8)];
    for (i,&x) in v.iter().enumerate(){b[i/8]|=u8::from(x)<<(i%8);}
    Sha256::digest(b).iter().map(|b|format!("{b:02x}")).collect()
}
fn main(){
    for (level,d,fixed,depths,ni) in [(0usize,11usize,6usize,&[6usize,5,4,2,1,0][..],3123usize),(1,10,3,&[5,4,3,2][..],1880),(2,9,0,&[5,3,0][..],953)]{
        let slots:Vec<_>=depths.iter().flat_map(|&c|(0..1usize<<c).map(move|j|(d-c,j))).collect();
        let a=slots.len().next_power_of_two().trailing_zeros()as usize;
        let mut state=0xc0de032bu128;
        let mut rand=||{state=state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);state};
        for lane in 0..16usize{
            let alpha:Vec<_>=(0..a).map(|k|match lane{0=>0,1=>1,2=>(k&1)as u128,3=>u128::MAX,_=>rand()}).collect();
            let ps:Vec<_>=(0..fixed).map(|_|match lane{0=>[0,0],1=>[1,0],2=>[0,1],3=>[u128::MAX,u128::MAX],_=>[rand(),rand()]}).collect();
            let qs:Vec<_>=slots.iter().enumerate().map(|(j,(lo,_))|match lane{0=>0,1=>(1usize<<lo)-1,_=>(lane*37+j*73+lane*j*17)%(1usize<<lo)}).collect();
            let queries:Vec<_>=qs.iter().zip(&slots).map(|(&v,&(lo,j))|(j<<lo)|v).collect();
            let mut input=Vec::new();for &v in &alpha{input.extend(bits(v));}
            for p in &ps{input.extend(bits(p[0]));input.extend(bits(p[1]));}
            for (&v,&(lo,_)) in qs.iter().zip(&slots){input.extend((0..lo).map(|b|v>>b&1!=0));}
            assert_eq!(input.len(),ni);
            let alpha:Vec<_>=alpha.into_iter().map(f).collect();
            let ps:Vec<_>=ps.into_iter().map(|p|F256::new(f(p[0]),f(p[1]))).collect();
            let out=pqgc_v32_residual(&queries,&alpha,&ps);
            assert_eq!(out.len(),8);
            if fixed==0{assert!(out.iter().all(|x|x.c1==F128::ZERO));}
            let mut output=Vec::new();
            for x in out{for y in [x.c0,x.c1]{output.extend(bits(u128::from(y.lo)|(u128::from(y.hi)<<64)));}}
            assert_eq!(output.len(),2048);
            println!("PQGC_RESIDUAL_NATIVE slim-residual-l{level} {lane} {} {}",digest(&input),digest(&output));
        }
    }
    println!("PQGC_RESIDUAL_NATIVE_DONE 48");
}
