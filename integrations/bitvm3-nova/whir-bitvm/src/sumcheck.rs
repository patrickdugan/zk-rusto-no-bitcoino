use garbled_snark_verifier::CircuitContext;
use m14_circuit::field::{P,powp};
use crate::quintic::{self as q,Q};
/// Spartan h(0),h(2),[h(3)]; h(1) = claim-h(0).
pub fn spartan<C:CircuitContext>(c:&mut C,claim:&Q,h:&[Q],x:&Q)->Q{
 assert!(h.len()==2||h.len()==3);
 let h1=q::sub(c,claim,&h[0]);let d1=q::sub(c,&h1,&h[0]);let h21=q::sub(c,&h[1],&h1);let d2=q::sub(c,&h21,&d1);
 let xm1=q::sub(c,x,&Q::scalar(1));let f2=q::mul(c,x,&xm1);
 let a=q::mul(c,&d1,x);let b=q::mul(c,&d2,&f2);let b=q::scale(c,&b,(P+1)/2);
 let v=q::add(c,&h[0],&a);let mut v=q::add(c,&v,&b);
 if h.len()==3{let h32=q::sub(c,&h[2],&h[1]);let d3=q::sub(c,&h32,&h21);let d3=q::sub(c,&d3,&d2);
 let xm2=q::sub(c,x,&Q::scalar(2));let f3=q::mul(c,&f2,&xm2);let t=q::mul(c,&d3,&f3);let t=q::scale(c,&t,powp(6,(P-2) as u64));v=q::add(c,&v,&t);}
 v
}
/// WHIR quadratic h(0),h(infinity); local arithmetic only.
pub fn whir<C:CircuitContext>(c:&mut C,claim:&Q,h0:&Q,hinf:&Q,x:&Q)->Q{
 let h1=q::sub(c,claim,h0);let l=q::sub(c,&h1,h0);let l=q::sub(c,&l,hinf);
 let t=q::mul(c,hinf,x);let t=q::add(c,&t,&l);let t=q::mul(c,&t,x);q::add(c,&t,h0)
}
