// PQGC-01B V11: exact full support verification against pinned Option-F matrices.
// This binary checks exported linear maps, not the whole Flock verifier.
use std::{env,fs,path::Path,time::Instant};
use flock_core::{field::F128,r1cs::SparseBinaryMatrix,test_rng::Rng};
use flock_prover::r1cs_hashes::blake3::build_matrices;
const N:usize=16384;
const ZERO:u32=u32::MAX;
const MAX_GATES:usize=150_000;
const MAX_FILE:usize=4*1024*1024;
const WORDS:usize=N/64;
struct Plan{gates:Vec<(u32,u32)>,a:Vec<u32>,b:Vec<u32>}
fn u32_at(data:&[u8],pos:&mut usize)->u32{let x=u32::from_le_bytes(data[*pos..*pos+4].try_into().unwrap());*pos+=4;x}
fn u64_at(data:&[u8],pos:&mut usize)->usize{let x=u64::from_le_bytes(data[*pos..*pos+8].try_into().unwrap());*pos+=8;usize::try_from(x).unwrap()}
impl Plan{
 fn load(path:&Path)->Self{
  let meta=fs::metadata(path).unwrap();assert!(meta.len()>=40&&meta.len()<=MAX_FILE as u64);
  let data=fs::read(path).unwrap();assert_eq!(&data[..8],b"PQGCDAG1");
  let mut p=8;let n=u64_at(&data,&mut p);let ng=u64_at(&data,&mut p);let na=u64_at(&data,&mut p);let nb=u64_at(&data,&mut p);
  assert_eq!((n,na,nb),(N,N,N));assert!(ng<=MAX_GATES);
  assert_eq!(data.len(),40+8*ng+4*(na+nb));
  let mut gates=Vec::with_capacity(ng);
  for i in 0..ng{let a=u32_at(&data,&mut p);let b=u32_at(&data,&mut p);assert!((a as usize)<N+i&&(b as usize)<N+i&&a!=b);gates.push((a,b));}
  let mut out=||->Vec<u32>{(0..N).map(|_|{let x=u32_at(&data,&mut p);assert!(x==ZERO||(x as usize)<N+ng);x}).collect()};
  let a=out();let b=out();assert_eq!(p,data.len());
  Self{gates,a,b}
 }
 fn depth(&self)->u32{
  let mut d=vec![0u32;N];for &(a,b) in &self.gates{d.push(1+d[a as usize].max(d[b as usize]));}
  self.a.iter().chain(&self.b).filter(|&&x|x!=ZERO).map(|&x|d[x as usize]).max().unwrap_or(0)
 }
 fn evaluate(&self,x:&[F128])->[Vec<F128>;2]{
  assert_eq!(x.len(),N);let mut v=x.to_vec();v.reserve(self.gates.len());
  for &(a,b) in &self.gates{let w=v[a as usize]+v[b as usize];v.push(w);}
  let output=|ids:&[u32]|ids.iter().map(|&i|if i==ZERO{F128::ZERO}else{v[i as usize]}).collect();
  [output(&self.a),output(&self.b)]
 }
 fn symbols(&self)->Vec<u64>{
  // At most (N+MAX_GATES)*N/8 < 350 MB. Each input is its own basis vector.
  let mut v=vec![0u64;(N+self.gates.len())*WORDS];
  for i in 0..N{v[i*WORDS+i/64]=1u64<<(i%64);}
  for (i,&(a,b)) in self.gates.iter().enumerate(){
   let dst=(N+i)*WORDS;let a=a as usize*WORDS;let b=b as usize*WORDS;
   for k in 0..WORDS{v[dst+k]=v[a+k]^v[b+k];}
  }
  v
 }
}
fn check_symbol(v:&[u64],id:u32,expected:&[u64]){
 assert_eq!(expected.len(),WORDS);
 if id==ZERO{assert!(expected.iter().all(|&w|w==0));}
 else{let start=id as usize*WORDS;assert_eq!(&v[start..start+WORDS],expected);}
}
fn matrix_forward(m:&SparseBinaryMatrix,x:&[F128])->Vec<F128>{
 m.rows.iter().map(|r|r.iter().fold(F128::ZERO,|v,&c|v+x[c])).collect()
}
fn matrix_transpose(m:&SparseBinaryMatrix,x:&[F128])->Vec<F128>{
 let mut out=vec![F128::ZERO;N];
 for (i,r) in m.rows.iter().enumerate(){for &c in r{out[c]+=x[i];}}
 out
}
fn verify_forward(p:&Plan,a:&SparseBinaryMatrix,b:&SparseBinaryMatrix){
 let v=p.symbols();let mut expected=vec![0u64;WORDS];
 for (m,outputs) in [(a,&p.a),(b,&p.b)]{
  for (r,&id) in m.rows.iter().zip(outputs){
   expected.fill(0);for &c in r{assert!(c<N);expected[c/64]^=1u64<<(c%64);}
   check_symbol(&v,id,&expected);
  }
 }
}
fn verify_transpose(p:&Plan,a:&SparseBinaryMatrix,b:&SparseBinaryMatrix){
 let v=p.symbols();
 // Independent raw-row scatter constructs exact transposed support for each column.
 for (m,outputs) in [(a,&p.a),(b,&p.b)]{
  let mut expected=vec![0u64;N*WORDS];
  for (i,r) in m.rows.iter().enumerate(){
   for &c in r{assert!(c<N);expected[c*WORDS+i/64]^=1u64<<(i%64);}
  }
  for (i,&id) in outputs.iter().enumerate(){check_symbol(&v,id,&expected[i*WORDS..(i+1)*WORDS]);}
 }
}
fn main(){
 let dir=std::path::PathBuf::from(env::var_os("PQGC_RECEIPT_DIR").expect("absolute receipt dir"));assert!(dir.is_absolute());
 let t=Instant::now();let (a,b)=build_matrices();let build_us=t.elapsed().as_micros();
 assert_eq!(a.rows.len(),N);assert_eq!(b.rows.len(),N);
 let nnz:usize=a.rows.iter().chain(b.rows.iter()).map(|r|r.len()).sum();assert_eq!(nnz,44_442_498);
 let f=Plan::load(&dir.join("matrix_forward_dag.bin"));let p=Plan::load(&dir.join("matrix_transpose_dag.bin"));
 assert_eq!(f.gates.len(),58_810);assert_eq!(p.gates.len(),97_679);
 assert_eq!(f.depth(),261);assert_eq!(p.depth(),1481);
 let t=Instant::now();verify_forward(&f,&a,&b);let forward_symbol_us=t.elapsed().as_micros();
 let t=Instant::now();verify_transpose(&p,&a,&b);let transpose_symbol_us=t.elapsed().as_micros();
 let mut rng=Rng::new(0xc0de_011a);let mut direct_us=0;let mut dag_us=0;
 for case in 0..8{
  let x:Vec<F128>=(0..N).map(|i|match case{0=>F128::ZERO,1=>F128::ONE,2=>if i==11706{F128::ONE}else{F128::ZERO},3=>if i%7==0{F128::ZERO}else{rng.f128()},_=>rng.f128()}).collect();
  let expected=[matrix_forward(&a,&x),matrix_forward(&b,&x)];assert_eq!(f.evaluate(&x),expected);
  let t=Instant::now();let expected=[matrix_transpose(&a,&x),matrix_transpose(&b,&x)];direct_us+=t.elapsed().as_micros();
  let t=Instant::now();let got=p.evaluate(&x);dag_us+=t.elapsed().as_micros();assert_eq!(got,expected);
 }
 let result=format!("{{{}}}",[
  format!("\"schema\":\"pqgc01b-native-expression-transpose/v11\""),format!("\"matrix_width\":{N}"),format!("\"matrix_nnz\":{nnz}"),
  format!("\"forward_word_xors\":{}",f.gates.len()),format!("\"forward_depth\":{}",f.depth()),
  format!("\"transpose_word_xors\":{}",p.gates.len()),format!("\"transpose_bit_xors\":{}",128*p.gates.len()),format!("\"transpose_depth\":{}",p.depth()),
  format!("\"nonfree_gates\":0"),format!("\"forward_symbolic_rows\":{}",2*N),format!("\"transpose_symbolic_columns\":{}",2*N),
  format!("\"numeric_cases\":8"),format!("\"complete_support_parity\":true"),
  format!("\"matrix_build_us\":{build_us}"),format!("\"forward_symbol_verify_us\":{forward_symbol_us}"),format!("\"transpose_symbol_verify_us\":{transpose_symbol_us}"),
  format!("\"direct_transpose_us_eight_cases\":{direct_us}"),format!("\"dag_transpose_us_eight_cases\":{dag_us}"),
  format!("\"complete_verifier_garbled\":false")
 ].join(","));
 println!("PQGC_DAG_MATRIX {result}");fs::write(dir.join("native-dag.json"),result).unwrap();
}
