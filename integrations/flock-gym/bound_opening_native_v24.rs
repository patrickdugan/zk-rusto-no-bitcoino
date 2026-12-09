// PQGC-01B V24: pinned Flock API differential test for bound opening fragments.
use std::{env,fs,path::Path};
use flock_transcript::challenger::{FsChallenger,Challenger,has_leading_zero_bits};
use flock_merkle::{HashKind,hash_leaf,hash_pair};
const IV:[u32;8]=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
const NAMES:[&str;6]=["honest","leaf","sibling","root","invalid_pow_valid_opening","valid_pow_wrong_query"];
fn decode(s:&str,n:usize)->Vec<u8>{
    assert_eq!(s.len(),2*n);assert!(s.bytes().all(|b|b.is_ascii_hexdigit()));
    (0..n).map(|i|u8::from_str_radix(&s[2*i..2*i+2],16).unwrap()).collect()
}
fn words<const N:usize>(b:&[u8])->[u32;N]{
    assert_eq!(b.len(),4*N);std::array::from_fn(|i|u32::from_le_bytes(b[4*i..4*i+4].try_into().unwrap()))
}
fn bytes(w:&[u32])->Vec<u8>{w.iter().flat_map(|x|x.to_le_bytes()).collect()}
fn header(op:u8,len:u64)->[u8;16]{let mut h=[0;16];h[0]=op;h[8..].copy_from_slice(&len.to_le_bytes());h}
fn bit(b:&[u8],i:usize)->u8{b[i/8]>>(i%8)&1}
fn expected_data(b:&[u8])->Vec<u8>{
    assert_eq!(b.len(),81);assert_eq!(b[80]&0xfe,0);
    (0..80).map(|i|(0..8).fold(0u8,|v,j|v|(bit(b,1+8*i+j)<<j))).collect()
}
fn field_bytes(v:&[flock_field::F128])->Vec<u8>{v.iter().flat_map(|x|[x.lo.to_le_bytes(),x.hi.to_le_bytes()].concat()).collect()}
fn main(){
    let dir=env::var_os("PQGC_BOUND_FIXTURES").expect("fixture directory");
    let dir=Path::new(&dir);
    let domain:Vec<u8>=(0..48).map(|i|((19+73*i)&255)as u8).collect();
    let initial_msg=[header(1,48).as_slice(),&domain].concat();
    let initial=flock_hash::blake3_compress(&IV,&words::<16>(&initial_msg),0,64,64);
    let mut checked=0;let mut native_words=0;let mut state_checks=0;let mut rejected_pow=0;
    for leaf_bytes in [256usize,736]{
        let p=dir.join(format!("bound{leaf_bytes}-fixtures.tsv"));
        assert!(fs::metadata(&p).unwrap().len()<=256*1024);
        let text=fs::read_to_string(p).unwrap();let mut count=0;
        for (i,line) in text.lines().enumerate(){
            let f:Vec<_>=line.split('\t').collect();assert_eq!(f.len(),7);assert_eq!(f[0],NAMES[i%6]);
            let accept=f[1]=="1";let expected_pow=f[2]=="1";let expected_member=f[3]=="1";
            assert!(f[1..4].iter().all(|v|matches!(*v,"0"|"1")));
            let want_query:usize=f[4].parse().unwrap();
            let input=decode(f[5],72+leaf_bytes+128);let out=decode(f[6],81);
            assert_eq!(bit(&out,0),u8::from(accept));
            assert_eq!(&input[..32],bytes(&initial[..8]).as_slice());
            let root:[u8;32]=input[32..64].try_into().unwrap();
            let nonce=u64::from_le_bytes(input[64..72].try_into().unwrap());
            let mut msg=[0u8;64];msg[..16].copy_from_slice(&header(5,32));msg[16..48].copy_from_slice(&root);msg[48..56].copy_from_slice(&nonce.to_le_bytes());
            let ob=flock_hash::blake3_compress(&words::<8>(&input[..32]),&words::<16>(&msg),0xf10c504000000002,64,128);
            let ob_bytes=bytes(&ob);
            let pow=has_leading_zero_bits(&ob_bytes[16..32],2);
            let continuation=flock_hash::blake3_compress(&words::<8>(&ob_bytes[32..64]),&[0;16],0,0,128);
            let continuation_bytes=bytes(&continuation);
            let data=[&ob_bytes[..16],&ob_bytes[32..64],&continuation_bytes[..32]].concat();
            let query=8|usize::from(continuation_bytes[0]&7);
            assert_eq!(expected_data(&out),data);assert_eq!(query,want_query);assert_eq!(pow,expected_pow);
            let mut cv=hash_leaf(&input[72..72+leaf_bytes],HashKind::Blake3);
            for d in 0..4{
                let at=72+leaf_bytes+32*d;let s:[u8;32]=input[at..at+32].try_into().unwrap();
                cv=if query>>d&1==0{hash_pair(&cv,&s,HashKind::Blake3)}else{hash_pair(&s,&cv,HashKind::Blake3)};
            }
            let member=cv==root;assert_eq!(member,expected_member);assert_eq!(pow&&member,accept);
            // Cross-check the exact public framed transcript API, including
            // the next state through one further ordinary squeeze.
            let mut ch=FsChallenger::with_chained_blake3(&domain);ch.observe_bytes(&root);
            let observed=ch.verify_pow_and_sample_f128_vec(nonce,2,4);
            if pow{
                let words=observed.expect("native PoW acceptance");assert_eq!(field_bytes(&words),data[..64]);native_words+=4;
                let next=flock_hash::blake3_compress(&words_from_bytes(&data[48..80]),&[0;16],0,0,128);
                assert_eq!(field_bytes(&[ch.sample_f128()]),bytes(&next[..4]));state_checks+=1;
            }else{assert!(observed.is_none());rejected_pow+=1;}
            count+=1;checked+=1;
        }
        assert_eq!(count,24);
    }
    assert_eq!(checked,48);
    println!("PQGC_BOUND_NATIVE cases={checked} challenge_words={native_words} continuation_checks={state_checks} rejected_pow={rejected_pow}");
}
fn words_from_bytes(b:&[u8])->[u32;8]{words::<8>(b)}
