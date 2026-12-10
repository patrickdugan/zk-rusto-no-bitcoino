// Diagnostic-only capture of the one synthetic inner transcript.
#[cfg(feature="hash-count")]
pub static PQGC_V39_ENABLE:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
#[cfg(feature="hash-count")]
pub static PQGC_V39_ACTIVE:std::sync::atomic::AtomicBool=std::sync::atomic::AtomicBool::new(false);
#[cfg(feature="hash-count")]
pub static PQGC_V39_POWS:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
#[cfg(feature="hash-count")]
pub static PQGC_V39_TRACE:std::sync::Mutex<Vec<String>>=std::sync::Mutex::new(Vec::new());
#[cfg(feature="hash-count")]
fn pqgc_v39_hex(x:&[u8])->String{x.iter().map(|b|format!("{b:02x}")).collect()}
#[cfg(feature="hash-count")]
fn pqgc_v39_words(x:&[F128])->Vec<u8>{x.iter().flat_map(|v|[v.lo.to_le_bytes(),v.hi.to_le_bytes()].concat()).collect()}
#[cfg(feature="hash-count")]
fn pqgc_v39_cv(x:&[u32;8])->Vec<u8>{x.iter().flat_map(|v|v.to_le_bytes()).collect()}
#[cfg(feature="hash-count")]
fn pqgc_v39_active()->bool{PQGC_V39_ACTIVE.load(std::sync::atomic::Ordering::Relaxed)}
#[cfg(feature="hash-count")]
fn pqgc_v39_record(s:String){
    if pqgc_v39_active(){let mut v=PQGC_V39_TRACE.lock().unwrap();assert!(v.len()<108&&s.len()<10000);v.push(s);}
}
#[cfg(feature="hash-count")]
fn pqgc_v39_pow(nonce:u64,bits:u32,bytes:&[u8],cv:&[u32;8]){
    use std::sync::atomic::Ordering::Relaxed;
    if pqgc_v39_active(){
        pqgc_v39_record(format!("pow\t{bits}\t{}\t{}\t{}",bytes.len()/16,pqgc_v39_hex(&nonce.to_le_bytes()),pqgc_v39_hex(bytes)));
        if PQGC_V39_POWS.fetch_add(1,Relaxed)+1==14{
            pqgc_v39_record(format!("end\t{}",pqgc_v39_hex(&pqgc_v39_cv(cv))));
            PQGC_V39_ACTIVE.store(false,Relaxed);
        }
    }
}
