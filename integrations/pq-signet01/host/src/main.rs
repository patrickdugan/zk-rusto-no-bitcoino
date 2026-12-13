//! Generate or verify bounded, unconditional Poseidon2 composite STARKs for Bitcoin Signet (`SGZK\x01`).
//! No development receipts (`RISC0_DEV_MODE` forbidden).
#[path = "../../relation.rs"]
mod relation;
use risc0_zkvm::{
    compute_image_id,
    sha::{Digest, Impl, Sha256},
    ExecutorEnv, ExternalProver, InnerReceipt, Prover, ProverOpts, Receipt,
};
use std::{env, fs, io::Read, time::Instant};

const MAX: usize = 8 << 20;

fn read(path: &str, n: usize) -> Vec<u8> {
    let mut data = Vec::new();
    fs::File::open(path)
        .unwrap()
        .take((n + 1) as u64)
        .read_to_end(&mut data)
        .unwrap();
    assert!(data.len() <= n);
    data
}

fn digest(data: &[u8]) -> String {
    hex::encode(Impl::hash_bytes(data).as_bytes())
}

fn verify(receipt: &Receipt, image: Digest, expected: &[u8]) -> bool {
    let InnerReceipt::Composite(c) = &receipt.inner else {
        return false;
    };
    !c.segments.is_empty()
        && c.segments.len() <= 8
        && c.assumption_receipts.is_empty()
        && c.segments
            .iter()
            .all(|s| s.hashfn == "poseidon2" && !s.seal.is_empty())
        && receipt.journal.bytes == expected
        && receipt.verify(image).is_ok()
}

fn main() {
    assert!(env::var_os("RISC0_DEV_MODE").is_none());
    let a: Vec<_> = env::args().collect();
    assert_eq!(a.len(), 6);
    let expected = hex::decode(&a[3]).unwrap();
    assert!(expected.starts_with(b"SGZK\x01"));
    assert!(matches!((expected[5], expected.len()), (0, 150) | (1, 218)));
    match a[1].as_str() {
        "prove" => {
            let raw = read(&a[2], 16 << 20);
            let elf = risc0_binfmt::ProgramBinary::new(&raw, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
            let image = compute_image_id(&elf).unwrap();
            let witness = read(&a[4], relation::TIP_LEN);
            assert_eq!(relation::evaluate(&witness), expected);
            let env = ExecutorEnv::builder()
                .segment_limit_po2(18)
                .session_limit(Some(1 << 21))
                .write_slice(&witness)
                .build()
                .unwrap();
            let start = Instant::now();
            let prover = ExternalProver::new("cpu", env::var("R0VM").unwrap());
            let opts = ProverOpts::composite().with_dev_mode(false);
            let proof = prover.prove_with_opts(env, &elf, &opts).unwrap();
            assert!(verify(&proof.receipt, image, &expected));
            let data = serde_json::to_vec(&proof.receipt).unwrap();
            assert!(data.len() <= MAX);
            fs::write(&a[5], &data).unwrap();
            println!("image={}", hex::encode(image.as_bytes()));
            println!(
                "proved={} journal={} proof_sha256={} bytes={} cycles={} user_cycles={} segments={} ms={}",
                expected[5],
                a[3],
                digest(&data),
                data.len(),
                proof.stats.total_cycles,
                proof.stats.user_cycles,
                proof.stats.segments,
                start.elapsed().as_millis()
            );
        }
        "verify" => {
            let id = hex::decode(&a[2]).unwrap();
            let image = Digest::try_from(id.as_slice()).unwrap();
            let data = read(&a[5], MAX);
            assert_eq!(digest(&data), a[4]);
            let mut receipt: Receipt = serde_json::from_slice(&data).unwrap();
            assert!(serde_json::to_vec(&receipt).unwrap() == data);
            assert!(verify(&receipt, image, &expected));
            // Control 1: wrong image ID MUST reject
            assert!(!verify(&receipt, Digest::new([0; 8]), &expected));
            // Control 2: mutated journal byte MUST reject
            receipt.journal.bytes[6] ^= 1;
            assert!(receipt.verify(image).is_err());
            receipt.journal.bytes[6] ^= 1;
            // Control 3: mutated STARK seal byte MUST reject
            let InnerReceipt::Composite(c) = &mut receipt.inner else {
                unreachable!()
            };
            let last = c.segments[0].seal.last_mut().unwrap();
            *last ^= 1;
            assert!(!verify(&receipt, image, &expected));
            println!(
                "verified={} controls=3 journal_sha256={} proof_sha256={}",
                expected[5],
                digest(&expected),
                digest(&data)
            );
        }
        _ => panic!("expected prove or verify"),
    }
}

#[cfg(test)]
mod tests {
    use super::relation::evaluate;

    fn rejects(v: &[u8]) {
        assert!(std::panic::catch_unwind(|| evaluate(v)).is_err());
    }

    fn exercise(v: Vec<u8>, offsets: &[usize]) {
        let journal = evaluate(&v);
        assert_eq!(&journal[..5], b"SGZK\x01");
        assert_eq!(journal[5], v[0]);
        rejects(&v[..v.len() - 1]);
        for &offset in offsets {
            let mut bad = v.clone();
            bad[offset] ^= 1;
            rejects(&bad);
        }
        let mut extra = v;
        extra.push(0);
        rejects(&extra);
    }

    #[test]
    fn signet_genesis_mutations_and_testnet4_rejection() {
        let mut v = vec![0];
        v.extend(hex::decode(include_str!("../../fixtures/signet-genesis-0-4.hex").trim()).unwrap());
        exercise(v, &[0, 1, 85, 153, 397]);

        // Testnet4 genesis MUST be rejected by Signet relation!
        let mut t4 = vec![0];
        t4.extend(&include_bytes!("../../../bitvm3-nova/m12/fixtures/testnet4-headers-0-80.bin")[..400]);
        rejects(&t4);
    }

    #[test]
    fn signet_tip_bip325_mutations() {
        let mut v = vec![1];
        v.extend(hex::decode(include_str!("../../fixtures/signet-tip-window.hex").trim()).unwrap());
        v.extend(hex::decode(include_str!("../../fixtures/signet-tip-coinbase-merkle.hex").trim()).unwrap());
        // Mutate mode, header linkage, PoW, coinbase BIP-34 height (1041+43), witness magic, BIP-325 ecc7daa2 (1041+142), and Merkle sibling (1041+225)
        exercise(v, &[0, 1, 85, 885, 953, 1041 + 43, 1041 + 142, 1041 + 225]);
    }
}
