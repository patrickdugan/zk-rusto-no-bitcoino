//! Check the exact guest inputs with rust-bitcoin and the existing sidecar.
//! Run as an example in a disposable checkout before the expensive proof.
use bitcoin::block::Header;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Transaction, TxMerkleNode};
use rust_bitcoin_zk_adapter::merkle::verify_tx_in_header;
use std::{env, fs, io::Read};

fn input(name: &str, size: usize) -> Vec<u8> {
    let mut b = vec![];
    let p = std::path::PathBuf::from(env::args().nth(1).unwrap()).join(name);
    fs::File::open(p).unwrap().take(size as u64 + 1).read_to_end(&mut b).unwrap();
    assert_eq!(b.len(), size);
    b
}

fn headers(data: &[u8]) -> Vec<Header> {
    let headers: Vec<Header> = data.chunks_exact(80).map(|b| deserialize(b).unwrap()).collect();
    for h in &headers {
        h.validate_pow(h.target()).unwrap();
    }
    for pair in headers.windows(2) {
        assert_eq!(pair[0].block_hash(), pair[1].prev_blockhash);
    }
    headers
}

fn main() {
    let state = input("state", 965);
    let h = headers(&state[1..401]);
    assert_eq!(h[0], bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Testnet4).header);
    let mut set = b"T4UTXO1".to_vec();
    for (i, raw) in state[401..].chunks_exact(141).enumerate() {
        let tx: Transaction = deserialize(raw).unwrap();
        assert!(tx.is_coinbase());
        let txid = tx.compute_txid();
        verify_tx_in_header(&h[i+1], txid, 0, 1, &[]).unwrap();
        assert!(tx.output[1].script_pubkey.is_op_return());
        assert_eq!(tx.output[0].value.to_sat(), 5_000_000_000);
        set.extend(txid.to_byte_array());
        set.extend(0u32.to_le_bytes());
        set.extend(((i+1) as u32).to_le_bytes());
        set.push(1);
        set.extend(serialize(&tx.output[0]));
    }
    let root = sha256::Hash::hash(&set);
    assert_eq!(root.to_string(), "2655e4229ee06b99ef2709ffbad0d7901f56c5a3d3a70b083f2045123985e17b");
    let data = input("payment", 1186);
    let h = headers(&data[1..1041]);
    let tx: Transaction = deserialize(&data[1041..1154]).unwrap();
    assert!(!tx.is_coinbase());
    let txid = tx.compute_txid();
    assert_eq!(txid.to_string(), "2064dea73e5c94407ec53be8fa6c93bf3a4958ccd6efc4c53e7a6a557c13caed");
    assert_eq!(tx.output[1].value.to_sat(), 6102);
    assert!(tx.output[1].script_pubkey.is_p2wpkh());
    let branch = [TxMerkleNode::from_slice(&data[1154..]).unwrap()];
    verify_tx_in_header(&h[11], txid, 1, 2, &branch).unwrap();
    assert!(verify_tx_in_header(&h[11], txid, 0, 2, &branch).is_err());
    assert!(verify_tx_in_header(&h[12], txid, 1, 2, &branch).is_err());
    println!("rust-bitcoin headers=18 coinbases=4 root={root} payment={txid}:1 sats=6102 negatives=2");
}
