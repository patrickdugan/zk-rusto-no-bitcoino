#![no_main]
#[path = "../../relation.rs"]
mod relation;
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);

fn main() {
    let mut tag = [0u8];
    env::read_slice(&mut tag);
    let n = match tag[0] {
        0 => relation::GENESIS_LEN,
        1 => relation::TIP_LEN,
        _ => panic!("unknown signet profile"),
    };
    let mut input = vec![tag[0]; n];
    env::read_slice(&mut input[1..]);
    env::commit_slice(&relation::evaluate(&input));
}
