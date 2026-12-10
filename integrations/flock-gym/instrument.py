#!/usr/bin/env python3
"""Guarded, profiling-only edits to exact pinned Flock checkout.

Tree counts model a streaming BLAKE3 circuit that keeps a pending final block
and a stack of completed chunk CVs. No transcript bytes or verifier decisions
are changed. Chain counts instrument scalar compression calls in B3Chain.
"""
import argparse
from pathlib import Path
import subprocess

UPSTREAM = "d5050a6baaccec3270c0609dd74c9f8d75dd5f24"

def once(s, old, new):
    if s.count(old) != 1:
        raise ValueError(f"unexpected anchor count {s.count(old)}: {old!r}")
    return s.replace(old, new, 1)

def committed_rows(n):
    c = max(n - 1, 0) // 1024
    return max(n - 1, 0) // 64 + c - c.bit_count()

def finish_rows(n, out_len):
    c = max(n - 1, 0) // 1024
    return 1 + c.bit_count() + max((out_len + 63) // 64 - 1, 0)

def test_schedule():
    for n in range(0, 8193):
        blocks = max(1, (n + 63) // 64)
        chunks = max(1, (n + 1023) // 1024)
        assert committed_rows(n) + finish_rows(n, 32) == blocks + chunks - 1
        assert finish_rows(n, 128) == finish_rows(n, 32) + 1
        assert committed_rows(n + 1) >= committed_rows(n)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("checkout", type=Path)
    a = p.parse_args()
    test_schedule()
    root = a.checkout
    assert subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip() == UPSTREAM
    assert not subprocess.check_output(["git", "-C", str(root), "diff", "--name-only"], text=True).strip()
    target = root / "crates/flock-transcript/src/challenger.rs"
    s = target.read_text()
    s = once(s, 'pub mod fs_count {\n', '''pub mod fs_count {
    pub static PQGC_TREE_ROWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_CHAIN_ROWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_FUSED_POW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
''')
    # Exact four scalar B3Chain compression sites at the pinned commit.
    assert s.count("blake3_compress(") == 4
    s = s.replace("blake3_compress(", "pqgc_counted_chain_compress(")
    s = once(s, "impl B3Chain {", '''fn pqgc_counted_chain_compress(cv: &[u32; 8], m: &[u32; 16], counter: u64, len: u32, flags: u32) -> [u32; 16] {
    #[cfg(feature = "hash-count")]
    fs_count::PQGC_CHAIN_ROWS.fetch_add(1, Ordering::Relaxed);
    blake3_compress(cv, m, counter, len, flags)
}

#[cfg(feature = "hash-count")]
fn pqgc_tree_committed(n: u64) -> u64 {
    let x = n.saturating_sub(1);
    let c = x / 1024;
    x / 64 + c - u64::from(c.count_ones())
}
#[cfg(feature = "hash-count")]
fn pqgc_tree_finish(n: u64, out: usize) -> u64 {
    let c = n.saturating_sub(1) / 1024;
    1 + u64::from(c.count_ones()) + out.div_ceil(64).saturating_sub(1) as u64
}
impl B3Chain {''')
    s = once(s, '    fn absorb(&mut self, bytes: &[u8]) {\n        match &mut self.state {', '''    fn absorb(&mut self, bytes: &[u8]) {
        #[cfg(feature = "hash-count")]
        if matches!(&self.state, FsState::Blake3(_)) {
            let n = self.n_absorbed;
            fs_count::PQGC_TREE_ROWS.fetch_add(pqgc_tree_committed(n + bytes.len() as u64) - pqgc_tree_committed(n), Ordering::Relaxed);
        }
        match &mut self.state {''')
    s = once(s, '    fn squeeze_into(&mut self, out: &mut [u8]) {\n        self.flush_run();', '''    fn squeeze_into(&mut self, out: &mut [u8]) {
        self.flush_run();
        #[cfg(feature = "hash-count")]
        if matches!(&self.state, FsState::Blake3(_)) {
            fs_count::PQGC_TREE_ROWS.fetch_add(pqgc_tree_finish(self.n_absorbed, out.len()), Ordering::Relaxed);
        }''')
    s = once(s, '    fn state_digest(&mut self) -> [u8; 32] {\n        self.flush_run();', '''    fn state_digest(&mut self) -> [u8; 32] {
        self.flush_run();
        #[cfg(feature = "hash-count")]
        if matches!(&self.state, FsState::Blake3(_)) {
            fs_count::PQGC_TREE_ROWS.fetch_add(pqgc_tree_finish(self.n_absorbed, 32), Ordering::Relaxed);
        }''')
    s = once(s, '            POW_SHA256.fetch_add(1, Ordering::Relaxed);\n            SQUEEZES.fetch_add(1, Ordering::Relaxed);', '''            fs_count::PQGC_FUSED_POW.fetch_add(1, Ordering::Relaxed);
            POW_SHA256.fetch_add(1, Ordering::Relaxed);
            SQUEEZES.fetch_add(1, Ordering::Relaxed);''')
    target.write_text(s)
    target = root / "crates/flock-field/src/gf2_128.rs"
    s = target.read_text()
    s = once(s, 'pub mod op_count {\n', '''pub mod op_count {
    pub static PQGC_UNREDUCED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
''')
    s = once(s, '    pub fn mul_unreduced(self, rhs: Self) -> F256Unreduced {\n        ghash_mul_unreduced(self, rhs)', '''    pub fn mul_unreduced(self, rhs: Self) -> F256Unreduced {
        #[cfg(feature = "mul-count")]
        op_count::PQGC_UNREDUCED.fetch_add(1, Ordering::Relaxed);
        ghash_mul_unreduced(self, rhs)''')
    target.write_text(s)
    target = root / "crates/flock-merkle/src/hashing.rs"
    s = target.read_text()
    s = once(s, 'pub mod hash_count {\n', '''pub mod hash_count {
    pub static PQGC_B3_LEAF_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    pub static PQGC_B3_PAIR_CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
''')
    s = once(s, 'pub fn hash_leaf(data: &[u8], kind: HashKind) -> Hash {\n', '''pub fn hash_leaf(data: &[u8], kind: HashKind) -> Hash {
    #[cfg(feature = "hash-count")]
    if kind == HashKind::Blake3 {
        hash_count::PQGC_B3_LEAF_CALLS.fetch_add(1, Relaxed);
    }
''')
    s = once(s, 'pub fn hash_pair(left: &Hash, right: &Hash, kind: HashKind) -> Hash {\n', '''pub fn hash_pair(left: &Hash, right: &Hash, kind: HashKind) -> Hash {
    #[cfg(feature = "hash-count")]
    if kind == HashKind::Blake3 {
        hash_count::PQGC_B3_PAIR_CALLS.fetch_add(1, Relaxed);
    }
''')
    target.write_text(s)
    # Reuse the existing bench target, with a single source replacement.
    target = root / "crates/flock-prover/benches/verifier_hash_count.rs"
    target.write_text(Path(__file__).with_name("native_profile.rs").read_text())
    print("tree schedule: 8193 sizes checked; guarded upstream instrumentation installed")

if __name__ == "__main__":
    main()
