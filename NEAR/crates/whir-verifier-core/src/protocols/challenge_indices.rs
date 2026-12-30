//! Rejection-sampling transcript challenge indices (explicit `u64`/`u128` width-independent).

use crate::transcript::VerifierMessage;

pub fn challenge_indices<T>(
    transcript: &mut T,
    num_leaves: usize,
    count: usize,
    deduplicate: bool,
) -> Vec<usize>
where
    T: VerifierMessage,
{
    if count == 0 {
        return Vec::new();
    }
    if num_leaves <= 1 {
        return if deduplicate { vec![0] } else { vec![0; count] };
    }

    let domain = IndexDomain::new(num_leaves);
    let mut indices = Vec::with_capacity(count);
    for _ in 0..count {
        indices.push(domain.sample(transcript));
    }

    if deduplicate {
        indices.sort_unstable();
        indices.dedup();
    }
    indices
}

#[derive(Clone, Copy, Debug)]
struct IndexDomain {
    num_leaves: u64,
    size_bytes: usize,
    threshold: u128,
}

impl IndexDomain {
    fn new(num_leaves: usize) -> Self {
        debug_assert!(num_leaves > 1);
        let num_leaves_u64 = num_leaves as u64;
        let bits_needed = (u64::BITS - (num_leaves_u64 - 1).leading_zeros()) as usize;
        let size_bytes = bits_needed.div_ceil(8);
        let entropy_bits = 8 * size_bytes;
        debug_assert!(entropy_bits < u128::BITS as usize);

        let entropy_space = 1u128 << entropy_bits;
        let num_leaves_u = u128::from(num_leaves_u64);
        let threshold = (entropy_space / num_leaves_u) * num_leaves_u;

        Self {
            num_leaves: num_leaves_u64,
            size_bytes,
            threshold,
        }
    }

    fn sample<T>(&self, transcript: &mut T) -> usize
    where
        T: VerifierMessage,
    {
        loop {
            let mut candidate = 0u128;
            for _ in 0..self.size_bytes {
                candidate = (candidate << 8) | u128::from(transcript.verifier_message::<u8>());
            }
            if candidate < self.threshold {
                return (candidate % u128::from(self.num_leaves)) as usize;
            }
        }
    }
}
