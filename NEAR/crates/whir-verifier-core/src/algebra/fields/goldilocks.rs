//! Goldilocks prime field `p = 2^64 - 2^32 + 1` with `wasm32`-audited direct reduction
//! and manual 64x64 -> 128-bit widening multiplication/squaring (avoids `__multi3` and
//! LLVM `wasm32` `reduce_delayed` miscompilation).

use core::ops::{Add, AddAssign, Mul, Sub};

/// Goldilocks prime modulus `p = 2^64 - 2^32 + 1`.
pub const MODULUS: u64 = 0xffff_ffff_0000_0001;

/// `EPSILON = 2^32 - 1 = 2^64 - p` (so `2^64 ≡ EPSILON (mod p)`).
pub const EPSILON: u64 = 0xffff_ffff;

#[derive(Copy, Clone, Default)]
#[repr(transparent)]
pub struct Goldilocks<T: GoldilocksReduce = u64>(pub(crate) T);

pub type Field64 = Goldilocks<u64>;

#[derive(Copy, Clone, Debug, Default)]
pub struct Acc {
    lo_plus_hi: u128,
    hi: u64,
}

pub trait GoldilocksReduce {
    fn reduce_u64(self) -> Goldilocks<u64>;
}

impl GoldilocksReduce for u64 {
    #[inline]
    fn reduce_u64(self) -> Goldilocks<u64> {
        Goldilocks(self)
    }
}

impl GoldilocksReduce for u128 {
    #[inline]
    fn reduce_u64(self) -> Goldilocks<u64> {
        #[cfg(target_arch = "wasm32")]
        {
            Goldilocks(reduce_direct(self))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Goldilocks(reduce_delayed(self))
        }
    }
}

impl GoldilocksReduce for Acc {
    #[inline]
    fn reduce_u64(self) -> Goldilocks<u64> {
        let lo = self.lo_plus_hi.wrapping_sub(u128::from(self.hi) << 96);
        (lo + u128::from(MODULUS - self.hi)).reduce_u64()
    }
}

#[inline]
#[cold]
const fn cold_path() {}

#[inline]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
const fn reduce_delayed(x: u128) -> u64 {
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    let hi_lo = hi & 0xffff_ffff;
    let hi_hi = hi >> 32;

    let (t0, borrow) = lo.overflowing_sub(hi_hi);
    let t1 = (hi_lo << 32) - hi_lo;
    let (res, carry) = t0.overflowing_add(t1);

    res.wrapping_sub(borrow as u64 * EPSILON)
        .wrapping_add(carry as u64 * EPSILON)
}

#[inline]
#[allow(dead_code)]
pub(crate) const fn reduce_direct(x: u128) -> u64 {
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    let hi_lo = hi & 0xffff_ffff;
    let hi_hi = hi >> 32;

    let (mut t0, borrow) = lo.overflowing_sub(hi_hi);
    if borrow {
        cold_path();
        t0 -= EPSILON;
    }

    let t1 = (hi_lo << 32) - hi_lo;
    let (res, carry) = t0.overflowing_add(t1);
    if carry {
        res + EPSILON
    } else {
        res
    }
}

#[inline]
#[allow(dead_code)]
pub(crate) const fn widening_mul_manual(a: u64, b: u64) -> u128 {
    let a_lo = a & 0xffff_ffff;
    let a_hi = a >> 32;
    let b_lo = b & 0xffff_ffff;
    let b_hi = b >> 32;

    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;

    let mid = (ll >> 32) + (lh & 0xffff_ffff) + (hl & 0xffff_ffff);
    let lo = (ll & 0xffff_ffff) | (mid << 32);
    let hi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
    (lo as u128) | ((hi as u128) << 64)
}

#[inline]
#[allow(dead_code)]
pub(crate) const fn widening_square_manual(a: u64) -> u128 {
    let lo = a & 0xffff_ffff;
    let hi = a >> 32;
    let ll = lo * lo;
    let lh = lo * hi;
    let hh = hi * hi;

    let middle = lh + (ll >> 33);
    let prod_hi = hh + (middle >> 31);
    let prod_lo = ll.wrapping_add(lh << 33);
    (prod_lo as u128) | ((prod_hi as u128) << 64)
}

impl<T: GoldilocksReduce> Goldilocks<T> {
    #[inline]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    #[inline]
    pub fn reduce_u64(self) -> Goldilocks<u64> {
        self.0.reduce_u64()
    }

    #[inline]
    pub fn reduce_fully(self) -> u64 {
        let x = self.reduce_u64().0;
        if x >= MODULUS {
            x - MODULUS
        } else {
            x
        }
    }

    #[inline]
    pub fn mul_wide<U: GoldilocksReduce>(self, rhs: Goldilocks<U>) -> Goldilocks<u128> {
        let (a, b) = (self.reduce_u64().0, rhs.reduce_u64().0);
        #[cfg(target_arch = "wasm32")]
        {
            Goldilocks(widening_mul_manual(a, b))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Goldilocks(u128::from(a) * u128::from(b))
        }
    }

    #[inline]
    pub fn square_wide(self) -> Goldilocks<u128> {
        let a = self.reduce_u64().0;
        #[cfg(target_arch = "wasm32")]
        {
            Goldilocks(widening_square_manual(a))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Goldilocks(u128::from(a) * u128::from(a))
        }
    }

    #[inline]
    fn sq_n(self, n: u32) -> Goldilocks<u128> {
        let mut y = self.square_wide();
        for _ in 1..n {
            y = y.square_wide();
        }
        y
    }

    #[inline]
    pub(crate) fn neg_impl(self) -> Goldilocks<u64> {
        Goldilocks(MODULUS - self.reduce_fully())
    }

    #[inline]
    pub(crate) fn inv_impl(self) -> Option<Goldilocks<u128>> {
        let x = Goldilocks(self.reduce_fully());
        if x.0 == 0 {
            return None;
        }
        let t2 = x.sq_n(1) * x;
        let t3 = t2.sq_n(1) * x;
        let t6 = t3.sq_n(3) * t3;
        let t12 = t6.sq_n(6) * t6;
        let t24 = t12.sq_n(12) * t12;
        let t30 = t24.sq_n(6) * t6;
        let t31 = t30.sq_n(1) * x;
        let t63 = t31.sq_n(32) * t31;
        Some(t63.sq_n(1) * x)
    }
}

impl Goldilocks<Acc> {
    pub const ZERO: Self = Self(Acc {
        lo_plus_hi: 0,
        hi: 0,
    });
}

impl Add for Goldilocks<u64> {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self {
        let (sum, over) = self.0.overflowing_add(rhs.0);
        let (mut sum, over) = sum.overflowing_add(if over { EPSILON } else { 0 });
        if over {
            cold_path();
            sum += EPSILON;
        }
        Self(sum)
    }
}

impl Sub for Goldilocks<u64> {
    type Output = Self;

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        let (diff, under) = self.0.overflowing_sub(rhs.0);
        let (mut diff, under) = diff.overflowing_sub(if under { EPSILON } else { 0 });
        if under {
            cold_path();
            diff -= EPSILON;
        }
        Self(diff)
    }
}

impl<U: GoldilocksReduce> Mul<Goldilocks<U>> for Goldilocks<u128> {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Goldilocks<U>) -> Self {
        self.mul_wide(rhs)
    }
}

impl Add<Goldilocks<u64>> for Goldilocks<u128> {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Goldilocks<u64>) -> Self {
        Self(self.0 + u128::from(rhs.0))
    }
}

impl AddAssign<Goldilocks<u64>> for Goldilocks<u128> {
    #[inline]
    fn add_assign(&mut self, rhs: Goldilocks<u64>) {
        self.0 += u128::from(rhs.0);
    }
}

impl AddAssign<Goldilocks<u128>> for Goldilocks<Acc> {
    #[inline]
    #[allow(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: Goldilocks<u128>) {
        let val_hi = (rhs.0 >> 96) as u64;
        self.0.lo_plus_hi = self.0.lo_plus_hi.wrapping_add(rhs.0);
        self.0.hi = self.0.hi.wrapping_add(val_hi);
    }
}

impl Add<Goldilocks<u128>> for Goldilocks<Acc> {
    type Output = Self;

    #[inline]
    fn add(mut self, rhs: Goldilocks<u128>) -> Self {
        self += rhs;
        self
    }
}
