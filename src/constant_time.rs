//! Constant time operations
//!
//! This module exports traits to do basic checking operation in constant time,
//! those operations are:
//!
//! * CtZero : constant time zero and non-zero checking
//! * CtEqual : constant time equality and non-equality checking
//! * CtLesser : constant time less (<) and opposite greater-equal (>=) checking
//! * CtGreater : constant time greater (>) and opposite lesser-equal (<=) checking
//! * CtSelect : constant time selection between / conditional assignment of values
//!
//! And simple types to manipulate those capabilities in a safer way:
//!
//! * Choice : Constant time boolean and safe methods.
//!            this was initially called CtBool but aligned to other implementation.
//! * CtOption : Constant time Option type.
//!
//! Great care has been done to make operation constant so that it's useful in
//! cryptographic context, but we're not protected from implementation bug,
//! compiler optimisations, gamma rays and other Moon-Mars alignments.
//!
//! The general functionality would be a great addition to the rust core library
//! to have those type of things built-in and crucially more eyeballs.
//!
//! On top of those, the module contains constant time implementation of
//! common data encodings:
//!
//! * [`base16`] : Base16 (hexadecimal) encoding and decoding
//! * [`base32`] : Base32 encoding and decoding
//! * [`base64`] : Base64 encoding and decoding

pub mod base16;
pub mod base32;
pub mod base64;

/// Compiler optimization barrier for a register-sized value.
///
/// Emits no instructions on supported architectures while preventing the
/// optimizer from inferring value ranges or boolean (`i1`) provenance across
/// the barrier, so constant-time bit arithmetic is not lowered back into
/// branches or `select` instructions.
#[inline(always)]
fn barrier_usize(mut x: usize) -> usize {
    #[cfg(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    ))]
    // SAFETY: An empty assembly template with a single `inout(reg)` operand
    // emits no instructions and acts solely as a compiler optimization barrier.
    unsafe {
        core::arch::asm!(
            "/* {0} */",
            inout(reg) x,
            options(pure, nomem, preserves_flags, nostack),
        );
    }

    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )))]
    {
        x = core::hint::black_box(x);
    }

    x
}

/// Compiler optimization barrier for a full `u64` value.
#[inline(always)]
fn barrier_u64(v: u64) -> u64 {
    #[cfg(target_pointer_width = "64")]
    {
        barrier_usize(v as usize) as u64
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        let lo = barrier_usize(v as usize) as u64;
        let hi = barrier_usize((v >> 32) as usize) as u64;
        lo | (hi << 32)
    }
}

/// Compiler optimization barrier for a `{0, 1}` bit stored in a `u64`.
#[inline(always)]
fn barrier_bit(bit: u64) -> u64 {
    debug_assert!(bit <= 1);
    barrier_usize(bit as usize) as u64
}

/// Constant time boolean
///
/// This implementation uses a u64 under the hood, but it's never exposed
/// and only used through abstraction that push toward more constant time
/// operations.
///
/// Choice can be combined with simple And operation.
///
/// Choice can be converted back to a boolean operations, although
/// once this is done, the operation will likely be non-constant.
#[derive(Clone, Copy)]
#[must_use]
pub struct Choice(pub(crate) u64);

/// Constant time equivalent to Option.
///
/// The T type is always present in the data structure,
/// it's just marked as valid / invalid with a Choice
/// type.
#[derive(Clone)]
#[must_use]
pub struct CtOption<T> {
    present: Choice, // if present the value is there and valid
    t: T,
}

impl Choice {
    /// True value for Choice
    pub const TRUE: Self = Self(1);

    /// False value for Choice
    pub const FALSE: Self = Self(0);

    /// Return true if the Choice represent true
    pub fn is_true(self) -> bool {
        self.0 == 1
    }
    /// return true if the Choice represent false
    pub fn is_false(self) -> bool {
        self.0 == 0
    }
    /// Construct a `Choice` from a `{0, 1}` bit through an optimization barrier
    /// so the compiler cannot track boolean (`i1`) provenance or value ranges
    /// into subsequent constant-time operations.
    #[inline(always)]
    fn from_bit(bit: u64) -> Self {
        Self(barrier_bit(bit))
    }

    /// Toggle the value represented by the Choice in constant time
    ///
    /// true become false, false become true
    pub fn negate(self) -> Self {
        Choice(1 ^ self.0)
    }

    // Return an all-ones mask (`!0`) when true, or an all-zeros mask (`0`) when
    // false. Used to implement branch-free selection.
    //
    // The inner value goes through an optimisation barrier so that LLVM cannot
    // infer it is restricted to 0 or 1 (e.g. after `Choice::TRUE & cond`),
    // which would otherwise let it turn mask-based selection into a select or branch.
    #[inline(always)]
    pub(crate) fn to_mask(self) -> u64 {
        0u64.wrapping_sub(barrier_bit(self.0))
    }
}

impl From<Choice> for bool {
    fn from(c: Choice) -> bool {
        c.is_true()
    }
}

impl core::ops::BitAnd for Choice {
    type Output = Choice;
    fn bitand(self, b: Choice) -> Choice {
        Choice(self.0 & b.0)
    }
}

impl core::ops::BitOr for Choice {
    type Output = Choice;
    fn bitor(self, b: Choice) -> Choice {
        Choice(self.0 | b.0)
    }
}

impl core::ops::BitXor for Choice {
    type Output = Choice;
    fn bitxor(self, b: Choice) -> Choice {
        Choice(self.0 ^ b.0)
    }
}

impl<T> From<(Choice, T)> for CtOption<T> {
    fn from(c: (Choice, T)) -> CtOption<T> {
        CtOption {
            present: c.0,
            t: c.1,
        }
    }
}

impl<T> CtOption<T> {
    /// Transform a `CtOption<T>` into a non constant `Option<T>`
    pub fn into_option(self) -> Option<T> {
        if self.present.is_true() {
            Some(self.t)
        } else {
            None
        }
    }

    /// Whether the value is present, as a constant time [`Choice`].
    ///
    /// Unlike [`Self::into_option`] this does not leave the constant time
    /// domain, so it can be folded into a larger validity computation.
    pub fn is_present(&self) -> Choice {
        self.present
    }

    /// Decompose into the presence [`Choice`] and the carried value.
    ///
    /// The value is always returned: when the choice is false it is a
    /// placeholder that must be treated as invalid, but it can still be fed
    /// through a constant-time computation whose result is discarded based
    /// on the choice, instead of branching early.
    pub fn into_parts(self) -> (Choice, T) {
        (self.present, self.t)
    }

    /// Transform the carried value while preserving the presence [`Choice`].
    ///
    /// The closure is always applied, whether the value is present or a
    /// placeholder, so the closure cannot fail on the possible placeholder
    /// and need to remain constant time related to the value.
    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> CtOption<U> {
        CtOption {
            present: self.present,
            t: f(self.t),
        }
    }
}

/// Check in constant time if the object is zero or non-zero
///
/// Note that zero means 0 with integer primitive, or for array of integer
/// it means all elements are 0
pub trait CtZero {
    /// Check that the element is 'zero' in constant time and return the associated `Choice`
    fn ct_zero(self) -> Choice;

    /// Check that the element is 'non-zero' in constant time and return the associated `Choice`
    ///
    /// The following call `ct_nonzero(t)` is equivalent to `ct_zero(t).negate()`
    fn ct_nonzero(self) -> Choice;
}

/// Check in constant time if the left object is greater than right object
///
/// This equivalent to the > operator found in the core library.
pub trait CtGreater: Sized {
    /// Check that the first element is greater to the second element in
    /// constant time and return the associated `Choice`
    fn ct_gt(a: Self, b: Self) -> Choice;

    /// Check that the first element is lesser or equal to the second element in
    /// constant time and return the associated `Choice`
    fn ct_le(a: Self, b: Self) -> Choice {
        Self::ct_gt(a, b).negate()
    }
}

/// Check in constant time if the left object is lesser than right object
///
/// This equivalent to the < operator found in the core library.
pub trait CtLesser: Sized {
    /// Check that the first element is lesser to the second element in
    /// constant time and return the associated `Choice`
    fn ct_lt(a: Self, b: Self) -> Choice;

    /// Check that the first element is greater or equal to the second element in
    /// constant time and return the associated `Choice`
    fn ct_ge(a: Self, b: Self) -> Choice {
        Self::ct_lt(a, b).negate()
    }
}

/// Check in constant time if the left object is equal to the right object
///
/// This is equivalent to the `==` operator found in the core library.
///
/// For dynamically sized slices (`&[u8]`, `&[u64]`), comparisons iterate over
/// `min(self.len(), b.len())` elements and combine the byte comparison with a
/// constant-time length comparison. Note that execution time still scales with
/// `min(self.len(), b.len())`.
pub trait CtEqual<Rhs: ?Sized = Self> {
    /// Check that the two element are equal in constant time and return the associated `Choice`
    fn ct_eq(self, b: Rhs) -> Choice;

    /// Check that the two element are not equal in constant time and return the associated `Choice`
    ///
    /// this is equivalent to calling `lhs.ct_eq(rhs).negate()`
    fn ct_ne(self, b: Rhs) -> Choice;
}

/// Select between two values, or conditionally assign one, in constant time.
///
/// [`ct_select`](Self::ct_select)`(cond, a, b)` returns `a` when `cond` is true
/// and `b` otherwise; [`ct_assign`](Self::ct_assign)`(cond, other)` overwrites
/// `self` with `other` when `cond` is true and leaves it unchanged otherwise.
/// Neither must branch on `cond`, so both are safe to drive with a
/// secret-dependent choice (e.g. a scalar bit).
pub trait CtSelect: Sized {
    /// Conditionally assign `other` to `self`: `self` becomes `other` when
    /// `cond` is true, and is left unchanged otherwise.
    fn ct_assign(&mut self, cond: Choice, other: &Self);

    /// Returns `a` when `cond` is true and `b` otherwise. This is the equivalent
    /// of the `if cond { a } else { b }` expression of the core library.
    fn ct_select(cond: Choice, a: &Self, b: &Self) -> Self;
}

impl CtEqual for Choice {
    fn ct_eq(self, b: Self) -> Choice {
        (self & b) | (self.negate() & b.negate())
    }
    fn ct_ne(self, b: Self) -> Choice {
        self.ct_eq(b).negate()
    }
}

impl CtZero for u64 {
    fn ct_zero(self) -> Choice {
        let v = barrier_u64(self);
        Choice::from_bit(1 ^ ((v | v.wrapping_neg()) >> 63))
    }
    fn ct_nonzero(self) -> Choice {
        let v = barrier_u64(self);
        Choice::from_bit((v | v.wrapping_neg()) >> 63)
    }
}

impl CtEqual for u64 {
    fn ct_eq(self, b: Self) -> Choice {
        Self::ct_zero(self ^ b)
    }
    fn ct_ne(self, b: Self) -> Choice {
        Self::ct_nonzero(self ^ b)
    }
}

impl CtZero for u8 {
    fn ct_zero(self) -> Choice {
        (self as u64).ct_zero()
    }
    fn ct_nonzero(self) -> Choice {
        (self as u64).ct_nonzero()
    }
}

impl CtEqual for u8 {
    fn ct_eq(self, b: Self) -> Choice {
        (self as u64).ct_eq(b as u64)
    }
    fn ct_ne(self, b: Self) -> Choice {
        (self as u64).ct_ne(b as u64)
    }
}

impl CtLesser for u64 {
    fn ct_lt(a: Self, b: Self) -> Choice {
        Choice::from_bit((a ^ ((a ^ b) | (a.wrapping_sub(b) ^ b))) >> 63)
    }
}

impl CtGreater for u64 {
    fn ct_gt(a: Self, b: Self) -> Choice {
        Self::ct_lt(b, a)
    }
}

impl<const N: usize> CtZero for &[u8; N] {
    fn ct_zero(self) -> Choice {
        let mut acc = 0u64;
        for b in self.iter() {
            acc |= *b as u64
        }
        acc.ct_zero()
    }
    fn ct_nonzero(self) -> Choice {
        let mut acc = 0u64;
        for b in self.iter() {
            acc |= *b as u64
        }
        acc.ct_nonzero()
    }
}

impl<const N: usize> CtZero for &[u64; N] {
    fn ct_zero(self) -> Choice {
        let mut acc = 0u64;
        for b in self.iter() {
            acc |= b
        }
        acc.ct_zero()
    }
    fn ct_nonzero(self) -> Choice {
        let mut acc = 0u64;
        for b in self.iter() {
            acc |= b
        }
        acc.ct_nonzero()
    }
}

impl CtZero for &[u8] {
    fn ct_zero(self) -> Choice {
        let mut acc = 0u64;
        for b in self.iter() {
            acc |= *b as u64
        }
        acc.ct_zero()
    }
    fn ct_nonzero(self) -> Choice {
        let mut acc = 0u64;
        for b in self.iter() {
            acc |= *b as u64
        }
        acc.ct_nonzero()
    }
}

impl CtZero for &[u64] {
    fn ct_zero(self) -> Choice {
        let mut acc = 0u64;
        for b in self.iter() {
            acc |= b
        }
        acc.ct_zero()
    }
    fn ct_nonzero(self) -> Choice {
        let mut acc = 0u64;
        for b in self.iter() {
            acc |= b
        }
        acc.ct_nonzero()
    }
}

impl<const N: usize> CtEqual for &[u8; N] {
    fn ct_eq(self, b: Self) -> Choice {
        let mut acc = 0u64;
        for (x, y) in self.iter().zip(b.iter()) {
            acc |= (*x as u64) ^ (*y as u64);
        }
        acc.ct_zero()
    }
    fn ct_ne(self, b: Self) -> Choice {
        self.ct_eq(b).negate()
    }
}
impl<const N: usize> CtEqual for &[u64; N] {
    fn ct_eq(self, b: Self) -> Choice {
        let mut acc = 0u64;
        for (x, y) in self.iter().zip(b.iter()) {
            acc |= x ^ y;
        }
        acc.ct_zero()
    }
    fn ct_ne(self, b: Self) -> Choice {
        self.ct_eq(b).negate()
    }
}

impl CtEqual for &[u8] {
    fn ct_eq(self, b: &[u8]) -> Choice {
        let len_eq = (self.len() as u64).ct_eq(b.len() as u64);
        let mut acc = 0u64;
        for (x, y) in self.iter().zip(b.iter()) {
            acc |= (*x as u64) ^ (*y as u64);
        }
        len_eq & acc.ct_zero()
    }
    fn ct_ne(self, b: Self) -> Choice {
        self.ct_eq(b).negate()
    }
}

impl CtSelect for u64 {
    fn ct_assign(&mut self, cond: Choice, other: &Self) {
        // when cond is true the mask is !0, so `self` is XORed with the bits
        // that differ from `other` (becoming `other`); when false the mask is 0
        // and `self` is left unchanged.
        let mask = cond.to_mask();
        *self ^= mask & (*self ^ *other);
    }

    fn ct_select(cond: Choice, a: &Self, b: &Self) -> Self {
        // mask is !0 when cond is true and 0 when false, so this is `b` with the
        // differing bits of `a` flipped in exactly when selecting `a`.
        let mask = cond.to_mask();
        b ^ (mask & (a ^ b))
    }
}

impl<const N: usize> CtSelect for [u64; N] {
    fn ct_select(cond: Choice, a: &Self, b: &Self) -> Self {
        let mask = cond.to_mask();
        let mut out = [0u64; N];
        for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
            *o = y ^ (mask & (x ^ y));
        }
        out
    }

    fn ct_assign(&mut self, cond: Choice, other: &Self) {
        let mask = cond.to_mask();
        for (s, o) in self.iter_mut().zip(other.iter()) {
            *s ^= mask & (*s ^ *o);
        }
    }
}

impl<const N: usize> CtSelect for [u8; N] {
    fn ct_select(cond: Choice, a: &Self, b: &Self) -> Self {
        let mask = cond.to_mask() as u8;
        let mut out = [0u8; N];
        for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
            *o = y ^ (mask & (x ^ y));
        }
        out
    }

    fn ct_assign(&mut self, cond: Choice, other: &Self) {
        let mask = cond.to_mask() as u8;
        for (s, o) in self.iter_mut().zip(other.iter()) {
            *s ^= mask & (*s ^ *o);
        }
    }
}

impl CtEqual for &[u64] {
    fn ct_eq(self, b: Self) -> Choice {
        let len_eq = (self.len() as u64).ct_eq(b.len() as u64);
        let mut acc = 0u64;
        for (x, y) in self.iter().zip(b.iter()) {
            acc |= x ^ y;
        }
        len_eq & acc.ct_zero()
    }
    fn ct_ne(self, b: Self) -> Choice {
        self.ct_eq(b).negate()
    }
}

// big endian representation of a number, but also leading byte of a array being the MSB.
impl<const N: usize> CtLesser for &[u8; N] {
    fn ct_lt(a: Self, b: Self) -> Choice {
        let mut borrow = 0u8;
        for (x, y) in a.iter().rev().zip(b.iter().rev()) {
            let x1: i16 = ((*x as i16) - (borrow as i16)) - (*y as i16);
            let x2: i8 = (x1 >> 8) as i8;
            borrow = (0x0 - x2) as u8;
        }
        Choice::from_bit(borrow as u64)
    }
}

#[allow(unused)]
pub(crate) fn ct_array64_maybe_swap_with<const N: usize>(
    a: &mut [u64; N],
    b: &mut [u64; N],
    swap: Choice,
) {
    let mask = swap.to_mask();
    for (xa, xb) in a.iter_mut().zip(b.iter_mut()) {
        let diff = (*xa ^ *xb) & mask;
        *xa ^= diff;
        *xb ^= diff;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_zero() {
        assert!(0u64.ct_zero().is_true());
        assert!(1u64.ct_zero().is_false());
        assert!(2u64.ct_zero().is_false());
        assert!(0xffffu64.ct_zero().is_false());

        assert!((&[0u8, 0, 0]).ct_zero().is_true());
        assert!((&[0u64, 0, 1]).ct_zero().is_false());
        assert!((&[0u8, 1, 0]).ct_zero().is_false());
        assert!((&[0xffffffu64, 0x00, 0x00]).ct_zero().is_false());
    }

    #[test]
    fn ct_nonzero() {
        assert!(0u64.ct_nonzero().is_false());
        assert!(1u64.ct_nonzero().is_true());
        assert!(2u64.ct_nonzero().is_true());
        assert!(0xffffu64.ct_nonzero().is_true());
    }

    #[test]
    fn test_ct_less() {
        assert!(u64::ct_lt(10, 20).is_true());
        assert!(u64::ct_gt(10, 20).is_false());
        let a: [u8; 4] = [0u8, 1, 2, 3];
        assert_eq!(<&[u8; 4]>::ct_lt(&a, &[1, 1, 2, 3]).is_true(), true);

        for i in [1, 2, 3, 4, 5, 6, 7, 8] {
            for j in [3, 2, 4, 6, 2, 0, 46, 7] {
                assert_eq!(u64::ct_lt(i, j).is_true(), i < j, "{} < {}", i, j);
                assert_eq!(u64::ct_gt(i, j).is_true(), i > j, "{} > {}", i, j);
                assert_eq!(u64::ct_le(i, j).is_true(), i <= j, "{} <= {}", i, j);
                assert_eq!(u64::ct_ge(i, j).is_true(), i >= j, "{} >= {}", i, j);
            }
        }
    }

    #[test]
    fn ct_select_u64() {
        assert_eq!(u64::ct_select(Choice::TRUE, &0xdead, &0xbeef), 0xdead);
        assert_eq!(u64::ct_select(Choice::FALSE, &0xdead, &0xbeef), 0xbeef);
        // extreme bit patterns
        assert_eq!(u64::ct_select(Choice::TRUE, &!0, &0), !0);
        assert_eq!(u64::ct_select(Choice::FALSE, &!0, &0), 0);
    }

    #[test]
    fn ct_select_arrays() {
        let a8: [u8; 4] = [1, 2, 3, 4];
        let b8: [u8; 4] = [5, 6, 7, 8];
        assert_eq!(<[u8; 4]>::ct_select(Choice::TRUE, &a8, &b8), a8);
        assert_eq!(<[u8; 4]>::ct_select(Choice::FALSE, &a8, &b8), b8);

        let a64: [u64; 3] = [10, 20, 30];
        let b64: [u64; 3] = [40, 50, 60];
        assert_eq!(<[u64; 3]>::ct_select(Choice::TRUE, &a64, &b64), a64);
        assert_eq!(<[u64; 3]>::ct_select(Choice::FALSE, &a64, &b64), b64);
    }

    #[test]
    fn ct_assign_u64() {
        let mut x = 0xbeefu64;
        x.ct_assign(Choice::FALSE, &0xdead);
        assert_eq!(x, 0xbeef, "false must leave self unchanged");
        x.ct_assign(Choice::TRUE, &0xdead);
        assert_eq!(x, 0xdead, "true must overwrite self");

        // array variant via the default method
        let mut a: [u64; 3] = [1, 2, 3];
        a.ct_assign(Choice::TRUE, &[4, 5, 6]);
        assert_eq!(a, [4, 5, 6]);
        a.ct_assign(Choice::FALSE, &[7, 8, 9]);
        assert_eq!(a, [4, 5, 6]);
    }

    #[test]
    fn ct_swap_array64() {
        let mut a: [u64; 4] = [1, 2, 3, 4];
        let mut b: [u64; 4] = [0xdead, 0xbeef, !0, 0];

        ct_array64_maybe_swap_with(&mut a, &mut b, Choice::FALSE);
        assert_eq!(a, [1, 2, 3, 4]);
        assert_eq!(b, [0xdead, 0xbeef, !0, 0]);

        ct_array64_maybe_swap_with(&mut a, &mut b, Choice::TRUE);
        assert_eq!(a, [0xdead, 0xbeef, !0, 0]);
        assert_eq!(b, [1, 2, 3, 4]);
    }

    #[test]
    fn ct_eq_slices() {
        let empty_u8: &[u8] = &[];
        assert!(empty_u8.ct_eq(empty_u8).is_true());
        assert!(empty_u8.ct_ne(empty_u8).is_false());

        let a: &[u8] = &[1, 2, 3, 4];
        let b: &[u8] = &[1, 2, 3, 4];
        let c: &[u8] = &[1, 2, 3, 5];
        let short: &[u8] = &[1, 2, 3];
        assert!(a.ct_eq(b).is_true());
        assert!(a.ct_ne(b).is_false());
        assert!(a.ct_eq(c).is_false());
        assert!(a.ct_ne(c).is_true());
        assert!(a.ct_eq(short).is_false());
        assert!(a.ct_ne(short).is_true());
        assert!(short.ct_eq(a).is_false());
        assert!(short.ct_ne(a).is_true());
        assert!(empty_u8.ct_eq(a).is_false());

        let empty_u64: &[u64] = &[];
        assert!(empty_u64.ct_eq(empty_u64).is_true());
        assert!(empty_u64.ct_ne(empty_u64).is_false());

        let a64: &[u64] = &[1, 2, 3];
        let b64: &[u64] = &[1, 2, 3];
        let c64: &[u64] = &[1, 2, 4];
        let short64: &[u64] = &[1, 2];
        assert!(a64.ct_eq(b64).is_true());
        assert!(a64.ct_ne(b64).is_false());
        assert!(a64.ct_eq(c64).is_false());
        assert!(a64.ct_ne(c64).is_true());
        assert!(a64.ct_eq(short64).is_false());
        assert!(a64.ct_ne(short64).is_true());
        assert!(short64.ct_eq(a64).is_false());
        assert!(short64.ct_ne(a64).is_true());
        assert!(empty_u64.ct_eq(a64).is_false());
    }
}
