//! Implements the Hash Message Authentication Code (HMAC)
//!
//! # Examples
//!
//! HMAC-SHA256 using a 16 bytes key and the incremental interface:
//!
//! ```
//! use cryptoxide::{hashing::sha2::Sha256, hmac};
//!
//! let key = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];
//! let mut context = hmac::Context::<Sha256>::new(&key);
//! context.update(b"my ");
//! context.update(b"message");
//! let mac = context.finalize();
//! ```
//!
//! or using the more concise one-shot interface:
//!
//! ```
//! use cryptoxide::{hashing::sha2::Sha256, hmac::hmac};
//!
//! let key = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];
//! let mac = hmac::<Sha256>(&key, b"my message");
//! ```
//!

#![allow(missing_docs)]

use crate::constant_time::{Choice, CtEqual};
use crate::cryptoutil::zero;
use core::convert::TryFrom;

// HMAC is implemented using the following operations:
//
// HMAC(K, m) = H( (K' ⊕ opad) || H( (K' ⊕ ipad) || m ) )
// where
//   K' = H(K) if length K > block size
//      | K    otherwise
//   H is a cryptographic hash function
//   m is the message to be authenticated
//   K is the secret key
//   K' is a block-sized key derived from the secret key, K; either by padding to the right with 0s up to the block size, or by hashing down to less than or equal to the block size first and then padding to the right with zeros
//   || denotes concatenation
//   ⊕ denotes bitwise exclusive or (XOR)
//   opad is the block-sized outer padding, consisting of repeated bytes valued 0x5c
//   ipad is the block-sized inner padding, consisting of repeated bytes valued 0x36

macro_rules! init_key {
    ($key:ident, $new:expr, $digest_len:path, $block_size:path) => {{
        const OPAD: u8 = 0x5c;
        const IPAD: u8 = 0x36;

        assert!($digest_len <= $block_size);

        let mut k = [0u8; $block_size];
        let mut mix = [0u8; $block_size];
        let mut digest_out = [0u8; $digest_len];

        let mut inner_ctx = $new;
        let mut outer_ctx = $new;

        // set k' either as a hash of the key or as the key itself.
        if $key.len() <= $block_size {
            k[0..$key.len()].copy_from_slice($key)
        } else {
            // use inner_ctx to just hash into k
            let k_as_digestlen =
                <&mut [u8; $digest_len]>::try_from(&mut k[0..$digest_len]).unwrap();
            inner_ctx.update_mut($key);
            let b = inner_ctx.finalize_reset();
            k_as_digestlen.copy_from_slice(&b);
        }

        // input the keyed-ipad in the inner-context (the one hashing the message)
        for (m, k_byte) in mix.iter_mut().zip(k.iter()) {
            *m = k_byte ^ IPAD;
        }
        inner_ctx.update_mut(&mix);

        // input the keyed-opad in the outer-context (the one hashing the final result)
        for (m, k_byte) in mix.iter_mut().zip(k.iter()) {
            *m = k_byte ^ OPAD;
        }
        outer_ctx.update_mut(&mix);

        // zero the objects
        zero(&mut k);
        zero(&mut mix);
        zero(&mut digest_out);

        (inner_ctx, outer_ctx)
    }};
}

macro_rules! algorithm_impl {
    ($name:ident, $module:ident, $context_new:ident) => {
        impl Algorithm for crate::hashing::$module::$name {
            const BLOCK_SIZE: usize = crate::hashing::$module::$name::BLOCK_BYTES;
            const OUTPUT_SIZE: usize = crate::hashing::$module::$name::OUTPUT_BITS / 8;

            type Context = crate::hashing::$module::$context_new;
            type Output = [u8; Self::OUTPUT_SIZE];
            type MacOutput = Tag<{ Self::OUTPUT_SIZE }>;

            fn init(key: &[u8]) -> (Self::Context, Self::Context) {
                init_key!(
                    key,
                    crate::hashing::$module::$context_new::new(),
                    Self::OUTPUT_SIZE,
                    Self::BLOCK_SIZE
                )
            }
            fn update(_context: &mut Self::Context, _input: &[u8]) {
                _context.update_mut(_input);
            }
            fn finalize(_context: &mut Self::Context) -> Self::MacOutput {
                Tag(_context.finalize_reset())
            }
            fn finalize_at(_context: &mut Self::Context, out: &mut [u8]) {
                let output = _context.finalize_reset();
                out.copy_from_slice(&output)
            }
            fn feed(context: &mut Self::Context, other: &mut Self::Context) {
                let output = other.finalize_reset();
                context.update_mut(&output);
            }
        }
    };
}

/// Algorithm defined to do HMAC
pub trait Algorithm {
    const BLOCK_SIZE: usize;
    const OUTPUT_SIZE: usize;

    type Context: Clone;

    // Output and MacOutput should not be needed, but there's current compiler
    // limitation in composing the associated type and the constants
    type Output;
    type MacOutput;

    fn init(key: &[u8]) -> (Self::Context, Self::Context);
    fn update(context: &mut Self::Context, input: &[u8]);
    fn feed(context: &mut Self::Context, other: &mut Self::Context);
    fn finalize(context: &mut Self::Context) -> Self::MacOutput;
    fn finalize_at(_context: &mut Self::Context, out: &mut [u8]);
}

#[cfg(feature = "sha1")]
algorithm_impl!(Sha1, sha1, Context);

#[cfg(feature = "sha2")]
algorithm_impl!(Sha224, sha2, Context224);

#[cfg(feature = "sha2")]
algorithm_impl!(Sha256, sha2, Context256);

#[cfg(feature = "sha2")]
algorithm_impl!(Sha384, sha2, Context384);

#[cfg(feature = "sha2")]
algorithm_impl!(Sha512, sha2, Context512);

#[cfg(feature = "sha3")]
algorithm_impl!(Sha3_224, sha3, Context224);

#[cfg(feature = "sha3")]
algorithm_impl!(Sha3_256, sha3, Context256);

#[cfg(feature = "sha3")]
algorithm_impl!(Sha3_384, sha3, Context384);

#[cfg(feature = "sha3")]
algorithm_impl!(Sha3_512, sha3, Context512);

/// HMAC context parametrized by the hashing function
///
/// It is composed of 2 hashing contextes, and the construction
/// is meant to hide the initial key from its context, by forcing
/// the key component to be processed by an initial compress step
/// rendering the key not recoverable from the context memory.
///
/// It may not be true for every type of hashing context, specially if they
/// have a buffering / last buffer capability.
pub struct Context<A: Algorithm> {
    inner: A::Context,
    outer: A::Context,
}

impl<A: Algorithm> Clone for Context<A> {
    fn clone(&self) -> Self {
        Context {
            inner: self.inner.clone(),
            outer: self.outer.clone(),
        }
    }
}

/// HMAC Tag with the number of bytes associated as const type parameter
///
/// This type is equiped with a constant time equality, either using the constant time
/// trait (`CtEqual`) but also using the standard equality trait (`Eq`), so
/// if this is used in a equality check it doesn't leak timing information.
///
/// The inner component of the tag, an array of bytes, is exposed publicly
/// and the `Tag` type can be constructed from the component.
pub struct Tag<const N: usize>(pub [u8; N]);

impl<'a, const N: usize> From<&'a Tag<N>> for &'a [u8] {
    fn from(tag: &'a Tag<N>) -> Self {
        &tag.0
    }
}

impl<const N: usize> AsRef<[u8; N]> for Tag<N> {
    fn as_ref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> AsMut<[u8; N]> for Tag<N> {
    fn as_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> CtEqual for &Tag<N> {
    fn ct_eq(self, other: Self) -> Choice {
        self.0.ct_eq(&other.0)
    }

    fn ct_ne(self, other: Self) -> Choice {
        self.0.ct_ne(&other.0)
    }
}

impl<const N: usize> PartialEq for Tag<N> {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).is_true()
    }
}

impl<const N: usize> Eq for Tag<N> {}

impl<H: Algorithm> Context<H> {
    pub(crate) fn output_bytes(&self) -> usize {
        H::OUTPUT_SIZE
    }

    /// Create a new HMAC context instance with the given key
    ///
    /// The key to use can be any sequence of bytes
    pub fn new(key: &[u8]) -> Self {
        let (inner, outer) = H::init(key);
        Self { inner, outer }
    }

    /// Update the context with message
    ///
    /// This can be called multiple times
    pub fn update(&mut self, message: &[u8]) {
        H::update(&mut self.inner, message)
    }

    /// Finalize the context and get the associated HMAC Tag output
    pub fn finalize(mut self) -> H::MacOutput {
        H::feed(&mut self.outer, &mut self.inner);
        H::finalize(&mut self.outer)
    }

    /// Finalize the context and get the associated HMAC Tag output
    pub fn finalize_at(&mut self, out: &mut [u8]) {
        H::feed(&mut self.outer, &mut self.inner);
        H::finalize_at(&mut self.outer, out)
    }
}

/// Generate a HMAC Tag for a given key and message
///
/// ```
/// # #[cfg(feature = "sha2")]
/// use cryptoxide::{hashing::sha2::Sha256, hmac::hmac};
///
/// # #[cfg(feature = "sha2")]
/// hmac::<Sha256>(&[1,2,3], b"message");
/// ```
pub fn hmac<D: Algorithm>(key: &[u8], message: &[u8]) -> D::MacOutput {
    let mut context: Context<D> = Context::new(key);
    context.update(message);
    context.finalize()
}

#[cfg(all(test, feature = "sha2"))]
mod test {
    use crate::hmac;

    struct Test {
        key: &'static [u8],
        data: &'static [u8],
        expected: &'static [u8],
    }

    // Test vectors from: http://tools.ietf.org/html/rfc2104

    fn tests() -> [Test; 3] {
        [
            Test {
                key: &[
                    11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11,
                ],
                data: b"Hi There",
                expected: &[
                    0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf,
                    0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9,
                    0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
                ],
            },
            Test {
                key: b"Jefe",
                data: b"what do ya want for nothing?",
                expected: &[
                    0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08,
                    0x95, 0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec,
                    0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
                ],
            },
            Test {
                key: &[
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                ],
                data: &[
                    0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
                    0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
                    0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
                    0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd,
                ],
                expected: &[
                    0x77, 0x3e, 0xa9, 0x1e, 0x36, 0x80, 0x0e, 0x46, 0x85, 0x4d, 0xb8, 0xeb, 0xd0,
                    0x91, 0x81, 0xa7, 0x29, 0x59, 0x09, 0x8b, 0x3e, 0xf8, 0xc1, 0x22, 0xd9, 0x63,
                    0x55, 0x14, 0xce, 0xd5, 0x65, 0xfe,
                ],
            },
        ]
    }

    use crate::constant_time::CtEqual;

    #[test]
    fn hmac_sha256() {
        use crate::hashing::sha2::Sha256;

        for t in tests().iter() {
            let mut h: hmac::Context<Sha256> = hmac::Context::new(&t.key[..]);
            h.update(&t.data[..]);
            let output = h.finalize();

            let expected_tag_data: [u8; 32] = *<&[u8; 32]>::try_from(t.expected).unwrap();
            let expected_tag = hmac::Tag(expected_tag_data);

            // compare ct_eq directly
            assert!(&output.ct_eq(&expected_tag).is_true());
            // compare the tag equality with Eq which is implemneted using ct_eq
            assert!(&output == &expected_tag);
            // compare the byte raw
            assert_eq!(&output.0[..], &t.expected[..]);
        }
    }
}

#[cfg(all(test, feature = "sha3"))]
mod test_sha3 {
    use crate::hashing::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
    use crate::hmac;

    // NIST HMAC-SHA3 samples 1–3 (short, block-sized and long keys).
    // https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
    fn check<H, const N: usize>(block_size: usize, expected: [[u8; N]; 3])
    where
        H: hmac::Algorithm<MacOutput = hmac::Tag<N>>,
    {
        assert_eq!(H::BLOCK_SIZE, block_size);

        // All keys are prefixes of 00 01 02 ... ab.
        let key: [u8; 172] = core::array::from_fn(|i| i as u8);
        let cases = [
            (N, b"Sample message for keylen<blocklen"),
            (block_size, b"Sample message for keylen=blocklen"),
            (block_size + N, b"Sample message for keylen>blocklen"),
        ];

        for ((len, data), tag) in cases.into_iter().zip(expected) {
            let key = &key[..len];
            assert_eq!(hmac::hmac::<H>(key, data).0, tag);

            let mut context = hmac::Context::<H>::new(key);
            context.update(&data[..16]);
            context.update(&data[16..]);
            assert_eq!(context.finalize().0, tag);
        }
    }

    #[test]
    fn hmac_sha3_224() {
        check::<Sha3_224, 28>(
            144,
            [
                [
                    0x33, 0x2c, 0xfd, 0x59, 0x34, 0x7f, 0xdb, 0x8e, 0x57, 0x6e, 0x77, 0x26, 0x0b,
                    0xe4, 0xab, 0xa2, 0xd6, 0xdc, 0x53, 0x11, 0x7b, 0x3b, 0xfb, 0x52, 0xc6, 0xd1,
                    0x8c, 0x04,
                ],
                [
                    0xd8, 0xb7, 0x33, 0xbc, 0xf6, 0x6c, 0x64, 0x4a, 0x12, 0x32, 0x3d, 0x56, 0x4e,
                    0x24, 0xdc, 0xf3, 0xfc, 0x75, 0xf2, 0x31, 0xf3, 0xb6, 0x79, 0x68, 0x35, 0x91,
                    0x00, 0xc7,
                ],
                [
                    0x07, 0x86, 0x95, 0xee, 0xcc, 0x22, 0x7c, 0x63, 0x6a, 0xd3, 0x1d, 0x06, 0x3a,
                    0x15, 0xdd, 0x05, 0xa7, 0xe8, 0x19, 0xa6, 0x6e, 0xc6, 0xd8, 0xde, 0x1e, 0x19,
                    0x3e, 0x59,
                ],
            ],
        );
    }

    #[test]
    fn hmac_sha3_256() {
        check::<Sha3_256, 32>(
            136,
            [
                [
                    0x4f, 0xe8, 0xe2, 0x02, 0xc4, 0xf0, 0x58, 0xe8, 0xdd, 0xdc, 0x23, 0xd8, 0xc3,
                    0x4e, 0x46, 0x73, 0x43, 0xe2, 0x35, 0x55, 0xe2, 0x4f, 0xc2, 0xf0, 0x25, 0xd5,
                    0x98, 0xf5, 0x58, 0xf6, 0x72, 0x05,
                ],
                [
                    0x68, 0xb9, 0x4e, 0x2e, 0x53, 0x8a, 0x9b, 0xe4, 0x10, 0x3b, 0xeb, 0xb5, 0xaa,
                    0x01, 0x6d, 0x47, 0x96, 0x1d, 0x4d, 0x1a, 0xa9, 0x06, 0x06, 0x13, 0x13, 0xb5,
                    0x57, 0xf8, 0xaf, 0x2c, 0x3f, 0xaa,
                ],
                [
                    0x9b, 0xcf, 0x2c, 0x23, 0x8e, 0x23, 0x5c, 0x3c, 0xe8, 0x84, 0x04, 0xe8, 0x13,
                    0xbd, 0x2f, 0x3a, 0x97, 0x18, 0x5a, 0xc6, 0xf2, 0x38, 0xc6, 0x3d, 0x62, 0x29,
                    0xa0, 0x0b, 0x07, 0x97, 0x42, 0x58,
                ],
            ],
        );
    }

    #[test]
    fn hmac_sha3_384() {
        check::<Sha3_384, 48>(
            104,
            [
                [
                    0xd5, 0x88, 0xa3, 0xc5, 0x1f, 0x3f, 0x2d, 0x90, 0x6e, 0x82, 0x98, 0xc1, 0x19,
                    0x9a, 0xa8, 0xff, 0x62, 0x96, 0x21, 0x81, 0x27, 0xf6, 0xb3, 0x8a, 0x90, 0xb6,
                    0xaf, 0xe2, 0xc5, 0x61, 0x77, 0x25, 0xbc, 0x99, 0x98, 0x7f, 0x79, 0xb2, 0x2a,
                    0x55, 0x7b, 0x65, 0x20, 0xdb, 0x71, 0x0b, 0x7f, 0x42,
                ],
                [
                    0xa2, 0x7d, 0x24, 0xb5, 0x92, 0xe8, 0xc8, 0xcb, 0xf6, 0xd4, 0xce, 0x6f, 0xc5,
                    0xbf, 0x62, 0xd8, 0xfc, 0x98, 0xbf, 0x2d, 0x48, 0x66, 0x40, 0xd9, 0xeb, 0x80,
                    0x99, 0xe2, 0x40, 0x47, 0x83, 0x7f, 0x5f, 0x3b, 0xff, 0xbe, 0x92, 0xdc, 0xce,
                    0x90, 0xb4, 0xed, 0x5b, 0x1e, 0x7e, 0x44, 0xfa, 0x90,
                ],
                [
                    0xe5, 0xae, 0x4c, 0x73, 0x9f, 0x45, 0x52, 0x79, 0x36, 0x8e, 0xbf, 0x36, 0xd4,
                    0xf5, 0x35, 0x4c, 0x95, 0xaa, 0x18, 0x4c, 0x89, 0x9d, 0x38, 0x70, 0xe4, 0x60,
                    0xeb, 0xc2, 0x88, 0xef, 0x1f, 0x94, 0x70, 0x05, 0x3f, 0x73, 0xf7, 0xc6, 0xda,
                    0x2a, 0x71, 0xbc, 0xae, 0xc3, 0x8c, 0xe7, 0xd6, 0xac,
                ],
            ],
        );
    }

    #[test]
    fn hmac_sha3_512() {
        check::<Sha3_512, 64>(
            72,
            [
                [
                    0x4e, 0xfd, 0x62, 0x9d, 0x6c, 0x71, 0xbf, 0x86, 0x16, 0x26, 0x58, 0xf2, 0x99,
                    0x43, 0xb1, 0xc3, 0x08, 0xce, 0x27, 0xcd, 0xfa, 0x6d, 0xb0, 0xd9, 0xc3, 0xce,
                    0x81, 0x76, 0x3f, 0x9c, 0xbc, 0xe5, 0xf7, 0xeb, 0xe9, 0x86, 0x80, 0x31, 0xdb,
                    0x1a, 0x8f, 0x8e, 0xb7, 0xb6, 0xb9, 0x5e, 0x5c, 0x5e, 0x3f, 0x65, 0x7a, 0x89,
                    0x96, 0xc8, 0x6a, 0x2f, 0x65, 0x27, 0xe3, 0x07, 0xf0, 0x21, 0x31, 0x96,
                ],
                [
                    0x54, 0x4e, 0x25, 0x7e, 0xa2, 0xa3, 0xe5, 0xea, 0x19, 0xa5, 0x90, 0xe6, 0xa2,
                    0x4b, 0x72, 0x4c, 0xe6, 0x32, 0x77, 0x57, 0x72, 0x3f, 0xe2, 0x75, 0x1b, 0x75,
                    0xbf, 0x00, 0x7d, 0x80, 0xf6, 0xb3, 0x60, 0x74, 0x4b, 0xf1, 0xb7, 0xa8, 0x8e,
                    0xa5, 0x85, 0xf9, 0x76, 0x5b, 0x47, 0x91, 0x19, 0x76, 0xd3, 0x19, 0x1c, 0xf8,
                    0x3c, 0x03, 0x9f, 0x5f, 0xfa, 0xb0, 0xd2, 0x9c, 0xc9, 0xd9, 0xb6, 0xda,
                ],
                [
                    0x5f, 0x46, 0x4f, 0x5e, 0x5b, 0x78, 0x48, 0xe3, 0x88, 0x5e, 0x49, 0xb2, 0xc3,
                    0x85, 0xf0, 0x69, 0x49, 0x85, 0xd0, 0xe3, 0x89, 0x66, 0x24, 0x2d, 0xc4, 0xa5,
                    0xfe, 0x3f, 0xea, 0x4b, 0x37, 0xd4, 0x6b, 0x65, 0xce, 0xce, 0xd5, 0xdc, 0xf5,
                    0x94, 0x38, 0xdd, 0x84, 0x0b, 0xab, 0x22, 0x26, 0x9f, 0x0b, 0xa7, 0xfe, 0xbd,
                    0xb9, 0xfc, 0xf7, 0x46, 0x02, 0xa3, 0x56, 0x66, 0xb2, 0xa3, 0x29, 0x15,
                ],
            ],
        );
    }
}
