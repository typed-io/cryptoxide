//! KMAC128 and KMAC256 as defined in [NIST SP 800-185, Section 4][spec].
//!
//! Pass an empty customization string (`b""`) when no customization is needed.
//! The tag length is part of the computation. Requesting a shorter tag gives
//! a different result from truncating a longer one.
//!
//! Choose a random secret key at least as long as the required security
//! strength. Fix the tag length in your protocol and compare [`Tag`] values
//! directly for constant-time verification.
//!
//! ```
//! use cryptoxide::kmac::{Kmac128, Tag, kmac128};
//!
//! let key = [0x42; 32];
//! let tag: Tag<32> = kmac128(&key, b"my message", b"example");
//!
//! let mut context = Kmac128::new(&key, b"example");
//! context.update(b"my ");
//! context.update(b"message");
//! assert!(context.finalize::<32>() == tag);
//! ```
//!
//! [spec]: https://doi.org/10.6028/NIST.SP.800-185

use crate::constant_time::{Choice, CtEqual};
use crate::hashing::sha3::CShake;

/// An `N`-byte KMAC tag. Both `==` and [`CtEqual`] compare tags in constant time.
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

// Minimal big-endian representation of a bit length, including one byte
// for zero. Widen before multiplying so a slice length cannot overflow.
fn encode_bit_length(bytes: usize, buf: &mut [u8; 16]) -> &[u8] {
    let bits = (bytes as u128) * 8;
    *buf = bits.to_be_bytes();
    &buf[(bits.max(1).leading_zeros() / 8) as usize..]
}

// Absorb bytepad(encode_string(s1) || ... || encode_string(sn), rate).
fn bytepad<const S: usize>(sponge: &mut CShake<S>, strings: &[&[u8]]) {
    // Both cSHAKE rates (168 and 136 bytes) fit in one byte.
    sponge.process(&[1, sponge.rate() as u8]);
    let mut buf = [0; 16];
    for string in strings {
        let encoded = encode_bit_length(string.len(), &mut buf);
        sponge.process(&[encoded.len() as u8]);
        sponge.process(encoded);
        sponge.process(string);
    }
    sponge.pad_to_block();
}

macro_rules! kmac_impl {
    ($name:ident, $oneshot:ident, $security:literal) => {
        #[doc = concat!("KMAC", $security, " message authentication context.")]
        #[derive(Clone)]
        pub struct $name(CShake<{ $security / 8 }>);

        impl $name {
            /// Initialize with a secret key and an optional customization string.
            /// Use `b""` for no customization.
            pub fn new(key: &[u8], customization: &[u8]) -> Self {
                let mut sponge = CShake::new();
                bytepad(&mut sponge, &[b"KMAC", customization]);
                bytepad(&mut sponge, &[key]);
                Self(sponge)
            }

            /// Append message bytes. This may be called multiple times.
            pub fn update(&mut self, message: &[u8]) {
                self.0.process(message);
            }

            /// Consume the context and return an `N`-byte authentication tag.
            pub fn finalize<const N: usize>(self) -> Tag<N> {
                let mut out = [0; N];
                self.finalize_at(&mut out);
                Tag(out)
            }

            /// Consume the context and write a tag of exactly `out.len()` bytes.
            pub fn finalize_at(mut self, out: &mut [u8]) {
                // KMAC appends right_encode(L), where L is in bits.
                let mut buf = [0; 16];
                let encoded = encode_bit_length(out.len(), &mut buf);
                self.0.process(encoded);
                self.0.process(&[encoded.len() as u8]);
                self.0.output(out);
            }
        }

        #[doc = concat!("Compute an `N`-byte KMAC", $security, " tag in one call.")]
        pub fn $oneshot<const N: usize>(
            key: &[u8],
            message: &[u8],
            customization: &[u8],
        ) -> Tag<N> {
            let mut context = $name::new(key, customization);
            context.update(message);
            context.finalize()
        }
    };
}

kmac_impl!(Kmac128, kmac128, 128);
kmac_impl!(Kmac256, kmac256, 256);

#[cfg(test)]
mod tests {
    use super::*;

    // NIST SP 800-185 KMAC samples 1–6.
    // https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/KMAC_samples.pdf
    const CUSTOM: &[u8] = b"My Tagged Application";

    #[test]
    fn nist_kmac128() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
        let message: [u8; 200] = core::array::from_fn(|i| i as u8);
        let samples = [
            (
                &message[..4],
                b"" as &[u8],
                [
                    0xe5, 0x78, 0x0b, 0x0d, 0x3e, 0xa6, 0xf7, 0xd3, 0xa4, 0x29, 0xc5, 0x70, 0x6a,
                    0xa4, 0x3a, 0x00, 0xfa, 0xdb, 0xd7, 0xd4, 0x96, 0x28, 0x83, 0x9e, 0x31, 0x87,
                    0x24, 0x3f, 0x45, 0x6e, 0xe1, 0x4e,
                ],
            ),
            (
                &message[..4],
                CUSTOM,
                [
                    0x3b, 0x1f, 0xba, 0x96, 0x3c, 0xd8, 0xb0, 0xb5, 0x9e, 0x8c, 0x1a, 0x6d, 0x71,
                    0x88, 0x8b, 0x71, 0x43, 0x65, 0x1a, 0xf8, 0xba, 0x0a, 0x70, 0x70, 0xc0, 0x97,
                    0x9e, 0x28, 0x11, 0x32, 0x4a, 0xa5,
                ],
            ),
            (
                &message[..],
                CUSTOM,
                [
                    0x1f, 0x5b, 0x4e, 0x6c, 0xca, 0x02, 0x20, 0x9e, 0x0d, 0xcb, 0x5c, 0xa6, 0x35,
                    0xb8, 0x9a, 0x15, 0xe2, 0x71, 0xec, 0xc7, 0x60, 0x07, 0x1d, 0xfd, 0x80, 0x5f,
                    0xaa, 0x38, 0xf9, 0x72, 0x92, 0x30,
                ],
            ),
        ];

        for (data, custom, expected) in samples {
            assert_eq!(kmac128::<32>(&key, data, custom).0, expected);
            let mut context = Kmac128::new(&key, custom);
            for chunk in data.chunks(3) {
                context.update(chunk);
            }
            let mut out = [0; 32];
            context.finalize_at(&mut out);
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn nist_kmac256() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
        let message: [u8; 200] = core::array::from_fn(|i| i as u8);
        let samples = [
            (
                &message[..4],
                CUSTOM,
                [
                    0x20, 0xc5, 0x70, 0xc3, 0x13, 0x46, 0xf7, 0x03, 0xc9, 0xac, 0x36, 0xc6, 0x1c,
                    0x03, 0xcb, 0x64, 0xc3, 0x97, 0x0d, 0x0c, 0xfc, 0x78, 0x7e, 0x9b, 0x79, 0x59,
                    0x9d, 0x27, 0x3a, 0x68, 0xd2, 0xf7, 0xf6, 0x9d, 0x4c, 0xc3, 0xde, 0x9d, 0x10,
                    0x4a, 0x35, 0x16, 0x89, 0xf2, 0x7c, 0xf6, 0xf5, 0x95, 0x1f, 0x01, 0x03, 0xf3,
                    0x3f, 0x4f, 0x24, 0x87, 0x10, 0x24, 0xd9, 0xc2, 0x77, 0x73, 0xa8, 0xdd,
                ],
            ),
            (
                &message[..],
                b"",
                [
                    0x75, 0x35, 0x8c, 0xf3, 0x9e, 0x41, 0x49, 0x4e, 0x94, 0x97, 0x07, 0x92, 0x7c,
                    0xee, 0x0a, 0xf2, 0x0a, 0x3f, 0xf5, 0x53, 0x90, 0x4c, 0x86, 0xb0, 0x8f, 0x21,
                    0xcc, 0x41, 0x4b, 0xcf, 0xd6, 0x91, 0x58, 0x9d, 0x27, 0xcf, 0x5e, 0x15, 0x36,
                    0x9c, 0xbb, 0xff, 0x8b, 0x9a, 0x4c, 0x2e, 0xb1, 0x78, 0x00, 0x85, 0x5d, 0x02,
                    0x35, 0xff, 0x63, 0x5d, 0xa8, 0x25, 0x33, 0xec, 0x6b, 0x75, 0x9b, 0x69,
                ],
            ),
            (
                &message[..],
                CUSTOM,
                [
                    0xb5, 0x86, 0x18, 0xf7, 0x1f, 0x92, 0xe1, 0xd5, 0x6c, 0x1b, 0x8c, 0x55, 0xdd,
                    0xd7, 0xcd, 0x18, 0x8b, 0x97, 0xb4, 0xca, 0x4d, 0x99, 0x83, 0x1e, 0xb2, 0x69,
                    0x9a, 0x83, 0x7d, 0xa2, 0xe4, 0xd9, 0x70, 0xfb, 0xac, 0xfd, 0xe5, 0x00, 0x33,
                    0xae, 0xa5, 0x85, 0xf1, 0xa2, 0x70, 0x85, 0x10, 0xc3, 0x2d, 0x07, 0x88, 0x08,
                    0x01, 0xbd, 0x18, 0x28, 0x98, 0xfe, 0x47, 0x68, 0x76, 0xfc, 0x89, 0x65,
                ],
            ),
        ];

        for (data, custom, expected) in samples {
            assert_eq!(kmac256::<64>(&key, data, custom).0, expected);
            let mut context = Kmac256::new(&key, custom);
            for chunk in data.chunks(3) {
                context.update(chunk);
            }
            let mut out = [0; 64];
            context.finalize_at(&mut out);
            assert_eq!(out, expected);
        }
    }

    // Both bytepad inputs exactly fill one rate block, so neither needs
    // an extra block. The empty message and 16-byte tag also exercise a
    // single-byte encoded output bit length. Checked against OpenSSL 3.
    #[test]
    fn bytepad_exact_block() {
        let key: [u8; 163] = core::array::from_fn(|i| i as u8);
        assert_eq!(
            kmac128::<16>(&key, b"", &[b'C'; 157]).0,
            [
                0x8d, 0xaa, 0x46, 0xae, 0x41, 0x47, 0x6f, 0x68, 0x4d, 0xa8, 0x5d, 0xf0, 0x7f, 0xd5,
                0x64, 0x9c,
            ]
        );
        assert_eq!(
            kmac256::<16>(&key[..131], b"", &[b'C'; 125]).0,
            [
                0x05, 0x24, 0xcb, 0x0d, 0xe4, 0xee, 0x76, 0x2f, 0xff, 0x7a, 0x33, 0xfd, 0x70, 0xcc,
                0x4f, 0x50,
            ]
        );
    }
}
