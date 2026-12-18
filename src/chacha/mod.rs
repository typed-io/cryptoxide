//! ChaCha Stream Cipher -- Engine implementation
//!
//! Implementation of [ChaCha spec](https://www.rfc-editor.org/info/rfc7539)
//! which is a fast and lean stream cipher.
//!
//! The maximum amount of data to be processed by a single instance of a ChaCha
//! Context, is 256Gb (due to the 32 bits counter). Note that this is not
//! enforced by the context, and using a context to process more than 256Gb of
//! data would be insecure.
//!
//! The Engine is parametrized with the number of rounds to execute, which is
//! enforced by assertion to be either 8, 12 or 20.
//!
//! Note that with stream cipher, there's only one operation [`ChaChaEngine::<N>::process`]
//! and its variant [`ChaChaEngine::<N>::process_mut`] instead of the typical
//! cipher operation encrypt and decrypt.
//!

#[cfg(any(
    not(any(
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            any(target_feature = "sse2", target_feature = "avx2")
        ),
        all(target_arch = "aarch64", target_feature = "neon"),
    )),
    test,
))]
mod reference;

#[cfg(not(any(
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        any(target_feature = "sse2", target_feature = "avx2")
    ),
    all(target_arch = "aarch64", target_feature = "neon"),
)))]
pub(crate) type ChaChaEngine<const R: usize> = reference::State<R>;

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2",
))]
mod sse2;

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    target_feature = "sse2",
))]
pub(crate) type ChaChaEngine<const R: usize> = sse2::State<R>;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod aarch64;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub(crate) type ChaChaEngine<const R: usize> = aarch64::State<R>;

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_backend_matches_reference<const R: usize>(key: &[u8], nonce: &[u8]) {
        let mut engine = ChaChaEngine::<R>::init(key, nonce);
        let mut ref_state = reference::State::<R>::init(key, nonce);

        // Single block output
        let mut eng_blk = engine.clone();
        eng_blk.rounds();
        eng_blk.add_back(&engine);
        let mut eng_out = [0u8; 64];
        eng_blk.output_bytes(&mut eng_out);

        let mut ref_blk = ref_state.clone();
        ref_blk.rounds();
        ref_blk.add_back(&ref_state);
        let mut ref_out = [0u8; 64];
        ref_blk.output_bytes(&mut ref_out);
        assert_eq!(eng_out, ref_out);

        // HChaCha output (rounds without add_back, words 0..4 and 12..16)
        let mut eng_h = engine.clone();
        eng_h.rounds();
        let mut eng_ad = [0u8; 32];
        eng_h.output_ad_bytes(&mut eng_ad);

        let mut ref_h = ref_state.clone();
        ref_h.rounds();
        let mut ref_ad = [0u8; 32];
        ref_h.output_ad_bytes(&mut ref_ad);
        assert_eq!(eng_ad, ref_ad);

        // keystream4 (4 blocks)
        let mut eng_ks4 = [0u8; 256];
        let mut ref_ks4 = [0u8; 256];
        engine.keystream4(&mut eng_ks4);
        ref_state.keystream4(&mut ref_ks4);
        assert_eq!(eng_ks4, ref_ks4);

        // set_counter + increment + increment64 across 32-bit wrap
        engine.set_counter(u32::MAX - 1);
        ref_state.set_counter(u32::MAX - 1);
        engine.increment();
        ref_state.increment();
        engine.increment64();
        ref_state.increment64();

        let mut eng_after = engine.clone();
        eng_after.rounds();
        eng_after.add_back(&engine);
        eng_after.output_bytes(&mut eng_out);

        let mut ref_after = ref_state.clone();
        ref_after.rounds();
        ref_after.add_back(&ref_state);
        ref_after.output_bytes(&mut ref_out);
        assert_eq!(eng_out, ref_out);
    }

    #[test]
    fn backend_matches_reference() {
        let key16: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ 0x5a);
        let key32: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(31) ^ 0xa5);
        let nonce8: [u8; 8] = core::array::from_fn(|i| (i as u8).wrapping_add(1));
        let nonce12: [u8; 12] = core::array::from_fn(|i| (i as u8).wrapping_add(0x10));
        let nonce16: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_add(0x20));

        for key in [&key16[..], &key32[..]] {
            for nonce in [&nonce8[..], &nonce12[..], &nonce16[..]] {
                assert_backend_matches_reference::<8>(key, nonce);
                assert_backend_matches_reference::<12>(key, nonce);
                assert_backend_matches_reference::<20>(key, nonce);
            }
        }
    }
}
