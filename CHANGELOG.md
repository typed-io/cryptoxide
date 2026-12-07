# Unreleased

* add XChaCha20Poly1305 (draft-irtf-cfrg-xchacha), with the one-shot interface `chacha20poly1305::XChaCha20Poly1305`
  and the incremental interface through `chacha20poly1305::Context::new_xchacha`
* expose the `chacha20::hchacha` function, and add the `chacha20::XChaCha20` type alias
* make Choice::to_mask a bit more opaque using black_box to prevent a possible branch "optimisation"

# 0.6.8

* add SLH-DSA (FIPS 205) in the `slhdsa` module, under the new `slhdsa` feature, with the twelve
  standard parameter sets (SHA2 and SHAKE, 128/192/256 bits, `s` and `f` variants), the pure and
  pre hash (`HashSLH-DSA`) variants, and deterministic or hedged signing
* add constant time base16, base32 and base64. using standard hardcoded alphabets for now.

# 0.6.7

* mldsa: refactor prehash functionality, no changes
* set rust minimum version to 1.95 and edition to 2024
* sha3: remove `vec::from_elem` from padding, and by extension remove allocation in finalize.

# 0.6.6

* aes/aes-gcm: add x86/x86-64 optimise backend: AES-NI for the `aes` module and PCLMULQDQ for the GHASH authentication
* sha2-256: improve x86 backends (better scheduling, shani, misc optimisations, code cleanup)
* sha2-512: add x86 AVX2 and SSE4.1 multi-block backends
* sha1: add x86 shani backend

# 0.6.5

* add support for HMAC-SHA224 and HMAC-SHA384

# 0.6.4

* add ML-DSA (FIPS 204) in the `mldsa` module, with the three standard parameters set and some standardly defined hash methods

# 0.6.3

* add support for using an alternative 512 bits hash function with ed25519, through
  the new `_with` suffixed functions of the `ed25519` module (e.g. `signature_with`),
  and the ready-to-use `ed25519::blake2b` module for the BLAKE2b-512 variant.
  The existing SHA512 APIs are unchanged.
* add blake3 parallel module
* add AES-GCM one-shot and incremental interface
* add constant time Base32 (RFC 4648) encoding and decoding in the `constant_time::base32` module.

# 0.6.2

* add SHAKE128 and SHAKE256 extendable-output functions (XOF) in the `hashing::shake` module
* add ML-KEM (FIPS 203) in the `mlkem` module, with the three standard parameter
  sets ML-KEM-512, ML-KEM-768 and ML-KEM-1024, under the new `mlkem` feature
* add generic constant-time select/assign capability
* Refactor testing random generator to be sharable with other modules

# 0.6.1

* compilation on 32bits arm. also add tests for riscv

# 0.6.0

* the `digest` feature is not automatically built anymore, including all the hashing modules at the root of the directory. use the hashing submodule.
* the `mac` feature doesn't exist, and the mac module is gone
* hmac use method on Context now and the new Tag<N> output
* various internal reorganisation:
  * Allowing small feature based subset to be build better
  * making it less prones to spurious warnings

# 0.5.3

* Expose hsalsa (part of XSalsa)

# 0.5.2

* Add basic blake3 support. this implementation doesn't have any parallelisation capability yet
* Remove 32 bits Curve25519 support, all arch use 64bits now.
* Add poly1305 64 bits implementation
* Optimise Chacha engine to have 4-blocks backends, and add a aarch64 neon backend
* Fix SHA2-256 neon optimisation completely disabled by missing feature flag
* Add SHA2-512 neon optimisation
* Add SHA3/Keccak aarch64 optimisation using the ARMv8.2 SHA-3 crypto extensions
* Add AES-128 and AES-256 block cipher: constant-time fixsliced software backend, plus an aarch64 ARMv8 hardware backend using the AES crypto extensions

# 0.5.1

* Fix chacha benchmarks
* Fix some documentation warnings
* Expose the variable hash function (hprime) from argon2 under a doc hidden flag

# 0.5.0

* set edition to 2021
* Improve performance of Salsa by 3x and Chacha by 10x
* Clearly distinguish at the type level various variants of chacha:
    * Chacha as IETF (recommended)
    * Chacha as original paper (64 bits counters)
    * XChacha
* Distinguish at the type level Salsa and XSalsa

Breaking Changes:

* Chacha, Salsa and Poly1305 interface changes to expect fixed sized array instead of slice, for stronger type safety
  and less runtime error.
* `Chacha::new_xchacha20::<ROUNDS>()` is now `XChacha::<ROUNDS>::init()`
* `Salsa::new_salsa20::<ROUNDS>()` is now `XSalsa::<ROUNDS>::init()`

# 0.4.4

* fix legacy blake2b and blake2s `output_bits` interface returning a value 8 times bigger.

# 0.4.3

* add Argon2 support (RFC9106)
* compilation fixes without AVX flags

# 0.4.2

* add some extra odd size legacy blake2b contextes (and some missing one)

# 0.4.1

* add some extra legacy blake2b contextes between 256 and 384 bits

# 0.4.0

* add a new simpler and more individual APIs for hashing in hashing
* optimise and reorganise curve25519 and ed25519
* optimise various hashing algorithms: sha1, sha3, ripemd160

# 0.3.5

* Add some const qualifier in Sha1 and Sha2
* Revert partially some curve25519 interface changes

# 0.3.4

* Documentation and examples for all modules
* Unpublish some internals arithmetic from curve25519

# 0.3.3

* Add Scrypt
* Add SHA1 despite unsecure in hashing context, since it is still used a lot in other context

# 0.3.2

* Fix blake2 block size specified in bits instead of the expected value in bytes, that
  will result in bug when using with HMAC

# 0.3.1

* remove unnecessary inline attribute on macro (lint warning)

# 0.3.0

* remove SymmetricCipher trait in favor of using simple function associated with the cipher.
* remove Buffer abstraction
* cargo clippy pass

# 0.2.1

* fix bug in blake2 difference between `new_keyed` and `reset_with_key` when key is empty

# 0.2.0

* Rewrite and optimise Blake2 for AVX and AVX2
* Rewrite and optimise Sha2 for AVX and AVX2
* Optimise ChaCha for AVX and AVX2
* Rewrite SHA3 interface to have specific instance for each size

# 0.1.3

* Add salsa20
* CI related changes
* reformat modules

# 0.1.2

* Add incremental streaming interface for Chacha20Poly1305

# 0.1.1

* add some tests
* add CI
* code tweak in Chacha20Poly1305

# 0.1.0

* initial commit, source from dagenix/rust-crypto cleanup, streamlined for modern algorithms, fix to work with wasm
