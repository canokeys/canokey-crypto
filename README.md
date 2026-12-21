# canokey-crypto

CanoKey's C cryptography library exposes public APIs in [include/](include/).
It provides symmetric ciphers, RSA, elliptic-curve cryptography, ML-DSA,
ML-KEM, hashes, HMAC, and secure zeroization.

The [Rust interface](rust/README.md) provides optional `no_std` capability
traits and a native provider. The executable selects and links the C backend.

## Build and test

Initialize the recursive submodules from the library checkout, then build with
CMake. The default build uses TF-PSA-Crypto and requires Python 3 with
`jinja2` and `jsonschema` to generate its driver wrappers. The Ed448 and
X448 software backends require OpenSSL 1.1.1 or newer.

```sh
git submodule update --init --recursive
cmake -S . -B build
cmake --build build
```

Build outside the source tree. CMake copies TF-PSA-Crypto into
`_deps/tf-psa-crypto-src` under the build directory and applies the Ed25519
patch there. Reconfiguration replaces this generated copy. The original
submodule stays untouched, including any patch applied by an older build.

For the [Rust provider example](rust/crypto-native/examples/interop.rs),
follow the [standalone host check](rust/README.md#standalone-host-check).

A platform build can set `USE_MBEDCRYPTO=OFF` to omit TF-PSA-Crypto and the
software PQ backends. `USE_OPENSSL_CURVE448` defaults to the value of
`USE_MBEDCRYPTO` and controls the software Ed448 and X448 backends.
`USE_PLATFORM_KECCAK_P1600=ON` selects a platform-provided permutation.

The standalone tests require CMocka. They include RFC Curve448 vectors and
independent known-answer checks for all supported ML-DSA and ML-KEM parameter
sets. With tests enabled, `TEST_WITH_MBEDCRYPTO=OFF` skips the optional
cross-validation tests.

```sh
cmake -S . -B build -DENABLE_CRYPTO_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## API contracts

- Public-key IDs in [algo.h](include/algo.h) match CanoKey Core's platform
  ABI and persisted key records. Use the named constants. The length tables
  cover IDs below `KEY_TYPE_PKC_END`. A zero signature length indicates a
  key type that cannot sign.
- Use `ecc_generate` or `ecc_complete_key` to obtain Curve448 public keys.
  Ed448 uses a 57-byte seed and signs messages through `ecc_sign` using pure
  Ed448 with an empty context. X448 uses a 56-byte little-endian scalar and
  peer public key through `ecdh`, which rejects an all-zero shared secret.
- Hash, HMAC, and SHAKE streaming operations use caller-owned state. When
  overriding a stateful API, replace the matching family of functions and
  preserve the public signatures and context layout expected by the caller.

## Post-quantum backends

The default software build wraps mldsa-native for ML-DSA-44/65/87 and
mlkem-native for ML-KEM-512/768/1024. The wrappers expose weak symbols so
platforms can supply overrides. The software ML-DSA backend uses deterministic
signing. CIU release firmware uses TRNG-backed hedged signing.

The software ML-DSA signing streams share two cache slots across all parameter
sets. Finish each stream or call its abort function to release the slot.
ML-DSA-44 split streams use the common-state abort function, and the caller
also wipes its separate hint buffer. The ML-DSA-87 public key streams in
1312-byte and 1280-byte chunks. See the public headers for the streaming
contracts.

ML-KEM-1024 provides key generation, encapsulation, decapsulation, public-key
derivation from seed, and decapsulation from seed. Its seed decapsulation
keeps temporary public-key storage inside the backend. The 512 and 768 APIs
also provide callback-based access to decapsulation keys.
