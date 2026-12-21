# Rust primitive capabilities

[crypto-api](crypto-api/src/lib.rs) is a dependency-free `no_std` crate.
Consumers can require only the traits they call. [crypto-native](crypto-native/src/lib.rs)
implements them over the C checkout selected by the final executable. Both
packages are local path dependencies. Neither invokes a C compiler or selects a
hardware platform. The native crate re-exports the contracts as `api`.

| Feature | Contract |
|---|---|
| `sha256`, `sha512` | One-shot SHA-2 over a message |
| `hmac-sha1`, `hmac-sha256`, `hmac-sha512` | RFC 2104 with arbitrary key length, including keys longer than one block |
| `keccak` | Keccak-256 with domain byte `0x01`. SHA3-256 uses `0x06` |
| `secp256k1` | Big-endian scalar, 64-byte affine X followed by Y, precomputed 32-byte digest, raw big-endian r followed by s |
| `ed25519` | 32-byte seed, pure Ed25519 over the original message, RFC 8032 signature |
| `x25519` | RFC 7748 little-endian scalar, public key and agreement. Reject all-zero output |
| `ecc-workspace` | Public-key export from caller-owned native ECC material, for adapters with existing storage |

## Integration

1. Use one pinned Crypto checkout for the path dependency and C build.
   Features default to empty. Enable the SHA feature for direct digest
   calls even if HMAC uses the same hash internally. The
   [example](crypto-native/examples/interop.rs) signs a Keccak prehash.
   Check the result before consuming any output. ECDSA provides neither
   a recovery identifier nor a low-S guarantee.
2. Compile [rust_crypto.h](../include/rust_crypto.h) with the provider
   configuration to check SHA and ECC layout. HMAC defaults to 256 bytes
   per context with 8-byte alignment. Supply overrides to both builds.

   | Cargo environment | C definition |
   |---|---|
   | `CANOKEY_SHA1_CONTEXT_BYTES` | `CK_SHA1_CONTEXT_BYTES` |
   | `CANOKEY_SHA256_CONTEXT_BYTES` | `CK_SHA256_CONTEXT_BYTES` |
   | `CANOKEY_SHA512_CONTEXT_BYTES` | `CK_SHA512_CONTEXT_BYTES` |
   | `CANOKEY_SHA_CONTEXT_ALIGN` | `CK_SHA_CONTEXT_ALIGN` |

3. Construct `Native` only at a serialized boundary. The token cannot
   cross threads. The caller must exclude concurrent use and reentry,
   including interrupts. With `USE_MBEDCRYPTO=OFF`, verify platform overrides
   in the link map. Production requires a secure RNG and synchronous
   completion or fail-stop behavior for infallible calls. The weak test
   RNG and host PSA wrappers do not provide those guarantees.
4. The provider wipes its fixed keys and HMAC scratch. The caller clears
   input secrets, agreement outputs and borrowed workspaces. The typed
   X25519 interface converts private scalars to native big-endian storage.
   Products with extra signing scratch can use
   [`ecc_sign_bytes`](../include/ecc.h).

## Standalone host check

Use an initialized recursive checkout, CMake 3.20+, Ninja, a Rust 2024
toolchain, Python with `cryptography`, `jinja2` and `jsonschema`, and macOS
or glibc 2.36+ for the host random source. From the Crypto root run

```sh
cmake -S rust -B build/rust-host -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/rust-host --target interop
```

The host check uses public data and an independent Python verifier for
digests, MACs, public keys, signatures and key agreement. It also checks
invalid scalars, X25519 peer masking and all-zero agreement rejection.
