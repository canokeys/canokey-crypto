// SPDX-License-Identifier: Apache-2.0
#ifndef CANOKEY_RUST_CRYPTO_H
#define CANOKEY_RUST_CRYPTO_H
// Match the sizes supplied to Cargo via CANOKEY_SHA*_CONTEXT_BYTES
// and CANOKEY_SHA_CONTEXT_ALIGN. Defaults cover the host PSA contexts.
#define CK_RUST_HASH_STATE_BYTES 256
#include <ecc.h>
#include <sha.h>
#include <sha3.h>
_Static_assert(SHA1_DIGEST_LENGTH == 20 && SHA256_DIGEST_LENGTH == 32 && SHA512_DIGEST_LENGTH == 64 &&
                   SHA3_256_DIGEST_LENGTH == 32,
               "Rust digest output widths");
_Static_assert(SHA1_BLOCK_LENGTH == 64 && SHA256_BLOCK_LENGTH == 64 && SHA512_BLOCK_LENGTH == 128,
               "Rust HMAC pad widths");
_Static_assert(sizeof(ecc_key_t) == 198 && offsetof(ecc_key_t, pub) == 66 && _Alignof(ecc_key_t) == 1,
               "Rust ECC key layout");
_Static_assert(SECP256K1 == 0x01 && ED25519 == 0x03 && X25519 == 0x04, "Rust ECC selectors");

#ifndef CK_SHA_CONTEXT_ALIGN
#define CK_SHA_CONTEXT_ALIGN 8
#endif
_Static_assert(CK_SHA_CONTEXT_ALIGN == 4 || CK_SHA_CONTEXT_ALIGN == 8, "Rust HMAC aligns to 4 or 8 bytes");

#define CK_CHECK_SHA(type, bytes, exact)                                                                               \
  _Static_assert((exact) ? sizeof(type) == (bytes) : sizeof(type) <= (bytes), #type " size differs from Rust HMAC");   \
  _Static_assert(_Alignof(type) <= CK_SHA_CONTEXT_ALIGN, #type " needs more alignment than Rust HMAC provides")

#ifdef CK_SHA1_CONTEXT_BYTES
CK_CHECK_SHA(sha1_ctx_t, CK_SHA1_CONTEXT_BYTES, 1);
#else
CK_CHECK_SHA(sha1_ctx_t, CK_RUST_HASH_STATE_BYTES, 0);
#endif
#ifdef CK_SHA256_CONTEXT_BYTES
CK_CHECK_SHA(sha256_ctx_t, CK_SHA256_CONTEXT_BYTES, 1);
#else
CK_CHECK_SHA(sha256_ctx_t, CK_RUST_HASH_STATE_BYTES, 0);
#endif
#ifdef CK_SHA512_CONTEXT_BYTES
CK_CHECK_SHA(sha512_ctx_t, CK_SHA512_CONTEXT_BYTES, 1);
#else
CK_CHECK_SHA(sha512_ctx_t, CK_RUST_HASH_STATE_BYTES, 0);
#endif
#undef CK_CHECK_SHA

#endif
