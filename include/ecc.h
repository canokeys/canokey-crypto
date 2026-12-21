/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CANOKEY_CRYPTO_ECC_H
#define CANOKEY_CRYPTO_ECC_H

#include <algo.h>
#include <sha.h>
#include <stddef.h>
#include <stdint.h>

#define MAX_EC_PRIVATE_KEY 66
#define MAX_EC_PUBLIC_KEY 132

typedef struct {
  uint8_t pri[MAX_EC_PRIVATE_KEY];
  uint8_t pub[MAX_EC_PUBLIC_KEY];
} ecc_key_t;

extern const uint8_t SM2_ID_DEFAULT[];

void swap_big_number_endian(uint8_t buf[32]);

/**
 * Generate an ECC key pair
 *
 * @param type      ECC algorithm
 * @param key       Pointer to the generated key
 *
 * @return 0: Success, -1: Error
 */
int ecc_generate(key_type_t type, ecc_key_t *key);

/**
 * Verify the given private key.
 *
 * @param type      ECC algorithm
 * @param key       Pointer to the key
 *
 * @return 1: verified, 0: not verified
 */
int ecc_verify_private_key(key_type_t type, ecc_key_t *key);

/**
 * Compute the corresponding public key using the private key
 *
 * @param type      ECC algorithm
 * @param key       Pointer to the key
 *
 * @return 0: Success, -1: Error
 */
int ecc_complete_key(key_type_t type, ecc_key_t *key);

/**
 * Sign the given data or digest
 *
 * @param type           ECC algorithm
 * @param key            Pointer to the key. For EdDSA, pub must match pri
 *                       as produced by ecc_complete_key().
 * @param data_or_digest The data (for Ed25519 or Ed448) or the digest (for other algorithms)
 * @param sig            The output buffer
 *
 * @return 0: Success, -1: Error
 */
int ecc_sign(key_type_t type, const ecc_key_t *key, const uint8_t *data_or_digest, size_t len, uint8_t *sig);

/**
 * Convert r,s signature to ANSI X9.62 format
 *
 * @param key_len Length of the key
 * @param input   The original signature
 * @param output  ANSI X9.62 format. The buffer should be at least 2 * key_size + 7 bytes. The buffer can be identical
 * to the input.
 *
 * @return Length of signature
 */
size_t ecdsa_sig2ansi(uint8_t key_len, const uint8_t *input, uint8_t *output);

/**
 * Sign a SHA-256 digest with a P-256 key and encode the signature as DER.
 *
 * @param key     P-256 signing key
 * @param digest  32-byte SHA-256 digest
 * @param sig     DER-encoded ECDSA signature output (at least 72 bytes)
 *
 * @return DER signature length, or 0 on error
 */
size_t ecdsa_p256_sign_der(const ecc_key_t *key, const uint8_t digest[32], uint8_t sig[72]);

/**
 * Compute Z specified by SM2
 *
 * @param id    User's ID. The first byte contains the length and followed by the ID.
 * @param key   Pointer to the key
 * @param z     The output buffer
 *
 * @return 0: Success, -1: Error
 */
int sm2_z(const uint8_t *id, const ecc_key_t *key, uint8_t *z);

/**
 * Compute ECDH result
 *
 * @param type              ECC algorithm
 * @param priv_key          The private key s
 * @param receiver_pub_key  The receiver's public key P
 * @param out               s*P
 *
 * @return 0: Success, -1: Error or an all-zero X25519 or X448 shared secret
 */
int ecdh(key_type_t type, const uint8_t *priv_key, const uint8_t *receiver_pub_key, uint8_t *out);

/* Platform overrides for RFC 8032 pure Ed448 with empty context and RFC 7748 X448.
 * Buffers are disjoint. The Ed448 public key must match the supplied seed.
 * X448 consumes and returns little-endian octet strings.
 * On success return 0. An all-zero X448 shared secret is an error. */
int K__ed448_publickey(uint8_t *out, const uint8_t *seed);
int K__ed448_sign(uint8_t *out, const uint8_t *seed, const uint8_t *public_key,
                  const uint8_t *message, size_t length);
int K__x448(uint8_t *out, const uint8_t *scalar, const uint8_t *peer);

// Return 1 for a valid big-endian scalar in the private slot.
int32_t secp256k1_scalar_valid(const ecc_key_t *key);
// Generate into key. If out is non-null, reserve the full public width.
int32_t ecc_generate_bytes(uint8_t alg, ecc_key_t *key, uint8_t *out);

/* Byte selectors keep the FFI independent of the target's C enum size.
 * Material starts with ecc_key_t. Any trailing signing workspace starts
 * at the next 4-byte boundary and must be word aligned. Other buffers are
 * disjoint. Weierstrass agreement requires capacity for both coordinates
 * and returns the width of the first coordinate. Return the output length
 * on success and -1 on failure. Complete or validate private inputs before
 * use. The caller clears the material and scratch when finished.
 * X25519 private scalars retain native big-endian storage. Public keys,
 * peers and shared secrets use RFC 7748 little-endian encoding. */
int32_t ecc_public_bytes(uint8_t alg, ecc_key_t *key, uint8_t *out, size_t capacity);
int32_t ecc_sign_bytes(uint8_t alg, ecc_key_t *key, size_t material_bytes, const uint8_t *input, size_t length,
                       uint8_t *out, size_t capacity);
int32_t ecc_agree_bytes(uint8_t alg, const ecc_key_t *key, const uint8_t *peer, size_t length, uint8_t *out,
                        size_t capacity);

// Below types and functions should not be used in canokey-core

/**
 * Generate an ECDSA key pair
 *
 * @param type      ECC algorithm
 * @param key       Pointer to the generated key
 *
 * @return 0: Success, -1: Error
 */
int K__short_weierstrass_generate(key_type_t type, ecc_key_t *key);

/**
 * Verify the given private key.
 *
 * @param type      ECC algorithm
 * @param key       Pointer to the key
 *
 * @return 1: verified, 0: not verified
 */
int K__short_weierstrass_verify_private_key(const key_type_t type, const ecc_key_t *key);

/**
 * Compute the corresponding public key using the private key
 *
 * @param type      ECC algorithm
 * @param key       Pointer to the key
 *
 * @return 0: Success, -1: Error
 */
int K__short_weierstrass_complete_key(key_type_t type, ecc_key_t *key);

/** Optional caller scratch, disjoint from key/input/output. The fallback uses
 * the ordinary primitive; ports may use the scratch to reduce stack pressure. */
int K__short_weierstrass_sign_with_scratch(key_type_t type, const ecc_key_t *key,
  const uint8_t *digest, size_t len, uint8_t *sig, void *scratch, size_t scratch_size);
int K__short_weierstrass_sign(key_type_t type, const ecc_key_t *key, const uint8_t *data_or_digest, size_t len,
                              uint8_t *sig);

/**
 * Compute ECDH result
 *
 * @param type              ECC algorithm
 * @param priv_key          The private key s
 * @param receiver_pub_key  The receiver's public key P
 * @param out               s*P
 *
 * @return 0: Success, -1: Error
 */
int K__short_weierstrass_ecdh(key_type_t type, const uint8_t *priv_key, const uint8_t *receiver_pub_key, uint8_t *out);

typedef unsigned char K__ed25519_signature[64];
typedef unsigned char K__ed25519_public_key[32];
typedef unsigned char K__ed25519_secret_key[32];
typedef unsigned char K__x25519_key[32];

typedef struct {
  sha512_ctx_t hash;
  uint8_t scalar[32];
  uint8_t nonce[32];
  uint8_t encoded_r[32];
  uint8_t active;
} ed25519_randomized_sign_state_t;

/**
 * Calculate public key from private key
 *
 * @param sk Input private key
 * @param pk Output public key
 */
void K__ed25519_publickey(const K__ed25519_secret_key sk, K__ed25519_public_key pk);

/**
 * Calculate Ed25519 signature of data
 *
 * @param m Input data
 * @param mlen Length of data
 * @param sk Private key
 * @param pk Public key
 * @param rs Output signature
 */
void K__ed25519_sign(const unsigned char *m, size_t mlen, const K__ed25519_secret_key sk,
                     const K__ed25519_public_key pk, K__ed25519_signature rs);

/**
 * Start an Ed25519 signature using a device-generated random nonce.
 *
 * This variant accepts the message incrementally. It produces an ordinary
 * Ed25519 signature, but unlike RFC 8032 deterministic signing, repeated
 * signatures of the same message differ and security depends on the RNG.
 */
int ed25519_randomized_sign_init(ed25519_randomized_sign_state_t *state, const ecc_key_t *key);
int ed25519_randomized_sign_update(ed25519_randomized_sign_state_t *state, const uint8_t *data, size_t len);
int ed25519_randomized_sign_final(ed25519_randomized_sign_state_t *state, uint8_t sig[64]);
void ed25519_randomized_sign_clear(ed25519_randomized_sign_state_t *state);

int K__ed25519_randomized_sign_init(ed25519_randomized_sign_state_t *state, const K__ed25519_secret_key sk,
                                    const K__ed25519_public_key pk);
int K__ed25519_randomized_sign_update(ed25519_randomized_sign_state_t *state, const uint8_t *data, size_t len);
int K__ed25519_randomized_sign_final(ed25519_randomized_sign_state_t *state, K__ed25519_signature sig);

/**
 * Calculate shared_secret = private_key * public_key, the second step of X25519
 *
 * Note: X25519 spec uses little endian, but we use big endian here
 *
 * @param shared_secret Shared secret in big endian
 * @param private_key Valid private key in big endian
 * @param public_key Public key in big endian
 */
void K__x25519(K__x25519_key shared_secret, const K__x25519_key private_key, const K__x25519_key public_key);

#endif
