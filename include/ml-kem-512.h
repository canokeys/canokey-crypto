// SPDX-License-Identifier: Apache-2.0
#ifndef _ML_KEM_512_H_
#define _ML_KEM_512_H_

#include <stddef.h>
#include <stdint.h>

/* ML-KEM-512 (FIPS 203) sizes. */
#define MLKEM512_PUBLIC_KEY_BYTES 800
#define MLKEM512_SECRET_KEY_BYTES 1632
#define MLKEM512_CIPHERTEXT_BYTES 768
#define MLKEM512_SHARED_KEY_BYTES 32
#define MLKEM512_KEYGEN_SEED_BYTES 64
#define MLKEM512_ENCAPS_SEED_BYTES 32
#define MLKEM512_SECRET_PUBLIC_KEY_OFFSET                                                                              \
  (MLKEM512_SECRET_KEY_BYTES - MLKEM512_PUBLIC_KEY_BYTES - 2 * MLKEM512_SHARED_KEY_BYTES)

/* Deterministic key generation if seed is non-NULL; randomized otherwise. */
int ml_kem_512_keygen(uint8_t *ek, uint8_t *dk, const uint8_t seed[MLKEM512_KEYGEN_SEED_BYTES]);

/*
 * Deterministic key generation if seed is non-NULL; randomized otherwise.
 * ek may be NULL; dk is still populated with the embedded public key.
 */
int ml_kem_512_keygen_optional_pk(uint8_t *ek, uint8_t *dk, const uint8_t seed[MLKEM512_KEYGEN_SEED_BYTES]);

/*
 * Deterministic key generation if seed is non-NULL; randomized otherwise.
 * ek may be NULL. The decapsulation key is written through write_dk so
 * firmware callers do not need to materialize the 1632-byte key in applet RAM.
 * write_dk must return len on success.
 */
int ml_kem_512_keygen_to_source(uint8_t *ek, int (*write_dk)(void *ctx, size_t offset, const uint8_t *buf, size_t len),
                                void *dk_ctx, const uint8_t seed[MLKEM512_KEYGEN_SEED_BYTES]);

/*
 * All encapsulation and decapsulation calls return 0 on success. On error
 * they clear all 32 bytes of ss when non-NULL. Encapsulation rejects public
 * keys with 12-bit coefficients >= q. Expanded-key decapsulation checks the
 * embedded H(ek); seed decapsulation uses the hash generated during expansion.
 * FIPS 203 implicit rejection succeeds and returns the rejection key.
 */

/* Deterministic encapsulation if coins is non-NULL; randomized otherwise. */
int ml_kem_512_encaps(uint8_t *ct, uint8_t ss[MLKEM512_SHARED_KEY_BYTES], const uint8_t *ek,
                      const uint8_t coins[MLKEM512_ENCAPS_SEED_BYTES]);

int ml_kem_512_decaps(uint8_t ss[MLKEM512_SHARED_KEY_BYTES], const uint8_t *ct, const uint8_t *dk);

/* Derive the encapsulation key from a seed. The caller supplies only ek. */
int ml_kem_512_seed_to_public(uint8_t ek[MLKEM512_PUBLIC_KEY_BYTES], const uint8_t seed[MLKEM512_KEYGEN_SEED_BYTES]);

/*
 * Supply a non-NULL, writable MLKEM512_PUBLIC_KEY_BYTES buffer disjoint
 * from ss, ct and seed. On success ek_scratch contains the derived public
 * key, including on implicit rejection. Its contents are unspecified on
 * error. The caller owns and clears this storage after use.
 */
int ml_kem_512_decaps_seed(uint8_t ss[MLKEM512_SHARED_KEY_BYTES], const uint8_t ct[MLKEM512_CIPHERTEXT_BYTES],
                           const uint8_t seed[MLKEM512_KEYGEN_SEED_BYTES],
                           uint8_t ek_scratch[MLKEM512_PUBLIC_KEY_BYTES]);

/*
 * Decapsulation with an in-memory ciphertext and a decapsulation key loaded
 * from a bounded callback. read_dk must return len on success.
 */
int ml_kem_512_decaps_key_from_source(uint8_t ss[MLKEM512_SHARED_KEY_BYTES],
                                      const uint8_t ct[MLKEM512_CIPHERTEXT_BYTES],
                                      int (*read_dk)(void *ctx, size_t offset, uint8_t *buf, size_t len), void *dk_ctx);

#endif /* _ML_KEM_512_H_ */
