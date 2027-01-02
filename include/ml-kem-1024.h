// SPDX-License-Identifier: Apache-2.0
#ifndef _ML_KEM_1024_H_
#define _ML_KEM_1024_H_

#include <stddef.h>
#include <stdint.h>

/* ML-KEM-1024 (FIPS 203) sizes: k=4, eta1=eta2=2, du=11, dv=5. */
#define MLKEM1024_PUBLIC_KEY_BYTES 1568 /* 4 * 384 + 32 */
#define MLKEM1024_SECRET_KEY_BYTES 3168 /* 4 * 384 + 1568 + 2 * 32 */
#define MLKEM1024_CIPHERTEXT_BYTES 1568 /* 4 * 352 + 160 */
#define MLKEM1024_SHARED_KEY_BYTES 32
#define MLKEM1024_KEYGEN_SEED_BYTES 64 /* d || z */
#define MLKEM1024_ENCAPS_SEED_BYTES 32

/* Deterministic key generation if seed is non-NULL; randomized otherwise. */
int ml_kem_1024_keygen(uint8_t *ek, uint8_t *dk, const uint8_t seed[MLKEM1024_KEYGEN_SEED_BYTES]);

/*
 * All encapsulation and decapsulation calls return 0 on success. On error
 * they clear all 32 bytes of ss when non-NULL. Encapsulation rejects public
 * keys with 12-bit coefficients >= q. Expanded-key decapsulation checks the
 * embedded H(ek); seed decapsulation uses the hash generated during expansion.
 * FIPS 203 implicit rejection succeeds and returns the rejection key.
 */

/* Deterministic encapsulation if coins is non-NULL; randomized otherwise. */
int ml_kem_1024_encaps(uint8_t *ct, uint8_t ss[MLKEM1024_SHARED_KEY_BYTES], const uint8_t *ek,
                       const uint8_t coins[MLKEM1024_ENCAPS_SEED_BYTES]);

int ml_kem_1024_decaps(uint8_t ss[MLKEM1024_SHARED_KEY_BYTES], const uint8_t *ct, const uint8_t *dk);

/* Derive the encapsulation key from a seed. The caller supplies only ek. */
int ml_kem_1024_seed_to_public(uint8_t ek[MLKEM1024_PUBLIC_KEY_BYTES],
                               const uint8_t seed[MLKEM1024_KEYGEN_SEED_BYTES]);

/*
 * Decapsulate directly from the 64-byte key-generation seed. Unlike the 512
 * and 768 forms there is no caller-owned public-key scratch: seed,
 * ciphertext and the 1568-byte key would not fit the shared stream
 * workspace together, so implementations keep the derived key internally.
 */
int ml_kem_1024_decaps_seed(uint8_t ss[MLKEM1024_SHARED_KEY_BYTES], const uint8_t ct[MLKEM1024_CIPHERTEXT_BYTES],
                            const uint8_t seed[MLKEM1024_KEYGEN_SEED_BYTES]);

#endif /* _ML_KEM_1024_H_ */
