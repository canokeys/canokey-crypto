// SPDX-License-Identifier: Apache-2.0
#ifndef CANOKEY_ML_DSA_87_H
#define CANOKEY_ML_DSA_87_H

#include <ml-dsa-65.h>

/* ML-DSA-87 (FIPS 204, Table 1/2): k=8, l=7, eta=2, tau=60, omega=75,
 * gamma1=2^19, gamma2=(q-1)/32, lambda=256. */
#define MLDSA87_PUBLIC_KEY_BYTES 2592 /* 32 + 8 * 320 */
#define MLDSA87_SECRET_KEY_BYTES 4896 /* 128 + 7 * 96 + 8 * 96 + 8 * 416 */
#define MLDSA87_SIGNATURE_BYTES 4627  /* 64 + 7 * 640 + 75 + 8 */
#define MLDSA87_SEED_BYTES 32
#define MLDSA87_TR_BYTES 64
#define MLDSA87_MU_BYTES 64
#define MLDSA87_C_TILDE_BYTES 64 /* lambda / 4 */
#define MLDSA87_POLYZ_BYTES 640
#define MLDSA87_POLYT1_BYTES 320
#define MLDSA87_HINT_BYTES 83 /* omega + k */
#define MLDSA87_K 8
#define MLDSA87_L 7

/* Streaming signing state. 87 needs a 64-byte challenge seed and an 83-byte
 * hint, so it does not reuse the 65 state. The sparse challenge is not
 * stored: a backend that needs it derives it again from c_tilde. Set phase=0
 * and seed before the first call. */
typedef struct {
  uint8_t phase; /* 0=first call/done, 1..L=z[0..L-1], L+1=hint */
  uint8_t seed[MLDSA87_SEED_BYTES];
  uint8_t rho_prime_sign[64];
  uint8_t rho_prime_keygen[64];
  uint8_t c_tilde[MLDSA87_C_TILDE_BYTES];
  uint8_t hint[MLDSA87_HINT_BYTES];
  uint16_t kappa;
  uint8_t backend_state; /* Opaque streaming-backend lifecycle token. */
} mldsa87_sign_state_t;
typedef mldsa_keygen_state_t mldsa87_keygen_state_t;

/* Full-signature host fallback APIs, matching the 65 interface. */
int ml_dsa_87_sign(uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                   size_t ctx_len, const uint8_t *sk);
int ml_dsa_87_sign_seed(uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len, const uint8_t *ctx,
                        size_t ctx_len, const uint8_t *seed, const uint8_t *tr);
/* FIPS 204 KeyGen from a 32-byte seed. Each output may be NULL. */
int ml_dsa_87_keygen(uint8_t *pk, uint8_t *sk, uint8_t *tr, const uint8_t *seed);
int ml_dsa_87_seed_to_tr(uint8_t tr[MLDSA87_TR_BYTES], const uint8_t seed[MLDSA87_SEED_BYTES]);
/* Public-key export in two chunks, with the 65 lifecycle: phase 0 writes
 * rho and t1[0..3] (1312 bytes) and optionally tr; phase 1 writes t1[4..7]
 * (1280 bytes). With out=NULL and phase 0, only tr is produced. */
int ml_dsa_87_keygen_streaming(uint8_t *out, size_t out_size, mldsa87_keygen_state_t *state, uint8_t *tr);
void ml_dsa_87_keygen_streaming_abort(mldsa87_keygen_state_t *state);
/* Signing from seed: the first chunk holds c_tilde (64 bytes), optionally
 * followed by leading z rows; later chunks hold 640-byte z rows and the
 * final 83-byte hint. Return >0 bytes, phase=0 when finished, <0 error.
 * A backend may use the first call's buffer as working storage: the CIU
 * backend needs out_size >= 1664 (four packed t0 rows) in phase 0.
 * CIU production signing is TRNG-hedged; the native host fallback is
 * deterministic, matching its 44 and 65 implementations. */
int ml_dsa_87_sign_seed_streaming(uint8_t *out, size_t out_size, mldsa87_sign_state_t *state, const uint8_t *msg,
                                  size_t msg_len, const uint8_t *ctx, size_t ctx_len, const uint8_t *tr);
int ml_dsa_87_sign_seed_mu_streaming(uint8_t *out, size_t out_size, mldsa87_sign_state_t *state,
                                     const uint8_t mu[MLDSA87_MU_BYTES]);
void ml_dsa_87_sign_streaming_abort(mldsa87_sign_state_t *state);
#endif
