// SPDX-License-Identifier: Apache-2.0
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <ecc.h>
#include <memzero.h>
#include <rand.h>
#include <sm3.h>
#include <string.h>

const uint8_t SM2_ID_DEFAULT[] = {0x10, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
                                  0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38};

#ifdef USE_MBEDCRYPTO
#include <mbedtls/private/bignum.h>
#include <mbedtls/private/ecdsa.h>
#include <mbedtls/private/ecp.h>

#include <sha.h>

typedef unsigned char K__ed25519_signature[64];
typedef unsigned char K__ed25519_public_key[32];
typedef unsigned char K__ed25519_secret_key[32];
typedef unsigned char K__x25519_key[32];

static const uint8_t grp_id[] = {
    [SECP256R1] = MBEDTLS_ECP_DP_SECP256R1,
    [SECP256K1] = MBEDTLS_ECP_DP_SECP256K1,
    [SECP384R1] = MBEDTLS_ECP_DP_SECP384R1,
    [SECP521R1] = MBEDTLS_ECP_DP_SECP521R1,
};

/* Byte-to-mbedtls_mpi_uint conversion macros (from mbedtls internal bn_mul.h) */
// clang-format off
#if defined(MBEDTLS_HAVE_INT32)
#define MBEDTLS_BYTES_TO_T_UINT_4(a, b, c, d)              \
    ((mbedtls_mpi_uint) (a) <<  0) |                        \
    ((mbedtls_mpi_uint) (b) <<  8) |                        \
    ((mbedtls_mpi_uint) (c) << 16) |                        \
    ((mbedtls_mpi_uint) (d) << 24)
#define MBEDTLS_BYTES_TO_T_UINT_8(a, b, c, d, e, f, g, h)  \
    MBEDTLS_BYTES_TO_T_UINT_4(a, b, c, d),                 \
    MBEDTLS_BYTES_TO_T_UINT_4(e, f, g, h)
#else /* 64-bits */
#define MBEDTLS_BYTES_TO_T_UINT_8(a, b, c, d, e, f, g, h)  \
    ((mbedtls_mpi_uint) (a) <<  0) |                        \
    ((mbedtls_mpi_uint) (b) <<  8) |                        \
    ((mbedtls_mpi_uint) (c) << 16) |                        \
    ((mbedtls_mpi_uint) (d) << 24) |                        \
    ((mbedtls_mpi_uint) (e) << 32) |                        \
    ((mbedtls_mpi_uint) (f) << 40) |                        \
    ((mbedtls_mpi_uint) (g) << 48) |                        \
    ((mbedtls_mpi_uint) (h) << 56)
#endif
// clang-format on

/* SM2 uses 256 bit unsigned integers in big endian format */
#define SM2_INT_SIZE_BYTES 32

static const mbedtls_mpi_uint sm2_p[] = {
    MBEDTLS_BYTES_TO_T_UINT_8(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF),
    MBEDTLS_BYTES_TO_T_UINT_8(0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF),
    MBEDTLS_BYTES_TO_T_UINT_8(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF),
    MBEDTLS_BYTES_TO_T_UINT_8(0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF),
};
static const mbedtls_mpi_uint sm2_a[] = {
    MBEDTLS_BYTES_TO_T_UINT_8(0xFC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF),
    MBEDTLS_BYTES_TO_T_UINT_8(0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF),
    MBEDTLS_BYTES_TO_T_UINT_8(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF),
    MBEDTLS_BYTES_TO_T_UINT_8(0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF),
};
static const mbedtls_mpi_uint sm2_b[] = {
    MBEDTLS_BYTES_TO_T_UINT_8(0x93, 0x0E, 0x94, 0x4D, 0x41, 0xBD, 0xBC, 0xDD),
    MBEDTLS_BYTES_TO_T_UINT_8(0x92, 0x8F, 0xAB, 0x15, 0xF5, 0x89, 0x97, 0xF3),
    MBEDTLS_BYTES_TO_T_UINT_8(0xA7, 0x09, 0x65, 0xCF, 0x4B, 0x9E, 0x5A, 0x4D),
    MBEDTLS_BYTES_TO_T_UINT_8(0x34, 0x5E, 0x9F, 0x9D, 0x9E, 0xFA, 0xE9, 0x28),
};
static const mbedtls_mpi_uint sm2_gx[] = {
    MBEDTLS_BYTES_TO_T_UINT_8(0xC7, 0x74, 0x4C, 0x33, 0x89, 0x45, 0x5A, 0x71),
    MBEDTLS_BYTES_TO_T_UINT_8(0xE1, 0x0B, 0x66, 0xF2, 0xBF, 0x0B, 0xE3, 0x8F),
    MBEDTLS_BYTES_TO_T_UINT_8(0x94, 0xC9, 0x39, 0x6A, 0x46, 0x04, 0x99, 0x5F),
    MBEDTLS_BYTES_TO_T_UINT_8(0x19, 0x81, 0x19, 0x1F, 0x2C, 0xAE, 0xC4, 0x32),
};
static const mbedtls_mpi_uint sm2_gy[] = {
    MBEDTLS_BYTES_TO_T_UINT_8(0xA0, 0xF0, 0x39, 0x21, 0xE5, 0x32, 0xDF, 0x02),
    MBEDTLS_BYTES_TO_T_UINT_8(0x40, 0x47, 0x2A, 0xC6, 0x7C, 0x87, 0xA9, 0xD0),
    MBEDTLS_BYTES_TO_T_UINT_8(0x53, 0x21, 0x69, 0x6B, 0xE3, 0xCE, 0xBD, 0x59),
    MBEDTLS_BYTES_TO_T_UINT_8(0x9C, 0x77, 0xF6, 0xF4, 0xA2, 0x36, 0x37, 0xBC),
};
static const mbedtls_mpi_uint sm2_n[] = {
    MBEDTLS_BYTES_TO_T_UINT_8(0x23, 0x41, 0xD5, 0x39, 0x09, 0xF4, 0xBB, 0x53),
    MBEDTLS_BYTES_TO_T_UINT_8(0x2B, 0x05, 0xC6, 0x21, 0x6B, 0xDF, 0x03, 0x72),
    MBEDTLS_BYTES_TO_T_UINT_8(0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF),
    MBEDTLS_BYTES_TO_T_UINT_8(0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF),
};

#define LOAD_GROUP_A(G)                                                                                                \
  ecp_group_load(&grp, G##_p, sizeof(G##_p), G##_a, sizeof(G##_a), G##_b, sizeof(G##_b), G##_gx, sizeof(G##_gx),       \
                 G##_gy, sizeof(G##_gy), G##_n, sizeof(G##_n))

/*
 * Create an MPI from embedded constants
 * (assumes len is an exact multiple of sizeof mbedtls_mpi_uint)
 */
static inline void ecp_mpi_load(mbedtls_mpi *X, const mbedtls_mpi_uint *p, size_t len) {
  X->s = 1;
  X->n = len / sizeof(mbedtls_mpi_uint);
  X->p = (mbedtls_mpi_uint *)p;
}

/*
 * Set an MPI to static value 1
 */
static inline void ecp_mpi_set1(mbedtls_mpi *X) {
  static mbedtls_mpi_uint one[] = {1};
  X->s = 1;
  X->n = 1;
  X->p = one;
}

/*
 * Make group available from embedded constants
 */
static int ecp_group_load(mbedtls_ecp_group *grp, const mbedtls_mpi_uint *p, size_t plen, const mbedtls_mpi_uint *a,
                          size_t alen, const mbedtls_mpi_uint *b, size_t blen, const mbedtls_mpi_uint *gx, size_t gxlen,
                          const mbedtls_mpi_uint *gy, size_t gylen, const mbedtls_mpi_uint *n, size_t nlen) {
  ecp_mpi_load(&grp->P, p, plen);
  if (a != NULL) ecp_mpi_load(&grp->A, a, alen);
  ecp_mpi_load(&grp->B, b, blen);
  ecp_mpi_load(&grp->N, n, nlen);

  ecp_mpi_load(&grp->G.X, gx, gxlen);
  ecp_mpi_load(&grp->G.Y, gy, gylen);
  ecp_mpi_set1(&grp->G.Z);

  grp->pbits = mbedtls_mpi_bitlen(&grp->P);
  grp->nbits = mbedtls_mpi_bitlen(&grp->N);

  grp->h = 1;

  return (0);
}

/* Generate random number 1 <= n < max */
static int mbed_gen_random_upto(mbedtls_mpi *n, mbedtls_mpi *max) {
  size_t sz = mbedtls_mpi_size(max);
  int found = 0;
  int mres = 0;

  do {
    mres = mbedtls_mpi_fill_random(n, sz, mbedtls_rnd, NULL);
    if (mres) return 1;
    if (mbedtls_mpi_bitlen(n) != 0 && mbedtls_mpi_cmp_mpi(n, max) == -1) found = 1;
  } while (!found);

  return 0;
}

/*
 * GM/T 0003.1‒2012 Part1 2 Section 6.1
 */
int sm2_mbedtls_dsa_sign(uint32_t algo, mbedtls_mpi *key, const uint8_t *msg, size_t msg_len, uint8_t *sig,
                         size_t *sig_len) {
  int res = 0;
  mbedtls_ecp_group grp = {};
  mbedtls_ecp_point x1y1p = {};
  int mres = 0;
  mbedtls_mpi k = {};
  mbedtls_mpi e = {};
  mbedtls_mpi r = {};
  mbedtls_mpi s = {};
  mbedtls_mpi tmp = {};

  if (*sig_len < 2 * SM2_INT_SIZE_BYTES) {
    *sig_len = 64;
    return -1;
  }

  mbedtls_mpi_init(&k);
  mbedtls_mpi_init(&e);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);
  mbedtls_mpi_init(&tmp);

  mbedtls_ecp_point_init(&x1y1p);

  mbedtls_ecp_group_init(&grp);
  mres = LOAD_GROUP_A(sm2);
  if (mres) {
    res = -1;
    goto out;
  }

  /*
   * Steps A1 and A2 are the generation of the hash value e from user
   * information (ZA) and the message to be signed (M). There are not done
   * here since @msg is expected to be the hash value e already.
   */

  /* Step A3: generate random number 1 <= k < n */
  do {
    res = mbed_gen_random_upto(&k, &grp.N);
    if (res) goto out;

    res = -1;

    /* Step A4: compute (x1, y1) = [k]G */
    mres = mbedtls_ecp_mul(&grp, &x1y1p, &k, &grp.G, mbedtls_rnd, NULL);
    if (mres) goto out;

    /* Step A5: compute r = (e + x1) mod n */
    mbedtls_mpi_read_binary(&e, (unsigned char *)msg, msg_len);
    mres = mbedtls_mpi_add_mpi(&r, &e, &x1y1p.X);
    if (mres) goto out;
    mres = mbedtls_mpi_mod_mpi(&r, &r, &grp.N);
    if (mres) goto out;

    /* Step A5 (continued): return to A3 if r = 0 or r + k = n */
    mres = mbedtls_mpi_add_mpi(&tmp, &r, &k);
    if (mres) goto out;
  } while (!mbedtls_mpi_cmp_int(&r, 0) || !mbedtls_mpi_cmp_mpi(&tmp, &grp.N));

  /* Step A6: compute s = ((1 + dA)^-1 * (k - r*dA)) mod n */
  mres = mbedtls_mpi_add_int(&s, key, 1);
  if (mres) goto out;
  mres = mbedtls_mpi_inv_mod(&s, &s, &grp.N);
  if (mres) goto out;
  mres = mbedtls_mpi_mul_mpi(&tmp, &r, key);
  if (mres) goto out;
  mres = mbedtls_mpi_mod_mpi(&tmp, &tmp, &grp.N);
  if (mres) goto out;
  mres = mbedtls_mpi_sub_mpi(&tmp, &k, &tmp);
  if (mres) goto out;
  mres = mbedtls_mpi_mul_mpi(&s, &s, &tmp);
  if (mres) goto out;
  mres = mbedtls_mpi_mod_mpi(&s, &s, &grp.N);
  if (mres) goto out;

  /* Step A7: convert (r, s) to binary for output */
  *sig_len = 2 * SM2_INT_SIZE_BYTES;
  memset(sig, 0, *sig_len);
  mres = mbedtls_mpi_write_binary(&r, sig, SM2_INT_SIZE_BYTES);
  if (mres) goto out;
  mres = mbedtls_mpi_write_binary(&s, sig + SM2_INT_SIZE_BYTES, SM2_INT_SIZE_BYTES);
  if (mres) goto out;

  res = 0;
out:
  mbedtls_ecp_point_free(&x1y1p);
  mbedtls_mpi_free(&k);
  mbedtls_mpi_free(&e);
  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&tmp);
  mbedtls_ecp_group_free(&grp);
  return res;
}
#endif

#ifndef CANOKEY_CRYPTO_DISABLE_MONTGOMERY
static const K__ed25519_public_key gx = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                         0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9};

static void x25519_key_from_random(K__x25519_key private_key) {
  private_key[31] &= 0xf8;
  private_key[0] &= 0x7f;
  private_key[0] |= 0x40;
}

#endif

void swap_big_number_endian(uint8_t buf[32]) {
  for (int i = 0; i < 16; ++i) {
    uint8_t tmp = buf[31 - i];
    buf[31 - i] = buf[i];
    buf[i] = tmp;
  }
}

int ecc_generate(key_type_t type, ecc_key_t *key) {
  if (!IS_ECC(type)) return -1;

  if (IS_SHORT_WEIERSTRASS(type)) {
    return K__short_weierstrass_generate(type, key);
  }
  random_buffer(key->pri, PRIVATE_KEY_LENGTH[type]);
#ifndef CANOKEY_CRYPTO_DISABLE_MONTGOMERY
  if (type == X25519) x25519_key_from_random(key->pri);
#endif
  return ecc_complete_key(type, key);
}

int ecc_sign(key_type_t type, const ecc_key_t *key, const uint8_t *data_or_digest, size_t len, uint8_t *sig) {
  if (IS_SHORT_WEIERSTRASS(type)) {
    if (type == SECP521R1 ? len == 0 || len > PRIVATE_KEY_LENGTH[type] : len != PRIVATE_KEY_LENGTH[type]) return -1;
    return K__short_weierstrass_sign(type, key, data_or_digest, len, sig);
  }
  if (type == ED448) return K__ed448_sign(sig, key->pri, key->pub, data_or_digest, len);
  if (type != ED25519) return -1;
  K__ed25519_signature sig_buf;
  K__ed25519_sign(data_or_digest, len, key->pri, key->pub, sig_buf);
  memcpy(sig, sig_buf, sizeof(sig_buf));
  return 0;
}

int ed25519_randomized_sign_init(ed25519_randomized_sign_state_t *state, const ecc_key_t *key) {
  if (state == NULL || key == NULL) return -1;
  return K__ed25519_randomized_sign_init(state, key->pri, key->pub);
}

int ed25519_randomized_sign_update(ed25519_randomized_sign_state_t *state, const uint8_t *data, size_t len) {
  return K__ed25519_randomized_sign_update(state, data, len);
}

int ed25519_randomized_sign_final(ed25519_randomized_sign_state_t *state, uint8_t sig[64]) {
  return K__ed25519_randomized_sign_final(state, sig);
}

void ed25519_randomized_sign_clear(ed25519_randomized_sign_state_t *state) {
  if (state == NULL) return;
#ifdef USE_MBEDCRYPTO
  if (state->active) psa_hash_abort(&state->hash.op);
#endif
  memzero(state, sizeof(*state));
}

int ecc_verify_private_key(key_type_t type, ecc_key_t *key) {
  if (!IS_ECC(type)) return -1;

  if (IS_SHORT_WEIERSTRASS(type)) {
    return K__short_weierstrass_verify_private_key(type, key);
  } else {
    return 1;
  }
}

int ecc_complete_key(key_type_t type, ecc_key_t *key) {
  if (IS_SHORT_WEIERSTRASS(type)) return K__short_weierstrass_complete_key(type, key);
  switch (type) {
  case ED25519:
    K__ed25519_publickey(key->pri, key->pub);
    return 0;
  case ED448:
    return K__ed448_publickey(key->pub, key->pri);
#ifndef CANOKEY_CRYPTO_DISABLE_MONTGOMERY
  case X25519:
    K__x25519(key->pub, key->pri, gx);
    return 0;
  case X448: {
    static const uint8_t base[56] = {0x05};
    return K__x448(key->pub, key->pri, base);
  }
#endif
  default:
    return -1;
  }
}

int ecdh(key_type_t type, const uint8_t *priv_key, const uint8_t *receiver_pub_key, uint8_t *out) {
  if (IS_SHORT_WEIERSTRASS(type)) return K__short_weierstrass_ecdh(type, priv_key, receiver_pub_key, out);
#ifndef CANOKEY_CRYPTO_DISABLE_MONTGOMERY
  if (type == X448) return K__x448(out, priv_key, receiver_pub_key);
  if (type != X25519) return -1;
  uint8_t pub[sizeof(K__x25519_key)];
  memcpy(pub, receiver_pub_key, sizeof(pub));
  swap_big_number_endian(pub);
  K__x25519(out, priv_key, pub);
  swap_big_number_endian(out);

  uint8_t nonzero = 0;
  for (size_t i = 0; i < sizeof(K__x25519_key); ++i)
    nonzero |= out[i];
  return nonzero == 0 ? -1 : 0;
#else
  return -1;
#endif
}

int32_t secp256k1_scalar_valid(const ecc_key_t *key) { return K__short_weierstrass_verify_private_key(SECP256K1, key); }

// The caller has completed the key and reserved its full public width.
static int32_t ecc_export_public(uint8_t alg, const ecc_key_t *key, uint8_t *out) {
  memcpy(out, key->pub, PUBLIC_KEY_LENGTH[alg]);
#ifndef CANOKEY_CRYPTO_DISABLE_MONTGOMERY
  if (alg == X25519) swap_big_number_endian(out);
#endif
  return PUBLIC_KEY_LENGTH[alg];
}

int32_t ecc_generate_bytes(uint8_t alg, ecc_key_t *key, uint8_t *out) {
  if (ecc_generate(alg, key) != 0) return -1;
  return out ? ecc_export_public(alg, key, out) : 0;
}

int32_t ecc_public_bytes(uint8_t alg, ecc_key_t *key, uint8_t *out, size_t capacity) {
  if (!IS_ECC(alg) || capacity < PUBLIC_KEY_LENGTH[alg] || ecc_complete_key(alg, key) != 0) return -1;
  return ecc_export_public(alg, key, out);
}

// Keep message signing temporaries out of the Weierstrass stack frame.
static __attribute__((noinline)) int32_t eddsa_message_sign(uint8_t alg, ecc_key_t *key, const uint8_t *message,
                                                            size_t length, uint8_t *out) {
  if (ecc_complete_key(alg, key) != 0 || ecc_sign(alg, key, message, length, out) != 0) return -1;
  return SIGNATURE_LENGTH[alg];
}

int32_t ecc_sign_bytes(uint8_t alg, ecc_key_t *key, size_t material_bytes, const uint8_t *input, size_t length,
                       uint8_t *out, size_t capacity) {
  if (alg >= KEY_TYPE_PKC_END || material_bytes < sizeof(*key) || capacity < SIGNATURE_LENGTH[alg]) return -1;
  if (alg == ED25519 || alg == ED448) return eddsa_message_sign(alg, key, input, length, out);
  if (!IS_SHORT_WEIERSTRASS(alg) ||
      (alg == SECP521R1 ? length == 0 || length > PRIVATE_KEY_LENGTH[alg] : length != PRIVATE_KEY_LENGTH[alg]))
    return -1;
  enum { SCRATCH_OFFSET = (sizeof(ecc_key_t) + sizeof(uint32_t) - 1) & ~(sizeof(uint32_t) - 1) };
  int status;
  if (material_bytes == sizeof(*key)) {
    status = ecc_sign(alg, key, input, length, out);
  } else {
    if (material_bytes <= SCRATCH_OFFSET) return -1;
    uint8_t *scratch = (uint8_t *)key + SCRATCH_OFFSET;
    status =
        K__short_weierstrass_sign_with_scratch(alg, key, input, length, out, scratch, material_bytes - SCRATCH_OFFSET);
  }
  return status == 0 ? (int32_t)SIGNATURE_LENGTH[alg] : -1;
}

int32_t ecc_agree_bytes(uint8_t alg, const ecc_key_t *key, const uint8_t *peer, size_t length, uint8_t *out,
                        size_t capacity) {
  // The dispatcher rejects unsupported selectors. Weierstrass writes X || Y.
  if (alg >= KEY_TYPE_PKC_END || length != PUBLIC_KEY_LENGTH[alg] || capacity < length ||
      ecdh(alg, key->pri, peer, out) != 0)
    return -1;
  return PRIVATE_KEY_LENGTH[alg];
}

size_t ecdsa_sig2ansi(uint8_t key_len, const uint8_t *input, uint8_t *output) {
  int leading_zero_len1 = 0;
  int leading_zero_len2 = 0;
  for (uint8_t i = 0; i < key_len; ++i)
    if (input[i] == 0)
      ++leading_zero_len1;
    else {
      if (input[i] >= 0x80) --leading_zero_len1;
      break;
    }
  for (uint8_t i = key_len; i < key_len * 2; ++i)
    if (input[i] == 0)
      ++leading_zero_len2;
    else {
      if (input[i] >= 0x80) --leading_zero_len2;
      break;
    }
  uint8_t part1_len = key_len - leading_zero_len1;
  uint8_t part2_len = key_len - leading_zero_len2;
  if (leading_zero_len1 < 0) leading_zero_len1 = 0;
  if (leading_zero_len2 < 0) leading_zero_len2 = 0;
  const uint16_t content_len = part1_len + part2_len + 4;
  const uint8_t seq_len_len = content_len > 127 ? 2 : 1;
  const size_t seq_header_len = 1 + seq_len_len;
  const size_t part1_value_off = seq_header_len + 2 + (part1_len == key_len + 1 ? 1 : 0);
  const size_t part2_tag_off = seq_header_len + 2 + part1_len;
  const size_t part2_value_off = part2_tag_off + 2 + (part2_len == key_len + 1 ? 1 : 0);

  memmove(output + part2_value_off, input + key_len + leading_zero_len2, key_len - leading_zero_len2);
  memmove(output + part1_value_off, input + leading_zero_len1, key_len - leading_zero_len1);
  output[0] = 0x30;
  if (seq_len_len == 2) {
    output[1] = 0x81;
    output[2] = (uint8_t)content_len;
  } else {
    output[1] = (uint8_t)content_len;
  }
  output[seq_header_len] = 0x02;
  output[seq_header_len + 1] = part1_len;
  if (part1_len == key_len + 1) output[seq_header_len + 2] = 0;
  output[part2_tag_off] = 0x02;
  output[part2_tag_off + 1] = part2_len;
  if (part2_len == key_len + 1) output[part2_tag_off + 2] = 0;
  return seq_header_len + content_len;
}

size_t ecdsa_p256_sign_der(const ecc_key_t *key, const uint8_t digest[32], uint8_t sig[72]) {
  if (ecc_sign(SECP256R1, key, digest, 32, sig) < 0) return 0;
  return ecdsa_sig2ansi(32, sig, sig);
}

__attribute__((weak)) int sm2_z(const uint8_t *id, const ecc_key_t *key, uint8_t *z) {
  const uint8_t a[] = {0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                       0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFC};
  const uint8_t b[] = {0x28, 0xE9, 0xFA, 0x9E, 0x9D, 0x9F, 0x5E, 0x34, 0x4D, 0x5A, 0x9E, 0x4B, 0xCF, 0x65, 0x09, 0xA7,
                       0xF3, 0x97, 0x89, 0xF5, 0x15, 0xAB, 0x8F, 0x92, 0xDD, 0xBC, 0xBD, 0x41, 0x4D, 0x94, 0x0E, 0x93};
  const uint8_t xg[] = {0x32, 0xC4, 0xAE, 0x2C, 0x1F, 0x19, 0x81, 0x19, 0x5F, 0x99, 0x04, 0x46, 0x6A, 0x39, 0xC9, 0x94,
                        0x8F, 0xE3, 0x0B, 0xBF, 0xF2, 0x66, 0x0B, 0xE1, 0x71, 0x5A, 0x45, 0x89, 0x33, 0x4C, 0x74, 0xC7};
  const uint8_t yg[] = {0xBC, 0x37, 0x36, 0xA2, 0xF4, 0xF6, 0x77, 0x9C, 0x59, 0xBD, 0xCE, 0xE3, 0x6B, 0x69, 0x21, 0x53,
                        0xD0, 0xA9, 0x87, 0x7C, 0xC6, 0x2A, 0x47, 0x40, 0x02, 0xDF, 0x32, 0xE5, 0x21, 0x39, 0xF0, 0xA0};
  const uint8_t entl[2] = {id[0] * 8 >> 8, id[0] * 8 & 0xFF};
  sm3_ctx_t sm3;

  sm3_init(&sm3);
  sm3_update(&sm3, entl, sizeof(entl));
  sm3_update(&sm3, id + 1, id[0]);
  sm3_update(&sm3, a, sizeof(a));
  sm3_update(&sm3, b, sizeof(b));
  sm3_update(&sm3, xg, sizeof(xg));
  sm3_update(&sm3, yg, sizeof(yg));
  sm3_update(&sm3, key->pub, PUBLIC_KEY_LENGTH[SM2]);
  sm3_final(&sm3, z);

  return 0;
}

__attribute__((weak)) int K__short_weierstrass_generate(key_type_t type, ecc_key_t *key) {
#ifdef USE_MBEDCRYPTO
  if (type == SM2) {
    int res = 0;
    mbedtls_ecp_group grp = {};
    mbedtls_ecp_point x1y1p = {};
    int mres = 0;
    mbedtls_mpi k = {};
    mbedtls_mpi_init(&k);
    mbedtls_ecp_point_init(&x1y1p);
    mbedtls_ecp_group_init(&grp);
    mres = LOAD_GROUP_A(sm2);
    do {
      res = mbed_gen_random_upto(&k, &grp.N);
      if (res) goto out;
      res = -1;
      mres = mbedtls_ecp_mul(&grp, &x1y1p, &k, &grp.G, mbedtls_rnd, NULL);
      if (mres) goto out;
    } while (!mbedtls_mpi_cmp_mpi(&k, &grp.N));
    res = 0;
    mbedtls_mpi_write_binary(&k, key->pri, SM2_INT_SIZE_BYTES);
    mbedtls_mpi_write_binary(&x1y1p.X, key->pub, SM2_INT_SIZE_BYTES);
    mbedtls_mpi_write_binary(&x1y1p.Y, key->pub + SM2_INT_SIZE_BYTES, SM2_INT_SIZE_BYTES);
  out:
    mbedtls_ecp_point_free(&x1y1p);
    mbedtls_mpi_free(&k);
    mbedtls_ecp_group_free(&grp);
    return res;
  }

  mbedtls_ecp_keypair keypair;
  mbedtls_ecp_keypair_init(&keypair);

  mbedtls_ecp_gen_key(grp_id[type], &keypair, mbedtls_rnd, NULL);
  mbedtls_mpi_write_binary(&keypair.d, key->pri, PRIVATE_KEY_LENGTH[type]);
  mbedtls_mpi_write_binary(&keypair.Q.X, key->pub, PRIVATE_KEY_LENGTH[type]);
  mbedtls_mpi_write_binary(&keypair.Q.Y, key->pub + PRIVATE_KEY_LENGTH[type], PRIVATE_KEY_LENGTH[type]);

  mbedtls_ecp_keypair_free(&keypair);
#else
  (void)type;
  (void)key;
#endif
  return 0;
}

__attribute__((weak)) int K__short_weierstrass_verify_private_key(key_type_t type, const ecc_key_t *key) {
#ifdef USE_MBEDCRYPTO
  mbedtls_mpi d;
  mbedtls_ecp_group grp;
  mbedtls_mpi_init(&d);
  mbedtls_ecp_group_init(&grp);

  if (type == SM2) {
    LOAD_GROUP_A(sm2);
  } else {
    mbedtls_ecp_group_load(&grp, grp_id[type]);
  }
  mbedtls_mpi_read_binary(&d, key->pri, PRIVATE_KEY_LENGTH[type]);
  int res = mbedtls_ecp_check_privkey(&grp, &d) == 0 ? 1 : 0;

  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  return res;
#else
  (void)type;
  (void)key;
  return 0;
#endif
}

__attribute__((weak)) int K__short_weierstrass_complete_key(key_type_t type, ecc_key_t *key) {
#ifdef USE_MBEDCRYPTO
  mbedtls_mpi d;
  mbedtls_ecp_group grp;
  mbedtls_ecp_point pnt;
  mbedtls_mpi_init(&d);
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&pnt);

  if (type == SM2) {
    LOAD_GROUP_A(sm2);
  } else {
    mbedtls_ecp_group_load(&grp, grp_id[type]);
  }
  mbedtls_mpi_read_binary(&d, key->pri, PRIVATE_KEY_LENGTH[type]);
  mbedtls_ecp_mul(&grp, &pnt, &d, &grp.G, mbedtls_rnd, NULL);
  mbedtls_mpi_write_binary(&pnt.X, key->pub, PRIVATE_KEY_LENGTH[type]);
  mbedtls_mpi_write_binary(&pnt.Y, key->pub + PRIVATE_KEY_LENGTH[type], PRIVATE_KEY_LENGTH[type]);

  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  mbedtls_ecp_point_free(&pnt);
#else
  (void)type;
  (void)key;
#endif
  return 0;
}

__attribute__((weak)) int K__short_weierstrass_sign(key_type_t type, const ecc_key_t *key,
                                                    const uint8_t *data_or_digest, size_t len, uint8_t *sig) {
#ifdef USE_MBEDCRYPTO
  if (type == SM2) {
    mbedtls_mpi bn;
    mbedtls_mpi_init(&bn);
    mbedtls_mpi_read_binary(&bn, key->pri, PRIVATE_KEY_LENGTH[type]);
    size_t sig_len = 64;
    int ret = sm2_mbedtls_dsa_sign(0, &bn, data_or_digest, len, sig, &sig_len);
    mbedtls_mpi_free(&bn);
    return ret;
  }

  mbedtls_mpi r, s, d;
  mbedtls_ecp_group grp;
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);
  mbedtls_mpi_init(&d);
  mbedtls_ecp_group_init(&grp);

  mbedtls_ecp_group_load(&grp, grp_id[type]);
  mbedtls_mpi_read_binary(&d, key->pri, PRIVATE_KEY_LENGTH[type]);
  mbedtls_ecdsa_sign(&grp, &r, &s, &d, data_or_digest, len, mbedtls_rnd, NULL);
  mbedtls_mpi_write_binary(&r, sig, PRIVATE_KEY_LENGTH[type]);
  mbedtls_mpi_write_binary(&s, sig + PRIVATE_KEY_LENGTH[type], PRIVATE_KEY_LENGTH[type]);

  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
#else
  (void)type;
  (void)key;
  (void)data_or_digest;
  (void)len;
  (void)sig;
#endif
  return 0;
}

__attribute__((weak)) int K__short_weierstrass_ecdh(key_type_t type, const uint8_t *priv_key,
                                                    const uint8_t *receiver_pub_key, uint8_t *out) {
#ifdef USE_MBEDCRYPTO
  int ret = -1;
  mbedtls_mpi d;
  mbedtls_ecp_group grp;
  mbedtls_ecp_point pnt;
  mbedtls_mpi_init(&d);
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&pnt);

  int mres;
  if (type == SM2) {
    mres = LOAD_GROUP_A(sm2);
  } else {
    mres = mbedtls_ecp_group_load(&grp, grp_id[type]);
  }
  if (mres != 0) goto cleanup;
  if (mbedtls_mpi_read_binary(&d, priv_key, PRIVATE_KEY_LENGTH[type]) != 0) goto cleanup;
  if (mbedtls_mpi_read_binary(&pnt.X, receiver_pub_key, PRIVATE_KEY_LENGTH[type]) != 0) goto cleanup;
  if (mbedtls_mpi_read_binary(&pnt.Y, receiver_pub_key + PRIVATE_KEY_LENGTH[type], PRIVATE_KEY_LENGTH[type]) != 0)
    goto cleanup;
  if (mbedtls_mpi_lset(&pnt.Z, 1) != 0) goto cleanup;
  // Reject out-of-field and off-curve peer points before the scalar multiply,
  // checking X,Y < p and the curve equation to prevent invalid-curve attacks.
  if (mbedtls_ecp_check_pubkey(&grp, &pnt) != 0) goto cleanup;
  if (mbedtls_ecp_mul(&grp, &pnt, &d, &pnt, mbedtls_rnd, NULL) != 0) goto cleanup;
  if (mbedtls_mpi_write_binary(&pnt.X, out, PRIVATE_KEY_LENGTH[type]) != 0) goto cleanup;
  if (mbedtls_mpi_write_binary(&pnt.Y, out + PRIVATE_KEY_LENGTH[type], PRIVATE_KEY_LENGTH[type]) != 0) goto cleanup;
  ret = 0;

cleanup:
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  mbedtls_ecp_point_free(&pnt);
  return ret;
#else
  (void)type;
  (void)priv_key;
  (void)receiver_pub_key;
  (void)out;
  return 0;
#endif
}

__attribute__((weak)) void K__ed25519_publickey(const K__ed25519_secret_key sk, K__ed25519_public_key pk) {
#ifdef USE_MBEDCRYPTO
  // calc sha512 of sk
  uint8_t digest[SHA512_DIGEST_LENGTH];
  sha512_raw(sk, sizeof(K__ed25519_secret_key), digest);

  // normalize (clamp)
  digest[0] &= 248;
  digest[31] &= 127;
  digest[31] |= 64;

  // init ed25519 group
  mbedtls_ecp_group ed25519;
  mbedtls_ecp_group_init(&ed25519);
  mbedtls_ecp_group_load(&ed25519, MBEDTLS_ECP_DP_ED25519);

  // load scalar
  mbedtls_mpi s;
  mbedtls_mpi_init(&s);
  mbedtls_mpi_read_binary_le(&s, digest, 32);

  // P = s*B
  mbedtls_ecp_point P;
  mbedtls_ecp_point_init(&P);
  mbedtls_ecp_mul(&ed25519, &P, &s, &ed25519.G, mbedtls_rnd, NULL);

  // write Y with X sign bit (RFC 8032 encoding)
  mbedtls_mpi_write_binary_le(&P.Y, pk, 32);
  if (mbedtls_mpi_get_bit(&P.X, 0)) {
    pk[31] |= 0x80;
  }

  mbedtls_ecp_point_free(&P);
  mbedtls_mpi_free(&s);
  mbedtls_ecp_group_free(&ed25519);
#else
  (void)sk;
  (void)pk;
#endif
}

__attribute__((weak)) void K__ed25519_sign(const unsigned char *m, size_t mlen, const K__ed25519_secret_key sk,
                                           const K__ed25519_public_key pk, K__ed25519_signature rs) {
#ifdef USE_MBEDCRYPTO
  (void)pk; // we derive everything from sk

  uint8_t digest[SHA512_DIGEST_LENGTH];
  sha512_raw(sk, sizeof(K__ed25519_secret_key), digest);

  // clamp
  digest[0] &= 248;
  digest[31] &= 127;
  digest[31] |= 64;

  mbedtls_ecp_group ed25519;
  mbedtls_ecp_group_init(&ed25519);
  mbedtls_ecp_group_load(&ed25519, MBEDTLS_ECP_DP_ED25519);

  // nonce: r = SHA-512(digest[32..63] || m) mod N
  sha512_ctx_t sha512_ctx;
  sha512_init(&sha512_ctx);
  sha512_update(&sha512_ctx, digest + 32, 32);
  sha512_update(&sha512_ctx, m, mlen);
  uint8_t nonce_hash[SHA512_DIGEST_LENGTH];
  sha512_final(&sha512_ctx, nonce_hash);

  mbedtls_mpi r, k, s;
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&k);
  mbedtls_mpi_init(&s);

  mbedtls_mpi_read_binary_le(&r, nonce_hash, 64);
  mbedtls_mpi_mod_mpi(&r, &r, &ed25519.N);

  // R = r * B
  mbedtls_ecp_point p;
  mbedtls_ecp_point_init(&p);
  mbedtls_ecp_mul(&ed25519, &p, &r, &ed25519.G, mbedtls_rnd, NULL);

  // encode R into rs[0..31]
  mbedtls_mpi_write_binary_le(&p.Y, rs, 32);
  if (mbedtls_mpi_get_bit(&p.X, 0)) {
    rs[31] |= 0x80;
  }

  // compute public key A for hashing
  K__ed25519_public_key pub;
  K__ed25519_publickey(sk, pub);

  // k = SHA-512(R || A || m) mod N
  sha512_init(&sha512_ctx);
  sha512_update(&sha512_ctx, rs, 32);
  sha512_update(&sha512_ctx, pub, 32);
  sha512_update(&sha512_ctx, m, mlen);
  sha512_final(&sha512_ctx, nonce_hash);

  mbedtls_mpi_read_binary_le(&k, nonce_hash, 64);
  mbedtls_mpi_mod_mpi(&k, &k, &ed25519.N);

  // s = (r + k * a) mod N, where a is the clamped scalar
  mbedtls_mpi_read_binary_le(&s, digest, 32);
  mbedtls_mpi_mul_mpi(&k, &k, &s);
  mbedtls_mpi_mod_mpi(&k, &k, &ed25519.N);
  mbedtls_mpi_add_mpi(&k, &k, &r);
  mbedtls_mpi_mod_mpi(&k, &k, &ed25519.N);

  // write S into rs[32..63]
  mbedtls_mpi_write_binary_le(&k, rs + 32, 32);

  mbedtls_ecp_group_free(&ed25519);
  mbedtls_mpi_free(&r);
  mbedtls_ecp_point_free(&p);
  mbedtls_mpi_free(&k);
  mbedtls_mpi_free(&s);
#else
  (void)m;
  (void)mlen;
  (void)sk;
  (void)pk;
  (void)rs;
#endif
}

__attribute__((weak)) int K__ed25519_randomized_sign_init(ed25519_randomized_sign_state_t *state,
                                                           const K__ed25519_secret_key sk,
                                                           const K__ed25519_public_key pk) {
#ifdef USE_MBEDCRYPTO
  static const uint8_t domain[] = "CanoKey Ed25519 randomized nonce v1";
  uint8_t digest[SHA512_DIGEST_LENGTH];
  uint8_t prefix[32];
  uint8_t random[SHA512_DIGEST_LENGTH];
  mbedtls_ecp_group ed25519;
  mbedtls_ecp_point point;
  mbedtls_mpi nonce;
  int ret = -1;

  if (state == NULL || sk == NULL || pk == NULL) return -1;
  memzero(state, sizeof(*state));
  sha512_raw(sk, sizeof(K__ed25519_secret_key), digest);
  digest[0] &= 248;
  digest[31] &= 127;
  digest[31] |= 64;
  memcpy(state->scalar, digest, sizeof(state->scalar));
  memcpy(prefix, digest + 32, sizeof(prefix));

  mbedtls_ecp_group_init(&ed25519);
  mbedtls_ecp_point_init(&point);
  mbedtls_mpi_init(&nonce);
  if (mbedtls_ecp_group_load(&ed25519, MBEDTLS_ECP_DP_ED25519) != 0) goto cleanup;
  do {
    random_buffer(random, sizeof(random));
    sha512_init(&state->hash);
    sha512_update(&state->hash, domain, sizeof(domain) - 1);
    sha512_update(&state->hash, prefix, sizeof(prefix));
    sha512_update(&state->hash, pk, sizeof(K__ed25519_public_key));
    sha512_update(&state->hash, random, sizeof(random));
    sha512_final(&state->hash, digest);
    if (mbedtls_mpi_read_binary_le(&nonce, digest, sizeof(digest)) != 0 ||
        mbedtls_mpi_mod_mpi(&nonce, &nonce, &ed25519.N) != 0)
      goto cleanup;
  } while (mbedtls_mpi_cmp_int(&nonce, 0) == 0);
  if (mbedtls_mpi_write_binary_le(&nonce, state->nonce, sizeof(state->nonce)) != 0 ||
      mbedtls_ecp_mul(&ed25519, &point, &nonce, &ed25519.G, mbedtls_rnd, NULL) != 0 ||
      mbedtls_mpi_write_binary_le(&point.Y, state->encoded_r, sizeof(state->encoded_r)) != 0)
    goto cleanup;
  if (mbedtls_mpi_get_bit(&point.X, 0)) state->encoded_r[31] |= 0x80;

  sha512_init(&state->hash);
  sha512_update(&state->hash, state->encoded_r, sizeof(state->encoded_r));
  sha512_update(&state->hash, pk, sizeof(K__ed25519_public_key));
  state->active = 1;
  ret = 0;

cleanup:
  mbedtls_mpi_free(&nonce);
  mbedtls_ecp_point_free(&point);
  mbedtls_ecp_group_free(&ed25519);
  memzero(digest, sizeof(digest));
  memzero(prefix, sizeof(prefix));
  memzero(random, sizeof(random));
  if (ret != 0) memzero(state, sizeof(*state));
  return ret;
#else
  (void)state;
  (void)sk;
  (void)pk;
  return -1;
#endif
}

__attribute__((weak)) int K__ed25519_randomized_sign_update(ed25519_randomized_sign_state_t *state,
                                                             const uint8_t *data, size_t len) {
  if (state == NULL || !state->active || (data == NULL && len != 0)) return -1;
  sha512_update(&state->hash, data, len);
  return 0;
}

__attribute__((weak)) int K__ed25519_randomized_sign_final(ed25519_randomized_sign_state_t *state,
                                                            K__ed25519_signature sig) {
#ifdef USE_MBEDCRYPTO
  uint8_t digest[SHA512_DIGEST_LENGTH];
  mbedtls_ecp_group ed25519;
  mbedtls_mpi nonce, challenge, scalar;
  int ret = -1;

  if (state == NULL || sig == NULL || !state->active) return -1;
  sha512_final(&state->hash, digest);
  mbedtls_ecp_group_init(&ed25519);
  mbedtls_mpi_init(&nonce);
  mbedtls_mpi_init(&challenge);
  mbedtls_mpi_init(&scalar);
  if (mbedtls_ecp_group_load(&ed25519, MBEDTLS_ECP_DP_ED25519) != 0 ||
      mbedtls_mpi_read_binary_le(&nonce, state->nonce, sizeof(state->nonce)) != 0 ||
      mbedtls_mpi_read_binary_le(&challenge, digest, sizeof(digest)) != 0 ||
      mbedtls_mpi_mod_mpi(&challenge, &challenge, &ed25519.N) != 0 ||
      mbedtls_mpi_read_binary_le(&scalar, state->scalar, sizeof(state->scalar)) != 0 ||
      mbedtls_mpi_mul_mpi(&challenge, &challenge, &scalar) != 0 ||
      mbedtls_mpi_add_mpi(&challenge, &challenge, &nonce) != 0 ||
      mbedtls_mpi_mod_mpi(&challenge, &challenge, &ed25519.N) != 0)
    goto cleanup;

  memcpy(sig, state->encoded_r, sizeof(state->encoded_r));
  if (mbedtls_mpi_write_binary_le(&challenge, sig + 32, 32) != 0) goto cleanup;
  ret = 0;

cleanup:
  mbedtls_mpi_free(&scalar);
  mbedtls_mpi_free(&challenge);
  mbedtls_mpi_free(&nonce);
  mbedtls_ecp_group_free(&ed25519);
  memzero(digest, sizeof(digest));
  memzero(state, sizeof(*state));
  return ret;
#else
  (void)state;
  (void)sig;
  return -1;
#endif
}

__attribute__((weak)) void K__x25519(K__x25519_key shared_secret, const K__x25519_key private_key,
                                     const K__x25519_key public_key) {
#ifdef USE_MBEDCRYPTO
  mbedtls_ecp_point base;
  mbedtls_ecp_point public;
  mbedtls_ecp_group cv25519;
  mbedtls_mpi sk;

  // init
  mbedtls_ecp_point_init(&base);
  mbedtls_ecp_point_init(&public);
  mbedtls_ecp_group_init(&cv25519);
  mbedtls_mpi_init(&sk);

  // load group
  mbedtls_ecp_group_load(&cv25519, MBEDTLS_ECP_DP_CURVE25519);

  // read base point
  mbedtls_mpi_read_binary(&base.X, public_key, 32);
  mbedtls_mpi_free(&base.Y);
  mbedtls_mpi_lset(&base.Z, 1);

  // read secret
  mbedtls_mpi_read_binary(&sk, private_key, 32);

  // multiply scalar
  mbedtls_ecp_mul(&cv25519, &public, &sk, &base, mbedtls_rnd, NULL);

  // write result
  mbedtls_mpi_write_binary(&public.X, shared_secret, 32);

  mbedtls_ecp_point_free(&base);
  mbedtls_ecp_point_free(&public);
  mbedtls_ecp_group_free(&cv25519);
  mbedtls_mpi_free(&sk);
#else
  (void)shared_secret;
  (void)private_key;
  (void)public_key;
#endif
}

__attribute__((weak)) int K__short_weierstrass_sign_with_scratch(key_type_t type, const ecc_key_t *key,
  const uint8_t *digest, size_t len, uint8_t *sig, void *scratch, size_t scratch_size) {
  (void)scratch;(void)scratch_size;
  return K__short_weierstrass_sign(type,key,digest,len,sig);
}
