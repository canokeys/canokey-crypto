// SPDX-License-Identifier: Apache-2.0
#include <ecc.h>
#include <ed448-stream.h>
#ifdef CANOKEY_OPENSSL_CURVE448
#include <memzero.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>

__attribute__((weak)) int K__ed448_publickey(uint8_t *out, const uint8_t *seed) {
  size_t length = PUBLIC_KEY_LENGTH[ED448];
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, NULL, seed, PRIVATE_KEY_LENGTH[ED448]);
  int ok = key && EVP_PKEY_get_raw_public_key(key, out, &length) == 1 && length == PUBLIC_KEY_LENGTH[ED448];
  EVP_PKEY_free(key);
  return ok ? 0 : -1;
}

static int openssl_ed448_sign(uint8_t *out, const uint8_t *seed, const uint8_t *message, size_t length) {
  size_t written = SIGNATURE_LENGTH[ED448];
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, NULL, seed, PRIVATE_KEY_LENGTH[ED448]);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ok = key && ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
           EVP_DigestSign(ctx, out, &written, message, length) == 1 && written == SIGNATURE_LENGTH[ED448];
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  return ok ? 0 : -1;
}

__attribute__((weak)) int K__ed448_sign(uint8_t *out, const uint8_t *seed, const uint8_t *pk, const uint8_t *message,
                                        size_t length) {
  (void)pk; // The facade supplies a matching key. EVP binds the seed-derived public key.
  return openssl_ed448_sign(out, seed, message, length);
}

static BIGNUM *ed448_order(void) {
  // RFC 8032 subgroup order, most significant hex digit first.
  BIGNUM *order = NULL;
  if (!BN_hex2bn(&order, "3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
                         "7CCA23E9C44EDB49AED63690216CC2728DC58F552378C292AB5844F3")) {
    BN_free(order);
    return NULL;
  }
  return order;
}

static void ed448_dom4(sha3_ctx_t *hash) {
  static const uint8_t domain[] = "SigEd448\0";
  shake256_init(hash);
  shake_update(hash, domain, sizeof(domain));
}

__attribute__((weak)) int K__ed448_stream_init(ed448_stream_t *state, const ecc_key_t *key) {
  static const uint8_t empty[] = "";
  uint8_t transcript[1 + ED448_SIG_BYTES], nonce_key[ED448_SEED_BYTES], digest[ED448_SIG_BYTES];
  BN_CTX *ctx = BN_CTX_secure_new();
  BIGNUM *order = ed448_order(), *nonce = BN_secure_new();
  int ok = 0;

  shake256_raw(key->pri, ED448_SEED_BYTES, transcript + 1, ED448_SIG_BYTES);
  memcpy(state->scalar, transcript + 1, sizeof(state->scalar));
  state->scalar[0] &= 0xfc;
  state->scalar[ED448_SCALAR_BYTES - 1] |= 0x80;
  transcript[0] = 0x00;
  // EVP has a one-shot interface. Its signature with a disposable seed and
  // empty message supplies R. Derive the corresponding nonce as in RFC 8032.
  if (ctx && order && nonce && RAND_priv_bytes(transcript + 1, ED448_SEED_BYTES) == 1) {
    shake256_raw(transcript, sizeof(transcript), nonce_key, sizeof(nonce_key));
    if (openssl_ed448_sign(digest, nonce_key, empty, 0) != 0) goto cleanup;
    memcpy(state->encoded_r, digest, sizeof(state->encoded_r));
    shake256_raw(nonce_key, sizeof(nonce_key), digest, sizeof(digest));
    ed448_dom4(&state->challenge);
    shake_update(&state->challenge, digest + ED448_SEED_BYTES, ED448_SEED_BYTES);
    shake_finalize(&state->challenge);
    shake_squeeze(&state->challenge, digest, sizeof(digest));
    BN_set_flags(nonce, BN_FLG_CONSTTIME);
    ok = BN_lebin2bn(digest, sizeof(digest), nonce) && BN_nnmod(nonce, nonce, order, ctx) && !BN_is_zero(nonce) &&
         BN_bn2lebinpad(nonce, state->nonce, sizeof(state->nonce)) == sizeof(state->nonce);
  }
  if (ok) {
    ed448_dom4(&state->challenge);
    shake_update(&state->challenge, state->encoded_r, sizeof(state->encoded_r));
    shake_update(&state->challenge, key->pub, ED448_SEED_BYTES);
  }
cleanup:
  BN_clear_free(nonce);
  BN_free(order);
  BN_CTX_free(ctx);
  memzero(transcript, sizeof(transcript));
  memzero(nonce_key, sizeof(nonce_key));
  memzero(digest, sizeof(digest));
  return ok ? 0 : -1;
}

__attribute__((weak)) int K__ed448_stream_final(ed448_stream_t *state, uint8_t sig[ED448_SIG_BYTES]) {
  uint8_t digest[ED448_SIG_BYTES];
  BN_CTX *ctx = BN_CTX_secure_new();
  BIGNUM *order = ed448_order(), *scalar = BN_secure_new(), *nonce = BN_secure_new(), *challenge = BN_new();

  shake_finalize(&state->challenge);
  shake_squeeze(&state->challenge, digest, sizeof(digest));
  if (scalar) BN_set_flags(scalar, BN_FLG_CONSTTIME);
  if (nonce) BN_set_flags(nonce, BN_FLG_CONSTTIME);
  int ok = ctx && order && scalar && nonce && challenge && BN_lebin2bn(digest, sizeof(digest), challenge) &&
           BN_lebin2bn(state->scalar, sizeof(state->scalar), scalar) &&
           BN_lebin2bn(state->nonce, sizeof(state->nonce), nonce) &&
           BN_mod_mul(scalar, challenge, scalar, order, ctx) && BN_mod_add(scalar, scalar, nonce, order, ctx) &&
           BN_bn2lebinpad(scalar, sig + ED448_SEED_BYTES, ED448_SEED_BYTES) == ED448_SEED_BYTES;
  if (ok) memcpy(sig, state->encoded_r, sizeof(state->encoded_r));
  BN_clear_free(challenge);
  BN_clear_free(nonce);
  BN_clear_free(scalar);
  BN_free(order);
  BN_CTX_free(ctx);
  memzero(digest, sizeof(digest));
  return ok ? 0 : -1;
}

__attribute__((weak)) int K__x448(uint8_t *out, const uint8_t *scalar, const uint8_t *peer) {
  size_t written = PRIVATE_KEY_LENGTH[X448];
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, NULL, scalar, PRIVATE_KEY_LENGTH[X448]);
  EVP_PKEY *public_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X448, NULL, peer, PUBLIC_KEY_LENGTH[X448]);
  EVP_PKEY_CTX *ctx = key ? EVP_PKEY_CTX_new(key, NULL) : NULL;
  int ok = ctx && public_key && EVP_PKEY_derive_init(ctx) == 1 && EVP_PKEY_derive_set_peer(ctx, public_key) == 1 &&
           EVP_PKEY_derive(ctx, out, &written) == 1 && written == PRIVATE_KEY_LENGTH[X448];
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(public_key);
  EVP_PKEY_free(key);
  return ok ? 0 : -1;
}

#else
/* A port without the software backend supplies strong primitive overrides. */
__attribute__((weak)) int K__ed448_publickey(uint8_t *out, const uint8_t *seed) {
  (void)out;
  (void)seed;
  return -1;
}
__attribute__((weak)) int K__ed448_sign(uint8_t *out, const uint8_t *seed, const uint8_t *pk, const uint8_t *message,
                                        size_t length) {
  (void)out;
  (void)seed;
  (void)pk;
  (void)message;
  (void)length;
  return -1;
}
__attribute__((weak)) int K__ed448_stream_init(ed448_stream_t *state, const ecc_key_t *key) {
  (void)state;
  (void)key;
  return -1;
}
__attribute__((weak)) int K__ed448_stream_final(ed448_stream_t *state, uint8_t sig[ED448_SIG_BYTES]) {
  (void)state;
  (void)sig;
  return -1;
}
__attribute__((weak)) int K__x448(uint8_t *out, const uint8_t *scalar, const uint8_t *peer) {
  (void)out;
  (void)scalar;
  (void)peer;
  return -1;
}
#endif
