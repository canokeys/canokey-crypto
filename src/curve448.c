// SPDX-License-Identifier: Apache-2.0
#include <ecc.h>
#ifdef CANOKEY_OPENSSL_CURVE448
#include <openssl/evp.h>

__attribute__((weak)) int K__ed448_publickey(uint8_t *out, const uint8_t *seed) {
  size_t length = PUBLIC_KEY_LENGTH[ED448];
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, NULL, seed, PRIVATE_KEY_LENGTH[ED448]);
  int ok = key && EVP_PKEY_get_raw_public_key(key, out, &length) == 1 && length == PUBLIC_KEY_LENGTH[ED448];
  EVP_PKEY_free(key);
  return ok ? 0 : -1;
}

__attribute__((weak)) int K__ed448_sign(uint8_t *out, const uint8_t *seed, const uint8_t *pk, const uint8_t *message,
                                        size_t length) {
  (void)pk; // EVP derives the public key from the seed.
  size_t written = SIGNATURE_LENGTH[ED448];
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED448, NULL, seed, PRIVATE_KEY_LENGTH[ED448]);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ok = key && ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
           EVP_DigestSign(ctx, out, &written, message, length) == 1 && written == SIGNATURE_LENGTH[ED448];
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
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
__attribute__((weak)) int K__x448(uint8_t *out, const uint8_t *scalar, const uint8_t *peer) {
  (void)out;
  (void)scalar;
  (void)peer;
  return -1;
}
#endif
