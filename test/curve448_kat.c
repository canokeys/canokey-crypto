// SPDX-License-Identifier: Apache-2.0
#include <ecc.h>
#include <stdio.h>
#include <string.h>
#include "curve448_vectors.h"

int main(void) {
  ecc_key_t key = {0};
  uint8_t result[ED448_SIGNATURE_BYTES];
  memcpy(key.pri, seed, sizeof(seed));
  if (ecc_complete_key(ED448, &key) || memcmp(key.pub, public_ed, sizeof(public_ed)) ||
      ecc_sign(ED448, &key, (const uint8_t *)"", 0, result) || memcmp(result, signature, sizeof(signature))) {
    fputs("RFC 8032 Ed448 public key or signature mismatch\n", stderr);
    return 1;
  }
  memcpy(key.pri, scalar, sizeof(scalar));
  const uint8_t zero[X448_BYTES] = {0};
  if (ecc_complete_key(X448, &key) || memcmp(key.pub, public_x, sizeof(public_x)) ||
      ecdh(X448, key.pri, peer, result) || memcmp(result, secret, sizeof(secret)) ||
      ecdh(X448, key.pri, zero, result) == 0) {
    fputs("RFC 7748 X448 public key, shared secret or all-zero rejection failed\n", stderr);
    return 1;
  }
  return 0;
}
