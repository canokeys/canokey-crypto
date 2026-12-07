// SPDX-License-Identifier: Apache-2.0
#include "curve448_vectors.h"
#include <ecc.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  ecc_key_t key = {0};
  uint8_t result[sizeof(signature)];
  if (ed448_check_vector(seed, public_ed, NULL, 0, signature) ||
      ed448_check_vector(ed448_short_seed, ed448_short_public, ed448_short_message, sizeof(ed448_short_message),
                         ed448_short_signature) ||
      ed448_check_vector(ed448_long_seed, ed448_long_public, ed448_long_message, sizeof(ed448_long_message),
                         ed448_long_signature)) {
    fputs("RFC 8032 Ed448 public key or signature mismatch\n", stderr);
    return 1;
  }
  memcpy(key.pri, scalar, sizeof(scalar));
  const uint8_t zero[sizeof(peer)] = {0};
  if (ecc_complete_key(X448, &key) || memcmp(key.pub, public_x, sizeof(public_x)) ||
      ecdh(X448, key.pri, peer, result) || memcmp(result, secret, sizeof(secret)) ||
      ecdh(X448, key.pri, zero, result) == 0) {
    fputs("RFC 7748 X448 public key, shared secret or all-zero rejection failed\n", stderr);
    return 1;
  }
  return 0;
}
