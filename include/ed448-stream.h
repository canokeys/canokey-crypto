// SPDX-License-Identifier: Apache-2.0
#ifndef CANOKEY_ED448_STREAM_H
#define CANOKEY_ED448_STREAM_H

#include <ecc.h>
#include <sha3.h>

enum {
  ED448_SCALAR_BYTES = 56,
  ED448_SEED_BYTES = ED448_SCALAR_BYTES + 1,
  ED448_SIG_BYTES = 2 * ED448_SEED_BYTES,
};

// One active message transcript and no retained message bytes. The caller
// erases this state on abort and after finalization.
typedef struct {
  sha3_ctx_t challenge;
  uint8_t scalar[ED448_SCALAR_BYTES];
  uint8_t nonce[ED448_SCALAR_BYTES];
  uint8_t encoded_r[ED448_SEED_BYTES];
} ed448_stream_t;

int K__ed448_stream_init(ed448_stream_t *state, const ecc_key_t *key);
int K__ed448_stream_final(ed448_stream_t *state, uint8_t sig[ED448_SIG_BYTES]);

#endif
