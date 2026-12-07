// SPDX-License-Identifier: Apache-2.0
#ifndef CANOKEY_MLDSA_STREAM_CACHE_H
#define CANOKEY_MLDSA_STREAM_CACHE_H
#include <ml-dsa-87.h>

/* Host-only cache shared by every parameter set, keyed by the address of the
 * caller's signing state. The common-state abort API must also release
 * streams started through the ML-DSA-44 split interface. */
typedef struct {
  const void *owner;
  uint8_t sig[MLDSA87_SIGNATURE_BYTES]; /* Largest supported signature. */
  size_t sig_len;
} mldsa_stream_cache_t;

mldsa_stream_cache_t *mldsa_stream_cache_acquire(const void *state);
mldsa_stream_cache_t *mldsa_stream_cache_find(const void *state);
void mldsa_stream_cache_release(mldsa_stream_cache_t *slot);
#endif
