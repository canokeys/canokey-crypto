// SPDX-License-Identifier: Apache-2.0
#include <block-cipher.h>
#include <memzero.h>
#include <stdbool.h>
#include <string.h>

static void xor_buf(const uint8_t *in, uint8_t *out, size_t len);
static void increment_iv(uint8_t *iv, uint8_t block_size);

static int block_cipher_crypt(const block_cipher_config *cfg, bool decrypt) {
  if (cfg == NULL || cfg->block_size == 0 || cfg->block_size % 8 != 0) return -1;
  const uint8_t size = cfg->block_size;
  if (cfg->in_size % size != 0 || (cfg->mode != ECB && cfg->iv == NULL)) return -1;
  if (cfg->in_size == 0) return 0;

  // CFB, OFB and CTR use the encryption primitive in both directions.
  const bool use_decrypt = decrypt && (cfg->mode == ECB || cfg->mode == CBC);
  int (*cipher)(const uint8_t *, uint8_t *, const uint8_t *) = use_decrypt ? cfg->decrypt : cfg->encrypt;
  if (cipher == NULL || cfg->in == NULL || cfg->out == NULL) return -1;

  uint8_t block[size], iv[size];
  if (cfg->mode != ECB) memcpy(iv, cfg->iv, size);

  int ret = 0;
  for (size_t offset = 0; offset < cfg->in_size; offset += size) {
    const uint8_t *in = cfg->in + offset;
    switch (cfg->mode) {
    case ECB:
      ret = cipher(in, block, cfg->key);
      break;
    case CBC:
      if (!decrypt) xor_buf(in, iv, size);
      ret = cipher(decrypt ? in : iv, block, cfg->key);
      if (ret < 0) break;
      if (decrypt) xor_buf(iv, block, size);
      // Save the ciphertext before an in-place write can overwrite it.
      memcpy(iv, decrypt ? in : block, size);
      break;
    case CFB:
    case OFB:
    case CTR:
      ret = cipher(iv, block, cfg->key);
      if (ret < 0) break;
      if (cfg->mode == OFB) memcpy(iv, block, size);
      xor_buf(in, block, size);
      if (cfg->mode == CFB) memcpy(iv, decrypt ? in : block, size);
      if (cfg->mode == CTR) increment_iv(iv, size);
      break;
    default:
      ret = -1;
      break;
    }
    if (ret < 0) break;
    memcpy(cfg->out + offset, block, size);
  }

  memzero(block, sizeof(block));
  memzero(iv, sizeof(iv));
  return ret;
}

int block_cipher_enc(block_cipher_config *cfg) { return block_cipher_crypt(cfg, false); }

int block_cipher_dec(block_cipher_config *cfg) { return block_cipher_crypt(cfg, true); }

static void xor_buf(const uint8_t *in, uint8_t *out, size_t len) {
  size_t idx;

  for (idx = 0; idx < len; idx++)
    out[idx] ^= in[idx];
}

static void increment_iv(uint8_t *iv, uint8_t block_size) {
  for (int idx = block_size - 1; idx >= 0; idx--) {
    iv[idx]++;
    if (iv[idx] != 0) break;
  }
}
