#ifndef CANOKEY_CRYPTO_ALGO_H
#define CANOKEY_CRYPTO_ALGO_H

#include <stddef.h>
#include <stdint.h>

/* Public-key IDs agree with CanoKey Core's platform ABI and persisted key records. */
typedef enum {
  RSA2048 = 0x05,
  RSA3072 = 0x06,
  RSA4096 = 0x07,
  SECP256R1 = 0x00,
  SECP256K1 = 0x01,
  SECP384R1 = 0x02,
  SECP521R1 = 0x08,
  SM2 = 0x09,
  ED25519 = 0x03,
  X25519 = 0x04,
  ED448 = 0x0E,
  X448 = 0x0F,
  MLDSA44 = 0x0D,
  MLDSA65 = 0x0B,
  MLDSA87 = 0x10,
  MLKEM512 = 0x0C,
  MLKEM768 = 0x0A,
  MLKEM1024 = 0x11,
  KEY_TYPE_PKC_END = 18,
  TDEA,
  AES128,
  AES192,
  AES256,
} key_type_t;

/* Encoded lengths fit in 16 bits; widen to size_t at arithmetic boundaries. */
extern const uint16_t PRIVATE_KEY_LENGTH[KEY_TYPE_PKC_END];
extern const uint16_t PUBLIC_KEY_LENGTH[KEY_TYPE_PKC_END];
extern const uint16_t SIGNATURE_LENGTH[KEY_TYPE_PKC_END];

#define IS_RSA(type) ((type) == RSA2048 || (type) == RSA3072 || (type) == RSA4096)
#define IS_ECC(type)                                                                                                   \
  ((type) == SECP256R1 || (type) == SECP256K1 || (type) == SECP384R1 || (type) == SECP521R1 || (type) == SM2 ||        \
   (type) == ED25519 || (type) == X25519 || (type) == ED448 || (type) == X448)
#define IS_SHORT_WEIERSTRASS(type)                                                                                     \
  ((type) == SECP256R1 || (type) == SECP256K1 || (type) == SECP384R1 || (type) == SECP521R1 || (type) == SM2)
#define IS_MLDSA(type) ((type) == MLDSA44 || (type) == MLDSA65 || (type) == MLDSA87)
#define IS_MLKEM(type) ((type) == MLKEM512 || (type) == MLKEM768 || (type) == MLKEM1024)

#endif // CANOKEY_CRYPTO_ALGO_H
