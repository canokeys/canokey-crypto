// SPDX-License-Identifier: Apache-2.0
#include <algo.h>

const uint16_t PRIVATE_KEY_LENGTH[KEY_TYPE_PKC_END] = {
    [SECP256R1] = 32,  [SECP256K1] = 32, [SECP384R1] = 48,  [SM2] = 32,       [ED25519] = 32,
    [X25519] = 32,     [RSA2048] = 128,  [RSA3072] = 192,   [RSA4096] = 256,  [SECP521R1] = 66,
    [MLKEM768] = 2400, [MLDSA65] = 4000, [MLKEM512] = 1632, [MLDSA44] = 2560,
    [ED448] = 57, [X448] = 56,
};
const uint16_t PUBLIC_KEY_LENGTH[KEY_TYPE_PKC_END] = {
    [SECP256R1] = 64,  [SECP256K1] = 64, [SECP384R1] = 96, [SM2] = 64,       [ED25519] = 32,
    [X25519] = 32,     [RSA2048] = 256,  [RSA3072] = 384,  [RSA4096] = 512,  [SECP521R1] = 132,
    [MLKEM768] = 1184, [MLDSA65] = 1952, [MLKEM512] = 800, [MLDSA44] = 1312,
    [ED448] = 57, [X448] = 56,
};
const uint16_t SIGNATURE_LENGTH[KEY_TYPE_PKC_END] = {
    [SECP256R1] = 64, [SECP256K1] = 64, [SECP384R1] = 96, [SM2] = 64,       [ED25519] = 64,
    [X25519] = 64,    [RSA2048] = 256,  [RSA3072] = 384,  [RSA4096] = 512,  [SECP521R1] = 132,
    [MLKEM768] = 0,   [MLDSA65] = 3309, [MLKEM512] = 0,   [MLDSA44] = 2420,
    [ED448] = 114, [X448] = 0,
};
