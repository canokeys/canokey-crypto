// SPDX-License-Identifier: Apache-2.0
// Compile the Rust ABI assertions with the same headers as the host provider.
#include <rand.h>
#include <rust_crypto.h>

// Replace the library's weak test RNG on macOS and glibc 2.36+.
uint32_t random32(void) { return arc4random(); }
void random_buffer(uint8_t *buf, size_t len) { arc4random_buf(buf, len); }
