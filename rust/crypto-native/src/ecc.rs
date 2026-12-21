// SPDX-License-Identifier: Apache-2.0
//! Native key layout and selectors are checked by rust_crypto.h.
use super::Native;

const KEY_BYTES: usize = 66 + 132;

unsafe extern "C" {
    fn ecc_public_bytes(alg: u8, key: *mut u8, out: *mut u8, capacity: usize) -> i32;
    #[cfg(any(feature = "secp256k1", feature = "ed25519"))]
    fn ecc_sign_bytes(
        alg: u8,
        key: *mut u8,
        material_bytes: usize,
        input: *const u8,
        len: usize,
        out: *mut u8,
        capacity: usize,
    ) -> i32;
    #[cfg(feature = "x25519")]
    fn ecc_agree_bytes(
        alg: u8,
        key: *const u8,
        peer: *const u8,
        len: usize,
        out: *mut u8,
        capacity: usize,
    ) -> i32;
}

impl Native {
    #[cfg(feature = "ecc-workspace")]
    /// Use a previously validated scalar or seed in an ecc_key_t. Return
    /// the encoded width or a negative native status.
    #[inline]
    pub fn public_from_workspace(&mut self, alg: u8, key: &mut [u8], out: &mut [u8]) -> i32 {
        self.public_bytes(alg, key, out)
    }

    #[inline]
    fn public_bytes(&mut self, alg: u8, key: &mut [u8], out: &mut [u8]) -> i32 {
        if key.len() < KEY_BYTES {
            return -1;
        }
        // SAFETY: ecc_key_t is byte-aligned. C checks the selector and capacity.
        unsafe { ecc_public_bytes(alg, key.as_mut_ptr(), out.as_mut_ptr(), out.len()) }
    }
}

#[cfg(any(feature = "secp256k1", feature = "ed25519", feature = "x25519"))]
mod fixed {
    use super::{KEY_BYTES, Native};
    use crate::{api, memzero};

    #[cfg(feature = "secp256k1")]
    const SECP256K1: u8 = 0x01;
    #[cfg(feature = "ed25519")]
    const ED25519: u8 = 0x03;
    #[cfg(feature = "x25519")]
    const X25519: u8 = 0x04;

    #[repr(align(4))]
    struct Key([u8; KEY_BYTES]);

    impl Key {
        #[cfg(feature = "secp256k1")]
        fn load_secp256k1(
            &mut self,
            scalar: &[u8; 32],
            out: &mut [u8; 64],
        ) -> Result<(), api::Error> {
            unsafe extern "C" {
                fn secp256k1_scalar_valid(key: *const u8) -> i32;
            }
            self.0[..32].copy_from_slice(scalar);
            // SAFETY: the initialized key contains the full native private slot.
            if unsafe { secp256k1_scalar_valid(self.0.as_ptr()) } != 1 {
                out.fill(0);
                return Err(api::Error);
            }
            Ok(())
        }

        #[cfg(any(feature = "secp256k1", feature = "ed25519"))]
        fn sign(&mut self, alg: u8, input: &[u8], out: &mut [u8; 64]) -> Result<(), api::Error> {
            // SAFETY: C validates the digest or message and output widths.
            // The fixed key has no trailing product scratch.
            let written = unsafe {
                super::ecc_sign_bytes(
                    alg,
                    self.0.as_mut_ptr(),
                    KEY_BYTES,
                    input.as_ptr(),
                    input.len(),
                    out.as_mut_ptr(),
                    out.len(),
                )
            };
            checked(written, out)
        }
    }

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the fixed workspace is live and exclusively borrowed.
            unsafe { memzero(self.0.as_mut_ptr().cast(), KEY_BYTES) }
        }
    }

    fn checked<const N: usize>(written: i32, out: &mut [u8; N]) -> Result<(), api::Error> {
        if written as usize == N {
            Ok(())
        } else {
            out.fill(0);
            Err(api::Error)
        }
    }

    #[cfg(feature = "secp256k1")]
    impl api::Secp256k1 for Native {
        fn secp256k1_public(
            &mut self,
            scalar: &[u8; 32],
            out: &mut api::Secp256k1Public,
        ) -> Result<(), api::Error> {
            let mut key = Key([0; KEY_BYTES]);
            key.load_secp256k1(scalar, &mut out.0)?;
            checked(
                self.public_bytes(SECP256K1, &mut key.0, &mut out.0),
                &mut out.0,
            )
        }
        fn secp256k1_sign(
            &mut self,
            scalar: &[u8; 32],
            digest: api::Prehash<'_>,
            out: &mut api::EcdsaSignature,
        ) -> Result<(), api::Error> {
            let mut key = Key([0; KEY_BYTES]);
            key.load_secp256k1(scalar, &mut out.0)?;
            key.sign(SECP256K1, digest.0, &mut out.0)
        }
    }

    #[cfg(feature = "ed25519")]
    impl api::Ed25519 for Native {
        fn ed25519_public(
            &mut self,
            seed: &[u8; 32],
            out: &mut [u8; 32],
        ) -> Result<(), api::Error> {
            let mut key = Key([0; KEY_BYTES]);
            key.0[..32].copy_from_slice(seed);
            checked(self.public_bytes(ED25519, &mut key.0, out), out)
        }
        fn ed25519_sign(
            &mut self,
            seed: &[u8; 32],
            message: &[u8],
            out: &mut api::Ed25519Signature,
        ) -> Result<(), api::Error> {
            let mut key = Key([0; KEY_BYTES]);
            key.0[..32].copy_from_slice(seed);
            key.sign(ED25519, message, &mut out.0)
        }
    }

    #[cfg(feature = "x25519")]
    fn import_scalar(key: &mut Key, scalar: &[u8; 32]) {
        // RFC 7748 decodeScalar25519, stored in the native big-endian slot.
        key.0[..32].copy_from_slice(scalar);
        key.0[..32].reverse();
        key.0[31] &= 0xf8;
        key.0[0] = (key.0[0] & 0x7f) | 0x40;
    }

    #[cfg(feature = "x25519")]
    impl api::X25519 for Native {
        fn x25519_public(
            &mut self,
            scalar: &[u8; 32],
            out: &mut [u8; 32],
        ) -> Result<(), api::Error> {
            let mut key = Key([0; KEY_BYTES]);
            import_scalar(&mut key, scalar);
            checked(self.public_bytes(X25519, &mut key.0, out), out)
        }
        fn x25519(
            &mut self,
            scalar: &[u8; 32],
            peer: &[u8; 32],
            out: &mut [u8; 32],
        ) -> Result<(), api::Error> {
            let mut key = Key([0; KEY_BYTES]);
            import_scalar(&mut key, scalar);
            let mut u = *peer;
            u[31] &= 0x7f;
            out.fill(0);
            // SAFETY: the peer and output are disjoint RFC 7748 values.
            let written = unsafe {
                super::ecc_agree_bytes(
                    X25519,
                    key.0.as_ptr(),
                    u.as_ptr(),
                    u.len(),
                    out.as_mut_ptr(),
                    out.len(),
                )
            };
            checked(written, out)
        }
    }
}
