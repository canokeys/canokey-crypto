// SPDX-License-Identifier: Apache-2.0
#![no_std]
//! Native implementation of the capability traits. The final executable
//! supplies the C library, hardware overrides and synchronous ownership.

pub use canokey_crypto_api as api;

#[cfg(any(
    feature = "ecc-workspace",
    feature = "secp256k1",
    feature = "ed25519",
    feature = "x25519"
))]
mod ecc;
#[cfg(any(
    feature = "hmac-sha1",
    feature = "hmac-sha256",
    feature = "hmac-sha512"
))]
mod hmac;

#[cfg(any(
    feature = "hmac-sha1",
    feature = "hmac-sha256",
    feature = "hmac-sha512",
    feature = "secp256k1",
    feature = "ed25519",
    feature = "x25519"
))]
unsafe extern "C" {
    fn memzero(ptr: *mut core::ffi::c_void, len: usize);
}

/// A non-transferable capability for a serialized native session.
pub struct Native(core::marker::PhantomData<*mut ()>);

impl Native {
    /// # Safety
    /// Serialize all access to the backend, including IRQs and callbacks.
    /// Link active implementations for each selected primitive, with the
    /// matching C ABI and SHA context reservations. Infallible hash functions
    /// require a provider that completes synchronously or terminates on error.
    pub unsafe fn new() -> Self {
        Self(core::marker::PhantomData)
    }
}

macro_rules! digest {
    ($feature:literal, $cap:ident, $name:ident, $raw:ident, $bytes:literal) => {
        #[cfg(feature = $feature)]
        impl api::$cap for Native {
            #[inline]
            fn $name(&mut self, message: &[u8], out: &mut [u8; $bytes]) {
                unsafe extern "C" {
                    fn $raw(input: *const u8, len: usize, out: *mut u8);
                }
                // SAFETY: the slices are disjoint and the output has the
                // fixed digest length declared by sha.h or sha3.h.
                unsafe { $raw(message.as_ptr(), message.len(), out.as_mut_ptr()) }
            }
        }
    };
}

digest!("sha256", Sha256, sha256, sha256_raw, 32);
digest!("sha512", Sha512, sha512, sha512_raw, 64);
digest!("keccak", Keccak256, keccak256, keccak_256_raw, 32);
