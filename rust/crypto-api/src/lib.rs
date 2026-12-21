// SPDX-License-Identifier: Apache-2.0
#![no_std]
#![forbid(unsafe_code)]
//! Synchronous primitive contracts. Borrow outputs to keep large values in
//! caller-owned storage. A provider may require exclusive hardware access.

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Error;

pub trait Sha256 {
    fn sha256(&mut self, message: &[u8], out: &mut [u8; 32]);
}

pub trait Sha512 {
    fn sha512(&mut self, message: &[u8], out: &mut [u8; 64]);
}

pub trait Keccak256 {
    /// Keccak padding (0x01), distinct from SHA3-256 (0x06).
    fn keccak256(&mut self, message: &[u8], out: &mut [u8; 32]);
}

pub trait HmacSha1 {
    fn hmac_sha1(&mut self, key: &[u8], message: &[u8], out: &mut [u8; 20]);
}

pub trait HmacSha256 {
    fn hmac_sha256(&mut self, key: &[u8], message: &[u8], out: &mut [u8; 32]);
}

pub trait HmacSha512 {
    fn hmac_sha512(&mut self, key: &[u8], message: &[u8], out: &mut [u8; 64]);
}

/// Exactly one precomputed 256-bit digest. The signer does no hashing.
pub struct Prehash<'a>(pub &'a [u8; 32]);

/// Big-endian affine X || Y, without a point prefix.
pub struct Secp256k1Public(pub [u8; 64]);

/// Fixed-width big-endian r || s. No recovery identifier or low-S guarantee.
pub struct EcdsaSignature(pub [u8; 64]);

pub trait Secp256k1 {
    /// Scalar is big-endian. Outputs are valid only on success.
    fn secp256k1_public(
        &mut self,
        scalar: &[u8; 32],
        out: &mut Secp256k1Public,
    ) -> Result<(), Error>;
    fn secp256k1_sign(
        &mut self,
        scalar: &[u8; 32],
        digest: Prehash<'_>,
        out: &mut EcdsaSignature,
    ) -> Result<(), Error>;
}

/// RFC 8032 Enc(R) || S.
pub struct Ed25519Signature(pub [u8; 64]);

pub trait Ed25519 {
    fn ed25519_public(&mut self, seed: &[u8; 32], out: &mut [u8; 32]) -> Result<(), Error>;
    /// Pure Ed25519 over the original message, with an empty context.
    fn ed25519_sign(
        &mut self,
        seed: &[u8; 32],
        message: &[u8],
        out: &mut Ed25519Signature,
    ) -> Result<(), Error>;
}

pub trait X25519 {
    /// RFC 7748 little-endian inputs and outputs, including the private input.
    fn x25519_public(&mut self, scalar: &[u8; 32], out: &mut [u8; 32]) -> Result<(), Error>;
    /// Reject all-zero shared secrets. Only consume output on success.
    fn x25519(
        &mut self,
        scalar: &[u8; 32],
        peer: &[u8; 32],
        out: &mut [u8; 32],
    ) -> Result<(), Error>;
}
