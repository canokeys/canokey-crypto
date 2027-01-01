// SPDX-License-Identifier: Apache-2.0
//! Host-only consumer. All inputs are public test data.
use canokey_crypto_native::{Native, api::*};

fn emit(name: &str, data: &[u8]) {
    print!("{name} ");
    for byte in data {
        print!("{byte:02x}");
    }
    println!();
}

fn sign_payload<C: Keccak256 + Secp256k1>(provider: &mut C, scalar: &[u8; 32], payload: &[u8]) {
    let mut digest = [0; 32];
    provider.keccak256(payload, &mut digest);
    let mut signature = EcdsaSignature([0; 64]);
    provider
        .secp256k1_sign(scalar, Prehash(&digest), &mut signature)
        .unwrap();
    emit("keccak", &digest);
    emit("ecdsa", &signature.0);
}

fn main() {
    // SAFETY: the host fixture links the checked PSA provider and owns it
    // on this one thread for the duration of the process.
    let mut provider = unsafe { Native::new() };
    let message = b"abc";
    let key = [0xaa; 131];
    let mut short = [0; 20];
    let mut medium = [0; 32];
    let mut long = [0; 64];
    provider.sha256(message, &mut medium);
    emit("sha256", &medium);
    provider.sha512(message, &mut long);
    emit("sha512", &long);
    // Cover direct padding and the key-hashing path at both block widths.
    for n in [0, 63, 64, 65, 127, 128, 129, 131] {
        let key = &key[..n];
        provider.hmac_sha1(key, message, &mut short);
        emit(&format!("hmac-sha1-{n}"), &short);
        provider.hmac_sha256(key, message, &mut medium);
        emit(&format!("hmac-sha256-{n}"), &medium);
        provider.hmac_sha512(key, message, &mut long);
        emit(&format!("hmac-sha512-{n}"), &long);
    }

    let scalar = core::array::from_fn(|i| (i + 1) as u8);
    let mut public = Secp256k1Public([0; 64]);
    provider.secp256k1_public(&scalar, &mut public).unwrap();
    emit("secp256k1", &public.0);
    sign_payload(&mut provider, &scalar, message);
    assert!(provider.secp256k1_public(&[0; 32], &mut public).is_err());
    assert!(
        provider
            .secp256k1_sign(&[0xff; 32], Prehash(&medium), &mut EcdsaSignature([0; 64]))
            .is_err()
    );

    provider.ed25519_public(&scalar, &mut medium).unwrap();
    emit("ed25519", &medium);
    let mut signature = Ed25519Signature([0; 64]);
    provider
        .ed25519_sign(&scalar, message, &mut signature)
        .unwrap();
    emit("eddsa", &signature.0);

    provider.x25519_public(&scalar, &mut medium).unwrap();
    emit("x25519", &medium);
    let mut peer = [0x42; 32];
    peer[31] |= 0x80; // RFC 7748 requires masking the unused bit.
    provider.x25519(&scalar, &peer, &mut medium).unwrap();
    emit("agreement", &medium);
    assert!(provider.x25519(&scalar, &[0; 32], &mut medium).is_err());
    assert_eq!(medium, [0; 32]);
}
