// SPDX-License-Identifier: Apache-2.0
//! RFC 2104 over the selected SHA provider. Each stack reservation holds
//! the aligned native context followed by one zero-initialized pad block.
//! The final C build checks context sizes via rust_crypto.h.
use super::{Native, api, memzero};

const DEFAULT_CONTEXT_BYTES: usize = 256;

type Init = unsafe extern "C" fn(*mut u8);
type Update = unsafe extern "C" fn(*mut u8, *const u8, usize);
type Final = unsafe extern "C" fn(*mut u8, *mut u8);

struct Hash {
    context_bytes: u16,
    digest_bytes: u8,
    init: Init,
    update: Update,
    finish: Final,
}

/// Reject malformed decimal parameters at compile time.
const fn build_value(value: Option<&str>, default: usize) -> usize {
    let Some(value) = value else {
        return default;
    };
    let digits = value.as_bytes();
    assert!(!digits.is_empty(), "empty SHA context parameter");
    let mut parsed = 0;
    let mut i = 0;
    while i < digits.len() {
        assert!(
            digits[i].is_ascii_digit(),
            "SHA context parameter must be decimal"
        );
        parsed = parsed * 10 + (digits[i] - b'0') as usize;
        i += 1;
    }
    parsed
}

/// Give the byte array the provider's alignment without reserving an extra word.
const ALIGN: usize = build_value(option_env!("CANOKEY_SHA_CONTEXT_ALIGN"), 8);
const _: () = assert!(
    ALIGN == 4 || ALIGN == 8,
    "SHA context alignment must be 4 or 8"
);
struct Words<const WIDE: bool>;
trait Width {
    type Word;
}
impl Width for Words<true> {
    type Word = u64;
}
impl Width for Words<false> {
    type Word = u32;
}
type Word = <Words<{ ALIGN == 8 }> as Width>::Word;
const _: () = assert!(core::mem::align_of::<Word>() >= ALIGN);
#[repr(C)]
struct Workspace<B: ?Sized> {
    align: [Word; 0],
    bytes: B,
}

#[inline(never)]
fn hmac(hash: &Hash, workspace: &mut Workspace<[u8]>, key: &[u8], input: &[u8], out: &mut [u8]) {
    let workspace = &mut workspace.bytes;
    debug_assert_eq!(out.len(), usize::from(hash.digest_bytes));
    let (context, pad) = workspace.split_at_mut(usize::from(hash.context_bytes));
    let state = context.as_mut_ptr();
    if key.len() > pad.len() {
        // SAFETY: The aligned context matches the provider. The digest fits
        // in one pad block and the update consumes the key synchronously.
        unsafe {
            (hash.init)(state);
            (hash.update)(state, key.as_ptr(), key.len());
            (hash.finish)(state, pad.as_mut_ptr());
        }
    } else {
        pad[..key.len()].copy_from_slice(key);
    }
    for byte in &mut *pad {
        *byte ^= 0x36;
    }
    // SAFETY: The wrapper pairs a fixed-size output and aligned context
    // with this provider. Updates do not retain their inputs.
    unsafe {
        (hash.init)(state);
        (hash.update)(state, pad.as_ptr(), pad.len());
        (hash.update)(state, input.as_ptr(), input.len());
        (hash.finish)(state, out.as_mut_ptr());
    }
    for byte in &mut *pad {
        *byte ^= 0x36 ^ 0x5c;
    }
    // SAFETY: Same provider and buffers. After finalization the whole
    // workspace is exclusively available for erasure.
    unsafe {
        (hash.init)(state);
        (hash.update)(state, pad.as_ptr(), pad.len());
        (hash.update)(state, out.as_ptr(), usize::from(hash.digest_bytes));
        (hash.finish)(state, out.as_mut_ptr());
        memzero(workspace.as_mut_ptr().cast(), workspace.len());
    }
}

macro_rules! hmac {
    ($cap:ident, $name:ident, $init:ident, $update:ident, $final:ident,
     $context:literal, $block:expr, $digest:expr) => {
        unsafe extern "C" {
            fn $init(ctx: *mut u8);
            fn $update(ctx: *mut u8, data: *const u8, len: usize);
            fn $final(ctx: *mut u8, out: *mut u8);
        }

        impl api::$cap for Native {
            #[inline]
            fn $name(&mut self, key: &[u8], input: &[u8], out: &mut [u8; $digest]) {
                const CONTEXT: usize = build_value(option_env!($context), DEFAULT_CONTEXT_BYTES);
                const _: () =
                    assert!(CONTEXT > 0 && CONTEXT <= u16::MAX as usize && CONTEXT % ALIGN == 0);
                const _: () = assert!($digest <= $block);
                const HASH: Hash = Hash {
                    context_bytes: CONTEXT as u16,
                    digest_bytes: $digest,
                    init: $init,
                    update: $update,
                    finish: $final,
                };
                // Zeroed: PSA host contexts must start inactive.
                let mut workspace = Workspace {
                    align: [],
                    bytes: [0; CONTEXT + $block],
                };
                hmac(&HASH, &mut workspace, key, input, out);
            }
        }
    };
}
#[cfg(feature = "hmac-sha1")]
hmac!(
    HmacSha1,
    hmac_sha1,
    sha1_init,
    sha1_update,
    sha1_final,
    "CANOKEY_SHA1_CONTEXT_BYTES",
    64,
    20
);
#[cfg(feature = "hmac-sha256")]
hmac!(
    HmacSha256,
    hmac_sha256,
    sha256_init,
    sha256_update,
    sha256_final,
    "CANOKEY_SHA256_CONTEXT_BYTES",
    64,
    32
);
#[cfg(feature = "hmac-sha512")]
hmac!(
    HmacSha512,
    hmac_sha512,
    sha512_init,
    sha512_update,
    sha512_final,
    "CANOKEY_SHA512_CONTEXT_BYTES",
    128,
    64
);
