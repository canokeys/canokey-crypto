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
    // Keep the provider and aligned context paired for every pass.
    let state = context.as_mut_ptr();
    let init = || {
        // SAFETY: The macro reserves the provider's complete context.
        unsafe { (hash.init)(state) };
    };
    let update = |bytes: &[u8]| {
        // SAFETY: Each update follows init and consumes its slice synchronously.
        unsafe { (hash.update)(state, bytes.as_ptr(), bytes.len()) };
    };
    let finish = |dst: &mut [u8]| {
        debug_assert!(dst.len() >= usize::from(hash.digest_bytes));
        // SAFETY: The pad and the caller's output both hold a full digest.
        unsafe { (hash.finish)(state, dst.as_mut_ptr()) };
    };
    if key.len() > pad.len() {
        init();
        update(key);
        finish(pad);
    } else {
        pad[..key.len()].copy_from_slice(key);
    }
    for byte in &mut *pad {
        *byte ^= 0x36;
    }
    init();
    update(pad);
    update(input);
    finish(out);
    for byte in &mut *pad {
        *byte ^= 0x36 ^ 0x5c;
    }
    init();
    update(pad);
    // SAFETY: The inner pass filled exactly this many bytes. The provider
    // consumes them before finish overwrites the same output buffer.
    unsafe { (hash.update)(state, out.as_ptr(), usize::from(hash.digest_bytes)) };
    finish(out);
    // SAFETY: Finalization released the workspace before the exclusive wipe.
    unsafe { memzero(workspace.as_mut_ptr().cast(), workspace.len()) };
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
