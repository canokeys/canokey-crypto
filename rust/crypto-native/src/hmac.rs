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
    block_bytes: u8,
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

/// Workspace word: its size is the context alignment, so an exactly sized
/// word-aligned context adds no padding to the stack frame.
const ALIGN: usize = build_value(option_env!("CANOKEY_SHA_CONTEXT_ALIGN"), 8);
const _: () = assert!(
    ALIGN == 4 || ALIGN == 8,
    "SHA context alignment must be 4 or 8"
);
struct Words<const WIDE: bool>;
trait Width {
    type Word: Copy;
    const ZERO: Self::Word;
}
impl Width for Words<true> {
    type Word = u64;
    const ZERO: u64 = 0;
}
impl Width for Words<false> {
    type Word = u32;
    const ZERO: u32 = 0;
}
type Word = <Words<{ ALIGN == 8 }> as Width>::Word;
const _: () = assert!(core::mem::align_of::<Word>() >= ALIGN);
const ZERO: Word = <Words<{ ALIGN == 8 }> as Width>::ZERO;

#[inline(never)]
fn hmac(hash: &Hash, workspace: &mut [Word], key: &[u8], input: &[u8], out: *mut u8) {
    let state = workspace.as_mut_ptr().cast::<u8>();
    // SAFETY: the wrapper allocates an aligned context followed by a whole
    // SHA block reserved for the pad, and supplies a digest-sized output.
    let pad = unsafe {
        core::slice::from_raw_parts_mut(
            state.add(usize::from(hash.context_bytes)),
            usize::from(hash.block_bytes),
        )
    };
    // SAFETY: each wrapper supplies the matching context size, full pad and
    // digest. Native updates consume their input synchronously.
    unsafe {
        if key.len() > pad.len() {
            (hash.init)(state);
            (hash.update)(state, key.as_ptr(), key.len());
            (hash.finish)(state, pad.as_mut_ptr());
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        for byte in &mut *pad {
            *byte ^= 0x36;
        }
        (hash.init)(state);
        (hash.update)(state, pad.as_ptr(), pad.len());
        (hash.update)(state, input.as_ptr(), input.len());
        (hash.finish)(state, out);
        for byte in &mut *pad {
            *byte ^= 0x36 ^ 0x5c;
        }
        (hash.init)(state);
        (hash.update)(state, pad.as_ptr(), pad.len());
        (hash.update)(state, out, usize::from(hash.digest_bytes));
        (hash.finish)(state, out);
        memzero(state.cast(), core::mem::size_of_val(workspace));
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
                const HASH: Hash = Hash {
                    context_bytes: CONTEXT as u16,
                    block_bytes: $block,
                    digest_bytes: $digest,
                    init: $init,
                    update: $update,
                    finish: $final,
                };
                // Zeroed: PSA host contexts must start inactive.
                let mut workspace = [ZERO; (CONTEXT + $block).div_ceil(ALIGN)];
                hmac(&HASH, &mut workspace, key, input, out.as_mut_ptr());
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
