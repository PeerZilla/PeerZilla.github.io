//! Code normalization and parsing: bounded, allowlist-only, never panics.
#![no_main]
use libfuzzer_sys::fuzz_target;
use peerzilla_core::invite::{normalize_code, InviteCode};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(n) = normalize_code(s) {
            assert!(n.len() == 12 && n.bytes().all(|b| b.is_ascii_digit()));
        }
        if let Ok(c) = InviteCode::parse(s) {
            assert_eq!(
                InviteCode::parse(&c.digits()).map(|x| x.digits()),
                Ok(c.digits())
            );
        }
    }
});
