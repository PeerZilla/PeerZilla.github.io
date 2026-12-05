//! Manifest construction from arbitrary names/sizes/types: sanitized names are
//! unique and safe, and a built manifest always validates.
#![no_main]
use libfuzzer_sys::fuzz_target;
use peerzilla_protocol::manifest::Manifest;

fuzz_target!(|data: &[u8]| {
    let mut raw = Vec::new();
    for chunk in data.split(|b| *b == 0).take(200) {
        let (size_bytes, rest) = chunk.split_at(chunk.len().min(8));
        let mut sz = [0u8; 8];
        sz[..size_bytes.len()].copy_from_slice(size_bytes);
        let text = String::from_utf8_lossy(rest);
        let (name, mime) = text.split_once('\n').unwrap_or((&text, ""));
        raw.push((name.to_owned(), u64::from_le_bytes(sz), mime.to_owned()));
    }
    if let Ok(m) = Manifest::build([7; 16], &raw) {
        assert!(m.validate().is_ok());
        for (i, f) in m.files.iter().enumerate() {
            assert!(!f.name.is_empty() && !f.name.contains(['/', '\\', '\0']));
            assert!(m.files[..i]
                .iter()
                .all(|g| !g.name.eq_ignore_ascii_case(&f.name)));
        }
    }
});
