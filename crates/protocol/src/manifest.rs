//! File manifest: name sanitization, validation and canonical digest.

use crate::cbor::{self, Value};
use crate::ProtocolError;
use sha2::{Digest, Sha256};
use peerzilla_core::limits::{MAX_FILES_PER_SHARE, MAX_SAFE_INTEGER, MAX_SHARE_TOTAL_BYTES};

pub const MAX_NAME_BYTES: usize = 255;
pub const MAX_MIME_BYTES: usize = 127;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub id: u32,
    pub name: String,
    pub size: u64,
    pub mime: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub batch_id: [u8; 16],
    pub files: Vec<FileEntry>,
}

/// Sanitizes a display/save name: no path separators, control or reserved
/// characters, no leading/trailing dots or spaces, at most 255 UTF-8 bytes.
pub fn sanitize_name(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => '_',
            c => c,
        })
        .collect();
    s = s.trim_matches(|c: char| c == '.' || c == ' ').to_owned();
    if s.is_empty() {
        s = "file".to_owned();
    }
    truncate_utf8(&s, MAX_NAME_BYTES).to_owned()
}

fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Makes names unique case-insensitively with ` (n)` before the extension.
pub fn dedupe_names(names: &mut [String]) {
    let mut seen: Vec<String> = Vec::with_capacity(names.len());
    for name in names.iter_mut() {
        let mut candidate = name.clone();
        let mut n = 2u32;
        while seen.iter().any(|s| s.eq_ignore_ascii_case(&candidate)) {
            let (stem, ext) = match name.rfind('.') {
                Some(i) if i > 0 => (&name[..i], &name[i..]),
                _ => (name.as_str(), ""),
            };
            let suffix = format!(" ({n}){ext}");
            let stem = truncate_utf8(stem, MAX_NAME_BYTES.saturating_sub(suffix.len()));
            candidate = format!("{stem}{suffix}");
            n += 1;
        }
        seen.push(candidate.clone());
        *name = candidate;
    }
}

/// Untrusted MIME hint: printable ASCII only, bounded, else empty.
pub fn sanitize_mime(raw: &str) -> String {
    if raw.len() <= MAX_MIME_BYTES && raw.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        raw.to_owned()
    } else {
        String::new()
    }
}

impl Manifest {
    /// Builds a sender manifest from raw names; sanitizes and deduplicates.
    pub fn build(batch_id: [u8; 16], raw: &[(String, u64, String)]) -> Result<Self, ProtocolError> {
        let mut names: Vec<String> = raw.iter().map(|(n, _, _)| sanitize_name(n)).collect();
        dedupe_names(&mut names);
        let files = raw
            .iter()
            .zip(names)
            .enumerate()
            .map(|(i, ((_, size, mime), name))| FileEntry {
                id: i as u32,
                name,
                size: *size,
                mime: sanitize_mime(mime),
            })
            .collect();
        let m = Self { batch_id, files };
        m.validate()?;
        Ok(m)
    }

    /// Validates count, unique IDs, names, sizes and checked total.
    pub fn validate(&self) -> Result<u64, ProtocolError> {
        if self.files.is_empty() || self.files.len() > MAX_FILES_PER_SHARE {
            return Err(ProtocolError::Limit);
        }
        let mut total: u64 = 0;
        for (i, f) in self.files.iter().enumerate() {
            if self.files[..i].iter().any(|g| g.id == f.id) {
                return Err(ProtocolError::Malformed);
            }
            if f.name.is_empty()
                || f.name.len() > MAX_NAME_BYTES
                || sanitize_name(&f.name) != f.name
            {
                return Err(ProtocolError::Malformed);
            }
            if f.mime.len() > MAX_MIME_BYTES || sanitize_mime(&f.mime) != f.mime {
                return Err(ProtocolError::Malformed);
            }
            if f.size > MAX_SAFE_INTEGER {
                return Err(ProtocolError::Limit);
            }
            total = total.checked_add(f.size).ok_or(ProtocolError::Limit)?;
        }
        if total > MAX_SHARE_TOTAL_BYTES {
            return Err(ProtocolError::Limit);
        }
        Ok(total)
    }

    pub fn total(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }

    pub fn get(&self, id: u32) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.id == id)
    }

    /// SHA-256 over the canonical CBOR encoding of the manifest.
    pub fn digest(&self) -> [u8; 32] {
        let v = Value::Map(vec![
            (0, Value::Bytes(self.batch_id.to_vec())),
            (
                1,
                Value::Array(
                    self.files
                        .iter()
                        .map(|f| {
                            Value::Map(vec![
                                (0, Value::Uint(f.id.into())),
                                (1, Value::Text(f.name.clone())),
                                (2, Value::Uint(f.size)),
                                (3, Value::Text(f.mime.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ]);
        let mut h = Sha256::new();
        h.update(b"peerzilla/v1/manifest");
        h.update(cbor::encode(&v));
        h.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_paths_and_controls() {
        assert_eq!(sanitize_name("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(sanitize_name("a\u{0}b\nc"), "a_b_c");
        assert_eq!(sanitize_name("evil\u{202E}gpj.exe"), "evil_gpj.exe");
        assert_eq!(sanitize_name("  ..  "), "file");
        assert_eq!(sanitize_name("C:\\x"), "C__x");
        assert_eq!(sanitize_name("名前.txt"), "名前.txt");
        let long = "あ".repeat(100);
        let s = sanitize_name(&long);
        assert!(s.len() <= MAX_NAME_BYTES && s.chars().all(|c| c == 'あ'));
    }

    #[test]
    fn dedupes_case_insensitively() {
        let mut v = vec![
            "a.txt".to_owned(),
            "A.txt".to_owned(),
            "a.txt".to_owned(),
            "noext".into(),
            "noext".into(),
        ];
        dedupe_names(&mut v);
        assert_eq!(v, ["a.txt", "A (2).txt", "a (3).txt", "noext", "noext (2)"]);
    }

    #[test]
    fn build_and_digest_stable() {
        let raw = vec![
            ("x.bin".to_owned(), 0, "application/octet-stream".to_owned()),
            ("x.bin".into(), 3, "bad mime\n".into()),
        ];
        let m = Manifest::build([0; 16], &raw).unwrap();
        assert_eq!(m.files[1].name, "x (2).bin");
        assert_eq!(m.files[1].mime, "");
        assert_eq!(m.digest(), Manifest::build([0; 16], &raw).unwrap().digest());
        assert_ne!(m.digest(), Manifest::build([1; 16], &raw).unwrap().digest());
    }

    #[test]
    fn rejects_bad_manifests() {
        assert_eq!(Manifest::build([0; 16], &[]), Err(ProtocolError::Limit));
        let too_many: Vec<_> = (0..101)
            .map(|i| (format!("{i}"), 1, String::new()))
            .collect();
        assert_eq!(
            Manifest::build([0; 16], &too_many),
            Err(ProtocolError::Limit)
        );
        let unsafe_size = vec![("a".to_owned(), MAX_SAFE_INTEGER + 1, String::new())];
        assert_eq!(
            Manifest::build([0; 16], &unsafe_size),
            Err(ProtocolError::Limit)
        );
        let over_total = vec![
            ("a".to_owned(), MAX_SHARE_TOTAL_BYTES, String::new()),
            ("b".into(), 1, String::new()),
        ];
        assert_eq!(
            Manifest::build([0; 16], &over_total),
            Err(ProtocolError::Limit)
        );
        let m = Manifest {
            batch_id: [0; 16],
            files: vec![
                FileEntry {
                    id: 1,
                    name: "a".into(),
                    size: 1,
                    mime: String::new(),
                },
                FileEntry {
                    id: 1,
                    name: "b".into(),
                    size: 1,
                    mime: String::new(),
                },
            ],
        };
        assert!(m.validate().is_err());
        let m = Manifest {
            batch_id: [0; 16],
            files: vec![FileEntry {
                id: 1,
                name: "../x".into(),
                size: 1,
                mime: String::new(),
            }],
        };
        assert!(m.validate().is_err());
    }
}
