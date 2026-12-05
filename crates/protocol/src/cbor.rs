//! Strict deterministic CBOR subset (RFC 8949 §4.2) for control payloads.
//!
//! Supported: unsigned integers, byte strings, text strings, arrays, maps with
//! unsigned-integer keys, and the simple values true/false. The decoder rejects
//! indefinite lengths, non-shortest arguments, negative integers, tags, floats,
//! unsorted or duplicate map keys, invalid UTF-8, excessive depth and trailing bytes.

use crate::ProtocolError;

pub const MAX_DEPTH: usize = 4;
pub const MAX_ITEMS: u64 = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Keys must be strictly ascending; [`encode`] sorts them.
    Map(Vec<(u64, Value)>),
    Bool(bool),
}

fn head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    match arg {
        0..=23 => out.push(m | arg as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, arg as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(arg as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(arg as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&arg.to_be_bytes());
        }
    }
}

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Uint(n) => head(out, 0, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(s) => {
            head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(a) => {
            head(out, 4, a.len() as u64);
            for x in a {
                encode_into(x, out);
            }
        }
        Value::Map(m) => {
            let mut sorted: Vec<&(u64, Value)> = m.iter().collect();
            sorted.sort_by_key(|(k, _)| *k);
            head(out, 5, sorted.len() as u64);
            for (k, x) in sorted {
                head(out, 0, *k);
                encode_into(x, out);
            }
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
    }
}

/// Decodes exactly one canonical item filling all of `input`.
pub fn decode(input: &[u8]) -> Result<Value, ProtocolError> {
    let mut d = Decoder {
        buf: input,
        pos: 0,
        items: 0,
    };
    let v = d.item(0)?;
    if d.pos != input.len() {
        return Err(ProtocolError::Malformed);
    }
    Ok(v)
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    items: u64,
}

impl Decoder<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], ProtocolError> {
        let end = self.pos.checked_add(n).ok_or(ProtocolError::Malformed)?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or(ProtocolError::Malformed)?;
        self.pos = end;
        Ok(s)
    }

    fn arg(&mut self, ai: u8) -> Result<u64, ProtocolError> {
        let v = match ai {
            0..=23 => return Ok(u64::from(ai)),
            24 => {
                let v = u64::from(self.take(1)?[0]);
                if v < 24 {
                    return Err(ProtocolError::NonCanonical);
                }
                v
            }
            25 => {
                let v = u64::from(u16::from_be_bytes(self.take(2)?.try_into().expect("2")));
                if v <= 0xff {
                    return Err(ProtocolError::NonCanonical);
                }
                v
            }
            26 => {
                let v = u64::from(u32::from_be_bytes(self.take(4)?.try_into().expect("4")));
                if v <= 0xffff {
                    return Err(ProtocolError::NonCanonical);
                }
                v
            }
            27 => {
                let v = u64::from_be_bytes(self.take(8)?.try_into().expect("8"));
                if v <= 0xffff_ffff {
                    return Err(ProtocolError::NonCanonical);
                }
                v
            }
            _ => return Err(ProtocolError::Malformed),
        };
        Ok(v)
    }

    fn len(&mut self, ai: u8) -> Result<usize, ProtocolError> {
        let n = self.arg(ai)?;
        let remaining = (self.buf.len() - self.pos) as u64;
        if n > remaining {
            return Err(ProtocolError::Malformed);
        }
        Ok(n as usize)
    }

    fn count(&mut self, n: u64) -> Result<(), ProtocolError> {
        self.items = self.items.checked_add(n).ok_or(ProtocolError::TooLarge)?;
        if self.items > MAX_ITEMS {
            return Err(ProtocolError::TooLarge);
        }
        Ok(())
    }

    fn item(&mut self, depth: usize) -> Result<Value, ProtocolError> {
        if depth > MAX_DEPTH {
            return Err(ProtocolError::TooLarge);
        }
        self.count(1)?;
        let ib = self.take(1)?[0];
        let (major, ai) = (ib >> 5, ib & 0x1f);
        match major {
            0 => Ok(Value::Uint(self.arg(ai)?)),
            2 => {
                let n = self.len(ai)?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.len(ai)?;
                let s =
                    core::str::from_utf8(self.take(n)?).map_err(|_| ProtocolError::Malformed)?;
                Ok(Value::Text(s.to_owned()))
            }
            4 => {
                let n = self.len(ai)?;
                self.count(n as u64)?;
                let mut a = Vec::with_capacity(n);
                for _ in 0..n {
                    a.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(a))
            }
            5 => {
                let n = self.len(ai)?;
                self.count(n as u64)?;
                let mut m: Vec<(u64, Value)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let kb = self.take(1)?[0];
                    if kb >> 5 != 0 {
                        return Err(ProtocolError::Malformed);
                    }
                    let k = self.arg(kb & 0x1f)?;
                    if m.last().is_some_and(|(pk, _)| *pk >= k) {
                        return Err(ProtocolError::NonCanonical);
                    }
                    let v = self.item(depth + 1)?;
                    m.push((k, v));
                }
                Ok(Value::Map(m))
            }
            7 => match ai {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                _ => Err(ProtocolError::Malformed),
            },
            _ => Err(ProtocolError::Malformed),
        }
    }
}

/// Strict map field reader: every field must be consumed exactly once.
pub struct Fields {
    entries: Vec<(u64, Option<Value>)>,
}

impl Fields {
    pub fn new(v: Value) -> Result<Self, ProtocolError> {
        match v {
            Value::Map(m) => Ok(Self {
                entries: m.into_iter().map(|(k, v)| (k, Some(v))).collect(),
            }),
            _ => Err(ProtocolError::Malformed),
        }
    }

    fn take_opt(&mut self, key: u64) -> Option<Value> {
        self.entries
            .iter_mut()
            .find(|(k, _)| *k == key)
            .and_then(|(_, v)| v.take())
    }

    fn take(&mut self, key: u64) -> Result<Value, ProtocolError> {
        self.take_opt(key).ok_or(ProtocolError::Malformed)
    }

    pub fn uint(&mut self, key: u64) -> Result<u64, ProtocolError> {
        match self.take(key)? {
            Value::Uint(n) => Ok(n),
            _ => Err(ProtocolError::Malformed),
        }
    }

    pub fn u32(&mut self, key: u64) -> Result<u32, ProtocolError> {
        u32::try_from(self.uint(key)?).map_err(|_| ProtocolError::Malformed)
    }

    pub fn boolean(&mut self, key: u64) -> Result<bool, ProtocolError> {
        match self.take(key)? {
            Value::Bool(b) => Ok(b),
            _ => Err(ProtocolError::Malformed),
        }
    }

    pub fn bytes(&mut self, key: u64, max: usize) -> Result<Vec<u8>, ProtocolError> {
        match self.take(key)? {
            Value::Bytes(b) if b.len() <= max => Ok(b),
            _ => Err(ProtocolError::Malformed),
        }
    }

    pub fn fixed<const N: usize>(&mut self, key: u64) -> Result<[u8; N], ProtocolError> {
        self.bytes(key, N)?
            .try_into()
            .map_err(|_| ProtocolError::Malformed)
    }

    pub fn text(&mut self, key: u64, max: usize) -> Result<String, ProtocolError> {
        match self.take(key)? {
            Value::Text(s) if s.len() <= max => Ok(s),
            _ => Err(ProtocolError::Malformed),
        }
    }

    pub fn array(&mut self, key: u64) -> Result<Vec<Value>, ProtocolError> {
        match self.take(key)? {
            Value::Array(a) => Ok(a),
            _ => Err(ProtocolError::Malformed),
        }
    }

    pub fn opt_uint(&mut self, key: u64) -> Result<Option<u64>, ProtocolError> {
        match self.take_opt(key) {
            None => Ok(None),
            Some(Value::Uint(n)) => Ok(Some(n)),
            Some(_) => Err(ProtocolError::Malformed),
        }
    }

    /// Fails if any field was not consumed (unexpected field).
    pub fn finish(self) -> Result<(), ProtocolError> {
        if self.entries.iter().all(|(_, v)| v.is_none()) {
            Ok(())
        } else {
            Err(ProtocolError::Malformed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rfc_vectors() {
        assert_eq!(encode(&Value::Uint(0)), [0x00]);
        assert_eq!(encode(&Value::Uint(23)), [0x17]);
        assert_eq!(encode(&Value::Uint(24)), [0x18, 0x18]);
        assert_eq!(encode(&Value::Uint(1000)), [0x19, 0x03, 0xe8]);
        assert_eq!(
            encode(&Value::Uint(1_000_000)),
            [0x1a, 0x00, 0x0f, 0x42, 0x40]
        );
        assert_eq!(encode(&Value::Text("a".into())), [0x61, 0x61]);
        assert_eq!(encode(&Value::Bool(true)), [0xf5]);
    }

    #[test]
    fn rejects_noncanonical() {
        for bad in [
            &[0x18, 0x17][..],               // short value in 1-byte arg
            &[0x19, 0x00, 0xff],             // 2-byte arg for small value
            &[0x5f, 0xff],                   // indefinite bytes
            &[0x9f, 0xff],                   // indefinite array
            &[0xa2, 0x01, 0x00, 0x00, 0x00], // unsorted keys
            &[0xa2, 0x01, 0x00, 0x01, 0x00], // duplicate keys
            &[0x20],                         // negative int
            &[0xc0, 0x00],                   // tag
            &[0xf9, 0x00, 0x00],             // float
            &[0x62, 0xff, 0xfe],             // invalid utf-8
            &[0x00, 0x00],                   // trailing bytes
            &[0x5a, 0xff, 0xff, 0xff, 0xff], // length beyond input
            &[0xa1, 0x61, 0x61, 0x00],       // text map key
        ] {
            assert!(decode(bad).is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn depth_limit() {
        let mut v = Value::Uint(1);
        for _ in 0..=MAX_DEPTH {
            v = Value::Array(vec![v]);
        }
        assert!(decode(&encode(&v)).is_err());
    }

    #[test]
    fn fields_reject_unexpected() {
        let v = Value::Map(vec![(0, Value::Uint(1)), (9, Value::Uint(2))]);
        let mut f = Fields::new(v).unwrap();
        assert_eq!(f.uint(0).unwrap(), 1);
        assert!(f.finish().is_err());
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            any::<u64>().prop_map(Value::Uint),
            prop::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
            ".{0,20}".prop_map(Value::Text),
            any::<bool>().prop_map(Value::Bool),
        ];
        leaf.prop_recursive(3, 40, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::btree_map(any::<u64>(), inner, 0..6)
                    .prop_map(|m| Value::Map(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #[test]
        fn roundtrip(v in arb_value()) {
            let e = encode(&v);
            prop_assert_eq!(decode(&e).unwrap(), v);
        }

        #[test]
        fn never_panics(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
            let _ = decode(&bytes);
        }
    }
}
