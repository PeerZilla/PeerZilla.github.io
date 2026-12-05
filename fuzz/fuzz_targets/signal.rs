//! Broker wire JSON: strict parsing, and accepted messages round-trip.
#![no_main]
use libfuzzer_sys::fuzz_target;
use peerzilla_protocol::signal::{ClientMsg, ServerMsg};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Some(m) = ClientMsg::parse(s) {
            assert_eq!(ClientMsg::parse(&m.to_json()), Some(m));
        }
        if let Some(m) = ServerMsg::parse(s) {
            assert_eq!(ServerMsg::parse(&m.to_json()), Some(m));
        }
    }
});
