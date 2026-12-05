//! Broker registry under arbitrary message sequences from several sockets:
//! never panics, and resource counts stay within their configured bounds.
#![no_main]
use libfuzzer_sys::fuzz_target;
use peerzilla_broker::registry::Registry;
use peerzilla_protocol::signal::ClientMsg;
use std::time::{Duration, Instant};

fuzz_target!(|data: &[u8]| {
    let start = Instant::now();
    let mut reg = Registry::new(8);
    for id in 0..3u64 {
        reg.connect(id, [id as u8; 16], start);
    }
    let mut now = start;
    for (i, line) in data.split(|b| *b == b'\n').take(256).enumerate() {
        let Some((&sel, body)) = line.split_first() else {
            continue;
        };
        now += Duration::from_millis(u64::from(sel) * 50);
        match sel % 8 {
            7 => {
                let _ = reg.sweep(now);
            }
            6 => {
                let _ = reg.disconnect(u64::from(sel % 3));
                reg.connect(u64::from(sel % 3), [i as u8; 16], now);
            }
            _ => {
                if let Some(msg) = std::str::from_utf8(body).ok().and_then(ClientMsg::parse) {
                    let _ = reg.handle(u64::from(sel % 3), msg, now);
                }
            }
        }
        assert!(reg.socket_count() <= 3);
    }
});
