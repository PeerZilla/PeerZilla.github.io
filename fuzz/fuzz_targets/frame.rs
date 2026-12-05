//! Record header, data chunk and control-message parsers: no panics, and every
//! accepted control message re-encodes to the identical canonical bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use peerzilla_protocol::control::Control;
use peerzilla_protocol::frame::{DataChunk, FrameType, Header, LOCAL_MAX_FRAME};

fuzz_target!(|data: &[u8]| {
    let _ = Header::parse(data, LOCAL_MAX_FRAME);
    let _ = DataChunk::decode(data);
    if let Some((&t, body)) = data.split_first() {
        if let Ok(ft) = FrameType::from_u8(t) {
            if let Ok(c) = Control::decode(ft, body) {
                assert_eq!(c.encode(), body, "non-canonical control accepted");
            }
        }
    }
});
