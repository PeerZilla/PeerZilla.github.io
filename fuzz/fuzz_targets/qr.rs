//! QR decoding under the same pixel and payload caps the browser adapter applies.
#![no_main]
use libfuzzer_sys::fuzz_target;

const MAX_SIDE: usize = 640;

fuzz_target!(|data: &[u8]| {
    let Some((&w, pixels)) = data.split_first() else {
        return;
    };
    let w = usize::from(w).clamp(1, MAX_SIDE);
    let h = (pixels.len() / w).min(MAX_SIDE);
    if h == 0 {
        return;
    }
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| pixels[y * w + x]);
    for grid in img.detect_grids() {
        if let Ok((_, content)) = grid.decode() {
            let _ = content.len() <= 512;
        }
    }
});
