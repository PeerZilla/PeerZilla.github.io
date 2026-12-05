//! QR encode (Rust `qrcode`) drawn on canvas, and bounded decode (Rust `rqrr`).

use wasm_bindgen::JsCast;

pub const QUIET_ZONE: usize = 4;
pub const MAX_DECODE_PIXELS: u32 = 640 * 640;

/// Module matrix for `data`, or `None` when it does not fit.
pub fn encode(data: &str) -> Option<(usize, Vec<bool>)> {
    let code =
        qrcode::QrCode::with_error_correction_level(data.as_bytes(), qrcode::EcLevel::M).ok()?;
    let w = code.width();
    Some((
        w,
        code.to_colors()
            .into_iter()
            .map(|c| c == qrcode::Color::Dark)
            .collect(),
    ))
}

/// Draws black-on-white modules with a 4-module quiet zone.
pub fn draw(canvas: &web_sys::HtmlCanvasElement, width: usize, modules: &[bool], scale: u32) {
    let total = (width + 2 * QUIET_ZONE) as u32;
    canvas.set_width(total * scale);
    canvas.set_height(total * scale);
    let Some(ctx) = canvas
        .get_context("2d")
        .ok()
        .flatten()
        .and_then(|c| c.dyn_into::<web_sys::CanvasRenderingContext2d>().ok())
    else {
        return;
    };
    ctx.set_fill_style_str("#FFFFFF");
    ctx.fill_rect(0.0, 0.0, f64::from(total * scale), f64::from(total * scale));
    ctx.set_fill_style_str("#000000");
    for y in 0..width {
        for x in 0..width {
            if modules[y * width + x] {
                let px = ((x + QUIET_ZONE) as u32 * scale) as f64;
                let py = ((y + QUIET_ZONE) as u32 * scale) as f64;
                ctx.fill_rect(px, py, f64::from(scale), f64::from(scale));
            }
        }
    }
}

/// Decodes the first QR code in an RGBA frame (bounded size).
pub fn decode_rgba(width: u32, height: u32, rgba: &[u8]) -> Option<String> {
    if width == 0 || height == 0 || width.saturating_mul(height) > MAX_DECODE_PIXELS {
        return None;
    }
    if rgba.len() != (width * height * 4) as usize {
        return None;
    }
    let mut img =
        rqrr::PreparedImage::prepare_from_greyscale(width as usize, height as usize, |x, y| {
            let i = (y * width as usize + x) * 4;
            ((u16::from(rgba[i]) * 3 + u16::from(rgba[i + 1]) * 6 + u16::from(rgba[i + 2])) / 10)
                as u8
        });
    for grid in img.detect_grids() {
        if let Ok((_, content)) = grid.decode() {
            if content.len() <= 512 {
                return Some(content);
            }
        }
    }
    None
}

/// Draws a video frame or image into a bounded canvas and decodes it.
pub fn decode_from_source(source: &web_sys::HtmlCanvasElement) -> Option<String> {
    let ctx = source
        .get_context("2d")
        .ok()
        .flatten()?
        .dyn_into::<web_sys::CanvasRenderingContext2d>()
        .ok()?;
    let (w, h) = (source.width(), source.height());
    let data = ctx
        .get_image_data(0.0, 0.0, f64::from(w), f64::from(h))
        .ok()?;
    decode_rgba(w, h, &data.data())
}
