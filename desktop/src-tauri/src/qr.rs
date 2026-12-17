//! Offline PNG decoding for hosts without a camera or a WebView barcode API.
use crate::Result;
use std::{
    fs,
    io::{Cursor, Read},
    path::Path,
};
use zeroize::Zeroizing;

const MAX_FILE: u64 = 8 * 1024 * 1024;
pub fn read(path: &Path) -> Result<String> {
    if !path
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE)
    {
        return Err("file");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut bytes))
        .map_err(|_| "file")?;
    if bytes.len() > MAX_FILE as usize {
        return Err("file");
    }
    decode(&bytes)
}

pub(super) fn decode(bytes: &[u8]) -> Result<String> {
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_limits(png::Limits {
        bytes: 32 * 1024 * 1024,
    });
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().map_err(|_| "invalid")?;
    let info = reader.info();
    if info.animation_control.is_some()
        || info.width > 4096
        || info.height > 4096
        || info.width * info.height > 4 * 1024 * 1024
    {
        return Err("invalid");
    }
    let mut pixels = Zeroizing::new(vec![0; reader.output_buffer_size().ok_or("invalid")?]);
    let frame = reader.next_frame(&mut pixels).map_err(|_| "invalid")?;
    let gray = Zeroizing::new(
        pixels[..frame.buffer_size()]
            .chunks_exact(frame.color_type.samples())
            .map(|p| {
                let (level, alpha) = match p {
                    [v] => (*v, 255),
                    [v, a] => (*v, *a),
                    [r, g, b, rest @ ..] => (
                        ((u32::from(*r) * 299 + u32::from(*g) * 587 + u32::from(*b) * 114) / 1000)
                            as u8,
                        rest.first().copied().unwrap_or(255),
                    ),
                    _ => unreachable!(),
                };
                255 - ((255 - u16::from(level)) * u16::from(alpha) / 255) as u8
            })
            .collect::<Vec<_>>(),
    );
    let mut qr = quircs::Quirc::default();
    let mut symbols = qr.identify(frame.width as usize, frame.height as usize, &gray);
    let code = symbols.next().ok_or("invalid")?.map_err(|_| "invalid")?;
    if symbols.next().is_some() {
        return Err("invalid");
    }
    let data = code.decode().map_err(|_| "invalid")?;
    String::from_utf8(data.payload).map_err(|_| "invalid")
}

#[test]
fn png_roundtrip_and_malformed_input() {
    let value = b"example pairing document";
    let code = qrcodegen::QrCode::encode_binary(value, qrcodegen::QrCodeEcc::Medium).unwrap();
    let width = (code.size() + 8) * 5;
    let mut buf = Vec::new();
    let mut encoder = png::Encoder::new(&mut buf, width as u32, width as u32);
    encoder.set_color(png::ColorType::Grayscale);
    let pixels = (0..width * width)
        .map(|i| {
            if code.get_module(i % width / 5 - 4, i / width / 5 - 4) {
                0
            } else {
                255
            }
        })
        .collect::<Vec<u8>>();
    encoder
        .write_header()
        .unwrap()
        .write_image_data(&pixels)
        .unwrap();
    assert_eq!(decode(&buf).unwrap().as_bytes(), value);
    assert!(decode(b"not a PNG").is_err());
}
