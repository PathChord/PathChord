//! Local QR decoding for selected files, pasted screenshots and camera frames.
use crate::Result;
use std::{
    fs,
    io::{Cursor, Read},
    path::Path,
};
use zeroize::Zeroizing;

pub(super) const MAX_FILE: u64 = 8 * 1024 * 1024;
// Include a full 4K desktop screenshot while bounding decoded allocations.
const MAX_PIXELS: u32 = 4096 * 2160;

fn check_size(w: u32, h: u32) -> Result<()> {
    if w == 0 || h == 0 || w > 4096 || h > 4096 || w * h > MAX_PIXELS {
        return Err("qrImage");
    }
    Ok(())
}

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
    if bytes.is_empty() || bytes.len() > MAX_FILE as usize {
        return Err("qrImage");
    }
    if bytes.starts_with(&[0xff, 0xd8]) {
        let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(bytes));
        decoder.set_max_decoding_buffer_size(MAX_PIXELS as usize * 3);
        decoder.read_info().map_err(|_| "qrImage")?;
        let info = decoder.info().ok_or("qrImage")?;
        let (w, h) = (u32::from(info.width), u32::from(info.height));
        check_size(w, h)?;
        let channels = match info.pixel_format {
            jpeg_decoder::PixelFormat::L8 => 1,
            jpeg_decoder::PixelFormat::RGB24 => 3,
            _ => return Err("qrImage"),
        };
        let pixels = Zeroizing::new(decoder.decode().map_err(|_| "qrImage")?);
        return scan(w, h, &pixels, channels);
    }
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_limits(png::Limits {
        bytes: 40 * 1024 * 1024,
    });
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().map_err(|_| "qrImage")?;
    let info = reader.info();
    check_size(info.width, info.height)?;
    if info.animation_control.is_some() {
        return Err("qrImage");
    }
    let mut pixels = Zeroizing::new(vec![0; reader.output_buffer_size().ok_or("qrImage")?]);
    let frame = reader.next_frame(&mut pixels).map_err(|_| "qrImage")?;
    scan(
        frame.width,
        frame.height,
        &pixels[..frame.buffer_size()],
        frame.color_type.samples(),
    )
}

fn scan(width: u32, height: u32, pixels: &[u8], channels: usize) -> Result<String> {
    if pixels.len() != (width * height) as usize * channels {
        return Err("qrImage");
    }
    let gray = Zeroizing::new(
        pixels
            .chunks_exact(channels)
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
    let mut symbols = qr.identify(width as usize, height as usize, &gray);
    let code = symbols.next().ok_or("noQr")?.map_err(|_| "noQr")?;
    if symbols.next().is_some() {
        return Err("multipleQr");
    }
    let data = code.decode().map_err(|_| "noQr")?;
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

#[test]
fn bounds_screenshots_and_rejects_ambiguous_images() {
    assert!(check_size(3840, 2160).is_ok());
    assert!(check_size(4096, 4096).is_err());
    assert!(check_size(0, 10).is_err());
    assert!(check_size(u32::MAX, 1).is_err());
    assert_eq!(decode(&[0xff, 0xd8, 0xff]), Err("qrImage"));
    assert_eq!(scan(100, 100, &[255; 10000], 1), Err("noQr"));

    let qr = qrcodegen::QrCode::encode_binary(b"demo", qrcodegen::QrCodeEcc::Medium).unwrap();
    let side = (qr.size() + 8) * 6;
    let mut pair = Vec::new();
    for y in 0..side {
        for x in 0..side * 2 {
            pair.push(if qr.get_module(x % side / 6 - 4, y / 6 - 4) {
                0
            } else {
                255
            });
        }
    }
    assert_eq!(
        scan(2 * side as u32, side as u32, &pair, 1),
        Err("multipleQr")
    );
}
