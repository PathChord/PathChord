//! Offline QR rendering for ordinary fixed-width terminal cells.

use std::io::{self, Write};

use qrcodegen::{QrCode, QrCodeEcc, QrSegment, Version};
use terminal_size::{Height, Width};

pub(crate) fn print_qr(bytes: &[u8], ascii: bool, invert: bool) -> Result<(), String> {
    let stdout = io::stdout();
    // Only stdout matters. Sizing against stderr would break redirected output.
    let size = terminal_size::terminal_size_of(&stdout);
    let symbol = render(bytes, ascii, invert, size)?;
    let mut out = stdout.lock();
    out.write_all(symbol.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|error| format!("failed to write QR code: {error}"))
}

pub(crate) fn render(
    bytes: &[u8],
    ascii: bool,
    invert: bool,
    terminal: Option<(Width, Height)>,
) -> Result<String, String> {
    let code = QrCode::encode_segments_advanced(
        &[QrSegment::make_bytes(bytes)],
        QrCodeEcc::Medium,
        Version::MIN,
        Version::MAX,
        None,
        false,
    )
    .map_err(|_| "document exceeds QR capacity; use --file instead".to_owned())?;

    const QUIET: i32 = 4;
    let side = code.size() + 2 * QUIET;
    let (cols, rows) = if ascii {
        (side * 2, side)
    } else {
        (side, (side + 1) / 2)
    };
    // Leave one unused column to prevent wrapping, and one row for the prompt.
    if let Some((Width(w), Height(h))) = terminal
        && (i32::from(w) <= cols || i32::from(h) <= rows)
    {
        return Err(format!(
            "QR code requires at least {} columns and {} rows; resize the terminal or use --file instead",
            cols + 1,
            rows + 1
        ));
    }

    // Out-of-bounds modules are light, including the last unused half-cell.
    let ink = |x, y| code.get_module(x - QUIET, y - QUIET) ^ invert;
    let mut output = String::new();
    for row in 0..rows {
        for x in 0..side {
            if ascii {
                output.push_str(if ink(x, row) { "##" } else { "  " });
            } else {
                output.push(match (ink(x, row * 2), ink(x, row * 2 + 1)) {
                    (false, false) => ' ',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (true, true) => '█',
                });
            }
        }
        output.push('\n');
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_reserves_prompt_space_and_rejects_capacity_overflow() {
        for (ascii, w, h) in [(false, 30, 16), (true, 59, 30)] {
            let sized = |w, h| render(b"tiny", ascii, false, Some((Width(w), Height(h))));
            assert!(sized(w, h).is_ok());
            for err in [sized(w - 1, h), sized(w, h - 1)] {
                let message = err.unwrap_err();
                assert!(message.contains(&format!("{w} columns and {h} rows")));
                assert!(message.contains("--file"));
            }
        }
        assert!(
            render(&[0; 16_384], false, false, None)
                .unwrap_err()
                .contains("--file")
        );
    }
}
