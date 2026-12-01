//! Bounded readers for private files referenced by either role's configuration.

use std::io::Read;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum PrivateFileError {
    #[error("private file is invalid")]
    Invalid,
    #[error("private file is too large")]
    TooLarge,
    #[error("private file is not UTF-8")]
    InvalidUtf8,
    #[error("private file permissions must deny group and other access")]
    InsecurePermissions,
    #[error("private file I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

fn read_private(path: &Path) -> Result<Zeroizing<Vec<u8>>, PrivateFileError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(PrivateFileError::Invalid);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(PrivateFileError::InsecurePermissions);
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(path)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err(PrivateFileError::TooLarge);
    }
    Ok(bytes)
}

pub fn read_identity_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, PrivateFileError> {
    let file = read_private(path)?;
    let body = file
        .strip_prefix(b"PATHCHORD-IDENTITY-V1\n")
        .ok_or(PrivateFileError::Invalid)?;
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    if body.is_empty() || body.contains(&b'\n') || body.contains(&b'\r') {
        return Err(PrivateFileError::Invalid);
    }
    let key = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| PrivateFileError::Invalid)?,
    );
    Ok(Zeroizing::new(
        key.as_slice()
            .try_into()
            .map_err(|_| PrivateFileError::Invalid)?,
    ))
}

pub fn read_web_token(path: &Path) -> Result<Zeroizing<String>, PrivateFileError> {
    let mut bytes = read_private(path)?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let token = std::str::from_utf8(&bytes).map_err(|_| PrivateFileError::InvalidUtf8)?;
    if token.is_empty() || token.contains(['\n', '\r']) {
        return Err(PrivateFileError::Invalid);
    }
    Ok(Zeroizing::new(token.to_owned()))
}
