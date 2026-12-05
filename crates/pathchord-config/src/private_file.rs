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

fn read_private_bounded(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, PrivateFileError> {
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
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(PrivateFileError::TooLarge);
    }
    Ok(bytes)
}

pub fn read_identity_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, PrivateFileError> {
    let file = read_private_bounded(path, 4096)?;
    decode_noise_identity(&file)
}

fn decode_noise_identity(file: &[u8]) -> Result<Zeroizing<[u8; 32]>, PrivateFileError> {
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

pub enum PathIdentityFile {
    Noise(Zeroizing<[u8; 32]>),
    Tls(Zeroizing<Vec<u8>>),
}

pub fn read_path_identity(path: &Path) -> Result<PathIdentityFile, PrivateFileError> {
    let file = read_private_bounded(path, 32 * 1024)?;
    if let Some(pem) = file.strip_prefix(b"PATHCHORD-IDENTITY-V2\n") {
        return Ok(PathIdentityFile::Tls(Zeroizing::new(pem.to_vec())));
    }
    if file.len() > 4096 {
        return Err(PrivateFileError::TooLarge);
    }
    decode_noise_identity(&file).map(PathIdentityFile::Noise)
}

pub fn read_web_token(path: &Path) -> Result<Zeroizing<String>, PrivateFileError> {
    let mut bytes = read_private_bounded(path, 4096)?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let token = std::str::from_utf8(&bytes).map_err(|_| PrivateFileError::InvalidUtf8)?;
    if token.is_empty() || token.contains(['\n', '\r']) {
        return Err(PrivateFileError::Invalid);
    }
    Ok(Zeroizing::new(token.to_owned()))
}
