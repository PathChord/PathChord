//! Bounded readers for private files referenced by either role's configuration.

use std::io::Read;
use std::path::Path;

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

pub const IDENTITY_FILE_HEADER: &[u8] = b"PATHCHORD-IDENTITY-V2\n";

/// The TLS provider checks the algorithm, certificate and matching private key.
pub fn read_path_identity(path: &Path) -> Result<Zeroizing<Vec<u8>>, PrivateFileError> {
    let file = read_private_bounded(path, 32 * 1024)?;
    let pem = file
        .strip_prefix(IDENTITY_FILE_HEADER)
        .filter(|pem| !pem.is_empty())
        .ok_or(PrivateFileError::Invalid)?;
    Ok(Zeroizing::new(pem.to_vec()))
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
