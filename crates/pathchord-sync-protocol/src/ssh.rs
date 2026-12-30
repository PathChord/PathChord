//! OpenSSH adapter for explicit management-key operations. Passphrases and
//! confirmation prompts belong to OpenSSH (terminal or SSH_ASKPASS).
//! An agent receives only a public key. File signing cannot consult an agent.

use crate::{
    jcs::canonicalize,
    merkle::{CHECKPOINT_PURPOSE, COMMIT_PURPOSE},
    trust::Fingerprint,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid or unsupported management key")]
    Key,
    #[error("OpenSSH operation failed or was refused")]
    Refused,
    #[error("invalid SSHSIG statement")]
    Statement,
    #[error("invalid or unsupported SSHSIG signature")]
    Signature,
    #[error("local OpenSSH I/O error")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyType {
    #[default]
    Ed25519,
    Ecdsa256,
    Ecdsa384,
    Ecdsa521,
    Rsa(u32),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Protection {
    /// Let the local OpenSSH process prompt for a nonempty passphrase.
    #[default]
    Prompt,
    Unencrypted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Commit,
    Checkpoint,
}
impl Purpose {
    pub fn name(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Checkpoint => "checkpoint",
        }
    }
    fn namespace(self) -> &'static str {
        match self {
            Self::Commit => COMMIT_PURPOSE,
            Self::Checkpoint => CHECKPOINT_PURPOSE,
        }
    }
}

fn keygen() -> Command {
    let mut command = Command::new("ssh-keygen");
    command.env("LC_ALL", "C").env_remove("SSH_AUTH_SOCK");
    command
}
fn run(command: &mut Command, message: &[u8]) -> Result<String, Error> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = child.stdin.take().ok_or(Error::Refused)?.write_all(message);
    let output = child.wait_with_output()?;
    if !output.status.success() || result.is_err() {
        return Err(Error::Refused);
    }
    String::from_utf8(output.stdout).map_err(|_| Error::Refused)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    line: String,
    key_type: KeyType,
    fingerprint: Fingerprint,
}
impl PublicKey {
    /// Accept exactly one raw key. Never pass comments, certificates,
    /// principal lists or options to an allowed-signers file.
    pub fn parse(line: &str) -> Result<Self, Error> {
        if line.len() > 16384 || line.contains(['\n', '\r', '\0']) {
            return Err(Error::Key);
        }
        let mut words = line.split(' ');
        let name = words.next().ok_or(Error::Key)?;
        let encoded = words.next().ok_or(Error::Key)?;
        if !matches!(
            name,
            "ssh-ed25519"
                | "ssh-rsa"
                | "ecdsa-sha2-nistp256"
                | "ecdsa-sha2-nistp384"
                | "ecdsa-sha2-nistp521"
        ) {
            return Err(Error::Key);
        }
        let bytes = STANDARD.decode(encoded).map_err(|_| Error::Key)?;
        let line = format!("{name} {encoded}");
        let fingerprint = Fingerprint(Sha256::digest(bytes).into());
        let info = run(
            keygen().args(["-l", "-E", "sha256", "-f", "-"]),
            format!("{line}\n").as_bytes(),
        )
        .map_err(|e| match e {
            Error::Refused => Error::Key,
            other => other,
        })?;
        let mut fields = info.split_whitespace();
        let bits = fields
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or(Error::Key)?;
        if fields.next() != Some(id(fingerprint).as_str()) {
            return Err(Error::Key);
        }
        let key_type = match (name, bits) {
            ("ssh-ed25519", 256) => KeyType::Ed25519,
            ("ssh-rsa", 2048..) => KeyType::Rsa(bits),
            ("ecdsa-sha2-nistp256", 256) => KeyType::Ecdsa256,
            ("ecdsa-sha2-nistp384", 384) => KeyType::Ecdsa384,
            ("ecdsa-sha2-nistp521", 521) => KeyType::Ecdsa521,
            _ => return Err(Error::Key),
        };
        Ok(Self {
            line,
            key_type,
            fingerprint,
        })
    }
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }
    pub fn as_str(&self) -> &str {
        &self.line
    }
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }
    pub fn key_id(&self) -> String {
        id(self.fingerprint)
    }

    /// Check the envelope against the inner OpenSSH encoding as well as
    /// the independently selected public key, algorithm and purpose.
    pub fn verify(
        &self,
        purpose: Purpose,
        statement: &Value,
        envelope: &Value,
    ) -> Result<(), Error> {
        let armor = envelope["signature"].as_str().ok_or(Error::Signature)?;
        let algorithm = self.algorithm(armor, purpose).ok_or(Error::Signature)?;
        if *envelope != self.envelope(armor, algorithm, purpose) {
            return Err(Error::Signature);
        }
        let dir = tempfile::tempdir()?;
        let signature = dir.path().join("proof.sig");
        let allowed = dir.path().join("signers");
        fs::write(&signature, armor)?;
        fs::write(&allowed, format!("pathchord {}\n", self.line))?;
        let bytes = canonicalize(statement).map_err(|_| Error::Statement)?;
        run(
            keygen()
                .args([
                    "-q",
                    "-Y",
                    "verify",
                    "-n",
                    purpose.namespace(),
                    "-I",
                    "pathchord",
                    "-f",
                ])
                .arg(allowed)
                .arg("-s")
                .arg(signature),
            &bytes,
        )
        .map_err(|e| match e {
            Error::Refused => Error::Signature,
            other => other,
        })?;
        Ok(())
    }

    fn envelope(&self, armor: &str, algorithm: &str, purpose: Purpose) -> Value {
        json!({"keyId":self.key_id(),"format":"sshsig","version":1,"purpose":purpose.name(),"hash":"sha256","algorithm":algorithm,"signature":armor})
    }

    fn algorithm(&self, armor: &str, purpose: Purpose) -> Option<&'static str> {
        if armor.len() > 32768 {
            return None;
        }
        let mut lines = armor.lines();
        if lines.next()? != "-----BEGIN SSH SIGNATURE-----"
            || lines.next_back()? != "-----END SSH SIGNATURE-----"
        {
            return None;
        }
        let buf = STANDARD.decode(lines.collect::<String>()).ok()?;
        let mut raw = buf.strip_prefix(b"SSHSIG\0\0\0\x01")?;
        let key = field(&mut raw)?;
        if Sha256::digest(key).as_slice() != self.fingerprint.0
            || field(&mut raw)? != purpose.namespace().as_bytes()
            || !field(&mut raw)?.is_empty()
            || field(&mut raw)? != b"sha256"
        {
            return None;
        }
        let mut signature = field(&mut raw)?;
        let name = field(&mut signature)?;
        if !raw.is_empty() || field(&mut signature)?.is_empty() || !signature.is_empty() {
            return None;
        }
        Some(match (self.key_type, name) {
            (KeyType::Ed25519, b"ssh-ed25519") => "ssh-ed25519",
            (KeyType::Ecdsa256, b"ecdsa-sha2-nistp256") => "ecdsa-sha2-nistp256",
            (KeyType::Ecdsa384, b"ecdsa-sha2-nistp384") => "ecdsa-sha2-nistp384",
            (KeyType::Ecdsa521, b"ecdsa-sha2-nistp521") => "ecdsa-sha2-nistp521",
            (KeyType::Rsa(_), b"rsa-sha2-256") => "rsa-sha2-256",
            (KeyType::Rsa(_), b"rsa-sha2-512") => "rsa-sha2-512",
            _ => return None,
        })
    }
}

fn id(key: Fingerprint) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(key.0))
}
fn field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (prefix, tail) = input.split_at_checked(4)?;
    let length = u32::from_be_bytes(prefix.try_into().ok()?) as usize;
    let (field, rest) = tail.split_at_checked(length)?;
    *input = rest;
    Some(field)
}

/// A local key handle. Import refers to an existing file without copying it.
pub struct Signer {
    public: PublicKey,
    file: Option<PathBuf>,
}
impl Signer {
    /// Generate inside a private directory on the target filesystem. A
    /// no-replace link installs the key only after validation has succeeded.
    pub fn generate(
        path: impl AsRef<Path>,
        kind: KeyType,
        protection: Protection,
    ) -> Result<Self, Error> {
        let path = std::path::absolute(path)?;
        let mut cmd = keygen();
        cmd.args(["-q", "-C", "", "-t"]);
        match kind {
            KeyType::Ed25519 => cmd.arg("ed25519"),
            KeyType::Ecdsa256 => cmd.args(["ecdsa", "-b", "256"]),
            KeyType::Ecdsa384 => cmd.args(["ecdsa", "-b", "384"]),
            KeyType::Ecdsa521 => cmd.args(["ecdsa", "-b", "521"]),
            KeyType::Rsa(bits) if bits >= 3072 => cmd.args(["rsa", "-b", &bits.to_string()]),
            _ => return Err(Error::Key),
        };
        let dir = tempfile::tempdir_in(path.parent().ok_or(Error::Key)?)?;
        let key = dir.path().join("management");
        if protection == Protection::Unencrypted {
            cmd.args(["-N", ""]);
        }
        run(cmd.arg("-f").arg(&key), b"")?;
        if protection == Protection::Prompt {
            // Reject a blank passphrase without reading private key bytes.
            match run(keygen().args(["-y", "-P", "", "-f"]).arg(&key), b"") {
                Err(Error::Refused) => (),
                Err(err) => return Err(err),
                Ok(_) => return Err(Error::Refused),
            }
        }
        let public = PublicKey::parse(fs::read_to_string(key.with_extension("pub"))?.trim_end())?;
        if public.key_type != kind {
            return Err(Error::Key);
        }
        fs::hard_link(key, &path)?;
        Ok(Self {
            public,
            file: Some(path),
        })
    }

    pub fn import(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref().canonicalize()?;
        let public = run(keygen().args(["-y", "-f"]).arg(&path), b"")?;
        Ok(Self {
            public: PublicKey::parse(public.trim_end())?,
            file: Some(path),
        })
    }

    pub fn agent(public: PublicKey) -> Self {
        Self { public, file: None }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn sign(&self, purpose: Purpose, statement: &Value) -> Result<Value, Error> {
        let bytes = canonicalize(statement).map_err(|_| Error::Statement)?;
        let mut cmd = keygen();
        cmd.args([
            "-q",
            "-Y",
            "sign",
            "-n",
            purpose.namespace(),
            "-O",
            "hashalg=sha256",
        ]);
        let temp;
        if let Some(path) = &self.file {
            cmd.arg("-f").arg(path);
        } else {
            let socket = std::env::var_os("SSH_AUTH_SOCK").ok_or(Error::Refused)?;
            temp = tempfile::tempdir()?;
            let path = temp.path().join("agent.pub");
            fs::write(&path, format!("{}\n", self.public.as_str()))?;
            cmd.env("SSH_AUTH_SOCK", socket)
                .args(["-U", "-f"])
                .arg(path);
        }
        let armor = run(&mut cmd, &bytes)?;
        let algorithm = self
            .public
            .algorithm(&armor, purpose)
            .ok_or(Error::Signature)?;
        let envelope = self.public.envelope(&armor, algorithm, purpose);
        self.public.verify(purpose, statement, &envelope)?;
        Ok(envelope)
    }
}
