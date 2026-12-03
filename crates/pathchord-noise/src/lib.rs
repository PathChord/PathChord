//! Noise IK handshakes and encrypted records for a single Path.
//!
//! Every [`InitiatorHandshake`] or [`ResponderHandshake`] owns fresh Noise
//! state and must be used for exactly one Path. A successful handshake
//! authenticates the peer's static key, but it does **not** authorize that key.
//! The Egress must compare [`NoiseTransport::authenticated_remote_static`] with
//! its enabled authorization snapshot before allowing the Path to become
//! `PATH_READY`.
//!
//! Secret-bearing handshake, DH, chaining-key, and transport-key storage uses
//! zeroize-on-drop containers. The wrapper also clears its transport state on
//! explicit teardown before the owning values are dropped.

use std::fmt;

use clatter::bytearray::{ByteArray, SensitiveByteArray};
use clatter::cipherstate::{CipherState, CipherStates};
use clatter::crypto::cipher::ChaChaPoly;
use clatter::error::{CipherError, DhError, DhResult, HandshakeError};
use clatter::handshakepattern::noise_ik;
use clatter::traits::{CryptoComponent, Dh, Handshaker, Hash, Rng};
use clatter::{KeyPair, NqHandshake};
use orion::hazardous::hash::sha2::sha256::Sha256 as OrionSha256;
use orion::hazardous::mac::hmac::sha256::{HmacSha256, SecretKey as HmacSecretKey};
use pathchord_core::{FrameCodecError, MAX_VARINT, PathFrame, ProtocolLimits};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

type DhKeyPair = KeyPair<[u8; STATIC_KEY_LEN], SensitiveByteArray<[u8; STATIC_KEY_LEN]>>;
type HandshakeState = NqHandshake<X25519, ChaChaPoly, ZeroizingSha256>;
type TrafficCipher = CipherState<ChaChaPoly>;

// Keep Noise on the workspace's x25519-dalek version while Clatter's
// built-in adapter depends on the older 2.x line.
#[derive(Clone)]
struct X25519;

impl CryptoComponent for X25519 {
    fn name() -> &'static str {
        "25519"
    }
}

impl Dh for X25519 {
    type PrivateKey = SensitiveByteArray<[u8; STATIC_KEY_LEN]>;
    type PubKey = [u8; STATIC_KEY_LEN];
    type Output = SensitiveByteArray<[u8; STATIC_KEY_LEN]>;

    fn genkey_rng<R: Rng>(rng: &mut R) -> DhResult<DhKeyPair> {
        let mut secret = Self::PrivateKey::new_zero();
        rng.fill_bytes(&mut *secret);
        Ok(KeyPair {
            public: Self::pubkey(&secret),
            secret,
        })
    }

    fn pubkey(key: &Self::PrivateKey) -> Self::PubKey {
        PublicKey::from(&StaticSecret::from(**key)).to_bytes()
    }

    fn dh(key: &Self::PrivateKey, peer: &Self::PubKey) -> DhResult<Self::Output> {
        let secret = StaticSecret::from(**key);
        let shared = secret.diffie_hellman(&PublicKey::from(*peer));
        Ok(Self::Output::from_slice(shared.as_bytes()))
    }
}

/// SHA-256/HMAC-SHA256 adapter whose digest, block, and output storage all have
/// explicit zeroize-on-drop implementations.
#[derive(Clone, Default)]
struct ZeroizingSha256(OrionSha256);

impl ZeroizeOnDrop for ZeroizingSha256 {}

impl CryptoComponent for ZeroizingSha256 {
    fn name() -> &'static str {
        "SHA256"
    }
}

impl Hash for ZeroizingSha256 {
    type Block = SensitiveByteArray<[u8; 64]>;
    type Output = SensitiveByteArray<[u8; 32]>;

    fn input(&mut self, data: &[u8]) {
        self.0
            .update(data)
            .expect("Orion SHA-256 accepts bounded Noise input");
    }

    fn result(mut self) -> Self::Output {
        let digest = self
            .0
            .finalize()
            .expect("Orion SHA-256 finalization is infallible for valid state");
        Self::Output::from_slice(digest.as_ref())
    }

    fn hmac_many(key: &[u8], data: &[&[u8]]) -> Self::Output {
        let key =
            HmacSecretKey::try_from(key).expect("Orion HMAC-SHA256 accepts every Noise key length");
        let mut mac = HmacSha256::new(&key);
        for value in data {
            mac.update(value)
                .expect("Orion HMAC-SHA256 accepts bounded Noise input");
        }
        let tag = mac
            .finalize()
            .expect("Orion HMAC-SHA256 finalization is infallible for valid state");
        Self::Output::from_slice(tag.unprotected_as_ref::<[u8]>())
    }
}

/// The only Noise protocol name supported by PathChord.
pub const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_SHA256";

/// Canonical wire-profile-v1 prologue prefix. Callers append the configured
/// EgressID bytes without normalization.
pub const WIRE_PROFILE_V1_PROLOGUE_PREFIX: &[u8] = b"PathChord/wire-v1/egress/";

/// Size of Curve25519 static private and public keys.
pub const STATIC_KEY_LEN: usize = 32;

/// Maximum Noise message size mandated by the Noise specification.
pub const MAX_NOISE_MESSAGE_LEN: usize = 65_535;

/// Authentication tag added to each ChaCha20-Poly1305 transport message.
pub const TRANSPORT_TAG_LEN: usize = 16;

/// Largest plaintext that fits into one authenticated Noise transport record.
///
/// Path framing must reject or split anything larger before calling
/// [`NoiseTransport::seal_record`].
pub const MAX_TRANSPORT_PLAINTEXT_LEN: usize = MAX_NOISE_MESSAGE_LEN - TRANSPORT_TAG_LEN;

/// Largest record nonce representable by the core's canonical 62-bit varint.
pub const MAX_RECORD_NONCE: u64 = MAX_VARINT;

/// Number of recent inbound record nonces retained for replay detection.
pub const REPLAY_WINDOW_SIZE: u64 = 64;

/// Number of bytes in the record envelope before ciphertext bytes.
pub const RECORD_ENVELOPE_HEADER_LEN: usize = 10;

/// Largest complete encoded record envelope accepted by this crate.
pub const MAX_RECORD_ENVELOPE_LEN: usize = RECORD_ENVELOPE_HEADER_LEN + MAX_NOISE_MESSAGE_LEN;

/// A Curve25519 static keypair used by an Ingress or Egress.
///
/// The custom `Debug` implementation deliberately omits the private key.
#[derive(PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct StaticKeypair {
    private: SensitiveByteArray<[u8; STATIC_KEY_LEN]>,
    public: [u8; STATIC_KEY_LEN],
}

impl Eq for StaticKeypair {}

impl StaticKeypair {
    /// Reconstructs a keypair from its persisted private key and derives the
    /// corresponding Curve25519 public key.
    #[must_use]
    pub fn from_private(private: [u8; STATIC_KEY_LEN]) -> Self {
        let private = SensitiveByteArray::new(private);
        let public = X25519::pubkey(&private);
        Self { private, public }
    }

    /// Reconstructs a persisted keypair.
    ///
    /// This function cannot verify that the two halves match. A mismatched pair
    /// will fail to authenticate during the Noise handshake.
    #[must_use]
    pub fn from_parts(private: [u8; STATIC_KEY_LEN], public: [u8; STATIC_KEY_LEN]) -> Self {
        Self {
            private: SensitiveByteArray::new(private),
            public,
        }
    }

    /// Reconstructs a persisted keypair after checking that its public key is
    /// derived from the supplied private key.
    pub fn try_from_parts(
        private: [u8; STATIC_KEY_LEN],
        public: [u8; STATIC_KEY_LEN],
    ) -> Result<Self, NoiseError> {
        let derived = Self::from_private(private);
        if derived.public != public {
            return Err(NoiseError::PublicKeyMismatch);
        }
        Ok(derived)
    }

    /// Returns the private key bytes for secure persistence or handshake setup.
    #[must_use]
    pub fn private(&self) -> &[u8; STATIC_KEY_LEN] {
        &self.private
    }

    /// Returns the public key bytes used for enrollment and peer matching.
    #[must_use]
    pub const fn public(&self) -> &[u8; STATIC_KEY_LEN] {
        &self.public
    }
}

impl fmt::Debug for StaticKeypair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticKeypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// Failure returned by the bounded inbound replay window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ReplayError {
    /// A nonce cannot be represented by the core's canonical 62-bit sequence.
    #[error("record nonce {nonce} exceeds the core 62-bit maximum {MAX_RECORD_NONCE}")]
    NonceOutOfRange {
        /// Invalid nonce.
        nonce: u64,
    },

    /// An authenticated record repeats a nonce already accepted in the window.
    #[error("record nonce {nonce} is a duplicate")]
    Duplicate {
        /// Repeated nonce.
        nonce: u64,
    },

    /// An authenticated record is older than the retained window.
    #[error("record nonce {nonce} is stale; highest accepted nonce is {highest}")]
    Stale {
        /// Old nonce.
        nonce: u64,
        /// Highest nonce currently retained.
        highest: u64,
    },
}

/// Result of opening an authenticated Path frame while applying the replay
/// window. Duplicate and stale records are valid authenticated network
/// traffic that must be discarded without terminating the Path.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplayAwareFrame {
    /// A new frame was authenticated and accepted by the replay window.
    Accepted(PathFrame),
    /// The authenticated record was a duplicate or fell outside the window.
    Dropped,
}

/// A bounded sliding replay window for one authenticated transport direction.
///
/// Authentication must happen before [`Self::accept`] is called. This prevents
/// forged records from consuming window entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayWindow {
    highest: Option<u64>,
    seen: u64,
}

impl ReplayWindow {
    /// Creates an empty window.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest: None,
            seen: 0,
        }
    }

    /// Returns the greatest nonce observed so far, if any.
    #[must_use]
    pub const fn highest(&self) -> Option<u64> {
        self.highest
    }

    /// Authenticates a nonce's ordering after decryption and marks it seen.
    ///
    /// Nonces may arrive out of order within [`REPLAY_WINDOW_SIZE`]. A duplicate
    /// or stale nonce is rejected. The operation is atomic on failure.
    pub fn accept(&mut self, nonce: u64) -> Result<(), ReplayError> {
        if nonce > MAX_RECORD_NONCE {
            return Err(ReplayError::NonceOutOfRange { nonce });
        }
        match self.highest {
            None => {
                self.highest = Some(nonce);
                self.seen = 1;
                Ok(())
            }
            Some(highest) if nonce > highest => {
                let shift = nonce - highest;
                self.seen = if shift >= REPLAY_WINDOW_SIZE {
                    1
                } else {
                    (self.seen << shift) | 1
                };
                self.highest = Some(nonce);
                Ok(())
            }
            Some(highest) => {
                let distance = highest - nonce;
                if distance >= REPLAY_WINDOW_SIZE {
                    return Err(ReplayError::Stale { nonce, highest });
                }
                let bit = 1_u64 << distance;
                if self.seen & bit != 0 {
                    return Err(ReplayError::Duplicate { nonce });
                }
                self.seen |= bit;
                Ok(())
            }
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// Errors produced while constructing or using a Path Noise session.
#[derive(Debug, Error)]
pub enum NoiseError {
    /// The caller did not bind the configured EgressID into the handshake
    /// transcript.
    #[error("the Egress identity binding must not be empty")]
    EmptyEgressIdentity,

    /// The Egress identity does not use the canonical v1 prologue grammar.
    #[error("the Egress identity is not a valid wire-profile-v1 prologue")]
    InvalidEgressIdentity,

    /// A key returned by the crypto provider had an unexpected size.
    #[error("{kind} key has length {actual}, expected {STATIC_KEY_LEN}")]
    InvalidKeyLength {
        /// Whether the malformed key was private, public, or remote.
        kind: &'static str,
        /// Actual number of bytes returned.
        actual: usize,
    },

    /// A handshake message exceeded the hard Noise message limit.
    #[error("handshake message has length {actual}, maximum is {MAX_NOISE_MESSAGE_LEN}")]
    HandshakeMessageTooLarge {
        /// Actual message length.
        actual: usize,
    },

    /// A transport plaintext cannot fit in one Noise record.
    #[error("transport plaintext has length {actual}, maximum is {MAX_TRANSPORT_PLAINTEXT_LEN}")]
    PlaintextTooLarge {
        /// Actual plaintext length.
        actual: usize,
    },

    /// An encrypted record was too large to be a Noise message.
    #[error("encrypted record has length {actual}, maximum is {MAX_NOISE_MESSAGE_LEN}")]
    RecordTooLarge {
        /// Actual record length.
        actual: usize,
    },

    /// An encrypted record cannot contain a complete authentication tag.
    #[error("encrypted record has length {actual}, minimum is {TRANSPORT_TAG_LEN}")]
    RecordTooShort {
        /// Actual record length.
        actual: usize,
    },

    /// A nonce exceeds the core's canonical 62-bit sequence range.
    #[error("record nonce {nonce} exceeds the core 62-bit maximum {MAX_RECORD_NONCE}")]
    NonceOutOfRange {
        /// Invalid record nonce.
        nonce: u64,
    },

    /// The per-direction 62-bit nonce space has been exhausted.
    #[error("the per-Path outbound record nonce is exhausted")]
    NonceExhausted,

    /// A complete record envelope is shorter than its fixed header or tag.
    #[error("record envelope is truncated: got {actual} bytes")]
    RecordEnvelopeTooShort {
        /// Actual encoded envelope length.
        actual: usize,
    },

    /// A complete record envelope exceeds the encoded Noise message limit.
    #[error("record envelope is too large: got {actual} bytes")]
    RecordEnvelopeTooLarge {
        /// Actual encoded envelope length.
        actual: usize,
    },

    /// The envelope length field declares bytes not present in the input.
    #[error("record envelope ciphertext is truncated: expected {expected} bytes, got {actual}")]
    RecordEnvelopeTruncated {
        /// Declared complete envelope length.
        expected: usize,
        /// Actual input length.
        actual: usize,
    },

    /// Bytes remain after the declared complete envelope.
    #[error("record envelope has {remaining} trailing bytes")]
    RecordEnvelopeTrailing {
        /// Number of bytes after the declared envelope.
        remaining: usize,
    },

    /// The record was authenticated but rejected by the bounded replay window.
    #[error("record replay check failed: {0}")]
    Replay(#[from] ReplayError),

    /// The frame sequence does not match the record nonce.
    #[error("record nonce {nonce} does not match decoded frame sequence {frame_seq}")]
    FrameSequenceMismatch { nonce: u64, frame_seq: u64 },

    /// The authenticated plaintext is not one complete PathChord frame.
    #[error("decoded PathChord frame is invalid: {0}")]
    FrameDecode(#[from] FrameCodecError),

    /// The selected handshake pattern did not expose the authenticated static
    /// key required for explicit authorization.
    #[error("the Noise handshake did not expose a remote static key")]
    MissingRemoteStatic,

    /// Persisted key material contains a public key that does not correspond to
    /// its private key.
    #[error("persisted Curve25519 public key does not match its private key")]
    PublicKeyMismatch,

    /// The Noise handshake implementation rejected an operation.
    #[error("Noise handshake failed: {0}")]
    Handshake(HandshakeError),

    /// A Noise transport cipher rejected an operation.
    #[error("Noise transport cipher failed: {0}")]
    Cipher(CipherError),

    /// Curve25519 key generation failed.
    #[error("Noise key generation failed: {0}")]
    Dh(DhError),

    /// An owned handshake state was already consumed.
    #[error("Noise handshake state is unavailable")]
    HandshakeStateUnavailable,
}

impl From<HandshakeError> for NoiseError {
    fn from(error: HandshakeError) -> Self {
        Self::Handshake(error)
    }
}

impl From<CipherError> for NoiseError {
    fn from(error: CipherError) -> Self {
        Self::Cipher(error)
    }
}

impl From<DhError> for NoiseError {
    fn from(error: DhError) -> Self {
        Self::Dh(error)
    }
}

/// Generates a new Curve25519 static keypair using the provider's system RNG.
pub fn generate_static_keypair() -> Result<StaticKeypair, NoiseError> {
    let keypair = X25519::genkey()?;
    Ok(StaticKeypair {
        private: keypair.secret.clone(),
        public: keypair.public,
    })
}

/// An authenticated, complete Noise record envelope.
///
/// The envelope is encoded as `nonce:u64_be`, `ciphertext_len:u16_be`, and the
/// exact ciphertext bytes. It is deliberately owned and cloneable so a sender
/// can retransmit the same nonce/ciphertext without re-encrypting plaintext.
#[derive(Clone, Eq, PartialEq)]
pub struct SealedRecord {
    nonce: u64,
    ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedRecord")
            .field("nonce", &self.nonce)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl SealedRecord {
    /// Validates and constructs a record from its parsed fields.
    pub fn from_parts(nonce: u64, ciphertext: Vec<u8>) -> Result<Self, NoiseError> {
        require_record_nonce(nonce)?;
        validate_ciphertext_len(ciphertext.len())?;
        Ok(Self { nonce, ciphertext })
    }

    /// Returns the explicit transport nonce.
    #[must_use]
    pub const fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Returns the authenticated ciphertext without copying it.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Consumes the record and returns `(nonce, ciphertext)`.
    #[must_use]
    pub fn into_parts(self) -> (u64, Vec<u8>) {
        (self.nonce, self.ciphertext)
    }

    /// Encodes the complete record envelope.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(RECORD_ENVELOPE_HEADER_LEN + self.ciphertext.len());
        output.extend_from_slice(&self.nonce.to_be_bytes());
        output.extend_from_slice(&(self.ciphertext.len() as u16).to_be_bytes());
        output.extend_from_slice(&self.ciphertext);
        output
    }

    /// Parses one complete record envelope, rejecting truncation and trailing
    /// bytes before allocating the ciphertext.
    pub fn decode(input: &[u8]) -> Result<Self, NoiseError> {
        if input.len() > MAX_RECORD_ENVELOPE_LEN {
            return Err(NoiseError::RecordEnvelopeTooLarge {
                actual: input.len(),
            });
        }
        if input.len() < RECORD_ENVELOPE_HEADER_LEN {
            return Err(NoiseError::RecordEnvelopeTooShort {
                actual: input.len(),
            });
        }

        let nonce = u64::from_be_bytes(input[..8].try_into().expect("checked nonce length"));
        require_record_nonce(nonce)?;
        let ciphertext_len = usize::from(u16::from_be_bytes(
            input[8..10].try_into().expect("checked length field"),
        ));
        validate_ciphertext_len(ciphertext_len)?;
        let expected = RECORD_ENVELOPE_HEADER_LEN + ciphertext_len;
        if input.len() < expected {
            return Err(NoiseError::RecordEnvelopeTruncated {
                expected,
                actual: input.len(),
            });
        }
        if input.len() > expected {
            return Err(NoiseError::RecordEnvelopeTrailing {
                remaining: input.len() - expected,
            });
        }

        Ok(Self {
            nonce,
            ciphertext: input[RECORD_ENVELOPE_HEADER_LEN..].to_vec(),
        })
    }
}

fn validate_ciphertext_len(length: usize) -> Result<(), NoiseError> {
    if length < TRANSPORT_TAG_LEN {
        return Err(NoiseError::RecordTooShort { actual: length });
    }
    if length > MAX_NOISE_MESSAGE_LEN {
        return Err(NoiseError::RecordTooLarge { actual: length });
    }
    Ok(())
}

/// Initiator side of one Path's Noise IK handshake.
///
/// `egress_identity` is the complete wire-profile-v1 prologue and must be the
/// same on both peers. It contains the canonical configured EgressID bytes,
/// which are known to the responder before it can read the first IK message. The
/// authenticated initiator static key is mapped to an authorized IngressID
/// after message one; Session attachment must then match that mapping.
pub struct InitiatorHandshake {
    state: Option<HandshakeState>,
}

impl InitiatorHandshake {
    /// Creates fresh initiator handshake state for one Path.
    pub fn new(
        local_private: &[u8; STATIC_KEY_LEN],
        expected_responder_public: &[u8; STATIC_KEY_LEN],
        egress_identity: &[u8],
    ) -> Result<Self, NoiseError> {
        Self::build(
            local_private,
            expected_responder_public,
            egress_identity,
            None,
        )
    }

    fn build(
        local_private: &[u8; STATIC_KEY_LEN],
        expected_responder_public: &[u8; STATIC_KEY_LEN],
        egress_identity: &[u8],
        fixed_ephemeral: Option<&[u8; STATIC_KEY_LEN]>,
    ) -> Result<Self, NoiseError> {
        require_egress_identity(egress_identity)?;
        Ok(Self {
            state: Some(HandshakeState::new(
                noise_ik(),
                egress_identity,
                true,
                Some(dh_keypair(local_private)),
                fixed_ephemeral.map(dh_keypair),
                Some(*expected_responder_public),
                None,
            )?),
        })
    }

    /// Writes the next IK handshake message with an optional protocol payload.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        write_handshake_message(self.state_mut()?, payload)
    }

    /// Reads the next IK handshake message and returns its protocol payload.
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, NoiseError> {
        read_handshake_message(self.state_mut()?, message)
    }

    /// Returns whether the IK exchange has completed.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.state.as_ref().is_some_and(HandshakeState::is_finished)
    }

    /// Returns the static key authenticated by the handshake.
    ///
    /// Authentication does not imply authorization. The caller must still
    /// validate this key against configured identity and enrollment state.
    pub fn authenticated_remote_static(&self) -> Result<[u8; STATIC_KEY_LEN], NoiseError> {
        remote_static(self.state_ref()?)
    }

    /// Consumes a finished handshake and enters explicit-nonce transport mode.
    pub fn into_transport(mut self) -> Result<NoiseTransport, NoiseError> {
        let state = self
            .state
            .take()
            .ok_or(NoiseError::HandshakeStateUnavailable)?;
        into_transport(state)
    }

    #[cfg(test)]
    fn with_fixed_ephemeral(
        local_private: &[u8; STATIC_KEY_LEN],
        expected_responder_public: &[u8; STATIC_KEY_LEN],
        egress_identity: &[u8],
        fixed_ephemeral: &[u8; STATIC_KEY_LEN],
    ) -> Result<Self, NoiseError> {
        Self::build(
            local_private,
            expected_responder_public,
            egress_identity,
            Some(fixed_ephemeral),
        )
    }

    fn state_ref(&self) -> Result<&HandshakeState, NoiseError> {
        self.state
            .as_ref()
            .ok_or(NoiseError::HandshakeStateUnavailable)
    }

    fn state_mut(&mut self) -> Result<&mut HandshakeState, NoiseError> {
        self.state
            .as_mut()
            .ok_or(NoiseError::HandshakeStateUnavailable)
    }
}

impl Drop for InitiatorHandshake {
    fn drop(&mut self) {
        if let Some(state) = &mut self.state {
            state.get_state_mut().zeroize();
        }
    }
}

impl ZeroizeOnDrop for InitiatorHandshake {}

impl fmt::Debug for InitiatorHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InitiatorHandshake")
            .field("finished", &self.is_finished())
            .finish_non_exhaustive()
    }
}

/// Responder side of one Path's Noise IK handshake.
///
/// The remote initiator static key becomes available after the first message.
/// The Egress must map it to an enabled authorization record and its IngressID
/// before advancing the Path to `PATH_READY`; this type intentionally performs
/// no enrollment or authorization lookup.
pub struct ResponderHandshake {
    state: Option<HandshakeState>,
}

impl ResponderHandshake {
    /// Creates fresh responder handshake state for one Path.
    pub fn new(
        local_private: &[u8; STATIC_KEY_LEN],
        egress_identity: &[u8],
    ) -> Result<Self, NoiseError> {
        Self::build(local_private, egress_identity, None)
    }

    fn build(
        local_private: &[u8; STATIC_KEY_LEN],
        egress_identity: &[u8],
        fixed_ephemeral: Option<&[u8; STATIC_KEY_LEN]>,
    ) -> Result<Self, NoiseError> {
        require_egress_identity(egress_identity)?;
        Ok(Self {
            state: Some(HandshakeState::new(
                noise_ik(),
                egress_identity,
                false,
                Some(dh_keypair(local_private)),
                fixed_ephemeral.map(dh_keypair),
                None,
                None,
            )?),
        })
    }

    /// Reads the next IK handshake message and returns its protocol payload.
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, NoiseError> {
        read_handshake_message(self.state_mut()?, message)
    }

    /// Writes the next IK handshake message with an optional protocol payload.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        write_handshake_message(self.state_mut()?, payload)
    }

    /// Returns whether the IK exchange has completed.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.state.as_ref().is_some_and(HandshakeState::is_finished)
    }

    /// Returns the authenticated initiator static key for explicit Egress-side
    /// authorization. A successful return value alone never authorizes a Path.
    pub fn authenticated_remote_static(&self) -> Result<[u8; STATIC_KEY_LEN], NoiseError> {
        remote_static(self.state_ref()?)
    }

    /// Consumes a finished handshake and enters explicit-nonce transport mode.
    pub fn into_transport(mut self) -> Result<NoiseTransport, NoiseError> {
        let state = self
            .state
            .take()
            .ok_or(NoiseError::HandshakeStateUnavailable)?;
        into_transport(state)
    }

    #[cfg(test)]
    fn with_fixed_ephemeral(
        local_private: &[u8; STATIC_KEY_LEN],
        egress_identity: &[u8],
        fixed_ephemeral: &[u8; STATIC_KEY_LEN],
    ) -> Result<Self, NoiseError> {
        Self::build(local_private, egress_identity, Some(fixed_ephemeral))
    }

    fn state_ref(&self) -> Result<&HandshakeState, NoiseError> {
        self.state
            .as_ref()
            .ok_or(NoiseError::HandshakeStateUnavailable)
    }

    fn state_mut(&mut self) -> Result<&mut HandshakeState, NoiseError> {
        self.state
            .as_mut()
            .ok_or(NoiseError::HandshakeStateUnavailable)
    }
}

impl Drop for ResponderHandshake {
    fn drop(&mut self) {
        if let Some(state) = &mut self.state {
            state.get_state_mut().zeroize();
        }
    }
}

impl ZeroizeOnDrop for ResponderHandshake {}

impl fmt::Debug for ResponderHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResponderHandshake")
            .field("finished", &self.is_finished())
            .finish_non_exhaustive()
    }
}

/// Authenticated, explicit-nonce Noise record protection for exactly one Path.
///
/// PathChord permits whole-record loss, duplication, and reordering, so an
/// implicit counter is not usable here. The adapter must carry `nonce` in its
/// record envelope, then verify after decryption that it matches the decoded
/// frame's `frame_seq`. A nonce must never protect different plaintexts under
/// the same directional key; retransmission must reuse the original ciphertext.
pub struct NoiseTransport {
    send_cipher: TrafficCipher,
    receive_cipher: TrafficCipher,
    authenticated_remote_static: [u8; STATIC_KEY_LEN],
    next_send_nonce: u64,
    replay_window: ReplayWindow,
}

impl NoiseTransport {
    /// Returns the peer static key authenticated by this Path's handshake.
    ///
    /// Callers must still apply their independent enrollment/authorization
    /// policy before allowing business traffic.
    #[must_use]
    pub const fn authenticated_remote_static(&self) -> &[u8; STATIC_KEY_LEN] {
        &self.authenticated_remote_static
    }

    /// Encrypts one complete PathChord frame into one owned Noise record.
    ///
    /// The nonce is owned and advanced by this transport; callers cannot select
    /// or reuse it. Cache the returned [`SealedRecord`] for retransmission.
    /// The size check happens before allocating the output buffer.
    pub fn seal_record(&mut self, plaintext: &[u8]) -> Result<SealedRecord, NoiseError> {
        let nonce = self.next_send_nonce;
        require_record_nonce(nonce).map_err(|_| NoiseError::NonceExhausted)?;
        if plaintext.len() > MAX_TRANSPORT_PLAINTEXT_LEN {
            return Err(NoiseError::PlaintextTooLarge {
                actual: plaintext.len(),
            });
        }

        let mut record = vec![0_u8; plaintext.len() + TRANSPORT_TAG_LEN];
        self.send_cipher.set_nonce(nonce);
        self.send_cipher
            .encrypt_with_ad(&[], plaintext, &mut record)?;
        self.next_send_nonce = nonce + 1;
        SealedRecord::from_parts(nonce, record)
    }

    /// Encodes and seals one complete PathFrame whose `frame_seq` is exactly
    /// the next owned outbound nonce.
    pub fn seal_frame(
        &mut self,
        frame: &PathFrame,
        limits: ProtocolLimits,
    ) -> Result<SealedRecord, NoiseError> {
        let nonce = self.next_send_nonce().ok_or(NoiseError::NonceExhausted)?;
        let frame_seq = frame.header().frame_seq();
        if frame_seq != nonce {
            return Err(NoiseError::FrameSequenceMismatch { nonce, frame_seq });
        }
        let encoded = frame.encode(limits)?;
        self.seal_record(&encoded)
    }

    /// Authenticates and decrypts one complete Noise transport record.
    ///
    /// Both size bounds are checked before allocating the plaintext buffer;
    /// replay state is changed only after AEAD authentication succeeds.
    /// For protocol traffic, prefer [`Self::open_frame`] so the authenticated
    /// `frame_seq` is checked before the replay window is committed.
    pub fn open_record(&mut self, record: &SealedRecord) -> Result<Vec<u8>, NoiseError> {
        let plaintext = self.decrypt_record(record)?;
        self.replay_window.accept(record.nonce)?;
        Ok(plaintext)
    }

    /// Parses and opens an encoded complete record envelope.
    pub fn open_encoded_record(&mut self, encoded: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let record = SealedRecord::decode(encoded)?;
        self.open_record(&record)
    }

    /// Parses, authenticates, and decodes one complete encoded PathChord frame.
    pub fn open_encoded_frame(
        &mut self,
        encoded: &[u8],
        limits: ProtocolLimits,
    ) -> Result<PathFrame, NoiseError> {
        let record = SealedRecord::decode(encoded)?;
        self.open_frame(&record, limits)
    }

    /// Opens an encoded frame and treats authenticated duplicate/stale records
    /// as drops. Protocol callers that read an unreliable or replicated Path
    /// should use this method so a replay cannot tear down the Path.
    pub fn open_encoded_frame_replay_aware(
        &mut self,
        encoded: &[u8],
        limits: ProtocolLimits,
    ) -> Result<ReplayAwareFrame, NoiseError> {
        match self.open_encoded_frame(encoded, limits) {
            Ok(frame) => Ok(ReplayAwareFrame::Accepted(frame)),
            Err(NoiseError::Replay(ReplayError::Duplicate { .. } | ReplayError::Stale { .. })) => {
                Ok(ReplayAwareFrame::Dropped)
            }
            Err(error) => Err(error),
        }
    }

    /// Opens one record and decodes a complete PathChord frame.
    ///
    /// The nonce/header equality check is part of the authenticated record
    /// boundary: callers cannot hand a valid frame to Session logic under a
    /// different Path sequence number.
    pub fn open_frame(
        &mut self,
        record: &SealedRecord,
        limits: ProtocolLimits,
    ) -> Result<PathFrame, NoiseError> {
        let plaintext = self.decrypt_record(record)?;
        let frame = PathFrame::decode(&plaintext, limits)?;
        let frame_seq = frame.header().frame_seq();
        if frame_seq != record.nonce() {
            return Err(NoiseError::FrameSequenceMismatch {
                nonce: record.nonce(),
                frame_seq,
            });
        }
        self.replay_window.accept(record.nonce)?;
        Ok(frame)
    }

    fn decrypt_record(&mut self, record: &SealedRecord) -> Result<Vec<u8>, NoiseError> {
        require_record_nonce(record.nonce)?;
        validate_ciphertext_len(record.ciphertext.len())?;

        let mut plaintext = vec![0_u8; record.ciphertext.len() - TRANSPORT_TAG_LEN];
        self.receive_cipher.set_nonce(record.nonce);
        self.receive_cipher
            .decrypt_with_ad(&[], &record.ciphertext, &mut plaintext)?;
        Ok(plaintext)
    }

    /// Returns the next outbound nonce, or `None` after exhaustion.
    #[must_use]
    pub const fn next_send_nonce(&self) -> Option<u64> {
        if self.next_send_nonce <= MAX_RECORD_NONCE {
            Some(self.next_send_nonce)
        } else {
            None
        }
    }

    /// Returns the highest inbound nonce retained by the replay window.
    #[must_use]
    pub const fn highest_received_nonce(&self) -> Option<u64> {
        self.replay_window.highest()
    }

    fn clear_sensitive(&mut self) {
        self.send_cipher.zeroize();
        self.receive_cipher.zeroize();
        self.authenticated_remote_static.zeroize();
    }
}

impl Drop for NoiseTransport {
    fn drop(&mut self) {
        self.clear_sensitive();
    }
}

impl ZeroizeOnDrop for NoiseTransport {}

impl fmt::Debug for NoiseTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NoiseTransport")
            .field(
                "authenticated_remote_static",
                &self.authenticated_remote_static,
            )
            .finish_non_exhaustive()
    }
}

fn require_egress_identity(egress_identity: &[u8]) -> Result<(), NoiseError> {
    if egress_identity.is_empty() {
        return Err(NoiseError::EmptyEgressIdentity);
    }
    let Some(identifier) = egress_identity.strip_prefix(WIRE_PROFILE_V1_PROLOGUE_PREFIX) else {
        return Err(NoiseError::InvalidEgressIdentity);
    };
    if identifier.is_empty()
        || identifier.len() > 128
        || !identifier.iter().enumerate().all(|(index, byte)| {
            (index == 0 && byte.is_ascii_alphanumeric())
                || (index > 0
                    && (byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'-')))
        })
    {
        return Err(NoiseError::InvalidEgressIdentity);
    }
    Ok(())
}

fn require_record_nonce(nonce: u64) -> Result<(), NoiseError> {
    if nonce > MAX_RECORD_NONCE {
        Err(NoiseError::NonceOutOfRange { nonce })
    } else {
        Ok(())
    }
}

fn write_handshake_message(
    state: &mut HandshakeState,
    payload: &[u8],
) -> Result<Vec<u8>, NoiseError> {
    if payload.len() > MAX_NOISE_MESSAGE_LEN {
        return Err(NoiseError::HandshakeMessageTooLarge {
            actual: payload.len(),
        });
    }

    let mut message = vec![0_u8; MAX_NOISE_MESSAGE_LEN];
    let written = state.write_message(payload, &mut message)?;
    message.truncate(written);
    Ok(message)
}

fn read_handshake_message(
    state: &mut HandshakeState,
    message: &[u8],
) -> Result<Vec<u8>, NoiseError> {
    if message.len() > MAX_NOISE_MESSAGE_LEN {
        return Err(NoiseError::HandshakeMessageTooLarge {
            actual: message.len(),
        });
    }

    let mut payload = vec![0_u8; message.len()];
    let written = state.read_message(message, &mut payload)?;
    payload.truncate(written);
    Ok(payload)
}

fn remote_static(state: &HandshakeState) -> Result<[u8; STATIC_KEY_LEN], NoiseError> {
    state
        .get_remote_static()
        .ok_or(NoiseError::MissingRemoteStatic)
}

fn into_transport(state: HandshakeState) -> Result<NoiseTransport, NoiseError> {
    let authenticated_remote_static = remote_static(&state)?;
    let initiator = state.is_initiator();
    let CipherStates {
        initiator_to_responder,
        responder_to_initiator,
    } = state.finalize()?.take();
    let (send_cipher, receive_cipher) = if initiator {
        (initiator_to_responder, responder_to_initiator)
    } else {
        (responder_to_initiator, initiator_to_responder)
    };
    Ok(NoiseTransport {
        send_cipher,
        receive_cipher,
        authenticated_remote_static,
        next_send_nonce: 0,
        replay_window: ReplayWindow::new(),
    })
}

fn dh_keypair(private: &[u8; STATIC_KEY_LEN]) -> DhKeyPair {
    let secret = SensitiveByteArray::from_slice(private);
    let public = X25519::pubkey(&secret);
    KeyPair::new(public, secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clatter::symmetricstate::SymmetricState;

    const EGRESS_IDENTITY: &[u8] = b"PathChord/wire-v1/egress/egress-id";
    const INITIATOR_PRIVATE: [u8; STATIC_KEY_LEN] = [1; STATIC_KEY_LEN];
    const INITIATOR_PUBLIC: [u8; STATIC_KEY_LEN] = [
        0xa4, 0xe0, 0x92, 0x92, 0xb6, 0x51, 0xc2, 0x78, 0xb9, 0x77, 0x2c, 0x56, 0x9f, 0x5f, 0xa9,
        0xbb, 0x13, 0xd9, 0x06, 0xb4, 0x6a, 0xb6, 0x8c, 0x9d, 0xf9, 0xdc, 0x2b, 0x44, 0x09, 0xf8,
        0xa2, 0x09,
    ];
    const RESPONDER_PRIVATE: [u8; STATIC_KEY_LEN] = [2; STATIC_KEY_LEN];
    const RESPONDER_PUBLIC: [u8; STATIC_KEY_LEN] = [
        0xce, 0x8d, 0x3a, 0xd1, 0xcc, 0xb6, 0x33, 0xec, 0x7b, 0x70, 0xc1, 0x78, 0x14, 0xa5, 0xc7,
        0x6e, 0xcd, 0x02, 0x96, 0x85, 0x05, 0x0d, 0x34, 0x47, 0x45, 0xba, 0x05, 0x87, 0x0e, 0x58,
        0x7d, 0x59,
    ];
    const WRONG_RESPONDER_PRIVATE: [u8; STATIC_KEY_LEN] = [3; STATIC_KEY_LEN];

    fn establish_path(
        initiator_ephemeral: [u8; STATIC_KEY_LEN],
        responder_ephemeral: [u8; STATIC_KEY_LEN],
    ) -> (NoiseTransport, NoiseTransport) {
        let mut initiator = InitiatorHandshake::with_fixed_ephemeral(
            &INITIATOR_PRIVATE,
            &RESPONDER_PUBLIC,
            EGRESS_IDENTITY,
            &initiator_ephemeral,
        )
        .expect("initiator state");
        let mut responder = ResponderHandshake::with_fixed_ephemeral(
            &RESPONDER_PRIVATE,
            EGRESS_IDENTITY,
            &responder_ephemeral,
        )
        .expect("responder state");

        let request = initiator
            .write_message(b"path hello")
            .expect("first IK message");
        assert_eq!(
            responder
                .read_message(&request)
                .expect("read first message"),
            b"path hello"
        );
        assert_eq!(
            responder
                .authenticated_remote_static()
                .expect("authenticated initiator"),
            INITIATOR_PUBLIC
        );

        let response = responder
            .write_message(b"path accepted")
            .expect("second IK message");
        assert_eq!(
            initiator
                .read_message(&response)
                .expect("read second message"),
            b"path accepted"
        );
        assert!(initiator.is_finished());
        assert!(responder.is_finished());

        (
            initiator.into_transport().expect("initiator transport"),
            responder.into_transport().expect("responder transport"),
        )
    }

    fn encode_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn clatter_preserves_the_frozen_snow_wire_vector() {
        let mut initiator = InitiatorHandshake::with_fixed_ephemeral(
            &INITIATOR_PRIVATE,
            &RESPONDER_PUBLIC,
            EGRESS_IDENTITY,
            &[4; 32],
        )
        .expect("initiator state");
        let mut responder =
            ResponderHandshake::with_fixed_ephemeral(&RESPONDER_PRIVATE, EGRESS_IDENTITY, &[5; 32])
                .expect("responder state");

        let first = initiator.write_message(&[]).expect("first IK message");
        assert_eq!(
            encode_hex(&first),
            "ac01b2209e86354fb853237b5de0f4fab13c7fcbf433a61c019369617fecf10b5ff672297d0d3ade1dd319d94628c4340bb85d86f62343c56fe841734b841fb6026f297def6e19ed47946e13d165de43d0225e93eb0f307b235dc8a202b3603b"
        );
        responder
            .read_message(&first)
            .expect("read first IK message");
        let second = responder.write_message(&[]).expect("second IK message");
        assert_eq!(
            encode_hex(&second),
            "50a61409b1ddd0325e9b16b700e719e9772c07000b1bd7786e907c653d20495dc5e12927491c58f5730f88bf3154bd48"
        );
        initiator
            .read_message(&second)
            .expect("read second IK message");

        let mut initiator = initiator.into_transport().expect("initiator transport");
        let mut responder = responder.into_transport().expect("responder transport");
        for _ in 0..7 {
            initiator
                .seal_record(b"advance explicit nonce")
                .expect("advance nonce");
        }
        let record = initiator
            .seal_record(b"PathChord transport vector")
            .expect("vector record");
        assert_eq!(record.nonce(), 7);
        assert_eq!(
            encode_hex(record.ciphertext()),
            "d8cd46c9df78dbd4bc8cebae020320f9bde5dba394c98104938b74b93ba7c5b808580283263e7b5df5ac"
        );
        assert_eq!(
            responder.open_record(&record).expect("open vector record"),
            b"PathChord transport vector"
        );
    }

    #[test]
    fn every_secret_owner_has_a_zeroize_on_drop_path() {
        fn assert_zeroize<T: Zeroize>() {}
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        assert_zeroize::<SensitiveByteArray<[u8; 32]>>();
        assert_zeroize_on_drop::<SensitiveByteArray<[u8; 32]>>();
        assert_zeroize::<TrafficCipher>();
        assert_zeroize_on_drop::<TrafficCipher>();
        assert_zeroize::<SymmetricState<ChaChaPoly, ZeroizingSha256>>();
        assert_zeroize_on_drop::<SymmetricState<ChaChaPoly, ZeroizingSha256>>();
        assert_zeroize_on_drop::<ZeroizingSha256>();
        assert_zeroize_on_drop::<DhKeyPair>();
        assert_zeroize_on_drop::<StaticKeypair>();
        assert_zeroize_on_drop::<InitiatorHandshake>();
        assert_zeroize_on_drop::<ResponderHandshake>();
        assert_zeroize_on_drop::<NoiseTransport>();
    }

    #[test]
    fn explicit_transport_clear_destroys_live_traffic_keys() {
        let (mut initiator, mut responder) = establish_path([28; 32], [29; 32]);
        initiator.clear_sensitive();
        assert_eq!(initiator.authenticated_remote_static(), &[0; 32]);
        let record = initiator
            .seal_record(b"cannot authenticate after clear")
            .expect("zero-key encryption remains a valid local operation");
        assert!(responder.open_record(&record).is_err());
    }

    #[test]
    fn ik_handshake_authenticates_and_encrypts_bidirectionally() {
        let (mut initiator, mut responder) = establish_path([4; 32], [5; 32]);

        assert_eq!(initiator.authenticated_remote_static(), &RESPONDER_PUBLIC);
        assert_eq!(responder.authenticated_remote_static(), &INITIATOR_PUBLIC);

        let upstream = initiator
            .seal_record(b"complete upstream frame")
            .expect("encrypt upstream");
        assert_eq!(
            responder.open_record(&upstream).expect("decrypt upstream"),
            b"complete upstream frame"
        );

        let downstream = responder
            .seal_record(b"complete downstream frame")
            .expect("encrypt downstream");
        assert_eq!(
            initiator
                .open_record(&downstream)
                .expect("decrypt downstream"),
            b"complete downstream frame"
        );
    }

    #[test]
    fn wrong_responder_private_key_fails_the_ik_handshake() {
        let mut initiator = InitiatorHandshake::with_fixed_ephemeral(
            &INITIATOR_PRIVATE,
            &RESPONDER_PUBLIC,
            EGRESS_IDENTITY,
            &[6; 32],
        )
        .expect("initiator state");
        let mut wrong_responder = ResponderHandshake::with_fixed_ephemeral(
            &WRONG_RESPONDER_PRIVATE,
            EGRESS_IDENTITY,
            &[7; 32],
        )
        .expect("responder state");

        let request = initiator.write_message(&[]).expect("first IK message");
        assert!(wrong_responder.read_message(&request).is_err());
    }

    #[test]
    fn mismatched_egress_identity_fails_the_ik_handshake() {
        let mut initiator = InitiatorHandshake::with_fixed_ephemeral(
            &INITIATOR_PRIVATE,
            &RESPONDER_PUBLIC,
            EGRESS_IDENTITY,
            &[22; 32],
        )
        .expect("initiator state");
        let mut responder = ResponderHandshake::with_fixed_ephemeral(
            &RESPONDER_PRIVATE,
            b"PathChord/wire-v1/egress/other-egress",
            &[23; 32],
        )
        .expect("responder state");
        let request = initiator.write_message(&[]).expect("first IK message");
        assert!(responder.read_message(&request).is_err());
    }

    #[test]
    fn each_path_has_independent_transport_keys() {
        let (mut initiator_one, mut responder_one) = establish_path([8; 32], [9; 32]);
        let (_initiator_two, mut responder_two) = establish_path([10; 32], [11; 32]);

        let record = initiator_one
            .seal_record(b"path-one-only")
            .expect("encrypt on first path");
        assert!(responder_two.open_record(&record).is_err());
        assert_eq!(
            responder_one
                .open_record(&record)
                .expect("decrypt on matching path"),
            b"path-one-only"
        );
    }

    #[test]
    fn record_limit_accepts_the_boundary_and_rejects_one_more_byte() {
        let (mut initiator, mut responder) = establish_path([12; 32], [13; 32]);
        let largest_plaintext = vec![0xa5; MAX_TRANSPORT_PLAINTEXT_LEN];
        let largest_record = initiator
            .seal_record(&largest_plaintext)
            .expect("encrypt largest permitted record");
        assert_eq!(largest_record.ciphertext().len(), MAX_NOISE_MESSAGE_LEN);
        assert_eq!(
            responder
                .open_record(&largest_record)
                .expect("decrypt largest permitted record"),
            largest_plaintext
        );

        let oversized_plaintext = vec![0_u8; MAX_TRANSPORT_PLAINTEXT_LEN + 1];
        assert!(matches!(
            initiator.seal_record(&oversized_plaintext),
            Err(NoiseError::PlaintextTooLarge { .. })
        ));

        let oversized_record = vec![0_u8; MAX_NOISE_MESSAGE_LEN + 1];
        assert!(matches!(
            SealedRecord::from_parts(0, oversized_record),
            Err(NoiseError::RecordTooLarge { .. })
        ));
    }

    #[test]
    fn records_decrypt_after_loss_and_out_of_order_delivery() {
        let (mut initiator, mut responder) = establish_path([14; 32], [15; 32]);
        let first = initiator
            .seal_record(b"first frame")
            .expect("encrypt first frame");
        let later = initiator
            .seal_record(b"later frame")
            .expect("encrypt later frame");

        assert_eq!(
            responder
                .open_record(&later)
                .expect("decrypt later frame first"),
            b"later frame"
        );
        assert_eq!(
            responder
                .open_record(&first)
                .expect("decrypt earlier frame after gap"),
            b"first frame"
        );
    }

    #[test]
    fn open_frame_requires_record_nonce_to_match_authenticated_frame_sequence() {
        use pathchord_core::{FrameFlags, FrameType, PathFrame, PathId, ProtocolLimits, SessionId};

        let (mut initiator, mut responder) = establish_path([20; 32], [21; 32]);
        let limits = ProtocolLimits::default();
        let frame = PathFrame::new(
            FrameType::Heartbeat,
            FrameFlags::empty(),
            SessionId::new(1),
            PathId::new(2),
            0,
            Vec::new(),
            limits,
        )
        .expect("frame");
        let record = initiator.seal_frame(&frame, limits).expect("record");
        assert_eq!(
            responder
                .open_encoded_frame(&record.encode(), limits)
                .expect("open encoded frame"),
            frame
        );

        // Advance the sender nonce, then encrypt a frame whose authenticated
        // sequence deliberately does not match that record nonce.
        initiator
            .seal_record(b"nonce advance")
            .expect("advance nonce");
        let mismatched = PathFrame::new(
            FrameType::Heartbeat,
            FrameFlags::empty(),
            SessionId::new(1),
            PathId::new(2),
            0,
            Vec::new(),
            limits,
        )
        .expect("mismatched frame");
        let mismatched_record = initiator
            .seal_record(&mismatched.encode(limits).expect("encode mismatched frame"))
            .expect("mismatched record");
        assert!(matches!(
            responder.open_frame(&mismatched_record, limits),
            Err(NoiseError::FrameSequenceMismatch {
                nonce: 2,
                frame_seq: 0
            })
        ));
        assert_eq!(responder.highest_received_nonce(), Some(0));
    }

    #[test]
    fn seal_frame_requires_the_owned_next_sequence() {
        use pathchord_core::{FrameFlags, FrameType, PathFrame, PathId, ProtocolLimits, SessionId};

        let (mut initiator, _responder) = establish_path([24; 32], [25; 32]);
        let frame = PathFrame::new(
            FrameType::Heartbeat,
            FrameFlags::empty(),
            SessionId::new(1),
            PathId::new(2),
            1,
            Vec::new(),
            ProtocolLimits::default(),
        )
        .expect("frame");
        assert!(matches!(
            initiator.seal_frame(&frame, ProtocolLimits::default()),
            Err(NoiseError::FrameSequenceMismatch {
                nonce: 0,
                frame_seq: 1
            })
        ));
        assert_eq!(initiator.next_send_nonce(), Some(0));
    }

    #[test]
    fn duplicate_and_wrong_nonce_records_are_rejected() {
        let (mut initiator, mut responder) = establish_path([16; 32], [17; 32]);
        let record = initiator
            .seal_record(b"deduplicate above Noise")
            .expect("encrypt record");

        let wrong_nonce = SealedRecord::from_parts(1, record.ciphertext().to_vec())
            .expect("construct wrong nonce record");
        assert!(responder.open_record(&wrong_nonce).is_err());
        assert_eq!(
            responder
                .open_record(&record)
                .expect("decrypt original delivery"),
            b"deduplicate above Noise"
        );
        assert!(matches!(
            responder.open_record(&record),
            Err(NoiseError::Replay(ReplayError::Duplicate { nonce: 0 }))
        ));
    }

    #[test]
    fn replay_aware_frame_open_drops_authenticated_duplicates() {
        use pathchord_core::{FrameFlags, FrameType, PathFrame, PathId, ProtocolLimits, SessionId};

        let (mut initiator, mut responder) = establish_path([26; 32], [27; 32]);
        let limits = ProtocolLimits::default();
        let frame = PathFrame::new(
            FrameType::Heartbeat,
            FrameFlags::empty(),
            SessionId::new(1),
            PathId::new(2),
            0,
            Vec::new(),
            limits,
        )
        .expect("frame");
        let encoded = initiator
            .seal_frame(&frame, limits)
            .expect("record")
            .encode();
        assert_eq!(
            responder
                .open_encoded_frame_replay_aware(&encoded, limits)
                .expect("first frame"),
            ReplayAwareFrame::Accepted(frame)
        );
        assert_eq!(
            responder
                .open_encoded_frame_replay_aware(&encoded, limits)
                .expect("duplicate is a drop"),
            ReplayAwareFrame::Dropped
        );
    }

    #[test]
    fn outbound_nonce_is_monotonic_and_exhaustion_is_rejected() {
        let (mut initiator, _responder) = establish_path([18; 32], [19; 32]);
        assert_eq!(initiator.next_send_nonce(), Some(0));
        let first = initiator.seal_record(b"first").expect("first record");
        let second = initiator.seal_record(b"second").expect("second record");
        assert_eq!(first.nonce(), 0);
        assert_eq!(second.nonce(), 1);
        assert_ne!(first, second);
        initiator.next_send_nonce = MAX_RECORD_NONCE;
        let last = initiator
            .seal_record(b"last")
            .expect("last permitted record");
        assert_eq!(last.nonce(), MAX_RECORD_NONCE);
        assert_eq!(initiator.next_send_nonce(), None);
        assert!(matches!(
            initiator.seal_record(b"exhausted"),
            Err(NoiseError::NonceExhausted)
        ));
    }

    #[test]
    fn empty_egress_identity_is_rejected() {
        assert!(matches!(
            InitiatorHandshake::new(&INITIATOR_PRIVATE, &RESPONDER_PUBLIC, &[]),
            Err(NoiseError::EmptyEgressIdentity)
        ));
        assert!(matches!(
            ResponderHandshake::new(&RESPONDER_PRIVATE, &[]),
            Err(NoiseError::EmptyEgressIdentity)
        ));
    }

    #[test]
    fn replay_window_accepts_reordering_and_rejects_stale_values() {
        let mut window = ReplayWindow::new();
        window.accept(10).unwrap();
        window.accept(12).unwrap();
        window.accept(11).unwrap();
        assert!(matches!(
            window.accept(11),
            Err(ReplayError::Duplicate { nonce: 11 })
        ));
        window.accept(100).unwrap();
        assert!(matches!(
            window.accept(100 - REPLAY_WINDOW_SIZE),
            Err(ReplayError::Stale { .. })
        ));
        assert!(matches!(
            window.accept(MAX_RECORD_NONCE + 1),
            Err(ReplayError::NonceOutOfRange { .. })
        ));
    }

    #[test]
    fn record_envelope_rejects_truncation_and_trailing_bytes() {
        let (mut initiator, _responder) = establish_path([20; 32], [21; 32]);
        let record = initiator.seal_record(b"envelope").unwrap();
        let encoded = record.encode();
        assert!(matches!(
            SealedRecord::decode(&encoded[..encoded.len() - 1]),
            Err(NoiseError::RecordEnvelopeTruncated { .. })
        ));
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            SealedRecord::decode(&trailing),
            Err(NoiseError::RecordEnvelopeTrailing { remaining: 1 })
        ));
        let oversized = vec![0; MAX_RECORD_ENVELOPE_LEN + 1];
        assert!(matches!(
            SealedRecord::decode(&oversized),
            Err(NoiseError::RecordEnvelopeTooLarge { .. })
        ));
        assert_eq!(SealedRecord::decode(&encoded).unwrap(), record);
    }

    #[test]
    fn persisted_private_key_derives_and_validates_its_public_key() {
        let generated = generate_static_keypair().expect("generated keypair");
        let restored = StaticKeypair::from_private(*generated.private());
        assert_eq!(restored.public(), generated.public());
        assert!(StaticKeypair::try_from_parts(*generated.private(), *generated.public()).is_ok());
        assert!(matches!(
            StaticKeypair::try_from_parts(*generated.private(), [0; STATIC_KEY_LEN]),
            Err(NoiseError::PublicKeyMismatch)
        ));
    }

    #[test]
    fn static_keypair_can_be_cleared_before_drop() {
        let mut keypair = StaticKeypair::from_parts([0x5a; 32], [0xa5; 32]);
        keypair.zeroize();
        assert_eq!(keypair.private(), &[0; 32]);
        assert_eq!(keypair.public(), &[0; 32]);
    }
}
