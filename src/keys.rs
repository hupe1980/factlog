//! Ed25519 keys and what they sign.

use std::{collections::BTreeSet, fmt, str::FromStr};

use ed25519_dalek::Signer as _;

use crate::{
    Digest, Error, Head,
    digest::{fmt_hex, parse_hex32, serde_via_str},
};

/// The kind of a signature record.
pub(crate) const SIGNED: &str = "factlog.signed";

const HEAD: &[u8] = b"factlog/v1/head\n";
const SNAPSHOT: &[u8] = b"factlog/v1/snapshot\n";
const MESSAGE: &[u8] = b"factlog/v1/sign\n";

/// The key a writer signs with: an Ed25519 secret key.
///
/// Make one with `factlog keygen > journal.key` (or [`SigningKey::generate`]) and load it
/// with `.parse()`. It is never printed: `Debug` is redacted, and the key is zeroized when
/// dropped. Give readers its [`public_key`](Self::public_key).
///
/// ```
/// # fn main() -> Result<(), factlog::Error> {
/// # let dir = tempfile::tempdir()?;
/// use factlog::{Fact, Journal, SigningKey};
///
/// let key = SigningKey::generate()?; // or std::fs::read_to_string("journal.key")?.trim().parse()?
/// let public = key.public_key();
///
/// let mut journal = Journal::options().create(true).sign_with(key).open(dir.path())?;
/// journal.append(Fact::new("door.opened", b"front".to_vec()))?;
/// drop(journal);
///
/// let reader = Journal::options().read_only(true).trust(public).open(dir.path())?;
/// assert_eq!(reader.signed_head(), reader.head());
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    /// A new random key.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when the operating system has no randomness to give.
    pub fn generate() -> Result<SigningKey, Error> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|e| Error::from(std::io::Error::other(e)))?;
        let key = SigningKey(ed25519_dalek::SigningKey::from_bytes(&secret));
        secret.fill(0);
        Ok(key)
    }

    /// The key from its 32 secret bytes.
    #[must_use]
    pub fn from_bytes(secret: &[u8; 32]) -> SigningKey {
        SigningKey(ed25519_dalek::SigningKey::from_bytes(secret))
    }

    /// The public key readers trust.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key().to_bytes())
    }

    /// The secret as 64 lowercase hex digits, to store it. Handle with care.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut out = Vec::with_capacity(64);
        crate::digest::push_hex(&mut out, self.0.as_bytes());
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Signs a message of your own under a `context` that names its kind (`"report.v1"`).
    ///
    /// The key signs `factlog/v1/sign\n`, the context's length (8 bytes big-endian), the
    /// context and the message, so no message signed here is a journal head or snapshot, and
    /// a signature under one context never verifies under another. Any Ed25519 library
    /// verifies it over those bytes; [`PublicKey::verify`] does it for you.
    ///
    /// ```
    /// # fn main() -> Result<(), factlog::Error> {
    /// let key = factlog::SigningKey::generate()?;
    /// let signature = key.sign("report.v1", b"load 0.42");
    /// key.public_key().verify("report.v1", b"load 0.42", &signature)?;
    /// assert!(key.public_key().verify("receipt.v1", b"load 0.42", &signature).is_err());
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn sign(&self, context: &str, message: &[u8]) -> Signature {
        self.signed(&message_bytes(context, message))
    }

    pub(crate) fn sign_head(&self, head: &Head) -> Signature {
        self.signed(&head_message(head))
    }

    pub(crate) fn sign_snapshot(&self, head: &Head, state: &Digest) -> Signature {
        self.signed(&snapshot_message(head, state))
    }

    /// The 32 secret bytes, for deriving the checkpoint keys of `transparency`.
    #[cfg(feature = "transparency")]
    pub(crate) fn secret(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub(crate) fn signed(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message).to_bytes())
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey(public {})", self.public_key())
    }
}

impl FromStr for SigningKey {
    type Err = Error;

    /// Parses 64 lowercase hex digits, as `factlog keygen` writes them.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut secret = parse_hex32(s.as_bytes())
            .ok_or(Error::Parse("signing key (64 lowercase hex digits)"))?;
        let key = SigningKey::from_bytes(&secret);
        secret.fill(0);
        Ok(key)
    }
}

/// A writer's public key: what readers trust. Written as 64 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// The raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key from its 32 bytes, as another Ed25519 library gives them. Any bytes are
    /// accepted; a key that is not a usable Ed25519 key verifies no signature.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> PublicKey {
        PublicKey(bytes)
    }

    /// Checks a signature made by [`SigningKey::sign`] over `context` and `message`.
    ///
    /// Verification is strict (RFC 8032): small-order keys and non-canonical signatures fail.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] when the signature is not this key's over this context and
    /// message.
    pub fn verify(
        &self,
        context: &str,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), Error> {
        if self.verifies(&message_bytes(context, message), signature) {
            Ok(())
        } else {
            Err(Error::Signature)
        }
    }

    /// Strict Ed25519 verification: small-order keys and non-canonical signatures fail.
    pub(crate) fn verifies(&self, message: &[u8], signature: &Signature) -> bool {
        ed25519_dalek::VerifyingKey::from_bytes(&self.0).is_ok_and(|key| {
            key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature.0))
                .is_ok()
        })
    }

    pub(crate) fn verifies_head(&self, head: &Head, signature: &Signature) -> bool {
        self.verifies(&head_message(head), signature)
    }

    pub(crate) fn verifies_snapshot(
        &self,
        head: &Head,
        state: &Digest,
        signature: &Signature,
    ) -> bool {
        self.verifies(&snapshot_message(head, state), signature)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0, f)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({self})")
    }
}

impl FromStr for PublicKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_hex32(s.as_bytes())
            .map(PublicKey)
            .ok_or(Error::Parse("public key (64 lowercase hex digits)"))
    }
}

serde_via_str!(PublicKey);

fn head_message(head: &Head) -> Vec<u8> {
    let mut message = HEAD.to_vec();
    message.extend_from_slice(&head.seq.to_be_bytes());
    message.extend_from_slice(head.digest.as_bytes());
    message
}

fn snapshot_message(head: &Head, state: &Digest) -> Vec<u8> {
    let mut message = SNAPSHOT.to_vec();
    message.extend_from_slice(&head.seq.to_be_bytes());
    message.extend_from_slice(head.digest.as_bytes());
    message.extend_from_slice(state.as_bytes());
    message
}

fn message_bytes(context: &str, message: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MESSAGE.len() + 8 + context.len() + message.len());
    bytes.extend_from_slice(MESSAGE);
    bytes.extend_from_slice(&(context.len() as u64).to_be_bytes());
    bytes.extend_from_slice(context.as_bytes());
    bytes.extend_from_slice(message);
    bytes
}

/// An Ed25519 signature: 64 bytes, written as 128 lowercase hex digits.
///
/// [`SigningKey::sign`] makes one; [`PublicKey::verify`] checks it. It serializes as its hex
/// string, so it goes into JSON as is.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature([u8; 64]);

impl Signature {
    /// The signature from its 64 bytes (R then S), as another Ed25519 library gives them.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Signature {
        Signature(bytes)
    }

    /// The 64 bytes.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 64] {
        self.0
    }

    /// The 64 bytes, borrowed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// 128 lowercase hex digits.
    pub(crate) fn parse(s: &[u8]) -> Option<Signature> {
        let (r, s) = (s.len() == 128).then(|| s.split_at(64))?;
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&parse_hex32(r)?);
        out[32..].copy_from_slice(&parse_hex32(s)?);
        Some(Signature(out))
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hex(&self.0, f)
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({self})")
    }
}

impl FromStr for Signature {
    type Err = Error;

    /// Parses 128 lowercase hex digits.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Signature::parse(s.as_bytes()).ok_or(Error::Parse("signature (128 lowercase hex digits)"))
    }
}

serde_via_str!(Signature);

/// The distinct keys whose signature records a journal holds, in order of first signature.
/// The set keeps a flood of distinct keys linear.
#[derive(Clone, Debug, Default)]
pub(crate) struct Signers {
    keys: Vec<PublicKey>,
    seen: BTreeSet<PublicKey>,
}

impl Signers {
    pub(crate) fn add(&mut self, key: PublicKey) {
        if self.seen.insert(key) {
            self.keys.push(key);
        }
    }

    pub(crate) fn into_keys(self) -> Vec<PublicKey> {
        self.keys
    }

    pub(crate) fn keys(&self) -> &[PublicKey] {
        &self.keys
    }
}

/// The keys a reader trusts; empty means "check every signature against the key it names,
/// but trust none in particular".
#[derive(Clone, Debug, Default)]
pub(crate) struct Trust(pub Vec<PublicKey>);

impl Trust {
    pub(crate) fn required(&self) -> bool {
        !self.0.is_empty()
    }

    pub(crate) fn trusts(&self, key: &PublicKey) -> bool {
        !self.required() || self.0.contains(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_means_one_thing() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let public = key.public_key();
        let head = Head {
            seq: 3,
            digest: Digest::of(b"x"),
        };
        let state = Digest::of(b"state");
        let on_head = key.sign_head(&head);
        let on_snapshot = key.sign_snapshot(&head, &state);
        assert!(public.verifies_head(&head, &on_head));
        assert!(public.verifies_snapshot(&head, &state, &on_snapshot));
        assert!(
            !public.verifies_snapshot(&head, &state, &on_head),
            "a head signature is no snapshot signature"
        );
        assert!(!public.verifies_head(&head, &on_snapshot));
        assert!(
            !public.verifies_head(&Head { seq: 4, ..head }, &on_head),
            "bound to the sequence"
        );
        let weak = PublicKey::from_bytes([0; 32]);
        assert!(
            !weak.verifies_head(&head, &Signature([0; 64])),
            "small-order keys never verify"
        );
    }

    #[test]
    fn sign_never_signs_a_head_or_snapshot() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let head = Head {
            seq: 3,
            digest: Digest::of(b"x"),
        };
        let state = Digest::of(b"state");
        let as_head = head_message(&head);
        let as_snapshot = snapshot_message(&head, &state);
        for (context, message) in [
            ("", &as_head[..]),
            ("", &as_snapshot[..]),
            ("factlog/v1/head\n", &as_head[16..]),
        ] {
            let signature = key.sign(context, message);
            assert!(!key.public_key().verifies_head(&head, &signature));
            assert!(
                !key.public_key()
                    .verifies_snapshot(&head, &state, &signature)
            );
        }
    }
}
