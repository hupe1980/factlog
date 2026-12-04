//! Ed25519 keys and what they sign.

use std::{collections::BTreeSet, fmt, str::FromStr};

use ed25519_dalek::{Signature, Signer as _};

use crate::{
    Digest, Error, Head,
    digest::{fmt_hex, parse_hex32, serde_via_str},
};

/// The kind of a signature record.
pub(crate) const SIGNED: &str = "factlog.signed";

const HEAD: &[u8] = b"factlog/v1/head\n";
const SNAPSHOT: &[u8] = b"factlog/v1/snapshot\n";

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

    pub(crate) fn sign_head(&self, head: &Head) -> [u8; 64] {
        self.0.sign(&head_message(head)).to_bytes()
    }

    pub(crate) fn sign_snapshot(&self, head: &Head, state: &Digest) -> [u8; 64] {
        self.0.sign(&snapshot_message(head, state)).to_bytes()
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

    pub(crate) fn from_bytes(bytes: [u8; 32]) -> PublicKey {
        PublicKey(bytes)
    }

    /// Strict Ed25519 verification: small-order keys and non-canonical signatures fail.
    fn verifies(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        ed25519_dalek::VerifyingKey::from_bytes(&self.0).is_ok_and(|key| {
            key.verify_strict(message, &Signature::from_bytes(signature))
                .is_ok()
        })
    }

    pub(crate) fn verifies_head(&self, head: &Head, signature: &[u8; 64]) -> bool {
        self.verifies(&head_message(head), signature)
    }

    pub(crate) fn verifies_snapshot(
        &self,
        head: &Head,
        state: &Digest,
        signature: &[u8; 64],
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

/// 128 lowercase hex digits.
pub(crate) fn parse_signature(s: &[u8]) -> Option<[u8; 64]> {
    if s.len() != 128 {
        return None;
    }
    let (a, b) = (parse_hex32(&s[..64])?, parse_hex32(&s[64..])?);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&a);
    out[32..].copy_from_slice(&b);
    Some(out)
}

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
            !weak.verifies_head(&head, &[0; 64]),
            "small-order keys never verify"
        );
    }
}
