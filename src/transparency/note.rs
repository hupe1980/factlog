//! C2SP signed notes with Ed25519 signatures and timestamped cosignatures.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use sha2::{Digest as _, Sha256};

use super::{Error, Result};
use crate::{Digest, PublicKey, Signature, SigningKey};

/// Maximum signed checkpoint length in bytes, including witness lines.
pub const MAX_NOTE_BYTES: usize = 128 * 1024;

const LOG: u8 = 0x01;
const WITNESS: u8 = 0x04;

fn key_id(name: &str, kind: u8, key: PublicKey) -> [u8; 4] {
    let digest = Sha256::new()
        .chain_update(name.as_bytes())
        .chain_update([b'\n', kind])
        .chain_update(key.as_bytes())
        .finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

fn check_name(name: &str) -> Result<()> {
    if name.len() > 255
        || name.is_empty()
        || name
            .chars()
            .any(|c| c < ' ' || c == '+' || c.is_whitespace())
    {
        return Err(Error::Invalid("invalid checkpoint key name"));
    }
    Ok(())
}

fn check_signature(key: PublicKey, message: &str, bytes: &[u8]) -> Result<()> {
    if bytes
        .try_into()
        .is_ok_and(|sig| key.verifies(message.as_bytes(), &Signature::from_bytes(sig)))
    {
        Ok(())
    } else {
        Err(Error::Invalid("invalid checkpoint signature"))
    }
}

/// A signed or verified C2SP checkpoint. Only configured signatures are authenticated.
///
/// Use a dedicated signing key and a stable, unique origin for each journal.
/// Keep an earlier trusted checkpoint to check consistency across observations.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    note: String,
    origin_len: usize,
    size: u64,
    root: Digest,
}

impl Checkpoint {
    pub(super) fn sign(origin: &str, size: u64, root: Digest, key: &SigningKey) -> Result<Self> {
        check_name(origin)?;
        let text = format!("{origin}\n{size}\n{}\n", BASE64.encode(root.as_bytes()));
        let mut bytes = key_id(origin, LOG, key.public_key()).to_vec();
        bytes.extend_from_slice(key.signed(text.as_bytes()).as_bytes());
        let note = format!("{text}\n— {origin} {}\n", BASE64.encode(bytes));
        if note.len() > MAX_NOTE_BYTES {
            return Err(Error::Invalid("checkpoint too large"));
        }
        Ok(Self {
            note,
            origin_len: origin.len(),
            size,
            root,
        })
    }

    /// Check the note under a pinned origin and log key. Ignore unknown signatures.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized notes and missing or invalid log signatures.
    pub fn verify(note: &str, origin: &str, key: PublicKey) -> Result<Self> {
        Self::authenticate(note, origin, key, &[], 0)
    }

    /// Also require a quorum of distinct pinned Ed25519 witnesses.
    ///
    /// Witnesses sign the entire checkpoint text with a timestamp. This checks
    /// authenticity only. It imposes no local clock or freshness policy.
    ///
    /// # Errors
    ///
    /// In addition to [`Self::verify`], rejects duplicate witness names or keys,
    /// reuse of the log key, invalid known signatures and an unmet or zero quorum.
    pub fn verify_witnessed(
        note: &str,
        origin: &str,
        key: PublicKey,
        witnesses: &[(&str, PublicKey)],
        quorum: usize,
    ) -> Result<Self> {
        if quorum == 0 || quorum > witnesses.len() {
            return Err(Error::Invalid("invalid witness quorum"));
        }
        Self::authenticate(note, origin, key, witnesses, quorum)
    }

    fn authenticate(
        note: &str,
        origin: &str,
        key: PublicKey,
        witnesses: &[(&str, PublicKey)],
        quorum: usize,
    ) -> Result<Self> {
        if note.len() > MAX_NOTE_BYTES
            || !note.ends_with('\n')
            || note.bytes().any(|c| c < b' ' && c != b'\n')
        {
            return Err(Error::Invalid("invalid checkpoint framing"));
        }
        check_name(origin)?;
        let (body, signatures) = note
            .split_once("\n\n")
            .ok_or(Error::Invalid("missing checkpoint signatures"))?;
        let text = &note[..=body.len()];
        let (size, root) = parse_body(body, origin)?;
        let log = (origin, key_id(origin, LOG, key));
        let mut trusted = BTreeMap::new();
        let mut keys = BTreeSet::new();
        for &(name, public) in witnesses {
            check_name(name)?;
            let id = key_id(name, WITNESS, public);
            if public == key
                || !keys.insert(public)
                || trusted.insert(name, (id, public)).is_some()
                || (name, id) == log
            {
                return Err(Error::Invalid("duplicate checkpoint signer"));
            }
        }
        let mut seen = BTreeSet::new();
        let mut count = 0;
        for line in signatures.lines() {
            let (name, encoded) = line
                .strip_prefix("— ")
                .and_then(|s| s.split_once(' '))
                .ok_or(Error::Invalid("invalid checkpoint signature line"))?;
            check_name(name)?;
            let bytes = BASE64
                .decode(encoded)
                .map_err(|_| Error::Invalid("invalid signature encoding"))?;
            let (id, signature) = bytes
                .split_first_chunk::<4>()
                .ok_or(Error::Invalid("missing key ID"))?;
            if !seen.insert((name, *id)) {
                return Err(Error::Invalid("duplicate checkpoint signature"));
            }
            if (name, *id) == log {
                check_signature(key, text, signature)?;
            } else if let Some(&(expected, public)) = trusted.get(name)
                && expected == *id
            {
                let (timestamp, sig) = signature
                    .split_first_chunk::<8>()
                    .ok_or(Error::Invalid("missing witness timestamp"))?;
                let seconds = u64::from_be_bytes(*timestamp);
                check_signature(
                    public,
                    &format!("cosignature/v1\ntime {seconds}\n{text}"),
                    sig,
                )?;
                count += 1;
            }
        }
        if !seen.contains(&log) {
            return Err(Error::Invalid("missing trusted log signature"));
        }
        if count < quorum {
            return Err(Error::Invalid("witness quorum unmet"));
        }
        Ok(Self {
            note: note.to_owned(),
            origin_len: origin.len(),
            size,
            root,
        })
    }

    /// The signed log identity.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.note[..self.origin_len]
    }

    /// The number of leaves covered.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The signed Merkle tree hash.
    #[must_use]
    pub fn root(&self) -> Digest {
        self.root
    }

    /// Exact signed note, including the final newline and any unknown signatures.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.note
    }
}

fn parse_body(body: &str, origin: &str) -> Result<(u64, Digest)> {
    let mut lines = body.split('\n');
    if lines.next() != Some(origin) {
        return Err(Error::Invalid("unexpected checkpoint origin"));
    }
    let decimal = lines
        .next()
        .ok_or(Error::Invalid("missing checkpoint size"))?;
    let size = decimal
        .parse::<u64>()
        .map_err(|_| Error::Invalid("invalid checkpoint size"))?;
    if decimal != size.to_string() {
        return Err(Error::Invalid("noncanonical checkpoint size"));
    }
    let root = BASE64
        .decode(lines.next().unwrap_or_default())
        .ok()
        .and_then(|b| b.try_into().ok())
        .map(Digest::from_bytes)
        .ok_or(Error::Invalid("invalid checkpoint root"))?;
    if size == 0 && root != Digest::of(b"") {
        return Err(Error::Invalid("invalid empty tree root"));
    }
    Ok((size, root))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent Python cryptography Ed25519 vectors, repeated-byte seeds
    // 1, 2 and 3, Unix timestamp 1700000000, empty SHA-256 tree.
    const ORIGIN: &str = "journal.example";
    const NOTE: &str = "journal.example\n0\n47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n\n— journal.example hOIkj2ru9pMteoToWVYSLWEi4//vh/68DygPngLkO+gSqVfTIpWCaPhyBu5RQaq0QzClz8sF3Sc0GLkZa7wXsKXNgAk=\n";
    const FIRST: &str = "— first.example ZKOhIgAAAABlU/EAKb43siZkRN3cJBGKdwF6MiAlGLimRB40b3sXf3kzVTI5+yP7UssAko69gtdKKtawEhfTVzrgjz78h3O24eBACg==\n";
    const SECOND: &str = "— second.example xmEOTAAAAABlU/EAvGnL+EZit3nJkjvW8R3rVxxDy8WWE4m+5IS6WVWCSe8At0NWey9AfYcOqzlfw3lwCQ8KrrfFSRzVy/gX7oCjCw==\n";
    fn public(seed: u8) -> PublicKey {
        SigningKey::from_bytes(&[seed; 32]).public_key()
    }

    #[test]
    fn c2sp_vectors() {
        let checkpoint = Checkpoint::sign(
            ORIGIN,
            0,
            Digest::of(b""),
            &SigningKey::from_bytes(&[1; 32]),
        )
        .unwrap();
        assert_eq!(checkpoint.as_str(), NOTE);
        let witnesses = [("first.example", public(2)), ("second.example", public(3))];
        let note = format!("{NOTE}{FIRST}{SECOND}");
        let verify = |n: &str, q| Checkpoint::verify_witnessed(n, ORIGIN, public(1), &witnesses, q);
        assert_eq!(verify(&note, 2).unwrap().as_str(), note);
        assert!(verify(&format!("{NOTE}{FIRST}"), 2).is_err());
        assert!(verify(&format!("{NOTE}{FIRST}{FIRST}"), 2).is_err());
        assert!(verify(&note.replace("lU/E", "lU/F"), 1).is_err());
        assert!(verify(&note, 0).is_err());
        assert!(Checkpoint::verify(&note, ORIGIN, public(1)).is_ok());
        for extra in [
            ("other", public(2)),
            ("first.example", public(4)),
            ("other", public(1)),
        ] {
            assert!(
                Checkpoint::verify_witnessed(&note, ORIGIN, public(1), &[witnesses[0], extra], 1)
                    .is_err()
            );
        }
    }

    #[test]
    fn reject_invalid_notes() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let name = "a".repeat(255);
        assert!(Checkpoint::sign(&name, 0, Digest::of(b""), &key).is_ok());
        assert!(Checkpoint::sign(&"é".repeat(128), 0, Digest::of(b""), &key).is_err());
        assert!(
            Checkpoint::verify_witnessed(
                NOTE,
                ORIGIN,
                public(1),
                &[(&"a".repeat(256), public(2))],
                1
            )
            .is_err()
        );
        assert!(Checkpoint::verify(NOTE, ORIGIN, public(2)).is_err());
        assert!(Checkpoint::verify(NOTE, "other", public(1)).is_err());
        for note in [
            NOTE.trim_end().to_owned(),
            NOTE.replace("\n0\n", "\n1\n"),
            NOTE.replace("\n0\n", "\n00\n"),
            NOTE.replace("Ak=", "Al="),
            NOTE.replace('\n', "\r\n"),
            NOTE.replace("\n\n", "\nextension\n\n"),
            format!("{NOTE}— other AAAA\n"),
            "x".repeat(MAX_NOTE_BYTES + 1),
        ] {
            assert!(Checkpoint::verify(&note, ORIGIN, public(1)).is_err());
        }
    }
}
