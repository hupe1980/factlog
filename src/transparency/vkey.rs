//! C2SP verifier keys ([vkeys](https://c2sp.org/signed-note#verifier-keys)) and the
//! checkpoint signers behind them: an Ed25519 log key and an ML-DSA-44 key, both derived from
//! one [`SigningKey`].

use std::{fmt, str::FromStr};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ml_dsa::{Keypair as _, MlDsa44, Signer as _};
use sha2::{Digest as _, Sha256};

use super::{Error, Result};
use crate::{Digest, PublicKey, Signature, SigningKey};

/// Signature type of an Ed25519 log signature over the note text.
pub(super) const ED25519_LOG: u8 = 0x01;
/// Signature type of an Ed25519 timestamped checkpoint cosignature.
pub(super) const ED25519_COSIGNER: u8 = 0x04;
/// Signature type of an ML-DSA-44 checkpoint cosignature (c2sp.org/tlog-cosignature).
pub(super) const ML_DSA_44: u8 = 0x06;

const ML_DSA_KEY_BYTES: usize = 1312;
pub(super) const ML_DSA_SIGNATURE_BYTES: usize = 2420;
const SEED_LABEL: &[u8] = b"factlog/v1/ml-dsa-44\n";

/// The signature algorithm of a [`Vkey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    /// Ed25519: a log signature (type 0x01) or a witness cosignature (type 0x04).
    Ed25519,
    /// ML-DSA-44 (FIPS 204), secure against quantum computers: type 0x06.
    MlDsa44,
}

#[derive(Clone)]
enum Key {
    Ed25519(PublicKey),
    MlDsa44(Box<(ml_dsa::VerifyingKey<MlDsa44>, [u8; ML_DSA_KEY_BYTES])>),
}

/// A C2SP verifier key: a signer's name, key ID, signature type and public key, written
/// `<name>+<key ID hex>+<base64(type ‖ key)>`.
///
/// Pin the vkeys of a log with [`Checkpoint::verify`](super::Checkpoint::verify). Get a
/// log's from [`log_vkeys`] or [`Publisher::vkeys`](super::Publisher::vkeys), and
/// witnesses' from their operators. Types 0x01 (Ed25519 log), 0x04 (Ed25519 cosigner) and
/// 0x06 (ML-DSA-44 cosigner or log) are understood; any other is refused.
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use factlog::{SigningKey, transparency::{Algorithm, Vkey, log_vkeys}};
///
/// let [post_quantum, classical] = log_vkeys("log.example", &SigningKey::from_bytes(&[7; 32]))?;
/// assert_eq!(post_quantum.algorithm(), Algorithm::MlDsa44);
/// let text = classical.to_string(); // "log.example+<id>+<base64>"
/// assert_eq!(text.parse::<Vkey>()?, classical);
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct Vkey {
    name: String,
    kind: u8,
    id: [u8; 4],
    key: Key,
}

impl Vkey {
    fn new(name: &str, kind: u8, key: Key) -> Result<Self> {
        check_name(name)?;
        let id = key_id(name, kind, key_bytes(&key));
        Ok(Self {
            name: name.to_owned(),
            kind,
            id,
            key,
        })
    }

    pub(super) fn ed25519_log(origin: &str, key: PublicKey) -> Result<Self> {
        Self::new(origin, ED25519_LOG, Key::Ed25519(key))
    }

    #[cfg(test)]
    pub(super) fn ed25519_cosigner(name: &str, key: PublicKey) -> Result<Self> {
        Self::new(name, ED25519_COSIGNER, Key::Ed25519(key))
    }

    /// The signer's name: a log's origin, or a witness's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The signature algorithm.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        match self.key {
            Key::Ed25519(_) => Algorithm::Ed25519,
            Key::MlDsa44(_) => Algorithm::MlDsa44,
        }
    }

    pub(super) fn kind(&self) -> u8 {
        self.kind
    }

    pub(super) fn id(&self) -> [u8; 4] {
        self.id
    }

    pub(super) fn key_bytes(&self) -> &[u8] {
        key_bytes(&self.key)
    }

    /// Check one signature line's payload (after the key ID) over the note text.
    pub(super) fn verifies(
        &self,
        text: &str,
        origin: &str,
        size: u64,
        root: Digest,
        sig: &[u8],
    ) -> bool {
        match (&self.key, self.kind) {
            (Key::Ed25519(key), ED25519_LOG) => ed25519(*key, text.as_bytes(), sig),
            (Key::Ed25519(key), _) => sig.split_first_chunk::<8>().is_some_and(|(time, sig)| {
                let seconds = u64::from_be_bytes(*time);
                let message = format!("cosignature/v1\ntime {seconds}\n{text}");
                ed25519(*key, message.as_bytes(), sig)
            }),
            (Key::MlDsa44(key), _) => {
                let Some((time, sig)) = sig.split_first_chunk::<8>() else {
                    return false;
                };
                let message =
                    cosigned_subtree(&self.name, u64::from_be_bytes(*time), origin, size, root);
                sig.len() == ML_DSA_SIGNATURE_BYTES
                    && ml_dsa::Signature::<MlDsa44>::try_from(sig)
                        .is_ok_and(|sig| key.0.verify_with_context(&message, &[], &sig))
            }
        }
    }
}

fn ed25519(key: PublicKey, message: &[u8], sig: &[u8]) -> bool {
    sig.try_into()
        .is_ok_and(|sig| key.verifies(message, &Signature::from_bytes(sig)))
}

fn key_bytes(key: &Key) -> &[u8] {
    match key {
        Key::Ed25519(key) => key.as_bytes(),
        Key::MlDsa44(key) => &key.1,
    }
}

impl PartialEq for Vkey {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.kind == other.kind && self.key_bytes() == other.key_bytes()
    }
}
impl Eq for Vkey {}

impl fmt::Display for Vkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut material = Vec::with_capacity(1 + self.key_bytes().len());
        material.push(self.kind);
        material.extend_from_slice(self.key_bytes());
        write!(
            f,
            "{}+{:08x}+{}",
            self.name,
            u32::from_be_bytes(self.id),
            BASE64.encode(material)
        )
    }
}

impl fmt::Debug for Vkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Vkey({}, {:?}, {:08x})",
            self.name,
            self.algorithm(),
            u32::from_be_bytes(self.id)
        )
    }
}

impl FromStr for Vkey {
    type Err = Error;

    /// Parses a vkey, checking its key ID, type and key size.
    fn from_str(s: &str) -> Result<Self> {
        let invalid = || Error::Argument("invalid vkey");
        // Bounded before decoding: the longest vkey is an ML-DSA-44 one.
        if s.len() > 255 + 10 + 4 * (ML_DSA_KEY_BYTES + 1).div_ceil(3) {
            return Err(invalid());
        }
        // Name and key ID contain no `+`; the base64 key material may.
        let mut parts = s.splitn(3, '+');
        let (Some(name), Some(id), Some(material)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid());
        };
        if id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let id = u32::from_str_radix(id, 16)
            .map_err(|_| invalid())?
            .to_be_bytes();
        let material = BASE64.decode(material).map_err(|_| invalid())?;
        let (&kind, key) = material.split_first().ok_or_else(invalid)?;
        let key = match (kind, key.len()) {
            (ED25519_LOG | ED25519_COSIGNER, 32) => Key::Ed25519(PublicKey::from_bytes(
                key.try_into().map_err(|_| invalid())?,
            )),
            (ML_DSA_44, ML_DSA_KEY_BYTES) => ml_dsa_key(key.try_into().map_err(|_| invalid())?),
            _ => return Err(Error::Argument("unsupported vkey type or key size")),
        };
        let vkey = Self::new(name, kind, key)?;
        if vkey.id != id {
            return Err(Error::Argument("vkey ID does not match its key"));
        }
        Ok(vkey)
    }
}

fn ml_dsa_key(bytes: &[u8; ML_DSA_KEY_BYTES]) -> Key {
    let key = ml_dsa::VerifyingKey::<MlDsa44>::decode(&(*bytes).into());
    Key::MlDsa44(Box::new((key, *bytes)))
}

/// The two vkeys of a log signed with `key` under `origin`: ML-DSA-44 first, then Ed25519.
/// The first is also the vkey of a [`Witness`](super::Witness) with that name and key.
///
/// Pin the ML-DSA-44 vkey. Pin the Ed25519 one only where a verifier cannot check
/// ML-DSA-44, and remove it there as soon as it can: a verifier that still trusts Ed25519
/// accepts whatever can forge Ed25519.
///
/// # Errors
/// Rejects an origin that is empty, over 255 bytes, or contains spaces, `+` or controls.
pub fn log_vkeys(origin: &str, key: &SigningKey) -> Result<[Vkey; 2]> {
    let signer = Signer::new(origin, key.clone())?;
    Ok(signer.vkeys())
}

/// The keys one secret gives a named signer: a log's publisher, or a witness (ML-DSA-44 only).
pub(super) struct Signer {
    name: String,
    ed25519: SigningKey,
    ml_dsa: Box<ml_dsa::SigningKey<MlDsa44>>,
    vkeys: [Vkey; 2],
}

impl Signer {
    pub(super) fn new(name: &str, ed25519: SigningKey) -> Result<Self> {
        check_name(name)?;
        // A quantum adversary that recovers the Ed25519 scalar from the public key learns
        // SHA-512 of the secret's output, not the secret, so it cannot derive this seed.
        let mut seed: [u8; 32] = Sha256::new()
            .chain_update(SEED_LABEL)
            .chain_update(ed25519.secret())
            .finalize()
            .into();
        let ml_dsa = Box::new(ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed.into()));
        seed.fill(0);
        let encoded: [u8; ML_DSA_KEY_BYTES] = ml_dsa.verifying_key().encode().into();
        let vkeys = [
            Vkey::new(name, ML_DSA_44, ml_dsa_key(&encoded))?,
            Vkey::ed25519_log(name, ed25519.public_key())?,
        ];
        Ok(Self {
            name: name.to_owned(),
            ed25519,
            ml_dsa,
            vkeys,
        })
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn vkeys(&self) -> [Vkey; 2] {
        self.vkeys.clone()
    }

    /// The two signature lines for a note text, Ed25519 then ML-DSA-44.
    pub(super) fn sign(&self, text: &str, size: u64, root: Digest, time: u64) -> Result<String> {
        let mut ed = self.vkeys[1].id.to_vec();
        ed.extend_from_slice(self.ed25519.signed(text.as_bytes()).as_bytes());
        let cosignature = self.cosign(&self.name, size, root, time)?;
        Ok(format!(
            "— {} {}\n{cosignature}",
            self.name,
            BASE64.encode(ed)
        ))
    }

    /// One ML-DSA-44 checkpoint cosignature line by this key and name over a checkpoint of
    /// `origin`: the log's own under its origin, or a witness's under the witness's name.
    pub(super) fn cosign(
        &self,
        origin: &str,
        size: u64,
        root: Digest,
        time: u64,
    ) -> Result<String> {
        let message = cosigned_subtree(&self.name, time, origin, size, root);
        let signature = self
            .ml_dsa
            .try_sign(&message)
            .map_err(|_| Error::Invalid("ML-DSA-44 signing failed"))?;
        let mut line = self.vkeys[0].id.to_vec();
        line.extend_from_slice(&time.to_be_bytes());
        line.extend_from_slice(&signature.encode());
        Ok(format!("— {} {}\n", self.name, BASE64.encode(line)))
    }
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signer({}, {:?})", self.name, self.vkeys[0])
    }
}

/// `CosignedSubtree` of c2sp.org/tlog-cosignature for a checkpoint (start 0, end size).
pub(super) fn cosigned_subtree(
    name: &str,
    time: u64,
    origin: &str,
    size: u64,
    root: Digest,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(12 + 2 + name.len() + origin.len() + 8 * 3 + 32);
    m.extend_from_slice(b"subtree/v1\n\0");
    // Names are checked to be at most 255 bytes, so the length fits in one byte.
    m.push(u8::try_from(name.len()).unwrap_or(u8::MAX));
    m.extend_from_slice(name.as_bytes());
    m.extend_from_slice(&time.to_be_bytes());
    m.push(u8::try_from(origin.len()).unwrap_or(u8::MAX));
    m.extend_from_slice(origin.as_bytes());
    m.extend_from_slice(&0u64.to_be_bytes());
    m.extend_from_slice(&size.to_be_bytes());
    m.extend_from_slice(root.as_bytes());
    m
}

pub(super) fn key_id(name: &str, kind: u8, key: &[u8]) -> [u8; 4] {
    let digest = Sha256::new()
        .chain_update(name.as_bytes())
        .chain_update([b'\n', kind])
        .chain_update(key)
        .finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

pub(super) fn check_name(name: &str) -> Result<()> {
    if name.len() > 255
        || name.is_empty()
        || name
            .chars()
            .any(|c| c < ' ' || c == '+' || c.is_whitespace())
    {
        return Err(Error::Argument("invalid checkpoint key name"));
    }
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// An ML-DSA-44 cosigner for tests: the key of `seed` under `name`.
    pub(crate) fn ml_dsa_cosign(
        seed: [u8; 32],
        name: &str,
        time: u64,
        origin: &str,
        size: u64,
        root: Digest,
    ) -> (Vkey, String) {
        let key = ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed.into());
        let vkey = Vkey::new(
            name,
            ML_DSA_44,
            ml_dsa_key(&key.verifying_key().encode().into()),
        )
        .unwrap();
        let mut sig = vkey.id.to_vec();
        sig.extend_from_slice(&time.to_be_bytes());
        sig.extend_from_slice(
            &key.try_sign(&cosigned_subtree(name, time, origin, size, root))
                .unwrap()
                .encode(),
        );
        (vkey, format!("— {name} {}\n", BASE64.encode(sig)))
    }

    #[test]
    fn vkeys_round_trip_and_reject_damage() {
        let [pq, ed] = log_vkeys("log.example", &SigningKey::from_bytes(&[7; 32])).unwrap();
        assert_ne!(pq.id, ed.id);
        for vkey in [&pq, &ed] {
            let text = vkey.to_string();
            assert_eq!(&text.parse::<Vkey>().unwrap(), vkey);
            assert_eq!(
                text.to_uppercase().split('+').nth(1),
                Some(&*format!("{:08X}", u32::from_be_bytes(vkey.id)))
            );
            let (name, rest) = text.split_once('+').unwrap();
            let (id, material) = rest.split_once('+').unwrap();
            let flipped = if id.starts_with('0') { "1" } else { "0" };
            for bad in [
                format!("other+{rest}"),
                format!("{name}+{flipped}{}+{material}", &id[1..]),
                format!("{name}+{id}+{}", &material[4..]),
                format!("{name}+{id}+{material}="),
                format!("{name}+{}+{material}", &id[1..]),
                format!("{name}+{id}+{material}+x"),
                format!("{name} x+{rest}"),
                format!("+{rest}"),
            ] {
                assert!(bad.parse::<Vkey>().is_err(), "{bad}");
            }
        }
        // An unknown type with a valid ID is refused, not ignored.
        let id = key_id("n", 0x02, &[1; 32]);
        let text = format!(
            "n+{:08x}+{}",
            u32::from_be_bytes(id),
            BASE64.encode([[2].as_slice(), &[1; 32]].concat())
        );
        assert!(text.parse::<Vkey>().is_err());
        assert!("x".repeat(4000).parse::<Vkey>().is_err());
    }

    #[test]
    fn derived_key_is_stable_and_private() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let signer = Signer::new("log.example", key.clone()).unwrap();
        assert_eq!(signer.vkeys(), log_vkeys("log.example", &key).unwrap());
        let debug = format!("{signer:?}");
        assert!(!debug.contains(&key.to_hex()), "{debug}");
        let other = log_vkeys("log.example", &SigningKey::from_bytes(&[8; 32])).unwrap();
        assert_ne!(other[0], signer.vkeys()[0]);
    }
}
