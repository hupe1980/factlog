//! C2SP signed checkpoints: an Ed25519 log signature and an ML-DSA-44 checkpoint
//! cosignature by the log, plus witness cosignatures of either algorithm.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

use super::vkey::{ED25519_COSIGNER, ED25519_LOG, ML_DSA_44, Signer, check_name};
use super::{Error, Result, Vkey, publisher::now};
use crate::Digest;

/// Maximum signed checkpoint length in bytes, including witness lines.
pub const MAX_NOTE_BYTES: usize = 128 * 1024;

/// How far ahead of our clock a witness's may be, in seconds.
const CLOCK_SKEW: u64 = 300;

/// A signed or verified C2SP checkpoint. Only pinned signatures are authenticated.
///
/// Use a dedicated signing key and a stable, unique origin for each journal.
/// Keep an earlier trusted checkpoint to check consistency across observations.
#[derive(Clone, Debug)]
pub struct Checkpoint {
    note: String,
    origin_len: usize,
    size: u64,
    root: Digest,
    witnessed_at: Option<u64>,
}

impl Checkpoint {
    pub(super) fn sign(signer: &Signer, size: u64, root: Digest, time: u64) -> Result<Self> {
        let origin = signer.name();
        let text = format!("{origin}\n{size}\n{}\n", BASE64.encode(root.as_bytes()));
        let note = format!("{text}\n{}", signer.sign(&text, size, root, time)?);
        if note.len() > MAX_NOTE_BYTES {
            return Err(Error::Invalid("checkpoint too large"));
        }
        Ok(Self {
            note,
            origin_len: origin.len(),
            size,
            root,
            witnessed_at: None,
        })
    }

    /// Check the note against the log's pinned vkeys: every one must have a valid
    /// signature line. Pin the ML-DSA-44 vkey alone; add the Ed25519 one only where a
    /// verifier cannot check ML-DSA-44. Unknown signature lines are ignored.
    ///
    /// # Errors
    ///
    /// Rejects malformed or oversized notes, no pinned key, keys of another origin or of
    /// a witness type, and missing or invalid signatures by a pinned key.
    pub fn verify(note: &str, log: &[Vkey]) -> Result<Self> {
        Self::authenticate(note, log_origin(log)?, log, &[], 0)
    }

    /// Also require cosignatures by `quorum` distinct pinned witnesses (Ed25519 type
    /// 0x04 or ML-DSA-44 type 0x06 vkeys).
    ///
    /// Witnesses sign the checkpoint with a timestamp. This checks authenticity only:
    /// [`Self::check_age`] refuses an old one.
    ///
    /// # Errors
    ///
    /// In addition to [`Self::verify`], rejects a witness pinned twice, a witness key that
    /// is also a log key or has two names, invalid signatures by pinned witnesses and an unmet
    /// or zero quorum. When a witness signed twice, its latest time counts.
    pub fn verify_witnessed(
        note: &str,
        log: &[Vkey],
        witnesses: &[Vkey],
        quorum: usize,
    ) -> Result<Self> {
        let names = witnesses.iter().map(Vkey::name).collect::<BTreeSet<_>>();
        if quorum == 0 || quorum > names.len() {
            return Err(Error::Argument(
                "the quorum must be 1 to the number of pinned witnesses",
            ));
        }
        Self::authenticate(note, log_origin(log)?, log, witnesses, quorum)
    }

    /// Every key in `log` must have signed; it is empty only for a witness's own state.
    pub(super) fn authenticate(
        note: &str,
        origin: &str,
        log: &[Vkey],
        witnesses: &[Vkey],
        quorum: usize,
    ) -> Result<Self> {
        if note.len() > MAX_NOTE_BYTES
            || !note.ends_with('\n')
            || note.bytes().any(|c| c < b' ' && c != b'\n')
        {
            return Err(Error::Invalid("invalid checkpoint framing"));
        }
        check_name(origin)?;
        if log
            .iter()
            .any(|k| k.name() != origin || !matches!(k.kind(), ED25519_LOG | ML_DSA_44))
            || witnesses
                .iter()
                // The log signs under its origin: a witness of that name is the log itself.
                .any(|k| k.name() == origin || !matches!(k.kind(), ED25519_COSIGNER | ML_DSA_44))
        {
            return Err(Error::Argument("pinned key of the wrong origin or role"));
        }
        let mut pinned = BTreeSet::new();
        let log_keys = log.iter().map(Vkey::key_bytes).collect::<BTreeSet<_>>();
        for key in log.iter().chain(witnesses) {
            if !pinned.insert((key.name(), key.id())) {
                return Err(Error::Argument("a key is pinned twice"));
            }
        }
        // One signature relabelled must not count for two witnesses.
        let mut holders = BTreeMap::new();
        for w in witnesses {
            if holders.insert(w.key_bytes(), w.name()).is_some() {
                return Err(Error::Argument("two witnesses share a key"));
            }
        }
        if witnesses.iter().any(|w| log_keys.contains(w.key_bytes())) {
            return Err(Error::Argument("witness key is also a log key"));
        }
        let (body, signatures) = note
            .split_once("\n\n")
            .ok_or(Error::Invalid("missing checkpoint signatures"))?;
        let text = &note[..=body.len()];
        let (size, root) = parse_body(body, origin)?;
        let mut signed = BTreeSet::new();
        let mut cosigned = BTreeMap::new(); // the latest time per witness name
        for line in signatures.lines() {
            let (name, encoded) = line
                .strip_prefix("— ")
                .and_then(|s| s.split_once(' '))
                .ok_or(Error::Invalid("invalid checkpoint signature line"))?;
            check_name(name).map_err(|_| Error::Invalid("invalid signer name"))?;
            let bytes = BASE64
                .decode(encoded)
                .map_err(|_| Error::Invalid("invalid signature encoding"))?;
            let (id, signature) = bytes
                .split_first_chunk::<4>()
                .ok_or(Error::Invalid("missing key ID"))?;
            let is_log = log.iter().find(|k| (k.name(), k.id()) == (name, *id));
            let is_witness = witnesses.iter().find(|k| (k.name(), k.id()) == (name, *id));
            let Some(key) = is_log.or(is_witness) else {
                continue;
            };
            if !key.verifies(text, origin, size, root, signature) {
                return Err(Error::Invalid("invalid checkpoint signature"));
            }
            if is_log.is_some() {
                signed.insert(*id);
            } else if let Some((time, _)) = signature.split_first_chunk::<8>() {
                let latest = cosigned.entry(name).or_insert(0);
                *latest = u64::from_be_bytes(*time).max(*latest);
            }
        }
        if log.iter().any(|k| !signed.contains(&k.id())) {
            return Err(Error::Invalid("missing signature by a pinned log key"));
        }
        if cosigned.len() < quorum {
            return Err(Error::Invalid("witness quorum unmet"));
        }
        // At least `quorum` witnesses signed at or after the quorum-th most recent time.
        let mut times = cosigned.into_values().collect::<Vec<_>>();
        times.sort_unstable_by(|a, b| b.cmp(a));
        let witnessed_at = quorum.checked_sub(1).and_then(|i| times.get(i).copied());
        Ok(Self {
            note: note.to_owned(),
            origin_len: origin.len(),
            size,
            root,
            witnessed_at,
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

    /// The Unix time in seconds at or after which at least the required quorum of
    /// witnesses cosigned this checkpoint as the latest one they knew. Compare it with
    /// your clock to refuse a withheld, outdated log. `None` unless this checkpoint comes
    /// from [`Self::verify_witnessed`].
    #[must_use]
    pub fn witnessed_at(&self) -> Option<u64> {
        self.witnessed_at
    }

    /// Check that the quorum cosigned within the last `max_age` by this machine's clock.
    /// A time more than five minutes ahead of it is refused too: it would stay fresh for
    /// as long as whoever signed it liked.
    ///
    /// # Errors
    ///
    /// Rejects an older or a future quorum, and a checkpoint that does not come from
    /// [`Self::verify_witnessed`].
    pub fn check_age(&self, max_age: Duration) -> Result<()> {
        self.check_age_at(max_age, now()?)
    }

    fn check_age_at(&self, max_age: Duration, now: u64) -> Result<()> {
        let at = self
            .witnessed_at
            .ok_or(Error::Argument("no witness quorum was required"))?;
        if at > now.saturating_add(CLOCK_SKEW) {
            return Err(Error::Invalid("the witness quorum is from the future"));
        }
        if now.saturating_sub(at) > max_age.as_secs() {
            return Err(Error::Invalid("the witness quorum is too old"));
        }
        Ok(())
    }

    /// Exact signed note, including the final newline and any unknown signatures.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.note
    }
}

pub(super) fn log_origin(log: &[Vkey]) -> Result<&str> {
    let first = log.first().ok_or(Error::Argument("no pinned log key"))?;
    Ok(first.name())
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
    if lines.next().is_some() {
        return Err(Error::Invalid(
            "checkpoint extension lines are not supported",
        ));
    }
    if size == 0 && root != Digest::of(b"") {
        return Err(Error::Invalid("invalid empty tree root"));
    }
    Ok((size, root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;
    use crate::transparency::{Tree, vkey::tests::ml_dsa_cosign};

    const ORIGIN: &str = "log.example";
    const TIME: u64 = 1_700_000_000;

    fn vector(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("vectors")
            .join(name)
    }

    /// The vectors' checkpoint: the test key over the record leaves of intact.jsonl.
    fn signed() -> (Signer, Checkpoint) {
        let signer = Signer::new(ORIGIN, SigningKey::from_bytes(&[0x42; 32])).unwrap();
        let mut tree = Tree::default();
        tree.append_batch(include_bytes!("../../vectors/intact.jsonl"));
        let checkpoint =
            Checkpoint::sign(&signer, tree.size(), tree.root(tree.size()).unwrap(), TIME).unwrap();
        (signer, checkpoint)
    }

    fn bless_or_compare(name: &str, text: &str) {
        if std::env::var_os("FACTLOG_BLESS").is_some() {
            std::fs::write(vector(name), text).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(vector(name)).unwrap(),
            text,
            "{name}: run `just bless`"
        );
    }

    #[test]
    fn checkpoint_vectors_are_reproduced() {
        let (signer, checkpoint) = signed();
        let vkeys = signer.vkeys().map(|k| format!("{k}\n")).concat();
        bless_or_compare("checkpoint.vkeys", &vkeys);
        bless_or_compare("checkpoint.note", checkpoint.as_str());
    }

    /// A witness's cosignature, for independent implementations to check (scripts/interop).
    #[test]
    fn cosigner_vectors_are_reproduced() {
        let (log, checkpoint) = signed();
        let witness = Signer::new("w3.example", SigningKey::from_bytes(&[0x43; 32])).unwrap();
        let line = witness
            .cosign(ORIGIN, checkpoint.size(), checkpoint.root(), TIME + 1)
            .unwrap();
        let note = format!("{}{line}", checkpoint.as_str());
        let [vkey, _] = witness.vkeys();
        bless_or_compare("cosigner.vkey", &format!("{vkey}\n"));
        bless_or_compare("checkpoint.cosigned", &note);
        let trusted = Checkpoint::verify_witnessed(&note, &log.vkeys(), &[vkey], 1).unwrap();
        assert_eq!(trusted.witnessed_at(), Some(TIME + 1));
    }

    #[test]
    fn the_reported_time_holds_for_the_whole_quorum() {
        let (signer, checkpoint) = signed();
        let (size, root) = (checkpoint.size(), checkpoint.root());
        let mut note = checkpoint.as_str().to_owned();
        let mut witnesses = Vec::new();
        for (seed, name, time) in [(1, "a", 10), (2, "b", 30), (3, "c", 20), (4, "a", 5)] {
            let (vkey, line) = ml_dsa_cosign([seed; 32], name, time, ORIGIN, size, root);
            witnesses.push(vkey);
            note.push_str(&line);
        }
        for (quorum, time) in [(1, 30), (2, 20), (3, 10)] {
            let trusted =
                Checkpoint::verify_witnessed(&note, &signer.vkeys(), &witnesses, quorum).unwrap();
            assert_eq!(trusted.witnessed_at(), Some(time));
        }
        let unwitnessed = Checkpoint::verify(&note, &signer.vkeys()).unwrap();
        assert_eq!(unwitnessed.witnessed_at(), None);
    }

    #[test]
    fn either_pinned_key_accepts_and_every_pinned_key_must_sign() {
        let (signer, checkpoint) = signed();
        let [pq, ed] = signer.vkeys();
        let note = checkpoint.as_str();
        for log in [
            std::slice::from_ref(&pq),
            std::slice::from_ref(&ed),
            &[pq.clone(), ed.clone()],
        ] {
            assert_eq!(Checkpoint::verify(note, log).unwrap().as_str(), note);
        }
        let lines: Vec<&str> = note.lines().collect();
        let (ed_line, pq_line) = (lines[4], lines[5]);
        let without = |line: &str| note.replace(&format!("{line}\n"), "");
        // Strip either line: a verifier pinning that key rejects, the other still accepts.
        assert!(Checkpoint::verify(&without(pq_line), std::slice::from_ref(&pq)).is_err());
        assert!(Checkpoint::verify(&without(pq_line), &[pq.clone(), ed.clone()]).is_err());
        assert!(Checkpoint::verify(&without(pq_line), std::slice::from_ref(&ed)).is_ok());
        assert!(Checkpoint::verify(&without(ed_line), std::slice::from_ref(&ed)).is_err());
        assert!(Checkpoint::verify(&without(ed_line), &[pq.clone(), ed.clone()]).is_err());
        assert!(Checkpoint::verify(&without(ed_line), std::slice::from_ref(&pq)).is_ok());
        // Corrupt the ML-DSA-44 line: flip a byte, change the timestamp, truncate, extend.
        let (prefix, payload) = pq_line.rsplit_once(' ').unwrap();
        let mut bytes = BASE64.decode(payload).unwrap();
        let mut damaged = Vec::new();
        for edit in [12usize, 4, 11, 100, bytes.len() - 1] {
            let mut b = bytes.clone();
            b[edit] ^= 1;
            damaged.push(b);
        }
        damaged.push(bytes[..bytes.len() - 1].to_vec());
        bytes.push(0);
        damaged.push(bytes);
        for b in damaged {
            let bad = note.replace(pq_line, &format!("{prefix} {}", BASE64.encode(&b)));
            assert!(Checkpoint::verify(&bad, std::slice::from_ref(&pq)).is_err());
            // A verifier that pins only Ed25519 ignores the ML-DSA-44 line: it is exactly as
            // strong as Ed25519, which is why the docs say to remove that key.
            assert!(Checkpoint::verify(&bad, std::slice::from_ref(&ed)).is_ok());
        }
    }

    #[test]
    fn roles_names_and_framing() {
        let (signer, checkpoint) = signed();
        let [pq, ed] = signer.vkeys();
        let note = checkpoint.as_str();
        let other = Signer::new("other.example", SigningKey::from_bytes(&[0x42; 32])).unwrap();
        let witness =
            Vkey::ed25519_cosigner("w.example", SigningKey::from_bytes(&[2; 32]).public_key())
                .unwrap();
        // No key, a key of another origin, a witness key as log key.
        assert!(Checkpoint::verify(note, &[]).is_err());
        assert!(Checkpoint::verify(note, &other.vkeys()).is_err());
        assert!(Checkpoint::verify(note, &[pq.clone(), other.vkeys()[1].clone()]).is_err());
        assert!(Checkpoint::verify(note, std::slice::from_ref(&witness)).is_err());
        // A log key pinned as a witness, or a log key twice.
        let as_witness =
            Vkey::ed25519_cosigner(ORIGIN, SigningKey::from_bytes(&[0x42; 32]).public_key())
                .unwrap();
        assert!(
            Checkpoint::verify_witnessed(
                note,
                std::slice::from_ref(&pq),
                &[as_witness, witness.clone()],
                1
            )
            .is_err()
        );
        assert!(
            Checkpoint::verify_witnessed(
                note,
                std::slice::from_ref(&pq),
                std::slice::from_ref(&ed),
                1
            )
            .is_err()
        );
        // The log's own ML-DSA-44 key as a witness.
        assert!(
            Checkpoint::verify_witnessed(
                note,
                std::slice::from_ref(&ed),
                std::slice::from_ref(&pq),
                1
            )
            .is_err()
        );
        assert!(Checkpoint::verify(note, &[pq.clone(), pq.clone()]).is_err());
        for bad in [
            note.trim_end().to_owned(),
            note.replace("\n6\n", "\n7\n"),
            note.replace("\n6\n", "\n06\n"),
            note.replace('\n', "\r\n"),
            note.replace("\n\n", "\nextension\n\n"),
            format!("{note}— other AAAA\n"),
            "x".repeat(MAX_NOTE_BYTES + 1),
        ] {
            assert!(
                Checkpoint::verify(&bad, std::slice::from_ref(&pq)).is_err(),
                "{bad:.80}"
            );
        }
        // Unknown signature lines are ignored, and a repeated valid one says nothing new.
        for extra in ["— other.example AAAAAAAA", note.lines().nth(5).unwrap()] {
            let extra = format!("{note}{extra}\n");
            assert!(Checkpoint::verify(&extra, std::slice::from_ref(&pq)).is_ok());
        }
        // The root of no leaves is known, so a signature over another one proves nothing.
        let hollow = Checkpoint::sign(&signer, 0, checkpoint.root(), TIME).unwrap();
        assert!(Checkpoint::verify(hollow.as_str(), std::slice::from_ref(&pq)).is_err());
    }

    /// One operator with two names must not make a quorum of two.
    #[test]
    fn a_witness_key_counts_under_one_name_only() {
        let (signer, checkpoint) = signed();
        let (size, root) = (checkpoint.size(), checkpoint.root());
        let (a, line_a) = ml_dsa_cosign([5; 32], "a.example", TIME, ORIGIN, size, root);
        let (b, line_b) = ml_dsa_cosign([5; 32], "b.example", TIME, ORIGIN, size, root);
        let note = format!("{}{line_a}{line_b}", checkpoint.as_str());
        for quorum in [1, 2] {
            assert!(matches!(
                Checkpoint::verify_witnessed(
                    &note,
                    &signer.vkeys(),
                    &[a.clone(), b.clone()],
                    quorum
                ),
                Err(Error::Argument("two witnesses share a key"))
            ));
        }
        // The log's own key under another name is no witness either.
        let own = Vkey::ed25519_cosigner(
            "w.example",
            SigningKey::from_bytes(&[0x42; 32]).public_key(),
        )
        .unwrap();
        assert!(matches!(
            Checkpoint::verify_witnessed(checkpoint.as_str(), &signer.vkeys(), &[own], 1),
            Err(Error::Argument("witness key is also a log key"))
        ));
    }

    #[test]
    fn a_renewed_cosignature_counts_with_its_latest_time() {
        let (signer, checkpoint) = signed();
        let (size, root) = (checkpoint.size(), checkpoint.root());
        let (vkey, old) = ml_dsa_cosign([5; 32], "w.example", TIME, ORIGIN, size, root);
        let (_, new) = ml_dsa_cosign([5; 32], "w.example", TIME + 60, ORIGIN, size, root);
        for lines in [format!("{old}{new}"), format!("{new}{old}")] {
            let note = format!("{}{lines}", checkpoint.as_str());
            let trusted = Checkpoint::verify_witnessed(
                &note,
                &signer.vkeys(),
                std::slice::from_ref(&vkey),
                1,
            )
            .unwrap();
            assert_eq!(trusted.witnessed_at(), Some(TIME + 60));
        }
    }

    #[test]
    fn a_quorum_ages_and_cannot_come_from_the_future() {
        let (signer, checkpoint) = signed();
        let hour = Duration::from_secs(3600);
        assert!(matches!(
            checkpoint.check_age(hour),
            Err(Error::Argument(_))
        ));
        let (size, root) = (checkpoint.size(), checkpoint.root());
        let (vkey, line) = ml_dsa_cosign([5; 32], "w.example", TIME, ORIGIN, size, root);
        let note = format!("{}{line}", checkpoint.as_str());
        let trusted = Checkpoint::verify_witnessed(&note, &signer.vkeys(), &[vkey], 1).unwrap();
        for (now, fresh) in [
            (TIME - CLOCK_SKEW - 1, false),
            (TIME - CLOCK_SKEW, true),
            (TIME, true),
            (TIME + 3600, true),
            (TIME + 3601, false),
        ] {
            assert_eq!(trusted.check_age_at(hour, now).is_ok(), fresh, "{now}");
        }
        assert!(trusted.check_age(hour).is_err());
    }

    #[test]
    fn witnesses_of_both_algorithms_count_once_per_name() {
        let (signer, checkpoint) = signed();
        let [pq, _] = signer.vkeys();
        let (size, root) = (checkpoint.size(), checkpoint.root());
        let (w1, line1) = ml_dsa_cosign([5; 32], "w1.example", TIME + 1, ORIGIN, size, root);
        // A cosignature from the future still verifies: no clock policy.
        let (w2, line2) = ml_dsa_cosign([6; 32], "w2.example", u64::MAX, ORIGIN, size, root);
        let (w1b, line1b) = ml_dsa_cosign([7; 32], "w1.example", TIME, ORIGIN, size, root);
        let note = format!("{}{line1}{line2}{line1b}", checkpoint.as_str());
        let witnesses = [w1.clone(), w2.clone(), w1b.clone()];
        let verify =
            |n: &str, q| Checkpoint::verify_witnessed(n, std::slice::from_ref(&pq), &witnesses, q);
        assert!(verify(&note, 2).is_ok());
        // Two lines by one witness name count once.
        assert!(verify(&format!("{}{line1}{line1b}", checkpoint.as_str()), 2).is_err());
        assert!(verify(&note, 3).is_err());
        assert!(verify(&note, 0).is_err());
        assert!(
            verify(
                &note.replace(&line2, &line2.replace("w2.example", "w3.example")),
                2
            )
            .is_err()
        );
        // A cosignature over a different size does not verify.
        let (_, stale) = ml_dsa_cosign([6; 32], "w2.example", TIME, ORIGIN, size - 1, root);
        assert!(verify(&format!("{}{line1}{stale}", checkpoint.as_str()), 1).is_err());
    }

    #[test]
    fn independent_cosignatures_verify() {
        // Written by scripts/interop (filippo.io/torchwood, Go crypto/mldsa) over checkpoint.note.
        let (signer, checkpoint) = signed();
        let cosigned = std::fs::read_to_string(vector("checkpoint.witnessed")).unwrap();
        let witnesses: Vec<Vkey> = std::fs::read_to_string(vector("witness.vkeys"))
            .unwrap()
            .lines()
            .map(|l| l.parse().unwrap())
            .collect();
        assert!(cosigned.starts_with(checkpoint.as_str()));
        assert!(
            Checkpoint::verify_witnessed(&cosigned, &signer.vkeys()[..1], &witnesses, 2).is_ok()
        );
    }
}
