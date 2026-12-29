//! Cosign another log's checkpoints: the [C2SP witness](https://c2sp.org/tlog-witness) role,
//! without a transport.

use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

use super::{
    Checkpoint, ConsistencyProof, Error, MAX_NOTE_BYTES, Result, Tree, Vkey, publisher::now,
    state::State, vkey::Signer,
};
use crate::{Digest, SigningKey};

/// The most consistency proof lines C2SP allows in a request.
const MAX_PROOF_LINES: usize = 63;

/// Maximum length of a witness request: the note, its old size and its proof.
pub const MAX_REQUEST_BYTES: usize = MAX_NOTE_BYTES + 4096;

/// A witness of one log: it cosigns a checkpoint only if the log signed it and it extends the
/// last checkpoint this witness cosigned, which it remembers in a protected directory.
///
/// Run it independently of the log, with a key and name of its own. Use one directory per log;
/// one key may serve several logs, since a cosignature names both witness and log. The first
/// checkpoint is trusted as it comes. Never reset the directory or restore an old copy: the
/// witness would then cosign a history that conflicts with one it already vouched for.
#[derive(Debug)]
pub struct Witness {
    signer: Signer,
    vkey: Vkey,
    log: Vec<Vkey>,
    state: State,
}

impl Witness {
    /// Initialize a new directory for a log whose keys are `log`: every one must sign each
    /// checkpoint. The parent must exist. Use [`Self::open`] for every restart.
    ///
    /// # Errors
    /// Rejects existing directories, invalid names, no or foreign log keys, a witness that
    /// shares the log's name or secret, and storage failures.
    pub fn create(
        dir: impl AsRef<Path>,
        name: &str,
        key: SigningKey,
        log: &[Vkey],
    ) -> Result<Self> {
        let (signer, vkey, origin) = identity(name, key, log)?;
        // The empty tree, which every log extends: no first request needs a special case.
        let empty = format!(
            "{origin}\n0\n{}\n",
            BASE64.encode(Digest::of(&[]).as_bytes())
        );
        let line = signer.cosign(origin, 0, Digest::of(&[]), now()?)?;
        let first = own(&format!("{empty}\n{line}"), origin, &vkey)?;
        Ok(Self {
            state: State::create(dir, first)?,
            signer,
            vkey,
            log: log.to_vec(),
        })
    }

    /// Acquire exclusive ownership and verify the saved checkpoint.
    ///
    /// # Errors
    /// Fails for missing, corrupt or busy state, and for state of another witness or log.
    pub fn open(dir: impl AsRef<Path>, name: &str, key: SigningKey, log: &[Vkey]) -> Result<Self> {
        let (signer, vkey, origin) = identity(name, key, log)?;
        let state = State::open(dir, |note| own(note, origin, &vkey))?;
        Ok(Self {
            signer,
            vkey,
            log: log.to_vec(),
            state,
        })
    }

    /// The ML-DSA-44 vkey verifiers pin for this witness.
    #[must_use]
    pub fn vkey(&self) -> &Vkey {
        &self.vkey
    }

    /// The last cosigned checkpoint with the log's signatures and this witness's, of size 0
    /// before the first.
    #[must_use]
    pub fn latest(&self) -> &Checkpoint {
        self.state.latest()
    }

    /// Check a request made by [`Tree::witness_request`] or any C2SP log, save its
    /// checkpoint and return this witness's signature line. Append the line to the note, in
    /// any order with those of other witnesses.
    ///
    /// The request and the line are the body and the response of a C2SP `add-checkpoint`
    /// call. Cosigning the same checkpoint again, from its own size, renews the timestamp.
    ///
    /// # Errors
    /// [`Error::Conflict`] with the size to start from if the request starts elsewhere (HTTP
    /// 409), [`Error::Fork`] if the log signed two histories of one size. Rejects malformed
    /// requests, missing log signatures, smaller trees, false proofs and a clock behind the
    /// last cosignature.
    /// A refusal changes nothing. After a storage failure, reopen the witness.
    pub fn cosign(&mut self, request: &str) -> Result<String> {
        self.cosign_at(request, now()?)
    }

    fn cosign_at(&mut self, request: &str, time: u64) -> Result<String> {
        self.state.usable()?;
        let (old, proof, note) = parse(request)?;
        let new = Checkpoint::verify(note, &self.log)?;
        let last = self.latest();
        // Two times would contradict each other about which checkpoint was the latest.
        if last.witnessed_at() > Some(time) {
            return Err(Error::Argument(
                "the clock is behind the last cosignature: set it before cosigning",
            ));
        }
        if new.size() == last.size() && new.root() != last.root() {
            return Err(Error::Fork { size: new.size() });
        }
        if old != last.size() {
            return Err(Error::Conflict {
                cosigned: last.size(),
            });
        }
        proof.verify(old, new.size(), last.root(), new.root())?;

        let origin = new.origin();
        let line = self.signer.cosign(origin, new.size(), new.root(), time)?;
        let next = own(&self.kept(note, &line), origin, &self.vkey)?;
        self.state.save(next)?;
        Ok(line)
    }

    /// The note with the pinned log keys' lines, which were just verified, and `line`.
    fn kept(&self, note: &str, line: &str) -> String {
        let (body, signatures) = note.split_once("\n\n").unwrap_or((note, ""));
        let mut out = format!("{body}\n\n");
        for signature in signatures.lines() {
            let signer = signer_of(signature);
            if self.log.iter().any(|k| signer == Some((k.name(), k.id()))) {
                out.push_str(signature);
                out.push('\n');
            }
        }
        out.push_str(line);
        out
    }
}

/// The signer, its vkey and the log's origin, once the witness is known to be another party.
fn identity<'a>(name: &str, key: SigningKey, log: &'a [Vkey]) -> Result<(Signer, Vkey, &'a str)> {
    let origin = super::note::log_origin(log)?;
    let signer = Signer::new(name, key)?;
    let keys = signer.vkeys();
    if name == origin
        || keys
            .iter()
            .any(|own| log.iter().any(|k| k.key_bytes() == own.key_bytes()))
    {
        return Err(Error::Argument("a witness needs its own name and key"));
    }
    let [vkey, _] = keys;
    Ok((signer, vkey, origin))
}

/// A checkpoint this witness cosigned, as saved.
fn own(note: &str, origin: &str, vkey: &Vkey) -> Result<Checkpoint> {
    Checkpoint::authenticate(note, origin, &[], std::slice::from_ref(vkey), 1)
}

/// The name and key ID of a signature line.
fn signer_of(line: &str) -> Option<(&str, [u8; 4])> {
    let (name, encoded) = line.strip_prefix("— ")?.split_once(' ')?;
    // Eight characters hold the four bytes and more, whatever follows.
    let head = BASE64.decode(encoded.get(..8)?).ok()?;
    Some((name, *head.first_chunk()?))
}

fn parse(request: &str) -> Result<(u64, ConsistencyProof, &str)> {
    const INVALID: Error = Error::Invalid("invalid witness request");
    if request.len() > MAX_REQUEST_BYTES {
        return Err(Error::Invalid("oversized witness request"));
    }
    let (head, note) = request.split_once("\n\n").ok_or(INVALID)?;
    let mut lines = head.split('\n');
    let decimal = lines
        .next()
        .and_then(|line| line.strip_prefix("old "))
        .ok_or(INVALID)?;
    let old = decimal.parse::<u64>().map_err(|_| INVALID)?;
    if decimal != old.to_string() || lines.clone().count() > MAX_PROOF_LINES {
        return Err(INVALID);
    }
    let hashes = lines
        .map(|line| {
            let bytes = BASE64.decode(line).ok()?;
            Some(Digest::from_bytes(bytes.try_into().ok()?))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(INVALID)?;
    Ok((old, ConsistencyProof(hashes), note))
}

impl Tree {
    /// Ask a witness to cosign `checkpoint` of this tree, given the size `old` of the last
    /// one it cosigned: 0 the first time, else as [`Error::Conflict`] or an HTTP 409 says.
    ///
    /// The result is the body of a [C2SP](https://c2sp.org/tlog-witness) `add-checkpoint`
    /// request: pass it to [`Witness::cosign`] or POST it to any witness. It holds sizes,
    /// hashes and signatures, never leaves.
    ///
    /// # Errors
    /// Rejects a checkpoint outside this history and an old size beyond it.
    pub fn witness_request(&self, old: u64, checkpoint: &Checkpoint) -> Result<String> {
        if self.root(checkpoint.size())? != checkpoint.root() {
            return Err(Error::Invalid("checkpoint does not match the tree"));
        }
        let proof = self.consistency_proof(old, checkpoint.size())?;
        let mut out = format!("old {old}\n");
        for hash in proof.0 {
            out.push_str(&BASE64.encode(hash.as_bytes()));
            out.push('\n');
        }
        out.push('\n');
        out.push_str(checkpoint.as_str());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_that_goes_back_signs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let log = Signer::new("log.example", SigningKey::from_bytes(&[1; 32])).unwrap();
        let key = SigningKey::from_bytes(&[2; 32]);
        let state = dir.path().join("state");
        let mut witness = Witness::create(&state, "w.example", key, &log.vkeys()).unwrap();
        let mut tree = Tree::default();
        tree.append(b"one");
        let note = Checkpoint::sign(&log, 1, tree.root(1).unwrap(), 5).unwrap();
        let request = tree.witness_request(0, &note).unwrap();
        let created = witness.latest().witnessed_at().unwrap();
        for behind in [0, created - 1] {
            assert!(matches!(
                witness.cosign_at(&request, behind),
                Err(Error::Argument(_))
            ));
            assert_eq!(witness.latest().size(), 0);
        }
        witness.cosign_at(&request, created).unwrap();
        // Cosigning the same checkpoint again renews its time.
        let again = tree.witness_request(1, &note).unwrap();
        witness.cosign_at(&again, created + 9).unwrap();
        assert_eq!(witness.latest().witnessed_at(), Some(created + 9));
        assert!(format!("{witness:?}").contains("w.example"));
    }
}
