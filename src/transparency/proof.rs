//! [C2SP detached inclusion proofs](https://c2sp.org/tlog-proof).

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

use super::fields::{self, MAX_FIELDS};
use super::{Checkpoint, Error, InclusionProof, MAX_NOTE_BYTES, Result, Tree};
use crate::Digest;

/// Maximum detached proof length including the checkpoint and a record's field list.
pub const MAX_PROOF_BYTES: usize = MAX_NOTE_BYTES + 8192;
const HEADER: &str = "c2sp.org/tlog-proof@v1\n";

fn split(proof: &str) -> Result<(&str, &str)> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(Error::Invalid("oversized detached proof"));
    }
    proof
        .strip_prefix(HEADER)
        .and_then(|text| text.split_once("\n\n"))
        .filter(|(_, note)| !note.is_empty() && note.len() <= MAX_NOTE_BYTES)
        .ok_or(Error::Invalid("invalid detached proof framing"))
}

/// Borrow the untrusted signed note inside a C2SP `.tlog-proof` file.
/// Authenticate it with [`Checkpoint::verify`] or [`Checkpoint::verify_witnessed`],
/// then use [`Checkpoint::verify_proof`] for records or [`Checkpoint::verify_leaf_proof`] for bytes.
///
/// # Errors
/// Rejects an unknown version, missing separator or unsupported size.
pub fn proof_note(proof: &str) -> Result<&str> {
    split(proof).map(|(_, note)| note)
}

impl Tree {
    /// Produce a C2SP `.tlog-proof` for a one-based position. The proof carries
    /// the exact signed note, including cosignatures. Supply the leaf separately.
    ///
    /// # Errors
    /// Rejects an out-of-range sequence or a checkpoint outside this history.
    pub fn tlog_proof(&self, seq: u64, checkpoint: &Checkpoint) -> Result<String> {
        self.detached(seq, checkpoint, None)
    }

    /// A journal record's proof: the path and the record's field list in `extra`, so a
    /// verifier can name the fields a different copy changed.
    pub(crate) fn record_proof(
        &self,
        seq: u64,
        checkpoint: &Checkpoint,
        line: &[u8],
    ) -> Result<String> {
        let digests = fields::fields(line)
            .ok_or(Error::Invalid("invalid record"))?
            .into_iter()
            .map(|(_, digest)| digest)
            .collect::<Vec<_>>();
        if fields::leaf_of(&digests) != self.leaf(seq)? {
            return Err(Error::Invalid("record does not match the tree"));
        }
        self.detached(seq, checkpoint, Some(&digests))
    }

    fn detached(
        &self,
        seq: u64,
        checkpoint: &Checkpoint,
        digests: Option<&[Digest]>,
    ) -> Result<String> {
        if self.root(checkpoint.size())? != checkpoint.root() {
            return Err(Error::Invalid("checkpoint does not match tree"));
        }
        let path = self.inclusion_proof(seq, checkpoint.size())?;
        let mut proof = HEADER.to_owned();
        if let Some(digests) = digests {
            let bytes = digests
                .iter()
                .flat_map(|d| *d.as_bytes())
                .collect::<Vec<_>>();
            proof.push_str("extra ");
            BASE64.encode_string(bytes, &mut proof);
            proof.push('\n');
        }
        proof.push_str("index ");
        proof.push_str(&(seq - 1).to_string());
        proof.push('\n');
        for hash in path.0 {
            BASE64.encode_string(hash.as_bytes(), &mut proof);
            proof.push('\n');
        }
        proof.push('\n');
        proof.push_str(checkpoint.as_str());
        Ok(proof)
    }
}

impl Checkpoint {
    /// Verify a detached C2SP proof for the expected one-based sequence and exact
    /// record line including LF.
    ///
    /// When the line is not the logged record and the proof carries the record's field
    /// list (journal proofs do), the error names the fields the copy changed. The list is
    /// trusted only if it hashes to the leaf this checkpoint includes at `seq`.
    ///
    /// # Errors
    /// [`Error::Altered`] names the changed fields. [`Error::Invalid`] for any change to
    /// the authenticated note, a malformed proof or field list, a wrong index, a line
    /// that is not a canonical record, or a mismatch without an authentic field list.
    pub fn verify_proof(&self, seq: u64, line: &[u8], proof: &str) -> Result<()> {
        let (path, extra) = self.detached_path(seq, proof)?;
        let original = extra.map(|bytes| digests(&bytes)).transpose()?;
        check_line(line)?;
        let parsed = crate::record::parse(&line[..line.len() - 1])
            .map_err(|_| Error::Invalid("invalid record"))?;
        if parsed.seq == seq
            && path
                .verify_hash(fields::record_leaf(line), seq, self.size(), self.root())
                .is_ok()
        {
            return Ok(());
        }
        let Some(original) = original else {
            return Err(Error::Invalid("record is not in the checkpoint"));
        };
        path.verify_hash(fields::leaf_of(&original), seq, self.size(), self.root())
            .map_err(|_| Error::Invalid("field list is not in the checkpoint"))?;
        let copy = fields::fields(line).ok_or(Error::Invalid("invalid record"))?;
        let (fields, missing) = fields::compare(&copy, &original);
        if fields.is_empty() && missing == 0 {
            return Err(Error::Invalid("record is not at this position"));
        }
        Err(Error::Altered { fields, missing })
    }

    /// Verify a detached C2SP proof for exact bytes at a one-based position.
    /// Authenticate [`proof_note`] first. Optional `extra` data is checked for
    /// canonical encoding and ignored. Use [`Self::verify_proof`] for records.
    ///
    /// # Errors
    /// Rejects a different note, malformed proof, wrong position or leaf mismatch.
    pub fn verify_leaf_proof(&self, seq: u64, bytes: &[u8], proof: &str) -> Result<()> {
        self.verify_leaf(seq, bytes, &self.detached_path(seq, proof)?.0)
    }

    fn detached_path(&self, seq: u64, proof: &str) -> Result<(InclusionProof, Option<Vec<u8>>)> {
        let (body, note) = split(proof)?;
        if self.as_str() != note {
            return Err(Error::Invalid(
                "detached proof contains a different checkpoint",
            ));
        }
        let mut fields = body.split('\n').peekable();
        let mut extra = None;
        if let Some(data) = fields.peek().and_then(|field| field.strip_prefix("extra ")) {
            extra = Some(
                BASE64
                    .decode(data)
                    .map_err(|_| Error::Invalid("invalid detached proof extra data"))?,
            );
            fields.next();
        }
        if seq == 0 || fields.next() != Some(format!("index {}", seq - 1).as_str()) {
            return Err(Error::Invalid("wrong detached proof index"));
        }
        let mut path = Vec::new();
        for field in fields {
            if path.len() == 64 || field.len() != 44 {
                return Err(Error::Invalid("invalid detached proof path"));
            }
            let mut hash = [0; 32];
            if BASE64.decode_slice(field, &mut hash) != Ok(32) {
                return Err(Error::Invalid("invalid detached proof hash"));
            }
            path.push(Digest::from_bytes(hash));
        }
        Ok((InclusionProof(path), extra))
    }
}

/// A record's field list from a proof's `extra` data.
fn digests(bytes: &[u8]) -> Result<Vec<Digest>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(32) || bytes.len() > MAX_FIELDS * 32 {
        return Err(Error::Invalid("invalid field list"));
    }
    Ok(bytes
        .as_chunks::<32>()
        .0
        .iter()
        .map(|chunk| Digest::from_bytes(*chunk))
        .collect())
}

/// One complete line within the length limit.
pub(super) fn check_line(line: &[u8]) -> Result<()> {
    let body = line
        .strip_suffix(b"\n")
        .ok_or(Error::Invalid("missing record newline"))?;
    if line.len() > crate::MAX_LINE_BYTES || body.contains(&b'\n') {
        return Err(Error::Invalid("invalid record line"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;
    use crate::transparency::vkey::LogSigner;

    fn intact() -> (Tree, Checkpoint, Vec<&'static [u8]>) {
        let data = include_bytes!("../../vectors/intact.jsonl");
        let mut tree = Tree::default();
        tree.append_batch(data);
        let signer = LogSigner::new("log.example", SigningKey::from_bytes(&[0x42; 32])).unwrap();
        let note = Checkpoint::sign(&signer, 6, tree.root(6).unwrap(), 1_700_000_000).unwrap();
        (tree, note, data.split_inclusive(|&b| b == b'\n').collect())
    }

    #[test]
    fn record_vector_and_strict_framing() {
        let (tree, note, lines) = intact();
        let proof = tree.record_proof(3, &note, lines[2]).unwrap();
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/record-3.tlog-proof");
        if std::env::var_os("FACTLOG_BLESS").is_some() {
            std::fs::write(&path, &proof).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            proof,
            "run `just bless`"
        );
        note.verify_proof(3, lines[2], &proof).unwrap();
        // The tree-only proof carries no field list and still proves the record.
        let plain = tree.tlog_proof(3, &note).unwrap();
        assert!(!plain.contains("extra "));
        note.verify_proof(3, lines[2], &plain).unwrap();
        assert!(tree.record_proof(3, &note, lines[3]).is_err());
        assert!(tree.tlog_proof(0, &note).is_err());
        assert!(tree.tlog_proof(7, &note).is_err());
        let index = proof.lines().nth(2).unwrap();
        assert_eq!(index, "index 2");
        for bad in [
            proof.replace("@v1", "@v2"),
            proof.replace("index 2", "index 02"),
            proof.replace("index 2", "index 1"),
            proof.replace("index 2", "index 2\r"),
            format!("{proof}— other AAAAAA==\n"),
            proof.replace("\nindex", "=\nindex"),
            "x".repeat(MAX_PROOF_BYTES + 1),
        ] {
            assert!(note.verify_proof(3, lines[2], &bad).is_err());
            assert!(note.verify_leaf_proof(3, lines[2], &bad).is_err());
        }
        let mut fork = Tree::default();
        fork.append(b"other\n");
        fork.append_batch(&lines.concat());
        assert!(fork.tlog_proof(3, &note).is_err());
    }

    #[test]
    fn field_lists_are_bounded_and_authenticated() {
        let (tree, note, lines) = intact();
        let proof = tree.record_proof(3, &note, lines[2]).unwrap();
        let extra = proof
            .lines()
            .nth(1)
            .unwrap()
            .strip_prefix("extra ")
            .unwrap();
        let digests = BASE64.decode(extra).unwrap();
        let doctored = String::from_utf8(lines[2].to_vec())
            .unwrap()
            .replace("\"time\":\"2026", "\"time\":\"2025");
        let with = |bytes: &[u8]| proof.replace(extra, &BASE64.encode(bytes));
        // Truncated, extended, reordered or flipped lists are not authentic: no names.
        let mut flipped = digests.clone();
        flipped[0] ^= 1;
        let mut swapped = digests.clone();
        swapped[..64].rotate_left(32);
        for list in [
            &digests[..digests.len() - 32],
            &[&digests[..], &[0; 32]].concat(),
            &flipped,
            &swapped,
        ] {
            assert!(matches!(
                note.verify_proof(3, doctored.as_bytes(), &with(list)),
                Err(Error::Invalid("field list is not in the checkpoint"))
            ));
        }
        for list in [&digests[..31], &[0; 32 * (MAX_FIELDS + 1)][..], &[]] {
            assert!(
                matches!(
                    note.verify_proof(3, lines[2], &with(list)),
                    Err(Error::Invalid(
                        "invalid field list"
                            | "invalid detached proof extra data"
                            | "invalid detached proof framing"
                    ))
                ),
                "{}",
                list.len()
            );
        }
    }
}
