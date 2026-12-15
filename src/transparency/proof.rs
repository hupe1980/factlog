//! [C2SP detached inclusion proofs](https://c2sp.org/tlog-proof).

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

use super::{Checkpoint, Error, InclusionProof, MAX_NOTE_BYTES, Result, Tree};
use crate::Digest;

/// Maximum detached proof length including the checkpoint and any extra data.
pub const MAX_PROOF_BYTES: usize = MAX_NOTE_BYTES + 4096;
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
        if self.root(checkpoint.size())? != checkpoint.root() {
            return Err(Error::Invalid("checkpoint does not match tree"));
        }
        let path = self.inclusion_proof(seq, checkpoint.size())?;
        let mut proof = format!("{HEADER}index {}\n", seq - 1);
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
    /// Verify a detached C2SP proof for the expected one-based sequence and
    /// exact record line including LF. Any optional `extra` data is unauthenticated
    /// and ignored after validating its encoding.
    ///
    /// # Errors
    /// Rejects any change to the authenticated note, malformed paths, a wrong
    /// index or a record that fails [`Self::verify_record`].
    pub fn verify_proof(&self, seq: u64, line: &[u8], proof: &str) -> Result<()> {
        self.verify_record(seq, line, &self.detached_path(seq, proof)?)
    }

    /// Verify a detached C2SP proof for exact bytes at a one-based position.
    /// Authenticate [`proof_note`] first. Optional `extra` data is checked for
    /// canonical encoding and ignored. Use [`Self::verify_proof`] for records.
    ///
    /// # Errors
    /// Rejects a different note, malformed proof, wrong position or leaf mismatch.
    pub fn verify_leaf_proof(&self, seq: u64, bytes: &[u8], proof: &str) -> Result<()> {
        self.verify_leaf(seq, bytes, &self.detached_path(seq, proof)?)
    }

    fn detached_path(&self, seq: u64, proof: &str) -> Result<InclusionProof> {
        let (body, note) = split(proof)?;
        if self.as_str() != note {
            return Err(Error::Invalid(
                "detached proof contains a different checkpoint",
            ));
        }
        let mut fields = body.split('\n').peekable();
        if let Some(extra) = fields.peek().and_then(|field| field.strip_prefix("extra ")) {
            BASE64
                .decode(extra)
                .map_err(|_| Error::Invalid("invalid detached proof extra data"))?;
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
        Ok(InclusionProof(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;

    // Root and siblings from sumdb/tlog. Independently signed with Python cryptography.
    const VECTOR: &str = "c2sp.org/tlog-proof@v1\nindex 2\n\
        hbDZSnHrBYx6gaTCz0Yd8u85GLu+FhCQc5N4RHJJtZ8=\n\
        htCuaSmbK1WtjWnIKvOP0GG5wrcDuQHPbwjCwMuLWvM=\n\
        7U0zgUvIzCG6tXkk53kuvPG6ldbOkEOzOw4K9nLekBA=\n\n\
        log.example\n6\n7aicC2DtEF+3jXGP8ER8xH3VCP7c6r4RGrwIKAWkKc4=\n\n\
        — log.example PTTpavcyMtiq2YjM9OXtTu0ufTOYoNX9JblBE9sCH9NLNdvJHOF+Rq0JP+q9ChMtn7IJbMcymkyzBun6f0nLZ6IXpQo=\n";

    #[test]
    fn detached_vector_and_strict_framing() {
        let key = SigningKey::from_bytes(&[8; 32]);
        let note = Checkpoint::verify(proof_note(VECTOR).unwrap(), "log.example", key.public_key())
            .unwrap();
        let data = include_bytes!("../../vectors/intact.jsonl");
        let line = data.split_inclusive(|&byte| byte == b'\n').nth(2).unwrap();
        let mut tree = Tree::default();
        tree.append_batch(data);
        tree.append(b"later\n");
        assert_eq!(tree.tlog_proof(3, &note).unwrap(), VECTOR);
        assert!(tree.tlog_proof(0, &note).is_err());
        assert!(tree.tlog_proof(7, &note).is_err());
        note.verify_proof(3, line, VECTOR).unwrap();
        note.verify_proof(3, line, &VECTOR.replace("index", "extra YQ==\nindex"))
            .unwrap();
        for bad in [
            VECTOR.replace("@v1", "@v2"),
            VECTOR.replace("index", "extra YR==\nindex"),
            VECTOR.replace("index 2", "index 02"),
            VECTOR.replace("index 2", "index 1"),
            VECTOR.replace("Z8=", "Z9="),
            VECTOR.replace("hbDZ", "HbDZ"),
            VECTOR.replace("index 2", "index 2\r"),
            format!("{VECTOR}— other AAAAAA==\n"),
            VECTOR.replace(
                "index 2",
                &format!(
                    "index 2\n{}",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n".repeat(65)
                ),
            ),
            "x".repeat(MAX_PROOF_BYTES + 1),
        ] {
            assert!(note.verify_proof(3, line, &bad).is_err());
            assert!(note.verify_leaf_proof(3, line, &bad).is_err());
        }
        let mut fork = Tree::default();
        fork.append(b"other\n");
        fork.append_batch(data);
        assert!(fork.tlog_proof(3, &note).is_err());
    }

    #[test]
    fn singleton_has_no_siblings() {
        let line = include_bytes!("../../vectors/intact.jsonl")
            .split_inclusive(|&b| b == b'\n')
            .next()
            .unwrap();
        let mut tree = Tree::default();
        tree.append(line);
        let note = Checkpoint::sign(
            "log.example",
            1,
            tree.root(1).unwrap(),
            &SigningKey::from_bytes(&[1; 32]),
        )
        .unwrap();
        let proof = tree.tlog_proof(1, &note).unwrap();
        assert_eq!(proof, format!("{HEADER}index 0\n\n{}", note.as_str()));
        note.verify_proof(1, line, &proof).unwrap();
        assert!(note.verify_proof(0, line, &proof).is_err());
    }
}
