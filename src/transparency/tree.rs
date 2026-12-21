//! RFC 9162 §2.1 over exact leaf bytes.

use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{Error, Result};
use crate::Digest;

pub(super) fn leaf(line: &[u8]) -> Digest {
    Digest::from_bytes(
        Sha256::new()
            .chain_update([0])
            .chain_update(line)
            .finalize()
            .into(),
    )
}

fn node(left: Digest, right: Digest) -> Digest {
    Digest::from_bytes(
        Sha256::new()
            .chain_update([1])
            .chain_update(left.as_bytes())
            .chain_update(right.as_bytes())
            .finalize()
            .into(),
    )
}

/// Incremental SHA-256 tree retaining all complete subtrees for historical proofs.
/// Stores fewer than two hashes per leaf. No record contents are retained.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    levels: Vec<Vec<Digest>>,
}

impl Tree {
    /// Append one leaf, hashing the exact bytes with the RFC 9162 leaf prefix.
    /// Empty and binary leaves are valid. Include any delimiters yourself.
    /// Journals append their records themselves, with leaves that name each field.
    pub fn append(&mut self, bytes: &[u8]) {
        self.push(leaf(bytes));
    }

    /// The leaf hash at a one-based position.
    pub(crate) fn leaf(&self, seq: u64) -> Result<Digest> {
        seq.checked_sub(1)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| self.levels.first()?.get(i).copied())
            .ok_or(Error::Invalid("sequence outside tree"))
    }

    /// Append a leaf hash computed elsewhere (a journal record's field leaf).
    pub(crate) fn push(&mut self, mut hash: Digest) {
        for level in &mut self.levels {
            level.push(hash);
            if level.len() % 2 == 1 {
                return;
            }
            hash = node(level[level.len() - 2], hash);
        }
        self.levels.push(vec![hash]);
    }

    pub(crate) fn truncate(&mut self, size: u64) {
        if let Ok(mut count) = usize::try_from(size) {
            for level in &mut self.levels {
                level.truncate(count);
                count >>= 1;
            }
            self.levels.retain(|level| !level.is_empty());
        }
    }

    /// Number of leaves, including any reserved journal records.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.levels.first().map_or(0, |leaves| leaves.len() as u64)
    }

    /// Write a compact index of consecutive raw 32-byte leaf hashes.
    ///
    /// # Errors
    /// Propagates write and flush errors.
    pub fn write_index(&self, writer: impl Write) -> io::Result<()> {
        let mut writer = BufWriter::new(writer);
        if let Some(leaves) = self.levels.first() {
            for hash in leaves {
                writer.write_all(hash.as_bytes())?;
            }
        }
        writer.flush()
    }

    /// Rebuild the tree from a leaf index. Check size and root against a trusted
    /// checkpoint before use. Bound untrusted input to 32 bytes per expected leaf.
    ///
    /// # Errors
    /// Propagates read errors, including a partial final hash.
    pub(super) fn read_index(reader: impl Read) -> io::Result<Self> {
        let mut reader = BufReader::new(reader);
        let mut tree = Self::default();
        let mut buf = [0; 32];
        while !reader.fill_buf()?.is_empty() {
            reader.read_exact(&mut buf)?;
            tree.push(Digest::from_bytes(buf));
        }
        Ok(tree)
    }

    fn count(&self, size: u64) -> Result<usize> {
        if size > self.size() {
            return Err(Error::Invalid("size beyond tree"));
        }
        usize::try_from(size).map_err(|_| Error::Invalid("invalid tree size"))
    }

    /// Root of the first `size` leaves. The empty root is SHA-256 of no bytes.
    ///
    /// # Errors
    /// The requested prefix exceeds the current tree.
    pub fn root(&self, size: u64) -> Result<Digest> {
        if size == 0 {
            return Ok(Digest::of(&[]));
        }
        Ok(self.range(0, self.count(size)?))
    }

    // Only the ragged right edge needs hashing. Each complete subtree is aligned.
    fn range(&self, start: usize, len: usize) -> Digest {
        let level = len.ilog2();
        let left = self.levels[level as usize][start >> level];
        let width = 1 << level;
        if width == len {
            left
        } else {
            node(left, self.range(start + width, len - width))
        }
    }

    /// Prove inclusion of the one-based leaf position at a historical size.
    ///
    /// # Errors
    /// Requires `1 <= seq <= size <= self.size()`.
    pub fn inclusion_proof(&self, seq: u64, size: u64) -> Result<InclusionProof> {
        if seq == 0 || seq > size {
            return Err(Error::Invalid("sequence outside tree"));
        }
        let mut proof = Vec::new();
        self.path(0, self.count(size)?, self.count(seq)? - 1, 1, &mut proof);
        Ok(InclusionProof(proof))
    }

    /// Prove that the first root is a prefix of the second.
    /// Equal sizes and empty prefixes have empty proofs.
    ///
    /// # Errors
    /// Requires `old <= new <= self.size()`.
    pub fn consistency_proof(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        let size = self.count(new)?;
        let prefix = self.count(old)?;
        if prefix > size {
            return Err(Error::Invalid("decreasing tree size"));
        }
        let mut proof = Vec::new();
        if prefix != 0 && prefix != size {
            // Start at the rightmost complete subtree of the old prefix.
            // If it is the entire prefix, its hash is already known.
            let width = 1 << prefix.trailing_zeros();
            if prefix != width {
                proof.push(self.range(prefix - width, width));
            }
            self.path(0, size, prefix - width, width, &mut proof);
        }
        Ok(ConsistencyProof(proof))
    }

    // Collect sibling hashes on the way back from the target subtree.
    fn path(&self, start: usize, len: usize, target: usize, width: usize, out: &mut Vec<Digest>) {
        if len == width {
            return;
        }
        let split = 1 << (len - 1).ilog2();
        if target < start + split {
            self.path(start, split, target, width, out);
            out.push(self.range(start + split, len - split));
        } else {
            self.path(start + split, len - split, target, width, out);
            out.push(self.range(start, split));
        }
    }
}

// Enforce RFC path bounds while decoding even if the input stream has no length.
fn read_path<'de, D: serde::Deserializer<'de>, const MAX: usize>(
    decoder: D,
) -> std::result::Result<Vec<Digest>, D::Error> {
    struct Path<const N: usize>;
    impl<'de, const N: usize> serde::de::Visitor<'de> for Path<N> {
        type Value = Vec<Digest>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {N} path hashes")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut hashes = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(N));
            while let Some(hash) = seq.next_element()? {
                if hashes.len() == N {
                    return Err(serde::de::Error::invalid_length(N + 1, &self));
                }
                hashes.push(hash);
            }
            Ok(hashes)
        }
    }
    decoder.deserialize_seq(Path::<MAX>)
}

/// RFC 9162 inclusion path, serialized as an array of lowercase hex digests.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct InclusionProof(#[serde(deserialize_with = "read_path::<_, 64>")] pub(super) Vec<Digest>);

impl InclusionProof {
    /// Authenticate exact leaf bytes at a one-based position.
    /// The caller supplies the trusted size and root and validates record semantics.
    ///
    /// # Errors
    /// Rejects out-of-range sequences, incorrect path lengths and root mismatches.
    pub fn verify(&self, bytes: &[u8], seq: u64, size: u64, root: Digest) -> Result<()> {
        self.verify_hash(leaf(bytes), seq, size, root)
    }

    pub(super) fn verify_hash(
        &self,
        leaf: Digest,
        seq: u64,
        size: u64,
        root: Digest,
    ) -> Result<()> {
        if seq == 0 || seq > size {
            return Err(Error::Invalid("sequence outside tree"));
        }
        let (_, computed) = rebuild::<false>(leaf, seq - 1, size - 1, &self.0)?;
        if computed != root {
            return Err(Error::Invalid("inclusion root mismatch"));
        }
        Ok(())
    }
}

/// RFC 9162 consistency path, serialized as an array of lowercase hex digests.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct ConsistencyProof(
    #[serde(deserialize_with = "read_path::<_, 65>")] pub(super) Vec<Digest>,
);

impl ConsistencyProof {
    /// Check two authenticated roots and their sizes in chronological order.
    ///
    /// # Errors
    /// [`Error::Fork`] for two roots at one size. Rejects decreasing sizes, incorrect path
    /// lengths and root mismatches.
    pub fn verify(&self, old: u64, new: u64, old_root: Digest, new_root: Digest) -> Result<()> {
        if old > new {
            return Err(Error::Invalid("decreasing tree size"));
        }
        if old == 0 || old == new {
            if old == new && old_root != new_root {
                return Err(Error::Fork { size: old });
            }
            if !self.0.is_empty() || (old == 0 && old_root != Digest::of(&[])) {
                return Err(Error::Invalid("invalid trivial consistency proof"));
            }
            return Ok(());
        }
        let (initial, path) = if old.is_power_of_two() {
            (old_root, self.0.as_slice())
        } else {
            let (&hash, tail) = self
                .0
                .split_first()
                .ok_or(Error::Invalid("missing prefix hash"))?;
            (hash, tail)
        };
        let level = old.trailing_zeros();
        if rebuild::<true>(initial, (old - 1) >> level, (new - 1) >> level, path)?
            != (old_root, new_root)
        {
            return Err(Error::Invalid("consistency root mismatch"));
        }
        Ok(())
    }
}

// Only consistency proofs need the older root. Left siblings contribute to both
// roots. An unpaired rightmost node moves up without consuming a hash.
fn rebuild<const CONSISTENCY: bool>(
    initial: Digest,
    mut index: u64,
    mut last: u64,
    path: &[Digest],
) -> Result<(Digest, Digest)> {
    let (mut prefix, mut root) = (initial, initial);
    let mut siblings = path.iter();
    while last > 0 {
        if index % 2 == 1 {
            let &left = siblings.next().ok_or(Error::Invalid("short proof"))?;
            if CONSISTENCY {
                prefix = node(left, prefix);
            }
            root = node(left, root);
        } else if index < last {
            let &right = siblings.next().ok_or(Error::Invalid("short proof"))?;
            root = node(root, right);
        }
        index >>= 1;
        last >>= 1;
    }
    if siblings.next().is_some() {
        return Err(Error::Invalid("long proof"));
    }
    Ok((prefix, root))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_paths_for_journal_vector() {
        // golang.org/x/mod/sumdb/tlog v0.34.0: TreeHash(6), ProveRecord(6,2), ProveTree(6,3).
        let mut tree = Tree::default();
        for line in
            include_bytes!("../../vectors/intact.jsonl").split_inclusive(|&byte| byte == b'\n')
        {
            tree.append(line);
        }
        assert_eq!(
            tree.root(6).unwrap().to_string(),
            "eda89c0b60ed105fb78d718ff0447cc47dd508fedceabe111abc082805a429ce"
        );
        let proof = tree.inclusion_proof(3, 6).unwrap();
        assert_eq!(
            serde_json::to_value(proof).unwrap(),
            serde_json::json!([
                "85b0d94a71eb058c7a81a4c2cf461df2ef3918bbbe161090739378447249b59f",
                "86d0ae69299b2b55ad8d69c82af38fd061b9c2b703b901cf6f08c2c0cb8b5af3",
                "ed4d33814bc8cc21bab57924e7792ebcf1ba95d6ce9043b33b0e0af672de9010"
            ])
        );
        let proof = tree.consistency_proof(3, 6).unwrap();
        assert_eq!(
            serde_json::to_value(proof).unwrap(),
            serde_json::json!([
                "3a111155bf34805fc18971bc21e7389406bb4e7a7af31160c2c22229f0716a92",
                "85b0d94a71eb058c7a81a4c2cf461df2ef3918bbbe161090739378447249b59f",
                "86d0ae69299b2b55ad8d69c82af38fd061b9c2b703b901cf6f08c2c0cb8b5af3",
                "ed4d33814bc8cc21bab57924e7792ebcf1ba95d6ce9043b33b0e0af672de9010"
            ])
        );
    }

    #[test]
    fn every_prefix_and_record_across_power_of_two_boundaries() {
        let mut tree = Tree::default();
        for seq in 1_u64..=65 {
            tree.append(&seq.to_be_bytes());
        }
        for size in 0..=tree.size() {
            let root = tree.root(size).unwrap();
            for seq in 1..=size {
                let proof = tree.inclusion_proof(seq, size).unwrap();
                let bytes = seq.to_be_bytes();
                proof.verify(&bytes, seq, size, root).unwrap();
                assert!(proof.verify(b"changed", seq, size, root).is_err());
            }
            for old in 0..=size {
                let first = tree.root(old).unwrap();
                let proof = tree.consistency_proof(old, size).unwrap();
                proof.verify(old, size, first, root).unwrap();
                assert!(proof.verify(old, size, Digest::ZERO, root).is_err());
            }
        }
    }

    #[test]
    fn strict_lengths_and_bounds() {
        let path = serde_json::to_string(&vec![Digest::ZERO; 65]).unwrap();
        assert!(serde_json::from_str::<InclusionProof>(&path).is_err());
        assert!(serde_json::from_str::<ConsistencyProof>(&path).is_ok());
        let path = serde_json::to_string(&vec![Digest::ZERO; 66]).unwrap();
        assert!(serde_json::from_str::<ConsistencyProof>(&path).is_err());
        let mut tree = Tree::default();
        for _ in 0..7 {
            tree.append(b"x\n");
        }
        let root = tree.root(7).unwrap();
        let old = tree.root(3).unwrap();
        assert!(tree.inclusion_proof(0, 7).is_err());
        assert!(tree.inclusion_proof(8, 7).is_err());
        assert!(tree.root(u64::MAX).is_err());
        assert!(tree.consistency_proof(7, 3).is_err());
        let mut path = tree.inclusion_proof(2, 7).unwrap();
        assert!(path.verify(b"x", 2, 7, root).is_err());
        assert!(path.verify(b"x\n", 0, 7, root).is_err());
        assert!(path.verify(b"x\n", u64::MAX, u64::MAX, root).is_err());
        path.0.push(root);
        assert!(path.verify(b"x\n", 2, 7, root).is_err());
        path.0.truncate(1);
        assert!(path.verify(b"x\n", 2, 7, root).is_err());
        let mut proof = tree.consistency_proof(3, 7).unwrap();
        assert!(proof.verify(3, 7, old, Digest::ZERO).is_err());
        assert!(proof.verify(7, 3, root, old).is_err());
        assert!(proof.verify(7, 7, root, root).is_err());
        proof.0.push(root);
        assert!(proof.verify(3, 7, old, root).is_err());
        proof.0.truncate(1);
        assert!(proof.verify(3, 7, old, root).is_err());
    }

    #[test]
    fn index_roundtrip_and_rollback() {
        let mut tree = Tree::default();
        for i in 0..17 {
            tree.append(&[i]);
        }
        let mut bytes = Vec::new();
        tree.write_index(&mut bytes).unwrap();
        assert_eq!(bytes.len(), 17 * 32);
        assert!(Tree::read_index(&bytes[1..]).is_err());
        let mut copy = Tree::read_index(bytes.as_slice()).unwrap();
        assert_eq!(copy.levels, tree.levels);
        for size in [8, 3, 1, 0] {
            copy.truncate(size);
            assert_eq!(copy.size(), size);
            assert_eq!(copy.root(size).unwrap(), tree.root(size).unwrap());
        }
        copy.append(b"new");
        assert_eq!(copy.root(1).unwrap(), Digest::of(b"\x00new"));
    }
}
