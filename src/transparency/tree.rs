//! RFC 9162 §2.1 over exact leaf bytes.

use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};

use serde::{Deserialize, Serialize};

use super::{Error, Result};
use crate::{Digest, base::node, fields::leaf};

/// Incremental SHA-256 tree retaining all complete subtrees for historical proofs.
/// Stores fewer than two hashes per leaf. No record contents are retained.
///
/// The tree of a pruned journal starts at the cut: roots and proofs for smaller sizes and
/// dropped records are [`Error::Pruned`], all others are the same as before.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    levels: Vec<Level>,
    /// Leaves dropped by pruning.
    pruned: u64,
}

/// The complete subtrees of one height, without the ones pruning dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Level {
    dropped: usize,
    nodes: Vec<Digest>,
}

impl Level {
    fn len(&self) -> usize {
        self.dropped + self.nodes.len()
    }

    fn get(&self, index: usize) -> Option<Digest> {
        self.nodes.get(index.checked_sub(self.dropped)?).copied()
    }
}

impl Tree {
    /// Append one leaf, hashing the exact bytes with the RFC 9162 leaf prefix.
    /// Empty and binary leaves are valid. Include any delimiters yourself.
    /// Journals append their records themselves, with leaves that name each field.
    pub fn append(&mut self, bytes: &[u8]) {
        self.push(leaf(bytes));
    }

    /// A tree of `size` pruned leaves, from the roots of its complete subtrees.
    pub(crate) fn from_frontier(size: u64, roots: &[Digest]) -> Self {
        let Ok(count) = usize::try_from(size) else {
            return Self::default();
        };
        let mut roots = roots.iter().rev();
        let levels = (0..usize::BITS - count.leading_zeros())
            .map(|height| {
                let len = count >> height;
                let nodes: Vec<Digest> = if len % 2 == 1 {
                    roots.next().copied().into_iter().collect()
                } else {
                    Vec::new()
                };
                Level {
                    dropped: len - nodes.len(),
                    nodes,
                }
            })
            .collect();
        Self {
            levels,
            pruned: size,
        }
    }

    /// Drops what no proof at or after `size` needs.
    pub(crate) fn prune(&mut self, size: u64) {
        let Ok(count) = usize::try_from(size.min(self.size())) else {
            return;
        };
        for (height, level) in self.levels.iter_mut().enumerate() {
            let len = count >> height;
            let from = (len - len % 2).saturating_sub(level.dropped);
            level.nodes.drain(..from);
            level.nodes.shrink_to_fit();
            level.dropped += from;
        }
        self.pruned = self.pruned.max(count as u64);
    }

    /// The leaf hash at a one-based position.
    pub(crate) fn leaf(&self, seq: u64) -> Result<Digest> {
        self.retained(seq)?;
        seq.checked_sub(1)
            .and_then(|i| usize::try_from(i).ok())
            .and_then(|i| self.levels.first()?.get(i))
            .ok_or(Error::Argument("sequence outside tree"))
    }

    fn retained(&self, seq: u64) -> Result<()> {
        if (1..=self.pruned).contains(&seq) {
            return Err(Error::Pruned { seq: self.pruned });
        }
        Ok(())
    }

    /// Append a leaf hash computed elsewhere (a journal record's field leaf).
    pub(crate) fn push(&mut self, mut hash: Digest) {
        for level in &mut self.levels {
            let left = level.nodes.last().copied();
            level.nodes.push(hash);
            if level.len() % 2 == 1 {
                return;
            }
            // An odd length keeps its last node through every prune.
            if let Some(left) = left {
                hash = node(left, hash);
            }
        }
        self.levels.push(Level {
            dropped: 0,
            nodes: vec![hash],
        });
    }

    pub(crate) fn truncate(&mut self, size: u64) {
        if let Ok(mut count) = usize::try_from(size.max(self.pruned)) {
            for level in &mut self.levels {
                level.nodes.truncate(count.saturating_sub(level.dropped));
                count >>= 1;
            }
            while self.levels.last().is_some_and(|level| level.len() == 0) {
                self.levels.pop();
            }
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
    /// Refuses a pruned tree, which lacks the first leaves. Propagates write and flush
    /// errors.
    pub fn write_index(&self, writer: impl Write) -> io::Result<()> {
        if self.pruned > 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a pruned tree has no complete leaf index",
            ));
        }
        let mut writer = BufWriter::new(writer);
        if let Some(leaves) = self.levels.first() {
            for hash in &leaves.nodes {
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
            return Err(Error::Argument("size beyond tree"));
        }
        usize::try_from(size).map_err(|_| Error::Argument("invalid tree size"))
    }

    /// Root of the first `size` leaves. The empty root is SHA-256 of no bytes.
    ///
    /// # Errors
    /// The requested prefix exceeds the current tree.
    pub fn root(&self, size: u64) -> Result<Digest> {
        if size == 0 {
            return Ok(Digest::of(&[]));
        }
        self.range(0, self.count(size)?)
    }

    // Only the ragged right edge needs hashing. Each complete subtree is aligned.
    // A missing one was dropped by pruning.
    fn range(&self, start: usize, len: usize) -> Result<Digest> {
        let level = len.ilog2();
        let left = self
            .levels
            .get(level as usize)
            .and_then(|nodes| nodes.get(start >> level))
            .ok_or(Error::Pruned { seq: self.pruned })?;
        let width = 1 << level;
        Ok(if width == len {
            left
        } else {
            node(left, self.range(start + width, len - width)?)
        })
    }

    /// Prove inclusion of the one-based leaf position at a historical size.
    ///
    /// # Errors
    /// Requires `1 <= seq <= size <= self.size()`.
    pub fn inclusion_proof(&self, seq: u64, size: u64) -> Result<InclusionProof> {
        if seq == 0 || seq > size {
            return Err(Error::Argument("sequence outside tree"));
        }
        self.retained(seq)?;
        let mut proof = Vec::new();
        self.path(0, self.count(size)?, self.count(seq)? - 1, 1, &mut proof)?;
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
            return Err(Error::Argument("decreasing tree size"));
        }
        let mut proof = Vec::new();
        if prefix != 0 && prefix != size {
            // Start at the rightmost complete subtree of the old prefix.
            // If it is the entire prefix, its hash is already known.
            let width = 1 << prefix.trailing_zeros();
            if prefix != width {
                proof.push(self.range(prefix - width, width)?);
            }
            self.path(0, size, prefix - width, width, &mut proof)?;
        }
        Ok(ConsistencyProof(proof))
    }

    // Collect sibling hashes on the way back from the target subtree.
    fn path(
        &self,
        start: usize,
        len: usize,
        target: usize,
        width: usize,
        out: &mut Vec<Digest>,
    ) -> Result<()> {
        if len == width {
            return Ok(());
        }
        let split = 1 << (len - 1).ilog2();
        if target < start + split {
            self.path(start, split, target, width, out)?;
            out.push(self.range(start + split, len - split)?);
        } else {
            self.path(start + split, len - split, target, width, out)?;
            out.push(self.range(start, split)?);
        }
        Ok(())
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
    fn pruning_keeps_every_proof_at_or_after_the_cut() {
        let full = |size: u64| {
            let mut tree = Tree::default();
            for seq in 1..=size {
                tree.append(&seq.to_be_bytes());
            }
            tree
        };
        for cut in 1_u64..=33 {
            let mut frontier = crate::base::Frontier::default();
            for seq in 1..=cut {
                frontier.push(leaf(&seq.to_be_bytes()));
            }
            // Pruned in two steps, and rebuilt from the frontier.
            let mut pruned = full(cut + 9);
            pruned.prune(cut / 2);
            pruned.prune(cut);
            let mut rebuilt = Tree::from_frontier(cut, &frontier.roots);
            for seq in cut + 1..=cut + 9 {
                rebuilt.append(&seq.to_be_bytes());
            }
            let mut whole = full(cut + 9);
            for size in 40..=70 {
                for tree in [&mut whole, &mut pruned, &mut rebuilt] {
                    while tree.size() < size {
                        tree.append(&(tree.size() + 1).to_be_bytes());
                    }
                }
            }
            for tree in [&pruned, &rebuilt] {
                for size in cut..=whole.size() {
                    assert_eq!(tree.root(size).unwrap(), whole.root(size).unwrap());
                    for seq in cut + 1..=size {
                        assert_eq!(
                            tree.inclusion_proof(seq, size).unwrap(),
                            whole.inclusion_proof(seq, size).unwrap()
                        );
                    }
                    for old in cut..=size {
                        assert_eq!(
                            tree.consistency_proof(old, size).unwrap(),
                            whole.consistency_proof(old, size).unwrap()
                        );
                    }
                }
                assert!(matches!(
                    tree.inclusion_proof(cut, whole.size()),
                    Err(Error::Pruned { seq }) if seq == cut
                ));
                assert!(tree.write_index(Vec::new()).is_err());
            }
            pruned.truncate(cut + 1);
            assert_eq!(pruned.root(cut + 1).unwrap(), whole.root(cut + 1).unwrap());
            pruned.truncate(cut);
            assert_eq!(pruned.root(cut).unwrap(), whole.root(cut).unwrap());
            pruned.append(&(cut + 1).to_be_bytes());
            assert_eq!(pruned.root(cut + 1).unwrap(), whole.root(cut + 1).unwrap());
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
