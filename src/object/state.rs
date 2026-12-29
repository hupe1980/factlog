//! What an open verified: the pieces of the journal, their records and the replay.

use std::ops::Range;

use bytes::Bytes;
use futures_util::{StreamExt, stream};

use super::store::{Bases, Body, Kind, Layout, Object, REQUESTS};
use crate::{
    Digest, Error, Head, MAX_CHUNK_BYTES, MAX_LINE_BYTES, Reason,
    journal::Entry,
    keys::Trust,
    verify::{self, Replay},
};

/// Bytes held at once while opening.
const READ_BYTES: u64 = 256 << 20;
/// How often a load starts over when another writer prunes meanwhile.
const MAX_LOADS: usize = 8;

/// A verified object of the journal.
#[derive(Clone)]
pub(super) struct Piece {
    pub object: Object,
    /// The head after it (the previous head for an empty segment).
    pub end: Head,
    /// The term of the last record up to and including it.
    pub term: u64,
}

pub(super) struct State {
    pub replay: Replay,
    /// In journal order, without a gap between the segments they stand for.
    pub pieces: Vec<Piece>,
    /// Every record kept: its offset in its piece and the first bytes of its digest.
    pub index: Vec<Entry>,
    #[cfg(feature = "transparency")]
    pub tree: crate::transparency::Tree,
    /// Chunks the listing showed that the journal does not need.
    pub spare: Vec<Object>,
    /// Records after the last trusted signature that were read and left out.
    pub left_out: u64,
}

impl State {
    pub(super) fn new(trust: Trust) -> State {
        State {
            replay: Replay::new(trust),
            pieces: Vec::new(),
            index: Vec::new(),
            #[cfg(feature = "transparency")]
            tree: crate::transparency::Tree::default(),
            spare: Vec::new(),
            left_out: 0,
        }
    }

    pub(super) fn head(&self) -> Head {
        self.replay.chain.head
    }

    /// The number of the last segment.
    pub(super) fn last_segment(&self) -> u64 {
        self.pieces.last().map_or(0, |p| p.object.last)
    }

    /// The object that holds the base, if the journal was pruned.
    pub(super) fn base(&self) -> Option<&Object> {
        self.pieces
            .first()
            .map(|p| &p.object)
            .filter(|o| matches!(o.kind, Kind::Base(_)))
    }

    /// Brings the state up to what the store holds now, from the newest base on. With
    /// `signed_only`, records after the last signature are left out. After an error the
    /// state is as it was.
    pub(super) async fn load(
        &mut self,
        layout: &Layout,
        signed_only: bool,
    ) -> Result<Bases, Error> {
        // The bases seen when a load failed, and how often it did with these.
        let mut failed: Option<(Bases, u8, Error)> = None;
        for _ in 0..MAX_LOADS {
            let bases = layout.bases().await?;
            let times = match failed.take() {
                Some((seen, ..)) if seen != bases => 0,
                // A base that no record confirmed at first can be the current one by now.
                Some((_, times, e)) if times > 1 || bases.newest().is_none() => return Err(e),
                Some((_, times, _)) => times,
                None => 0,
            };
            match self.load_from(layout, &bases, signed_only).await {
                Ok(()) => return Ok(bases),
                // A prune may have moved the records while they were read.
                Err(e @ Error::Broken { .. }) => failed = Some((bases, times + 1, e)),
                Err(e) => return Err(e),
            }
        }
        Err(Error::Busy)
    }

    async fn load_from(
        &mut self,
        layout: &Layout,
        bases: &Bases,
        signed_only: bool,
    ) -> Result<(), Error> {
        let mut refused = None;
        for base in bases.newest_first(layout) {
            // The same piece can be cut again further on, under the same last segment.
            if self.base().is_some_and(|own| own.rank() >= base.rank()) {
                break;
            }
            let mut state = State::new(self.replay.trust.clone());
            match state.extend(layout, Some(base), signed_only).await {
                Ok(()) => {
                    *self = state;
                    return Ok(());
                }
                // Not announced, or not in the part of the journal this reader accepts.
                Err(e @ Error::Broken { .. }) => {
                    refused.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        match self.extend(layout, None, signed_only).await {
            // The records before the base are gone, so the base is what is wrong.
            Err(
                e @ Error::Broken {
                    reason: Reason::Sequence { .. },
                    ..
                },
            ) => Err(refused.unwrap_or(e)),
            other => other,
        }
    }

    /// Reads what follows the verified pieces, or everything from `base` on.
    async fn extend(
        &mut self,
        layout: &Layout,
        base: Option<Object>,
        signed_only: bool,
    ) -> Result<(), Error> {
        let mark = self.replay.mark();
        let (pieces, index) = (self.pieces.len(), self.index.len());
        let mut result = self.read_new(layout, base).await;
        if result.is_ok() {
            self.left_out = if signed_only { self.cut() } else { 0 };
            result = self.replay.check_base();
        }
        if result.is_err() {
            self.replay.reset(mark);
            self.pieces.truncate(pieces);
            self.index.truncate(index);
            #[cfg(feature = "transparency")]
            self.tree.truncate(self.replay.chain.head.seq);
        }
        result
    }

    /// Ends the journal at the last signature. Returns how many records that leaves out.
    fn cut(&mut self) -> u64 {
        let unsigned = self.replay.unsigned();
        if unsigned > 0 {
            let end = self.replay.cut().head.seq;
            self.pieces.retain(|p| p.end.seq <= end);
            let keep = usize::try_from(end - self.replay.start().seq);
            self.index.truncate(keep.unwrap_or(usize::MAX));
            #[cfg(feature = "transparency")]
            self.tree.truncate(end);
        }
        unsigned
    }

    async fn read_new(&mut self, layout: &Layout, base: Option<Object>) -> Result<(), Error> {
        let known = base.as_ref().map_or(self.last_segment(), |b| b.last);
        let chunks = layout.chunks().await?;
        let (chunks, spare) = fewest(chunks, known);
        if self.pieces.is_empty() {
            self.spare = spare;
        }
        // One listing from the first segment no chunk holds.
        let mut covered = known;
        for chunk in &chunks {
            if covered.checked_add(1) != Some(chunk.first) {
                break;
            }
            covered = chunk.last;
        }
        let mut found = layout.segments(covered, u64::MAX).await?;
        found.retain(|segment| {
            let next = chunks.partition_point(|c| c.last < segment.first);
            chunks.get(next).is_none_or(|c| segment.first < c.first)
        });
        found.extend(chunks);
        found.extend(base.clone());
        found.sort_unstable_by_key(|o| o.first);

        let mut covered = if base.is_some() { 0 } else { known };
        let mut wanted = Vec::with_capacity(found.len());
        let mut defect = None;
        'found: for object in found {
            loop {
                let number = covered.checked_add(1).ok_or(Error::Exhausted)?;
                if object.first <= number {
                    break;
                }
                // A listing that spans pages can show a segment and miss one written
                // before it.
                let Some(segment) = layout.find_segment(number).await? else {
                    defect = Some(Reason::MissingSegment { number });
                    break 'found;
                };
                covered = number;
                wanted.push(segment);
            }
            if object.size > object.limit() {
                defect = Some(Reason::SegmentTooLarge {
                    number: object.first,
                });
                break;
            }
            covered = object.last;
            wanted.push(object);
        }
        // Verify every piece up to the first defect, so the error names the record after
        // the last good one.
        self.read_pieces(layout, wanted).await?;
        match defect {
            Some(reason) => Err(Error::Broken {
                seq: self.head().seq + 1,
                reason,
            }),
            None => Ok(()),
        }
    }

    async fn read_pieces(&mut self, layout: &Layout, objects: Vec<Object>) -> Result<(), Error> {
        let mut objects = objects.into_iter().peekable();
        let mut bodies = stream::FuturesOrdered::new();
        let mut available = READ_BYTES;
        loop {
            // Bodies wait for their turn, so they count until verification dropped them.
            while bodies.len() < REQUESTS
                && let Some(object) = objects.next_if(|o| o.size <= available)
            {
                available -= object.size;
                bodies.push_back(async move {
                    let body = layout.read(&object, 0..object.size).await;
                    (object, body)
                });
            }
            let Some((object, body)) = bodies.next().await else {
                return Ok(());
            };
            available += object.size;
            let reason = match body? {
                Body::Complete(bytes) => {
                    self.accept(object, &bytes)?;
                    continue;
                }
                Body::Missing => Reason::MissingSegment {
                    number: object.first,
                },
                Body::Changed => Reason::Changed,
            };
            return Err(Error::Broken {
                seq: self.head().seq + 1,
                reason,
            });
        }
    }

    /// Verifies a piece onto the journal.
    fn accept(&mut self, object: Object, bytes: &Bytes) -> Result<(), Error> {
        let mut start = 0;
        if let Kind::Base(id) = object.kind {
            start = memchr::memchr(b'\n', bytes).map_or(0, |i| i + 1);
            let line = &bytes[..start];
            if start == 0 || start > MAX_LINE_BYTES || Digest::of(line) != id.digest {
                return Err(Error::Broken {
                    seq: 1,
                    reason: Reason::Base,
                });
            }
            self.replay.announcer = Some(id.term);
            self.replay.start_at(line)?;
            #[cfg(feature = "transparency")]
            if let Some((base, _)) = &self.replay.base {
                self.tree = crate::transparency::Tree::from_frontier(base.head.seq, &base.tree);
            }
        }
        let records = &bytes[start..];
        let before = self.head().seq;
        let index = &mut self.index;
        verify::segment(records, &mut self.replay, |offset, digest| {
            index.push(Entry {
                offset: start as u64 + offset,
                tag: digest.tag(),
            });
        })?;
        // A signing writer ends its segment with the signature; records after the last
        // signature inside one atomic piece were written by no trusted writer.
        if let Some(seal) = self.replay.seal
            && seal.head.seq > before
            && seal.head != self.head()
        {
            return Err(Error::Broken {
                seq: seal.head.seq + 1,
                reason: Reason::Unsigned,
            });
        }
        #[cfg(feature = "transparency")]
        self.tree.append_batch(records);
        self.pieces.push(Piece {
            object,
            end: self.replay.chain.head,
            term: self.replay.chain.term,
        });
        Ok(())
    }

    /// The place of a record that is kept in the index.
    pub(super) fn position(&self, seq: u64) -> usize {
        let kept = seq.saturating_sub(self.replay.start().seq + 1);
        usize::try_from(kept).unwrap_or(usize::MAX)
    }

    pub(super) fn tag(&self, seq: u64) -> Option<[u8; 8]> {
        self.index.get(self.position(seq)).map(|entry| entry.tag)
    }

    /// Counts the offsets of a run of pieces from the start of the first.
    pub(super) fn join(&mut self, pieces: Range<usize>) {
        let mut from = self.position(self.first_of(pieces.start));
        let mut start = 0;
        for piece in &self.pieces[pieces] {
            let to = self.position(piece.end.seq + 1);
            for entry in &mut self.index[from..to] {
                entry.offset += start;
            }
            from = to;
            start += piece.object.size;
        }
    }

    /// The first record of a piece.
    pub(super) fn first_of(&self, piece: usize) -> u64 {
        let before = piece.checked_sub(1).and_then(|i| self.pieces.get(i));
        before.map_or(self.replay.start().seq, |p| p.end.seq) + 1
    }

    /// The piece that holds a record.
    pub(super) fn piece_of(&self, seq: u64) -> usize {
        self.pieces.partition_point(|p| p.end.seq < seq)
    }

    /// Where a record of `piece`, or the one that would follow its last, starts.
    pub(super) fn offset(&self, piece: &Piece, seq: u64) -> u64 {
        if seq > piece.end.seq {
            return piece.object.size;
        }
        self.index
            .get(self.position(seq))
            .map_or(piece.object.size, |entry| entry.offset)
    }
}

/// The chunks to read after segment `known` so that a reader fetches the fewest objects,
/// in order, and those to leave.
fn fewest(mut chunks: Vec<Object>, known: u64) -> (Vec<Object>, Vec<Object>) {
    struct Step {
        last: u64,
        /// Objects saved up to here, against reading every segment.
        saved: u64,
        chunk: usize,
        before: Option<usize>,
    }
    chunks.sort_unstable_by_key(|c| c.last);
    // Ends with ever more saved: the last one before a chunk is the best to come from.
    let mut steps: Vec<Step> = Vec::new();
    for (chunk, c) in chunks.iter().enumerate() {
        if c.first <= known || c.size > MAX_CHUNK_BYTES as u64 {
            continue;
        }
        let before = steps.partition_point(|s| s.last < c.first).checked_sub(1);
        let step = Step {
            last: c.last,
            saved: before.map_or(0, |i| steps[i].saved) + (c.last - c.first),
            chunk,
            before,
        };
        if step.saved > steps.last().map_or(0, |s| s.saved) {
            steps.push(step);
        }
    }
    let mut used = vec![false; chunks.len()];
    let mut at = steps.len().checked_sub(1);
    while let Some(step) = at.map(|i| &steps[i]) {
        used[step.chunk] = true;
        at = step.before;
    }
    let mut used = used.into_iter();
    chunks
        .into_iter()
        .partition(|_| used.next().unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chosen(chunks: &[(u64, u64)], known: u64) -> Vec<(u64, u64)> {
        let layout = Layout {
            store: std::sync::Arc::new(object_store::memory::InMemory::new()),
            prefix: "p".into(),
        };
        let chunks = chunks
            .iter()
            .map(|&(first, last)| layout.chunk(first, last, 1))
            .collect();
        fewest(chunks, known)
            .0
            .iter()
            .map(|c| (c.first, c.last))
            .collect()
    }

    #[test]
    fn a_late_overlapping_chunk_never_hides_better_ones() {
        // 1-15 came late: reading it leaves 16-211 as segments.
        let chunks = [(1, 10), (1, 15), (11, 211), (212, 411)];
        assert_eq!(chosen(&chunks, 0), [(1, 10), (11, 211), (212, 411)]);
        assert_eq!(chosen(&chunks, 10), [(11, 211), (212, 411)]);
        assert_eq!(chosen(&chunks, 11), [(212, 411)]);
        assert_eq!(chosen(&chunks, 411), []);
    }

    #[test]
    fn merged_chunks_win_over_the_ones_they_replace() {
        let chunks = [(1, 4), (5, 8), (1, 8), (9, 12), (3, 12)];
        assert_eq!(chosen(&chunks, 0), [(1, 8), (9, 12)]);
        assert_eq!(chosen(&[(5, 5)], 0), [], "one segment saves nothing");
        assert_eq!(chosen(&[(1, u64::MAX)], 0), [(1, u64::MAX)]);
    }
}
