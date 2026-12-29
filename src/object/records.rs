//! Reading an object journal's records again, in ranges.

use std::{
    fmt,
    future::poll_fn,
    ops::Range,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes, buf::Reader};
use futures_util::{Stream, StreamExt, stream, stream::BoxStream};

use super::{ObjectJournal, store::REQUESTS};
use crate::{
    Error, Head, Record,
    base::Base,
    journal::{Cursor, Start},
    verify::Chain,
};

/// The most bytes one request reads, unless a single record is longer.
const RANGE: u64 = 4 << 20;

/// Records that one request reads.
struct Run {
    piece: usize,
    bytes: Range<u64>,
    last: u64,
}

/// The records of an object journal in order; see [`ObjectJournal::records`].
///
/// Each record is hashed again and checked against its link and against what the open
/// verified, so an object changed after the open fails instead of yielding forged records.
/// It is also a [`Stream`].
pub struct ObjectRecords<'a> {
    lines: Lines<'a>,
}

impl fmt::Debug for ObjectRecords<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectRecords").finish_non_exhaustive()
    }
}

impl ObjectRecords<'_> {
    pub(super) fn new(lines: Lines<'_>) -> ObjectRecords<'_> {
        ObjectRecords { lines }
    }

    /// The next record, or `None` at the head.
    pub async fn next(&mut self) -> Option<Result<Record, Error>> {
        StreamExt::next(self).await
    }
}

impl Stream for ObjectRecords<'_> {
    type Item = Result<Record, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let lines = &mut self.lines;
        let journal = lines.journal;
        let result = match ready!(lines.poll_cursor(cx)) {
            Ok(Some(cursor)) => cursor
                .read(journal.head(), |seq| journal.state.tag(seq), |_| {})
                .map(|(parsed, digest)| parsed.into_record(digest)),
            Ok(None) => return Poll::Ready(None),
            Err(e) => Err(e),
        };
        lines.done = result.is_err();
        Poll::Ready(Some(result))
    }
}

pub(super) type Source = Cursor<Reader<Bytes>>;

/// Lines read ahead in ranges and handed on in order.
pub(super) struct Lines<'a> {
    pub journal: &'a ObjectJournal,
    runs: BoxStream<'a, Result<(u64, Bytes), Error>>,
    /// Where the next run starts.
    start: Start,
    run: Option<(Source, u64)>,
    done: bool,
}

impl<'a> Lines<'a> {
    /// The records after `seq`, which is in `pruned..=head`, up to `until`.
    pub(super) fn new(journal: &'a ObjectJournal, seq: u64, until: u64) -> Lines<'a> {
        let state = &journal.state;
        let piece = state.pieces.get(state.piece_of(seq));
        let (start, first) = match (piece, state.index.get(state.position(seq))) {
            // Mid-piece: read the record before the first one, to check the place.
            (Some(piece), Some(entry)) if seq > state.replay.start().seq => {
                if piece.end.seq == seq {
                    let chain = Chain {
                        head: piece.end,
                        term: piece.term,
                    };
                    (Start::Chain(0, chain), seq + 1)
                } else {
                    (Start::Record(seq, *entry), seq)
                }
            }
            _ => {
                let base = state.replay.base.as_ref();
                let chain = base.map_or(Chain::EMPTY, |(base, _)| Base::chain(base));
                (Start::Chain(0, chain), seq + 1)
            }
        };
        let runs = if seq < until {
            runs(journal, first, until)
        } else {
            Vec::new()
        };
        let runs = stream::iter(runs)
            .map(move |run| async move {
                let piece = &journal.state.pieces[run.piece];
                let bytes: Bytes = journal.fetch(piece, run.bytes).await?;
                Ok((run.last, bytes))
            })
            .buffered(REQUESTS)
            .boxed();
        Lines {
            journal,
            runs,
            start,
            run: None,
            done: false,
        }
    }

    /// Calls `each` with a cursor before every record.
    pub(super) async fn for_each(
        mut self,
        mut each: impl FnMut(&mut Source) -> Result<(), Error>,
    ) -> Result<(), Error> {
        poll_fn(|cx| {
            while let Some(cursor) = ready!(self.poll_cursor(cx))? {
                each(cursor)?;
            }
            Poll::Ready(Ok(()))
        })
        .await
    }

    /// A cursor with a record left, or `None` after the last.
    pub(super) fn poll_cursor(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<&mut Source>, Error>> {
        while !self.done {
            if let Some((cursor, last)) = &self.run {
                if cursor.seq() < *last {
                    break;
                }
                self.start = Start::Chain(0, cursor.chain());
            }
            match ready!(self.runs.poll_next_unpin(cx)) {
                Some(run) => {
                    let (last, bytes) = run?;
                    self.run = Some((Cursor::new(bytes.reader(), self.start)?, last));
                }
                None => self.done = true,
            }
        }
        let run = self.run.as_mut().filter(|_| !self.done);
        Poll::Ready(Ok(run.map(|(cursor, _)| cursor)))
    }
}

/// Splits the records `from..=until` into requests.
fn runs(journal: &ObjectJournal, mut from: u64, until: u64) -> Vec<Run> {
    let state = &journal.state;
    let mut runs = Vec::new();
    let mut at = state.piece_of(from);
    while from <= until
        && let Some(piece) = state.pieces.get(at)
    {
        let last = piece.end.seq.min(until);
        while from <= last {
            let start = state.offset(piece, from);
            let entries = &state.index[state.position(from)..=state.position(last)];
            // The first record, and those after it that end within the range.
            let fits = entries.partition_point(|entry| entry.offset - start <= RANGE);
            let end = if fits == entries.len() && state.offset(piece, last + 1) - start <= RANGE {
                last
            } else {
                (from + fits as u64).saturating_sub(2).max(from)
            };
            runs.push(Run {
                piece: at,
                bytes: start..state.offset(piece, end + 1),
                last: end,
            });
            from = end + 1;
        }
        at += 1;
    }
    runs
}

/// The head at `seq`, if that is where a piece ends or the journal was cut.
pub(super) fn known_head(journal: &ObjectJournal, seq: u64) -> Option<Head> {
    let state = &journal.state;
    let pruned = state.replay.start();
    if seq == pruned.seq {
        return Some(pruned);
    }
    state
        .pieces
        .get(state.piece_of(seq))
        .map(|piece| piece.end)
        .filter(|end| end.seq == seq)
}
