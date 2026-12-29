//! Finite and live reads from an applied journal.

use super::store::StateMachine;
use crate::{Error, Head, Record, fsutil::ReadFrom, journal::Cursor};
use futures_util::Stream;
use std::{fmt, io::Take, iter::FusedIterator};

/// A finite local read created by [`RaftJournal::records_after`](super::RaftJournal::records_after).
/// Drop a paused replay before reopening the node directory. Finishing the
/// replay or encountering a read error releases its handles immediately.
pub struct Replay {
    head: Head,
    active: Option<(StateMachine, Cursor<Take<ReadFrom>>)>,
}

impl Replay {
    pub(super) fn capture(state: &StateMachine, seq: u64) -> Result<Self, Error> {
        let (head, pinned) =
            state.with_journal(|journal| (journal.head(), journal.pin_after(seq)))?;
        let active = match pinned? {
            Some(pin) => Some((state.clone(), pin.open()?)),
            None => None,
        };
        Ok(Self { head, active })
    }

    /// The inclusive end of this pass, even if the node has since advanced.
    /// Persist it only after successfully processing all items.
    #[must_use]
    pub fn head(&self) -> Head {
        self.head
    }
}

impl fmt::Debug for Replay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replay")
            .field("head", &self.head)
            .finish_non_exhaustive()
    }
}

impl Iterator for Replay {
    type Item = Result<Record, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let (state, cursor) = self.active.as_mut()?;
        let tag = |seq| state.with_journal(|journal| journal.tag(seq)).ok()?;
        let record = cursor
            .read(self.head, tag, |_| {})
            .map(|(parsed, digest)| parsed.into_record(digest));
        if record.is_err() || cursor.seq() == self.head.seq {
            self.active = None;
        }
        Some(record)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self
            .active
            .as_ref()
            .map_or(0, |(_, cursor)| self.head.seq - cursor.seq());
        (0, usize::try_from(left).ok())
    }
}
impl FusedIterator for Replay {}

pub(super) fn follow(
    state: StateMachine,
    seq: u64,
) -> impl Stream<Item = Result<Record, Error>> + Send + 'static {
    let tip = state.tip();
    futures_util::stream::unfold(
        Some((state, tip, seq, None::<Replay>)),
        |active| async move {
            let (state, mut tip, after, mut replay) = active?;
            // A ready backlog otherwise never yields to the rest of the node.
            tokio::task::consume_budget().await;
            loop {
                if let Some(item) = replay.as_mut().and_then(Iterator::next) {
                    return match item {
                        Ok(record) => {
                            let seq = record.seq();
                            Some((Ok(record), Some((state, tip, seq, replay))))
                        }
                        Err(e) => Some((Err(e), None)),
                    };
                }
                // Mark before capture. A publish during the read wakes the next pass.
                let seen = *tip.borrow_and_update();
                if after < seen.head.seq {
                    match Replay::capture(&state, after) {
                        Ok(pass) => replay = Some(pass),
                        Err(e) => return Some((Err(e), None)),
                    }
                } else if seen.closed || tip.changed().await.is_err() {
                    return None;
                }
            }
        },
    )
}
