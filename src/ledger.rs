//! Owed deliveries: obligations in facts, outcomes as records, the queue rebuilt on open.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest as _, Sha256};

use crate::{
    Digest, Error, Fact, Reason,
    record::{Cursor, Parsed, valid_destination},
};

const DELIVERED: &str = "factlog.delivered";
const ABANDONED: &str = "factlog.abandoned";

/// How an owed delivery ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "raft", derive(serde::Serialize, serde::Deserialize))]
pub enum Outcome {
    /// The destination has it.
    Delivered,
    /// The caller gave up; the journal keeps that it did.
    Abandoned,
}

impl Outcome {
    fn kind(self) -> &'static str {
        match self {
            Outcome::Delivered => DELIVERED,
            Outcome::Abandoned => ABANDONED,
        }
    }
}

/// A delivery a fact owes and nobody has settled yet.
///
/// Send the record (see [`Journal::record`](crate::Journal::record)) with [`id`](Self::id) as
/// its idempotency key, then [`settle`](crate::Journal::settle) it. Delivery is at least
/// once: after a crash or a takeover an unsettled delivery is owed again, and the receiver
/// recognises it by the same id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Owed {
    seq: u64,
    to: String,
    kind: String,
    id: Digest,
}

impl Owed {
    pub(crate) fn new(seq: u64, to: String, kind: String, id: Digest) -> Owed {
        Owed { seq, to, kind, id }
    }

    /// The owing record.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The destination.
    #[must_use]
    pub fn to(&self) -> &str {
        &self.to
    }

    /// The owing record's kind.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The delivery's identity: SHA-256 of the record's digest, `/` and the destination.
    /// The same on every instance and after every restart; use it to deduplicate.
    #[must_use]
    pub fn id(&self) -> Digest {
        self.id
    }
}

/// Private proposal data. Only the canonical outcome is written to the journal.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "raft", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct Settlement {
    seq: u64,
    to: String,
    id: Digest,
    outcome: Outcome,
}

impl From<(Owed, Outcome)> for Settlement {
    fn from((owed, outcome): (Owed, Outcome)) -> Self {
        Self {
            seq: owed.seq,
            to: owed.to,
            id: owed.id,
            outcome,
        }
    }
}

/// What appending one fact does to the ledger.
pub(crate) enum Effect {
    Owe(Owed),
    Settle(u64, String),
}

/// The owed deliveries of a journal.
#[derive(Debug, Clone, Default)]
pub(crate) struct Ledger {
    owed: BTreeMap<(u64, String), Owed>,
    /// What changed since the last checkpoint, to roll back to it; `None` before the first.
    undo: Option<Vec<Undo>>,
}

#[derive(Debug, Clone)]
enum Undo {
    Inserted((u64, String)),
    Removed(Owed),
}

pub(crate) fn is_outcome_kind(kind: &[u8]) -> bool {
    kind == DELIVERED.as_bytes() || kind == ABANDONED.as_bytes()
}

/// The reserved kinds a journal may hold.
pub(crate) fn is_reserved_kind(kind: &[u8]) -> bool {
    is_outcome_kind(kind)
        || kind == crate::keys::SIGNED.as_bytes()
        || kind == crate::base::PRUNED.as_bytes()
}

fn identity(digest: &Digest, to: &str) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(digest.as_bytes());
    hasher.update(b"/");
    hasher.update(to.as_bytes());
    Digest::from_bytes(hasher.finalize().into())
}

fn outcome_body(seq: u64, to: &str) -> String {
    format!("{{\"seq\":{seq},\"to\":\"{to}\"}}")
}

/// The delivery an outcome body settles, if it is exactly `{"seq":N,"to":"…"}`.
fn parse_outcome_body(body: &[u8]) -> Option<(u64, String)> {
    let mut c = Cursor::new(body);
    c.literal(b"{\"seq\":", "").ok()?;
    let seq = c.number("").ok()?;
    c.literal(b",\"to\":\"", "").ok()?;
    let to = c.string("").ok()?;
    c.literal(b"}", "").ok()?;
    (c.rest().is_empty() && valid_destination(to))
        .then(|| (seq, String::from_utf8_lossy(to).into_owned()))
}

/// The outcome fact that settles `owed`.
pub(crate) fn outcome_fact(owed: &Owed, outcome: Outcome) -> Fact {
    Fact::outcome(
        outcome.kind(),
        outcome_body(owed.seq, &owed.to),
        (owed.seq, owed.to.clone()),
    )
}

/// What a checked fact appended at `seq` with `digest` does to the ledger.
pub(crate) fn effects(seq: u64, fact: &Fact, digest: &Digest) -> Vec<Effect> {
    if let Some((owing, to)) = &fact.settles {
        return vec![Effect::Settle(*owing, to.clone())];
    }
    fact.owes()
        .iter()
        .map(|to| {
            Effect::Owe(Owed {
                seq,
                to: to.clone(),
                kind: fact.kind().to_owned(),
                id: identity(digest, to),
            })
        })
        .collect()
}

impl Ledger {
    /// The deliveries owed at the base of a pruned journal.
    pub(crate) fn from_owed(owed: &[Owed]) -> Ledger {
        Ledger {
            owed: owed
                .iter()
                .map(|o| ((o.seq, o.to.clone()), o.clone()))
                .collect(),
            undo: None,
        }
    }

    /// The oldest record that still owes a delivery.
    pub(crate) fn oldest(&self) -> Option<u64> {
        self.owed.keys().next().map(|(seq, _)| *seq)
    }

    /// Applies a verified record; an outcome must settle something owed.
    pub(crate) fn apply(&mut self, record: &Parsed, digest: &Digest) -> Result<(), Reason> {
        if is_outcome_kind(record.kind.as_bytes()) {
            if !record.json {
                return Err(Reason::Reserved);
            }
            let key = parse_outcome_body(&record.body).ok_or(Reason::Reserved)?;
            let owed = self.owed.remove(&key).ok_or(Reason::NotOwed)?;
            self.log(Undo::Removed(owed));
            return Ok(());
        }
        for to in &record.owes {
            self.insert(Owed {
                seq: record.seq,
                to: to.clone(),
                kind: record.kind.clone(),
                id: identity(digest, to),
            });
        }
        Ok(())
    }

    fn insert(&mut self, owed: Owed) {
        let key = (owed.seq, owed.to.clone());
        self.owed.insert(key.clone(), owed);
        self.log(Undo::Inserted(key));
    }

    fn log(&mut self, undo: Undo) {
        if let Some(log) = &mut self.undo {
            log.push(undo);
        }
    }

    /// Marks the current state as the one [`rollback`](Self::rollback) returns to.
    pub(crate) fn checkpoint(&mut self) {
        self.undo = Some(Vec::new());
    }

    /// Undoes everything since the last checkpoint, or everything when there was none.
    pub(crate) fn rollback(&mut self) {
        match self.undo.take() {
            None => self.owed.clear(),
            Some(log) => {
                for undo in log.into_iter().rev() {
                    match undo {
                        Undo::Inserted(key) => {
                            self.owed.remove(&key);
                        }
                        Undo::Removed(owed) => {
                            self.owed.insert((owed.seq, owed.to.clone()), owed);
                        }
                    }
                }
                self.undo = Some(Vec::new());
            }
        }
    }

    /// Applies what the journal itself just wrote; it was checked before writing.
    pub(crate) fn commit(&mut self, effects: Vec<Effect>) {
        for effect in effects {
            match effect {
                Effect::Owe(owed) => self.insert(owed),
                Effect::Settle(seq, to) => {
                    if let Some(owed) = self.owed.remove(&(seq, to)) {
                        self.log(Undo::Removed(owed));
                    }
                }
            }
        }
    }

    pub(crate) fn into_owed(self) -> Vec<Owed> {
        self.owed.into_values().collect()
    }

    /// Owed deliveries, oldest first.
    pub(crate) fn owed(&self) -> Vec<Owed> {
        self.owed.values().cloned().collect()
    }

    /// The outcome facts for `items`, if every one is owed and none repeats.
    pub(crate) fn settlements(
        &self,
        items: impl IntoIterator<Item = (Owed, Outcome)>,
    ) -> Result<Vec<Fact>, Error> {
        self.outcomes(items.into_iter().map(Settlement::from))
    }

    fn resolve(&self, item: &Settlement, seen: &mut BTreeSet<Digest>) -> Result<&Owed, Error> {
        self.owed
            .get(&(item.seq, item.to.clone()))
            .filter(|owed| owed.id == item.id && seen.insert(item.id))
            .ok_or_else(|| Error::NotOwed {
                seq: item.seq,
                to: item.to.clone(),
            })
    }

    #[cfg(feature = "raft")]
    pub(crate) fn validate(&self, items: &[Settlement]) -> Result<(), Error> {
        let mut seen = BTreeSet::new();
        for item in items {
            self.resolve(item, &mut seen)?;
        }
        Ok(())
    }

    pub(crate) fn outcomes(
        &self,
        items: impl IntoIterator<Item = Settlement>,
    ) -> Result<Vec<Fact>, Error> {
        let mut seen = BTreeSet::new();
        items
            .into_iter()
            .map(|item| {
                let owed = self.resolve(&item, &mut seen)?;
                Ok(outcome_fact(owed, item.outcome))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_bodies_are_canonical() {
        assert_eq!(
            parse_outcome_body(br#"{"seq":3,"to":"mailer"}"#),
            Some((3, "mailer".into()))
        );
        for bad in [
            &br#"{"to":"mailer","seq":3}"#[..],
            br#"{"seq":3,"to":"mailer","x":1}"#,
            br#"{"seq":03,"to":"mailer"}"#,
            br#"{ "seq":3,"to":"mailer"}"#,
            br#"{"seq":3,"to":"has space"}"#,
            br#"{"seq":3,"to":"\u006dailer"}"#,
        ] {
            assert_eq!(
                parse_outcome_body(bad),
                None,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
