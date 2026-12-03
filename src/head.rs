//! The head: what a writer publishes so a cut tail shows.

use std::{fmt, str::FromStr};

use crate::{Digest, Error, digest::serde_via_str};

/// The sequence and digest of a journal's last record.
///
/// A chain proves nothing was changed, not that nothing was cut from the end. Publish the
/// head where the writer cannot rewrite it (another system, a ticket, a signed message),
/// and later [`Journal::check`](crate::Journal::check) a journal against it.
///
/// Its text form is `<seq>:<digest>`:
///
/// ```
/// # use factlog::{Digest, Head};
/// let head = Head { seq: 42, digest: Digest::of(b"line\n") };
/// let text = head.to_string();
/// assert!(text.starts_with("42:"));
/// assert_eq!(text.parse::<Head>()?, head);
/// # Ok::<(), factlog::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Head {
    /// The last record's sequence number; 0 for an empty journal.
    pub seq: u64,
    /// The last record's digest; [`Digest::ZERO`] for an empty journal.
    pub digest: Digest,
}

impl Head {
    /// The head of an empty journal.
    pub const EMPTY: Head = Head {
        seq: 0,
        digest: Digest::ZERO,
    };
}

impl fmt::Display for Head {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.seq, self.digest)
    }
}

impl FromStr for Head {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const WHAT: &str = "head (<seq>:<64 lowercase hex digits>)";
        let (seq, digest) = s.split_once(':').ok_or(Error::Parse(WHAT))?;
        let canonical = !seq.is_empty()
            && seq.bytes().all(|b| b.is_ascii_digit())
            && (seq == "0" || !seq.starts_with('0'));
        if !canonical {
            return Err(Error::Parse(WHAT));
        }
        Ok(Head {
            seq: seq.parse().map_err(|_| Error::Parse(WHAT))?,
            digest: digest.parse().map_err(|_| Error::Parse(WHAT))?,
        })
    }
}

serde_via_str!(Head);
