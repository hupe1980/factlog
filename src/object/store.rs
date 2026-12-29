//! Where a journal's objects lie under its prefix, and how they are written and read.

use std::{ops::Range, sync::Arc};

use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, TryStreamExt, stream};
use object_store::{
    GetOptions, ObjectMeta, ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload,
    path::Path,
};

use crate::{
    Digest, Error, MAX_CHUNK_BYTES, MAX_LINE_BYTES, MAX_SEGMENT_BYTES, digest::parse_hex32,
};

const SEGMENTS: &str = "segments";
const CHUNKS: &str = "chunks";
const BASES: &str = "bases";
/// Requests in flight at once.
pub(super) const REQUESTS: usize = 16;

/// What an object holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// One append, or nothing: a claim, or records pruned since.
    Segment,
    /// The bytes of a run of segments.
    Chunk,
    /// What a prune left of the segments up to `last`: the base and the records after it.
    Base(BaseId),
}

/// What the name of a base says besides the last segment it stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BaseId {
    /// The last dropped record.
    pub seq: u64,
    /// The term of the writer that pruned.
    pub term: u64,
    /// The digest of the base line.
    pub digest: Digest,
}

/// An object as a listing shows it; it stands for the segments `first..=last`.
#[derive(Debug, Clone)]
pub(super) struct Object {
    pub kind: Kind,
    pub path: Path,
    pub first: u64,
    pub last: u64,
    pub size: u64,
}

impl Object {
    /// Orders bases by age: a later one drops more.
    pub(super) fn rank(&self) -> (u64, Option<BaseId>) {
        match self.kind {
            Kind::Base(id) => (self.last, Some(id)),
            Kind::Segment | Kind::Chunk => (self.last, None),
        }
    }

    /// The largest size a reader accepts.
    pub(super) fn limit(&self) -> u64 {
        let limit = match self.kind {
            Kind::Segment => MAX_SEGMENT_BYTES,
            Kind::Chunk => MAX_CHUNK_BYTES,
            Kind::Base(_) => MAX_CHUNK_BYTES + MAX_LINE_BYTES,
        };
        limit as u64
    }
}

/// The bases in a listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Bases {
    /// Newest first: the last segment, the name and the size.
    found: Vec<(u64, BaseId, u64)>,
    /// Those whose dropped records are known to be gone.
    swept: Vec<(u64, BaseId)>,
}

// `BaseId` orders by what a later prune raises.
impl PartialOrd for BaseId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BaseId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let key = |id: &Self| (id.seq, id.term, *id.digest.as_bytes());
        key(self).cmp(&key(other))
    }
}

impl Bases {
    pub(super) fn newest_first<'a>(
        &'a self,
        layout: &'a Layout,
    ) -> impl Iterator<Item = Object> + 'a {
        self.found
            .iter()
            .map(|&(last, id, size)| layout.base(last, id, size))
    }

    /// The last segment and the name of the newest one.
    pub(super) fn newest(&self) -> Option<(u64, BaseId)> {
        self.found.first().map(|&(last, id, _)| (last, id))
    }

    /// Everything that belongs to a base older than this one.
    pub(super) fn before(&self, layout: &Layout, last: u64, id: BaseId) -> Vec<Path> {
        let bases = self.found.iter().map(|&(last, id, _)| (last, id, "jsonl"));
        let marks = self.swept.iter().map(|&(last, id)| (last, id, "swept"));
        bases
            .chain(marks)
            .filter(|&(l, i, _)| (l, i.seq) < (last, id.seq))
            .map(|(last, id, extension)| layout.base_path(last, id, extension))
            .collect()
    }

    pub(super) fn is_swept(&self, base: &Object) -> bool {
        matches!(base.kind, Kind::Base(id) if self.swept.contains(&(base.last, id)))
    }
}

pub(super) enum Put {
    Done,
    /// The store holds an object there already: another writer's, or this very one when the
    /// store client repeated a request whose answer it lost.
    Refused(object_store::Error),
    Failed(object_store::Error),
}

pub(super) enum Body {
    Complete(Bytes),
    /// Not the size the listing or the open saw, or an inconsistent response.
    Changed,
    Missing,
}

/// A store and the prefix of one journal in it.
#[derive(Clone)]
pub(super) struct Layout {
    pub store: Arc<dyn ObjectStore>,
    pub prefix: Path,
}

impl Layout {
    pub(super) fn dir(&self, name: &str) -> Path {
        self.prefix.clone().join(name)
    }

    pub(super) fn segment(&self, number: u64, size: u64) -> Object {
        Object {
            kind: Kind::Segment,
            path: self.dir(SEGMENTS).join(format!("{number:020}.jsonl")),
            first: number,
            last: number,
            size,
        }
    }

    pub(super) fn chunk(&self, first: u64, last: u64, size: u64) -> Object {
        Object {
            kind: Kind::Chunk,
            path: self
                .dir(CHUNKS)
                .join(format!("{first:020}-{last:020}.jsonl")),
            first,
            last,
            size,
        }
    }

    pub(super) fn base(&self, last: u64, id: BaseId, size: u64) -> Object {
        Object {
            kind: Kind::Base(id),
            path: self.base_path(last, id, "jsonl"),
            first: 1,
            last,
            size,
        }
    }

    fn base_path(&self, last: u64, id: BaseId, extension: &str) -> Path {
        self.dir(BASES).join(format!(
            "{last:020}-{:020}-{:020}-{}.{extension}",
            id.seq, id.term, id.digest
        ))
    }

    /// The empty object that says a base's dropped records are gone.
    pub(super) fn swept_path(&self, last: u64, id: BaseId) -> Path {
        self.base_path(last, id, "swept")
    }

    /// Writes an object that must not exist yet.
    pub(super) async fn create(&self, path: &Path, payload: PutPayload) -> Put {
        let options = PutOptions {
            mode: PutMode::Create,
            ..PutOptions::default()
        };
        match self.store.put_opts(path, payload, options).await {
            Ok(_) => Put::Done,
            Err(
                e @ (object_store::Error::AlreadyExists { .. }
                | object_store::Error::Precondition { .. }),
            ) => Put::Refused(e),
            Err(e) => Put::Failed(e),
        }
    }

    /// An object of any size the journal does not vouch for: a snapshot, a spool entry.
    pub(super) async fn fetch(&self, path: &Path) -> Result<Option<Vec<u8>>, Error> {
        match self.store.get(path).await {
            Ok(got) => Ok(Some(got.bytes().await.map_err(Error::Store)?.into())),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(Error::Store(e)),
        }
    }

    pub(super) async fn delete(&self, path: &Path) -> Result<(), Error> {
        match self.store.delete(path).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(Error::Store(e)),
        }
    }

    /// Objects under `dir` whose name `parse` understands and `path` reproduces.
    pub(super) async fn list<T>(
        &self,
        dir: &str,
        mut parse: impl FnMut(&str, &ObjectMeta) -> Option<(Path, T)>,
    ) -> Result<Vec<T>, Error> {
        let mut metas = self.store.list(Some(&self.dir(dir)));
        let mut all = Vec::new();
        while let Some(meta) = metas.try_next().await.map_err(Error::Store)? {
            let parsed = meta.location.filename().and_then(|name| parse(name, &meta));
            if let Some((_, item)) = parsed.filter(|(path, _)| *path == meta.location) {
                all.push(item);
            }
        }
        Ok(all)
    }

    /// The segments after number `after`, in order; at most `count` of them.
    pub(super) async fn segments(&self, after: u64, count: u64) -> Result<Vec<Object>, Error> {
        let dir = self.dir(SEGMENTS);
        let mut metas = if after == 0 {
            self.store.list(Some(&dir))
        } else {
            self.store
                .list_with_offset(Some(&dir), &self.segment(after, 0).path)
        };
        let until = after.saturating_add(count);
        let mut all = Vec::new();
        // Stores need not list in order, so only the count tells when all were seen.
        while (all.len() as u64) < count
            && let Some(meta) = metas.try_next().await.map_err(Error::Store)?
        {
            let number = meta.location.filename().and_then(segment_number);
            if let Some(number) = number.filter(|n| (after + 1..=until).contains(n)) {
                let segment = self.segment(number, meta.size);
                if segment.path == meta.location {
                    all.push(segment);
                }
            }
        }
        all.sort_unstable_by_key(|s| s.first);
        Ok(all)
    }

    /// One segment, asked for by name.
    pub(super) async fn find_segment(&self, number: u64) -> Result<Option<Object>, Error> {
        match self.store.head(&self.segment(number, 0).path).await {
            Ok(meta) => Ok(Some(self.segment(number, meta.size))),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(Error::Store(e)),
        }
    }

    /// Every chunk, in no order.
    pub(super) async fn chunks(&self) -> Result<Vec<Object>, Error> {
        self.list(CHUNKS, |name, meta| {
            let mut numbers = name.strip_suffix(".jsonl")?.split('-');
            let (first, last) = (number(numbers.next()?)?, number(numbers.next()?)?);
            let chunk = self.chunk(first, last, meta.size);
            (numbers.next().is_none() && 0 < first && first <= last)
                .then(|| (chunk.path.clone(), chunk))
        })
        .await
    }

    pub(super) async fn bases(&self) -> Result<Bases, Error> {
        let all = self
            .list(BASES, |name, meta| {
                let (stem, swept) = match name.strip_suffix(".swept") {
                    Some(stem) => (stem, true),
                    None => (name.strip_suffix(".jsonl")?, false),
                };
                let mut parts = stem.splitn(4, '-');
                let last = number(parts.next()?)?;
                let id = BaseId {
                    seq: number(parts.next()?)?,
                    term: number(parts.next()?)?,
                    digest: Digest::from_bytes(parse_hex32(parts.next()?.as_bytes())?),
                };
                let path = self.base_path(last, id, if swept { "swept" } else { "jsonl" });
                Some((path, (last, id, meta.size, swept)))
            })
            .await?;
        let mut bases = Bases::default();
        for (last, id, size, swept) in all {
            if swept {
                bases.swept.push((last, id));
            } else {
                bases.found.push((last, id, size));
            }
        }
        bases
            .found
            .sort_unstable_by_key(|&(last, id, _)| std::cmp::Reverse((last, id)));
        Ok(bases)
    }

    /// Reads a whole object whose size nobody knows, of at most `limit` bytes.
    pub(super) async fn read_any(&self, path: &Path, limit: usize) -> Result<Body, Error> {
        match self.store.get(path).await {
            Ok(got) if got.meta.size > limit as u64 || got.range != (0..got.meta.size) => {
                Ok(Body::Changed)
            }
            Ok(got) => collect(got).await,
            Err(object_store::Error::NotFound { .. }) => Ok(Body::Missing),
            Err(e) => Err(Error::Store(e)),
        }
    }

    /// Reads bytes of an object of the size it was listed with. A chunk that a later merge
    /// replaced is put together from its segments.
    pub(super) async fn read(&self, object: &Object, range: Range<u64>) -> Result<Body, Error> {
        match self.read_range(object, &range).await? {
            Body::Missing if object.kind == Kind::Chunk => self.read_parts(object, &range).await,
            body => Ok(body),
        }
    }

    async fn read_range(&self, object: &Object, range: &Range<u64>) -> Result<Body, Error> {
        if range.is_empty() {
            return Ok(Body::Complete(Bytes::new()));
        }
        let whole = *range == (0..object.size);
        let options = GetOptions {
            range: (!whole).then(|| range.clone().into()),
            ..GetOptions::default()
        };
        match self.store.get_opts(&object.path, options).await {
            Ok(got) if got.meta.size != object.size || got.range != *range => Ok(Body::Changed),
            Ok(got) => collect(got).await,
            Err(object_store::Error::NotFound { .. }) => Ok(Body::Missing),
            Err(e) => Err(Error::Store(e)),
        }
    }

    async fn read_parts(&self, chunk: &Object, range: &Range<u64>) -> Result<Body, Error> {
        let count = (chunk.last - chunk.first).saturating_add(1);
        let segments = self.segments(chunk.first - 1, count).await?;
        let size: u64 = segments.iter().map(|s| s.size).sum();
        if segments.len() as u64 != count || size != chunk.size {
            return Ok(Body::Changed);
        }
        let mut start = 0;
        let wanted: Vec<_> = segments
            .into_iter()
            .filter_map(|segment| {
                let from = range.start.max(start);
                let to = range.end.min(start + segment.size);
                let part = (from < to).then(|| (from - start)..(to - start));
                start += segment.size;
                part.map(|part| (segment, part))
            })
            .collect();
        let mut parts = stream::iter(wanted)
            .map(|(segment, part)| async move { self.read_range(&segment, &part).await })
            .buffered(REQUESTS);
        let mut bytes = BytesMut::new();
        while let Some(body) = parts.try_next().await? {
            match body {
                Body::Complete(part) => bytes.extend_from_slice(&part),
                other => return Ok(other),
            }
        }
        Ok(Body::Complete(bytes.freeze()))
    }
}

/// The body of a response, if it is as long as the response said.
async fn collect(got: object_store::GetResult) -> Result<Body, Error> {
    let Ok(size) = usize::try_from(got.range.end - got.range.start) else {
        return Ok(Body::Changed);
    };
    let mut fragments = got.into_stream();
    let mut bytes = BytesMut::new();
    while let Some(fragment) = fragments.try_next().await.map_err(Error::Store)? {
        if fragment.len() > size - bytes.len() {
            return Ok(Body::Changed);
        }
        if fragment.len() == size {
            // One fragment holds everything: no copy. Read on to see that none follows.
            while let Some(more) = fragments.try_next().await.map_err(Error::Store)? {
                if !more.is_empty() {
                    return Ok(Body::Changed);
                }
            }
            return Ok(Body::Complete(fragment));
        }
        if bytes.is_empty() {
            bytes.reserve(size);
        }
        bytes.extend_from_slice(&fragment);
    }
    if bytes.len() == size {
        Ok(Body::Complete(bytes.freeze()))
    } else {
        Ok(Body::Changed)
    }
}

/// `<20 digits>`.
fn number(text: &str) -> Option<u64> {
    (text.len() == 20 && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// `<20 digits>.jsonl`.
fn segment_number(name: &str) -> Option<u64> {
    number(name.strip_suffix(".jsonl")?)
}
