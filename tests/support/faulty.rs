//! An in-memory object store that fails, loses and delays on purpose, deterministically.

#![allow(dead_code)]

use std::{
    fmt,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use futures_util::{StreamExt, future::BoxFuture, stream::BoxStream};
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    PutMode, PutMultipartOptions, PutOptions, PutPayload, PutResult, Result, memory::InMemory,
    path::Path,
};

/// What goes wrong, in per mille, and when.
#[derive(Debug, Clone, Default)]
pub struct Faults {
    /// Fixed delay per GET and PUT in the maintenance timing trial.
    pub latency: std::time::Duration,
    /// Return a mismatched full-body response for read verification tests.
    pub bad_get: Option<&'static str>,
    /// A put fails without being applied.
    pub put_lost: u32,
    /// A put is applied, then reports an error: an unknown outcome.
    pub put_unacknowledged: u32,
    /// A put is applied, then refused: a store client that repeated a create whose answer it
    /// lost.
    pub put_repeated: u32,
    /// A put fails, and is applied some calls later: a request that was still on its way.
    pub put_late: u32,
    /// A get or list fails.
    pub read_fails: u32,
    /// Up to this many scheduler yields before each call: interleavings and stalls.
    pub max_yields: u32,
    /// Create behaves as overwrite: a store that ignores If-None-Match.
    pub ignore_create: bool,
    /// Every create is refused, as if another writer always got there first.
    pub refuse_creates: bool,
    /// The next put is applied, then never returns.
    pub hang_next_put: bool,
    /// Puts to paths containing this fail.
    pub fail_puts_to: Option<&'static str>,
    /// After this many more puts and deletes, every one fails.
    pub writes_left: Option<u32>,
    /// Listings leave out the object with this end of its path.
    pub unlisted: Option<&'static str>,
}

pub struct Faulty {
    inner: InMemory,
    third_read: tokio::sync::Notify,
    state: Mutex<(u64, Faults)>,
    gets: std::sync::atomic::AtomicU64,
    bytes: std::sync::atomic::AtomicU64,
    late: Mutex<Vec<(u32, Path, PutPayload, PutOptions)>>,
    before_put: Mutex<Option<BoxFuture<'static, ()>>>,
}

impl Faulty {
    pub fn new(seed: u64, faults: Faults) -> Arc<Faulty> {
        Arc::new(Faulty {
            inner: InMemory::new(),
            third_read: tokio::sync::Notify::new(),
            state: Mutex::new((seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1, faults)),
            gets: std::sync::atomic::AtomicU64::new(0),
            bytes: std::sync::atomic::AtomicU64::new(0),
            late: Mutex::default(),
            before_put: Mutex::default(),
        })
    }

    pub fn set(&self, faults: Faults) {
        self.state.lock().unwrap().1 = faults;
    }

    /// Objects read so far, and reset the count.
    pub fn take_gets(&self) -> u64 {
        self.gets.swap(0, std::sync::atomic::Ordering::Relaxed)
    }

    /// Bytes read so far, and reset the count.
    pub fn take_bytes(&self) -> u64 {
        self.bytes.swap(0, std::sync::atomic::Ordering::Relaxed)
    }

    /// Runs `act` when the next put arrives, before it is applied.
    pub fn before_next_put(&self, act: impl Future<Output = ()> + Send + 'static) {
        *self.before_put.lock().unwrap() = Some(Box::pin(act));
    }

    /// Whether one more put or delete goes through.
    fn spend_write(&self) -> bool {
        match &mut self.state.lock().unwrap().1.writes_left {
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
            None => true,
        }
    }

    /// Applies the late puts whose time has come, or `all` of them.
    pub async fn deliver(&self, all: bool) {
        let due: Vec<_> = {
            let mut late = self.late.lock().unwrap();
            for put in late.iter_mut() {
                put.0 = put.0.saturating_sub(1);
            }
            let (due, rest) = late.drain(..).partition(|put| all || put.0 == 0);
            *late = rest;
            due
        };
        for (_, path, payload, options) in due {
            let _ = self.inner.put_opts(&path, payload, options).await;
        }
    }

    pub fn inner(&self) -> &InMemory {
        &self.inner
    }

    /// A deterministic draw in 0..1000.
    fn roll(&self) -> u32 {
        let mut state = self.state.lock().unwrap();
        let mut x = state.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        state.0 = x;
        (x % 1000) as u32
    }

    fn faults(&self) -> Faults {
        self.state.lock().unwrap().1.clone()
    }

    async fn stall(&self) {
        let max = self.faults().max_yields;
        if max > 0 {
            for _ in 0..self.roll() % (max + 1) {
                tokio::task::yield_now().await;
            }
        }
    }

    fn generic(what: &str) -> object_store::Error {
        object_store::Error::Generic {
            store: "faulty",
            source: format!("injected: {what}").into(),
        }
    }
}

impl fmt::Display for Faulty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Faulty")
    }
}

impl fmt::Debug for Faulty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Faulty")
    }
}

#[async_trait]
impl ObjectStore for Faulty {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        mut opts: PutOptions,
    ) -> Result<PutResult> {
        self.stall().await;
        self.deliver(false).await;
        let act = self.before_put.lock().unwrap().take();
        if let Some(act) = act {
            act.await;
        }
        if !self.spend_write() {
            return Err(Self::generic("no writes left"));
        }
        let faults = self.faults();
        if !faults.latency.is_zero() {
            tokio::time::sleep(faults.latency).await;
        }
        if faults.refuse_creates && opts.mode == PutMode::Create {
            return Err(object_store::Error::AlreadyExists {
                path: location.to_string(),
                source: "injected: refused".into(),
            });
        }
        if faults
            .fail_puts_to
            .is_some_and(|part| location.as_ref().contains(part))
        {
            return Err(Self::generic("failed put"));
        }
        if faults.ignore_create {
            opts.mode = PutMode::Overwrite;
        }
        if self.roll() < faults.put_lost {
            return Err(Self::generic("lost put"));
        }
        if self.roll() < faults.put_late {
            let calls = 1 + self.roll() % 20;
            let put = (calls, location.clone(), payload, opts);
            self.late.lock().unwrap().push(put);
            return Err(Self::generic("late put"));
        }
        let result = self.inner.put_opts(location, payload, opts).await;
        if faults.hang_next_put {
            self.state.lock().unwrap().1.hang_next_put = false;
            std::future::pending::<()>().await;
        }
        if result.is_ok() && self.roll() < faults.put_unacknowledged {
            return Err(Self::generic("unacknowledged put"));
        }
        if result.is_ok() && self.roll() < faults.put_repeated {
            return Err(object_store::Error::AlreadyExists {
                path: location.to_string(),
                source: "injected: repeated".into(),
            });
        }
        self.stall().await;
        result
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> Result<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(&self, location: &Path, options: GetOptions) -> Result<GetResult> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let latency = self.faults().latency;
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
        if matches!(self.faults().bad_get, Some("stall" | "large"))
            && location.as_ref().ends_with("00000000000000000002.jsonl")
        {
            std::future::pending::<()>().await;
        }
        self.stall().await;
        if self.roll() < self.faults().read_fails {
            return Err(Self::generic("failed get"));
        }
        let mut got = self.inner.get_opts(location, options).await?;
        self.bytes.fetch_add(
            got.range.end - got.range.start,
            std::sync::atomic::Ordering::Relaxed,
        );
        if self.faults().bad_get == Some("reverse") {
            if location.as_ref().ends_with("00000000000000000002.jsonl") {
                self.third_read.notified().await;
            }
            if location.as_ref().ends_with("00000000000000000003.jsonl") {
                self.third_read.notify_one();
            }
        }
        match self.faults().bad_get {
            Some("size") => got.meta.size += 1,
            Some("range") => got.range.start += 1,
            Some("short" | "long") => {
                let mut bytes = self
                    .inner
                    .get_opts(location, GetOptions::default())
                    .await?
                    .bytes()
                    .await?
                    .to_vec();
                if self.faults().bad_get == Some("short") {
                    bytes.pop();
                } else {
                    bytes.push(1);
                }
                let mut response = got;
                response.payload = object_store::GetResultPayload::Stream(Box::pin(
                    futures_util::stream::once(async move { Ok(bytes.into()) }),
                ));
                return Ok(response);
            }
            _ => {}
        }
        Ok(got)
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, Result<Path>>,
    ) -> BoxStream<'static, Result<Path>> {
        let allowed = self.spend_write();
        if !allowed {
            return Box::pin(futures_util::stream::once(async {
                Err(Self::generic("no writes left"))
            }));
        }
        self.inner.delete_stream(locations)
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, Result<ObjectMeta>> {
        if self.roll() < self.faults().read_fails {
            return Box::pin(futures_util::stream::once(async {
                Err(Self::generic("failed list"))
            }));
        }
        let unlisted = self.faults().unlisted;
        let list = self.inner.list(prefix).filter(move |meta| {
            let listed = !matches!((meta, unlisted), (Ok(meta), Some(end)) if meta.location.as_ref().ends_with(end));
            std::future::ready(listed)
        });
        if self.faults().bad_get == Some("large") {
            use futures_util::TryStreamExt;
            return Box::pin(list.map_ok(|mut meta| {
                if meta.size > 0 {
                    meta.size = factlog::MAX_SEGMENT_BYTES as u64;
                }
                meta
            }));
        }
        Box::pin(list)
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}
