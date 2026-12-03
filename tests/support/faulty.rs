//! An in-memory object store that fails, loses and delays on purpose, deterministically.

#![allow(dead_code)]

use std::{
    fmt,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use futures_util::stream::BoxStream;
use object_store::{
    CopyOptions, GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    PutMode, PutMultipartOptions, PutOptions, PutPayload, PutResult, Result, memory::InMemory,
    path::Path,
};

/// What goes wrong, in per mille, and when.
#[derive(Debug, Clone, Default)]
pub struct Faults {
    /// A put fails without being applied.
    pub put_lost: u32,
    /// A put is applied, then reports an error: an unknown outcome.
    pub put_unacknowledged: u32,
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
}

pub struct Faulty {
    inner: InMemory,
    state: Mutex<(u64, Faults)>,
    gets: std::sync::atomic::AtomicU64,
}

impl Faulty {
    pub fn new(seed: u64, faults: Faults) -> Arc<Faulty> {
        Arc::new(Faulty {
            inner: InMemory::new(),
            state: Mutex::new((seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1, faults)),
            gets: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub fn set(&self, faults: Faults) {
        self.state.lock().unwrap().1 = faults;
    }

    /// Objects read so far, and reset the count.
    pub fn take_gets(&self) -> u64 {
        self.gets.swap(0, std::sync::atomic::Ordering::Relaxed)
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
        let faults = self.faults();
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
        let result = self.inner.put_opts(location, payload, opts).await;
        if faults.hang_next_put {
            self.state.lock().unwrap().1.hang_next_put = false;
            std::future::pending::<()>().await;
        }
        if result.is_ok() && self.roll() < faults.put_unacknowledged {
            return Err(Self::generic("unacknowledged put"));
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
        self.stall().await;
        if self.roll() < self.faults().read_fails {
            return Err(Self::generic("failed get"));
        }
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, Result<Path>>,
    ) -> BoxStream<'static, Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, Result<ObjectMeta>> {
        if self.roll() < self.faults().read_fails {
            return Box::pin(futures_util::stream::once(async {
                Err(Self::generic("failed list"))
            }));
        }
        self.inner.list(prefix)
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(&self, from: &Path, to: &Path, options: CopyOptions) -> Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}
