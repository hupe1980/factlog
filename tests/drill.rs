//! The failover drill against real object stores. Run it with `scripts/drill.sh`.
//!
//! Per store: writer A appends batches under load, then goes silent mid-run (a crash or a
//! partition; it keeps its handle). Writer B takes over: the takeover time is measured. A
//! comes back and must be deposed. The journal must verify and hold every acknowledged
//! record exactly once.
//!
//! `FACTLOG_DRILL="minio=http://127.0.0.1:9000;seaweedfs=http://127.0.0.1:8333"`, with
//! `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `FACTLOG_DRILL_BUCKET` (default
//! `factlog`).

#![allow(clippy::cast_precision_loss)] // a rate for people to read

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use factlog::{Error, Fact, object::ObjectJournal};
use object_store::{
    ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload, aws::AmazonS3Builder, path::Path,
};

const LOAD: Duration = Duration::from_millis(1500);
const BATCH: usize = 10;

fn store(endpoint: &str) -> Arc<dyn ObjectStore> {
    let env = |key: &str, default: &str| std::env::var(key).unwrap_or_else(|_| default.into());
    Arc::new(
        AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name(env("FACTLOG_DRILL_BUCKET", "factlog"))
            .with_region("us-east-1")
            .with_access_key_id(env("AWS_ACCESS_KEY_ID", "factlog"))
            .with_secret_access_key(env("AWS_SECRET_ACCESS_KEY", "factlog-secret"))
            .with_allow_http(true)
            .build()
            .unwrap(),
    )
}

/// The store itself must refuse a second create: the premise of the whole backend.
async fn refuses_second_create(store: &Arc<dyn ObjectStore>, prefix: &str) -> bool {
    let path = Path::from(format!("{prefix}/probe"));
    let create = || PutOptions {
        mode: PutMode::Create,
        ..PutOptions::default()
    };
    store
        .put_opts(&path, PutPayload::from_static(b"1"), create())
        .await
        .unwrap();
    let second = store
        .put_opts(&path, PutPayload::from_static(b"2"), create())
        .await;
    let _ = store.delete(&path).await;
    matches!(
        second,
        Err(object_store::Error::AlreadyExists { .. } | object_store::Error::Precondition { .. })
    )
}

async fn drill(name: &str, endpoint: &str) {
    let store = store(endpoint);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let prefix = format!("drill/{name}-{nanos}");
    assert!(
        refuses_second_create(&store, &prefix).await,
        "{name}: the store accepts a second create; it cannot decide one writer"
    );

    // A: appends under load until it goes silent.
    let acknowledged = Arc::new(Mutex::new(Vec::<String>::new()));
    let silent = Arc::new(AtomicBool::new(false));
    let mut a = ObjectJournal::options()
        .create(true)
        .open(store.clone(), prefix.as_str())
        .await
        .unwrap();
    let load = {
        let (acknowledged, silent) = (acknowledged.clone(), silent.clone());
        tokio::spawn(async move {
            let mut batches = 0u64;
            while !silent.load(Ordering::Relaxed) {
                let ids: Vec<String> = (0..BATCH).map(|i| format!("a-{batches}-{i}")).collect();
                let facts = ids
                    .iter()
                    .map(|id| Fact::new("drill.fact", id.clone().into_bytes()));
                a.append_all(facts).await.unwrap();
                acknowledged.lock().unwrap().extend(ids);
                batches += 1;
            }
            (a, batches)
        })
    };
    tokio::time::sleep(LOAD).await;
    silent.store(true, Ordering::Relaxed);

    // B: takes over while A may still be mid-write.
    let start = Instant::now();
    let mut b = ObjectJournal::open(store.clone(), prefix.as_str())
        .await
        .unwrap();
    let opened = start.elapsed();
    b.append(Fact::new("drill.fact", b"b-0".to_vec()))
        .await
        .unwrap();
    let takeover = start.elapsed();
    acknowledged.lock().unwrap().push("b-0".into());

    // A comes back.
    let (mut a, batches) = load.await.unwrap();
    let revived = a.append(Fact::new("drill.fact", b"a-late".to_vec())).await;
    assert!(
        matches!(revived, Err(Error::Deposed { .. })),
        "{name}: the old writer was not deposed: {revived:?}"
    );

    // Exercise the real store's multi-buffer upload outside the takeover timer.
    assert_eq!(b.unmerged_segments() as u64, b.segments());
    let maintenance = Instant::now();
    assert_eq!(b.merge().await.unwrap(), Some((1, b.segments())));
    let merged = maintenance.elapsed();
    let reader = ObjectJournal::open_read_only(store.clone(), prefix.as_str())
        .await
        .unwrap();
    assert_eq!(reader.unmerged_segments(), 0);
    assert_eq!(reader.head(), b.head());
    #[cfg(feature = "transparency")]
    {
        let size = reader.head().seq;
        assert_eq!(reader.tree().size(), size);
        assert_eq!(
            reader.tree().root(size).unwrap(),
            b.tree().root(size).unwrap()
        );
        assert_eq!(
            a.tree().root(a.head().seq).unwrap(),
            b.tree().root(a.head().seq).unwrap()
        );
    }
    let mut seen: HashMap<String, u32> = HashMap::new();
    let mut records = reader.records().unwrap();
    while let Some(record) = records.next().await {
        *seen
            .entry(String::from_utf8(record.unwrap().into_body()).unwrap())
            .or_default() += 1;
    }
    let acknowledged = acknowledged.lock().unwrap();
    for id in acknowledged.iter() {
        assert_eq!(
            seen.get(id),
            Some(&1),
            "{name}: acknowledged {id} is not there exactly once"
        );
    }
    assert!(!seen.contains_key("a-late"));
    println!(
        "drill {name}: pass · {} acknowledged records in {} segments · A wrote {:.0} batches/s of {BATCH} · takeover {} ms (open {} ms) · old writer deposed · merge {} ms",
        acknowledged.len(),
        reader.segments(),
        batches as f64 / LOAD.as_secs_f64(),
        takeover.as_millis(),
        opened.as_millis(),
        merged.as_millis(),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs object stores; run scripts/drill.sh"]
async fn failover_drill() {
    let targets = std::env::var("FACTLOG_DRILL").expect("FACTLOG_DRILL=name=endpoint;…");
    for target in targets.split(';').filter(|t| !t.is_empty()) {
        let (name, endpoint) = target.split_once('=').expect("name=endpoint");
        drill(name, endpoint).await;
    }
}
