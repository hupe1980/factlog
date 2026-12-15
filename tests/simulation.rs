//! A deterministic simulation of writers on an object store.
//!
//! Each run takes a seed. Three writers share one store that loses writes, applies writes
//! and then reports failure, fails reads and stalls calls, all decided by the seed; writers
//! also crash at random. After every run the journal must be one verifiable chain that holds
//! every acknowledged record, exactly once.
//!
//! `FACTLOG_SIM_RUNS=10000 cargo test --release --features object-store --test simulation`
//! runs more seeds; `FACTLOG_SIM_SEED=42` replays one.

#[path = "support/faulty.rs"]
mod faulty;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    rc::Rc,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use factlog::{Error, Fact, object::ObjectJournal};
use faulty::{Faults, Faulty};
use object_store::{ObjectStore, ObjectStoreExt};

const WRITERS: u64 = 3;
const STEPS: u64 = 40;
const PREFIX: &str = "sim";

/// Every writer signs with its own key and trusts the others'.
fn key(id: u64) -> factlog::SigningKey {
    factlog::SigningKey::from_bytes(&[u8::try_from(id + 1).unwrap(); 32])
}

fn trusting_all(options: factlog::object::ObjectOptions) -> factlog::object::ObjectOptions {
    (0..WRITERS).fold(options, |o, id| o.trust(key(id).public_key()))
}

struct Rng(u64);

impl Rng {
    fn per_mille(&mut self, max: u32) -> u32 {
        u32::try_from(self.below(u64::from(max))).unwrap_or(0)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

#[derive(Default)]
struct Outcome {
    acknowledged: HashSet<String>,
    /// Facts acknowledged with an obligation to "d", by fact id.
    owing: HashSet<String>,
    /// Deliveries whose settlement was acknowledged, by fact id.
    settled: HashSet<String>,
    records: u64,
    chunks: u64,
    deposed: u64,
    poisoned: u64,
    crashes: u64,
}

async fn writer(id: u64, seed: u64, store: Arc<dyn ObjectStore>, outcome: Rc<RefCell<Outcome>>) {
    let mut rng = Rng((seed << 8 | id) | 1);
    let mut journal: Option<ObjectJournal> = None;
    // Steps to wait before (re)opening: a failed-over instance does not come back at once.
    let mut backoff = id * 3;
    for step in 0..STEPS {
        if journal.is_some() && rng.below(25) == 0 {
            journal = None; // a crash: the handle is gone, whatever it was doing
            backoff = 2 + rng.below(8);
            outcome.borrow_mut().crashes += 1;
            continue;
        }
        let Some(handle) = journal.as_mut() else {
            if backoff > 0 {
                backoff -= 1;
                tokio::task::yield_now().await;
                continue;
            }
            journal = trusting_all(ObjectJournal::options())
                .create(true)
                .sign_with(key(id))
                .merge_every(3)
                .clock(move || UNIX_EPOCH + Duration::from_secs(1_796_083_200 + step))
                .open(store.clone(), PREFIX)
                .await
                .ok();
            continue;
        };
        // Settle some of what is owed, as a delivering instance would.
        if rng.below(3) == 0 && !handle.owed().is_empty() {
            let owed = handle.owed();
            let pick = owed[usize::try_from(rng.below(owed.len() as u64)).unwrap()].clone();
            let Ok(record) = handle.record(pick.seq()).await else {
                journal = None;
                continue;
            };
            let fact_id = String::from_utf8(record.into_body()).unwrap();
            match handle.settle(&pick, factlog::Outcome::Delivered).await {
                Ok(_) => {
                    outcome.borrow_mut().settled.insert(fact_id);
                }
                Err(Error::Deposed { .. } | Error::Poisoned | Error::Store(_)) => journal = None,
                Err(other) => panic!("seed {seed}: unexpected settle error {other}"),
            }
            continue;
        }
        let ids: Vec<String> = (0..=rng.below(3))
            .map(|i| format!("w{id}-s{step}-{i}"))
            .collect();
        let owes: Vec<bool> = ids.iter().map(|_| rng.below(2) == 0).collect();
        let facts = ids.iter().zip(&owes).map(|(id, &owe)| {
            let fact = Fact::new("sim.fact", id.clone().into_bytes());
            if owe { fact.owe("d") } else { fact }
        });
        match handle.append_all(facts).await {
            Ok(_) => {
                let mut outcome = outcome.borrow_mut();
                for (id, &owe) in ids.iter().zip(&owes) {
                    if owe {
                        outcome.owing.insert(id.clone());
                    }
                }
                outcome.acknowledged.extend(ids);
            }
            Err(e) => {
                let mut outcome = outcome.borrow_mut();
                match e {
                    Error::Deposed { .. } => outcome.deposed += 1,
                    Error::Poisoned | Error::Store(_) => outcome.poisoned += 1,
                    other => panic!("seed {seed}: unexpected error {other}"),
                }
                journal = None;
                backoff = 2 + rng.below(8);
            }
        }
    }
}

async fn compare_serial(store: &dyn ObjectStore, journal: &ObjectJournal, seed: u64) {
    // A separate serial pass over the original segments skips both chunk
    // selection and prefetch, so a scheduling mistake cannot hide in replay.
    let segments = object_store::path::Path::from(format!("{PREFIX}/segments"));
    let mut pieces: Vec<_> = futures_util::TryStreamExt::try_collect(store.list(Some(&segments)))
        .await
        .unwrap();
    pieces.sort_by(|a, b| a.location.cmp(&b.location));
    let mut serial = Vec::new();
    let mut starts = Vec::new();
    for part in pieces {
        if part.size > 0 {
            starts.push(serial.len());
        }
        serial.extend_from_slice(
            &store
                .get(&part.location)
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
        );
    }
    let verified = factlog::verify(&serial[..]).unwrap();
    assert_eq!(verified.head, journal.head(), "seed {seed}");
    assert_eq!(verified.signed_head, journal.signed_head(), "seed {seed}");
    assert_eq!(verified.owed, journal.owed(), "seed {seed}");

    // Break a seed-selected segment and the next one, if present. Preserve
    // batch boundaries so the earlier prefix still ends with a signature.
    if starts.is_empty() {
        return;
    }
    let index = usize::try_from(seed % starts.len() as u64).unwrap();
    let first = starts[index];
    let last = starts.get(index + 1).copied().unwrap_or(serial.len());
    serial[first] = b'!';
    if last < serial.len() {
        serial[last] = b'!';
    }
    let expected = factlog::verify(&serial[..]).unwrap_err();
    let damaged = Arc::new(object_store::memory::InMemory::new());
    for (number, part) in [
        (1, &serial[..first]),
        (2, &serial[first..last]),
        (3, &serial[last..]),
    ] {
        let path = object_store::path::Path::from(format!("{PREFIX}/segments/{number:020}.jsonl"));
        damaged.put(&path, part.to_vec().into()).await.unwrap();
    }
    let failure = ObjectJournal::open_read_only(damaged, PREFIX)
        .await
        .unwrap_err();
    assert_eq!(failure.to_string(), expected.to_string(), "seed {seed}");
}

fn run(seed: u64) -> Outcome {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1);
    let faults = Faults {
        put_lost: rng.per_mille(200),
        put_unacknowledged: rng.per_mille(200),
        read_fails: rng.per_mille(100),
        max_yields: rng.per_mille(8),
        ..Faults::default()
    };
    let control = Faulty::new(seed, faults);
    let store: Arc<dyn ObjectStore> = control.clone();
    let outcome = Rc::new(RefCell::new(Outcome::default()));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let local = tokio::task::LocalSet::new();
        for id in 0..WRITERS {
            local.spawn_local(writer(id, seed, store.clone(), outcome.clone()));
        }
        local.await;

        control.set(Faults::default());
        let journal = match trusting_all(ObjectJournal::options())
            .read_only(true)
            .open(store.clone(), PREFIX)
            .await
        {
            Ok(journal) => journal,
            Err(Error::NotFound(_)) => {
                assert!(
                    outcome.borrow().acknowledged.is_empty(),
                    "seed {seed}: lost the journal"
                );
                return;
            }
            Err(e) => panic!("seed {seed}: the journal does not verify: {e}"),
        };
        assert_eq!(
            journal.unsigned(),
            0,
            "seed {seed}: every segment is signed"
        );
        compare_serial(store.as_ref(), &journal, seed).await;
        let chunk_dir = object_store::path::Path::from(format!("{PREFIX}/chunks"));
        let chunks: Vec<_> = futures_util::TryStreamExt::try_collect(store.list(Some(&chunk_dir)))
            .await
            .unwrap();
        outcome.borrow_mut().chunks = chunks.len() as u64;
        let mut counts: HashMap<String, u64> = HashMap::new();
        let mut by_seq: HashMap<u64, String> = HashMap::new();
        let mut records = journal.records().unwrap();
        while let Some(record) = records.next().await {
            let record = record.unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            if record.is_reserved() {
                continue;
            }
            let seq = record.seq();
            let id = String::from_utf8(record.into_body()).unwrap();
            by_seq.insert(seq, id.clone());
            *counts.entry(id).or_default() += 1;
        }
        // Owed deliveries: an acknowledged settlement is not owed; an acknowledged obligation
        // is owed or settled (its fact is there and the strict ledger accepted the journal).
        let still_owed: HashSet<String> = journal
            .owed()
            .iter()
            .map(|o| by_seq[&o.seq()].clone())
            .collect();
        {
            let outcome = outcome.borrow();
            for id in &outcome.settled {
                assert!(
                    !still_owed.contains(id),
                    "seed {seed}: settled {id} is still owed"
                );
            }
            for id in &outcome.owing {
                assert!(
                    counts.contains_key(id),
                    "seed {seed}: obligation of {id} is lost"
                );
            }
        }
        outcome.borrow_mut().records = counts.len() as u64;
        for (id, n) in &counts {
            assert_eq!(*n, 1, "seed {seed}: {id} appears {n} times");
        }
        for id in &outcome.borrow().acknowledged {
            assert!(
                counts.contains_key(id),
                "seed {seed}: acknowledged {id} is missing"
            );
        }
    });
    Rc::try_unwrap(outcome).ok().unwrap().into_inner()
}

#[test]
fn no_fork_and_no_lost_acknowledged_record() {
    let seeds: Vec<u64> = if let Ok(seed) = std::env::var("FACTLOG_SIM_SEED") {
        vec![seed.parse().unwrap()]
    } else {
        let runs = std::env::var("FACTLOG_SIM_RUNS").map_or(1000, |n| n.parse().unwrap());
        (0..runs).collect()
    };
    let mut total = Outcome::default();
    for &seed in &seeds {
        let outcome = run(seed);
        total.records += outcome.acknowledged.len() as u64;
        total
            .owing
            .extend(outcome.owing.iter().map(|id| format!("{seed}/{id}")));
        total
            .settled
            .extend(outcome.settled.iter().map(|id| format!("{seed}/{id}")));
        total.deposed += outcome.deposed;
        total.chunks += outcome.chunks;
        total.poisoned += outcome.poisoned;
        total.crashes += outcome.crashes;
    }
    eprintln!(
        "{} runs: {} acknowledged records, {} obligations, {} settlements, {} chunks, {} depositions, {} unresolved writes, {} crashes",
        seeds.len(),
        total.records,
        total.owing.len(),
        total.settled.len(),
        total.chunks,
        total.deposed,
        total.poisoned,
        total.crashes
    );
    // The faults must actually happen, or the simulation proves nothing.
    assert!(
        seeds.len() < 100
            || (total.deposed > 0
                && total.poisoned > 0
                && total.crashes > 0
                && !total.settled.is_empty()
                && total.chunks > 0)
    );
}
