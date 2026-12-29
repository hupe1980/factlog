//! A deterministic simulation of writers on an object store.
//!
//! Each run takes a seed. Three writers share one store that loses writes, applies writes
//! and then reports failure, fails reads and stalls calls, all decided by the seed; writers
//! also crash at random. After every run the journal must be one verifiable chain that holds
//! every acknowledged record, exactly once,
//! kept or folded into the state of a prune, and no fact the journal said it did not write.
//!
//! `FACTLOG_SIM_RUNS=10000 cargo test --release --features object-store --test simulation`
//! runs more seeds; `FACTLOG_SIM_SEED=42` replays one.

#[path = "support/faulty.rs"]
mod faulty;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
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
    /// Facts of batches the journal said it did not write.
    refused: HashSet<String>,
    /// The highest claim of a writer whose open returned.
    claimed: u64,
    prunes: u64,
    records: u64,
    chunks: u64,
    deposed: u64,
    in_doubt: u64,
    not_written: u64,
    crashes: u64,
}

/// The errors a store that fails can cause; any other is a defect.
#[track_caller]
fn expected(seed: u64, error: &Error) {
    match error {
        Error::Deposed { .. } | Error::Store(_) | Error::InDoubt(_) | Error::Pruned { .. } => {}
        other => panic!("seed {seed}: unexpected error {other}"),
    }
}

/// The caller's fold: the ids of the facts, one per line.
async fn ids_until(journal: &ObjectJournal, seq: u64) -> Result<Vec<u8>, Error> {
    let base = journal.latest_snapshot().await?;
    let from = base.as_ref().map_or(0, factlog::Snapshot::seq);
    let mut ids = base.map_or(Vec::new(), factlog::Snapshot::into_state);
    let mut records = journal.records_after(from)?;
    while let Some(record) = records.next().await {
        let record = record?;
        if record.seq() > seq {
            break;
        }
        if !record.is_reserved() {
            ids.extend(record.into_body());
            ids.push(b'\n');
        }
    }
    Ok(ids)
}

async fn prune(journal: &mut ObjectJournal, below: u64) -> Result<(), Error> {
    let oldest = journal.owed().first().map_or(u64::MAX, factlog::Owed::seq);
    let last = journal.len().min(oldest - 1);
    let first = journal.pruned().seq;
    if last > first {
        let seq = first + 1 + below % (last - first);
        let state = ids_until(journal, seq).await?;
        journal.prune(seq, &state).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // one arm per action
async fn writer(id: u64, seed: u64, store: Arc<dyn ObjectStore>, outcome: Rc<RefCell<Outcome>>) {
    let mut rng = Rng((seed << 8 | id) | 1);
    // The handle and the segment it claimed.
    let mut journal: Option<(ObjectJournal, u64)> = None;
    // Steps to wait before (re)opening: a failed-over instance does not come back at once.
    let mut backoff = id * 3;
    for step in 0..STEPS {
        if journal.is_some() && rng.below(25) == 0 {
            journal = None; // a crash: the handle is gone, whatever it was doing
            backoff = 2 + rng.below(8);
            outcome.borrow_mut().crashes += 1;
            continue;
        }
        let Some((handle, claim)) = journal.as_mut() else {
            if backoff > 0 {
                backoff -= 1;
                tokio::task::yield_now().await;
                continue;
            }
            let opened = trusting_all(ObjectJournal::options())
                .create(true)
                .sign_with(key(id))
                .clock(move || UNIX_EPOCH + Duration::from_secs(1_796_083_200 + step))
                .open(store.clone(), PREFIX)
                .await;
            match opened {
                Ok(handle) => {
                    // Opening may sign, so the claim is at most this.
                    let claim = handle.term().min(handle.segments());
                    let mut outcome = outcome.borrow_mut();
                    outcome.claimed = outcome.claimed.max(claim);
                    journal = Some((handle, claim));
                }
                Err(Error::Busy) => {}
                Err(e) => expected(seed, &e),
            }
            continue;
        };
        match rng.below(20) {
            0..3 => {
                if let Err(e) = handle.merge().await {
                    expected(seed, &e);
                    journal = None;
                }
                continue;
            }
            3 => {
                match prune(handle, rng.0).await {
                    Ok(()) => outcome.borrow_mut().prunes += 1,
                    Err(e) => {
                        expected(seed, &e);
                        journal = None;
                    }
                }
                continue;
            }
            _ => {}
        }
        // Settle some of what is owed, as a delivering instance would.
        if rng.below(3) == 0 && !handle.owed().is_empty() {
            let owed = handle.owed();
            let pick = owed[usize::try_from(rng.below(owed.len() as u64)).unwrap()].clone();
            let settled = match handle.record(pick.seq()).await {
                Ok(record) => handle
                    .settle(&pick, factlog::Outcome::Delivered)
                    .await
                    .map(|_| String::from_utf8(record.into_body()).unwrap()),
                Err(e) => Err(e),
            };
            match settled {
                Ok(fact_id) => {
                    outcome.borrow_mut().settled.insert(fact_id);
                }
                Err(e) => {
                    expected(seed, &e);
                    journal = None;
                }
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
        let facts: Vec<Fact> = facts.collect();
        let claimed = outcome.borrow().claimed;
        // Settles what an earlier call left in doubt, so the head tells what this one did.
        let mut result = match handle.refresh().await {
            Ok(_) => {
                let before = handle.head();
                match handle.append_all(facts).await {
                    // Ask until the store answers: the batch is in the journal or never will be.
                    Err(Error::InDoubt(_)) => {
                        outcome.borrow_mut().in_doubt += 1;
                        let mut answer = handle.refresh().await;
                        for _ in 0..rng.below(20) {
                            if !matches!(answer, Err(Error::InDoubt(_))) {
                                break;
                            }
                            answer = handle.refresh().await;
                        }
                        match answer {
                            Ok(head) if head == before => Ok(None),
                            Ok(head) => Ok(Some(head)),
                            Err(e) => Err(e),
                        }
                    }
                    Err(Error::Store(_)) => Ok(None),
                    other => other.map(Some),
                }
            }
            Err(e) => Err(e),
        };
        let mut outcome = outcome.borrow_mut();
        match &mut result {
            Ok(Some(_)) => {
                assert!(
                    *claim >= claimed,
                    "seed {seed}: writer {id} wrote after a later writer had taken over"
                );
                for (id, &owe) in ids.iter().zip(&owes) {
                    if owe {
                        outcome.owing.insert(id.clone());
                    }
                }
                outcome.acknowledged.extend(ids);
            }
            Ok(None) => {
                outcome.not_written += 1;
                outcome.refused.extend(ids);
            }
            Err(e) => {
                expected(seed, e);
                outcome.deposed += u64::from(matches!(e, Error::Deposed { .. }));
                journal = None;
                backoff = 2 + rng.below(8);
            }
        }
    }
}

async fn compare_serial(store: &dyn ObjectStore, journal: &ObjectJournal, seed: u64) {
    // A separate serial pass over the base and the segments skips both chunk
    // selection and prefetch, so a scheduling mistake cannot hide in replay.
    let mut pieces = Vec::new();
    for dir in ["bases", "segments"] {
        let dir = object_store::path::Path::from(format!("{PREFIX}/{dir}"));
        let listed: Vec<_> = futures_util::TryStreamExt::try_collect(store.list(Some(&dir)))
            .await
            .unwrap();
        pieces.extend(listed);
    }
    // Before the sweep the segments still hold what the base stands for, and a base
    // nobody announced stands for nothing: a writer has opened the journal since.
    pieces.sort_by(|a, b| a.location.cmp(&b.location));
    let mut serial = Vec::new();
    let mut starts = Vec::new();
    let starts_at: Vec<_> = pieces
        .iter()
        .map(|p| (p.location.to_string(), p.size))
        .collect();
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
    let verified =
        factlog::verify(&serial[..]).unwrap_or_else(|e| panic!("seed {seed}: {e}; {starts_at:?}"));
    assert_eq!(verified.head, journal.head(), "seed {seed}");
    assert_eq!(verified.signed_head, journal.signed_head(), "seed {seed}");
    assert_eq!(verified.owed, journal.owed(), "seed {seed}");
    if verified.pruned != factlog::Head::EMPTY {
        return;
    }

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

#[allow(clippy::too_many_lines)] // one world, then its checks
fn run(seed: u64) -> Outcome {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1);
    let faults = Faults {
        put_lost: rng.per_mille(200),
        put_unacknowledged: rng.per_mille(200),
        put_repeated: rng.per_mille(100),
        put_late: rng.per_mille(200),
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
        let writers: Vec<_> = (0..WRITERS)
            .map(|id| local.spawn_local(writer(id, seed, store.clone(), outcome.clone())))
            .collect();
        local.await;
        for writer in writers {
            writer.await.unwrap();
        }

        control.set(Faults::default());
        control.deliver(true).await;
        // One more writer finishes what crashed ones left.
        let last = trusting_all(ObjectJournal::options()).sign_with(key(0));
        match last.open(store.clone(), PREFIX).await {
            Ok(_) | Err(Error::NotFound(_)) => {}
            Err(e) => panic!("seed {seed}: no writer can go on: {e}"),
        }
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
        let pruned = journal.pruned().seq;
        if let Some(base) = journal.latest_snapshot().await.unwrap() {
            assert_eq!(base.seq(), pruned, "seed {seed}");
            let state = String::from_utf8(base.into_state()).unwrap();
            for id in state.lines() {
                *counts.entry(id.to_owned()).or_default() += 1;
            }
        }
        let mut records = journal.records_after(pruned).unwrap();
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
        for id in &outcome.borrow().refused {
            assert!(
                !counts.contains_key(id),
                "seed {seed}: {id} was reported as not written"
            );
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
    // One seed is deterministic on its own; many run on every core.
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let outcomes: Vec<(u64, Outcome)> = std::thread::scope(|scope| {
        let work = || {
            let mut done = Vec::new();
            while let Some(&seed) = seeds.get(next.fetch_add(1, Ordering::Relaxed)) {
                done.push((seed, run(seed)));
            }
            done
        };
        let workers: Vec<_> = (0..threads).map(|_| scope.spawn(work)).collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    });
    for (seed, outcome) in &outcomes {
        total.records += outcome.acknowledged.len() as u64;
        total
            .owing
            .extend(outcome.owing.iter().map(|id| format!("{seed}/{id}")));
        total
            .settled
            .extend(outcome.settled.iter().map(|id| format!("{seed}/{id}")));
        total.deposed += outcome.deposed;
        total.chunks += outcome.chunks;
        total.in_doubt += outcome.in_doubt;
        total.not_written += outcome.not_written;
        total.prunes += outcome.prunes;
        total.crashes += outcome.crashes;
    }
    eprintln!(
        "{} runs: {} acknowledged records, {} obligations, {} settlements, {} chunks, {} prunes, {} depositions, {} writes in doubt, {} ruled out, {} crashes",
        seeds.len(),
        total.records,
        total.owing.len(),
        total.settled.len(),
        total.chunks,
        total.prunes,
        total.deposed,
        total.in_doubt,
        total.not_written,
        total.crashes
    );
    // The faults must actually happen, or the simulation proves nothing.
    assert!(
        seeds.len() < 100
            || (total.deposed > 0
                && total.in_doubt > 0
                && total.not_written > 0
                && total.prunes > 0
                && total.crashes > 0
                && !total.settled.is_empty()
                && total.chunks > 0)
    );
}
