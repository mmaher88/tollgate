//! The counters, kept from one engine to the next.
//!
//! An engine counts in memory, and the extension that runs it ends often: protection is
//! turned off, the app is updated, iOS takes back the extension's memory. Counted from
//! zero each time, the totals the app shows said little about what had been blocked. So
//! the engine writes its counters to a file while it runs and when it stops, and the next
//! engine goes on from what the file holds. The file holds numbers and the time counting
//! began, and nothing about what was blocked.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Duration;

use serde_json::{Map, Value};
use tollgate_common::stats::{Stats as Counters, StatsSnapshot, saved};

use crate::ca::write_private;

/// The counters and the time counting began. Read by `Engine::new`, written while the
/// engine runs when a counter changed, and again by `Engine::stop`.
pub const COUNTERS_FILE: &str = "counters.json";
/// Default for `EngineOptions::counters_save_interval`. An extension that ends without
/// `stop` (jetsam, a crash) loses what it counted since the last save, so at most this
/// much; a busy phone changes a counter every second, so this is also how often the file
/// is written.
pub const COUNTERS_SAVE_INTERVAL: Duration = Duration::from_secs(60);

/// What the file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Kept {
    /// When counting began, in Unix seconds.
    since: u64,
    counters: StatsSnapshot,
}

/// The counters file of one engine. A save reads the counters while holding `saved`, so a
/// save still running on the blocking pool when `stop` saves can never replace newer
/// counts with older ones.
pub(crate) struct CountersFile {
    path: PathBuf,
    stats: Arc<Counters>,
    /// When counting began, in Unix seconds: when the first engine found no file, or when
    /// the counters were last reset.
    since: AtomicU64,
    /// What the counters were when this engine was created: what engines before it
    /// counted. All zeros after a reset.
    before: Mutex<StatsSnapshot>,
    /// What the file holds; `None` while there is no file that can be read.
    saved: Mutex<Option<Kept>>,
    /// True when a file is there and could not be opened: it may hold totals that can be
    /// read another time (before the first unlock after a restart of the phone its data is
    /// locked), so this engine counts in memory and leaves the file as it is. A reset
    /// writes it all the same.
    spared: AtomicBool,
}

impl CountersFile {
    /// Reads `path` and sets `stats`, which must not have counted yet, to what it holds.
    /// Without a file, or with one that is not a counters file, counting begins at `now`
    /// and the next save writes the file anew. A file that is there and cannot be opened
    /// is left alone: counting begins at `now` in memory only.
    pub(crate) fn open(path: PathBuf, stats: Arc<Counters>, now: u64) -> CountersFile {
        let (kept, spared) = match read(&path) {
            Read::Kept(kept) => (Some(kept), false),
            Read::Nothing => (None, false),
            Read::Locked => (None, true),
        };
        if let Some(kept) = &kept {
            stats.restore(&kept.counters);
        }
        CountersFile {
            path,
            stats,
            since: AtomicU64::new(kept.map_or(now, |kept| kept.since)),
            before: Mutex::new(kept.map(|kept| kept.counters).unwrap_or_default()),
            saved: Mutex::new(kept),
            spared: AtomicBool::new(spared),
        }
    }

    /// When counting began, in Unix seconds.
    pub(crate) fn since(&self) -> u64 {
        self.since.load(Ordering::Relaxed)
    }

    /// What this engine counted itself: the counters less what earlier engines left.
    pub(crate) fn session(&self) -> StatsSnapshot {
        self.stats.snapshot().since(&lock(&self.before))
    }

    /// Whether the counters differ from what the file holds. `false` while a save is
    /// running; a later check sees what it missed.
    pub(crate) fn changed(&self) -> bool {
        if self.spared.load(Ordering::Relaxed) {
            return false;
        }
        let saved = match self.saved.try_lock() {
            Ok(saved) => saved,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return false,
        };
        *saved != Some(self.current())
    }

    /// Writes the counters if they changed since the last save. Blocks on the file system.
    pub(crate) fn save(&self) {
        if self.spared.load(Ordering::Relaxed) {
            return;
        }
        let mut saved = lock(&self.saved);
        let current = self.current();
        if *saved != Some(current) && write(&self.path, &current) {
            log::debug!("saved the counters");
            *saved = Some(current);
        }
    }

    /// Sets every counter to zero, begins counting at `now`, and writes the file at once.
    /// Blocks on the file system.
    pub(crate) fn reset(&self, now: u64) {
        // Under the lock a save holds, so no save writes the old counts after this.
        let mut saved = lock(&self.saved);
        self.stats.restore(&StatsSnapshot::default());
        self.since.store(now, Ordering::Relaxed);
        *lock(&self.before) = StatsSnapshot::default();
        // Whatever the file held is what the reset is meant to end.
        self.spared.store(false, Ordering::Relaxed);
        let current = self.current();
        *saved = write(&self.path, &current).then_some(current);
    }

    fn current(&self) -> Kept {
        Kept {
            since: self.since(),
            counters: self.stats.snapshot(),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What reading the file came to.
enum Read {
    Kept(Kept),
    /// No file, or one that is not a counters file (which is logged): the next save
    /// writes it anew.
    Nothing,
    /// A file that could not be opened or read, which is logged. It is not written.
    Locked,
}

fn read(path: &Path) -> Read {
    let json = match std::fs::read_to_string(path) {
        Ok(json) => json,
        Err(e) if e.kind() == ErrorKind::NotFound => return Read::Nothing,
        Err(e) => {
            log::warn!(
                "{} cannot be read and is left as it is: {e}",
                path.display()
            );
            return Read::Locked;
        }
    };
    match parse(&json) {
        Some(kept) => Read::Kept(kept),
        None => {
            log::warn!("replacing {}: not a counters file", path.display());
            Read::Nothing
        }
    }
}

fn write(path: &Path, kept: &Kept) -> bool {
    match write_private(path, &to_json(kept)) {
        Ok(()) => true,
        Err(e) => {
            log::warn!("could not save the counters: {e}");
            false
        }
    }
}

/// `{"since": 1764300000, "counters": {"dns_queries": 12, ...}}`
fn to_json(kept: &Kept) -> String {
    let counters: Map<String, Value> = kept
        .counters
        .named()
        .into_iter()
        .map(|(name, value)| (name.to_string(), Value::from(value)))
        .collect();
    let mut root = Map::new();
    root.insert("since".to_string(), Value::from(kept.since));
    root.insert("counters".to_string(), Value::Object(counters));
    Value::Object(root).to_string()
}

/// A counter the file does not name is zero, and a name that is not a counter is skipped:
/// a core with other counters than the one that wrote the file keeps what it knows.
///
/// The estimate of what blocking saved is the exception. A file from before it existed
/// names blocks and no estimate, and zero would say that those blocks saved nothing, next
/// to a count that goes back further. So it is made up from the blocks the file counted:
/// their kinds were not recorded, and each request counts as one of unknown kind.
fn parse(json: &str) -> Option<Kept> {
    let root: Value = serde_json::from_str(json).ok()?;
    let since = root.get("since")?.as_u64()?;
    let named = root.get("counters")?.as_object()?;
    let mut counters = StatsSnapshot::default();
    for (name, value) in named {
        if let (Some(counter), Some(value)) = (counters.counter_mut(name), value.as_u64()) {
            *counter = value;
        }
    }
    if !named.contains_key("bytes_saved") {
        let lookups = counters.dns_blocked.saturating_mul(saved::DNS_QUERY);
        let requests = counters
            .http_blocked
            .saturating_mul(saved::REQUEST_OF_UNKNOWN_KIND);
        counters.bytes_saved = lookups.saturating_add(requests);
    }
    Some(Kept { since, counters })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counted(dns_blocked: u64, http_blocked: u64) -> StatsSnapshot {
        StatsSnapshot {
            dns_blocked,
            http_blocked,
            ..StatsSnapshot::default()
        }
    }

    #[test]
    fn what_is_written_is_read_back() {
        let mut counters = StatsSnapshot::default();
        for (index, (name, _)) in StatsSnapshot::default().named().into_iter().enumerate() {
            *counters.counter_mut(name).unwrap() = 1000 + index as u64;
        }
        counters.bytes_passthrough = u64::MAX;
        let kept = Kept {
            since: 1_764_300_000,
            counters,
        };
        assert_eq!(parse(&to_json(&kept)), Some(kept));
    }

    #[test]
    fn a_file_from_another_core_keeps_what_both_know() {
        let json = r#"{"since": 7, "later": true,
            "counters": {"dns_blocked": 3, "a_counter_of_tomorrow": 9, "http_blocked": "many"}}"#;
        let kept = parse(json).unwrap();
        assert_eq!(kept.since, 7);
        let expected = StatsSnapshot {
            bytes_saved: 3 * saved::DNS_QUERY,
            ..counted(3, 0)
        };
        assert_eq!(kept.counters, expected);
    }

    #[test]
    fn a_file_from_before_the_estimate_gets_one_for_its_blocks() {
        let json = r#"{"since": 7, "counters": {"dns_blocked": 10, "http_blocked": 4}}"#;
        let kept = parse(json).unwrap();
        assert_eq!(
            kept.counters.bytes_saved,
            10 * saved::DNS_QUERY + 4 * saved::REQUEST_OF_UNKNOWN_KIND
        );
        // Once the file names the estimate it is taken as it stands, zero included.
        let json = r#"{"since": 7,
            "counters": {"dns_blocked": 10, "http_blocked": 4, "bytes_saved": 0}}"#;
        assert_eq!(parse(json).unwrap().counters.bytes_saved, 0);
        let written = to_json(&parse(json).unwrap());
        assert_eq!(parse(&written).unwrap().counters.bytes_saved, 0);
    }

    #[test]
    fn what_is_not_a_counters_file_is_not_read() {
        for json in [
            "",
            "not json",
            "[]",
            "{}",
            r#"{"since": 7}"#,
            r#"{"counters": {}}"#,
            r#"{"since": -7, "counters": {}}"#,
            r#"{"since": 7, "counters": []}"#,
        ] {
            assert_eq!(parse(json), None, "{json:?}");
        }
    }

    #[test]
    fn the_next_engine_goes_on_from_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(COUNTERS_FILE);

        let stats = Arc::new(Counters::default());
        let file = CountersFile::open(path.clone(), stats.clone(), 100);
        assert_eq!(file.since(), 100);
        assert!(
            file.changed(),
            "the time counting began is not in a file yet"
        );
        Counters::inc(&stats.dns_blocked);
        Counters::inc(&stats.dns_blocked);
        Counters::inc(&stats.http_blocked);
        assert_eq!(file.session(), counted(2, 1));
        file.save();
        assert!(!file.changed());

        // Another process, later: it counts on, and knows what it counted itself.
        let stats = Arc::new(Counters::default());
        let file = CountersFile::open(path.clone(), stats.clone(), 500);
        assert_eq!(
            file.since(),
            100,
            "counting began when the first engine did"
        );
        assert_eq!(stats.snapshot(), counted(2, 1));
        assert_eq!(file.session(), StatsSnapshot::default());
        assert!(!file.changed());
        Counters::inc(&stats.http_blocked);
        assert!(file.changed());
        assert_eq!(stats.snapshot(), counted(2, 2));
        assert_eq!(file.session(), counted(0, 1));
        file.save();

        let stats = Arc::new(Counters::default());
        let file = CountersFile::open(path, stats.clone(), 900);
        assert_eq!((file.since(), stats.snapshot()), (100, counted(2, 2)));
    }

    #[test]
    fn a_reset_begins_anew_and_is_on_disk_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(COUNTERS_FILE);
        let stats = Arc::new(Counters::default());
        let file = CountersFile::open(path.clone(), stats.clone(), 100);
        Counters::inc(&stats.dns_blocked);
        file.save();

        let stats = Arc::new(Counters::default());
        let file = CountersFile::open(path.clone(), stats.clone(), 200);
        Counters::inc(&stats.dns_blocked);
        file.reset(300);
        assert_eq!(file.since(), 300);
        assert_eq!(stats.snapshot(), StatsSnapshot::default());
        assert!(!file.changed());
        Counters::inc(&stats.http_blocked);
        assert_eq!(file.session(), counted(0, 1), "nothing is left from before");

        // Read without the last count, which was not saved: only the reset is on disk.
        let stats = Arc::new(Counters::default());
        let file = CountersFile::open(path, stats.clone(), 400);
        assert_eq!(
            (file.since(), stats.snapshot()),
            (300, StatsSnapshot::default())
        );
    }

    /// A directory in the file's place is what cannot be opened whoever runs the test.
    #[test]
    fn a_file_that_cannot_be_opened_is_left_alone_until_a_reset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(COUNTERS_FILE);
        std::fs::create_dir(&path).unwrap();
        let stats = Arc::new(Counters::default());
        let file = CountersFile::open(path.clone(), stats.clone(), 100);
        assert_eq!(
            (file.since(), stats.snapshot()),
            (100, StatsSnapshot::default())
        );
        Counters::inc(&stats.dns_blocked);
        assert_eq!(file.session(), counted(1, 0));
        assert!(!file.changed(), "nothing is to be written over it");
        file.save();
        assert!(path.is_dir());

        std::fs::remove_dir(&path).unwrap();
        file.save();
        assert!(
            !path.exists(),
            "still left alone: this engine never read it"
        );
        file.reset(200);
        let expected = Kept {
            since: 200,
            counters: StatsSnapshot::default(),
        };
        assert_eq!(
            parse(&std::fs::read_to_string(&path).unwrap()),
            Some(expected)
        );
        Counters::inc(&stats.http_blocked);
        assert!(file.changed(), "after a reset the file is this engine's");
    }

    #[test]
    fn a_file_that_is_not_one_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(COUNTERS_FILE);
        std::fs::write(&path, "half a fi").unwrap();
        let stats = Arc::new(Counters::default());
        let file = CountersFile::open(path.clone(), stats.clone(), 100);
        assert_eq!(
            (file.since(), stats.snapshot()),
            (100, StatsSnapshot::default())
        );
        Counters::inc(&stats.dns_blocked);
        file.save();
        let expected = Kept {
            since: 100,
            counters: counted(1, 0),
        };
        assert_eq!(
            parse(&std::fs::read_to_string(&path).unwrap()),
            Some(expected)
        );
    }
}
