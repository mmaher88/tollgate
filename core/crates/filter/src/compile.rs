//! Compiling filter lists into the two files the tunnel loads.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::domain_set::hash_count;
use crate::{
    DnsList, DomainRules, EngineList, FilterEngine, FilterError, ListFormat, ListSource,
    rule_counts,
};

pub const ENGINE_FILE: &str = "engine.dat";
pub const DOMAINS_FILE: &str = "domains.bin";

#[derive(Clone, Debug)]
pub struct CompileReport {
    /// Network rules in the engine.
    pub network_rules: u64,
    /// Cosmetic rules in the engine: what to hide on pages.
    pub cosmetic_rules: u64,
    /// Hashes in the DNS blocklist.
    pub domain_entries: u64,
    /// Wildcard patterns in the DNS blocklist: blocks and exceptions.
    pub domain_patterns: u64,
    /// Block rules left out of the DNS blocklist because they cover a host their list
    /// exempts (see [`DnsList::exempt`]).
    pub domain_exempted: u64,
    pub engine_bytes: u64,
    pub domains_bytes: u64,
}

/// Writes ENGINE_FILE and DOMAINS_FILE atomically into dir.
///
/// Adblock lists feed both files; hosts lists feed only the DNS blocklist. A DNS list
/// written in adblock syntax (the AdGuard DNS filter) belongs in the DNS blocklist only,
/// and would more than double the engine; pass it through [`compile_split`] instead.
pub fn compile(lists: &[ListSource], dir: &Path) -> Result<CompileReport, FilterError> {
    let engine_lists: Vec<ListSource> = lists
        .iter()
        .filter(|l| l.format == ListFormat::Adblock)
        .map(|l| ListSource {
            name: l.name,
            text: l.text,
            format: l.format,
        })
        .collect();
    compile_split(&engine_lists, lists, dir)
}

/// Builds ENGINE_FILE from `engine_lists` and DOMAINS_FILE from `dns_lists` and writes
/// both into `dir`, which is created if missing, like [`compile_split_exempting`] with no
/// exempt hosts.
pub fn compile_split(
    engine_lists: &[ListSource],
    dns_lists: &[ListSource],
    dir: &Path,
) -> Result<CompileReport, FilterError> {
    let engine_lists: Vec<EngineList> =
        engine_lists.iter().copied().map(EngineList::from).collect();
    let dns_lists: Vec<DnsList> = dns_lists.iter().copied().map(DnsList::from).collect();
    compile_split_exempting(&engine_lists, &dns_lists, dir)
}

/// Builds ENGINE_FILE from `engine_lists` and DOMAINS_FILE from `dns_lists`, leaving out
/// the blocks of each DNS list that cover a host it exempts, and writes both into `dir`,
/// which is created if missing.
///
/// The engine is built without debug information. Each file is written to a temporary
/// file in `dir`, flushed to disk and renamed over the old one, so a reader sees the old
/// file or the new one, never a partial file.
pub fn compile_split_exempting(
    engine_lists: &[EngineList],
    dns_lists: &[DnsList],
    dir: &Path,
) -> Result<CompileReport, FilterError> {
    fs::create_dir_all(dir).map_err(|source| FilterError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let sources: Vec<ListSource> = engine_lists.iter().map(|list| list.source).collect();
    let (network_rules, cosmetic_rules) = rule_counts(&sources);
    let engine = FilterEngine::from_engine_lists(engine_lists, false).serialize();
    let rules = DomainRules::parse_exempting(dns_lists);
    let domains = rules.encode();
    write_atomically(&dir.join(ENGINE_FILE), &engine)?;
    write_atomically(&dir.join(DOMAINS_FILE), &domains)?;
    let domain_patterns = [
        &rules.wildcard_allow,
        &rules.exact_wildcard_allow,
        &rules.wildcard_block,
        &rules.exact_wildcard_block,
    ]
    .iter()
    .map(|patterns| patterns.len() as u64)
    .sum();
    let report = CompileReport {
        network_rules,
        cosmetic_rules,
        domain_entries: hash_count(&domains),
        domain_patterns,
        domain_exempted: rules.exempted,
        engine_bytes: engine.len() as u64,
        domains_bytes: domains.len() as u64,
    };
    log::info!("compiled filter lists: {report:?}");
    Ok(report)
}

/// Distinguishes temporary files of concurrent `compile` calls in one process.
static NEXT_TMP: AtomicU64 = AtomicU64::new(0);

/// Creates a temporary file next to `path` that did not exist before. A fresh name for
/// every call keeps two concurrent compiles from truncating each other's file, or writing
/// into one the other has already renamed into place (which a reader may have mapped).
fn create_temp(path: &Path, file_name: &str) -> std::io::Result<(PathBuf, File)> {
    loop {
        let n = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(format!(".{file_name}.{}.{n}.tmp", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            // A leftover from an earlier process with the same pid: take the next name.
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), FilterError> {
    let io = |source| FilterError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file_name = path
        .file_name()
        .expect("compile passes a file name")
        .to_string_lossy();
    let (tmp, mut file) = create_temp(path, &file_name).map_err(io)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            fs::rename(&tmp, path)
        });
    result.map_err(|source| {
        let _ = fs::remove_file(&tmp);
        io(source)
    })
}
