//! One small file per change, written to disk before the change is made.
//!
//! The checksum catches damage and casual edits. It cannot stop a program that
//! already runs as the same user, because such a program could make the same
//! changes directly. For that reason undo also validates every field itself
//! (see [`crate::fix`]) instead of trusting the journal.

use crate::action::Action;
use crate::finding::{hex, RuleId};
use crate::fsafe;
use crate::Context;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: u32 = 1;
const MAX_ENTRY_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryState {
    /// Written, outcome not recorded (guardia was interrupted).
    Pending,
    Applied,
    Undone,
    /// The change did not happen.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub version: u32,
    pub id: String,
    /// Milliseconds since 1970, UTC. Fine enough to keep changes in order.
    pub time_ms: u64,
    pub rule: RuleId,
    pub state: EntryState,
    pub action: Action,
}

impl Entry {
    /// Seconds since 1970, UTC.
    pub fn time(&self) -> u64 {
        self.time_ms / 1000
    }

    pub fn can_undo(&self) -> bool {
        matches!(self.state, EntryState::Pending | EntryState::Applied)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    entry: Entry,
    sha256: String,
}

fn checksum(entry: &Entry) -> io::Result<String> {
    Ok(fsafe::sha256_hex(&serde_json::to_vec(entry)?))
}

/// The journal, locked against other running copies of guardia.
pub struct Journal {
    dir: PathBuf,
    lock: File,
}

impl Drop for Journal {
    /// Closing the file is not enough: a system tool started by a scan at this
    /// very moment holds a copy of it for an instant, and with it the lock.
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

/// Result of listing: valid entries, newest first, and how many files were
/// ignored because they are damaged or were altered.
#[derive(Debug, Default)]
pub struct History {
    pub entries: Vec<Entry>,
    pub damaged: usize,
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Journal {
    /// `ErrorKind::WouldBlock` means another copy of guardia is making a change.
    pub fn open(ctx: &Context) -> io::Result<Journal> {
        fsafe::private_dir(&ctx.data_dir)?;
        fsafe::private_dir(&ctx.journal_dir())?;
        fsafe::private_dir(&ctx.set_aside_dir())?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(ctx.data_dir.join("lock"))?;
        lock.try_lock()?;
        Ok(Journal { dir: ctx.journal_dir(), lock })
    }

    pub fn begin(&self, rule: RuleId, action: Action) -> io::Result<Entry> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let entry = Entry {
            version: VERSION,
            id: self.new_id(now.as_nanos()),
            time_ms: now.as_millis() as u64,
            rule,
            state: EntryState::Pending,
            action,
        };
        self.write(&entry)?;
        // No change is made if undo could not read its record back.
        if let Err(e) = self.load(&entry.id) {
            let _ = fs::remove_file(self.dir.join(format!("{}.json", entry.id)));
            return Err(e);
        }
        Ok(entry)
    }

    pub fn set_state(&self, entry: &mut Entry, state: EntryState) -> io::Result<()> {
        entry.state = state;
        self.write(entry)
    }

    pub fn load(&self, id: &str) -> io::Result<Entry> {
        read_entry(&self.dir, id)
    }

    fn write(&self, entry: &Entry) -> io::Result<()> {
        let envelope = Envelope { sha256: checksum(entry)?, entry: entry.clone() };
        let data = serde_json::to_vec_pretty(&envelope)?;
        if data.len() as u64 > MAX_ENTRY_BYTES {
            return Err(io::Error::other("entry too large"));
        }
        fsafe::write_atomic(&self.dir.join(format!("{}.json", entry.id)), &data)
    }

    fn new_id(&self, nanos: u128) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        loop {
            let mut h = Sha256::new();
            h.update(nanos.to_le_bytes());
            h.update(std::process::id().to_le_bytes());
            h.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
            let id = hex(&h.finalize()[..8]);
            if !self.dir.join(format!("{id}.json")).exists() {
                return id;
            }
        }
    }
}

fn read_entry(dir: &std::path::Path, id: &str) -> io::Result<Entry> {
    let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_owned());
    if !valid_id(id) {
        return Err(bad("invalid id"));
    }
    let mut file = fsafe::open_regular(&dir.join(format!("{id}.json")))?;
    let data = fsafe::read_limited(&mut file, MAX_ENTRY_BYTES)?;
    let env: Envelope = serde_json::from_slice(&data).map_err(|_| bad("unreadable entry"))?;
    if env.entry.version != VERSION || env.entry.id != id {
        return Err(bad("entry does not match its file"));
    }
    if checksum(&env.entry)? != env.sha256 {
        return Err(bad("checksum mismatch"));
    }
    Ok(env.entry)
}

/// Lists past changes. Read-only: does not create guardia's folder.
pub fn history(ctx: &Context) -> io::Result<History> {
    let dir = ctx.journal_dir();
    let mut out = History::default();
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for item in entries.flatten() {
        let name = item.file_name();
        let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json")) else { continue };
        match read_entry(&dir, id) {
            Ok(entry) => out.entries.push(entry),
            Err(_) => out.damaged += 1,
        }
    }
    out.entries.sort_by(|a, b| b.time_ms.cmp(&a.time_ms).then(b.id.cmp(&a.id)));
    Ok(out)
}
