use crate::platform;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FILE: u64 = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Entry {
    pub time: u64,
    pub uid: u32,
    pub event: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    pub outcome: String,
}

// Broker writes are serialized by its state mutex. Offline writes hold the vault gate.
pub fn record(
    directory: &Path,
    uid: u32,
    event: &'static str,
    alias: Option<&str>,
    outcome: &'static str,
) -> Result<()> {
    let path = directory.join("audit.jsonl");
    let history = directory.join("audit.1.jsonl");
    let append =
        || platform::open_checked(&path, OpenOptions::new().append(true).create(true).clone());
    let mut file = append()?;
    if file.metadata()?.len() >= MAX_FILE {
        drop(file);
        if let Ok(meta) = fs::symlink_metadata(&history) {
            platform::check_private(&meta)?;
        }
        fs::rename(&path, history)?;
        file = append()?;
    }
    let entry = Entry {
        time: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        uid,
        event: event.into(),
        alias: alias
            .filter(|name| crate::model::name_is_valid(name))
            .map(str::to_owned),
        outcome: outcome.into(),
    };
    let mut line = serde_json::to_vec(&entry)?;
    line.push(b'\n');
    file.write_all(&line)?;
    file.sync_data()?;
    Ok(())
}

pub fn read(directory: &Path, limit: usize) -> Result<Vec<Entry>> {
    let mut entries = std::collections::VecDeque::with_capacity(limit);
    for name in ["audit.1.jsonl", "audit.jsonl"] {
        let file = match platform::open_checked(
            &directory.join(name),
            OpenOptions::new().read(true).clone(),
        ) {
            Ok(file) => file,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        ensure!(
            file.metadata()?.len() <= MAX_FILE + 512,
            "audit file exceeds its size limit"
        );
        for line in BufReader::new(file).split(b'\n') {
            if let Ok(entry) = serde_json::from_slice::<Entry>(&line?) {
                if entries.len() == limit {
                    entries.pop_front();
                }
                entries.push_back(entry);
            }
        }
    }
    Ok(entries.into())
}
