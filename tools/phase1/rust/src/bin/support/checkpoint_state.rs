use super::{ChainHead, MAX_SEQUENCE, Manifest, Result, canonical_value, digest, hex, read, sequence, sha256,
    trusted_key, verify_signature};
use p256::ecdsa::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    format_version: u32,
    remembered: Option<Remembered>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Remembered {
    enrollment: Enrollment,
    last_seq: String,
    head_sha256: String,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    workspace_id: String,
    agent_id: String,
    stream_id: String,
    genesis_sha256: String,
    checkpoint_key_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionEnvelope {
    transition: Value,
    old_signature: String,
    new_signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionRecord {
    format_version: u32,
    workspace_id: String,
    agent_id: String,
    stream_id: String,
    genesis_sha256: String,
    last_seq: String,
    head_sha256: String,
    old_key_sha256: String,
    new_key_sha256: String,
}

pub(super) struct Transition {
    previous_key: String,
    anchor: ChainHead,
}

pub(super) fn transition(
    proof: &Path, previous: &Path, package: &Path, current: &VerifyingKey,
    manifest: &Manifest, genesis: [u8; 32],
) -> Result<Transition> {
    let package = fs::canonicalize(package)?;
    if fs::canonicalize(proof)?.starts_with(&package) || fs::canonicalize(previous)?.starts_with(&package) {
        return Err("key transition proof and previous key must be outside the evidence".into());
    }
    let previous_key = trusted_key(previous)?;
    if &previous_key == current {
        return Err("key transition requires distinct keys".into());
    }
    let envelope: TransitionEnvelope = serde_json::from_value(canonical_value(&read(proof, 8192)?)?)?;
    let bytes = serde_json_canonicalizer::to_vec(&envelope.transition)?;
    let domain = b"SX/CHECKPOINT-KEY/v1\0";
    verify_signature(&previous_key, domain, &bytes, &envelope.old_signature)?;
    verify_signature(current, domain, &bytes, &envelope.new_signature)?;
    let record: TransitionRecord = serde_json::from_value(envelope.transition)?;
    if record.format_version != 1 || record.workspace_id != manifest.workspace_id ||
        record.agent_id != manifest.stream.agent_id || record.stream_id != manifest.stream.stream_id ||
        digest(&record.genesis_sha256)? != genesis || record.old_key_sha256 != fingerprint(&previous_key) ||
        record.new_key_sha256 != fingerprint(current) {
        return Err("key transition does not match the trusted enrollment or keys".into());
    }
    Ok(Transition { previous_key: record.old_key_sha256, anchor: ChainHead {
        sequence: sequence(&record.last_seq, MAX_SEQUENCE)?, hash: digest(&record.head_sha256)?,
    }})
}

fn fingerprint(key: &VerifyingKey) -> String {
    hex(&sha256(key.to_encoded_point(false).as_bytes()))
}

pub(super) struct Guard {
    directory: PathBuf,
    enrollment: Enrollment,
    remembered: Option<ChainHead>,
    key_changed: bool,
    _lock: File,
}

pub(super) fn initialize(directory: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(directory)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(directory)?;
    File::create_new(directory.join("lock"))?.sync_all()?;
    publish(directory, &State { format_version: 1, remembered: None })?;
    Ok(())
}

impl Guard {
    pub(super) fn open(
        directory: &Path, package: &Path, custody: &Path, manifest: &Manifest,
        genesis: [u8; 32], key: &VerifyingKey, transition: Option<Transition>,
    ) -> Result<Self> {
        if !fs::symlink_metadata(directory)?.is_dir() {
            return Err("checkpoint state requires its own initialized directory".into());
        }
        let directory = fs::canonicalize(directory)?;
        for external in [fs::canonicalize(package)?, fs::canonicalize(custody)?] {
            if directory.starts_with(&external) || external.starts_with(&directory) {
                return Err("checkpoint state must be separate from evidence and custody directories".into());
            }
        }
        let lock_path = directory.join("lock");
        if !fs::symlink_metadata(&lock_path)?.is_file() {
            return Err("checkpoint state lock must be a regular file".into());
        }
        let lock = File::options().read(true).write(true).open(lock_path)?;
        lock.try_lock()?;
        let encoded = read(&directory.join("state.json"), 4096)?;
        let state: State = serde_json::from_value(canonical_value(&encoded)?)?;
        if state.format_version != 1 ||
            serde_json_canonicalizer::to_vec(&state)? != encoded {
            return Err("invalid checkpoint state".into());
        }
        let enrollment = Enrollment {
            workspace_id: manifest.workspace_id.clone(),
            agent_id: manifest.stream.agent_id.clone(),
            stream_id: manifest.stream.stream_id.clone(),
            genesis_sha256: hex(&genesis),
            checkpoint_key_sha256: fingerprint(key),
        };
        let mut key_changed = false;
        let remembered = if let Some(mut entry) = state.remembered {
            let head = ChainHead { sequence: sequence(&entry.last_seq, MAX_SEQUENCE)?, hash: digest(&entry.head_sha256)? };
            key_changed = entry.enrollment.checkpoint_key_sha256 != enrollment.checkpoint_key_sha256;
            if key_changed {
                let approved = transition.ok_or("checkpoint key change requires a signed transition")?;
                if approved.previous_key != entry.enrollment.checkpoint_key_sha256 || approved.anchor != head {
                    return Err("key transition does not match the remembered checkpoint and key".into());
                }
                entry.enrollment.checkpoint_key_sha256 = enrollment.checkpoint_key_sha256.clone();
            }
            if entry.enrollment != enrollment {
                return Err("checkpoint state belongs to a different enrollment".into());
            }
            Some(head)
        } else {
            if transition.is_some() {
                return Err("key transition requires a previously verified checkpoint".into());
            }
            None
        };
        Ok(Self { directory, enrollment, remembered, key_changed, _lock: lock })
    }

    pub(super) fn remembered(&self) -> Option<ChainHead> {
        self.remembered
    }

    pub(super) fn check(&self, incoming: ChainHead) -> Result<()> {
        if let Some(previous) = self.remembered {
            if incoming.sequence < previous.sequence {
                return Err("checkpoint rollback below the remembered sequence".into());
            }
            if incoming.sequence == previous.sequence && incoming.hash != previous.hash {
                return Err("checkpoint conflicts with the remembered head".into());
            }
        }
        Ok(())
    }

    pub(super) fn remember(self, incoming: ChainHead) -> Result<()> {
        if self.remembered == Some(incoming) && !self.key_changed {
            return Ok(());
        }
        let state = State {
            format_version: 1,
            remembered: Some(Remembered {
                enrollment: self.enrollment,
                last_seq: incoming.sequence.to_string(),
                head_sha256: hex(&incoming.hash),
            }),
        };
        publish(&self.directory, &state)
    }
}

fn publish(directory: &Path, state: &State) -> Result<()> {
    let temporary = directory.join("state.next");
    match fs::symlink_metadata(&temporary) {
        Ok(entry) if entry.is_file() => fs::remove_file(&temporary)?,
        Ok(_) => return Err("checkpoint state staging path must be a regular file".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let mut file = File::create_new(&temporary)?;
    file.write_all(&serde_json_canonicalizer::to_vec(state)?)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, directory.join("state.json"))?;
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    Ok(())
}
