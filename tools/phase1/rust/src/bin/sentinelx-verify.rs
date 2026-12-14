use base64ct::{Base64UrlUnpadded, Encoding};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

#[path = "support/checkpoint_state.rs"]
mod checkpoint_state;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MAX_OBJECT: usize = 32 * 1024 * 1024;
const MAX_CHUNK: usize = 4 * 1024 * 1024;
const CHUNK_RECORDS: usize = 4096;
const CHUNK_LIMIT: usize = 1024;
const MAX_SEQUENCE: usize = 100_000_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format_version: u32,
    workspace_id: String,
    case_id: String,
    creator_id: String,
    created_at: String,
    stream: Stream,
    anchor: Anchor,
    policy_sha256: String,
    rule_pack_sha256: String,
    objects: Option<Vec<Object>>,
    chunks: Option<Vec<Chunk>>,
    event_kind: Option<String>,
    rule_pack_size_bytes: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stream {
    agent_id: String,
    stream_id: String,
    first_seq: String,
    last_seq: String,
    head_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Anchor {
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    sha256: String,
    size_bytes: usize,
    kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    first_seq: String,
    last_seq: String,
    previous_sha256: String,
    head_sha256: String,
    sha256: String,
    size_bytes: usize,
}

struct EventChain {
    count: usize,
    head: [u8; 32],
    capture: Option<String>,
    policies: BTreeSet<String>,
    remembered: Option<ChainHead>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ChainHead {
    sequence: usize,
    hash: [u8; 32],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointEnvelope {
    checkpoint: Value,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    format_version: u32,
    workspace_id: String,
    agent_id: String,
    stream_id: String,
    genesis_sha256: String,
    last_seq: String,
    head_sha256: String,
}

enum TrustedEnd<'a> {
    None,
    Head(&'a str),
    Checkpoints(&'a Path, &'a Path, Option<&'a Path>, Option<(&'a Path, &'a Path)>),
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err("expected a bounded regular file".into());
    }
    let mut output = Vec::new();
    File::open(path)?.take((limit + 1) as u64).read_to_end(&mut output)?;
    if output.len() > limit {
        return Err("file size limit exceeded".into());
    }
    Ok(output)
}

fn canonical_value(bytes: &[u8]) -> Result<Value> {
    let json: Value = serde_json::from_slice(bytes)?;
    if serde_json_canonicalizer::to_vec(&json)? != bytes {
        return Err("JSON is not canonical, or contains duplicate keys".into());
    }
    Ok(json)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn digest(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("expected lowercase SHA-256 hex".into());
    }
    let mut output = [0; 32];
    for (position, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[position * 2..position * 2 + 2], 16)?;
    }
    Ok(output)
}

fn sequence(value: &str, maximum: usize) -> Result<usize> {
    let seq = value.parse::<usize>()?;
    if !(1..=maximum).contains(&seq) || value != seq.to_string() {
        return Err("invalid signed stream sequence".into());
    }
    Ok(seq)
}

fn uuid(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(i, b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
    })
}

fn trusted_key(path: &Path) -> Result<VerifyingKey> {
    let key = read(path, 65)?;
    if key.len() != 65 || key[0] != 4 {
        return Err("expected trusted SEC1 P-256 public key".into());
    }
    Ok(VerifyingKey::from_sec1_bytes(&key)?)
}

fn verify_signature(key: &VerifyingKey, domain: &[u8], payload: &[u8], encoded: &str) -> Result<()> {
    let mut data = [0_u8; 64];
    let signature = Signature::from_slice(Base64UrlUnpadded::decode(encoded, &mut data)?)?;
    key.verify(&[domain, payload].concat(), &signature)?;
    Ok(())
}

fn verify_checkpoints(
    package: &Path, directory: &Path, key_path: &Path, export_key: &VerifyingKey,
    manifest: &Manifest, genesis: [u8; 32],
) -> Result<(ChainHead, VerifyingKey)> {
    if !fs::symlink_metadata(directory)?.is_dir() ||
        fs::canonicalize(directory)?.starts_with(fs::canonicalize(package)?) ||
        fs::canonicalize(key_path)?.starts_with(fs::canonicalize(package)?) {
        return Err("checkpoint custody and its trusted key must be outside the evidence package".into());
    }
    let key = trusted_key(key_path)?;
    if &key == export_key {
        return Err("checkpoint custody must use a distinct trusted key".into());
    }
    let mut latest = None;
    for (index, entry) in fs::read_dir(directory)?.enumerate() {
        if index >= 1024 {
            return Err("checkpoint directory entry limit exceeded".into());
        }
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or("invalid checkpoint filename")?;
        if name.strip_prefix(".sentinelx-checkpoint-").and_then(|value| value.strip_suffix(".tmp"))
            .is_some_and(|value| value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())) {
            continue;
        }
        let json = canonical_value(&read(&entry.path(), 8192)?)?;
        let envelope: CheckpointEnvelope = serde_json::from_value(json)?;
        verify_signature(&key, b"SX/CHECKPOINT/v1\0",
            &serde_json_canonicalizer::to_vec(&envelope.checkpoint)?, &envelope.signature)?;
        let checkpoint: Checkpoint = serde_json::from_value(envelope.checkpoint)?;
        let end = sequence(&checkpoint.last_seq, MAX_SEQUENCE)?;
        if checkpoint.format_version != 1 || name != format!("checkpoint-{end:09}.json") ||
            checkpoint.workspace_id != manifest.workspace_id || checkpoint.agent_id != manifest.stream.agent_id ||
            checkpoint.stream_id != manifest.stream.stream_id || digest(&checkpoint.genesis_sha256)? != genesis {
            return Err("checkpoint does not match the trusted enrollment or format".into());
        }
        let hash = digest(&checkpoint.head_sha256)?;
        if latest.is_none_or(|head: ChainHead| end > head.sequence) {
            latest = Some(ChainHead { sequence: end, hash });
        }
    }
    let latest = latest.ok_or("no signed checkpoints in trusted custody")?;
    Ok((latest, key))
}

fn verify_events(bytes: &[u8], manifest: &Manifest, chain: &mut EventChain, end: usize, kind: &str) -> Result<()> {
    if !bytes.ends_with(b"\n") {
        return Err("event object must end in a newline".into());
    }
    for line in bytes[..bytes.len() - 1].split(|byte| *byte == b'\n') {
        chain.count += 1;
        let count = chain.count;
        if count > end || line.len() > 64 * 1024 {
            return Err("event count or record size exceeds the signed bounds".into());
        }
        let mut item = canonical_value(line)?;
        let fields = item.as_object_mut().ok_or("expected event object")?;
        let event_id = format!("{}/{}/{}", manifest.stream.agent_id, manifest.stream.stream_id, count);
        let source = fields.get("source").ok_or("expected event source")?;
        let mode = source.get("capture_mode").and_then(Value::as_str).unwrap_or("fixture");
        let class = fields.get("data_class").and_then(Value::as_str);
        let label = (kind, mode, source.get("kind").and_then(Value::as_str), class);
        if !matches!(label, ("synthetic", "fixture", Some("fixture"), Some("synthetic")) |
            ("synthetic", "sysmon-xml-fixture", Some("sysmon" | "agent-health"), Some("synthetic")) |
            ("minimized-record", "sysmon-evtx", Some("sysmon" | "agent-health"), Some("evtx-replay")) |
            ("minimized-record", "sysmon-channel", Some("sysmon" | "agent-health"), Some("approved-device"))) ||
            chain.capture.as_deref().is_some_and(|previous| previous != mode) {
            return Err("event provenance disagrees with the signed object kind or preceding events".into());
        }
        chain.capture.get_or_insert_with(|| mode.to_owned());
        if fields.get("workspace_id").and_then(Value::as_str) != Some(&manifest.workspace_id) ||
            fields.get("agent_id").and_then(Value::as_str) != Some(&manifest.stream.agent_id) ||
            fields.get("stream_id").and_then(Value::as_str) != Some(&manifest.stream.stream_id) ||
            fields.get("event_id").and_then(Value::as_str) != Some(&event_id) ||
            fields.get("agent_seq").and_then(Value::as_str) != Some(&count.to_string()) {
            return Err("event identity or exact sequence mismatch".into());
        }
        if manifest.format_version == 2 {
            let policy = fields.get("collection_policy_version").and_then(Value::as_str)
                .filter(|p| (1..=80).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
                .ok_or("invalid event collection policy")?;
            if !chain.policies.contains(policy) {
                if chain.policies.len() == 4096 {
                    return Err("collection policy limit exceeded".into());
                }
                chain.policies.insert(policy.to_owned());
            }
        }
        let preceding = fields.remove("previous_hash").ok_or("missing previous hash")?;
        if digest(preceding.as_str().ok_or("invalid previous hash")?)? != chain.head {
            return Err("record predecessor mismatch".into());
        }
        let head = fields.remove("record_hash").ok_or("missing record hash")?;
        let preimage = sha256(&serde_json_canonicalizer::to_vec(&item)?);
        chain.head = sha256(&[b"SX/RECORD/v1\0".as_slice(), &chain.head, &preimage].concat());
        if digest(head.as_str().ok_or("invalid record hash")?)? != chain.head {
            return Err("record hash mismatch".into());
        }
        if chain.remembered.is_some_and(|floor| floor.sequence == count && floor.hash != chain.head) {
            return Err("event chain diverges from the remembered checkpoint".into());
        }
    }
    if chain.count != end {
        return Err("event object does not reach its signed sequence".into());
    }
    Ok(())
}

fn verify_object_names<'a>(directory: &Path, names: impl IntoIterator<Item = &'a str>, count: usize) -> Result<()> {
    if !fs::symlink_metadata(directory)?.is_dir() {
        return Err("objects must be a regular directory".into());
    }
    let expected: BTreeSet<_> = names.into_iter().map(std::ffi::OsString::from).collect();
    let actual = fs::read_dir(directory)?.take(count + 1)
        .map(|entry| entry.map(|item| item.file_name()))
        .collect::<std::io::Result<BTreeSet<_>>>()?;
    if expected.len() != count || actual != expected {
        return Err("missing, extra, or duplicate evidence object".into());
    }
    Ok(())
}

fn verify_object(directory: &Path, name: &str, size: usize) -> Result<Vec<u8>> {
    let expected = digest(name)?;
    let bytes = read(&directory.join(name), size)?;
    if bytes.len() != size || sha256(&bytes) != expected {
        return Err("evidence object byte length or digest mismatch".into());
    }
    Ok(bytes)
}

fn verify_chunked(directory: &Path, manifest: &Manifest, end: usize, chain: &mut EventChain) -> Result<usize> {
    let chunks = manifest.chunks.as_ref().ok_or("chunked manifest is missing its chunks")?;
    let rule_size = manifest.rule_pack_size_bytes.ok_or("chunked manifest is missing its rule pack size")?;
    let kind = manifest.event_kind.as_deref().ok_or("chunked manifest is missing its event kind")?;
    if manifest.objects.is_some() || !(1..=CHUNK_LIMIT).contains(&chunks.len()) || !(1..=MAX_OBJECT).contains(&rule_size) ||
        !matches!(kind, "synthetic" | "minimized-record") {
        return Err("invalid chunked manifest fields".into());
    }
    verify_object_names(directory, chunks.iter().map(|chunk| chunk.sha256.as_str())
        .chain(std::iter::once(manifest.rule_pack_sha256.as_str())), chunks.len() + 1)?;
    let mut total = rule_size;
    for chunk in chunks {
        let first = sequence(&chunk.first_seq, end)?;
        let last = sequence(&chunk.last_seq, end)?;
        if first != chain.count + 1 || last < first || last - first >= CHUNK_RECORDS ||
            digest(&chunk.previous_sha256)? != chain.head || !(1..=MAX_CHUNK).contains(&chunk.size_bytes) {
            return Err("invalid chunk sequence, predecessor, or size".into());
        }
        total = total.checked_add(chunk.size_bytes).ok_or("aggregate size overflow")?;
        if total > 1024 * 1024 * 1024 {
            return Err("chunked package size limit exceeded".into());
        }
        let bytes = verify_object(directory, &chunk.sha256, chunk.size_bytes)?;
        verify_events(&bytes, manifest, chain, last, kind)?;
        if digest(&chunk.head_sha256)? != chain.head {
            return Err("chunk does not reach its signed head".into());
        }
    }
    if sha256(&serde_json_canonicalizer::to_vec(&chain.policies)?) != digest(&manifest.policy_sha256)? {
        return Err("event collection policies disagree with the manifest".into());
    }
    canonical_value(&verify_object(directory, &manifest.rule_pack_sha256, rule_size)?)?;
    Ok(chunks.len() + 1)
}

fn verify_legacy(directory: &Path, manifest: &Manifest, end: usize, chain: &mut EventChain) -> Result<usize> {
    let objects = manifest.objects.as_ref().ok_or("legacy manifest is missing its objects")?;
    if objects.len() != 3 || manifest.chunks.is_some() || manifest.rule_pack_size_bytes.is_some() ||
        manifest.event_kind.is_some() {
        return Err("invalid legacy manifest fields".into());
    }
    verify_object_names(directory, objects.iter().map(|item| item.sha256.as_str()), objects.len())?;
    let mut has_rules = false;
    let mut total = 0_usize;
    for entry in objects {
        total = total.checked_add(entry.size_bytes).ok_or("aggregate size overflow")?;
        if entry.size_bytes > MAX_OBJECT || total > 64 * 1024 * 1024 {
            return Err("package size limit exceeded".into());
        }
        let bytes = verify_object(directory, &entry.sha256, entry.size_bytes)?;
        match entry.kind.as_str() {
            "synthetic" | "minimized-record" if chain.count == 0 => {
                verify_events(&bytes, manifest, chain, end, &entry.kind)?;
            }
            "derived" => {
                canonical_value(&bytes)?;
                has_rules |= entry.sha256 == manifest.rule_pack_sha256;
            }
            _ => return Err("unexpected evidence object kind".into()),
        }
    }
    if !has_rules {
        return Err("signed rule pack object is missing".into());
    }
    Ok(objects.len())
}

fn verify(directory: &Path, public: &Path, genesis: &str, expected: TrustedEnd<'_>) -> Result<()> {
    if !fs::symlink_metadata(directory)?.is_dir() {
        return Err("expected a regular package directory".into());
    }
    let entries: BTreeSet<_> = fs::read_dir(directory)?.take(4)
        .map(|entry| entry.map(|item| item.file_name()))
        .collect::<std::io::Result<_>>()?;
    if entries != ["manifest.json", "manifest.sig", "objects"].map(Into::into).into_iter().collect() {
        return Err("unexpected files in package".into());
    }
    let manifest_bytes = read(&directory.join("manifest.json"), 512 * 1024)?;
    let value = canonical_value(&manifest_bytes)?;
    let fields = value.as_object().ok_or("expected a manifest object")?.len();
    let domain = match value.get("format_version").and_then(Value::as_u64) {
        Some(1) if manifest_bytes.len() <= 128 * 1024 && fields == 10 => b"SX/MANIFEST/v1\0".as_slice(),
        Some(2) if fields == 12 => b"SX/MANIFEST/v2\0".as_slice(),
        _ => return Err("unsupported evidence manifest version or size".into()),
    };
    let key = trusted_key(public)?;
    let encoded = read(&directory.join("manifest.sig"), 86)?;
    verify_signature(&key, domain, &manifest_bytes, std::str::from_utf8(&encoded)?)?;
    let manifest: Manifest = serde_json::from_value(value)?;
    if manifest.anchor.kind != "absent" || manifest.stream.first_seq != "1" ||
        ![&manifest.workspace_id, &manifest.stream.agent_id, &manifest.stream.stream_id,
          &manifest.case_id, &manifest.creator_id].into_iter().all(|id| uuid(id)) ||
        manifest.created_at.len() != 28 || !manifest.created_at.ends_with('Z') {
        return Err("unsupported evidence manifest".into());
    }
    digest(&manifest.policy_sha256)?;
    digest(&manifest.rule_pack_sha256)?;
    let objects_dir = directory.join("objects");
    let genesis = digest(genesis)?;
    let maximum = if manifest.format_version == 1 { 10_000 } else { CHUNK_LIMIT * CHUNK_RECORDS };
    let count = sequence(&manifest.stream.last_seq, maximum)?;
    let signed = ChainHead { sequence: count, hash: digest(&manifest.stream.head_sha256)? };
    let mut state = None;
    let completeness = match expected {
        TrustedEnd::Head(head) => {
            if digest(head)? != signed.hash {
                return Err("trusted expected head does not match the signed prefix".into());
            }
            "expected-head-matched"
        }
        TrustedEnd::Checkpoints(custody, checkpoint_key, state_directory, transition) => {
            let (latest, current) = verify_checkpoints(directory, custody, checkpoint_key, &key, &manifest, genesis)?;
            if let Some(path) = state_directory {
                let transition = transition.map(|(proof, previous)| checkpoint_state::transition(
                    proof, previous, directory, &current, &manifest, genesis)).transpose()?;
                let guard = checkpoint_state::Guard::open(path, directory, custody, &manifest, genesis, &current, transition)?;
                guard.check(latest)?;
                state = Some(guard);
            }
            if latest != signed {
                return Err("latest trusted checkpoint does not match the signed prefix".into());
            }
            if state.is_some() { "trusted-checkpoint-state-matched" } else { "trusted-checkpoint-matched" }
        }
        TrustedEnd::None => "external-anchor-unproven",
    };
    let remembered = state.as_ref().and_then(checkpoint_state::Guard::remembered);
    let mut chain = EventChain { count: 0, head: genesis, capture: None, policies: BTreeSet::new(), remembered };
    let objects = if manifest.format_version == 1 {
        verify_legacy(&objects_dir, &manifest, count, &mut chain)?
    } else {
        verify_chunked(&objects_dir, &manifest, count, &mut chain)?
    };
    if chain.count != count || chain.head != signed.hash {
        return Err("event prefix does not reach the signed head".into());
    }
    if let Some(guard) = state {
        guard.remember(signed)?;
    }
    println!("{}", serde_json::json!({
        "signature": "valid", "objects": objects, "events": count,
        "manifest_sha256": hex(&sha256(&manifest_bytes)), "completeness": completeness,
    }));
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [command, directory] if command == "init-checkpoint-state" => checkpoint_state::initialize(Path::new(directory)),
        [package, public, genesis] => verify(Path::new(package), Path::new(public), genesis, TrustedEnd::None),
        [package, public, genesis, expected] =>
            verify(Path::new(package), Path::new(public), genesis, TrustedEnd::Head(expected)),
        [package, public, genesis, flag, custody, checkpoint_key] if flag == "--checkpoints" =>
            verify(Path::new(package), Path::new(public), genesis,
                TrustedEnd::Checkpoints(Path::new(custody), Path::new(checkpoint_key), None, None)),
        [package, public, genesis, flag, custody, checkpoint_key, state_flag, state]
            if flag == "--checkpoints" && state_flag == "--checkpoint-state" =>
            verify(Path::new(package), Path::new(public), genesis,
                TrustedEnd::Checkpoints(Path::new(custody), Path::new(checkpoint_key), Some(Path::new(state)), None)),
        [package, public, genesis, flag, custody, checkpoint_key, state_flag, state, transition, proof, previous]
            if flag == "--checkpoints" && state_flag == "--checkpoint-state" && transition == "--key-transition" =>
            verify(Path::new(package), Path::new(public), genesis, TrustedEnd::Checkpoints(
                Path::new(custody), Path::new(checkpoint_key), Some(Path::new(state)),
                Some((Path::new(proof), Path::new(previous))))),
        _ => Err("usage: sentinelx-verify PACKAGE_DIR TRUSTED_PUBLIC_SEC1 GENESIS_SHA256 [EXPECTED_HEAD | --checkpoints CUSTODY_DIR CHECKPOINT_PUBLIC_SEC1 [--checkpoint-state STATE_DIR [--key-transition PROOF OLD_PUBLIC_SEC1]]] or sentinelx-verify init-checkpoint-state NEW_STATE_DIR".into()),
    }
}
