use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::File;
use std::io::Read;

const MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PENDING: usize = 512;
const LINE_WINDOW: usize = 256;

#[derive(Default)]
struct Group {
    first_line: usize,
    syscall_seen: bool,
    syscall: Option<SystemCall>,
    exec: bool,
    created: bool,
    conflict: bool,
}

struct SystemCall {
    pid: u32,
    ppid: u32,
    kind: &'static str,
}

fn fields(mut line: &str) -> Option<BTreeMap<&str, &str>> {
    let mut result = BTreeMap::new();
    while !line.is_empty() {
        line = line.trim_start();
        if line.is_empty() { break; }
        let eq = line.find('=')?;
        let name = &line[..eq];
        if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
            return None;
        }
        line = &line[eq + 1..];
        let value;
        if let Some(quoted) = line.strip_prefix('"') {
            let mut escaped = false;
            let mut ending = None;
            for (index, ch) in quoted.char_indices() {
                match (escaped, ch) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => { ending = Some(index); break; }
                    _ => {}
                }
            }
            let end = ending?;
            value = &quoted[..end];
            line = &quoted[end + 1..];
            if !line.is_empty() && !line.starts_with(char::is_whitespace) { return None; }
        } else {
            let end = line.find(char::is_whitespace).unwrap_or(line.len());
            value = &line[..end];
            line = &line[end..];
        }
        if result.insert(name, value).is_some() {
            return None;
        }
    }
    Some(result)
}

fn audit_key<'a>(fields: &BTreeMap<&'a str, &'a str>) -> Option<(&'a str, &'a str, u64)> {
    let identity = fields.get("msg")?.strip_prefix("audit(")?.strip_suffix("):")?;
    let (time, serial) = identity.rsplit_once(':')?;
    let (seconds, fraction) = time.split_once('.')?;
    if seconds.is_empty() || seconds.len() > 12 || fraction.is_empty() || fraction.len() > 9 ||
        !seconds.bytes().chain(fraction.bytes()).all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((fields.get("node").copied().unwrap_or(""), time, serial.parse().ok()?))
}

fn approved_syscall(values: &BTreeMap<&str, &str>) -> Option<SystemCall> {
    if values.get("arch").copied() != Some("c000003e") || values.get("success").copied() != Some("yes") {
        return None;
    }
    let kind = match (values.get("key").copied()?, values.get("syscall").copied()?) {
        ("sentinelx-fixture-exec", "59" | "322") => "process.exec",
        ("sentinelx-fixture-files", "2" | "85" | "257" | "437") => "file.create",
        _ => return None,
    };
    Some(SystemCall {
        pid: values.get("pid")?.parse().ok()?,
        ppid: values.get("ppid")?.parse().ok()?,
        kind,
    })
}

fn replay(input: &str) -> Value {
    let mut pending: BTreeMap<(&str, &str, u64), Group> = BTreeMap::new();
    let mut finished = BTreeMap::new();
    let mut events = Vec::new();
    let mut invalid = 0;
    let mut incomplete = 0;
    let mut unsupported = 0;
    for (index, line) in input.lines().enumerate() {
        if line.is_empty() { continue; }
        pending.retain(|_, event| {
            let retain = index - event.first_line <= LINE_WINDOW;
            incomplete += usize::from(!retain);
            retain
        });
        finished.retain(|_, seen| index - *seen <= LINE_WINDOW);
        let Some(values) = (line.len() <= 8192).then(|| fields(line)).flatten() else {
            invalid += 1;
            continue;
        };
        let Some(key) = audit_key(&values) else { invalid += 1; continue; };
        let kind = values.get("type").copied();
        if finished.contains_key(&key) { continue; }
        if kind == Some("EOE") {
            let Some(state) = pending.remove(&key) else { invalid += 1; continue; };
            finished.insert(key, index);
            let Some(call) = state.syscall else { unsupported += 1; continue; };
            if state.conflict || (call.kind == "process.exec" && !state.exec) || (call.kind == "file.create" && !state.created) {
                incomplete += 1;
                continue;
            }
            // Only the approved projection leaves the replay. PATH names, UIDs, node names and EXECVE args stay private.
            events.push(json!({"source":"auditd","type":call.kind,"audit_time":key.1,
                "serial":key.2.to_string(),"process":{"pid":call.pid,"parent_pid":call.ppid},"quality":"complete-fixture"}));
        } else if matches!(kind, Some("SYSCALL" | "EXECVE" | "PATH")) {
            if pending.len() == MAX_PENDING && !pending.contains_key(&key) {
                incomplete += 1;
                continue;
            }
            let state = pending.entry(key).or_insert_with(|| Group { first_line: index, ..Group::default() });
            match kind {
                Some("SYSCALL") => {
                    if state.syscall_seen { state.conflict = true; }
                    state.syscall_seen = true;
                    state.syscall = approved_syscall(&values);
                }
                Some("EXECVE") => state.exec = true,
                Some("PATH") => state.created |= values.get("nametype").copied() == Some("CREATE"),
                _ => {}
            }
        }
    }
    json!({"data_class":"synthetic","mode":"audit-record-replay","events":events,
        "invalid_records":invalid,"incomplete_groups":incomplete + pending.len(),"unsupported_groups":unsupported})
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("usage: sentinelx-audit-replay SYNTHETIC_AUDIT_LOG")?;
    if args.next().is_some() {
        return Err("expected exactly one audit fixture".into());
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("audit fixture exceeds replay size limit".into());
    }
    println!("{}", replay(std::str::from_utf8(&bytes)?));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::replay;

    #[test]
    fn joins_interleaved_records_and_minimizes_output() {
        let data = include_str!("../../../../../lab/fixtures/linux-audit-synthetic.log");
        let result = replay(data);
        let events = result["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["type"], "process.exec");
        assert_eq!(events[1]["type"], "file.create");
        assert_eq!(events[0]["process"]["pid"], 421);
        assert_eq!(result["incomplete_groups"], 1);
        assert_eq!(result["unsupported_groups"], 1);
        let output = result.to_string();
        assert!(!output.contains("fixture-secret"));
        assert!(!output.contains("/home/"));
    }
}
