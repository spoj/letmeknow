//! Machine listeners can opt into complete content without enlarging every parked inbox.
//! The log is synced before a wake is queued. Read backwards from its end so recent
//! messages need one read even when the device has a large shared history.

use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Preserve the explicit truncation marker if the record has already expired.
pub(crate) fn complete(log: &Path, line: String) -> std::io::Result<String> {
    if !line.contains("\"truncated\":true") {
        return Ok(line);
    }
    let wake: Value = serde_json::from_str(&line)?;
    if wake["type"] != "message" || wake["truncated"] != true {
        return Ok(line);
    }
    let mut file = match File::open(log) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(line),
        other => other?,
    };
    let mut end = file.metadata()?.len();
    let mut buf = vec![0; 64 * 1024];
    let mut row = Vec::new();
    let mut complete = false;
    while end != 0 {
        let n = end.min(buf.len() as u64) as usize;
        end -= n as u64;
        file.seek(SeekFrom::Start(end))?;
        file.read_exact(&mut buf[..n])?;
        for &byte in buf[..n].iter().rev() {
            if byte != b'\n' {
                if complete { row.push(byte); }
            } else {
                if let Some(found) = matching_line(&mut row, &wake) { return Ok(found); }
                complete = true;
                row.clear();
            }
        }
    }
    Ok(matching_line(&mut row, &wake).unwrap_or(line))
}

fn matching_line(row: &mut [u8], wake: &Value) -> Option<String> {
    if row.len() < crate::short::CONTENT { return None; }
    row.reverse();
    let mut item: Value = serde_json::from_slice(row).ok()?;
    // Compare all fields, including group, sender, seq, time and the compact ID.
    crate::short::cut(&mut item);
    (item == *wake).then(|| String::from_utf8(row.to_vec()).expect("parsed JSON"))
}

#[test]
fn matching_event_across_block_boundaries_ignores_partial_tails_and_other_rooms() {
    use crate::short::{cut, line};
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log.jsonl");
    let mut item = json!({"type":"message","group":"g","id":"same","content":"🐈".repeat(80_000)});
    let full = line(&item);
    let mut other = item.clone();
    other["group"] = json!("other");
    cut(&mut item);
    let short = line(&item);
    std::fs::write(&log, format!("{full}\n{}\n{full}", line(&other))).unwrap();
    assert_eq!(complete(&log, short.clone()).unwrap(), full);
    std::fs::write(&log, format!("{}\n{full}", line(&other))).unwrap();
    assert_eq!(complete(&log, short.clone()).unwrap(), short);
}
