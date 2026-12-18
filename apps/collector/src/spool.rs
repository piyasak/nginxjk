//! Bounded on-disk spool. Events are appended as JSON lines into segment files; when the
//! byte budget is exceeded the oldest segments are dropped and counted, never silently.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use rustgate_contracts::events::EventEnvelope;

pub const DEFAULT_MAX_BYTES: u64 = 256 * 1024 * 1024;
const SEGMENT_BYTES: u64 = 4 * 1024 * 1024;

pub struct Spool {
    dir: PathBuf,
    max_bytes: u64,
    /// Events dropped since the last successful report.
    pub dropped: u64,
}

impl Spool {
    pub fn open(dir: &Path, max_bytes: u64) -> anyhow::Result<Spool> {
        std::fs::create_dir_all(dir)?;
        Ok(Spool {
            dir: dir.to_path_buf(),
            max_bytes,
            dropped: 0,
        })
    }

    fn segments(&self) -> anyhow::Result<Vec<PathBuf>> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|e| e == "jsonl").unwrap_or(false))
            .collect();
        v.sort();
        Ok(v)
    }

    pub fn bytes(&self) -> u64 {
        self.segments().unwrap_or_default().iter().filter_map(|p| std::fs::metadata(p).ok()).map(|m| m.len()).sum()
    }

    fn count_lines(p: &Path) -> u64 {
        File::open(p).map(|f| BufReader::new(f).lines().count() as u64).unwrap_or(0)
    }

    pub fn append(&mut self, events: &[EventEnvelope]) -> anyhow::Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let segs = self.segments()?;
        let current = match segs.last() {
            Some(p) if std::fs::metadata(p).map(|m| m.len() < SEGMENT_BYTES).unwrap_or(false) => p.clone(),
            _ => self.dir.join(format!("{:020}.jsonl", chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0))),
        };
        let mut f = OpenOptions::new().create(true).append(true).open(&current)?;
        for e in events {
            let mut line = serde_json::to_vec(e)?;
            line.push(b'\n');
            f.write_all(&line)?;
        }
        f.sync_data()?;
        // Enforce the budget by dropping the oldest complete segments.
        let mut segs = self.segments()?;
        while self.bytes() > self.max_bytes && segs.len() > 1 {
            let oldest = segs.remove(0);
            self.dropped += Self::count_lines(&oldest);
            std::fs::remove_file(&oldest)?;
        }
        if self.bytes() > self.max_bytes {
            // Single oversized segment: truncate it entirely rather than exceed the budget.
            if let Some(only) = segs.first() {
                self.dropped += Self::count_lines(only);
                std::fs::remove_file(only)?;
            }
        }
        Ok(())
    }

    /// Oldest segment's events, up to `max` (the whole segment is acknowledged at once).
    pub fn peek(&self, max: usize) -> anyhow::Result<Option<(PathBuf, Vec<EventEnvelope>)>> {
        let Some(first) = self.segments()?.into_iter().next() else { return Ok(None) };
        let f = File::open(&first)?;
        let mut out = vec![];
        for line in BufReader::new(f).lines() {
            let line = line?;
            if let Ok(e) = serde_json::from_str::<EventEnvelope>(&line) {
                out.push(e);
            }
            if out.len() >= max {
                break;
            }
        }
        Ok(Some((first, out)))
    }

    /// Remove the first `n` events of a segment after the controller accepted them.
    pub fn ack(&self, segment: &Path, n: usize) -> anyhow::Result<()> {
        let f = File::open(segment)?;
        let rest: Vec<String> = BufReader::new(f).lines().skip(n).collect::<Result<_, _>>()?;
        if rest.is_empty() {
            std::fs::remove_file(segment)?;
        } else {
            let tmp = segment.with_extension("tmp");
            std::fs::write(&tmp, rest.join("\n") + "\n")?;
            std::fs::rename(tmp, segment)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(i: usize) -> EventEnvelope {
        EventEnvelope {
            source_id: "s".into(),
            event_id: format!("e{i}"),
            observed_at: chrono::Utc::now(),
            cluster_id: None,
            service_id: None,
            node: None,
            route_id: None,
            request_id: None,
            kind: "runtime.falco".into(),
            source: "falco".into(),
            severity: Some("low".into()),
            simulated: false,
            attributes: serde_json::json!({"pad": "x".repeat(200)}),
        }
    }

    #[test]
    fn soc02_spool_survives_reopen_and_acks() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Spool::open(d.path(), DEFAULT_MAX_BYTES).unwrap();
        s.append(&(0..10).map(ev).collect::<Vec<_>>()).unwrap();
        let s2 = Spool::open(d.path(), DEFAULT_MAX_BYTES).unwrap();
        let (seg, batch) = s2.peek(4).unwrap().unwrap();
        assert_eq!(batch.len(), 4);
        s2.ack(&seg, 4).unwrap();
        let (_, rest) = s2.peek(100).unwrap().unwrap();
        assert_eq!(rest.len(), 6);
        assert_eq!(rest[0].event_id, "e4");
    }

    #[test]
    fn soc02_spool_is_bounded_and_counts_drops() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Spool::open(d.path(), 2_000).unwrap();
        for i in 0..50 {
            s.append(&[ev(i)]).unwrap();
        }
        assert!(s.bytes() <= 2_000, "spool exceeded budget: {}", s.bytes());
        assert!(s.dropped > 0, "drops must be counted");
    }
}
