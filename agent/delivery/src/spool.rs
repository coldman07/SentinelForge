//! One ordered outbox per sensor. Only the forwarder removes committed rows.
use rusqlite::{Connection, Result};
use std::path::Path;

pub(crate) struct Spool {
    db: Connection,
    pub depth: usize,
    bytes: usize,
    max_rows: usize,
    max_bytes: usize,
}

pub(crate) struct Batch {
    last: i64,
    bytes: usize,
    pub events: Vec<String>,
}

impl Spool {
    pub fn open(path: Option<&Path>) -> Result<Self> {
        let db = match path {
            Some(file) => Connection::open(file)?,
            None => Connection::open_in_memory()?,
        };
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA secure_delete=ON;
             PRAGMA journal_size_limit=8388608;
             CREATE TABLE IF NOT EXISTS outbox (seq INTEGER PRIMARY KEY, body BLOB NOT NULL);",
        )?;
        let (depth, bytes) = db.query_row(
            "SELECT count(*), coalesce(sum(length(body)),0) FROM outbox",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)? as usize,
                    row.get::<_, i64>(1)? as usize,
                ))
            },
        )?;
        Ok(Self {
            db,
            depth,
            bytes,
            max_rows: if path.is_some() { 200_000 } else { 4096 },
            max_bytes: if path.is_some() { 128 << 20 } else { 16 << 20 },
        })
    }

    // Preserve older evidence when full, including the in-flight prefix.
    pub fn append(&mut self, events: &[String]) -> Result<usize> {
        let tx = self.db.transaction()?;
        let mut insert = tx.prepare_cached("INSERT INTO outbox(body) VALUES (?)")?;
        let (mut depth, mut bytes) = (self.depth, self.bytes);
        for event in events {
            if depth >= self.max_rows
                || bytes + event.len() > self.max_bytes
                || event.len() > 1 << 20
            {
                continue;
            }
            insert.execute([event.as_bytes()])?;
            depth += 1;
            bytes += event.len();
        }
        drop(insert);
        tx.commit()?;
        let dropped = events.len() - (depth - self.depth);
        self.depth = depth;
        self.bytes = bytes;
        Ok(dropped)
    }

    pub fn peek(&self, limit: usize) -> Result<Batch> {
        let mut batch = Batch {
            last: 0,
            bytes: 0,
            events: Vec::new(),
        };
        let mut stmt = self
            .db
            .prepare_cached("SELECT seq,body FROM outbox ORDER BY seq LIMIT ?")?;
        let mut rows = stmt.query([limit as i64])?;
        while let Some(row) = rows.next()? {
            let body = row.get_ref(1)?.as_blob()?;
            if !batch.events.is_empty() && batch.bytes + body.len() > 512 << 10 {
                break;
            }
            batch.last = row.get(0)?;
            batch.bytes += body.len();
            batch
                .events
                .push(String::from_utf8_lossy(body).into_owned());
        }
        Ok(batch)
    }

    pub fn remove(&mut self, batch: Batch) -> Result<()> {
        self.db
            .execute("DELETE FROM outbox WHERE seq <= ?", [batch.last])?;
        self.depth -= batch.events.len();
        self.bytes -= batch.bytes;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_preserves_inflight_rows_and_only_removes_the_acknowledged_prefix() {
        let dir = std::env::temp_dir().join(format!("sf-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("spool.db");
        {
            let mut queue = Spool::open(Some(&file)).unwrap();
            queue.max_bytes = 6;
            assert_eq!(
                queue
                    .append(&["one".into(), "two".into(), "three".into()])
                    .unwrap(),
                1
            );
            assert_eq!(queue.peek(1).unwrap().events, ["one"]);
        }
        {
            let mut queue = Spool::open(Some(&file)).unwrap();
            assert_eq!((queue.depth, queue.bytes), (2, 6));
            let batch = queue.peek(1).unwrap();
            queue.max_rows = 3;
            assert_eq!(queue.append(&["three".into(), "four".into()]).unwrap(), 1);
            queue.remove(batch).unwrap();
            assert_eq!(queue.peek(64).unwrap().events, ["two", "three"]);
            assert_eq!((queue.depth, queue.bytes), (2, 8));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
