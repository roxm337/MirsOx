//! Single-writer FIFO for redacted batches. Only the outage path writes events.
use super::*;
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use mirsox_agent::resources::BufferStatus;
use std::{
    collections::VecDeque,
    io::{Read, Write},
    path::{Path, PathBuf},
};

// Limit both file reads and inflation, independently of the total spool budget.
// The collector accepts at most 250 records from 4 KiB datagrams per batch.
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;

fn encode(batch: &Batch) -> io::Result<(Vec<u8>, &'static str)> {
    let plain = serde_json::to_vec(batch)?;
    if plain.len() > MAX_BATCH_BYTES {
        return Err(io::Error::other("Oversized event batch"));
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&plain)?;
    let compressed = encoder.finish()?;
    if compressed.len() < plain.len() {
        Ok((compressed, "batch.gz"))
    } else {
        Ok((plain, "batch"))
    }
}

fn decode(data: &[u8], gzip: bool) -> Option<Batch> {
    if data.len() > MAX_BATCH_BYTES {
        return None;
    }
    if !gzip {
        return serde_json::from_slice(data).ok();
    }
    let mut decoder = GzDecoder::new(data);
    let mut plain = Vec::new();
    decoder
        .by_ref()
        .take(MAX_BATCH_BYTES as u64 + 1)
        .read_to_end(&mut plain)
        .ok()?;
    // Require one complete member with a valid trailer and no trailing bytes.
    if plain.len() > MAX_BATCH_BYTES || !decoder.into_inner().is_empty() {
        return None;
    }
    serde_json::from_slice(&plain).ok()
}

const LIMIT: u64 = 32 * 1024 * 1024;
const MAX_FILES: usize = 4096;
const EXPIRY: Duration = Duration::from_secs(7 * 86400);
// Automatic bans need the address of a recent block. Keep it in memory while a slow
// database catches up. It is never written to the buffer files.
const RECENT: Duration = Duration::from_secs(60);

struct Entry {
    path: PathBuf,
    peers: Vec<IpAddr>,
    size: u64,
    count: u64,
    created: SystemTime,
}

pub(super) struct Spool {
    dir: PathBuf,
    queue: VecDeque<Entry>,
    next: u64,
    status: BufferStatus,
}

impl Spool {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let mut status: BufferStatus = fs::read(dir.join("status.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        status.bytes = 0;
        status.pending = 0;
        status.limit = LIMIT;
        let mut entries = Vec::new();
        let mut next = 0;
        for file in fs::read_dir(dir)? {
            let file = file?;
            let name = file.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(".writing-") {
                fs::remove_file(file.path())?;
                status.errors += 1;
                continue;
            }
            let Some((seq, count)) = name
                .strip_suffix(".batch.gz")
                .or_else(|| name.strip_suffix(".batch"))
                .and_then(|n| n.split_once('-'))
            else {
                continue;
            };
            let (Ok(seq), Ok(count)) = (seq.parse::<u64>(), count.parse::<u64>()) else {
                continue;
            };
            let meta = file.metadata()?;
            if !meta.is_file() || !(1..=BATCH as u64).contains(&count) {
                return Err(io::Error::other("Invalid buffer entry"));
            }
            next = next.max(seq + 1);
            status.bytes += meta.len();
            status.pending += count;
            entries.push(Entry {
                path: file.path(),
                peers: Vec::new(),
                size: meta.len(),
                count,
                created: meta.modified()?,
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self {
            dir: dir.into(),
            queue: entries.into(),
            next,
            status,
        })
    }

    fn atomic(&self, path: &Path, bytes: &[u8], durable: bool) -> io::Result<()> {
        let mut tmp = tempfile::Builder::new()
            .prefix(".writing-")
            .tempfile_in(&self.dir)?;
        tmp.write_all(bytes)?;
        if durable {
            tmp.as_file().sync_all()?;
        }
        tmp.persist(path)?;
        Ok(())
    }

    pub fn publish(&mut self) {
        self.status.at = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if self
            .atomic(
                &self.dir.join("status.json"),
                &serde_json::to_vec(&self.status).unwrap(),
                false,
            )
            .is_err()
        {
            eprintln!("Cannot publish event buffer status");
        }
    }

    pub fn pending(&self) -> bool {
        !self.queue.is_empty()
    }

    fn save(&mut self, batch: &Batch) -> io::Result<()> {
        let count = batch.ids.len() as u64;
        let (bytes, extension) = encode(batch)?;
        let size = bytes.len() as u64;
        if self.queue.len() >= MAX_FILES || self.status.bytes + size > self.status.limit {
            return Err(io::Error::other("Event buffer full"));
        }
        let path = self
            .dir
            .join(format!("{:020}-{count}.{extension}", self.next));
        self.atomic(&path, &bytes, true)?;
        self.next += 1;
        self.queue.push_back(Entry {
            path,
            peers: batch.peers.clone(),
            size,
            count,
            created: SystemTime::now(),
        });
        self.status.bytes += size;
        self.status.pending += count;
        if fs::File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .is_err()
        {
            self.status.errors += 1;
            eprintln!("Event buffer directory sync failed");
        }
        Ok(())
    }

    pub fn push(&mut self, batch: &Batch) {
        if let Err(error) = self.save(batch) {
            self.status.dropped += batch.ids.len() as u64;
            self.status.errors += 1;
            eprintln!("Dropped {} traffic events ({error})", batch.ids.len());
        }
    }

    // Count refused events as dropped and the rest of the batch as replayed.
    pub fn remove(&mut self, refused: u64) -> io::Result<()> {
        let entry = self.queue.front().unwrap();
        match fs::remove_file(&entry.path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        self.status.pending -= entry.count;
        self.status.bytes -= entry.size;
        self.status.replayed += entry.count - refused;
        self.status.dropped += refused;
        self.queue.pop_front();
        Ok(())
    }

    fn discard(&mut self) -> io::Result<()> {
        let count = self.queue.front().unwrap().count;
        self.remove(count)
    }

    pub fn expire(&mut self) -> io::Result<()> {
        while self
            .queue
            .front()
            .is_some_and(|e| e.created.elapsed().unwrap_or_default() >= EXPIRY)
        {
            self.discard()?;
        }
        for entry in &mut self.queue {
            if entry.created.elapsed().unwrap_or(RECENT) >= RECENT {
                entry.peers = Vec::new();
            }
        }
        Ok(())
    }

    pub fn front(&mut self) -> io::Result<Option<Batch>> {
        while let Some(entry) = self.queue.front() {
            let mut data = Vec::new();
            // A missing file must not hold up the batches behind it.
            match fs::File::open(&entry.path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                other => {
                    other?
                        .take(MAX_BATCH_BYTES as u64 + 1)
                        .read_to_end(&mut data)?;
                }
            }
            if let Some(mut batch) =
                decode(&data, entry.path.extension().is_some_and(|ext| ext == "gz"))
                && batch.valid_lengths(entry.count as usize)
            {
                batch.peers = entry.peers.clone();
                return Ok(Some(batch));
            }
            self.status.errors += 1;
            eprintln!("Discarding malformed buffered batch");
            self.discard()?;
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: &str) -> Batch {
        Batch {
            sites: vec!["shop".into()],
            ids: vec![id.into()],
            times: vec![1.0],
            clients: vec!["reference".into()],
            methods: vec!["GET".into()],
            routes: vec!["pages".into()],
            statuses: vec![200],
            actions: vec!["allowed".into()],
            reasons: vec!["allow".into()],
            durations: vec![1],
            peers: vec!["192.0.2.1".parse().unwrap()],
            sent: vec![Some(123)],
            rules: vec![None],
            crawlers: vec![None],
            risks: vec![None],
            countries: vec![None],
            evidence: vec![None],
        }
    }

    #[test]
    fn mixed_formats_survive_restart_and_remain_ordered() {
        let dir = tempfile::tempdir().unwrap();
        let old = serde_json::to_vec(&event("old")).unwrap();
        fs::write(dir.path().join("00000000000000000001-1.batch"), &old).unwrap();
        let mut spool = Spool::open(dir.path()).unwrap();
        spool.push(&event("new"));
        assert!(
            spool.queue[1]
                .path
                .ends_with("00000000000000000002-1.batch.gz")
        );
        let disk = spool.status.bytes;
        assert!(disk < 2 * old.len() as u64);
        drop(spool);
        let mut spool = Spool::open(dir.path()).unwrap();
        assert_eq!(spool.status.bytes, disk);
        for id in ["old", "new"] {
            assert_eq!(spool.front().unwrap().unwrap().ids, [id]);
            spool.remove(0).unwrap();
        }
        assert_eq!(spool.status.bytes, 0);
    }

    #[test]
    fn reject_truncated_corrupt_trailing_and_oversized_gzip() {
        let (mut bytes, ext) = encode(&event("sample")).unwrap();
        assert_eq!(ext, "batch.gz");
        assert!(decode(&bytes[..bytes.len() - 1], true).is_none());
        bytes.push(0);
        assert!(decode(&bytes, true).is_none());
        bytes.pop();
        let trailer = bytes.len() - 8;
        bytes[trailer] ^= 1;
        assert!(decode(&bytes, true).is_none());
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&vec![b' '; MAX_BATCH_BYTES + 1]).unwrap();
        encoder
            .write_all(&serde_json::to_vec(&event("small")).unwrap())
            .unwrap();
        assert!(decode(&encoder.finish().unwrap(), true).is_none());
    }

    #[test]
    fn keeps_oldest_within_limit_and_recovers_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut spool = Spool::open(dir.path()).unwrap();
        spool.push(&event("first"));
        spool.push(&event("second"));
        spool.status.limit = spool.status.bytes;
        spool.push(&event("third"));
        assert_eq!(spool.status.dropped, 1);
        spool.publish();
        drop(spool);
        let mut spool = Spool::open(dir.path()).unwrap();
        assert_eq!(spool.status.pending, 2);
        assert_eq!(spool.status.dropped, 1);
        for id in ["first", "second"] {
            let batch = spool.front().unwrap().unwrap();
            assert_eq!(batch.ids, [id]);
            assert!(batch.peers.is_empty());
            spool.remove(0).unwrap();
        }
        assert_eq!(spool.status.bytes, 0);
        assert_eq!(spool.status.replayed, 2);
        assert!(!spool.pending());
    }

    #[test]
    fn recent_addresses_stay_in_memory_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut spool = Spool::open(dir.path()).unwrap();
        spool.push(&event("recent"));
        let file = fs::read(&spool.queue[0].path).unwrap();
        assert!(decode(&file, true).unwrap().peers.is_empty());
        spool.expire().unwrap();
        assert_eq!(spool.front().unwrap().unwrap().peers, event("recent").peers);
        spool.queue[0].created -= RECENT;
        spool.expire().unwrap();
        assert!(spool.front().unwrap().unwrap().peers.is_empty());
    }

    #[test]
    fn missing_file_and_refused_events_are_counted() {
        let dir = tempfile::tempdir().unwrap();
        let mut spool = Spool::open(dir.path()).unwrap();
        for id in ["missing", "refused", "valid"] {
            spool.push(&event(id));
        }
        fs::remove_file(&spool.queue[0].path).unwrap();
        assert_eq!(spool.front().unwrap().unwrap().ids, ["refused"]);
        spool.remove(1).unwrap();
        assert_eq!(spool.front().unwrap().unwrap().ids, ["valid"]);
        spool.remove(0).unwrap();
        assert_eq!((spool.status.replayed, spool.status.dropped), (1, 2));
        assert_eq!((spool.status.pending, spool.status.bytes), (0, 0));
    }

    #[test]
    fn malformed_and_expired_batches_do_not_block_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let mut spool = Spool::open(dir.path()).unwrap();
        for id in ["expired", "broken", "valid"] {
            spool.push(&event(id));
        }
        spool.queue[0].created = SystemTime::UNIX_EPOCH;
        fs::write(&spool.queue[1].path, b"{").unwrap();
        spool.expire().unwrap();
        assert_eq!(spool.front().unwrap().unwrap().ids, ["valid"]);
        assert_eq!(spool.status.dropped, 2);
        assert_eq!(spool.status.errors, 1);
        assert_eq!(spool.status.pending, 1);
    }
}
