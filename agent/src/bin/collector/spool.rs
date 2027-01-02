//! Single-writer FIFO for redacted batches. Only the outage path writes events.
use super::*;
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use mirsox_agent::resources::{BufferStatus, Cause, Collection, CollectorStatus, Gap};
use std::{
    collections::VecDeque,
    io::{Read, Write},
    path::{Path, PathBuf},
};

// Limit both file reads and inflation, independently of the total spool budget.
// The collector accepts at most 250 records from 4 KiB datagrams per batch.
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;

fn now() -> u64 {
    seconds(SystemTime::now())
}

fn seconds(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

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
// Gaps older than the traffic they describe are of no use.
const MAX_GAPS: usize = 100;
const JOIN: u64 = 60;
// Attempts at a file that cannot be read or deleted, before the queue goes on without it.
const ATTEMPTS: u32 = 5;

struct Entry {
    path: PathBuf,
    peers: Vec<IpAddr>,
    size: u64,
    count: u64,
    created: SystemTime,
    period: Period,
}

// Which sites and seconds a batch covers. Files from before a restart only have a date.
#[derive(Clone, Default)]
struct Period {
    from: u64,
    to: u64,
    sites: Vec<String>,
}

impl Period {
    fn of(batch: &Batch) -> Self {
        let mut sites = batch.sites.clone();
        sites.sort_unstable();
        sites.dedup();
        Self {
            from: batch.times.iter().fold(f64::MAX, |a, b| a.min(*b)) as u64,
            to: batch.times.iter().fold(0f64, |a, b| a.max(*b)).ceil() as u64,
            sites,
        }
    }
}

// The rate at which an outage fills the buffer, over the last minute.
#[derive(Default)]
struct Rate {
    added: VecDeque<(Instant, u64)>,
    drained: Option<Instant>,
}

impl Rate {
    fn seconds_left(&mut self, now: Instant, bytes: u64, files: u64) -> Option<u64> {
        while self.added.front().is_some_and(|(at, _)| now - *at > RECENT) {
            self.added.pop_front();
        }
        if self.drained.is_some_and(|at| now - at < RECENT / 6) {
            return None;
        }
        let (first, _) = self.added.front()?;
        let elapsed = (now - *first).as_secs_f64();
        if elapsed < 5. {
            return None;
        }
        let added: u64 = self.added.iter().map(|(_, size)| size).sum();
        let left = |free: u64, used: f64| free as f64 * elapsed / used;
        Some(left(bytes, added as f64).min(left(files, self.added.len() as f64)) as u64)
    }
}

pub(super) struct Spool {
    dir: PathBuf,
    queue: VecDeque<Entry>,
    next: u64,
    failures: u32,
    status: BufferStatus,
    rate: Rate,
    pub collection: Collection,
}

impl Spool {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let (mut status, collection) = fs::read(dir.join("status.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<CollectorStatus>(&b).ok())
            .map(|s| (s.buffer, s.collection.unwrap_or_default()))
            .unwrap_or_default();
        status.bytes = 0;
        status.pending = 0;
        status.limit = LIMIT;
        status.file_limit = MAX_FILES as u64;
        let mut entries = Vec::new();
        let mut next = 0;
        for file in fs::read_dir(dir)? {
            let file = file?;
            let name = file.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(".writing-") {
                status.errors += 1;
                if let Err(error) = fs::remove_file(file.path()) {
                    eprintln!("Cannot delete an unfinished buffer file ({error})");
                }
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
            // Never reuse the number, whatever this entry is.
            next = next.max(seq.saturating_add(1));
            let meta = file.metadata()?;
            if !meta.is_file() || !(1..=BATCH as u64).contains(&count) {
                // One stray entry must not keep the collector from starting.
                status.errors += 1;
                eprintln!("Ignoring an invalid entry in the event buffer");
                continue;
            }
            status.bytes += meta.len();
            status.pending += count;
            let created = meta.modified()?;
            entries.push(Entry {
                path: file.path(),
                peers: Vec::new(),
                size: meta.len(),
                count,
                created,
                period: Period {
                    from: seconds(created),
                    to: seconds(created),
                    sites: Vec::new(),
                },
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self {
            dir: dir.into(),
            queue: entries.into(),
            next,
            failures: 0,
            status,
            rate: Rate::default(),
            collection,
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
        self.status.at = now();
        self.status.files = self.queue.len() as u64;
        self.status.oldest = self.queue.front().map(|e| e.period.from);
        self.status.seconds_left = self.rate.seconds_left(
            Instant::now(),
            self.status.limit.saturating_sub(self.status.bytes),
            (MAX_FILES - self.queue.len()) as u64,
        );
        let expired = self.status.at.saturating_sub(EXPIRY.as_secs());
        self.collection.gaps.retain(|gap| gap.to >= expired);
        let status = CollectorStatus {
            buffer: self.status.clone(),
            collection: Some(self.collection.clone()),
        };
        if self
            .atomic(
                &self.dir.join("status.json"),
                &serde_json::to_vec(&status).unwrap(),
                false,
            )
            .is_err()
        {
            eprintln!("Cannot publish event buffer status");
        }
    }

    /// Remember a period without stored events. A long outage stays one entry.
    pub fn gap(&mut self, gap: Gap) {
        let gaps = &mut self.collection.gaps;
        let same = gaps.iter_mut().rev().find(|old| {
            old.cause == gap.cause
                && gap.from <= old.to.saturating_add(JOIN)
                && old.from <= gap.to.saturating_add(JOIN)
        });
        let Some(old) = same else {
            if gaps.len() >= MAX_GAPS {
                gaps.remove(0);
            }
            gaps.push(gap);
            return;
        };
        old.from = old.from.min(gap.from);
        old.to = old.to.max(gap.to);
        old.events += gap.events;
        if old.sites.is_empty() || gap.sites.is_empty() {
            old.sites.clear();
        } else {
            old.sites.extend(gap.sites);
            old.sites.sort_unstable();
            old.sites.dedup();
        }
    }

    fn lose(&mut self, period: Period, events: u64, cause: Cause) {
        if events > 0 {
            self.gap(Gap {
                from: period.from,
                to: period.to,
                cause,
                events,
                sites: period.sites,
            });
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
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "Event buffer full",
            ));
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
            period: Period::of(batch),
        });
        self.rate.added.push_back((Instant::now(), size));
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
            let events = batch.ids.len() as u64;
            self.status.dropped += events;
            self.status.errors += 1;
            let cause = match error.kind() {
                io::ErrorKind::StorageFull => Cause::BufferFull,
                _ => Cause::DiskError,
            };
            self.lose(Period::of(batch), events, cause);
            eprintln!("Dropped {} traffic events ({error})", batch.ids.len());
        }
    }

    // Count refused events as dropped and the rest of the batch as replayed.
    pub fn remove(&mut self, refused: u64) -> io::Result<()> {
        self.take_out(refused, Cause::Refused)
    }

    // Whether to try the first file again. A damaged disk must not hold up the batches
    // behind it for good.
    fn retry(&mut self) -> bool {
        self.failures += 1;
        self.failures < ATTEMPTS
    }

    fn take_out(&mut self, refused: u64, cause: Cause) -> io::Result<()> {
        let entry = self.queue.front().unwrap();
        match fs::remove_file(&entry.path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                if self.retry() {
                    return Err(e);
                }
                // After a restart this batch is replayed once more. Its request IDs are known.
                self.status.errors += 1;
                eprintln!("Cannot delete a buffered batch ({e})");
            }
            _ => {}
        }
        self.failures = 0;
        let entry = self.queue.front().unwrap();
        self.status.pending -= entry.count;
        self.status.bytes -= entry.size;
        self.status.replayed += entry.count - refused;
        self.status.dropped += refused;
        let entry = self.queue.pop_front().unwrap();
        self.rate.drained = Some(Instant::now());
        self.lose(entry.period, refused, cause);
        Ok(())
    }

    fn discard(&mut self, cause: Cause) -> io::Result<()> {
        let count = self.queue.front().unwrap().count;
        self.take_out(count, cause)
    }

    pub fn expire(&mut self) -> io::Result<()> {
        while self
            .queue
            .front()
            .is_some_and(|e| e.created.elapsed().unwrap_or_default() >= EXPIRY)
        {
            self.discard(Cause::Expired)?;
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
            let read = fs::File::open(&entry.path)
                .and_then(|file| file.take(MAX_BATCH_BYTES as u64 + 1).read_to_end(&mut data));
            // A missing file must not hold up the batches behind it, and neither must one
            // that stays unreadable.
            if let Err(e) = read {
                if e.kind() != io::ErrorKind::NotFound && self.retry() {
                    return Err(e);
                }
                data.clear();
            }
            let entry = self.queue.front().unwrap();
            if let Some(mut batch) =
                decode(&data, entry.path.extension().is_some_and(|ext| ext == "gz"))
                && {
                    batch.complete(entry.count as usize);
                    batch.valid_lengths(entry.count as usize)
                }
            {
                batch.peers = entry.peers.clone();
                return Ok(Some(batch));
            }
            self.status.errors += 1;
            eprintln!("Discarding malformed buffered batch");
            self.discard(Cause::Unreadable)?;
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
            endpoints: vec![None],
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
            revisions: vec![Some(3)],
            generations: vec![Some("0123456789abcdef".into())],
            engines: vec![None],
            evidence: vec![None],
        }
    }

    #[test]
    fn mixed_formats_survive_restart_and_remain_ordered() {
        let dir = tempfile::tempdir().unwrap();
        // Version 0.1.2 did not record the configuration.
        let mut old = serde_json::to_value(event("old")).unwrap();
        for key in ["revisions", "generations", "engines"] {
            old.as_object_mut().unwrap().remove(key).unwrap();
        }
        let old = serde_json::to_vec(&old).unwrap();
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
        for (id, revision) in [("old", None), ("new", Some(3))] {
            let batch = spool.front().unwrap().unwrap();
            assert_eq!(batch.ids, [id]);
            assert_eq!(batch.revisions, [revision]);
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
        let mut late = event("fourth");
        (late.times, late.sites) = (vec![40.0], vec!["community".into()]);
        spool.push(&late);
        spool.collection.gaps[0].from = now();
        spool.collection.gaps[0].to = now();
        spool.publish();
        assert_eq!(spool.status.oldest, Some(1));
        drop(spool);
        let mut spool = Spool::open(dir.path()).unwrap();
        assert_eq!(spool.status.pending, 2);
        assert_eq!(spool.status.dropped, 2);
        // Dropped events leave one gap with its period, which survives a restart.
        let [gap] = &spool.collection.gaps[..] else {
            panic!("one gap expected");
        };
        assert_eq!((gap.cause, gap.events), (Cause::BufferFull, 2));
        assert_eq!(gap.sites, ["community", "shop"]);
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
    fn gaps_join_only_nearby_periods_with_the_same_cause() {
        let dir = tempfile::tempdir().unwrap();
        let mut spool = Spool::open(dir.path()).unwrap();
        let mut add = |from, to, cause| {
            spool.gap(Gap {
                from,
                to,
                cause,
                events: 1,
                sites: vec!["shop".into()],
            });
            let gaps = &spool.collection.gaps;
            (gaps.len(), gaps[0].from, gaps[0].to, gaps[0].events)
        };
        assert_eq!(add(1000, 1005, Cause::BufferFull), (1, 1000, 1005, 1));
        assert_eq!(add(1060, 1070, Cause::BufferFull), (1, 1000, 1070, 2));
        assert_eq!(add(1060, 1070, Cause::NotReceived), (2, 1000, 1070, 2));
        assert_eq!(add(1131, 1140, Cause::BufferFull).0, 3);
        for i in 0..2 * MAX_GAPS as u64 {
            add(10_000 + i * 1000, 10_000 + i * 1000, Cause::Expired);
        }
        assert_eq!(spool.collection.gaps.len(), MAX_GAPS);
    }

    #[test]
    fn estimates_when_the_buffer_fills() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut rate = Rate::default();
        assert_eq!(rate.seconds_left(at(0), 1000, 1000), None);
        for second in 0..=10 {
            rate.added.push_back((at(second), 100));
        }
        // Eleven files of 100 bytes in ten seconds.
        assert_eq!(rate.seconds_left(at(10), 1100, 1000), Some(10));
        assert_eq!(rate.seconds_left(at(10), 1_000_000, 11), Some(10));
        // An idle site stops filling the buffer. A draining one has no deadline.
        rate.drained = Some(at(10));
        assert_eq!(rate.seconds_left(at(11), 1100, 1000), None);
        rate.drained = None;
        assert_eq!(rate.seconds_left(at(200), 1100, 1000), None);
    }

    #[test]
    fn reads_status_files_from_earlier_versions() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("status.json"),
            br#"{"at":1,"bytes":9,"limit":33554432,"pending":3,"replayed":4,"dropped":5,"errors":6}"#,
        )
        .unwrap();
        let mut spool = Spool::open(dir.path()).unwrap();
        assert_eq!((spool.status.dropped, spool.status.replayed), (5, 4));
        assert!(spool.collection.gaps.is_empty());
        spool.publish();
        let file = fs::read(dir.path().join("status.json")).unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&file).unwrap();
        assert_eq!(raw["dropped"], 5);
        assert_eq!(raw["collection"]["coverage"]["missing"], 0);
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
        let causes: Vec<_> = spool.collection.gaps.iter().map(|g| g.cause).collect();
        assert_eq!(causes, [Cause::Unreadable, Cause::Refused]);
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

    #[test]
    fn unreadable_files_are_given_up_after_a_few_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let mut spool = Spool::open(dir.path()).unwrap();
        spool.push(&event("lost"));
        spool.push(&event("kept"));
        // Reading a folder fails like a damaged sector, and so does deleting it as a file.
        let broken = spool.queue[0].path.clone();
        fs::remove_file(&broken).unwrap();
        fs::create_dir(&broken).unwrap();
        for _ in 1..ATTEMPTS {
            assert!(spool.front().is_err());
        }
        // The last attempt to read is also the first one to delete.
        let mut attempts = 0;
        let batch = loop {
            attempts += 1;
            assert!(attempts <= ATTEMPTS);
            if let Ok(batch) = spool.front() {
                break batch.unwrap();
            }
        };
        assert_eq!(batch.ids, ["kept"]);
        assert_eq!(spool.status.dropped, 1);
        let gap = spool.collection.gaps.last().unwrap();
        assert_eq!((gap.cause, gap.events), (Cause::Unreadable, 1));
        spool.remove(0).unwrap();
        assert!(!spool.pending());
    }

    #[test]
    fn a_stray_entry_does_not_stop_the_collector() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(format!("{:020}-1.batch", 7))).unwrap();
        fs::write(dir.path().join(format!("{:020}-999999.batch.gz", 9)), "x").unwrap();
        let mut spool = Spool::open(dir.path()).unwrap();
        assert!(!spool.pending());
        assert_eq!(spool.status.errors, 2);
        spool.push(&event("new"));
        assert_eq!(spool.front().unwrap().unwrap().ids, ["new"]);
        let name = format!("{:020}-1.batch", 10);
        let path = spool.queue[0].path.to_string_lossy().into_owned();
        assert!(path.contains(&name), "{path}");
    }
}
