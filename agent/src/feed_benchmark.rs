//! Opt-in release benchmark for large feed refreshes. Run it with `--ignored`.
use super::{Feeds, read_feeds};
use std::{
    fs::File,
    io::{BufWriter, Write},
    net::Ipv4Addr,
    path::Path,
    time::Instant,
};

const SOURCES: usize = 20;
const PER_SOURCE: usize = 100_000;
const RUNS: usize = 11;

// Stream fixtures to disk so peak RSS doesn't include two JSON generators.
fn snapshot(path: &Path, updated: u64, changed: usize) -> std::io::Result<()> {
    let mut out = BufWriter::new(File::create(path)?);
    write!(out, "{{")?;
    for source in 0..SOURCES {
        if source != 0 {
            write!(out, ",")?;
        }
        write!(
            out,
            r#""s{source}":{{"group":"malicious","updated":{updated},"ranges":["#
        )?;
        let offset = if source < changed { PER_SOURCE } else { 0 };
        for i in 0..PER_SOURCE {
            if i != 0 {
                write!(out, ",")?;
            }
            let n = (source * 2 * PER_SOURCE + offset + i) as u32;
            if i < PER_SOURCE * 9 / 10 {
                write!(out, r#""{}/32""#, Ipv4Addr::from(0x0a000000 + n))?;
            } else {
                write!(out, r#""2001:db8::{:x}:{:x}/128""#, n >> 16, n & 0xffff)?;
            }
        }
        write!(out, "]}}")?;
    }
    write!(out, "}}")?;
    out.flush()
}

#[test]
#[ignore = "large synthetic feed refresh benchmark"]
fn refresh() -> Result<(), Box<dyn std::error::Error>> {
    let changed: usize = std::env::var("WAF_BENCH_CHANGED")
        .unwrap_or_else(|_| "1".into())
        .parse()?;
    assert!(changed <= SOURCES);
    let dir = tempfile::tempdir()?;
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    snapshot(&a, 100, 0)?;
    snapshot(&b, 101, changed)?;
    let mut current = read_feeds(File::open(&a)?, &Feeds::empty())?;
    let mut samples = Vec::new();
    for i in 0..RUNS {
        let forward = i % 2 == 0;
        let path = if forward { &b } else { &a };
        let start = Instant::now();
        let next = read_feeds(File::open(path)?, &current)?;
        samples.push(start.elapsed().as_secs_f64() * 1000.);
        assert_eq!(next.active_count(101), SOURCES);
        assert_eq!(next.active_count(100), if forward { 0 } else { SOURCES });
        let original = !forward || changed == 0;
        for address in ["10.0.0.0", "2001:db8::1:5f90"] {
            assert_eq!(next.lookup(address.parse()?, 101).contains(&"s0"), original);
        }
        assert_eq!(
            next.lookup("10.1.134.160".parse()?, 101).contains(&"s0"),
            !original
        );
        current = next;
    }
    samples.sort_by(f64::total_cmp);
    println!(
        "ranges={} changed={changed}/{SOURCES} bytes={} runs={RUNS} min_ms={:.2} median_ms={:.2} max_ms={:.2}",
        SOURCES * PER_SOURCE,
        b.metadata()?.len(),
        samples[0],
        samples[RUNS / 2],
        samples[RUNS - 1]
    );
    Ok(())
}
