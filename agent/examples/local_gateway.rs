//! Fixed local fixture for demo/benchmark.py. No external targets or redirects.
use reqwest::{Certificate, Client, redirect::Policy};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use tokio::task::JoinSet;

const SECONDS: usize = 30;

struct Outcome {
    status: u16,
    elapsed: u64,
    check: u64,
    kind: &'static str,
    failure: Option<&'static str>,
}

async fn visit(client: Client, url: String, index: usize, due: Instant, mixed: bool) -> Outcome {
    let (kind, request) = match (mixed, index % 10) {
        (true, 6 | 7) => ("search", client.get(format!("{url}search?q=travel&page=2"))),
        (true, 8 | 9) => (
            "json",
            client
                .post(format!("{url}cart"))
                .header("Content-Type", "application/json")
                .body(r#"{"item":"blue-shirt","quantity":2}"#),
        ),
        _ => ("home", client.get(url)),
    };
    let ip = format!("198.18.{}.{}", (index / 256) % 32, index % 256);
    let result = async {
        let response = request.header("X-Forwarded-For", &ip).send().await?;
        let status = response.status().as_u16();
        let peer = response
            .headers()
            .get("demo-peer")
            .is_some_and(|v| v == ip.as_str());
        let enforcement = response
            .headers()
            .get("x-bench-time")
            .and_then(|v| v.to_str().ok()?.parse::<f64>().ok())
            .map(|t| (t * 1_000_000.).round() as u64);
        let failure = (status == 503).then(|| {
            let header = |key| response.headers().get(key).and_then(|v| v.to_str().ok());
            match header("x-bench-failure") {
                Some("queue-full") => "queue-full",
                Some("queue-timeout") => "queue-timeout",
                Some("agent-timeout") => "agent-timeout",
                Some("redis-error") => "redis-error",
                Some("invalid-check") => "invalid-check",
                _ => match header("x-bench-check") {
                    Some("504") => "gateway-check-timeout",
                    Some("502") => "gateway-check-connection",
                    Some("204") => "after-allow",
                    _ => "unknown",
                },
            }
        });
        let body = response.bytes().await?;
        Ok::<_, reqwest::Error>((
            if status == 200 && (enforcement.is_none() || !peer || body.as_ref() != b"Catalog\n") {
                1
            } else {
                status
            },
            enforcement.unwrap_or_default(),
            failure,
        ))
    }
    .await;
    if let Err(ref error) = result
        && index == usize::MAX
    {
        eprintln!("{error:?}");
    }
    let (status, check, failure) = result.unwrap_or_default();
    Outcome {
        status,
        elapsed: due.elapsed().as_micros() as u64,
        check,
        kind,
        failure,
    }
}

#[tokio::main(worker_threads = 4)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mixed = std::env::var("WAF_FIXTURE_MIXED").as_deref() == Ok("1");
    let port: u16 = std::env::var("WAF_FIXTURE_PORT")?.parse()?;
    let rate: usize = std::env::var("WAF_FIXTURE_RATE")?.parse()?;
    assert!(matches!(rate, 1000 | 5000 | 10000));
    let cap: usize = std::env::var("WAF_FIXTURE_CAP")
        .unwrap_or_else(|_| "256".into())
        .parse()?;
    assert!(matches!(cap, 64 | 256 | 512));
    let url = format!("https://shop.test:{port}/");
    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .http1_only()
        .resolve("shop.test", ([127, 0, 0, 1], port).into())
        .tls_built_in_root_certs(false)
        .add_root_certificate(Certificate::from_pem(&std::fs::read(std::env::var(
            "WAF_FIXTURE_CERT",
        )?)?)?)
        .timeout(Duration::from_secs(3))
        .user_agent("Mozilla/5.0")
        .build()?;
    assert_eq!(
        visit(
            client.clone(),
            url.clone(),
            usize::MAX,
            Instant::now(),
            false
        )
        .await
        .status,
        200,
        "fixture check failed"
    );
    let mut tasks = JoinSet::new();
    let mut counts = BTreeMap::new();
    let mut workload = BTreeMap::new();
    let mut failures = BTreeMap::new();
    let mut latency = Vec::new();
    let mut checks = Vec::new();
    let mut late = 0;
    let mut saturated = 0;
    let mut scheduled = 0;
    let start = Instant::now();
    let total = rate * SECONDS;
    while scheduled < total || !tasks.is_empty() {
        while let Some(done) = tasks.try_join_next() {
            let Outcome {
                status: code,
                elapsed: micros,
                check,
                kind,
                failure,
            } = done?;
            *workload.entry(kind).or_insert(0usize) += 1;
            if let Some(reason) = failure {
                *failures.entry(reason).or_insert(0usize) += 1;
            }
            *counts.entry(code).or_insert(0usize) += 1;
            if code == 200 {
                latency.push(micros);
                checks.push(check);
            }
        }
        let due = ((start.elapsed().as_secs_f64() * rate as f64) as usize).min(total);
        for i in scheduled..due {
            let when = start + Duration::from_secs_f64(i as f64 / rate as f64);
            if when.elapsed() > Duration::from_millis(20) {
                late += 1;
            } else if tasks.len() >= cap {
                saturated += 1;
            } else {
                tasks.spawn(visit(client.clone(), url.clone(), i, when, mixed));
            }
        }
        scheduled = due;
        std::thread::sleep(Duration::from_micros(400));
    }
    let elapsed = start.elapsed().as_secs_f64();
    fn percentiles(mut values: Vec<u64>) -> [Option<f64>; 3] {
        values.sort_unstable();
        [50, 95, 99].map(|p| {
            values
                .get((values.len() * p).div_ceil(100).saturating_sub(1))
                .map(|v| *v as f64 / 1000.)
        })
    }
    let summary = serde_json::json!({
        "target": rate,
        "seconds": elapsed,
        "cap": cap,
        "skipped": late + saturated,
        "late": late,
        "saturated": saturated,
        "statuses": counts,
        "workload": workload,
        "failures_503": failures,
        "success_rps": latency.len() as f64 / elapsed,
        "end_to_end_ms": percentiles(latency),
        "agent_ms": percentiles(checks),
    });
    println!("{summary}");
    Ok(())
}
