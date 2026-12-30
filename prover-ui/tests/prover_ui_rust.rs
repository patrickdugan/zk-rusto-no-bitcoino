//! Unit, calibration, and HTTP/SSE security tests for the native Rust Prover UI.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    sync::Arc,
    time::Duration,
};

use rbzk_prover_ui::{
    campaigns::load_campaigns,
    correlator::{
        circuit_basis_points, estimate_ark_live_completion, estimate_workload,
        ArkLiveCompletionArgs,
    },
    server::{
        is_allowed_local_navigation, is_loopback_host, is_safe_external_url, start_server,
        ProverUIApp,
    },
    telemetry::{parse_progress_log_line, strip_ansi, unix_now_f64, ProgressTailCache},
};
use serde_json::{json, Value};

#[test]
fn incremental_progress_cache_deduplicates_replays_and_parses_logs() {
    let tmp = std::env::temp_dir().join(format!("rbzk-ui-test-prog-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let prog = tmp.join("progress.jsonl");
    let now = unix_now_f64() as i64;
    fs::write(
        &prog,
        format!(
            "{}\n{}\n{}\n",
            json!({"key": "k1", "kind": "shard", "ms": 31000, "replayed": true, "t": now - 40}),
            json!({"key": "k2", "kind": "shard", "ms": 42000, "replayed": false, "t": now - 30}),
            json!({"key": "r1", "kind": "reduce", "ms": 51000, "replayed": false, "t": now - 20}),
        ),
    )
    .unwrap();

    let cache = ProgressTailCache::new();
    let first = cache.read(&prog);
    assert_eq!(first["unique_shards"], 2);
    assert_eq!(first["unique_reduces"], 1);
    assert_eq!(first["total_rows"], 3);

    {
        let mut fh = OpenOptions::new().append(true).open(&prog).unwrap();
        writeln!(
            fh,
            "{}",
            json!({"key": "k1", "kind": "shard", "ms": 5, "replayed": true, "t": now - 10})
        )
        .unwrap();
        writeln!(
            fh,
            "{}",
            json!({"key": "r2", "kind": "reduce", "ms": 48000, "replayed": false, "t": now - 5})
        )
        .unwrap();
    }

    let second = cache.read(&prog);
    assert_eq!(second["unique_shards"], 2);
    assert_eq!(second["unique_reduces"], 2);
    assert_eq!(second["total_rows"], 5);
    assert_eq!(second["replayed_rows_by_kind"]["shard"], 2);
    assert_eq!(second["proved_rows_by_kind"]["reduce"], 2);

    let cleaned = strip_ansi("\x1b[32mprogress 410s: shards proved 12 replayed 1131 (mean 41.5s), recursion proved 4 replayed 8, store 612 MiB\x1b[0m");
    let parsed = parse_progress_log_line(&cleaned).expect("parse progress log line");
    assert_eq!(parsed["elapsed_s"], 410);
    assert_eq!(parsed["session_shards_proved"], 12);
    assert_eq!(parsed["session_shards_replayed"], 1131);
    assert_eq!(parsed["mean_shard_s"], 41.5);
    assert_eq!(parsed["session_recursion_proved"], 4);
    assert_eq!(parsed["session_recursion_replayed"], 8);
    assert_eq!(parsed["artifact_store_mib"], 612);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn campaigns_follow_file_creation_changes_and_removal_without_fixture_fallbacks() {
    let root = std::env::temp_dir().join(format!("rbzk-evidence-{}", std::process::id()));
    fs::create_dir_all(root.join("results")).unwrap();
    assert_eq!(load_campaigns(Some(&root))["campaigns"], json!([]));
    let path = root.join("results/proof-report.json");
    fs::write(&path, br#"{"status":"pending","network":"testnet4"}"#).unwrap();
    let first = load_campaigns(Some(&root));
    assert_eq!(first["campaigns"][0]["summary"]["status"], "pending");
    let digest = first["campaigns"][0]["sha256"].clone();
    fs::write(&path, br#"{"status":"verified","network":"testnet4"}"#).unwrap();
    let next = load_campaigns(Some(&root));
    assert_eq!(next["campaigns"][0]["summary"]["status"], "verified");
    assert_eq!(next["campaigns"][0]["kind"], "recorded evidence");
    assert_ne!(next["campaigns"][0]["sha256"], digest);
    fs::write(&path, b"{broken").unwrap();
    assert_eq!(load_campaigns(Some(&root))["campaigns"], json!([]));
    fs::remove_file(&path).unwrap();
    assert_eq!(load_campaigns(Some(&root))["campaigns"], json!([]));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn correlator_matches_m16_baseline_and_completion_etas() {
    let m16_est = estimate_workload(&json!({
        "header_blocks": 975072,
        "nova_header_shards": 2,
        "utxo_window_blocks": 0,
        "payment_utxos": 1,
        "shinigami_leaves": 0,
        "ark_vtxos": 0,
        "element_threshold_exp": 27,
        "hardware_profile": "rtx5080_12gib",
    }))
    .unwrap();
    let core = m16_est["sp1"]["core_shards"].as_i64().unwrap();
    let rec = m16_est["sp1"]["recursion_shards"].as_i64().unwrap();
    assert!((core - 13_290).abs() <= 120, "got core={core}");
    assert!((rec - 4_430).abs() <= 50, "got rec={rec}");

    assert_eq!(circuit_basis_points(82_809), 147_456);
    assert_eq!(circuit_basis_points(19_113), 49_152);

    let session = json!({
        "session_shards_proved": 116,
        "session_shards_replayed": 1131,
        "session_recursion_proved": 169,
        "session_recursion_replayed": 236,
    });
    let mut rates = BTreeMap::new();
    rates.insert("shard_per_min_15m".into(), 2.4);

    let comp = estimate_ark_live_completion(ArkLiveCompletionArgs {
        unique_shards: 1247,
        unique_reduces: 1201,
        element_threshold: 67_108_864,
        ark_vtxos: 4,
        session_summary: Some(&session),
        rates: Some(&rates),
        mean_proved_ms: None,
        in_flight_elapsed_s: 0.0,
        expected_task_s: 95.0,
        compressed_verified: false,
        all_verified: false,
    });
    assert_eq!(comp["is_exact"], false);
    assert_eq!(comp["active_tree_reduce_done"], 405);
    assert_eq!(comp["regrouped_extra_reduces"], 796);
    let ct = comp["core_total_est"].as_u64().unwrap();
    assert!(ct > 5500 && ct < 7200);
    assert!(comp["sp1_eta_seconds"].as_f64().unwrap() > comp["core_eta_seconds"].as_f64().unwrap());
    assert!(comp["e2e_eta_seconds"].as_f64().unwrap() > comp["sp1_eta_seconds"].as_f64().unwrap());
}

fn raw_http_request(port: u16, req: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).unwrap();
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let headers = String::from_utf8_lossy(&resp);
    let length: usize = headers
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|n| n.trim().parse().unwrap())
        })
        .unwrap();
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).unwrap();
    resp.extend_from_slice(&body);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body.to_string())
}

#[test]
fn http_sse_endpoints_and_host_guard_work_end_to_end() {
    let root = std::env::temp_dir().join(format!("rbzk-ui-http-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let prover_dir = root.join("prover-transient");
    let phase_dir = root.join("pipeline-gpu-100");
    fs::create_dir_all(&prover_dir).unwrap();
    fs::create_dir_all(&phase_dir).unwrap();

    fs::write(
        root.join("pipeline-status.json"),
        json!({
            "status": "gpu",
            "prover_backend": "CUDA test backend",
            "phases": {"gpu": phase_dir.to_string_lossy()},
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        prover_dir.join("progress.jsonl"),
        format!(
            "{}\n",
            json!({"key": "a1", "kind": "shard", "ms": 12000, "replayed": false, "t": unix_now_f64() as i64})
        ),
    )
    .unwrap();
    let hb = root.join("host.json");
    fs::write(
        &hb,
        json!({
            "schema": "ark-host-resources-v1",
            "sample_unix": unix_now_f64(),
            "memory_floor_bytes": 3221225472u64,
            "immediate_memory_floor_bytes": 536870912u64,
            "stop_reason": null,
        })
        .to_string(),
    )
    .unwrap();

    let app = Arc::new(ProverUIApp::new(
        Some(root.clone()),
        Some(hb),
        Some(root.join("pipe.log")),
        None,
    ));
    let mut srv = start_server("127.0.0.1", 0, app).unwrap();
    let port = srv.addr.port();

    let (st_root, html) = raw_http_request(
        port,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert_eq!(st_root, 200);
    assert!(html.contains("zk-rusto-no-bitcoino"));

    let (st_live, live_str) = raw_http_request(
        port,
        &format!("GET /api/live HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert_eq!(st_live, 200);
    let live: Value = serde_json::from_str(&live_str).unwrap();
    assert_eq!(live["wsl_prover"]["progress"]["unique_shards"], 1);
    assert_eq!(live["host_guard"]["fresh"], true);

    // Verify immediate SSE frame on /api/stream
    {
        let mut sse_stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        sse_stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            sse_stream,
            "GET /api/stream HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .unwrap();
        let mut rdr = BufReader::new(sse_stream);
        let mut line = String::new();
        loop {
            line.clear();
            rdr.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
        }
        let mut ev_line = String::new();
        let mut data_line = String::new();
        rdr.read_line(&mut ev_line).unwrap();
        rdr.read_line(&mut data_line).unwrap();
        assert_eq!(ev_line.trim(), "event: telemetry");
        assert!(data_line.starts_with("data: "));
        let sse_val: Value = serde_json::from_str(&data_line["data: ".len()..]).unwrap();
        assert_eq!(sse_val["wsl_prover"]["progress"]["unique_shards"], 1);
    }

    let post_body = r#"{"header_blocks":975072,"nova_header_shards":2,"payment_utxos":1}"#;
    let (st_corr, corr_str) = raw_http_request(
        port,
        &format!(
            "POST /api/correlate HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{post_body}",
            post_body.len()
        ),
    );
    assert_eq!(st_corr, 200);
    let corr: Value = serde_json::from_str(&corr_str).unwrap();
    assert!(corr["sp1"]["core_shards"].as_u64().unwrap() > 13_000);

    // Non-loopback, malformed, missing, and duplicate Host headers must be rejected
    for bad_host in [
        "evil.example.com",
        "",
        ":evil.example.com",
        "127.0.0.1:evil.com",
        "127.0.0.1:99999",
        "[::1]evil.com",
        "[::1]:evil",
    ] {
        let (st_evil, _) = raw_http_request(
            port,
            &format!("GET /api/live HTTP/1.1\r\nHost: {bad_host}\r\n\r\n"),
        );
        assert_eq!(st_evil, 403, "expected 403 for Host: {bad_host:?}");
    }

    // Missing Host header must be rejected with 403
    let (st_missing, _) = raw_http_request(port, "GET /api/live HTTP/1.1\r\n\r\n");
    assert_eq!(st_missing, 403);

    // Duplicate Host header must be rejected with 400
    let (st_dup, _) = raw_http_request(
        port,
        &format!("GET /api/live HTTP/1.1\r\nHost: evil.com\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert_eq!(st_dup, 400);

    // Valid IPv6 loopback Host header must succeed
    let (st_v6, _) = raw_http_request(
        port,
        &format!("GET /api/health HTTP/1.1\r\nHost: [::1]:{port}\r\n\r\n"),
    );
    assert_eq!(st_v6, 200);

    // Oversized header line must be rejected with 431 rather than allocating unbounded memory
    let big_val = "A".repeat(10_000);
    let (st_big, _) = raw_http_request(
        port,
        &format!("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: {big_val}\r\n\r\n"),
    );
    assert_eq!(st_big, 431);

    srv.shutdown();
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn host_origin_and_external_url_validators_block_bypass_attempts() {
    assert!(is_loopback_host(Some("127.0.0.1:8788")));
    assert!(is_loopback_host(Some("LOCALHOST:8788")));
    assert!(is_loopback_host(Some("[::1]:8788")));
    assert!(is_loopback_host(Some("[::1]")));
    assert!(!is_loopback_host(None));
    assert!(!is_loopback_host(Some("")));
    assert!(!is_loopback_host(Some(":evil.com")));
    assert!(!is_loopback_host(Some("127.0.0.1:evil.com")));
    assert!(!is_loopback_host(Some("[::1]evil.com")));

    assert!(is_allowed_local_navigation("http://127.0.0.1:8788", 8788));
    assert!(is_allowed_local_navigation("http://127.0.0.1:8788/?view=compute", 8788));
    assert!(is_allowed_local_navigation("http://localhost:8788/index.html#s", 8788));
    assert!(is_allowed_local_navigation("http://[::1]:8788/", 8788));
    assert!(is_allowed_local_navigation("about:blank", 8788));
    assert!(!is_allowed_local_navigation("http://localhost:8788@evil.com/", 8788));
    assert!(!is_allowed_local_navigation("http://127.0.0.1:8788.evil.com/", 8788));
    assert!(!is_allowed_local_navigation("http://127.0.0.1:87880/", 8788));
    assert!(!is_allowed_local_navigation("javascript:alert(1)", 8788));

    assert!(is_safe_external_url("https://github.com/org/repo?a=1&b=2#sec"));
    assert!(is_safe_external_url("http://example.com:8080/path"));
    assert!(!is_safe_external_url("file:///C:/Windows/win.ini"));
    assert!(!is_safe_external_url("http:///C:/Windows/System32/calc.exe"));
    assert!(!is_safe_external_url("https://user@evil.com/phish"));
    assert!(!is_safe_external_url("https://example.com/a b"));
    assert!(!is_safe_external_url("https://example.com/\"--arg"));
    assert!(!is_safe_external_url("https://example.com\\evil"));
}
