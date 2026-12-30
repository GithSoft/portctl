use assert_cmd::Command;
use portctl::probe::{wait_for_port, WaitError};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn pick_unused_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

#[test]
fn test_wait_for_port_large_interval_respects_deadline() {
    let port = pick_unused_port();
    let started = Instant::now();
    let err = wait_for_port(port, "tcp", "/", 1, 60_000)
        .expect_err("unbound port must time out when interval exceeds timeout");
    let wall = started.elapsed();

    match err {
        WaitError::Timeout {
            port: err_port,
            timeout_secs,
            elapsed_ms,
        } => {
            assert_eq!(err_port, port);
            assert_eq!(timeout_secs, 1);
            assert!(
                elapsed_ms >= 900,
                "expected timeout after ~1s, got {}ms",
                elapsed_ms
            );
        }
        other => panic!("expected WaitError::Timeout, got {:?}", other),
    }

    assert!(
        wall < Duration::from_secs(3),
        "wait_for_port overslept past 1s deadline (took {:?})",
        wall
    );
}

#[test]
fn test_wait_for_port_http_io_respects_deadline_and_never_succeeds_after_deadline() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind slow http listener");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    // Server accepts TCP immediately, then sleeps past the 1s deadline before sending HTTP 200.
    let server = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut req_buf = [0u8; 256];
                    let _ = stream.read(&mut req_buf);
                    // Delay longer than the 1s wait deadline before answering HTTP 200
                    thread::sleep(Duration::from_millis(1350));
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // 1. Small interval: HTTP read IO must respect remaining deadline and never succeed after 1s
    let started_short = Instant::now();
    let res_short = wait_for_port(port, "http", "/", 1, 50);
    let wall_short = started_short.elapsed();
    assert!(
        matches!(
            res_short,
            Err(WaitError::Timeout {
                timeout_secs: 1,
                ..
            })
        ),
        "slow HTTP server responding after deadline must time out, got {:?}",
        res_short
    );
    assert!(
        wall_short < Duration::from_secs(2),
        "HTTP IO wait exceeded deadline window (took {:?})",
        wall_short
    );

    // 2. Large interval (60s): both IO and sleep must respect 1s deadline
    let started_long = Instant::now();
    let res_long = wait_for_port(port, "http", "/", 1, 60_000);
    let wall_long = started_long.elapsed();
    assert!(
        matches!(
            res_long,
            Err(WaitError::Timeout {
                timeout_secs: 1,
                ..
            })
        ),
        "slow HTTP server with 60s interval must time out at 1s, got {:?}",
        res_long
    );
    assert!(
        wall_long < Duration::from_secs(2),
        "HTTP wait with large interval exceeded deadline window (took {:?})",
        wall_long
    );

    stop.store(true, Ordering::Relaxed);
    let _ = server.join();
}

#[test]
fn test_wait_for_port_http_ready_before_deadline_succeeds_control() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind http control listener");
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 256];
            let _ = stream.read(&mut req_buf);
            thread::sleep(Duration::from_millis(80));
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });

    let res = wait_for_port(port, "http", "/health", 2, 50)
        .expect("HTTP server responding before deadline must succeed");
    assert!(res.ready);
    assert_eq!(res.port, port);
    assert_eq!(res.mode, "http");
    assert!(res.elapsed_ms < 2000);

    let _ = server.join();
}

#[test]
fn test_wait_for_port_zero_timeout_never_succeeds_after_deadline() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
    let port = listener.local_addr().unwrap().port();

    let err = wait_for_port(port, "tcp", "/", 0, 50)
        .expect_err("zero-second deadline must never succeed after deadline");
    assert!(matches!(
        err,
        WaitError::Timeout {
            port: err_port,
            timeout_secs: 0,
            ..
        } if err_port == port
    ));

    drop(listener);
}

#[test]
fn test_cli_wait_large_interval_respects_deadline_and_timeout_json() {
    let tmp = tempdir().unwrap();
    let port = pick_unused_port();

    let started = Instant::now();
    let out = Command::cargo_bin("portctl")
        .unwrap()
        .env("PORTCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("PORTCTL_REGISTRY_DIR", tmp.path().join("registry"))
        .args([
            "wait",
            &port.to_string(),
            "-t",
            "1",
            "-i",
            "60000",
            "--json",
        ])
        .output()
        .expect("run portctl wait");
    let wall = started.elapsed();

    assert!(!out.status.success());
    assert!(
        wall < Duration::from_secs(3),
        "CLI wait -t 1 -i 60000 exceeded deadline window (took {:?})",
        wall
    );

    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("timeout JSON output must be valid JSON");
    assert_eq!(json["status"], "timeout");
    assert_eq!(json["port"], port);
    assert_eq!(json["mode"], "tcp");
    assert_eq!(json["ready"], false);
    assert_eq!(json["timeout_secs"], 1);
    assert!(json["elapsed_ms"].as_u64().is_some());
    assert!(json["error"]
        .as_str()
        .unwrap_or_default()
        .contains("Timeout"));
}

#[test]
fn test_cli_wait_invalid_mode_json_distinct_from_timeout() {
    let tmp = tempdir().unwrap();

    let started = Instant::now();
    let out = Command::cargo_bin("portctl")
        .unwrap()
        .env("PORTCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("PORTCTL_REGISTRY_DIR", tmp.path().join("registry"))
        .args([
            "wait", "4100", "--mode", "udp", "-t", "1", "-i", "60000", "--json",
        ])
        .output()
        .expect("run portctl wait with invalid mode");
    let wall = started.elapsed();

    assert!(!out.status.success());
    assert!(
        wall < Duration::from_secs(2),
        "invalid mode should fail immediately, took {:?}",
        wall
    );

    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("invalid mode JSON output must be valid JSON");
    assert_eq!(
        json["status"], "error",
        "InvalidMode must not report status=timeout: {}",
        json
    );
    assert_eq!(json["port"], 4100);
    assert_eq!(json["mode"], "udp");
    assert!(json["error"]
        .as_str()
        .unwrap_or_default()
        .contains("Invalid probe mode"));

    // Control check: human-readable error output also reports invalid probe mode on stderr
    let human = Command::cargo_bin("portctl")
        .unwrap()
        .env("PORTCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("PORTCTL_REGISTRY_DIR", tmp.path().join("registry"))
        .args(["wait", "4100", "--mode", "udp"])
        .output()
        .expect("run portctl wait human mode");
    assert!(!human.status.success());
    assert!(String::from_utf8_lossy(&human.stderr).contains("Invalid probe mode"));
}
