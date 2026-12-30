use assert_cmd::Command;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use tempfile::TempDir;

/// Disjoint port range cursor kept outside `DEFAULT_PORT_RANGE` (4000-4999)
/// and typical OS ephemeral ranges so parallel tests do not collide.
static NEXT_PORT_BLOCK: AtomicU16 = AtomicU16::new(23000);

struct TestEnv {
    _tmp: TempDir,
    home: PathBuf,
    xdg_config: PathBuf,
    xdg_state: PathBuf,
    xdg_data: PathBuf,
    config_dir: PathBuf,
    registry_dir: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("create isolated tempdir");
        let home = tmp.path().join("home");
        let xdg_config = tmp.path().join("xdg-config");
        let xdg_state = tmp.path().join("xdg-state");
        let xdg_data = tmp.path().join("xdg-data");
        let config_dir = tmp.path().join("config");
        let registry_dir = tmp.path().join("registry");

        for dir in [
            &home,
            &xdg_config,
            &xdg_state,
            &xdg_data,
            &config_dir,
            &registry_dir,
        ] {
            fs::create_dir_all(dir).expect("create isolated env dir");
        }

        Self {
            _tmp: tmp,
            home,
            xdg_config,
            xdg_state,
            xdg_data,
            config_dir,
            registry_dir,
        }
    }

    fn root(&self) -> &Path {
        self._tmp.path()
    }

    fn portctl(&self, cwd: &Path) -> Command {
        let mut cmd = Command::cargo_bin("portctl").expect("locate portctl binary");
        cmd.current_dir(cwd)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("XDG_STATE_HOME", &self.xdg_state)
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("PORTCTL_CONFIG_DIR", &self.config_dir)
            .env("PORTCTL_REGISTRY_DIR", &self.registry_dir)
            .env_remove("PORTCTL_SHARED")
            .env_remove("PORTCTL_WORKTREE_OFFSET")
            .env_remove("PORTCTL_WORKTREE_RANGE_SIZE")
            .env_remove("PORTCTL_PORT_RANGE");
        cmd
    }

    fn registry_snapshot(&self, cwd: &Path) -> BTreeMap<String, u16> {
        let out = self
            .portctl(cwd)
            .args(["list", "--json"])
            .output()
            .expect("run portctl list --json");
        assert!(
            out.status.success(),
            "portctl list --json failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed = parse_json(&out.stdout);
        let items = parsed
            .as_array()
            .expect("portctl list --json should return an array");
        let mut map = BTreeMap::new();
        for item in items {
            let name = item["name"]
                .as_str()
                .expect("registry item must have string name")
                .to_string();
            let port = u16::try_from(
                item["port"]
                    .as_u64()
                    .expect("registry item must have numeric port"),
            )
            .expect("registry port must fit u16");
            map.insert(name, port);
        }
        map
    }
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| {
        panic!(
            "expected valid JSON stdout ({e}):\n{}",
            String::from_utf8_lossy(bytes)
        )
    })
}

fn is_unsupported_ipv6_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    ) {
        return true;
    }

    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
    ) {
        return true;
    }

    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10043 | 10046 | 10047)) {
        return true;
    }

    false
}

fn is_port_free_for_block(port: u16) -> Option<TcpListener> {
    let v4 = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).ok()?;
    match TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port))) {
        Ok(_v6) => Some(v4),
        Err(err) if is_unsupported_ipv6_error(&err) => Some(v4),
        Err(_) => None,
    }
}

/// Find a contiguous block of `width` currently unused loopback ports.
fn find_free_port_block(width: u16) -> (u16, u16) {
    assert!(width >= 1, "port block width must be >= 1");
    let step = width.max(16) + 16;

    for _ in 0..200 {
        let base = NEXT_PORT_BLOCK.fetch_add(step, Ordering::SeqCst);
        let Some(end) = base.checked_add(width - 1) else {
            break;
        };
        if end >= 32000 {
            break;
        }
        let mut held = Vec::with_capacity(usize::from(width));
        let mut ok = true;
        for port in base..=end {
            if let Some(listener) = is_port_free_for_block(port) {
                held.push(listener);
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            drop(held);
            return (base, end);
        }
    }

    panic!("failed to find a free contiguous block of {width} ports");
}

#[test]
fn test_project_group_allocation_exhaustion_via_port_range() {
    let env = TestEnv::new();
    let project_dir = env.root().join("exhaust-demo");
    fs::create_dir_all(&project_dir).expect("create project dir");

    // Pre-assign an unrelated service outside the tight range to prove it stays intact.
    let (baseline_port, _) = find_free_port_block(1);
    let baseline_out = env
        .portctl(&project_dir)
        .args(["assign", "baseline-svc", "-f", &baseline_port.to_string()])
        .output()
        .expect("assign baseline service");
    assert!(
        baseline_out.status.success(),
        "baseline assign failed: {}",
        String::from_utf8_lossy(&baseline_out.stderr)
    );
    let snapshot_before = env.registry_snapshot(&project_dir);
    assert_eq!(snapshot_before.get("baseline-svc"), Some(&baseline_port));

    // Manifest with two services cannot fit in a 1-port PORTCTL_PORT_RANGE.
    fs::write(
        project_dir.join("portctl.toml"),
        r#"project = "exhaust"

[services.api]
command = ["python3", "api.py"]
port_env = "API_PORT"

[services.web]
command = ["python3", "web.py"]
"#,
    )
    .expect("write portctl.toml");

    let (only_port, _) = find_free_port_block(1);
    let tight_range = format!("{only_port}-{only_port}");

    let assign_out = env
        .portctl(&project_dir)
        .env("PORTCTL_PORT_RANGE", &tight_range)
        .args(["project", "assign"])
        .output()
        .expect("run portctl project assign under tight range");
    assert!(
        !assign_out.status.success(),
        "expected project assign to fail on exhausted range {tight_range}, stdout: {}",
        String::from_utf8_lossy(&assign_out.stdout)
    );
    assert_eq!(
        env.registry_snapshot(&project_dir),
        snapshot_before,
        "exhausted project assign must not leak partial allocations"
    );

    let start_out = env
        .portctl(&project_dir)
        .env("PORTCTL_PORT_RANGE", &tight_range)
        .args(["project", "start"])
        .output()
        .expect("run portctl project start under tight range");
    assert!(
        !start_out.status.success(),
        "expected project start to fail on exhausted range {tight_range}, stdout: {}",
        String::from_utf8_lossy(&start_out.stdout)
    );
    assert_eq!(
        env.registry_snapshot(&project_dir),
        snapshot_before,
        "exhausted project start must not leak partial allocations"
    );
}

#[cfg(unix)]
mod unix_tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::thread;
    use std::time::{Duration, Instant};

    const RETRY_INTERVAL: Duration = Duration::from_millis(50);
    const READY_TIMEOUT: Duration = Duration::from_secs(10);
    const STOP_TIMEOUT: Duration = Duration::from_secs(5);

    struct ServiceStatus {
        port: u16,
        running: bool,
        pid: Option<u32>,
    }

    /// Explicit unwind cleanup guard: stops the managed project via CLI and
    /// terminates any tracked/pidfile processes before `TestEnv`'s tempdir drops.
    struct ProjectGuard<'a> {
        env: &'a TestEnv,
        project_dir: PathBuf,
        tracked_pids: Vec<u32>,
        pid_files: Vec<PathBuf>,
    }

    impl<'a> ProjectGuard<'a> {
        fn new(env: &'a TestEnv, project_dir: &Path) -> Self {
            Self {
                env,
                project_dir: project_dir.to_path_buf(),
                tracked_pids: Vec::new(),
                pid_files: Vec::new(),
            }
        }

        fn track_pid(&mut self, pid: u32) {
            if pid > 1 && !self.tracked_pids.contains(&pid) {
                self.tracked_pids.push(pid);
            }
        }

        fn track_pid_file(&mut self, path: PathBuf) {
            self.pid_files.push(path);
        }
    }

    impl Drop for ProjectGuard<'_> {
        fn drop(&mut self) {
            let _ = self
                .env
                .portctl(&self.project_dir)
                .args(["project", "stop"])
                .output();

            let mut pids = BTreeSet::new();
            for &pid in &self.tracked_pids {
                if pid > 1 {
                    pids.insert(pid);
                }
            }
            for path in &self.pid_files {
                if let Some(pid) = read_pid_file(path) {
                    if pid > 1 {
                        pids.insert(pid);
                    }
                }
            }

            for pid in pids {
                terminate_pid_if_alive(pid);
            }
        }
    }

    fn read_pid_file(path: &Path) -> Option<u32> {
        let raw = fs::read_to_string(path).ok()?;
        raw.trim().parse::<u32>().ok()
    }

    fn pid_is_alive(pid: u32) -> bool {
        if pid <= 1 {
            return false;
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }

    fn terminate_pid_if_alive(pid: u32) {
        if !pid_is_alive(pid) {
            return;
        }
        unsafe {
            let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        if wait_until(Duration::from_secs(2), RETRY_INTERVAL, || {
            !pid_is_alive(pid)
        }) {
            return;
        }
        unsafe {
            let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        let _ = wait_until(Duration::from_secs(1), RETRY_INTERVAL, || {
            !pid_is_alive(pid)
        });
    }

    fn wait_until<F>(timeout: Duration, interval: Duration, mut cond: F) -> bool
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(interval);
        }
    }

    fn write_http_fixture(path: &Path, service_name: &str, port_env: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create fixture parent dir");
        }
        let service_lit = serde_json::to_string(service_name).expect("encode service name");
        let port_env_lit = serde_json::to_string(port_env).expect("encode port_env");
        let script = format!(
            r#"import http.server
import json
import os
import signal
import sys

SERVICE = {service_lit}
PORT_ENV = {port_env_lit}

pid_file = os.environ.get("FIXTURE_PID_FILE")
if pid_file:
    with open(pid_file, "w", encoding="utf-8") as fh:
        fh.write(str(os.getpid()))
        fh.flush()

def _handle_term(_signum, _frame):
    sys.stdout.flush()
    os._exit(0)

signal.signal(signal.SIGTERM, _handle_term)

port = int(os.environ[PORT_ENV])
tag = os.environ.get("SERVICE_TAG", "")
cwd_name = os.path.basename(os.getcwd())

class ReusableHTTPServer(http.server.HTTPServer):
    allow_reuse_address = True

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        payload = json.dumps({{
            "service": SERVICE,
            "port": port,
            "pid": os.getpid(),
            "cwd": cwd_name,
            "tag": tag,
        }}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return

server = ReusableHTTPServer(("127.0.0.1", port), Handler)
print(
    f"BOOT service={{SERVICE}} port={{port}} pid={{os.getpid()}} cwd={{cwd_name}} tag={{tag}}",
    flush=True,
)
server.serve_forever()
"#
        );
        fs::write(path, script).expect("write synthetic Python HTTP server fixture");
    }

    fn http_get_json(port: u16) -> Result<Value, String> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
            .map_err(|e| format!("connect 127.0.0.1:{port} failed: {e}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| e.to_string())?;

        let req =
            format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("write request failed: {e}"))?;

        let mut raw = String::new();
        stream
            .read_to_string(&mut raw)
            .map_err(|e| format!("read response failed: {e}"))?;

        let (head, body) = raw
            .split_once("\r\n\r\n")
            .ok_or_else(|| format!("malformed HTTP response: {raw:?}"))?;
        let status_line = head.lines().next().unwrap_or_default();
        if !status_line.contains("200") {
            return Err(format!("unexpected HTTP status: {status_line} ({body})"));
        }
        serde_json::from_str(body).map_err(|e| format!("invalid JSON body {body:?}: {e}"))
    }

    fn wait_for_http_json<F>(port: u16, timeout: Duration, mut predicate: F) -> Value
    where
        F: FnMut(&Value) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            let last_err = match http_get_json(port) {
                Ok(val) if predicate(&val) => return val,
                Ok(val) => format!("predicate rejected response: {val}"),
                Err(err) => err,
            };
            if Instant::now() >= deadline {
                panic!("timed out waiting for HTTP response on 127.0.0.1:{port}: {last_err}");
            }
            thread::sleep(RETRY_INTERVAL);
        }
    }

    fn run_project_ok(
        env: &TestEnv,
        project_dir: &Path,
        port_range: Option<&str>,
        args: &[&str],
    ) -> std::process::Output {
        let mut cmd = env.portctl(project_dir);
        if let Some(range) = port_range {
            cmd.env("PORTCTL_PORT_RANGE", range);
        }
        let out = cmd.args(args).output().expect("execute portctl project");
        assert!(
            out.status.success(),
            "portctl {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn fetch_ports(env: &TestEnv, project_dir: &Path) -> BTreeMap<String, u16> {
        let out = run_project_ok(env, project_dir, None, &["project", "ports", "--json"]);
        let parsed = parse_json(&out.stdout);
        let obj = parsed
            .as_object()
            .expect("ports --json must return a JSON object");
        let mut ports = BTreeMap::new();
        for (name, val) in obj {
            let port = u16::try_from(
                val.as_u64()
                    .unwrap_or_else(|| panic!("ports[{name}] must be a number, got {val}")),
            )
            .expect("port must fit u16");
            ports.insert(name.clone(), port);
        }
        ports
    }

    fn fetch_status(
        env: &TestEnv,
        project_dir: &Path,
        expected_project: &str,
    ) -> BTreeMap<String, ServiceStatus> {
        let out = run_project_ok(env, project_dir, None, &["project", "status", "--json"]);
        let parsed = parse_json(&out.stdout);
        assert_eq!(
            parsed["project"].as_str(),
            Some(expected_project),
            "status --json project mismatch: {parsed}"
        );
        let services = parsed["services"]
            .as_object()
            .expect("status --json must contain services object");

        let mut map = BTreeMap::new();
        for (name, svc) in services {
            let port = u16::try_from(
                svc["port"]
                    .as_u64()
                    .unwrap_or_else(|| panic!("services.{name}.port must be number: {svc}")),
            )
            .expect("service port must fit u16");
            let running = svc["running"]
                .as_bool()
                .unwrap_or_else(|| panic!("services.{name}.running must be bool: {svc}"));
            let pid = if svc["pid"].is_null() {
                None
            } else {
                Some(
                    u32::try_from(svc["pid"].as_u64().unwrap_or_else(|| {
                        panic!("services.{name}.pid must be number or null: {svc}")
                    }))
                    .expect("service pid must fit u32"),
                )
            };
            map.insert(name.clone(), ServiceStatus { port, running, pid });
        }
        map
    }

    #[test]
    fn test_project_lifecycle_assign_start_restart_logs_stop_and_reuse() {
        let env = TestEnv::new();
        let project_dir = env.root().join("demo-project");
        let api_dir = project_dir.join("api");
        fs::create_dir_all(&api_dir).expect("create api dir");

        write_http_fixture(&api_dir.join("server.py"), "api", "API_PORT");
        write_http_fixture(&project_dir.join("web_server.py"), "web", "PORT");

        let (range_start, range_end) = find_free_port_block(16);
        let port_range = format!("{range_start}-{range_end}");
        let preferred_api_port = range_start;

        fs::write(
            project_dir.join("portctl.toml"),
            format!(
                r#"project = "demo"

[services.api]
command = ["python3", "server.py"]
cwd = "api"
port_env = "API_PORT"
preferred_port = {preferred_api_port}
env = {{ SERVICE_TAG = "api-v1" }}

[services.web]
command = ["python3", "web_server.py"]
"#
            ),
        )
        .expect("write portctl.toml");

        let mut guard = ProjectGuard::new(&env, &project_dir);

        // 1. Group assign allocates distinct ports and reports stopped status.
        run_project_ok(
            &env,
            &project_dir,
            Some(&port_range),
            &["project", "assign"],
        );

        let assigned_ports = fetch_ports(&env, &project_dir);
        assert_eq!(assigned_ports.len(), 2, "expected api and web ports");
        let api_port = *assigned_ports.get("api").expect("api port assigned");
        let web_port = *assigned_ports.get("web").expect("web port assigned");
        assert_ne!(api_port, web_port, "api and web must get distinct ports");
        assert!(
            (range_start..=range_end).contains(&api_port),
            "api port {api_port} outside {port_range}"
        );
        assert!(
            (range_start..=range_end).contains(&web_port),
            "web port {web_port} outside {port_range}"
        );

        let pre_start_status = fetch_status(&env, &project_dir, "demo");
        assert_eq!(pre_start_status["api"].port, api_port);
        assert!(!pre_start_status["api"].running);
        assert_eq!(pre_start_status["api"].pid, None);
        assert_eq!(pre_start_status["web"].port, web_port);
        assert!(!pre_start_status["web"].running);
        assert_eq!(pre_start_status["web"].pid, None);

        // 2. Start group and verify both services answer real HTTP requests.
        run_project_ok(&env, &project_dir, Some(&port_range), &["project", "start"]);

        let running_status = fetch_status(&env, &project_dir, "demo");
        let api_pid_1 = running_status["api"]
            .pid
            .expect("api must report PID when running");
        let web_pid_1 = running_status["web"]
            .pid
            .expect("web must report PID when running");
        guard.track_pid(api_pid_1);
        guard.track_pid(web_pid_1);

        assert!(running_status["api"].running);
        assert!(running_status["web"].running);
        assert_eq!(running_status["api"].port, api_port);
        assert_eq!(running_status["web"].port, web_port);
        assert_ne!(api_pid_1, web_pid_1);

        let api_resp = wait_for_http_json(api_port, READY_TIMEOUT, |v| {
            v["service"] == "api" && v["pid"] == api_pid_1
        });
        assert_eq!(api_resp["port"], api_port);
        assert_eq!(api_resp["cwd"], "api");
        assert_eq!(api_resp["tag"], "api-v1");

        let web_resp = wait_for_http_json(web_port, READY_TIMEOUT, |v| {
            v["service"] == "web" && v["pid"] == web_pid_1
        });
        assert_eq!(web_resp["port"], web_port);

        // 3. Repeated start is stable (no port churn, no PID churn).
        run_project_ok(&env, &project_dir, Some(&port_range), &["project", "start"]);

        let repeated_status = fetch_status(&env, &project_dir, "demo");
        assert!(repeated_status["api"].running);
        assert!(repeated_status["web"].running);
        assert_eq!(repeated_status["api"].port, api_port);
        assert_eq!(repeated_status["web"].port, web_port);
        assert_eq!(repeated_status["api"].pid, Some(api_pid_1));
        assert_eq!(repeated_status["web"].pid, Some(web_pid_1));

        // 4. Restarting only `api` keeps `web` PID and all port allocations unchanged.
        run_project_ok(
            &env,
            &project_dir,
            Some(&port_range),
            &["project", "restart", "api"],
        );

        let restarted_status = fetch_status(&env, &project_dir, "demo");
        let api_pid_2 = restarted_status["api"]
            .pid
            .expect("restarted api must report PID");
        guard.track_pid(api_pid_2);

        assert!(restarted_status["api"].running);
        assert!(restarted_status["web"].running);
        assert_eq!(restarted_status["api"].port, api_port);
        assert_eq!(restarted_status["web"].port, web_port);
        assert_ne!(
            api_pid_2, api_pid_1,
            "restarting api must spawn a new process"
        );
        assert_eq!(
            restarted_status["web"].pid,
            Some(web_pid_1),
            "restarting api must not restart web"
        );
        assert_eq!(fetch_ports(&env, &project_dir), assigned_ports);
        assert!(
            wait_until(STOP_TIMEOUT, RETRY_INTERVAL, || !pid_is_alive(api_pid_1)),
            "previous api PID {api_pid_1} should exit after restart"
        );

        let api_resp_2 = wait_for_http_json(api_port, READY_TIMEOUT, |v| {
            v["service"] == "api" && v["pid"] == api_pid_2
        });
        assert_eq!(api_resp_2["port"], api_port);
        assert_eq!(api_resp_2["cwd"], "api");
        assert_eq!(api_resp_2["tag"], "api-v1");

        let web_resp_2 = wait_for_http_json(web_port, READY_TIMEOUT, |v| {
            v["service"] == "web" && v["pid"] == web_pid_1
        });
        assert_eq!(web_resp_2["port"], web_port);

        // 5. Inspect plain logs for `api` (bounded retry for flush visibility).
        let expected_boot =
            format!("BOOT service=api port={api_port} pid={api_pid_2} cwd=api tag=api-v1");
        let mut last_logs = String::new();
        let logs_ok = wait_until(STOP_TIMEOUT, RETRY_INTERVAL, || {
            let out = run_project_ok(&env, &project_dir, None, &["project", "logs", "api"]);
            last_logs = String::from_utf8_lossy(&out.stdout).into_owned();
            last_logs.contains(&expected_boot)
        });
        assert!(
            logs_ok,
            "expected `portctl project logs api` to contain {expected_boot:?}, got:\n{last_logs}"
        );

        // 6. Stop group, verify processes exit, then start again reusing same ports.
        run_project_ok(&env, &project_dir, None, &["project", "stop"]);

        let stopped_status = fetch_status(&env, &project_dir, "demo");
        assert!(!stopped_status["api"].running);
        assert_eq!(stopped_status["api"].pid, None);
        assert_eq!(stopped_status["api"].port, api_port);
        assert!(!stopped_status["web"].running);
        assert_eq!(stopped_status["web"].pid, None);
        assert_eq!(stopped_status["web"].port, web_port);

        assert!(
            wait_until(STOP_TIMEOUT, RETRY_INTERVAL, || {
                !pid_is_alive(api_pid_2) && !pid_is_alive(web_pid_1)
            }),
            "stopped service processes should exit"
        );
        assert!(
            wait_until(STOP_TIMEOUT, RETRY_INTERVAL, || {
                http_get_json(api_port).is_err() && http_get_json(web_port).is_err()
            }),
            "stopped services should stop accepting HTTP connections"
        );
        assert_eq!(fetch_ports(&env, &project_dir), assigned_ports);

        // Reuse the same ports on next start.
        run_project_ok(&env, &project_dir, Some(&port_range), &["project", "start"]);

        let reused_status = fetch_status(&env, &project_dir, "demo");
        let api_pid_3 = reused_status["api"]
            .pid
            .expect("restarted api must report PID");
        let web_pid_2 = reused_status["web"]
            .pid
            .expect("restarted web must report PID");
        guard.track_pid(api_pid_3);
        guard.track_pid(web_pid_2);

        assert!(reused_status["api"].running);
        assert!(reused_status["web"].running);
        assert_eq!(reused_status["api"].port, api_port);
        assert_eq!(reused_status["web"].port, web_port);

        let api_resp_3 = wait_for_http_json(api_port, READY_TIMEOUT, |v| {
            v["service"] == "api" && v["pid"] == api_pid_3
        });
        assert_eq!(api_resp_3["port"], api_port);
        let web_resp_3 = wait_for_http_json(web_port, READY_TIMEOUT, |v| {
            v["service"] == "web" && v["pid"] == web_pid_2
        });
        assert_eq!(web_resp_3["port"], web_port);

        run_project_ok(&env, &project_dir, None, &["project", "stop"]);
        assert!(
            wait_until(STOP_TIMEOUT, RETRY_INTERVAL, || {
                !pid_is_alive(api_pid_3) && !pid_is_alive(web_pid_2)
            }),
            "final stop should terminate restarted services"
        );
    }

    #[test]
    fn test_project_invalid_manifest_never_executes_marker() {
        let env = TestEnv::new();
        let project_dir = env.root().join("invalid-manifest");
        fs::create_dir_all(&project_dir).expect("create project dir");

        let marker_path = project_dir.join("marker.txt");
        let marker_script = project_dir.join("marker.py");
        let marker_lit =
            serde_json::to_string(&marker_path.to_string_lossy()).expect("encode marker path");
        fs::write(
            &marker_script,
            format!(
                "import pathlib\npathlib.Path({marker_lit}).write_text('ran', encoding='utf-8')\n"
            ),
        )
        .expect("write marker script");

        // Case 1: Valid TOML with a valid first service and an invalid second service
        // (empty command) must fail validation before spawning any service.
        fs::write(
            project_dir.join("portctl.toml"),
            r#"project = "invalid-demo"

[services.api]
command = ["python3", "marker.py"]

[services.broken]
command = []
"#,
        )
        .expect("write semantically invalid portctl.toml");

        let out_semantic = env
            .portctl(&project_dir)
            .args(["project", "start"])
            .output()
            .expect("run portctl project start on invalid manifest");
        assert!(
            !out_semantic.status.success(),
            "expected semantically invalid manifest to fail, stdout: {}",
            String::from_utf8_lossy(&out_semantic.stdout)
        );
        assert!(
            !marker_path.exists(),
            "invalid manifest must never execute any service command"
        );
        assert!(
            env.registry_snapshot(&project_dir).is_empty(),
            "invalid manifest must not allocate any ports"
        );

        // Case 2: Missing required `project` field must also fail without executing marker.
        fs::write(
            project_dir.join("portctl.toml"),
            r#"[services.api]
command = ["python3", "marker.py"]
"#,
        )
        .expect("write missing-project portctl.toml");

        let out_missing = env
            .portctl(&project_dir)
            .args(["project", "start"])
            .output()
            .expect("run portctl project start on missing-project manifest");
        assert!(
            !out_missing.status.success(),
            "expected missing-project manifest to fail, stdout: {}",
            String::from_utf8_lossy(&out_missing.stdout)
        );
        assert!(
            !marker_path.exists(),
            "missing-project manifest must never execute any service command"
        );
        assert!(
            env.registry_snapshot(&project_dir).is_empty(),
            "missing-project manifest must not allocate any ports"
        );
    }

    #[test]
    fn test_project_failed_second_spawn_rolls_back_and_preserves_unrelated_group() {
        let env = TestEnv::new();
        let keep_dir = env.root().join("keep-project");
        let broken_dir = env.root().join("broken-project");
        fs::create_dir_all(&keep_dir).expect("create keep dir");
        fs::create_dir_all(&broken_dir).expect("create broken dir");

        // 1. Start an existing unrelated project group in the shared isolated registry.
        write_http_fixture(&keep_dir.join("keep_server.py"), "keep_api", "PORT");
        let (keep_start, keep_end) = find_free_port_block(8);
        let keep_range = format!("{keep_start}-{keep_end}");
        fs::write(
            keep_dir.join("portctl.toml"),
            r#"project = "keep"

[services.keep_api]
command = ["python3", "keep_server.py"]
"#,
        )
        .expect("write keep portctl.toml");

        let mut keep_guard = ProjectGuard::new(&env, &keep_dir);
        run_project_ok(&env, &keep_dir, Some(&keep_range), &["project", "start"]);

        let keep_status_before = fetch_status(&env, &keep_dir, "keep");
        let keep_port = keep_status_before["keep_api"].port;
        let keep_pid = keep_status_before["keep_api"]
            .pid
            .expect("keep_api must be running");
        keep_guard.track_pid(keep_pid);
        assert!(keep_status_before["keep_api"].running);
        let keep_resp_before = wait_for_http_json(keep_port, READY_TIMEOUT, |v| {
            v["service"] == "keep_api" && v["pid"] == keep_pid
        });
        assert_eq!(keep_resp_before["port"], keep_port);

        let registry_before = env.registry_snapshot(&keep_dir);
        assert!(
            !registry_before.is_empty(),
            "existing group should have persisted registry mappings"
        );

        // 2. Attempt to start a second unrelated project whose second service fails to spawn.
        write_http_fixture(&broken_dir.join("alpha.py"), "alpha", "PORT");
        let alpha_pid_file = broken_dir.join("alpha.pid");
        let missing_bin = broken_dir.join("definitely-missing-service-bin");
        let (broken_start, broken_end) = find_free_port_block(8);
        let broken_range = format!("{broken_start}-{broken_end}");

        let pid_file_lit =
            serde_json::to_string(&alpha_pid_file.to_string_lossy()).expect("encode pid file path");
        let missing_bin_lit = serde_json::to_string(&missing_bin.to_string_lossy())
            .expect("encode missing binary path");

        fs::write(
            broken_dir.join("portctl.toml"),
            format!(
                r#"project = "broken"

[services.alpha]
command = ["python3", "alpha.py"]
preferred_port = {broken_start}
env = {{ FIXTURE_PID_FILE = {pid_file_lit} }}

[services.zeta]
command = [{missing_bin_lit}]
"#
            ),
        )
        .expect("write broken portctl.toml");

        let mut broken_guard = ProjectGuard::new(&env, &broken_dir);
        broken_guard.track_pid_file(alpha_pid_file.clone());

        let broken_out = env
            .portctl(&broken_dir)
            .env("PORTCTL_PORT_RANGE", &broken_range)
            .args(["project", "start"])
            .output()
            .expect("run portctl project start on broken group");
        assert!(
            !broken_out.status.success(),
            "expected broken group start to fail when second service cannot spawn, stdout: {}",
            String::from_utf8_lossy(&broken_out.stdout)
        );

        // 3. Verify the existing unrelated `keep` group and registry are undisturbed.
        assert_eq!(
            env.registry_snapshot(&keep_dir),
            registry_before,
            "failed group start must roll back new mappings while preserving existing group"
        );
        let keep_status_after = fetch_status(&env, &keep_dir, "keep");
        assert!(keep_status_after["keep_api"].running);
        assert_eq!(keep_status_after["keep_api"].port, keep_port);
        assert_eq!(keep_status_after["keep_api"].pid, Some(keep_pid));

        let keep_resp_after = wait_for_http_json(keep_port, READY_TIMEOUT, |v| {
            v["service"] == "keep_api" && v["pid"] == keep_pid
        });
        assert_eq!(keep_resp_after["port"], keep_port);

        // 4. Verify rollback: any spawned first child is terminated and its port is free.
        if let Some(alpha_pid) = read_pid_file(&alpha_pid_file) {
            broken_guard.track_pid(alpha_pid);
            assert!(
                wait_until(STOP_TIMEOUT, RETRY_INTERVAL, || !pid_is_alive(alpha_pid)),
                "rolled-back child alpha (PID {alpha_pid}) must not remain alive"
            );
        }
        assert!(
            wait_until(STOP_TIMEOUT, RETRY_INTERVAL, || {
                TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, broken_start))).is_ok()
            }),
            "rolled-back alpha port {broken_start} must not remain bound"
        );

        run_project_ok(&env, &keep_dir, None, &["project", "stop"]);
        assert!(
            wait_until(STOP_TIMEOUT, RETRY_INTERVAL, || !pid_is_alive(keep_pid)),
            "stopping preserved keep group should terminate its process"
        );
    }
}
