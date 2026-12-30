use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

#[test]
fn test_cli_version_flag() {
    let mut cmd = Command::cargo_bin("portctl").unwrap();
    cmd.arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(concat!(
            "portctl ",
            env!("CARGO_PKG_VERSION")
        )));
}

#[test]
fn test_cli_help_flag() {
    let mut cmd = Command::cargo_bin("portctl").unwrap();
    cmd.arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_DESCRIPTION")))
        .stdout(predicate::str::contains("Commands:"));
}

#[test]
fn test_cli_list_json() {
    let tmp = tempdir().unwrap();
    let mut cmd = Command::cargo_bin("portctl").unwrap();
    cmd.env("PORTCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("PORTCTL_REGISTRY_DIR", tmp.path().join("registry"))
        .arg("list")
        .arg("--json")
        .assert()
        .success()
        .stdout(predicate::str::contains("["));
}

#[test]
fn test_cli_assign_and_get() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");

    // Assign port 4567 to my-test-svc
    let mut assign_cmd = Command::cargo_bin("portctl").unwrap();
    assign_cmd
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["assign", "my-test-svc", "-f", "4567"])
        .assert()
        .success()
        .stdout(predicate::str::contains("my-test-svc"))
        .stdout(predicate::str::contains("4567"));

    // Get port for my-test-svc
    let mut get_cmd = Command::cargo_bin("portctl").unwrap();
    get_cmd
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["get", "my-test-svc"])
        .assert()
        .success()
        .stdout(predicate::str::contains("4567"));
}

#[test]
fn test_cli_check_port() {
    let tmp = tempdir().unwrap();
    let mut cmd = Command::cargo_bin("portctl").unwrap();
    cmd.env("PORTCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("PORTCTL_REGISTRY_DIR", tmp.path().join("registry"))
        .args(["check", "59999"])
        .assert()
        .success()
        .stdout(predicate::str::contains("59999"))
        .stdout(predicate::str::contains("Registry: Not registered"));
}

#[test]
fn test_cli_env_export() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");

    // Assign port first
    let mut assign_cmd = Command::cargo_bin("portctl").unwrap();
    assign_cmd
        .current_dir(tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["assign", "cli-env-test", "-f", "4888"])
        .assert()
        .success();

    // In a directory that detects cli-env-test
    let project_dir = tmp.path().join("cli-env-test");
    std::fs::create_dir_all(&project_dir).unwrap();
    std::fs::write(
        project_dir.join("package.json"),
        r#"{"name": "cli-env-test"}"#,
    )
    .unwrap();

    let mut env_cmd = Command::cargo_bin("portctl").unwrap();
    env_cmd
        .current_dir(&project_dir)
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["env", "-e"])
        .assert()
        .success()
        .stdout(predicate::str::contains("export PORT=4888"));
}

#[test]
fn test_cli_doctor_json_and_fix() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");

    let mut doc_cmd = Command::cargo_bin("portctl").unwrap();
    doc_cmd
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["doctor", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"total_issues\""))
        .stdout(predicate::str::contains("\"is_healthy\""));

    let mut fix_cmd = Command::cargo_bin("portctl").unwrap();
    fix_cmd
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["doctor", "--fix"])
        .assert()
        .success()
        .stdout(predicate::str::contains("SYSTEM DIAGNOSTIC REPORT"));
}

#[test]
fn test_cli_kill_help_and_guardrail() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");
    let home_dir = tmp.path().join("home");
    let xdg_dir = tmp.path().join("xdg");
    std::fs::create_dir_all(&home_dir).unwrap();
    std::fs::create_dir_all(&xdg_dir).unwrap();

    // 1. Kill CLI smoke test via --help (never invoke live kill on a numeric port)
    let mut kill_help_cmd = Command::cargo_bin("portctl").unwrap();
    kill_help_cmd
        .env("HOME", &home_dir)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["kill", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Usage:"))
        .stdout(predicate::str::contains("<TARGET>"))
        .stdout(predicate::str::contains("--force"));

    // 2. Sensitive port blocked by guardrail (protected port 22)
    let mut kill_sens_cmd = Command::cargo_bin("portctl").unwrap();
    kill_sens_cmd
        .env("HOME", &home_dir)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["kill", "22"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("SECURITY GUARDRAIL"));
}

#[test]
fn test_cli_shell_completions() {
    let mut bash_cmd = Command::cargo_bin("portctl").unwrap();
    bash_cmd
        .args(["completion", "bash"])
        .assert()
        .success()
        .stdout(predicate::str::contains("_portctl"));

    let mut zsh_cmd = Command::cargo_bin("portctl").unwrap();
    zsh_cmd
        .args(["completion", "zsh"])
        .assert()
        .success()
        .stdout(predicate::str::contains("#compdef portctl"));
}

#[test]
fn test_cli_unexpose_unregistered() {
    let tmp = tempdir().unwrap();
    let mut cmd = Command::cargo_bin("portctl").unwrap();
    cmd.env("PORTCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("PORTCTL_REGISTRY_DIR", tmp.path().join("registry"))
        .args(["unexpose", "nonexistent-app"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not registered"));
}

#[test]
fn test_cli_wait_command() {
    use std::net::TcpListener;
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");
    let home_dir = tmp.path().join("home");
    let xdg_dir = tmp.path().join("xdg");
    std::fs::create_dir_all(&home_dir).unwrap();
    std::fs::create_dir_all(&xdg_dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    // 1. Success test
    let mut cmd = Command::cargo_bin("portctl").unwrap();
    cmd.env("HOME", &home_dir)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args([
            "wait",
            &port.to_string(),
            "--timeout",
            "3",
            "--interval",
            "50",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("is ready"));

    // 2. JSON success test
    let mut json_cmd = Command::cargo_bin("portctl").unwrap();
    json_cmd
        .env("HOME", &home_dir)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["wait", &port.to_string(), "--json", "--timeout", "3"])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""status":"ready"#))
        .stdout(predicate::str::contains(r#""ready":true"#));

    drop(listener);

    // 3. Timeout test on unbound port
    let mut timeout_cmd = Command::cargo_bin("portctl").unwrap();
    timeout_cmd
        .env("HOME", &home_dir)
        .env("XDG_CONFIG_HOME", &xdg_dir)
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["wait", "59877", "--timeout", "1", "--interval", "50"])
        .assert()
        .failure();
}

#[test]
fn test_cli_rename_and_delete() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");

    // Assign
    let mut assign_cmd = Command::cargo_bin("portctl").unwrap();
    assign_cmd
        .current_dir(tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["assign", "legacy-svc", "-f", "4123"])
        .assert()
        .success();

    // Rename legacy-svc -> modern-svc
    let mut rename_cmd = Command::cargo_bin("portctl").unwrap();
    rename_cmd
        .current_dir(tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["rename", "legacy-svc", "modern-svc"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Renamed 'legacy-svc' -> 'modern-svc'",
        ));

    // Verify get modern-svc works
    let mut get_cmd = Command::cargo_bin("portctl").unwrap();
    get_cmd
        .current_dir(tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["get", "modern-svc"])
        .assert()
        .success()
        .stdout(predicate::str::contains("4123"));

    // Delete modern-svc
    let mut del_cmd = Command::cargo_bin("portctl").unwrap();
    del_cmd
        .current_dir(tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["delete", "modern-svc"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Removed application 'modern-svc'"));
}

#[test]
fn test_cli_assign_and_get_json_clean_stdout() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");

    let assign_out = Command::cargo_bin("portctl")
        .unwrap()
        .current_dir(tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["assign", "my-json-svc", "-f", "4678", "--json"])
        .output()
        .unwrap();
    assert!(assign_out.status.success());
    let assign_json: serde_json::Value = serde_json::from_slice(&assign_out.stdout)
        .expect("assign --json stdout must be valid JSON");
    assert_eq!(assign_json["status"], "success");
    assert_eq!(assign_json["name"], "my-json-svc");
    assert_eq!(assign_json["port"], 4678);
    assert_eq!(assign_json["is_new"], true);

    let get_out = Command::cargo_bin("portctl")
        .unwrap()
        .current_dir(tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["get", "my-json-svc", "--json"])
        .output()
        .unwrap();
    assert!(get_out.status.success());
    let get_json: serde_json::Value =
        serde_json::from_slice(&get_out.stdout).expect("get --json stdout must be valid JSON");
    assert_eq!(get_json["name"], "my-json-svc");
    assert_eq!(get_json["port"], 4678);

    let missing_out = Command::cargo_bin("portctl")
        .unwrap()
        .current_dir(tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["get", "missing-json-svc", "--json"])
        .output()
        .unwrap();
    assert!(!missing_out.status.success());
    let missing_json: serde_json::Value = serde_json::from_slice(&missing_out.stdout)
        .expect("get --json error stdout must be valid JSON");
    assert_eq!(missing_json["status"], "error");
    assert!(missing_json["error"]
        .as_str()
        .unwrap_or_default()
        .contains("missing-json-svc"));
}

#[test]
fn test_cli_check_json_idle_and_listening() {
    use std::net::TcpListener;

    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");

    let idle_out = Command::cargo_bin("portctl")
        .unwrap()
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["check", "59998", "--json"])
        .output()
        .unwrap();
    assert!(idle_out.status.success());
    let idle_json: serde_json::Value =
        serde_json::from_slice(&idle_out.stdout).expect("check --json stdout must be valid JSON");
    assert_eq!(idle_json["port"], 59998);
    assert_eq!(idle_json["registered"], false);
    assert_eq!(idle_json["is_listening"], false);
    assert!(idle_json["listeners"].is_array());
    assert!(idle_json["listeners"].as_array().unwrap().is_empty());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let listening_out = Command::cargo_bin("portctl")
        .unwrap()
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["check", &port.to_string(), "--json"])
        .output()
        .unwrap();
    assert!(listening_out.status.success());
    let listening_json: serde_json::Value = serde_json::from_slice(&listening_out.stdout)
        .expect("check --json listening stdout must be valid JSON");
    assert_eq!(listening_json["port"], port);
    assert_eq!(listening_json["is_listening"], true);
    assert!(listening_json["listeners"].is_array());

    let human_out = Command::cargo_bin("portctl")
        .unwrap()
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["check", &port.to_string()])
        .output()
        .unwrap();
    assert!(human_out.status.success());
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    assert!(human_stdout.contains("LISTENING"));
    assert!(human_stdout.contains("Process:"));

    drop(listener);

    let missing_out = Command::cargo_bin("portctl")
        .unwrap()
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["check", "nonexistent-app", "--json"])
        .output()
        .unwrap();
    assert!(!missing_out.status.success());
    let missing_json: serde_json::Value = serde_json::from_slice(&missing_out.stdout)
        .expect("check --json error stdout must be valid JSON");
    assert_eq!(missing_json["status"], "error");
}

#[test]
fn test_cli_assign_domain_fails_closed_and_reports_partial_changes() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");
    let missing_tunnel_cfg = tmp.path().join("missing-cloudflared.yml");

    // 1. Human mode fails closed and reports that port was allocated while tunnel failed
    let mut cmd = Command::cargo_bin("portctl").unwrap();
    cmd.env("HOME", tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .env("PORTCTL_TUNNEL_CONFIG", &missing_tunnel_cfg)
        .args([
            "assign",
            "partial-app",
            "-f",
            "4680",
            "-d",
            "app.example.com",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Port 4680 was allocated"))
        .stderr(predicate::str::contains("Cloudflare Tunnel"));

    // Verify tunnel metadata was NOT falsely persisted on failure
    let get_out = Command::cargo_bin("portctl")
        .unwrap()
        .env("HOME", tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["get", "partial-app", "--json"])
        .output()
        .unwrap();
    assert!(get_out.status.success());
    let get_json: serde_json::Value = serde_json::from_slice(&get_out.stdout).unwrap();
    assert_eq!(get_json["port"], 4680);
    assert!(get_json["tunnel"].is_null());

    // 2. JSON mode fails closed with clean JSON stdout and partial_changes field
    let json_out = Command::cargo_bin("portctl")
        .unwrap()
        .env("HOME", tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .env("PORTCTL_TUNNEL_CONFIG", &missing_tunnel_cfg)
        .args([
            "assign",
            "partial-json-app",
            "-f",
            "4681",
            "-d",
            "app2.example.com",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!json_out.status.success());
    let err_json: serde_json::Value = serde_json::from_slice(&json_out.stdout)
        .expect("assign -d --json error stdout must be clean JSON");
    assert_eq!(err_json["status"], "error");
    assert_eq!(err_json["port"], 4681);
    assert!(err_json["tunnel"].is_null());
    let partials = err_json["partial_changes"].as_array().unwrap();
    assert!(!partials.is_empty());
    assert!(partials[0].as_str().unwrap().contains("4681"));

    // 3. Invalid domain fails before allocating any port
    let bad_dom_out = Command::cargo_bin("portctl")
        .unwrap()
        .env("HOME", tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args([
            "assign",
            "bad-dom-app",
            "-f",
            "4682",
            "-d",
            "invalid domain",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad_dom_out.status.success());
    let bad_dom_json: serde_json::Value = serde_json::from_slice(&bad_dom_out.stdout).unwrap();
    assert_eq!(bad_dom_json["status"], "error");
    assert!(bad_dom_json["error"]
        .as_str()
        .unwrap_or_default()
        .contains("RFC 1123"));

    Command::cargo_bin("portctl")
        .unwrap()
        .env("HOME", tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["get", "bad-dom-app"])
        .assert()
        .failure();
}

#[cfg(unix)]
#[test]
fn test_cli_expose_fails_closed_on_validation_error() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");
    let fake_bin = tmp.path().join("bin");
    std::fs::create_dir_all(&fake_bin).unwrap();

    // Fake cloudflared script that fails validation without touching any real services
    let fake_cloudflared = fake_bin.join("cloudflared");
    std::fs::write(
        &fake_cloudflared,
        "#!/bin/sh\necho 'mock validate failure' >&2\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_cloudflared, std::fs::Permissions::from_mode(0o700)).unwrap();

    let tunnel_cfg = tmp.path().join("cloudflared-config.yml");
    let initial_yaml = "tunnel: test-tunnel\ningress:\n  - service: http_status:404\n";
    std::fs::write(&tunnel_cfg, initial_yaml).unwrap();

    Command::cargo_bin("portctl")
        .unwrap()
        .current_dir(tmp.path())
        .env("HOME", tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["assign", "expose-fail-app", "-f", "4690"])
        .assert()
        .success();

    Command::cargo_bin("portctl")
        .unwrap()
        .current_dir(tmp.path())
        .env("HOME", tmp.path())
        .env("PATH", &fake_bin)
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .env("PORTCTL_TUNNEL_CONFIG", &tunnel_cfg)
        .args(["expose", "expose-fail-app", "-d", "fail.example.com"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Pre-flight ingress validation"))
        .stderr(predicate::str::contains("mock validate failure"))
        .stderr(predicate::str::contains("no changes were applied"));

    assert_eq!(std::fs::read_to_string(&tunnel_cfg).unwrap(), initial_yaml);
}

#[cfg(unix)]
#[test]
fn test_cli_run_handles_normal_and_signal_exit() {
    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");
    let project_dir = tmp.path().join("run-signal-proj");
    std::fs::create_dir_all(&project_dir).unwrap();

    // 1. Propagates normal non-zero exit code
    let normal_out = Command::cargo_bin("portctl")
        .unwrap()
        .current_dir(&project_dir)
        .env("HOME", tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["run", "--", "/bin/sh", "-c", "exit 7"])
        .output()
        .unwrap();
    assert_eq!(normal_out.status.code(), Some(7));

    // 2. Propagates signal termination as 128 + signal (SIGTERM=15 -> 143)
    let signal_out = Command::cargo_bin("portctl")
        .unwrap()
        .current_dir(&project_dir)
        .env("HOME", tmp.path())
        .env("PORTCTL_CONFIG_DIR", &config_dir)
        .env("PORTCTL_REGISTRY_DIR", &registry_dir)
        .args(["run", "--", "/bin/sh", "-c", "kill -TERM $$"])
        .output()
        .unwrap();
    assert_eq!(signal_out.status.code(), Some(143));
}
