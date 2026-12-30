use assert_cmd::Command;
use portctl::doctor::{DoctorEngine, DoctorReport};
use portctl::registry::{CanonicalAppItem, CanonicalAppsFile, PortRegistry};
use predicates::prelude::*;
use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;

struct IsolatedEnv {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    xdg: PathBuf,
    config_dir: PathBuf,
    registry_dir: PathBuf,
    tunnel_cfg: PathBuf,
}

impl IsolatedEnv {
    fn new() -> Self {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let xdg = tmp.path().join("xdg");
        let config_dir = tmp.path().join("config");
        let registry_dir = tmp.path().join("registry");
        let tunnel_cfg = tmp.path().join("cloudflared.yml");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&xdg).unwrap();
        Self {
            _tmp: tmp,
            home,
            xdg,
            config_dir,
            registry_dir,
            tunnel_cfg,
        }
    }

    fn root(&self) -> &std::path::Path {
        self._tmp.path()
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::cargo_bin("portctl").unwrap();
        cmd.env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg)
            .env("PORTCTL_CONFIG_DIR", &self.config_dir)
            .env("PORTCTL_REGISTRY_DIR", &self.registry_dir)
            .env("PORTCTL_TUNNEL_CONFIG", &self.tunnel_cfg);
        cmd
    }
}

#[test]
fn test_env_write_refuses_invalid_utf8_and_preserves_bytes() {
    let env = IsolatedEnv::new();
    let project_dir = env.root().join("invalid-utf8-proj");
    fs::create_dir_all(&project_dir).unwrap();
    fs::write(
        project_dir.join("package.json"),
        r#"{"name": "invalid-utf8-app"}"#,
    )
    .unwrap();

    // Seed .env with invalid UTF-8 bytes
    let env_path = project_dir.join(".env");
    let invalid_bytes: &[u8] = b"API_KEY=keep-me\nRAW=\xff\xfe\x80\n";
    fs::write(&env_path, invalid_bytes).unwrap();

    // Assign a known port first
    env.cmd()
        .args(["assign", "invalid-utf8-app", "-f", "4710"])
        .assert()
        .success();

    env.cmd()
        .current_dir(&project_dir)
        .args(["env", "-w"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Failed to read existing .env"));

    assert_eq!(fs::read(&env_path).unwrap(), invalid_bytes);

    // Also verify Next.js .env.local path refuses invalid UTF-8 and preserves bytes
    let next_dir = env.root().join("invalid-utf8-next");
    fs::create_dir_all(&next_dir).unwrap();
    fs::write(
        next_dir.join("package.json"),
        r#"{"name": "invalid-utf8-next"}"#,
    )
    .unwrap();
    fs::write(next_dir.join("next.config.mjs"), "export default {};\n").unwrap();

    let env_local_path = next_dir.join(".env.local");
    fs::write(&env_local_path, invalid_bytes).unwrap();

    env.cmd()
        .args(["assign", "invalid-utf8-next", "-f", "4711"])
        .assert()
        .success();

    env.cmd()
        .current_dir(&next_dir)
        .args(["env", "-w"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Failed to read existing .env.local",
        ));

    assert_eq!(fs::read(&env_local_path).unwrap(), invalid_bytes);
}

#[cfg(unix)]
#[test]
fn test_env_write_refuses_unreadable_file_and_preserves_content() {
    use std::os::unix::fs::PermissionsExt;

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let env = IsolatedEnv::new();
    let project_dir = env.root().join("unreadable-env-proj");
    fs::create_dir_all(&project_dir).unwrap();
    fs::write(
        project_dir.join("package.json"),
        r#"{"name": "unreadable-env-app"}"#,
    )
    .unwrap();

    let env_path = project_dir.join(".env");
    let original = b"SECRET_TOKEN=do-not-overwrite\n";
    fs::write(&env_path, original).unwrap();
    // Write-only (0o200): read fails with PermissionDenied, while naive fallback write would wipe it.
    fs::set_permissions(&env_path, fs::Permissions::from_mode(0o200)).unwrap();

    env.cmd()
        .args(["assign", "unreadable-env-app", "-f", "4712"])
        .assert()
        .success();

    let output = env
        .cmd()
        .current_dir(&project_dir)
        .args(["env", "-w"])
        .output()
        .unwrap();

    // Always restore readable permissions before assertions/cleanup.
    fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600)).unwrap();

    assert!(
        !output.status.success(),
        "expected env -w to fail on unreadable .env"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Failed to read existing .env"),
        "unexpected stderr: {}",
        stderr
    );
    assert_eq!(fs::read(&env_path).unwrap(), original);
}

#[test]
fn test_env_write_control_valid_and_missing_files() {
    let env = IsolatedEnv::new();
    let project_dir = env.root().join("valid-env-proj");
    fs::create_dir_all(&project_dir).unwrap();
    fs::write(
        project_dir.join("package.json"),
        r#"{"name": "valid-env-app"}"#,
    )
    .unwrap();

    env.cmd()
        .current_dir(&project_dir)
        .args(["assign", "valid-env-app", "-f", "4713"])
        .assert()
        .success();

    // Missing .env is created
    let env_path = project_dir.join(".env");
    env.cmd()
        .current_dir(&project_dir)
        .args(["env", "-w"])
        .assert()
        .success();
    assert_eq!(fs::read_to_string(&env_path).unwrap(), "PORT=4713\n");

    // Existing valid UTF-8 .env updates PORT in place and preserves other keys
    fs::write(&env_path, "FOO=bar\nPORT=3000\nBAZ=qux\n").unwrap();
    env.cmd()
        .current_dir(&project_dir)
        .args(["env", "-w"])
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(&env_path).unwrap(),
        "FOO=bar\nPORT=4713\nBAZ=qux\n"
    );
}

#[test]
fn test_doctor_fix_reports_failed_ports_json_refresh_in_text_and_json() {
    let env = IsolatedEnv::new();
    fs::create_dir_all(&env.config_dir).unwrap();
    // Place a directory at config_dir/ports.json so atomic persist reliably fails
    fs::create_dir_all(env.config_dir.join("ports.json")).unwrap();

    // Control: doctor without --fix succeeds without attempting refresh
    let check_out = env.cmd().args(["doctor", "--json"]).output().unwrap();
    assert!(check_out.status.success());
    let check_report: DoctorReport =
        serde_json::from_slice(&check_out.stdout).expect("doctor --json must be valid JSON");
    assert!(check_report.is_healthy);
    assert_eq!(check_report.error_count, 0);

    // Text mode: doctor --fix reports unresolved ERROR and exits nonzero
    let text_out = env.cmd().args(["doctor", "--fix"]).output().unwrap();
    assert!(
        !text_out.status.success(),
        "expected doctor --fix to exit nonzero when ports.json refresh fails"
    );
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        text_stdout.contains("[ERROR]"),
        "expected [ERROR] in text output, got:\n{}",
        text_stdout
    );
    assert!(
        text_stdout.contains("ports.json"),
        "expected ports.json mention in text output, got:\n{}",
        text_stdout
    );
    assert!(
        text_stdout.contains("[REPAIR FAILED]"),
        "expected [REPAIR FAILED] in text output, got:\n{}",
        text_stdout
    );

    // JSON mode: doctor --fix --json emits unresolved ERROR report and exits nonzero
    let json_out = env
        .cmd()
        .args(["doctor", "--fix", "--json"])
        .output()
        .unwrap();
    assert!(
        !json_out.status.success(),
        "expected doctor --fix --json to exit nonzero when ports.json refresh fails"
    );
    let report: DoctorReport =
        serde_json::from_slice(&json_out.stdout).expect("doctor --fix --json must be valid JSON");
    assert!(!report.is_healthy);
    assert!(report.error_count >= 1);
    let sync_issue = report
        .issues
        .iter()
        .find(|i| i.description.contains("ports.json"))
        .expect("expected ports.json sync error issue in JSON report");
    assert_eq!(sync_issue.severity, "ERROR");
    assert!(!sync_issue.fixed);
}

#[cfg(unix)]
#[test]
fn test_doctor_fix_never_reports_failed_chmod_as_fixed() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let config_dir = tmp.path().join("config");
    let registry_dir = tmp.path().join("registry");
    let registry = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());

    let mut apps = CanonicalAppsFile::default();
    apps.apps.insert(
        "perm-app".to_string(),
        CanonicalAppItem {
            port: 4720,
            tunnel: None,
            repo: None,
            description: None,
            worktree: None,
        },
    );
    registry.save_canonical_apps(&apps).unwrap();

    // Set intentionally broad permissions on config_dir and canonical-apps.json
    let canonical_path = registry_dir.join("canonical-apps.json");
    fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&canonical_path, fs::Permissions::from_mode(0o644)).unwrap();

    let doctor = DoctorEngine::new(&registry);

    // 1. Failed chmod under auto_fix must record unresolved ERRORs and fixed == false
    let failed_report = doctor.diagnose_with_chmod(true, |_, _| {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "simulated chmod denied",
        ))
    });
    let perm_issues: Vec<_> = failed_report
        .issues
        .iter()
        .filter(|i| i.category == "Permissions")
        .collect();
    assert_eq!(perm_issues.len(), 2);
    for issue in &perm_issues {
        assert_eq!(issue.severity, "ERROR");
        assert!(!issue.fixed, "failed chmod must never be marked fixed");
        assert!(issue.description.contains("simulated chmod denied"));
    }
    assert!(!failed_report.is_healthy);
    assert_eq!(failed_report.error_count, 2);
    assert_eq!(failed_report.fixed_count, 0);

    // 2. Control: without auto_fix, permission issues remain WARNING and not fixed
    let warn_report = doctor.diagnose(false);
    let warn_perms: Vec<_> = warn_report
        .issues
        .iter()
        .filter(|i| i.category == "Permissions")
        .collect();
    assert_eq!(warn_perms.len(), 2);
    for issue in &warn_perms {
        assert_eq!(issue.severity, "WARNING");
        assert!(!issue.fixed);
        assert!(issue.fixable);
    }
    assert!(warn_report.is_healthy);
    assert_eq!(warn_report.error_count, 0);

    // 3. Control: real auto_fix repairs permissions and reports them fixed
    let ok_report = doctor.diagnose(true);
    let ok_perms: Vec<_> = ok_report
        .issues
        .iter()
        .filter(|i| i.category == "Permissions")
        .collect();
    assert_eq!(ok_perms.len(), 2);
    for issue in &ok_perms {
        assert_eq!(issue.severity, "WARNING");
        assert!(issue.fixed);
    }
    assert!(ok_report.is_healthy);
    assert_eq!(ok_report.error_count, 0);
    assert_eq!(ok_report.fixed_count, 2);
    assert_eq!(
        fs::metadata(&config_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&canonical_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(target_os = "macos")]
#[test]
fn test_cli_doctor_fix_failed_chmod_immutable_file_exits_nonzero() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    struct ImmutableGuard(CString);
    impl Drop for ImmutableGuard {
        fn drop(&mut self) {
            unsafe {
                libc::chflags(self.0.as_ptr(), 0);
            }
        }
    }

    let env = IsolatedEnv::new();
    let registry = PortRegistry::with_dirs(env.registry_dir.clone(), env.config_dir.clone());
    let mut apps = CanonicalAppsFile::default();
    apps.apps.insert(
        "immut-app".to_string(),
        CanonicalAppItem {
            port: 4725,
            tunnel: None,
            repo: None,
            description: None,
            worktree: None,
        },
    );
    registry.save_canonical_apps(&apps).unwrap();
    fs::set_permissions(&env.config_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let extra_file = env.registry_dir.join("locked-note.txt");
    fs::write(&extra_file, "immutable fixture").unwrap();
    fs::set_permissions(&extra_file, fs::Permissions::from_mode(0o644)).unwrap();

    let c_path = CString::new(extra_file.as_os_str().as_bytes()).unwrap();
    if unsafe { libc::chflags(c_path.as_ptr(), libc::UF_IMMUTABLE) } != 0 {
        // Skip only if filesystem/sandbox rejects user immutable flags
        return;
    }
    let _guard = ImmutableGuard(c_path);

    // JSON mode must exit nonzero and report unresolved ERROR with fixed=false
    let json_out = env
        .cmd()
        .args(["doctor", "--fix", "--json"])
        .output()
        .unwrap();
    assert!(
        !json_out.status.success(),
        "expected doctor --fix --json to exit nonzero on failed chmod"
    );
    let report: DoctorReport =
        serde_json::from_slice(&json_out.stdout).expect("doctor --fix --json must be valid JSON");
    assert!(!report.is_healthy);
    assert!(report.error_count >= 1);
    let perm_issue = report
        .issues
        .iter()
        .find(|i| i.category == "Permissions" && i.description.contains("locked-note.txt"))
        .expect("expected Permissions error for locked-note.txt");
    assert_eq!(perm_issue.severity, "ERROR");
    assert!(!perm_issue.fixed);

    // Text mode must exit nonzero and show [ERROR] without [REPAIRED]
    let text_out = env.cmd().args(["doctor", "--fix"]).output().unwrap();
    assert!(
        !text_out.status.success(),
        "expected doctor --fix to exit nonzero on failed chmod"
    );
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(text_stdout.contains("[ERROR]"));
    assert!(text_stdout.contains("locked-note.txt"));
    assert!(text_stdout.contains("[REPAIR FAILED]"));
}

#[test]
fn test_doctor_fix_preserves_existing_behavior_for_other_diagnostic_issues() {
    let env = IsolatedEnv::new();
    let registry = PortRegistry::with_dirs(env.registry_dir.clone(), env.config_dir.clone());
    let missing_repo = env.root().join("does-not-exist-repo");

    let mut apps = CanonicalAppsFile::default();
    apps.apps.insert(
        "ghost-app".to_string(),
        CanonicalAppItem {
            port: 4730,
            tunnel: None,
            repo: Some(missing_repo.to_string_lossy().to_string()),
            description: None,
            worktree: None,
        },
    );
    registry.save_canonical_apps(&apps).unwrap();

    // Dangling tunnel ingress in isolated temp tunnel config
    fs::write(
        &env.tunnel_cfg,
        "tunnel: test\ningress:\n  - hostname: dangling.example.com\n    service: http://localhost:4998\n  - service: http_status:404\n",
    )
    .unwrap();

    let json_out = env
        .cmd()
        .args(["doctor", "--fix", "--json"])
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "doctor --fix should still exit 0 when only non-repair diagnostic issues exist; stdout={}, stderr={}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let report: DoctorReport = serde_json::from_slice(&json_out.stdout).unwrap();
    assert!(report.is_healthy);
    assert_eq!(report.error_count, 0);
    assert!(report
        .issues
        .iter()
        .any(|i| i.category == "Ghost Entry" && i.severity == "INFO" && !i.fixed));
    assert!(report
        .issues
        .iter()
        .any(|i| i.category == "Dangling Ingress" && i.severity == "WARNING" && !i.fixed));
}
