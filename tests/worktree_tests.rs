use assert_cmd::Command;
use portctl::registry::{CanonicalAppItem, CanonicalAppsFile, PortRegistry};
use portctl::worktree::{
    cleanup_worktrees, CleanupAction, CleanupReport, CleanupStatus, WorktreeMetadata,
};
use serde_json::Value;
use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command as StdCommand;
use std::thread;
use tempfile::tempdir;

struct TestEnv {
    _tmp: tempfile::TempDir,
    home: std::path::PathBuf,
    xdg: std::path::PathBuf,
    config_dir: std::path::PathBuf,
    registry_dir: std::path::PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let xdg = tmp.path().join("xdg");
        let config_dir = tmp.path().join("config");
        let registry_dir = tmp.path().join("registry");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&xdg).unwrap();
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&registry_dir).unwrap();
        Self {
            _tmp: tmp,
            home,
            xdg,
            config_dir,
            registry_dir,
        }
    }

    fn root(&self) -> &Path {
        self._tmp.path()
    }

    fn portctl(&self, cwd: &Path) -> Command {
        let mut cmd = Command::cargo_bin("portctl").unwrap();
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_PREFIX",
        ] {
            cmd.env_remove(var);
        }
        cmd.current_dir(cwd)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg)
            .env("PORTCTL_CONFIG_DIR", &self.config_dir)
            .env("PORTCTL_REGISTRY_DIR", &self.registry_dir)
            .env_remove("PORTCTL_SHARED")
            .env_remove("PORTCTL_WORKTREE_OFFSET")
            .env_remove("PORTCTL_WORKTREE_RANGE_SIZE")
            .env_remove("PORTCTL_PORT_RANGE");
        cmd
    }

    fn registry(&self) -> PortRegistry {
        PortRegistry::with_dirs(self.registry_dir.clone(), self.config_dir.clone())
    }

    fn run_cleanup_apply(&self, cwd: &Path) -> CleanupReport {
        let out = self
            .portctl(cwd)
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        serde_json::from_slice(&out).expect("valid CleanupReport JSON")
    }
}

fn run_git(cwd: &Path, args: &[&str]) {
    let mut cmd = StdCommand::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_PREFIX",
    ] {
        cmd.env_remove(var);
    }
    let out = cmd
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("git must be installed for worktree tests");
    assert!(
        out.status.success(),
        "git {:?} failed in {:?}:\nstdout: {}\nstderr: {}",
        args,
        cwd,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo(dir: &Path, pkg_name: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("package.json"),
        format!(r#"{{"name": "{}"}}"#, pkg_name),
    )
    .unwrap();
    run_git(dir, &["init", "-b", "main"]);
    run_git(dir, &["config", "user.email", "test@example.com"]);
    run_git(dir, &["config", "user.name", "Test User"]);
    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-m", "initial"]);
}

fn parse_json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("expected valid JSON stdout")
}

#[test]
fn test_primary_and_non_git_keys_unchanged_and_linked_worktrees_isolated() {
    let env = TestEnv::new();
    let main_repo = env.root().join("main-repo");
    let wt_a = env.root().join("wt-a");
    let wt_b = env.root().join("wt-b");
    let plain = env.root().join("plain-dir");

    init_repo(&main_repo, "sample-app");
    run_git(
        &main_repo,
        &["worktree", "add", "-b", "feat-a", wt_a.to_str().unwrap()],
    );
    run_git(
        &main_repo,
        &["worktree", "add", "-b", "feat-b", wt_b.to_str().unwrap()],
    );
    fs::create_dir_all(&plain).unwrap();
    fs::write(plain.join("package.json"), r#"{"name": "plain-app"}"#).unwrap();

    // Primary keeps unscoped key and omits worktree metadata
    let main_out = env
        .portctl(&main_repo)
        .args(["assign", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let main_json = parse_json(&main_out);
    assert_eq!(main_json["name"], "sample-app");
    assert!(main_json.get("worktree").is_none());
    let main_port = main_json["port"].as_u64().unwrap() as u16;

    // Non-Git keeps unscoped key and omits worktree metadata
    let plain_out = env
        .portctl(&plain)
        .args(["assign", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let plain_json = parse_json(&plain_out);
    assert_eq!(plain_json["name"], "plain-app");
    assert!(plain_json.get("worktree").is_none());

    // Linked worktrees A and B get isolated scoped keys and distinct ports
    let wt_a_out = env
        .portctl(&wt_a)
        .args(["assign", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let wt_a_json = parse_json(&wt_a_out);
    let key_a = wt_a_json["name"].as_str().unwrap().to_string();
    let port_a = wt_a_json["port"].as_u64().unwrap() as u16;
    assert!(key_a.starts_with("sample-app@wt-"));
    assert_eq!(wt_a_json["worktree"]["is_linked"], true);
    assert_eq!(wt_a_json["worktree"]["base_name"], "sample-app");
    assert!((4100..=4999).contains(&port_a));

    let wt_b_out = env
        .portctl(&wt_b)
        .args(["assign", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let wt_b_json = parse_json(&wt_b_out);
    let key_b = wt_b_json["name"].as_str().unwrap().to_string();
    let port_b = wt_b_json["port"].as_u64().unwrap() as u16;
    assert!(key_b.starts_with("sample-app@wt-"));
    assert_ne!(key_a, key_b);
    assert_ne!(main_port, port_a);
    assert_ne!(main_port, port_b);
    assert_ne!(port_a, port_b);

    // Repeating assign in linked worktree A reuses exact same port
    let wt_a_repeat = parse_json(
        &env.portctl(&wt_a)
            .args(["assign", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(wt_a_repeat["is_new"], false);
    assert_eq!(wt_a_repeat["name"], key_a);
    assert_eq!(wt_a_repeat["port"].as_u64().unwrap() as u16, port_a);

    // Subdirectory inside linked worktree resolves identically
    let sub_a = wt_a.join("src/nested");
    fs::create_dir_all(&sub_a).unwrap();
    let sub_get = parse_json(
        &env.portctl(&sub_a)
            .args(["get", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(sub_get["name"], key_a);
    assert_eq!(sub_get["port"].as_u64().unwrap() as u16, port_a);

    // Symlink to linked worktree resolves to same canonical identity
    #[cfg(unix)]
    {
        let wt_a_link = env.root().join("wt-a-symlink");
        std::os::unix::fs::symlink(&wt_a, &wt_a_link).unwrap();
        let sym_get = parse_json(
            &env.portctl(&wt_a_link)
                .args(["get", "--json"])
                .assert()
                .success()
                .get_output()
                .stdout,
        );
        assert_eq!(sym_get["name"], key_a);
        assert_eq!(sym_get["port"].as_u64().unwrap() as u16, port_a);
    }

    // worktree info reports linked vs primary vs non-Git accurately
    let info_wt = parse_json(
        &env.portctl(&wt_a)
            .args(["worktree", "info", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(info_wt["is_git"], true);
    assert_eq!(info_wt["is_linked"], true);
    assert_eq!(info_wt["effective_key"], key_a);

    let info_main = parse_json(
        &env.portctl(&main_repo)
            .args(["worktree", "info", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(info_main["is_git"], true);
    assert_eq!(info_main["is_linked"], false);
    assert_eq!(info_main["effective_key"], "sample-app");

    let info_plain = parse_json(
        &env.portctl(&plain)
            .args(["worktree", "info", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(info_plain["is_git"], false);
    assert_eq!(info_plain["is_linked"], false);
    assert_eq!(info_plain["effective_key"], "plain-app");

    // Two linked worktrees run concurrently with distinct PORT env values
    let port_from_run_a = String::from_utf8(
        env.portctl(&wt_a)
            .args(["run", "--", "sh", "-c", "printf %s \"$PORT\""])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    let port_from_run_b = String::from_utf8(
        env.portctl(&wt_b)
            .args(["run", "--", "sh", "-c", "printf %s \"$PORT\""])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert_eq!(port_from_run_a, port_a.to_string());
    assert_eq!(port_from_run_b, port_b.to_string());
}

#[test]
fn test_branch_switch_and_detached_head_keep_same_key_and_port() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let wt = env.root().join("wt-stable");

    init_repo(&main_repo, "stable-app");
    run_git(
        &main_repo,
        &["worktree", "add", "-b", "branch-one", wt.to_str().unwrap()],
    );

    let first = parse_json(
        &env.portctl(&wt)
            .args(["assign", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let expected_key = first["name"].as_str().unwrap().to_string();
    let expected_port = first["port"].as_u64().unwrap() as u16;

    // Switch to a different branch
    run_git(&wt, &["checkout", "-b", "branch-two"]);
    let after_branch = parse_json(
        &env.portctl(&wt)
            .args(["get", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(after_branch["name"], expected_key);
    assert_eq!(after_branch["port"].as_u64().unwrap() as u16, expected_port);

    // Detach HEAD
    run_git(&wt, &["checkout", "--detach"]);
    let after_detach = parse_json(
        &env.portctl(&wt)
            .args(["get", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(after_detach["name"], expected_key);
    assert_eq!(after_detach["port"].as_u64().unwrap() as u16, expected_port);
}

#[test]
fn test_deleted_and_recreated_worktree_is_deterministic() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let wt = env.root().join("wt-recreate");

    init_repo(&main_repo, "recreate-app");
    run_git(
        &main_repo,
        &["worktree", "add", "-b", "feat-1", wt.to_str().unwrap()],
    );

    let first = parse_json(
        &env.portctl(&wt)
            .args(["assign", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let key1 = first["name"].as_str().unwrap().to_string();
    let port1 = first["port"].as_u64().unwrap() as u16;

    // Remove worktree, preview cleanup (must not delete), then apply cleanup
    run_git(&main_repo, &["worktree", "remove", wt.to_str().unwrap()]);

    let preview = parse_json(
        &env.portctl(&main_repo)
            .args(["worktree", "cleanup", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["summary"]["stale"], 1);
    assert_eq!(preview["summary"]["would_remove"], 1);
    assert!(env.registry().find_by_name(&key1).is_some());

    let applied = parse_json(
        &env.portctl(&main_repo)
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["summary"]["removed"], 1);
    assert!(env.registry().find_by_name(&key1).is_none());

    // Recreate worktree at same path (on a different branch!) -> same key & port
    run_git(
        &main_repo,
        &["worktree", "add", "-b", "feat-2", wt.to_str().unwrap()],
    );
    let second = parse_json(
        &env.portctl(&wt)
            .args(["assign", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(second["name"], key1);
    assert_eq!(second["port"].as_u64().unwrap() as u16, port1);
}

#[test]
fn test_all_name_based_commands_resolve_consistently_and_shared_opt_out() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let wt = env.root().join("wt-cmds");

    init_repo(&main_repo, "cmd-app");
    run_git(
        &main_repo,
        &["worktree", "add", "-b", "feat-cmds", wt.to_str().unwrap()],
    );

    // Assign primary "api"
    let main_api = parse_json(
        &env.portctl(&main_repo)
            .args(["assign", "api", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let main_api_port = main_api["port"].as_u64().unwrap() as u16;

    // Assign "api" in linked worktree
    let wt_api = parse_json(
        &env.portctl(&wt)
            .args(["assign", "api", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let wt_api_key = wt_api["name"].as_str().unwrap().to_string();
    let wt_api_port = wt_api["port"].as_u64().unwrap() as u16;
    assert_ne!(wt_api_key, "api");
    assert_ne!(wt_api_port, main_api_port);

    // get api in linked worktree returns worktree port; --shared returns primary port
    let wt_get_out = String::from_utf8(
        env.portctl(&wt)
            .args(["get", "api"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert_eq!(wt_get_out.trim(), wt_api_port.to_string());

    let shared_get_out = String::from_utf8(
        env.portctl(&wt)
            .args(["get", "api", "--shared"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert_eq!(shared_get_out.trim(), main_api_port.to_string());

    // PORTCTL_SHARED=1 also opts out
    let env_shared_get = String::from_utf8(
        env.portctl(&wt)
            .env("PORTCTL_SHARED", "1")
            .args(["get", "api"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert_eq!(env_shared_get.trim(), main_api_port.to_string());

    // Unassigned name in linked worktree must NOT silently fall back to primary
    env.portctl(&main_repo)
        .args(["assign", "only-main"])
        .assert()
        .success();
    env.portctl(&wt)
        .args(["get", "only-main"])
        .assert()
        .failure();
    env.portctl(&wt)
        .args(["delete", "only-main"])
        .assert()
        .failure();
    assert!(env.registry().find_by_name("only-main").is_some());

    // check resolves scoped name in linked worktree
    let check_json = parse_json(
        &env.portctl(&wt)
            .args(["check", "api", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(check_json["port"].as_u64().unwrap() as u16, wt_api_port);
    assert_eq!(check_json["registry"]["name"], wt_api_key);

    // Explicit literal scoped key resolves even from main checkout
    let literal_get = parse_json(
        &env.portctl(&main_repo)
            .args(["get", &wt_api_key, "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(literal_get["port"].as_u64().unwrap() as u16, wt_api_port);

    // env -e in linked worktree allocates & exports its own scoped key
    let env_out = String::from_utf8(
        env.portctl(&wt)
            .args(["env", "-e"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert!(env_out.starts_with("export PORT="));
    let wt_env_port: u16 = env_out
        .trim()
        .strip_prefix("export PORT=")
        .unwrap()
        .parse()
        .unwrap();
    assert!((4100..=4999).contains(&wt_env_port));

    // rename inside linked worktree renames scoped key and preserves port + metadata
    let rename_json = parse_json(
        &env.portctl(&wt)
            .args(["rename", "api", "backend", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let wt_backend_key = rename_json["new_name"].as_str().unwrap().to_string();
    assert_eq!(rename_json["old_name"], wt_api_key);
    assert!(wt_backend_key.starts_with("backend@wt-"));
    assert_eq!(rename_json["port"].as_u64().unwrap() as u16, wt_api_port);
    assert_eq!(rename_json["worktree"]["is_linked"], true);
    // Primary "api" is untouched
    assert_eq!(
        env.registry().find_by_name("api").unwrap().port,
        main_api_port
    );

    // delete inside linked worktree deletes scoped entry and leaves primary intact
    let delete_json = parse_json(
        &env.portctl(&wt)
            .args(["delete", "backend", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(delete_json["app_name"], wt_backend_key);
    assert_eq!(
        delete_json["released_port"].as_u64().unwrap() as u16,
        wt_api_port
    );
    assert!(env.registry().find_by_name(&wt_backend_key).is_none());
    assert_eq!(
        env.registry().find_by_name("api").unwrap().port,
        main_api_port
    );
}

#[test]
fn test_explicit_fixed_range_and_worktree_offset_precedence() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let wt = env.root().join("wt-overrides");

    init_repo(&main_repo, "override-app");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "feat-overrides",
            wt.to_str().unwrap(),
        ],
    );

    // 1. --fixed has highest precedence even in linked worktree
    let fixed_res = parse_json(
        &env.portctl(&wt)
            .args(["assign", "fixed-svc", "--fixed", "4777", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(fixed_res["port"], 4777);

    // 2. --range overrides derived worktree namespace strictly
    let range_res = parse_json(
        &env.portctl(&wt)
            .args(["assign", "range-svc", "--range", "4820-4825", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let range_port = range_res["port"].as_u64().unwrap() as u16;
    assert!((4820..=4825).contains(&range_port));

    // 3. --worktree-offset shifts linked worktree namespace cleanly
    let offset_res = parse_json(
        &env.portctl(&wt)
            .args([
                "assign",
                "offset-svc",
                "--worktree-offset",
                "1000",
                "--json",
            ])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let offset_port = offset_res["port"].as_u64().unwrap() as u16;
    assert!((5000..=5999).contains(&offset_port));

    // 4. config.json worktree_offset is respected when CLI/env absent
    fs::write(
        env.config_dir.join("config.json"),
        r#"{"worktree_offset": 2000, "worktree_range_size": 25}"#,
    )
    .unwrap();
    let cfg_res = parse_json(
        &env.portctl(&wt)
            .args(["assign", "cfg-svc", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let cfg_port = cfg_res["port"].as_u64().unwrap() as u16;
    assert!((6000..=6999).contains(&cfg_port));

    // 5. Invalid explicit overrides fail closed
    env.portctl(&wt)
        .args(["assign", "bad-range", "--range", "4900-4800", "--json"])
        .assert()
        .failure();
    env.portctl(&wt)
        .env("PORTCTL_SHARED", "maybe")
        .args(["get", "--json"])
        .assert()
        .failure();
    env.portctl(&wt)
        .env("PORTCTL_WORKTREE_OFFSET", "not-a-number")
        .args(["assign", "bad-offset", "--json"])
        .assert()
        .failure();
}

#[test]
fn test_concurrent_assignments_across_linked_worktrees_are_unique_and_safe() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    init_repo(&main_repo, "parallel-app");

    let mut worktrees = Vec::new();
    for i in 0..6 {
        let wt = env.root().join(format!("wt-{}", i));
        let branch = format!("feat-{}", i);
        run_git(
            &main_repo,
            &["worktree", "add", "-b", &branch, wt.to_str().unwrap()],
        );
        worktrees.push(wt);
    }

    let bin = assert_cmd::cargo::cargo_bin("portctl");
    let config_dir = env.config_dir.clone();
    let registry_dir = env.registry_dir.clone();
    let home = env.home.clone();
    let xdg = env.xdg.clone();

    let handles: Vec<_> = worktrees
        .iter()
        .map(|wt| {
            let bin = bin.clone();
            let wt = wt.clone();
            let config_dir = config_dir.clone();
            let registry_dir = registry_dir.clone();
            let home = home.clone();
            let xdg = xdg.clone();
            thread::spawn(move || {
                let out = StdCommand::new(bin)
                    .current_dir(&wt)
                    .env("HOME", &home)
                    .env("XDG_CONFIG_HOME", &xdg)
                    .env("PORTCTL_CONFIG_DIR", &config_dir)
                    .env("PORTCTL_REGISTRY_DIR", &registry_dir)
                    .args(["assign", "--json"])
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "stderr: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                parse_json(&out.stdout)
            })
        })
        .collect();

    let mut keys = std::collections::HashSet::new();
    let mut ports = std::collections::HashSet::new();
    for h in handles {
        let json = h.join().unwrap();
        keys.insert(json["name"].as_str().unwrap().to_string());
        ports.insert(json["port"].as_u64().unwrap() as u16);
    }
    assert_eq!(keys.len(), 6);
    assert_eq!(ports.len(), 6);
    assert_eq!(env.registry().try_get_all_merged().unwrap().len(), 6);
}

#[test]
fn test_conservative_cleanup_never_removes_live_exposed_active_or_unverifiable() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let wt_active = env.root().join("wt-active");
    let wt_stale = env.root().join("wt-stale");
    let wt_live = env.root().join("wt-live");
    let wt_exposed = env.root().join("wt-exposed");
    let wt_locked = env.root().join("wt-locked");
    let wt_replaced = env.root().join("wt-replaced");

    init_repo(&main_repo, "cleanup-app");
    for (path, branch) in [
        (&wt_active, "b-active"),
        (&wt_stale, "b-stale"),
        (&wt_live, "b-live"),
        (&wt_exposed, "b-exposed"),
        (&wt_locked, "b-locked"),
        (&wt_replaced, "b-replaced"),
    ] {
        run_git(
            &main_repo,
            &["worktree", "add", "-b", branch, path.to_str().unwrap()],
        );
    }

    // Primary entry must never be touched
    env.portctl(&main_repo)
        .args(["assign", "primary-keep"])
        .assert()
        .success();

    let reg = env.registry();
    let assign_key = |cwd: &Path| {
        let j = parse_json(
            &env.portctl(cwd)
                .args(["assign", "--json"])
                .assert()
                .success()
                .get_output()
                .stdout,
        );
        (
            j["name"].as_str().unwrap().to_string(),
            j["port"].as_u64().unwrap() as u16,
        )
    };

    let (key_active, _) = assign_key(&wt_active);
    let (key_stale, _) = assign_key(&wt_stale);
    let live_assign = parse_json(
        &env.portctl(&wt_live)
            .args(["assign", "--range", "25100-25120", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let (key_live, port_live) = (
        live_assign["name"].as_str().unwrap().to_string(),
        live_assign["port"].as_u64().unwrap() as u16,
    );
    let (key_exposed, _) = assign_key(&wt_exposed);
    let (key_locked, _) = assign_key(&wt_locked);
    let (key_replaced, _) = assign_key(&wt_replaced);

    // Mark exposed entry with a tunnel directly in registry
    reg.update_canonical_apps(|apps| {
        apps.apps.get_mut(&key_exposed).unwrap().tunnel = Some("wt.example.com".to_string());
        Ok(())
    })
    .unwrap();

    // Add an unverifiable entry pointing to a nonexistent common_dir (e.g. unmounted volume)
    let missing_common = env.root().join("missing-disk/.git");
    let missing_root = env.root().join("missing-disk/wt-gone");
    reg.update_canonical_apps(|apps| {
        apps.apps.insert(
            "ghost@wt-deadbeef".to_string(),
            CanonicalAppItem {
                port: 4911,
                tunnel: None,
                repo: None,
                description: None,
                worktree: Some(WorktreeMetadata {
                    id: "deadbeef".to_string(),
                    root: missing_root.to_string_lossy().to_string(),
                    common_dir: missing_common.to_string_lossy().to_string(),
                    base_name: "ghost".to_string(),
                    is_linked: true,
                    namespace_start: Some(4910),
                    namespace_end: Some(4919),
                }),
            },
        );
        Ok(())
    })
    .unwrap();

    // Bind a live listener on wt_live's port, then remove wt_live dir
    let live_listener = TcpListener::bind(("127.0.0.1", port_live)).unwrap();
    fs::remove_dir_all(&wt_live).unwrap();

    // Remove wt_stale properly
    run_git(
        &main_repo,
        &["worktree", "remove", wt_stale.to_str().unwrap()],
    );

    // Remove wt_exposed dir (still has tunnel metadata)
    fs::remove_dir_all(&wt_exposed).unwrap();

    // Lock wt_locked then remove its directory (simulates removable drive)
    run_git(
        &main_repo,
        &["worktree", "lock", wt_locked.to_str().unwrap()],
    );
    fs::remove_dir_all(&wt_locked).unwrap();

    // Remove wt_replaced and recreate as a plain non-Git directory
    run_git(
        &main_repo,
        &["worktree", "remove", wt_replaced.to_str().unwrap()],
    );
    fs::create_dir_all(&wt_replaced).unwrap();

    // Run cleanup with --apply
    let report = env.run_cleanup_apply(&main_repo);
    assert!(report.applied);

    let find = |name: &str| report.entries.iter().find(|e| e.name == name).unwrap();
    assert_eq!(find(&key_active).status, CleanupStatus::Active);
    assert_eq!(find(&key_active).action, CleanupAction::Keep);
    assert_eq!(find(&key_stale).status, CleanupStatus::Stale);
    assert_eq!(find(&key_stale).action, CleanupAction::Removed);
    assert_eq!(find(&key_live).status, CleanupStatus::Live);
    assert_eq!(find(&key_live).action, CleanupAction::Keep);
    assert_eq!(find(&key_exposed).status, CleanupStatus::Exposed);
    assert_eq!(find(&key_exposed).action, CleanupAction::Keep);
    assert_eq!(find(&key_locked).status, CleanupStatus::Unverifiable);
    assert_eq!(find(&key_locked).action, CleanupAction::Keep);
    assert_eq!(find(&key_replaced).status, CleanupStatus::Unverifiable);
    assert_eq!(find(&key_replaced).action, CleanupAction::Keep);
    assert_eq!(
        find("ghost@wt-deadbeef").status,
        CleanupStatus::Unverifiable
    );
    assert_eq!(find("ghost@wt-deadbeef").action, CleanupAction::Keep);

    // Registry contains every kept entry and dropped only key_stale
    assert!(reg.find_by_name("primary-keep").is_some());
    assert!(reg.find_by_name(&key_active).is_some());
    assert!(reg.find_by_name(&key_stale).is_none());
    assert!(reg.find_by_name(&key_live).is_some());
    assert!(reg.find_by_name(&key_exposed).is_some());
    assert!(reg.find_by_name(&key_locked).is_some());
    assert!(reg.find_by_name(&key_replaced).is_some());
    assert!(reg.find_by_name("ghost@wt-deadbeef").is_some());

    // Live listener was never stopped
    let stream = std::net::TcpStream::connect(("127.0.0.1", port_live));
    assert!(stream.is_ok(), "cleanup must never stop a live process");
    drop(live_listener);
}

#[test]
fn test_run_shared_and_wait_resolve_linked_worktree() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let wt = env.root().join("wt-run-wait");

    init_repo(&main_repo, "rw-app");
    run_git(
        &main_repo,
        &["worktree", "add", "-b", "feat-rw", wt.to_str().unwrap()],
    );

    // Primary allocates rw-app
    let main_json = parse_json(
        &env.portctl(&main_repo)
            .args(["assign", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let main_port = main_json["port"].as_u64().unwrap() as u16;

    // run --shared inside linked worktree uses primary's port
    let shared_run_port = String::from_utf8(
        env.portctl(&wt)
            .args(["run", "--shared", "--", "sh", "-c", "printf %s \"$PORT\""])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert_eq!(shared_run_port, main_port.to_string());

    // run --range inside linked worktree allocates strictly inside the explicit range
    let range_run_port: u16 = String::from_utf8(
        env.portctl(&wt)
            .args([
                "run",
                "--range",
                "25200-25210",
                "--",
                "sh",
                "-c",
                "printf %s \"$PORT\"",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap()
    .parse()
    .unwrap();
    assert!((25200..=25210).contains(&range_run_port));

    // wait (no target) inside linked worktree targets the worktree's scoped port
    let listener = TcpListener::bind(("127.0.0.1", range_run_port)).unwrap();
    let wait_json = parse_json(
        &env.portctl(&wt)
            .args(["wait", "--timeout", "2", "--interval", "50", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(wait_json["status"], "ready");
    assert_eq!(wait_json["port"].as_u64().unwrap() as u16, range_run_port);
    drop(listener);
}

#[test]
fn test_cleanup_fails_closed_on_corrupt_registry() {
    let env = TestEnv::new();
    let canonical_path = env.registry_dir.join("canonical-apps.json");
    let corrupt_json = "{ not valid json";
    fs::write(&canonical_path, corrupt_json).unwrap();

    env.portctl(env.root())
        .args(["worktree", "cleanup", "--apply", "--json"])
        .assert()
        .failure();

    assert_eq!(fs::read_to_string(&canonical_path).unwrap(), corrupt_json);

    // Ensure registry struct also deserializes cleanly for legacy empty file
    let clean_env = TestEnv::new();
    clean_env
        .registry()
        .save_canonical_apps(&CanonicalAppsFile::default())
        .unwrap();
    let report = cleanup_worktrees(&clean_env.registry(), false).unwrap();
    assert!(!report.applied);
    assert!(report.entries.is_empty());
}

fn compute_expected_worktree_id(common_dir: &Path, root: &Path) -> String {
    use sha2::{Digest, Sha256};

    let common_s = common_dir.to_string_lossy();
    let root_s = root.to_string_lossy();
    let mut hasher = Sha256::new();
    hasher.update((common_s.len() as u64).to_be_bytes());
    hasher.update(common_s.as_bytes());
    hasher.update((root_s.len() as u64).to_be_bytes());
    hasher.update(root_s.as_bytes());
    let digest = hasher.finalize();
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

#[test]
fn test_cleanup_rejects_inconsistent_identity_and_stale_name_metadata_while_allowing_valid_rename()
{
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let wt_renamed = env.root().join("wt-renamed");
    let wt_promoted = env.root().join("wt-promoted");
    let wt_tampered = env.root().join("wt-tampered");

    init_repo(&main_repo, "identity-app");
    for (wt, branch) in [
        (&wt_renamed, "b-renamed"),
        (&wt_promoted, "b-promoted"),
        (&wt_tampered, "b-tampered"),
    ] {
        run_git(
            &main_repo,
            &["worktree", "add", "-b", branch, wt.to_str().unwrap()],
        );
    }

    // 1. Valid rename inside linked worktree updates worktree.base_name and remains eligible for cleanup
    let renamed_assign = parse_json(
        &env.portctl(&wt_renamed)
            .args(["assign", "api", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let old_key = renamed_assign["name"].as_str().unwrap().to_string();
    let wt_renamed_id = renamed_assign["worktree"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let rename_out = parse_json(
        &env.portctl(&wt_renamed)
            .args(["rename", "api", "backend", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let renamed_key = rename_out["new_name"].as_str().unwrap().to_string();
    assert_eq!(rename_out["old_name"], old_key);
    assert_eq!(renamed_key, format!("backend@wt-{}", wt_renamed_id));
    assert_eq!(rename_out["worktree"]["base_name"], "backend");

    // 2. Renaming a linked-worktree key to an unrelated plain name clears worktree metadata
    let promoted_assign = parse_json(
        &env.portctl(&wt_promoted)
            .args(["assign", "svc", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let promoted_old_key = promoted_assign["name"].as_str().unwrap().to_string();
    let promote_out = parse_json(
        &env.portctl(&main_repo)
            .args(["rename", &promoted_old_key, "promoted-plain", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(promote_out["new_name"], "promoted-plain");
    assert!(promote_out.get("worktree").is_none());

    // 3. Assign wt_tampered to capture authentic canonical root/common_dir/id
    let tampered_assign = parse_json(
        &env.portctl(&wt_tampered)
            .args(["assign", "orig", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let tampered_key = tampered_assign["name"].as_str().unwrap().to_string();
    let tampered_meta: WorktreeMetadata =
        serde_json::from_value(tampered_assign["worktree"].clone()).unwrap();

    // Remove all three worktrees cleanly so only identity checks distinguish them
    for wt in [&wt_renamed, &wt_promoted, &wt_tampered] {
        run_git(&main_repo, &["worktree", "remove", wt.to_str().unwrap()]);
    }

    // Inject inconsistent/forged/stale-name entries referencing removed wt_tampered
    let reg = env.registry();
    reg.update_canonical_apps(|apps| {
        apps.apps.remove(&tampered_key);

        // (a) Forged ID (does not match recomputed root/common digest) even though key suffix matches forged ID
        let mut forged_id_meta = tampered_meta.clone();
        forged_id_meta.id = "01234567".to_string();
        forged_id_meta.base_name = "forged".to_string();
        apps.apps.insert(
            "forged@wt-01234567".to_string(),
            CanonicalAppItem {
                port: 4921,
                tunnel: None,
                repo: None,
                description: None,
                worktree: Some(forged_id_meta),
            },
        );

        // (b) Key suffix mismatch (authentic digest ID in metadata, different @wt suffix in key)
        let mut suffix_mismatch_meta = tampered_meta.clone();
        suffix_mismatch_meta.base_name = "mismatch".to_string();
        apps.apps.insert(
            "mismatch@wt-abcdef01".to_string(),
            CanonicalAppItem {
                port: 4922,
                tunnel: None,
                repo: None,
                description: None,
                worktree: Some(suffix_mismatch_meta),
            },
        );

        // (c) Unscoped plain key carrying stale worktree metadata
        apps.apps.insert(
            "unrelated-plain".to_string(),
            CanonicalAppItem {
                port: 4923,
                tunnel: None,
                repo: None,
                description: None,
                worktree: Some(tampered_meta.clone()),
            },
        );

        // (d) Matching @wt-<id> suffix and digest, but stale base_name metadata ("orig" != "different")
        apps.apps.insert(
            format!("different@wt-{}", tampered_meta.id),
            CanonicalAppItem {
                port: 4924,
                tunnel: None,
                repo: None,
                description: None,
                worktree: Some(tampered_meta.clone()),
            },
        );

        Ok(())
    })
    .unwrap();

    let stale_name_key = format!("different@wt-{}", tampered_meta.id);
    let report = env.run_cleanup_apply(&main_repo);
    assert!(report.applied);

    let find = |name: &str| report.entries.iter().find(|e| e.name == name).unwrap();
    assert_eq!(find(&renamed_key).status, CleanupStatus::Stale);
    assert_eq!(find(&renamed_key).action, CleanupAction::Removed);

    for keep_key in [
        "forged@wt-01234567",
        "mismatch@wt-abcdef01",
        "unrelated-plain",
        stale_name_key.as_str(),
    ] {
        assert_eq!(find(keep_key).status, CleanupStatus::Unverifiable);
        assert_eq!(find(keep_key).action, CleanupAction::Keep);
        assert!(
            reg.find_by_name(keep_key).is_some(),
            "{} must not be deleted",
            keep_key
        );
    }

    assert!(reg.find_by_name(&renamed_key).is_none());
    assert!(reg.find_by_name("promoted-plain").is_some());
}

#[test]
fn test_cleanup_rejects_non_common_dir_and_foreign_or_mismatched_git_env() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let foreign_repo = env.root().join("foreign-repo");
    let wt_stale = env.root().join("wt-stale");
    let wt_other = env.root().join("wt-other");
    let plain_dir = env.root().join("plain-dir");

    init_repo(&main_repo, "env-app");
    init_repo(&foreign_repo, "foreign-app");
    fs::create_dir_all(main_repo.join("src")).unwrap();
    fs::create_dir_all(&plain_dir).unwrap();

    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "b-stale",
            wt_stale.to_str().unwrap(),
        ],
    );
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "b-other",
            wt_other.to_str().unwrap(),
        ],
    );

    let stale_assign = parse_json(
        &env.portctl(&wt_stale)
            .args(["assign", "stale-svc", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let stale_key = stale_assign["name"].as_str().unwrap().to_string();
    run_git(
        &main_repo,
        &["worktree", "remove", wt_stale.to_str().unwrap()],
    );

    // Build synthetic entries with valid recomputed IDs pointing at non-common dirs
    let canon_main = fs::canonicalize(&main_repo).unwrap();
    let canon_subdir = fs::canonicalize(main_repo.join("src")).unwrap();
    let canon_plain = fs::canonicalize(&plain_dir).unwrap();
    let canon_wt_other_gitdir =
        fs::canonicalize(main_repo.join(".git").join("worktrees").join("wt-other")).unwrap();
    let fake_missing_root = fs::canonicalize(env.root()).unwrap().join("missing-wt");

    let reg = env.registry();
    let mut bad_common_keys = Vec::new();
    for (idx, (label, bad_common)) in [
        ("worktree-root", canon_main.as_path()),
        ("repo-subdir", canon_subdir.as_path()),
        ("plain-dir", canon_plain.as_path()),
        ("linked-gitdir", canon_wt_other_gitdir.as_path()),
    ]
    .into_iter()
    .enumerate()
    {
        let missing = fake_missing_root.join(label);
        let id = compute_expected_worktree_id(bad_common, &missing);
        let key = format!("bad-{}@wt-{}", label, id);
        bad_common_keys.push(key.clone());
        reg.update_canonical_apps(|apps| {
            apps.apps.insert(
                key,
                CanonicalAppItem {
                    port: 4930 + idx as u16,
                    tunnel: None,
                    repo: None,
                    description: None,
                    worktree: Some(WorktreeMetadata {
                        id,
                        root: missing.to_string_lossy().to_string(),
                        common_dir: bad_common.to_string_lossy().to_string(),
                        base_name: format!("bad-{}", label),
                        is_linked: true,
                        namespace_start: Some(4930),
                        namespace_end: Some(4939),
                    }),
                },
            );
            Ok(())
        })
        .unwrap();
    }

    // 1. Foreign GIT_DIR prevents deleting even genuinely stale entries
    let foreign_git_dir = foreign_repo.join(".git");
    let foreign_dir_report = parse_json(
        &env.portctl(&main_repo)
            .env("GIT_DIR", &foreign_git_dir)
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(foreign_dir_report["summary"]["removed"], 0);
    assert!(reg.find_by_name(&stale_key).is_some());

    // 2. Foreign GIT_COMMON_DIR prevents deletion
    let foreign_common_report = parse_json(
        &env.portctl(&main_repo)
            .env("GIT_COMMON_DIR", &foreign_git_dir)
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(foreign_common_report["summary"]["removed"], 0);
    assert!(reg.find_by_name(&stale_key).is_some());

    // 3. Mismatched GIT_DIR (linked worktree's private gitdir) prevents deletion
    let mismatched_git_dir_report = parse_json(
        &env.portctl(&main_repo)
            .env("GIT_DIR", &canon_wt_other_gitdir)
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(mismatched_git_dir_report["summary"]["removed"], 0);
    assert!(reg.find_by_name(&stale_key).is_some());

    // 4. Foreign GIT_WORK_TREE (with or without GIT_DIR) prevents deletion
    let foreign_wt_report = parse_json(
        &env.portctl(&main_repo)
            .env("GIT_DIR", main_repo.join(".git"))
            .env("GIT_WORK_TREE", &foreign_repo)
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(foreign_wt_report["summary"]["removed"], 0);
    assert!(reg.find_by_name(&stale_key).is_some());

    let orphan_wt_env_report = parse_json(
        &env.portctl(&main_repo)
            .env("GIT_WORK_TREE", &main_repo)
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(orphan_wt_env_report["summary"]["removed"], 0);
    assert!(reg.find_by_name(&stale_key).is_some());

    // 5. With clean Git env, ONLY the authentic stale entry is removed; all bad common_dir entries stay kept
    let clean_report = parse_json(
        &env.portctl(&main_repo)
            .env_remove("GIT_DIR")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_WORK_TREE")
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(clean_report["summary"]["removed"], 1);
    assert!(reg.find_by_name(&stale_key).is_none());
    for bad_key in &bad_common_keys {
        assert!(
            reg.find_by_name(bad_key).is_some(),
            "non-common-dir entry {} must never be deleted",
            bad_key
        );
    }
}

#[cfg(unix)]
#[test]
fn test_cleanup_rejects_empty_and_invalid_porcelain_output() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let wt_stale = env.root().join("wt-porcelain");

    init_repo(&main_repo, "porcelain-app");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "b-porc",
            wt_stale.to_str().unwrap(),
        ],
    );

    let assigned = parse_json(
        &env.portctl(&wt_stale)
            .args(["assign", "svc", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let stale_key = assigned["name"].as_str().unwrap().to_string();
    run_git(
        &main_repo,
        &["worktree", "remove", wt_stale.to_str().unwrap()],
    );

    let real_git = String::from_utf8(StdCommand::new("which").arg("git").output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_string();

    let fake_bin = env.root().join("fake-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let fake_git = fake_bin.join("git");
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let custom_path = format!("{}:{}", fake_bin.display(), orig_path);

    // Case 1: `git worktree list --porcelain -z` returns empty stdout with exit 0
    fs::write(
        &fake_git,
        format!(
            "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"worktree\" ]; then\n    exit 0\n  fi\ndone\nexec \"{}\" \"$@\"\n",
            real_git
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();

    let empty_report = parse_json(
        &env.portctl(&main_repo)
            .env("PATH", &custom_path)
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(empty_report["summary"]["removed"], 0);
    assert_eq!(empty_report["summary"]["unverifiable"], 1);
    assert!(env.registry().find_by_name(&stale_key).is_some());

    // Case 2: `git worktree list --porcelain -z` returns malformed non-NUL porcelain
    fs::write(
        &fake_git,
        format!(
            "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"worktree\" ]; then\n    printf 'worktree /repo\\nHEAD 1111111\\n\\n'\n    exit 0\n  fi\ndone\nexec \"{}\" \"$@\"\n",
            real_git
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();

    let invalid_report = parse_json(
        &env.portctl(&main_repo)
            .env("PATH", &custom_path)
            .args(["worktree", "cleanup", "--apply", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(invalid_report["summary"]["removed"], 0);
    assert_eq!(invalid_report["summary"]["unverifiable"], 1);
    assert!(env.registry().find_by_name(&stale_key).is_some());
}

#[cfg(unix)]
#[test]
fn test_cleanup_handles_unusual_paths_and_respects_locked_worktrees() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    let wt_locked_weird = env.root().join("wt \"locked\" 'quoted'\nline2 café");
    let wt_stale_weird = env.root().join("wt \"stale\" 'quoted'\nline2 café");

    init_repo(&main_repo, "weird-path-app");
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "b-weird-locked",
            wt_locked_weird.to_str().unwrap(),
        ],
    );
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "b-weird-stale",
            wt_stale_weird.to_str().unwrap(),
        ],
    );

    let locked_json = parse_json(
        &env.portctl(&wt_locked_weird)
            .args(["assign", "weird-locked", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let locked_key = locked_json["name"].as_str().unwrap().to_string();
    assert!(locked_key.starts_with("weird-locked@wt-"));

    let stale_json = parse_json(
        &env.portctl(&wt_stale_weird)
            .args(["assign", "weird-stale", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    let stale_key = stale_json["name"].as_str().unwrap().to_string();
    assert!(stale_key.starts_with("weird-stale@wt-"));

    // Lock with a multiline reason and delete directory (simulates unmounted volume)
    run_git(
        &main_repo,
        &[
            "worktree",
            "lock",
            "--reason",
            "offline\nremovable\ndrive",
            wt_locked_weird.to_str().unwrap(),
        ],
    );
    fs::remove_dir_all(&wt_locked_weird).unwrap();

    // Remove the other unusual-path worktree cleanly
    run_git(
        &main_repo,
        &["worktree", "remove", wt_stale_weird.to_str().unwrap()],
    );

    let report = env.run_cleanup_apply(&main_repo);
    let find = |name: &str| report.entries.iter().find(|e| e.name == name).unwrap();
    assert_eq!(find(&locked_key).status, CleanupStatus::Unverifiable);
    assert_eq!(find(&locked_key).action, CleanupAction::Keep);
    assert_eq!(find(&stale_key).status, CleanupStatus::Stale);
    assert_eq!(find(&stale_key).action, CleanupAction::Removed);

    assert!(env.registry().find_by_name(&locked_key).is_some());
    assert!(env.registry().find_by_name(&stale_key).is_none());
}

#[test]
fn test_config_read_errors_fail_closed_except_not_found() {
    let env = TestEnv::new();
    let main_repo = env.root().join("repo");
    init_repo(&main_repo, "cfg-err-app");

    // 1. Missing config.json (NotFound) succeeds using defaults
    let config_path = env.config_dir.join("config.json");
    assert!(!config_path.exists());
    env.portctl(&main_repo)
        .args(["worktree", "info", "--json"])
        .assert()
        .success();

    // 2. Directory at config.json fails closed
    fs::create_dir(&config_path).unwrap();
    env.portctl(&main_repo)
        .args(["worktree", "info", "--json"])
        .assert()
        .failure();
    fs::remove_dir(&config_path).unwrap();

    // 3. Invalid UTF-8 bytes in config.json fails closed
    fs::write(&config_path, [0xff, 0xfe, 0xfd]).unwrap();
    env.portctl(&main_repo)
        .args(["worktree", "info", "--json"])
        .assert()
        .failure();
    fs::remove_file(&config_path).unwrap();

    // 4. Non-object JSON in config.json fails closed
    fs::write(&config_path, "[]").unwrap();
    env.portctl(&main_repo)
        .args(["worktree", "info", "--json"])
        .assert()
        .failure();
    fs::remove_file(&config_path).unwrap();

    // 5. Broken symlink and unreadable file fail closed (Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        symlink(env.root().join("does-not-exist.json"), &config_path).unwrap();
        env.portctl(&main_repo)
            .args(["worktree", "info", "--json"])
            .assert()
            .failure();
        fs::remove_file(&config_path).unwrap();

        // Skip permission-denied check if running as root (uid 0 bypasses 0000 mode)
        let is_root = unsafe { libc::geteuid() == 0 };
        if !is_root {
            fs::write(&config_path, r#"{"worktree_offset": 200}"#).unwrap();
            fs::set_permissions(&config_path, fs::Permissions::from_mode(0o000)).unwrap();
            env.portctl(&main_repo)
                .args(["worktree", "info", "--json"])
                .assert()
                .failure();
            fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::remove_file(&config_path).unwrap();
        }
    }
}
