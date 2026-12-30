use portctl::allocator::PortAllocator;
use portctl::detector::{detect_project_name, find_project_root};
use portctl::probe::probe_port;
use portctl::registry::{
    CanonicalAppItem, CanonicalAppsFile, FixedServiceItem, FixedServicesFile, LegacyPortsFile,
    MachineAllocationItem, PortRegistry,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::process::Command;
use std::sync::{Arc, Barrier};
use tempfile::tempdir;

#[test]
fn test_find_project_root_and_detect_name() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let pkg_json = root.join("package.json");
    fs::write(&pkg_json, r#"{"name": "@my-scope/awesome-service"}"#).unwrap();

    let sub_dir = root.join("src/deep/nested");
    fs::create_dir_all(&sub_dir).unwrap();

    assert_eq!(find_project_root(&sub_dir), root);
    assert_eq!(detect_project_name(&sub_dir), "awesome-service");
}

#[test]
fn test_probe_port_unbound() {
    // Unbound high port
    let probe = probe_port(59123);
    assert!(!probe.is_listening);
    assert!(probe.pid.is_none());
}

#[test]
fn test_registry_canonical_roundtrip() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    let mut apps = CanonicalAppsFile::default();
    apps.apps.insert(
        "test-app".to_string(),
        CanonicalAppItem {
            port: 4100,
            tunnel: Some("test.example.com".to_string()),
            repo: Some("https://github.com/example/test".to_string()),
            description: Some("Test App".to_string()),
            worktree: None,
        },
    );

    registry.save_canonical_apps(&apps).unwrap();

    let loaded = registry.load_canonical_apps();
    assert!(loaded.apps.contains_key("test-app"));
    assert_eq!(loaded.apps.get("test-app").unwrap().port, 4100);

    let found = registry.find_by_name("test-app").unwrap();
    assert_eq!(found.port, 4100);
    assert_eq!(found.tunnel.as_deref(), Some("test.example.com"));

    let by_port = registry.find_by_port(4100).unwrap();
    assert_eq!(by_port.name, "test-app");
}

#[test]
fn test_allocator_conflict_and_reuse() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    let allocator = PortAllocator::new(&registry);

    // Allocate first
    let res1 = allocator
        .allocate("app-one", Some(4200), Some("global"), None, None, None)
        .unwrap();
    assert_eq!(res1.port, 4200);
    assert!(res1.is_new);

    // Re-allocate same app returns existing
    let res2 = allocator
        .allocate("app-one", None, None, None, None, None)
        .unwrap();
    assert_eq!(res2.port, 4200);
    assert!(!res2.is_new);

    // Conflict test: allocate different app with same port
    let err = allocator
        .allocate("app-two", Some(4200), Some("global"), None, None, None)
        .unwrap_err();
    assert!(err.contains("already claimed by service 'app-one'"));
}

#[test]
fn test_registry_file_locking_concurrency() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = Arc::new(PortRegistry::with_dirs(registry_dir, config_dir.clone()));
    let barrier = Arc::new(Barrier::new(2));

    let reg1 = Arc::clone(&registry);
    let b1 = Arc::clone(&barrier);
    let handle1 = std::thread::spawn(move || {
        b1.wait();
        for i in 0..10 {
            reg1.update_canonical_apps(|apps| {
                apps.apps.insert(
                    format!("thread1-app-{}", i),
                    CanonicalAppItem {
                        port: 4300 + i,
                        tunnel: None,
                        repo: None,
                        description: None,
                        worktree: None,
                    },
                );
                Ok(())
            })
            .unwrap();
        }
    });

    let reg2 = Arc::clone(&registry);
    let b2 = Arc::clone(&barrier);
    let handle2 = std::thread::spawn(move || {
        b2.wait();
        for i in 0..10 {
            reg2.update_canonical_apps(|apps| {
                apps.apps.insert(
                    format!("thread2-app-{}", i),
                    CanonicalAppItem {
                        port: 4400 + i,
                        tunnel: None,
                        repo: None,
                        description: None,
                        worktree: None,
                    },
                );
                Ok(())
            })
            .unwrap();
        }
    });

    handle1.join().unwrap();
    handle2.join().unwrap();

    let final_apps = registry.try_load_canonical_apps().unwrap();
    assert_eq!(final_apps.apps.len(), 20);
    for i in 0..10 {
        assert_eq!(
            final_apps
                .apps
                .get(&format!("thread1-app-{}", i))
                .map(|a| a.port),
            Some(4300 + i)
        );
        assert_eq!(
            final_apps
                .apps
                .get(&format!("thread2-app-{}", i))
                .map(|a| a.port),
            Some(4400 + i)
        );
    }

    let synced: LegacyPortsFile =
        serde_json::from_str(&fs::read_to_string(config_dir.join("ports.json")).unwrap()).unwrap();
    assert_eq!(synced.ports.len(), 20);
}

#[test]
fn test_doctor_diagnostics_clean() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    let doctor = portctl::doctor::DoctorEngine::new(&registry);
    let report = doctor.diagnose(false);

    assert_eq!(report.error_count, 0);
    assert!(report.is_healthy);
}

#[test]
fn test_killer_idle_port() {
    use portctl::killer::{
        kill_target_with_control, ProcessControl, ProcessIdentity, SignalOutcome, TerminationSignal,
    };
    use portctl::probe::SocketProbe;
    use std::cell::Cell;
    use std::time::Duration;

    struct IdleProcessControl {
        probed_port: Cell<Option<u16>>,
        signal_count: Cell<usize>,
    }

    impl ProcessControl for IdleProcessControl {
        fn probe_port(&self, port: u16) -> SocketProbe {
            self.probed_port.set(Some(port));
            SocketProbe::from_listeners(false, Vec::new())
        }

        fn inspect_process(&self, _pid: i32) -> Option<ProcessIdentity> {
            panic!("inspect_process must not be called for an idle port")
        }

        fn is_process_accessible(&self, _pid: i32) -> SignalOutcome {
            panic!("is_process_accessible must not be called for an idle port")
        }

        fn send_signal(&self, _pid: i32, _signal: TerminationSignal) -> SignalOutcome {
            self.signal_count.set(self.signal_count.get() + 1);
            panic!("send_signal must not be called for an idle port")
        }

        fn sleep(&self, _duration: Duration) {}
    }

    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    let control = IdleProcessControl {
        probed_port: Cell::new(None),
        signal_count: Cell::new(0),
    };
    let res = kill_target_with_control(&registry, "59124", false, &control).unwrap();
    assert_eq!(control.probed_port.get(), Some(59124));
    assert_eq!(control.signal_count.get(), 0);
    assert_eq!(res.port, 59124);
    assert!(res.pid.is_none());
    assert!(res.socket_released);
    assert_eq!(res.signal_sent, "NONE");
    assert!(res.message.contains("already idle"));
}

#[test]
fn test_tunnel_provider_trait_and_unexpose_unregistered() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    let tunnel = portctl::tunnel::TunnelManager::new(&registry);

    use portctl::tunnel::TunnelProvider;
    assert_eq!(tunnel.id(), "cloudflare");

    let err = tunnel.unexpose("nonexistent-app", None).unwrap_err();
    assert!(err.contains("not registered"));
}

#[test]
fn test_wait_for_port_tcp_and_timeout() {
    use portctl::probe::wait_for_port;
    use std::net::TcpListener;

    // 1. Immediate ready on active listener
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let res = wait_for_port(port, "tcp", "/", 2, 50).expect("Should connect to listening port");
    assert!(res.ready);
    assert_eq!(res.port, port);
    assert_eq!(res.mode, "tcp");

    drop(listener);

    // 2. Timeout on unbound port
    let timeout_res = wait_for_port(59876, "tcp", "/", 1, 50);
    assert!(timeout_res.is_err());
}

#[test]
fn test_rename_and_delete_app() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    let mut apps = CanonicalAppsFile::default();
    apps.apps.insert(
        "word-frequency-app".to_string(),
        CanonicalAppItem {
            port: 4001,
            tunnel: Some("words.example.com".to_string()),
            repo: Some("https://github.com/example/words".to_string()),
            description: Some("Word app".to_string()),
            worktree: None,
        },
    );
    registry.save_canonical_apps(&apps).unwrap();

    // 1. Rename word-frequency-app -> wordradar
    let renamed = registry
        .rename_app("word-frequency-app", "wordradar")
        .unwrap();
    assert_eq!(renamed.name, "wordradar");
    assert_eq!(renamed.port, 4001);
    assert_eq!(renamed.tunnel.as_deref(), Some("words.example.com"));

    // Check old is gone, new is present
    assert!(registry.find_by_name("word-frequency-app").is_none());
    assert!(registry.find_by_name("wordradar").is_some());

    // 2. Rename collision with existing name should fail
    let collision_err = registry.rename_app("wordradar", "wordradar").unwrap_err();
    assert!(collision_err.contains("identical"));

    // 3. Delete app while tunnel is still associated must fail closed
    let tunnel_err = registry.delete_app("wordradar").unwrap_err();
    assert!(
        tunnel_err.contains("words.example.com") && tunnel_err.contains("unexpose"),
        "expected tunnel delete rejection error, got: {}",
        tunnel_err
    );
    assert!(registry.find_by_name("wordradar").is_some());

    // 4. Clear tunnel (unexpose) and then delete succeeds
    registry
        .update_canonical_apps(|canonical| {
            canonical.apps.get_mut("wordradar").unwrap().tunnel = None;
            Ok(())
        })
        .unwrap();

    let deleted = registry.delete_app("wordradar").unwrap().unwrap();
    assert_eq!(deleted.name, "wordradar");
    assert_eq!(deleted.port, 4001);

    assert!(registry.find_by_name("wordradar").is_none());
}

#[test]
fn test_allocator_concurrent_threads_distinct_names_unique_and_retained() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = Arc::new(PortRegistry::with_dirs(registry_dir, config_dir.clone()));
    let worker_count = 16usize;
    let barrier = Arc::new(Barrier::new(worker_count));

    let mut handles = Vec::with_capacity(worker_count);
    for i in 0..worker_count {
        let reg = Arc::clone(&registry);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let allocator = PortAllocator::new(&reg);
            let name = format!("concurrent-app-{:02}", i);
            b.wait();
            let res = allocator
                .allocate(
                    &name,
                    None,
                    Some("global"),
                    None,
                    Some("concurrent test"),
                    Some("Local Only"),
                )
                .unwrap();
            (name, res)
        }));
    }

    let mut assigned: HashMap<String, u16> = HashMap::new();
    let mut ports: HashSet<u16> = HashSet::new();
    for handle in handles {
        let (name, res) = handle.join().unwrap();
        assert!(res.is_new, "expected new allocation for {}", name);
        assert!(
            ports.insert(res.port),
            "duplicate port {} assigned to {}",
            res.port,
            name
        );
        assigned.insert(name, res.port);
    }

    assert_eq!(assigned.len(), worker_count);
    assert_eq!(ports.len(), worker_count);

    let persisted = registry.try_load_canonical_apps().unwrap();
    assert_eq!(persisted.apps.len(), worker_count);
    for (name, port) in &assigned {
        assert_eq!(persisted.apps.get(name).map(|a| a.port), Some(*port));
    }

    let synced: LegacyPortsFile =
        serde_json::from_str(&fs::read_to_string(config_dir.join("ports.json")).unwrap()).unwrap();
    assert_eq!(synced.ports.len(), worker_count);
    let synced_map: HashMap<String, u16> =
        synced.ports.into_iter().map(|p| (p.name, p.port)).collect();
    assert_eq!(synced_map, assigned);
}

#[test]
fn test_allocator_concurrent_threads_same_name_single_allocation() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = Arc::new(PortRegistry::with_dirs(registry_dir, config_dir.clone()));
    let worker_count = 12usize;
    let barrier = Arc::new(Barrier::new(worker_count));

    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let reg = Arc::clone(&registry);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let allocator = PortAllocator::new(&reg);
            b.wait();
            allocator
                .allocate(
                    "shared-service",
                    None,
                    Some("global"),
                    None,
                    Some("same name concurrency"),
                    Some("Local Only"),
                )
                .unwrap()
        }));
    }

    let mut returned_ports = HashSet::new();
    let mut new_count = 0usize;
    for handle in handles {
        let res = handle.join().unwrap();
        returned_ports.insert(res.port);
        if res.is_new {
            new_count += 1;
        }
    }

    assert_eq!(
        returned_ports.len(),
        1,
        "all threads must observe the same port"
    );
    assert_eq!(new_count, 1, "exactly one thread must report is_new=true");
    let expected_port = *returned_ports.iter().next().unwrap();

    let persisted = registry.try_load_canonical_apps().unwrap();
    assert_eq!(persisted.apps.len(), 1);
    assert_eq!(
        persisted.apps.get("shared-service").map(|a| a.port),
        Some(expected_port)
    );

    let synced: LegacyPortsFile =
        serde_json::from_str(&fs::read_to_string(config_dir.join("ports.json")).unwrap()).unwrap();
    assert_eq!(synced.ports.len(), 1);
    assert_eq!(synced.ports[0].name, "shared-service");
    assert_eq!(synced.ports[0].port, expected_port);
}

#[test]
fn test_allocator_parallel_cli_unique_and_retained() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");
    let fake_home = tmp.path().join("home");
    let fake_xdg = tmp.path().join("xdg");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&fake_xdg).unwrap();
    fs::create_dir_all(&work_dir).unwrap();

    let bin = env!("CARGO_BIN_EXE_portctl");
    let distinct_count = 20usize;

    // Part A: parallel CLI processes assigning distinct names
    let mut children = Vec::with_capacity(distinct_count);
    for i in 0..distinct_count {
        let app = format!("cli-parallel-{:02}", i);
        let child = Command::new(bin)
            .current_dir(&work_dir)
            .env("PORTCTL_CONFIG_DIR", &config_dir)
            .env("PORTCTL_REGISTRY_DIR", &registry_dir)
            .env("HOME", &fake_home)
            .env("XDG_CONFIG_HOME", &fake_xdg)
            .args(["assign", &app])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        children.push((app, child));
    }

    for (app, child) in children {
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "CLI assign failed for {}: stdout={}, stderr={}",
            app,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let registry = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());
    let persisted = registry.try_load_canonical_apps().unwrap();
    assert_eq!(persisted.apps.len(), distinct_count);

    let mut unique_ports = HashSet::new();
    for i in 0..distinct_count {
        let app = format!("cli-parallel-{:02}", i);
        let port = persisted
            .apps
            .get(&app)
            .unwrap_or_else(|| panic!("missing persisted app {}", app))
            .port;
        assert!(
            unique_ports.insert(port),
            "duplicate port {} for {}",
            port,
            app
        );
    }

    let synced: LegacyPortsFile =
        serde_json::from_str(&fs::read_to_string(config_dir.join("ports.json")).unwrap()).unwrap();
    assert_eq!(synced.ports.len(), distinct_count);

    // Part B: parallel CLI processes assigning the exact same name
    let same_name_count = 8usize;
    let mut same_children = Vec::with_capacity(same_name_count);
    for _ in 0..same_name_count {
        let child = Command::new(bin)
            .current_dir(&work_dir)
            .env("PORTCTL_CONFIG_DIR", &config_dir)
            .env("PORTCTL_REGISTRY_DIR", &registry_dir)
            .env("HOME", &fake_home)
            .env("XDG_CONFIG_HOME", &fake_xdg)
            .args(["assign", "cli-same-target"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        same_children.push(child);
    }

    let mut outputs = Vec::with_capacity(same_name_count);
    for child in same_children {
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "CLI same-name assign failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        outputs.push(String::from_utf8_lossy(&output.stdout).to_string());
    }

    let persisted_after = registry.try_load_canonical_apps().unwrap();
    assert_eq!(persisted_after.apps.len(), distinct_count + 1);
    let shared_port = persisted_after.apps.get("cli-same-target").unwrap().port;
    assert!(unique_ports.insert(shared_port));

    for out in &outputs {
        assert!(
            out.contains(&shared_port.to_string()),
            "expected CLI output to contain port {}, got: {}",
            shared_port,
            out
        );
    }

    // Part C: parallel CLI processes with distinct config roots sharing one registry
    let shared_registry_dir = tmp.path().join("shared-registry");
    let distinct_config_count = 20usize;
    let mut distinct_cfg_children = Vec::with_capacity(distinct_config_count);
    for i in 0..distinct_config_count {
        let app = format!("cli-distinct-cfg-{:02}", i);
        let worker_config_dir = tmp.path().join(format!("config-root-{:02}", i));
        let child = Command::new(bin)
            .current_dir(&work_dir)
            .env("PORTCTL_CONFIG_DIR", &worker_config_dir)
            .env("PORTCTL_REGISTRY_DIR", &shared_registry_dir)
            .env("HOME", &fake_home)
            .env("XDG_CONFIG_HOME", &fake_xdg)
            .args(["assign", &app])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        distinct_cfg_children.push((app, child));
    }

    for (app, child) in distinct_cfg_children {
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "CLI distinct-config assign failed for {}: stdout={}, stderr={}",
            app,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let shared_registry = PortRegistry::with_dirs(
        shared_registry_dir.clone(),
        tmp.path().join("config-observer"),
    );
    let shared_persisted = shared_registry.try_load_canonical_apps().unwrap();
    assert_eq!(shared_persisted.apps.len(), distinct_config_count);

    let mut shared_unique_ports = HashSet::new();
    for i in 0..distinct_config_count {
        let app = format!("cli-distinct-cfg-{:02}", i);
        let port = shared_persisted
            .apps
            .get(&app)
            .unwrap_or_else(|| panic!("missing persisted distinct-config app {}", app))
            .port;
        assert!(
            shared_unique_ports.insert(port),
            "duplicate port {} for {}",
            port,
            app
        );
    }
}

#[test]
fn test_allocator_explicit_fixed_port_mismatch_conflict() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = Arc::new(PortRegistry::with_dirs(registry_dir, config_dir));
    let allocator = PortAllocator::new(&registry);

    // Canonical app assigned to fixed port 4250
    let first = allocator
        .allocate(
            "fixed-app",
            Some(4250),
            Some("global"),
            None,
            None,
            Some("Local Only"),
        )
        .unwrap();
    assert_eq!(first.port, 4250);
    assert!(first.is_new);

    // Control case: requesting the exact same fixed port is idempotent
    let same = allocator
        .allocate(
            "fixed-app",
            Some(4250),
            Some("global"),
            None,
            None,
            Some("Local Only"),
        )
        .unwrap();
    assert_eq!(same.port, 4250);
    assert!(!same.is_new);

    // Mismatch on explicit fixed port must conflict and leave 4250 intact
    let err = allocator
        .allocate(
            "fixed-app",
            Some(4251),
            Some("global"),
            None,
            None,
            Some("Local Only"),
        )
        .unwrap_err();
    assert!(
        err.contains("4250") && err.contains("4251"),
        "unexpected conflict error: {}",
        err
    );
    assert_eq!(registry.find_by_name("fixed-app").unwrap().port, 4250);

    // Local fixed service mismatch must also conflict
    let local_first = allocator
        .allocate(
            "local-fixed",
            Some(4260),
            Some("local"),
            None,
            None,
            Some("Local Only"),
        )
        .unwrap();
    assert_eq!(local_first.port, 4260);
    let local_err = allocator
        .allocate(
            "local-fixed",
            Some(4261),
            Some("local"),
            None,
            None,
            Some("Local Only"),
        )
        .unwrap_err();
    assert!(local_err.contains("4260") && local_err.contains("4261"));
    assert_eq!(registry.find_by_name("local-fixed").unwrap().port, 4260);

    // Concurrent same-name allocation with different explicit fixed ports: one wins, one conflicts
    let barrier = Arc::new(Barrier::new(2));
    let reg1 = Arc::clone(&registry);
    let b1 = Arc::clone(&barrier);
    let h1 = std::thread::spawn(move || {
        let alloc = PortAllocator::new(&reg1);
        b1.wait();
        alloc.allocate(
            "race-fixed",
            Some(4270),
            Some("global"),
            None,
            None,
            Some("Local Only"),
        )
    });

    let reg2 = Arc::clone(&registry);
    let b2 = Arc::clone(&barrier);
    let h2 = std::thread::spawn(move || {
        let alloc = PortAllocator::new(&reg2);
        b2.wait();
        alloc.allocate(
            "race-fixed",
            Some(4271),
            Some("global"),
            None,
            None,
            Some("Local Only"),
        )
    });

    let r1 = h1.join().unwrap();
    let r2 = h2.join().unwrap();
    match (r1, r2) {
        (Ok(win), Err(_)) => {
            assert!(win.is_new);
            assert_eq!(win.port, 4270);
            assert_eq!(registry.find_by_name("race-fixed").unwrap().port, 4270);
        }
        (Err(_), Ok(win)) => {
            assert!(win.is_new);
            assert_eq!(win.port, 4271);
            assert_eq!(registry.find_by_name("race-fixed").unwrap().port, 4271);
        }
        other => panic!(
            "expected exactly one winner and one conflict, got {:?}",
            other
        ),
    }
}

#[test]
fn test_update_canonical_apps_closure_error_aborts_without_mutating() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    registry
        .update_canonical_apps(|apps| {
            apps.apps.insert(
                "keep-me".to_string(),
                CanonicalAppItem {
                    port: 4310,
                    tunnel: None,
                    repo: Some("Local Only".to_string()),
                    description: None,
                    worktree: None,
                },
            );
            Ok(())
        })
        .unwrap();

    let err = registry
        .update_canonical_apps(|apps| {
            apps.apps.insert(
                "should-not-persist".to_string(),
                CanonicalAppItem {
                    port: 4311,
                    tunnel: None,
                    repo: None,
                    description: None,
                    worktree: None,
                },
            );
            Err("intentional abort".to_string())
        })
        .unwrap_err();
    assert_eq!(err, "intentional abort");

    let loaded = registry.try_load_canonical_apps().unwrap();
    assert_eq!(loaded.apps.len(), 1);
    assert_eq!(loaded.apps.get("keep-me").map(|a| a.port), Some(4310));
    assert!(!loaded.apps.contains_key("should-not-persist"));
}

#[test]
fn test_reject_corrupt_and_unreadable_registry_files_before_writes() {
    // 1. Corrupt canonical-apps.json
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        let registry = PortRegistry::with_dirs(registry_dir.clone(), config_dir);
        let canonical_path = registry_dir.join("canonical-apps.json");
        fs::write(&canonical_path, "{corrupt-canonical").unwrap();

        let allocator = PortAllocator::new(&registry);
        assert!(allocator
            .allocate(
                "new-app",
                Some(4500),
                Some("global"),
                None,
                None,
                Some("Local Only")
            )
            .is_err());
        assert!(registry
            .save_canonical_apps(&CanonicalAppsFile::default())
            .is_err());
        assert!(registry.update_canonical_apps(|_| Ok(())).is_err());
        assert!(registry.delete_app("new-app").is_err());
        assert!(registry.rename_app("old", "new").is_err());
        assert!(registry.sync_ports_json().is_err());

        // Corrupt file must remain untouched
        assert_eq!(
            fs::read_to_string(&canonical_path).unwrap(),
            "{corrupt-canonical"
        );
    }

    // 2. Corrupt fixed-services.json
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        let registry = PortRegistry::with_dirs(registry_dir.clone(), config_dir);
        let fixed_path = registry_dir.join("fixed-services.json");
        fs::write(&fixed_path, "{corrupt-fixed").unwrap();

        let allocator = PortAllocator::new(&registry);
        assert!(allocator
            .allocate(
                "new-app",
                Some(4501),
                Some("global"),
                None,
                None,
                Some("Local Only")
            )
            .is_err());
        assert!(registry
            .save_fixed_services(&FixedServicesFile::default())
            .is_err());
        assert!(registry
            .save_canonical_apps(&CanonicalAppsFile::default())
            .is_err());
        assert!(registry.update_canonical_apps(|_| Ok(())).is_err());
        assert!(registry.sync_ports_json().is_err());

        assert_eq!(fs::read_to_string(&fixed_path).unwrap(), "{corrupt-fixed");
    }

    // 3. Corrupt machines/*.json
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        let registry = PortRegistry::with_dirs(registry_dir.clone(), config_dir);
        let machine_path = registry_dir.join("machines").join("node-bad.json");
        fs::write(&machine_path, "{corrupt-machine").unwrap();

        let allocator = PortAllocator::new(&registry);
        assert!(allocator
            .allocate(
                "new-app",
                Some(4502),
                Some("global"),
                None,
                None,
                Some("Local Only")
            )
            .is_err());
        assert!(registry
            .save_machine_allocation(
                "node-bad",
                "m-app",
                MachineAllocationItem {
                    port: 4503,
                    tunnel: None,
                    repo: None,
                    description: None,
                    updated_at: None,
                },
            )
            .is_err());
        assert!(registry
            .save_canonical_apps(&CanonicalAppsFile::default())
            .is_err());
        assert!(registry.update_canonical_apps(|_| Ok(())).is_err());
        assert!(registry.delete_app("m-app").is_err());
        assert!(registry.rename_app("m-app", "m-app-2").is_err());
        assert!(registry.sync_ports_json().is_err());

        assert_eq!(
            fs::read_to_string(&machine_path).unwrap(),
            "{corrupt-machine"
        );
    }

    // 4. Unreadable canonical-apps.json (Unix non-root)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } != 0 {
            let tmp = tempdir().unwrap();
            let registry_dir = tmp.path().join("registry");
            let config_dir = tmp.path().join("config");
            let registry = PortRegistry::with_dirs(registry_dir.clone(), config_dir);

            let mut seed = CanonicalAppsFile::default();
            seed.apps.insert(
                "existing".to_string(),
                CanonicalAppItem {
                    port: 4510,
                    tunnel: None,
                    repo: None,
                    description: None,
                    worktree: None,
                },
            );
            registry.save_canonical_apps(&seed).unwrap();

            let canonical_path = registry_dir.join("canonical-apps.json");
            let original_bytes = fs::read(&canonical_path).unwrap();
            fs::set_permissions(&canonical_path, fs::Permissions::from_mode(0o000)).unwrap();

            let allocator = PortAllocator::new(&registry);
            let alloc_res = allocator.allocate(
                "blocked-app",
                Some(4511),
                Some("global"),
                None,
                None,
                Some("Local Only"),
            );
            let save_res = registry.save_canonical_apps(&CanonicalAppsFile::default());
            let update_res = registry.update_canonical_apps(|_| Ok(()));
            let sync_res = registry.sync_ports_json();

            // Restore permissions before assertions/cleanup
            fs::set_permissions(&canonical_path, fs::Permissions::from_mode(0o600)).unwrap();

            assert!(alloc_res.is_err());
            assert!(save_res.is_err());
            assert!(update_res.is_err());
            assert!(sync_res.is_err());
            assert_eq!(fs::read(&canonical_path).unwrap(), original_bytes);
        }
    }
}

#[test]
fn test_propagate_sync_errors() {
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();

    // Place a directory at config_dir/ports.json so atomic_write_json persist fails reliably
    fs::create_dir_all(config_dir.join("ports.json")).unwrap();

    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    let allocator = PortAllocator::new(&registry);

    assert!(registry.sync_ports_json().is_err());
    assert!(registry
        .save_canonical_apps(&CanonicalAppsFile::default())
        .is_err());

    let mut fixed = FixedServicesFile::default();
    fixed.services.insert(
        "svc".to_string(),
        FixedServiceItem {
            port: 4600,
            scope: Some("machine-local".to_string()),
            category: None,
            description: None,
            tunnel: None,
        },
    );
    assert!(registry.save_fixed_services(&fixed).is_err());
    assert!(registry.update_canonical_apps(|_| Ok(())).is_err());
    assert!(allocator
        .allocate(
            "sync-fail-app",
            Some(4601),
            Some("global"),
            None,
            None,
            Some("Local Only")
        )
        .is_err());
}

#[test]
fn test_prevent_unsafe_bootstrap_and_allow_safe_bootstrap() {
    // Case A: fixed-services.json + synced ports.json must NOT bootstrap into canonical-apps.json
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");

        let reg1 = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());
        let allocator = PortAllocator::new(&reg1);
        allocator
            .allocate(
                "local-only-svc",
                Some(4450),
                Some("local"),
                None,
                None,
                Some("Local Only"),
            )
            .unwrap();
        assert!(!registry_dir.join("canonical-apps.json").exists());
        assert!(config_dir.join("ports.json").exists());

        // Re-opening registry must NOT promote fixed service into canonical-apps.json
        let reg2 = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());
        assert!(
            !registry_dir.join("canonical-apps.json").exists(),
            "unsafe bootstrap created canonical-apps.json when fixed-services.json already existed"
        );
        let entry = reg2.find_by_name("local-only-svc").unwrap();
        assert_eq!(entry.scope, "machine-local");
        assert_eq!(entry.entry_type, "fixed_third_party");
    }

    // Case B: machines/<node>.json + synced ports.json must NOT bootstrap into canonical-apps.json
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");

        let reg1 = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());
        reg1.save_machine_allocation(
            "node-1",
            "machine-svc",
            MachineAllocationItem {
                port: 4455,
                tunnel: None,
                repo: Some("Local Only".to_string()),
                description: None,
                updated_at: None,
            },
        )
        .unwrap();
        assert!(!registry_dir.join("canonical-apps.json").exists());
        assert!(config_dir.join("ports.json").exists());

        let _reg2 = PortRegistry::with_dirs(registry_dir.clone(), config_dir);
        assert!(
            !registry_dir.join("canonical-apps.json").exists(),
            "unsafe bootstrap created canonical-apps.json when machine allocation already existed"
        );
    }

    // Case C: corrupt canonical-apps.json + valid ports.json must NOT be overwritten on init
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        fs::create_dir_all(&registry_dir).unwrap();
        fs::create_dir_all(&config_dir).unwrap();

        let canonical_path = registry_dir.join("canonical-apps.json");
        fs::write(&canonical_path, "{corrupt-do-not-overwrite").unwrap();
        fs::write(
            config_dir.join("ports.json"),
            r#"{"version":"1.0.0","ports":[{"name":"legacy-app","port":4460,"github":"Local Only","tunnel":null}]}"#,
        )
        .unwrap();

        let _reg = PortRegistry::with_dirs(registry_dir, config_dir);
        assert_eq!(
            fs::read_to_string(&canonical_path).unwrap(),
            "{corrupt-do-not-overwrite"
        );
    }

    // Case D: invalid legacy ports.json (duplicate port 4470 across two apps) must fail closed,
    // propagate to all strict accesses and writes, and preserve bytes
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let ports_path = config_dir.join("ports.json");
        let raw_duplicate = br#"{"version":"1.0.0","ports":[{"name":"a","port":4470,"github":"","tunnel":null},{"name":"b","port":4470,"github":"","tunnel":null}]}"#;
        fs::write(&ports_path, raw_duplicate).unwrap();

        let reg = PortRegistry::with_dirs(registry_dir.clone(), config_dir);
        assert!(!registry_dir.join("canonical-apps.json").exists());
        assert!(reg
            .bootstrap_error()
            .unwrap_or_default()
            .contains("Duplicate legacy port 4470"));

        // All strict reads must fail closed
        assert!(reg.try_get_all_merged().is_err());
        assert!(reg.try_load_canonical_apps().is_err());
        assert!(reg.try_load_fixed_services().is_err());
        assert!(reg.try_load_machine_allocations("node-1").is_err());
        assert!(reg.try_load_all_machines().is_err());

        // All writes and sync must fail closed without creating registry files or overwriting ports.json
        let allocator = PortAllocator::new(&reg);
        assert!(allocator
            .allocate(
                "new-app",
                Some(4471),
                Some("global"),
                None,
                None,
                Some("Local Only"),
            )
            .is_err());
        assert!(reg
            .save_canonical_apps(&CanonicalAppsFile::default())
            .is_err());
        assert!(reg
            .save_fixed_services(&FixedServicesFile::default())
            .is_err());
        assert!(reg.update_canonical_apps(|_| Ok(())).is_err());
        assert!(reg
            .save_machine_allocation(
                "node-1",
                "m-app",
                MachineAllocationItem {
                    port: 4472,
                    tunnel: None,
                    repo: None,
                    description: None,
                    updated_at: None,
                },
            )
            .is_err());
        assert!(reg.delete_app("a").is_err());
        assert!(reg.rename_app("a", "c").is_err());
        assert!(reg.sync_ports_json().is_err());

        assert!(!registry_dir.join("canonical-apps.json").exists());
        assert!(!registry_dir.join("fixed-services.json").exists());
        assert_eq!(fs::read(&ports_path).unwrap(), raw_duplicate);
    }

    // Case E: isolated CLI dirs must NEVER pull ~/port-manager/ports.json from HOME
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        let fake_home = tmp.path().join("home");
        let fake_xdg = tmp.path().join("xdg");
        fs::create_dir_all(fake_home.join("port-manager")).unwrap();
        fs::create_dir_all(&fake_xdg).unwrap();
        fs::write(
            fake_home.join("port-manager").join("ports.json"),
            r#"{"version":"1.0.0","ports":[{"name":"leaked-home-app","port":4991,"github":"","tunnel":null}]}"#,
        )
        .unwrap();

        let output = Command::new(env!("CARGO_BIN_EXE_portctl"))
            .env("PORTCTL_CONFIG_DIR", &config_dir)
            .env("PORTCTL_REGISTRY_DIR", &registry_dir)
            .env("HOME", &fake_home)
            .env("XDG_CONFIG_HOME", &fake_xdg)
            .args(["list", "--json"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("leaked-home-app"),
            "isolated config imported legacy home ports: {}",
            stdout
        );
        assert!(!config_dir.join("ports.json").exists());
    }

    // Case F (control): genuinely empty registry with valid legacy ports.json bootstraps safely
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(
            config_dir.join("ports.json"),
            r#"{"version":"1.0.0","ports":[{"name":"legacy-valid","port":4480,"github":"https://github.com/example/legacy","tunnel":null}]}"#,
        )
        .unwrap();

        let reg = PortRegistry::with_dirs(registry_dir.clone(), config_dir);
        assert!(registry_dir.join("canonical-apps.json").exists());
        let loaded = reg.try_load_canonical_apps().unwrap();
        assert_eq!(loaded.apps.get("legacy-valid").map(|a| a.port), Some(4480));
    }
}

#[test]
fn test_cli_sole_legacy_ports_json_malformed_and_duplicate_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_portctl");

    let run_isolated = |tmp: &std::path::Path, args: &[&str]| {
        let config_dir = tmp.join("config");
        let registry_dir = tmp.join("registry");
        let fake_home = tmp.join("home");
        let fake_xdg = tmp.join("xdg");
        let work_dir = tmp.join("work");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&fake_xdg).unwrap();
        fs::create_dir_all(&work_dir).unwrap();
        Command::new(bin)
            .current_dir(&work_dir)
            .env("HOME", &fake_home)
            .env("XDG_CONFIG_HOME", &fake_xdg)
            .env("PORTCTL_CONFIG_DIR", &config_dir)
            .env("PORTCTL_REGISTRY_DIR", &registry_dir)
            .env("PORTCTL_TUNNEL_CONFIG", tmp.join("cloudflared.yml"))
            .args(args)
            .output()
            .unwrap()
    };

    // Subcase A: malformed legacy config/ports.json as sole state must fail closed and preserve bytes
    {
        let tmp = tempdir().unwrap();
        let config_dir = tmp.path().join("config");
        let registry_dir = tmp.path().join("registry");
        fs::create_dir_all(&config_dir).unwrap();
        let ports_path = config_dir.join("ports.json");
        let raw_malformed = b"{\"version\":\"1.0.0\",\"ports\":[malformed-legacy-bytes";
        fs::write(&ports_path, raw_malformed).unwrap();

        // Library strict accesses & writes must all fail closed
        let reg = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());
        assert!(reg.try_get_all_merged().is_err());
        assert!(reg.try_load_canonical_apps().is_err());
        assert!(reg.try_load_fixed_services().is_err());
        assert!(reg.try_load_machine_allocations("node-1").is_err());
        assert!(reg.try_load_all_machines().is_err());
        assert!(PortAllocator::new(&reg)
            .allocate(
                "blocked-app",
                Some(4475),
                Some("global"),
                None,
                None,
                Some("Local Only"),
            )
            .is_err());
        assert!(reg.sync_ports_json().is_err());
        assert!(!registry_dir.join("canonical-apps.json").exists());
        assert_eq!(fs::read(&ports_path).unwrap(), raw_malformed);

        // CLI list --json, assign (fixed & dynamic), sync, and get must all fail closed
        let list_out = run_isolated(tmp.path(), &["list", "--json"]);
        assert!(!list_out.status.success());
        let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout)
            .expect("list --json error output must be valid JSON");
        assert_eq!(list_json["status"], "error");

        let assign_json_out =
            run_isolated(tmp.path(), &["assign", "new-app", "-f", "4476", "--json"]);
        assert!(!assign_json_out.status.success());
        let assign_json: serde_json::Value = serde_json::from_slice(&assign_json_out.stdout)
            .expect("assign --json error output must be valid JSON");
        assert_eq!(assign_json["status"], "error");

        let assign_out = run_isolated(tmp.path(), &["assign", "new-dynamic-app"]);
        assert!(!assign_out.status.success());

        let sync_out = run_isolated(tmp.path(), &["sync"]);
        assert!(!sync_out.status.success());

        assert!(!registry_dir.join("canonical-apps.json").exists());
        assert!(!registry_dir.join("fixed-services.json").exists());
        assert_eq!(fs::read(&ports_path).unwrap(), raw_malformed);
    }

    // Subcase B: duplicate legacy config/ports.json (two apps on port 4470) as sole state
    {
        let tmp = tempdir().unwrap();
        let config_dir = tmp.path().join("config");
        let registry_dir = tmp.path().join("registry");
        fs::create_dir_all(&config_dir).unwrap();
        let ports_path = config_dir.join("ports.json");
        let raw_duplicate = br#"{"version":"1.0.0","ports":[{"name":"a","port":4470,"github":"","tunnel":null},{"name":"b","port":4470,"github":"","tunnel":null}]}"#;
        fs::write(&ports_path, raw_duplicate).unwrap();

        let list_out = run_isolated(tmp.path(), &["list", "--json"]);
        assert!(!list_out.status.success());
        let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout)
            .expect("list --json error output must be valid JSON");
        assert_eq!(list_json["status"], "error");
        assert!(list_json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("4470"));

        let assign_out = run_isolated(tmp.path(), &["assign", "new-app", "-f", "4471"]);
        assert!(!assign_out.status.success());
        assert!(String::from_utf8_lossy(&assign_out.stderr).contains("4470"));

        let assign_dyn_out = run_isolated(tmp.path(), &["assign", "new-dynamic-app"]);
        assert!(!assign_dyn_out.status.success());

        let sync_out = run_isolated(tmp.path(), &["sync"]);
        assert!(!sync_out.status.success());
        assert!(String::from_utf8_lossy(&sync_out.stderr).contains("4470"));

        assert!(!registry_dir.join("canonical-apps.json").exists());
        assert!(!registry_dir.join("fixed-services.json").exists());
        assert_eq!(fs::read(&ports_path).unwrap(), raw_duplicate);
    }

    // Subcase C (control): corrupt config/ports.json when registry_dir ALREADY has canonical state
    // is NOT sole state, so sync regenerates ports.json from authoritative registry state
    {
        let tmp = tempdir().unwrap();
        let config_dir = tmp.path().join("config");
        let registry_dir = tmp.path().join("registry");
        let reg = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "authoritative-app".to_string(),
            CanonicalAppItem {
                port: 4481,
                tunnel: None,
                repo: Some("Local Only".to_string()),
                description: None,
                worktree: None,
            },
        );
        reg.save_canonical_apps(&apps).unwrap();

        let ports_path = config_dir.join("ports.json");
        fs::write(&ports_path, b"{corrupt-derived-mirror").unwrap();

        let sync_out = run_isolated(tmp.path(), &["sync"]);
        assert!(
            sync_out.status.success(),
            "sync should regenerate derived ports.json when canonical registry exists: stderr={}",
            String::from_utf8_lossy(&sync_out.stderr)
        );
        let regenerated: LegacyPortsFile =
            serde_json::from_str(&fs::read_to_string(&ports_path).unwrap()).unwrap();
        assert_eq!(regenerated.ports.len(), 1);
        assert_eq!(regenerated.ports[0].name, "authoritative-app");
        assert_eq!(regenerated.ports[0].port, 4481);
    }

    // Subcase D (control): valid sole legacy config/ports.json bootstraps and works via CLI
    {
        let tmp = tempdir().unwrap();
        let config_dir = tmp.path().join("config");
        let registry_dir = tmp.path().join("registry");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(
            config_dir.join("ports.json"),
            r#"{"version":"1.0.0","ports":[{"name":"legacy-ok","port":4482,"github":"Local Only","tunnel":null}]}"#,
        )
        .unwrap();

        let list_out = run_isolated(tmp.path(), &["list", "--json"]);
        assert!(
            list_out.status.success(),
            "valid legacy ports.json must bootstrap cleanly: stderr={}",
            String::from_utf8_lossy(&list_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&list_out.stdout);
        assert!(stdout.contains("legacy-ok"));
        assert!(registry_dir.join("canonical-apps.json").exists());
    }
}

#[test]
fn test_delete_rejects_tunnel_associated_entries_until_unexposed() {
    let bin = env!("CARGO_BIN_EXE_portctl");

    let run_isolated = |tmp: &std::path::Path, args: &[&str]| {
        let config_dir = tmp.join("config");
        let registry_dir = tmp.join("registry");
        let fake_home = tmp.join("home");
        let fake_xdg = tmp.join("xdg");
        let work_dir = tmp.join("work");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&fake_xdg).unwrap();
        fs::create_dir_all(&work_dir).unwrap();
        Command::new(bin)
            .current_dir(&work_dir)
            .env("HOME", &fake_home)
            .env("XDG_CONFIG_HOME", &fake_xdg)
            .env("PORTCTL_CONFIG_DIR", &config_dir)
            .env("PORTCTL_REGISTRY_DIR", &registry_dir)
            .env("PORTCTL_TUNNEL_CONFIG", tmp.join("cloudflared.yml"))
            .args(args)
            .output()
            .unwrap()
    };

    // 1. Canonical entry with tunnel: rejected via library and CLI (text + JSON), succeeds once unexposed
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        let reg = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "exposed-app".to_string(),
            CanonicalAppItem {
                port: 4490,
                tunnel: Some("exposed.example.com".to_string()),
                repo: Some("Local Only".to_string()),
                description: None,
                worktree: None,
            },
        );
        reg.save_canonical_apps(&apps).unwrap();

        let canonical_before = fs::read(registry_dir.join("canonical-apps.json")).unwrap();
        let ports_before = fs::read(config_dir.join("ports.json")).unwrap();

        // CLI text mode fails closed
        let text_out = run_isolated(tmp.path(), &["delete", "exposed-app"]);
        assert!(!text_out.status.success());
        let text_stderr = String::from_utf8_lossy(&text_out.stderr);
        assert!(
            text_stderr.contains("exposed.example.com") && text_stderr.contains("unexpose"),
            "unexpected stderr: {}",
            text_stderr
        );

        // CLI JSON mode fails closed with clean JSON error
        let json_out = run_isolated(tmp.path(), &["delete", "exposed-app", "--json"]);
        assert!(!json_out.status.success());
        let json_val: serde_json::Value = serde_json::from_slice(&json_out.stdout)
            .expect("delete --json error must be valid JSON");
        assert_eq!(json_val["status"], "error");
        let err_msg = json_val["error"].as_str().unwrap_or_default();
        assert!(
            err_msg.contains("exposed.example.com") && err_msg.contains("unexpose"),
            "unexpected JSON error: {}",
            err_msg
        );

        // Files remain untouched byte-for-byte
        assert_eq!(
            fs::read(registry_dir.join("canonical-apps.json")).unwrap(),
            canonical_before
        );
        assert_eq!(
            fs::read(config_dir.join("ports.json")).unwrap(),
            ports_before
        );

        // Simulate unexpose (clear tunnel metadata) -> CLI delete now succeeds
        reg.update_canonical_apps(|canonical| {
            canonical.apps.get_mut("exposed-app").unwrap().tunnel = None;
            Ok(())
        })
        .unwrap();

        let del_ok = run_isolated(tmp.path(), &["delete", "exposed-app", "--json"]);
        assert!(
            del_ok.status.success(),
            "delete should succeed once tunnel is cleared: stderr={}",
            String::from_utf8_lossy(&del_ok.stderr)
        );
        let ok_json: serde_json::Value = serde_json::from_slice(&del_ok.stdout).unwrap();
        assert_eq!(ok_json["status"], "success");
        assert_eq!(ok_json["action"], "delete");
        assert_eq!(ok_json["app_name"], "exposed-app");
        assert_eq!(ok_json["released_port"], 4490);

        let get_after = run_isolated(tmp.path(), &["get", "exposed-app"]);
        assert!(!get_after.status.success());
    }

    // 2. Machine allocation with tunnel: rejected via library and CLI until unexposed
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        let reg = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());
        reg.save_machine_allocation(
            "node-a",
            "machine-exposed",
            MachineAllocationItem {
                port: 4491,
                tunnel: Some("node.example.com".to_string()),
                repo: Some("Local Only".to_string()),
                description: None,
                updated_at: None,
            },
        )
        .unwrap();

        let machine_path = registry_dir.join("machines").join("node-a.json");
        let machine_before = fs::read(&machine_path).unwrap();
        let ports_before = fs::read(config_dir.join("ports.json")).unwrap();

        let err = reg.delete_app("machine-exposed").unwrap_err();
        assert!(err.contains("node.example.com") && err.contains("unexpose"));

        let cli_err = run_isolated(tmp.path(), &["delete", "machine-exposed", "--json"]);
        assert!(!cli_err.status.success());
        let err_json: serde_json::Value = serde_json::from_slice(&cli_err.stdout).unwrap();
        assert_eq!(err_json["status"], "error");
        assert!(err_json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("node.example.com"));

        assert_eq!(fs::read(&machine_path).unwrap(), machine_before);
        assert_eq!(
            fs::read(config_dir.join("ports.json")).unwrap(),
            ports_before
        );

        // Clear tunnel -> delete succeeds
        reg.save_machine_allocation(
            "node-a",
            "machine-exposed",
            MachineAllocationItem {
                port: 4491,
                tunnel: None,
                repo: Some("Local Only".to_string()),
                description: None,
                updated_at: None,
            },
        )
        .unwrap();

        let cli_ok = run_isolated(tmp.path(), &["delete", "machine-exposed"]);
        assert!(cli_ok.status.success());
        assert!(reg.find_by_name("machine-exposed").is_none());
    }

    // 3. Fixed service with tunnel & mixed canonical+machine entry: atomic fail closed
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        let reg = PortRegistry::with_dirs(registry_dir.clone(), config_dir.clone());

        let mut fixed = FixedServicesFile::default();
        fixed.services.insert(
            "fixed-exposed".to_string(),
            FixedServiceItem {
                port: 4492,
                scope: Some("machine-local".to_string()),
                category: None,
                description: None,
                tunnel: Some("fixed.example.com".to_string()),
            },
        );
        reg.save_fixed_services(&fixed).unwrap();

        let fixed_before = fs::read(registry_dir.join("fixed-services.json")).unwrap();
        let fixed_err = reg.delete_app("fixed-exposed").unwrap_err();
        assert!(fixed_err.contains("fixed.example.com") && fixed_err.contains("unexpose"));
        assert_eq!(
            fs::read(registry_dir.join("fixed-services.json")).unwrap(),
            fixed_before
        );

        // Mixed: canonical has tunnel=None, machine has tunnel=Some(...) under the same app name
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "mixed-app".to_string(),
            CanonicalAppItem {
                port: 4493,
                tunnel: None,
                repo: Some("Local Only".to_string()),
                description: None,
                worktree: None,
            },
        );
        reg.save_canonical_apps(&apps).unwrap();
        reg.save_machine_allocation(
            "node-b",
            "mixed-app",
            MachineAllocationItem {
                port: 4493,
                tunnel: Some("mixed.example.com".to_string()),
                repo: Some("Local Only".to_string()),
                description: None,
                updated_at: None,
            },
        )
        .unwrap();

        let canonical_before = fs::read(registry_dir.join("canonical-apps.json")).unwrap();
        let machine_before = fs::read(registry_dir.join("machines").join("node-b.json")).unwrap();
        let mixed_err = reg.delete_app("mixed-app").unwrap_err();
        assert!(mixed_err.contains("mixed.example.com") && mixed_err.contains("unexpose"));
        // Canonical entry must NOT have been partially removed
        assert_eq!(
            fs::read(registry_dir.join("canonical-apps.json")).unwrap(),
            canonical_before
        );
        assert_eq!(
            fs::read(registry_dir.join("machines").join("node-b.json")).unwrap(),
            machine_before
        );
    }

    // 4. Control: unexposed app without tunnel deletes cleanly via CLI
    {
        let tmp = tempdir().unwrap();
        let assign_out = run_isolated(tmp.path(), &["assign", "plain-app", "-f", "4494"]);
        assert!(assign_out.status.success());

        let del_out = run_isolated(tmp.path(), &["delete", "plain-app"]);
        assert!(del_out.status.success());

        let get_out = run_isolated(tmp.path(), &["get", "plain-app"]);
        assert!(!get_out.status.success());
    }
}
