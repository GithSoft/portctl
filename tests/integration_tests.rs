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
    let tmp = tempdir().unwrap();
    let registry_dir = tmp.path().join("registry");
    let config_dir = tmp.path().join("config");

    let registry = PortRegistry::with_dirs(registry_dir, config_dir);
    let res = portctl::killer::kill_target(&registry, "59124", false).unwrap();
    assert!(res.socket_released);
    assert_eq!(res.signal_sent, "NONE");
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

    // 3. Delete app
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
    let distinct_count = 12usize;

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

    // Case D: invalid legacy ports.json (duplicate ports or port 0) must NOT bootstrap
    {
        let tmp = tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(
            config_dir.join("ports.json"),
            r#"{"version":"1.0.0","ports":[{"name":"a","port":4470,"github":"","tunnel":null},{"name":"b","port":4470,"github":"","tunnel":null}]}"#,
        )
        .unwrap();

        let _reg = PortRegistry::with_dirs(registry_dir.clone(), config_dir);
        assert!(!registry_dir.join("canonical-apps.json").exists());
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
