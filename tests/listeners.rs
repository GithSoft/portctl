use portctl::constants::DEFAULT_PORT_RANGE;
use portctl::doctor::{DiagnosticIssue, DoctorEngine};
use portctl::killer::{
    kill_target_with_control, ProcessControl, ProcessIdentity, SignalOutcome, TerminationSignal,
};
use portctl::probe::{
    extract_port_from_address, parse_lsof_listeners, parse_lsof_listeners_by_port,
    parse_lsof_output, probe_port, probe_port_range, wait_for_port, Listener, SocketProbe,
};
use portctl::registry::{CanonicalAppItem, CanonicalAppsFile, PortRegistry};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::net::TcpListener;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn make_listener(pid: &str, command: &str, user: &str, address: &str) -> Listener {
    Listener {
        pid: pid.to_string(),
        command: command.to_string(),
        user: user.to_string(),
        address: address.to_string(),
    }
}

fn make_identity(pid: i32, command: &str, user: &str, start_time: u64) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        command: command.to_string(),
        user: user.to_string(),
        start_time: Some(start_time),
    }
}

fn temp_registry() -> (tempfile::TempDir, PortRegistry) {
    let tmp = tempdir().expect("create tempdir");
    let reg = PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
    (tmp, reg)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ControlEvent {
    Probe(u16),
    Inspect(i32),
    Signal(i32, TerminationSignal),
}

struct MockProcessControl {
    probes: RefCell<VecDeque<SocketProbe>>,
    fallback_probe: SocketProbe,
    inspections: RefCell<VecDeque<Option<ProcessIdentity>>>,
    fallback_inspection: Option<ProcessIdentity>,
    accessibility: RefCell<VecDeque<SignalOutcome>>,
    fallback_accessibility: SignalOutcome,
    signal_outcomes: RefCell<VecDeque<SignalOutcome>>,
    events: RefCell<Vec<ControlEvent>>,
    signals_sent: RefCell<Vec<(i32, TerminationSignal)>>,
}

impl MockProcessControl {
    fn new(default_probe: SocketProbe, default_identity: Option<ProcessIdentity>) -> Self {
        Self {
            probes: RefCell::new(VecDeque::new()),
            fallback_probe: default_probe,
            inspections: RefCell::new(VecDeque::new()),
            fallback_inspection: default_identity,
            accessibility: RefCell::new(VecDeque::new()),
            fallback_accessibility: SignalOutcome::Delivered,
            signal_outcomes: RefCell::new(VecDeque::new()),
            events: RefCell::new(Vec::new()),
            signals_sent: RefCell::new(Vec::new()),
        }
    }

    fn with_probes(self, items: Vec<SocketProbe>) -> Self {
        *self.probes.borrow_mut() = items.into();
        self
    }

    fn with_inspections(self, items: Vec<Option<ProcessIdentity>>) -> Self {
        *self.inspections.borrow_mut() = items.into();
        self
    }

    fn with_accessibility(self, items: Vec<SignalOutcome>) -> Self {
        *self.accessibility.borrow_mut() = items.into();
        self
    }

    fn signals(&self) -> Vec<(i32, TerminationSignal)> {
        self.signals_sent.borrow().clone()
    }

    fn events(&self) -> Vec<ControlEvent> {
        self.events.borrow().clone()
    }
}

impl ProcessControl for MockProcessControl {
    fn probe_port(&self, port: u16) -> SocketProbe {
        self.events.borrow_mut().push(ControlEvent::Probe(port));
        self.probes
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| self.fallback_probe.clone())
    }

    fn inspect_process(&self, pid: i32) -> Option<ProcessIdentity> {
        self.events.borrow_mut().push(ControlEvent::Inspect(pid));
        self.inspections
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| self.fallback_inspection.clone())
    }

    fn is_process_accessible(&self, _pid: i32) -> SignalOutcome {
        self.accessibility
            .borrow_mut()
            .pop_front()
            .unwrap_or(self.fallback_accessibility)
    }

    fn send_signal(&self, pid: i32, signal: TerminationSignal) -> SignalOutcome {
        self.events
            .borrow_mut()
            .push(ControlEvent::Signal(pid, signal));
        self.signals_sent.borrow_mut().push((pid, signal));
        self.signal_outcomes
            .borrow_mut()
            .pop_front()
            .unwrap_or(SignalOutcome::Delivered)
    }

    fn sleep(&self, _duration: Duration) {
        // No-op in fixture tests for deterministic, instant execution
    }
}

// ============================================================================
// 1. lsof parsing & SocketProbe ownership semantics (fixtures)
// ============================================================================

#[test]
fn test_extract_port_from_address_ipv4_ipv6_and_edge_cases() {
    assert_eq!(extract_port_from_address("127.0.0.1:4000"), Some(4000));
    assert_eq!(extract_port_from_address("*:4001"), Some(4001));
    assert_eq!(extract_port_from_address("[::1]:4002"), Some(4002));
    assert_eq!(extract_port_from_address("[::]:4003"), Some(4003));
    assert_eq!(extract_port_from_address("[fe80::1%lo0]:4004"), Some(4004));
    assert_eq!(extract_port_from_address("[::1]:4005 (LISTEN)"), Some(4005));
    assert_eq!(extract_port_from_address("[::1]"), None);
    assert_eq!(extract_port_from_address("::1"), None);
    assert_eq!(
        extract_port_from_address("127.0.0.1:4000->127.0.0.1:54321"),
        None
    );
}

#[test]
fn test_parse_lsof_fields_single_pid_dual_stack_ipv4_and_ipv6() {
    let fixture = "\
p12345
cnode
u501
Lalice
f20
n127.0.0.1:4100
TST=LISTEN
f21
n[::1]:4100
TST=LISTEN
";
    let listeners = parse_lsof_listeners(fixture, Some(4100));
    assert_eq!(listeners.len(), 2);
    assert_eq!(
        listeners[0],
        make_listener("12345", "node", "alice", "127.0.0.1:4100")
    );
    assert_eq!(
        listeners[1],
        make_listener("12345", "node", "alice", "[::1]:4100")
    );

    let probe = SocketProbe::from_listeners(true, listeners);
    assert!(probe.is_listening);
    assert!(!probe.has_ambiguous_owners());
    assert_eq!(probe.pid.as_deref(), Some("12345"));
    assert_eq!(probe.command.as_deref(), Some("node"));
    assert_eq!(probe.user.as_deref(), Some("alice"));
    assert_eq!(probe.listeners.len(), 2);
}

#[test]
fn test_parse_lsof_fields_distinct_pids_ipv4_vs_ipv6_is_ambiguous() {
    let fixture = "\
p1001
cnode
Lalice
f12
n127.0.0.1:4200
TST=LISTEN
p2002
cpython3
Lbob
f4
n[::1]:4200
TST=LISTEN
";
    let listeners = parse_lsof_listeners(fixture, Some(4200));
    assert_eq!(listeners.len(), 2);
    assert_eq!(listeners[0].pid, "1001");
    assert_eq!(listeners[0].address, "127.0.0.1:4200");
    assert_eq!(listeners[1].pid, "2002");
    assert_eq!(listeners[1].address, "[::1]:4200");

    let probe = SocketProbe::from_listeners(true, listeners);
    assert!(probe.is_listening);
    assert!(probe.has_ambiguous_owners());
    assert_eq!(probe.unique_pids(), vec!["1001", "2002"]);
    // Ambiguous ownership must not attribute a single top-level PID
    assert_eq!(probe.pid, None);
    assert_eq!(probe.command, None);
    assert_eq!(probe.user, None);
    assert_eq!(probe.listeners.len(), 2);
}

#[test]
fn test_parse_lsof_fields_handles_spaces_escapes_uid_fallback_dedup_and_non_listen() {
    let fixture = "\
p3001
cGoogle\\x20Chrome
u501
f3
n127.0.0.1:4300
TST=LISTEN
f4
n127.0.0.1:4300
TST=LISTEN
f5
n127.0.0.1:4300->127.0.0.1:59999
TST=ESTABLISHED
f6
n127.0.0.1:4300
TST=CLOSE_WAIT
f7
n127.0.0.1:4301
TST=LISTEN
p3002
cMy Dev Server
Ldevuser
f8
n[::1]:4300
TST=LISTEN
";
    let listeners = parse_lsof_listeners(fixture, Some(4300));
    assert_eq!(listeners.len(), 2);
    assert_eq!(
        listeners[0],
        make_listener("3001", "Google Chrome", "501", "127.0.0.1:4300")
    );
    assert_eq!(
        listeners[1],
        make_listener("3002", "My Dev Server", "devuser", "[::1]:4300")
    );
}

#[test]
fn test_parse_lsof_tabular_format_ipv4_ipv6_and_escaped_commands() {
    let fixture = "\
COMMAND         PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
node           1001   alice  21u  IPv4 0x1234567890abcdef      0t0  TCP 127.0.0.1:4400 (LISTEN)
Python         2002   bob     4u  IPv6 0xabcdef1234567890      0t0  TCP [::1]:4400 (LISTEN)
Google\\x20App  3003   carol   7u  IPv4 0x1111111111111111      0t0  TCP *:4400 (LISTEN)
node           1001   alice  22u  IPv4 0x2222222222222222      0t0  TCP 127.0.0.1:4400->127.0.0.1:55555 (ESTABLISHED)
";
    let listeners = parse_lsof_listeners(fixture, Some(4400));
    assert_eq!(listeners.len(), 3);
    assert_eq!(
        listeners[0],
        make_listener("1001", "node", "alice", "127.0.0.1:4400")
    );
    assert_eq!(
        listeners[1],
        make_listener("2002", "Python", "bob", "[::1]:4400")
    );
    assert_eq!(
        listeners[2],
        make_listener("3003", "Google App", "carol", "0.0.0.0:4400")
    );
}

#[test]
fn test_parse_lsof_fields_distinguishes_ipv4_and_ipv6_wildcard_addresses() {
    let fixture = "\
p7001
cserver
Lalice
f3
tIPv4
n*:4450
TST=LISTEN
f4
tIPv6
n*:4450
TST=LISTEN
";
    let listeners = parse_lsof_listeners(fixture, Some(4450));
    assert_eq!(listeners.len(), 2);
    assert_eq!(listeners[0].address, "0.0.0.0:4450");
    assert_eq!(listeners[1].address, "[::]:4450");

    let probe = SocketProbe::from_listeners(true, listeners);
    assert_eq!(probe.pid.as_deref(), Some("7001"));
    assert!(!probe.has_ambiguous_owners());
}

#[test]
fn test_socket_probe_from_listeners_clears_top_level_owner_when_any_pid_unknown() {
    let probe = SocketProbe::from_listeners(
        true,
        vec![
            make_listener("", "unknown", "root", "127.0.0.1:4460"),
            make_listener("7002", "node", "alice", "[::1]:4460"),
        ],
    );
    assert!(probe.is_listening);
    assert_eq!(probe.pid, None);
    assert_eq!(probe.command, None);
    assert_eq!(probe.user, None);
    assert_eq!(probe.listeners.len(), 2);
}

#[test]
fn test_parse_lsof_listeners_by_port_range() {
    let fixture = "\
p101
coutside_low
Lalice
f3
n127.0.0.1:3999
TST=LISTEN
p102
cin_start
Lalice
f4
n127.0.0.1:4000
TST=LISTEN
p103
cin_mid_v6
Lbob
f5
n[::1]:4567
TST=LISTEN
p104
cin_end
Lcarol
f6
n*:4999
TST=LISTEN
p105
coutside_high
Lalice
f7
n127.0.0.1:5000
TST=LISTEN
";
    let grouped = parse_lsof_listeners_by_port(fixture, 4000, 4999);
    assert_eq!(
        grouped.keys().copied().collect::<Vec<_>>(),
        vec![4000, 4567, 4999]
    );
    assert_eq!(grouped[&4567][0].address, "[::1]:4567");
    assert_eq!(grouped[&4567][0].pid, "103");
}

// ============================================================================
// 2. Real loopback IPv4 & IPv6 probing (read-only ephemeral sockets, no signals)
// ============================================================================

#[test]
fn test_probe_port_detects_ipv4_ipv6_wildcard_and_dual_listeners() {
    let self_pid = std::process::id().to_string();

    // IPv4 loopback
    let v4 = TcpListener::bind(("127.0.0.1", 0)).expect("bind IPv4 loopback");
    let v4_port = v4.local_addr().unwrap().port();
    let v4_probe = probe_port(v4_port);
    assert!(
        v4_probe.is_listening,
        "IPv4 loopback listener must be detected"
    );
    assert!(
        v4_probe
            .listeners
            .iter()
            .any(|l| l.pid == self_pid && l.address.ends_with(&format!(":{}", v4_port))),
        "Expected self PID {} in IPv4 listeners: {:?}",
        self_pid,
        v4_probe.listeners
    );
    drop(v4);

    // Wildcard 0.0.0.0
    let wild = TcpListener::bind(("0.0.0.0", 0)).expect("bind 0.0.0.0");
    let wild_port = wild.local_addr().unwrap().port();
    let wild_probe = probe_port(wild_port);
    assert!(
        wild_probe.is_listening,
        "Wildcard 0.0.0.0 listener must be detected even with SO_REUSEADDR"
    );
    drop(wild);

    // IPv6-only loopback (regression test for IPv4-only bind blind spot)
    if let Ok(v6) = TcpListener::bind(("::1", 0)) {
        let v6_port = v6.local_addr().unwrap().port();
        let v6_probe = probe_port(v6_port);
        assert!(
            v6_probe.is_listening,
            "IPv6-only [::1] listener must be detected"
        );
        assert!(
            v6_probe
                .listeners
                .iter()
                .any(|l| l.pid == self_pid && l.address.contains("[::1]")),
            "Expected [::1] address in listeners: {:?}",
            v6_probe.listeners
        );

        // wait_for_port must also succeed for IPv6-only listener
        let waited = wait_for_port(v6_port, "tcp", "/", 2, 25)
            .expect("wait_for_port should connect to IPv6-only listener");
        assert!(waited.ready);

        // Simultaneously bind IPv4 on the same port -> probe exposes both addresses for same PID
        if let Ok(v4_same) = TcpListener::bind(("127.0.0.1", v6_port)) {
            let dual_probe = probe_port(v6_port);
            assert!(dual_probe.is_listening);
            assert!(!dual_probe.has_ambiguous_owners());
            assert_eq!(dual_probe.pid.as_deref(), Some(self_pid.as_str()));
            assert!(
                dual_probe.listeners.len() >= 2,
                "Expected both IPv4 and IPv6 addresses in listeners: {:?}",
                dual_probe.listeners
            );
            drop(v4_same);
        }

        drop(v6);
    }
}

// ============================================================================
// 3. Killer safety, ambiguity refusal & per-signal revalidation (fixtures only)
// ============================================================================

#[test]
fn test_killer_refuses_unknown_owner_and_sends_no_signals() {
    let (_tmp, registry) = temp_registry();
    let unknown_probe = SocketProbe::from_listeners(true, Vec::new());
    let control = MockProcessControl::new(unknown_probe, None);

    let err = kill_target_with_control(&registry, "4100", false, &control)
        .expect_err("unknown owner must be refused");
    assert!(err.contains("could not be determined"));
    assert!(control.signals().is_empty());
}

#[test]
fn test_killer_refuses_invalid_or_unknown_pid_field() {
    let (_tmp, registry) = temp_registry();
    let bad_probe = SocketProbe::from_listeners(
        true,
        vec![make_listener("?", "node", "alice", "127.0.0.1:4100")],
    );
    let control = MockProcessControl::new(bad_probe, None);

    let err = kill_target_with_control(&registry, "4100", false, &control)
        .expect_err("unknown '?' PID must be refused");
    assert!(err.contains("unknown or invalid PID"));
    assert!(control.signals().is_empty());
}

#[test]
fn test_killer_refuses_unknown_os_process_identity() {
    let (_tmp, registry) = temp_registry();
    let probe = SocketProbe::from_listeners(
        true,
        vec![make_listener("4242", "node", "alice", "127.0.0.1:4100")],
    );
    let control = MockProcessControl::new(probe, None);

    let err = kill_target_with_control(&registry, "4100", false, &control)
        .expect_err("unverifiable OS process identity must be refused");
    assert!(err.contains("identity could not be verified"));
    assert!(control.signals().is_empty());
}

#[test]
fn test_killer_refuses_listener_vs_os_identity_mismatch() {
    let (_tmp, registry) = temp_registry();
    let probe = SocketProbe::from_listeners(
        true,
        vec![make_listener("4242", "node", "alice", "127.0.0.1:4100")],
    );
    let mismatched_id = make_identity(4242, "postgres", "alice", 1_700_000_000);
    let control = MockProcessControl::new(probe, Some(mismatched_id));

    let err = kill_target_with_control(&registry, "4100", false, &control)
        .expect_err("command mismatch must be refused");
    assert!(err.contains("identity mismatch"));
    assert!(control.signals().is_empty());
}

#[test]
fn test_killer_refuses_ambiguous_ipv4_vs_ipv6_owners() {
    let (_tmp, registry) = temp_registry();
    let ambiguous_probe = SocketProbe::from_listeners(
        true,
        vec![
            make_listener("1001", "node", "alice", "127.0.0.1:4100"),
            make_listener("2002", "python3", "alice", "[::1]:4100"),
        ],
    );
    let control = MockProcessControl::new(
        ambiguous_probe,
        Some(make_identity(1001, "node", "alice", 1_700_000_000)),
    );

    let err = kill_target_with_control(&registry, "4100", false, &control)
        .expect_err("ambiguous IPv4 vs IPv6 ownership must be refused");
    assert!(err.contains("ambiguous ownership"));
    assert!(err.contains("1001"));
    assert!(err.contains("2002"));
    assert!(control.signals().is_empty());
}

#[test]
fn test_killer_refuses_ambiguous_shared_port_owners() {
    let (_tmp, registry) = temp_registry();
    let shared_probe = SocketProbe::from_listeners(
        true,
        vec![
            make_listener("3001", "nginx", "www", "*:4100"),
            make_listener("3002", "nginx", "www", "*:4100"),
        ],
    );
    let control = MockProcessControl::new(
        shared_probe,
        Some(make_identity(3001, "nginx", "www", 1_700_000_000)),
    );

    let err = kill_target_with_control(&registry, "4100", true, &control)
        .expect_err("multiple PIDs sharing a port must be refused even with force");
    assert!(err.contains("ambiguous ownership"));
    assert!(control.signals().is_empty());
}

#[test]
fn test_killer_allows_single_pid_listening_on_both_ipv4_and_ipv6() {
    let (_tmp, registry) = temp_registry();
    let dual_single_pid = SocketProbe::from_listeners(
        true,
        vec![
            make_listener("4242", "node", "alice", "127.0.0.1:4100"),
            make_listener("4242", "node", "alice", "[::1]:4100"),
        ],
    );
    let idle = SocketProbe::from_listeners(false, Vec::new());
    let id = make_identity(4242, "node", "alice", 1_700_000_000);

    // Probe sequence: initial -> pre-SIGTERM revalidation -> post-signal check (idle)
    // Inspect sequence: initial -> pre-SIGTERM revalidation -> poll (exited)
    let control = MockProcessControl::new(idle.clone(), None)
        .with_probes(vec![dual_single_pid.clone(), dual_single_pid, idle])
        .with_inspections(vec![Some(id.clone()), Some(id), None])
        .with_accessibility(vec![SignalOutcome::Delivered, SignalOutcome::NoSuchProcess]);

    let res = kill_target_with_control(&registry, "4100", false, &control)
        .expect("single PID across IPv4+IPv6 should succeed");
    assert_eq!(res.signal_sent, "SIGTERM");
    assert!(res.socket_released);
    assert_eq!(res.pid.as_deref(), Some("4242"));
    assert_eq!(control.signals(), vec![(4242, TerminationSignal::Term)]);
}

#[test]
fn test_killer_resolves_registered_app_name_with_fixture_registry() {
    let (_tmp, registry) = temp_registry();
    let mut apps = CanonicalAppsFile::default();
    apps.apps.insert(
        "demo-api".to_string(),
        CanonicalAppItem {
            port: 4150,
            tunnel: None,
            repo: None,
            description: None,
            worktree: None,
        },
    );
    registry.save_canonical_apps(&apps).unwrap();

    let active = SocketProbe::from_listeners(
        true,
        vec![make_listener("5150", "node", "alice", "[::1]:4150")],
    );
    let idle = SocketProbe::from_listeners(false, Vec::new());
    let id = make_identity(5150, "node", "alice", 1_700_000_000);

    let control = MockProcessControl::new(idle.clone(), None)
        .with_probes(vec![active.clone(), active, idle])
        .with_inspections(vec![Some(id.clone()), Some(id), None])
        .with_accessibility(vec![SignalOutcome::Delivered, SignalOutcome::NoSuchProcess]);

    let res = kill_target_with_control(&registry, "demo-api", false, &control)
        .expect("registered app target should resolve and terminate via fixture control");
    assert_eq!(res.port, 4150);
    assert_eq!(res.signal_sent, "SIGTERM");
    assert!(res.socket_released);
    assert_eq!(control.signals(), vec![(5150, TerminationSignal::Term)]);
}

#[test]
fn test_killer_revalidates_before_sigterm_and_refuses_owner_change() {
    let (_tmp, registry) = temp_registry();
    let initial_probe = SocketProbe::from_listeners(
        true,
        vec![make_listener("4242", "node", "alice", "127.0.0.1:4100")],
    );
    let changed_probe = SocketProbe::from_listeners(
        true,
        vec![make_listener("9999", "python3", "alice", "[::1]:4100")],
    );
    let id = make_identity(4242, "node", "alice", 1_700_000_000);

    let control = MockProcessControl::new(changed_probe.clone(), Some(id.clone()))
        .with_probes(vec![initial_probe, changed_probe])
        .with_inspections(vec![Some(id.clone()), Some(id)]);

    let err = kill_target_with_control(&registry, "4100", false, &control)
        .expect_err("socket owner change before SIGTERM must abort");
    assert!(err.contains("Refusing to send SIGTERM"));
    assert!(err.contains("9999"));
    assert!(control.signals().is_empty());
}

#[test]
fn test_killer_revalidates_before_sigterm_and_refuses_pid_reuse() {
    let (_tmp, registry) = temp_registry();
    let probe = SocketProbe::from_listeners(
        true,
        vec![make_listener("4242", "node", "alice", "127.0.0.1:4100")],
    );
    let original_id = make_identity(4242, "node", "alice", 1_700_000_000);
    let recycled_id = make_identity(4242, "node", "alice", 1_700_000_999);

    let control = MockProcessControl::new(probe.clone(), Some(recycled_id.clone()))
        .with_probes(vec![probe.clone(), probe])
        .with_inspections(vec![Some(original_id), Some(recycled_id)]);

    let err = kill_target_with_control(&registry, "4100", false, &control)
        .expect_err("PID start_time change before SIGTERM must abort");
    assert!(err.contains("process identity changed"));
    assert!(control.signals().is_empty());
}

#[test]
fn test_killer_skips_sigterm_when_socket_released_before_signal() {
    let (_tmp, registry) = temp_registry();
    let initial_probe = SocketProbe::from_listeners(
        true,
        vec![make_listener("4242", "node", "alice", "127.0.0.1:4100")],
    );
    let idle = SocketProbe::from_listeners(false, Vec::new());
    let id = make_identity(4242, "node", "alice", 1_700_000_000);

    let control = MockProcessControl::new(idle.clone(), Some(id.clone()))
        .with_probes(vec![initial_probe, idle])
        .with_inspections(vec![Some(id)]);

    let res = kill_target_with_control(&registry, "4100", false, &control)
        .expect("already-released port should succeed without signaling");
    assert_eq!(res.signal_sent, "NONE");
    assert!(res.socket_released);
    assert!(control.signals().is_empty());
}

#[test]
fn test_killer_revalidates_before_each_signal_during_sigkill_escalation() {
    let (_tmp, registry) = temp_registry();
    let active = SocketProbe::from_listeners(
        true,
        vec![make_listener("4242", "node", "alice", "[::1]:4100")],
    );
    let idle = SocketProbe::from_listeners(false, Vec::new());
    let id = make_identity(4242, "node", "alice", 1_700_000_000);

    // Probes: 1=initial, 2=pre-SIGTERM, 3=pre-SIGKILL, 4=post-SIGKILL(idle)
    // Inspections: 1=initial, 2=pre-SIGTERM, 3..=32=30 polls, 33=pre-SIGKILL, 34=post-SIGKILL(None)
    let mut inspections = vec![Some(id.clone()); 33];
    inspections.push(None);

    let control = MockProcessControl::new(idle.clone(), None)
        .with_probes(vec![active.clone(), active.clone(), active, idle])
        .with_inspections(inspections);

    let res = kill_target_with_control(&registry, "4100", false, &control)
        .expect("revalidated SIGTERM -> SIGKILL escalation should succeed");
    assert_eq!(res.signal_sent, "SIGKILL");
    assert!(res.socket_released);
    assert_eq!(
        control.signals(),
        vec![
            (4242, TerminationSignal::Term),
            (4242, TerminationSignal::Kill)
        ]
    );

    // Verify a Probe and Inspect occurred right before SIGTERM and right before SIGKILL
    let events = control.events();
    let term_idx = events
        .iter()
        .position(|e| *e == ControlEvent::Signal(4242, TerminationSignal::Term))
        .expect("SIGTERM event");
    let kill_idx = events
        .iter()
        .position(|e| *e == ControlEvent::Signal(4242, TerminationSignal::Kill))
        .expect("SIGKILL event");

    assert!(events[..term_idx].contains(&ControlEvent::Probe(4100)));
    assert!(events[..term_idx].contains(&ControlEvent::Inspect(4242)));
    assert!(events[term_idx + 1..kill_idx].contains(&ControlEvent::Probe(4100)));
    assert!(events[term_idx + 1..kill_idx].contains(&ControlEvent::Inspect(4242)));
}

#[test]
fn test_killer_refuses_sigkill_when_port_owner_changes_after_sigterm() {
    let (_tmp, registry) = temp_registry();
    let active = SocketProbe::from_listeners(
        true,
        vec![make_listener("4242", "node", "alice", "127.0.0.1:4100")],
    );
    let hijacked = SocketProbe::from_listeners(
        true,
        vec![make_listener("7777", "ruby", "alice", "127.0.0.1:4100")],
    );
    let id = make_identity(4242, "node", "alice", 1_700_000_000);

    // Probes: 1=initial(4242), 2=pre-SIGTERM(4242), 3=pre-SIGKILL(7777!)
    let control = MockProcessControl::new(hijacked.clone(), Some(id.clone())).with_probes(vec![
        active.clone(),
        active,
        hijacked,
    ]);

    let err = kill_target_with_control(&registry, "4100", false, &control)
        .expect_err("port owner change before SIGKILL must refuse escalation");
    assert!(err.contains("Refusing to send SIGKILL"));
    assert!(err.contains("7777"));
    assert_eq!(control.signals(), vec![(4242, TerminationSignal::Term)]);
}

#[test]
fn test_killer_stops_without_sigkill_when_pid_recycled_after_sigterm() {
    let (_tmp, registry) = temp_registry();
    let active = SocketProbe::from_listeners(
        true,
        vec![make_listener("4242", "node", "alice", "127.0.0.1:4100")],
    );
    let idle = SocketProbe::from_listeners(false, Vec::new());
    let original_id = make_identity(4242, "node", "alice", 1_700_000_000);
    let recycled_id = make_identity(4242, "postgres", "alice", 1_700_000_555);

    // Inspections: 1=initial(original), 2=pre-SIGTERM(original), 3=poll(recycled -> original died!)
    let control = MockProcessControl::new(idle.clone(), Some(recycled_id.clone()))
        .with_probes(vec![active.clone(), active, idle])
        .with_inspections(vec![
            Some(original_id.clone()),
            Some(original_id),
            Some(recycled_id),
        ]);

    let res = kill_target_with_control(&registry, "4100", false, &control)
        .expect("recycled PID means original exited; must not SIGKILL recycled PID");
    assert_eq!(res.signal_sent, "SIGTERM");
    assert!(res.socket_released);
    assert_eq!(control.signals(), vec![(4242, TerminationSignal::Term)]);
}

#[test]
fn test_killer_skips_sigkill_when_socket_already_released_after_sigterm() {
    let (_tmp, registry) = temp_registry();
    let active = SocketProbe::from_listeners(
        true,
        vec![make_listener("4242", "node", "alice", "127.0.0.1:4100")],
    );
    let idle = SocketProbe::from_listeners(false, Vec::new());
    let id = make_identity(4242, "node", "alice", 1_700_000_000);

    // Process still alive after 30 polls, but pre-SIGKILL probe sees socket released
    let control = MockProcessControl::new(idle.clone(), Some(id)).with_probes(vec![
        active.clone(),
        active,
        idle,
    ]);

    let res = kill_target_with_control(&registry, "4100", false, &control)
        .expect("socket already released before SIGKILL should not escalate");
    assert_eq!(res.signal_sent, "SIGTERM");
    assert!(res.socket_released);
    assert_eq!(control.signals(), vec![(4242, TerminationSignal::Term)]);
}

#[test]
fn test_killer_guardrails_reject_non_positive_pid_and_sensitive_ports() {
    let (_tmp, registry) = temp_registry();

    // Sensitive port blocked without force
    let idle = SocketProbe::from_listeners(false, Vec::new());
    let control_sens = MockProcessControl::new(idle, None);
    let err = kill_target_with_control(&registry, "22", false, &control_sens)
        .expect_err("sensitive port must be blocked");
    assert!(err.contains("SECURITY GUARDRAIL"));
    assert!(control_sens.signals().is_empty());

    // PID 0 blocked even with force=true
    let zero_probe = SocketProbe::from_listeners(
        true,
        vec![make_listener("0", "kernel", "root", "127.0.0.1:4100")],
    );
    let control_zero = MockProcessControl::new(zero_probe, None);
    let err_zero = kill_target_with_control(&registry, "4100", true, &control_zero)
        .expect_err("PID 0 must always be refused");
    assert!(err_zero.contains("SECURITY GUARDRAIL"));
    assert!(control_zero.signals().is_empty());

    // PID 1 blocked without force
    let pid1_probe = SocketProbe::from_listeners(
        true,
        vec![make_listener("1", "launchd", "root", "127.0.0.1:4100")],
    );
    let control_pid1 = MockProcessControl::new(pid1_probe, None);
    let err_pid1 = kill_target_with_control(&registry, "4100", false, &control_pid1)
        .expect_err("PID 1 must be refused without force");
    assert!(err_pid1.contains("SECURITY GUARDRAIL"));
    assert!(control_pid1.signals().is_empty());
}

// ============================================================================
// 4. Doctor rogue scan alignment to DEFAULT_PORT_RANGE & multi-listener hijacks
// ============================================================================

#[test]
fn test_doctor_rogue_scan_covers_full_allocation_range_with_fixtures() {
    let (_tmp, registry) = temp_registry();

    // Register one app at 4200 inside DEFAULT_PORT_RANGE
    let mut apps = CanonicalAppsFile::default();
    apps.apps.insert(
        "registered-app".to_string(),
        CanonicalAppItem {
            port: 4200,
            tunnel: None,
            repo: None,
            description: None,
            worktree: None,
        },
    );
    registry.save_canonical_apps(&apps).unwrap();

    let mut probes: BTreeMap<u16, SocketProbe> = BTreeMap::new();
    // Out-of-range below
    probes.insert(
        3999,
        SocketProbe::from_listeners(
            true,
            vec![make_listener("100", "below", "alice", "127.0.0.1:3999")],
        ),
    );
    // Start of allocation range (rogue)
    probes.insert(
        DEFAULT_PORT_RANGE.0,
        SocketProbe::from_listeners(
            true,
            vec![make_listener(
                "101",
                "start-rogue",
                "alice",
                "127.0.0.1:4000",
            )],
        ),
    );
    // Registered port (must NOT be flagged as rogue)
    probes.insert(
        4200,
        SocketProbe::from_listeners(
            true,
            vec![make_listener("102", "node", "alice", "127.0.0.1:4200")],
        ),
    );
    // Beyond legacy 4050 cap: IPv6-only rogue at 4777
    probes.insert(
        4777,
        SocketProbe::from_listeners(
            true,
            vec![make_listener("103", "ipv6-rogue", "alice", "[::1]:4777")],
        ),
    );
    // Ambiguous multi-PID rogue at 4888
    probes.insert(
        4888,
        SocketProbe::from_listeners(
            true,
            vec![
                make_listener("104", "node", "alice", "127.0.0.1:4888"),
                make_listener("105", "python3", "alice", "[::1]:4888"),
            ],
        ),
    );
    // End of allocation range (rogue at 4999)
    probes.insert(
        DEFAULT_PORT_RANGE.1,
        SocketProbe::from_listeners(
            true,
            vec![make_listener("106", "end-rogue", "alice", "*:4999")],
        ),
    );
    // Out-of-range above
    probes.insert(
        5000,
        SocketProbe::from_listeners(
            true,
            vec![make_listener("107", "above", "alice", "127.0.0.1:5000")],
        ),
    );

    let doctor = DoctorEngine::new(&registry);
    let mut issues: Vec<DiagnosticIssue> = Vec::new();
    doctor.check_rogue_ports_from_probes(&probes, &mut issues);

    assert_eq!(issues.len(), 4, "Expected 4 rogue ports, got: {:?}", issues);
    assert!(issues[0].description.contains("4000"));
    assert!(issues[1].description.contains("4777"));
    assert!(issues[2].description.contains("4888"));
    assert!(issues[2].description.contains("104"));
    assert!(issues[2].description.contains("105"));
    assert!(issues[3].description.contains("4999"));
}

#[test]
fn test_doctor_port_hijack_inspects_all_listeners_and_deduplicates_dual_stack() {
    let (_tmp, registry) = temp_registry();

    let mut apps = CanonicalAppsFile::default();
    apps.apps.insert(
        "web-app".to_string(),
        CanonicalAppItem {
            port: 4321,
            tunnel: None,
            repo: None,
            description: None,
            worktree: None,
        },
    );
    registry.save_canonical_apps(&apps).unwrap();

    let doctor = DoctorEngine::new(&registry);
    let mut issues: Vec<DiagnosticIssue> = Vec::new();

    // Ambiguous port where node is on IPv6 and docker-proxy is on IPv4+IPv6 (top-level command is None!)
    let fixture_probe = SocketProbe::from_listeners(
        true,
        vec![
            make_listener("5001", "node", "alice", "[::1]:4321"),
            make_listener("5002", "docker-proxy", "root", "0.0.0.0:4321"),
            make_listener("5002", "docker-proxy", "root", "[::]:4321"),
        ],
    );
    assert_eq!(fixture_probe.command, None);

    doctor.check_port_hijacks_with(|_| fixture_probe.clone(), &mut issues);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].category, "Potential Hijack");
    assert!(issues[0].description.contains("5002"));
}

#[test]
fn test_probe_port_range_allocation_scan_is_performant() {
    let started = Instant::now();
    let _probes = probe_port_range(DEFAULT_PORT_RANGE.0, DEFAULT_PORT_RANGE.1);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(3),
        "Batched allocation range scan took too long: {:?}",
        elapsed
    );
}

// ============================================================================
// 5. Partial lsof error rejection & unknown PID retention regressions
// ============================================================================

#[test]
fn test_parse_lsof_output_rejects_nonzero_exit_with_partial_stdout() {
    let partial_stdout = "\
p4242
cnode
Lalice
f20
n127.0.0.1:4100
TST=LISTEN
";
    assert_eq!(
        parse_lsof_output(false, partial_stdout, Some(4100)),
        None,
        "non-zero lsof exit status must reject partial stdout for ownership"
    );

    let accepted = parse_lsof_output(true, partial_stdout, Some(4100))
        .expect("zero exit status should parse stdout");
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].pid, "4242");
}

#[cfg(unix)]
#[test]
fn test_cli_check_rejects_nonzero_lsof_partial_stdout_for_ownership() {
    use std::os::unix::fs::PermissionsExt;

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral loopback");
    let port = listener.local_addr().unwrap().port();

    let tmp = tempdir().expect("create tempdir");
    let fake_bin = tmp.path().join("bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let fake_lsof = fake_bin.join("lsof");
    std::fs::write(
        &fake_lsof,
        format!(
            "#!/bin/sh\nprintf 'p99999\\ncfakeproc\\nLalice\\nf20\\nn127.0.0.1:{}\\nTST=LISTEN\\n'\nexit 1\n",
            port
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake_lsof, std::fs::Permissions::from_mode(0o700)).unwrap();

    let out = assert_cmd::Command::cargo_bin("portctl")
        .unwrap()
        .env("PATH", &fake_bin)
        .env("PORTCTL_CONFIG_DIR", tmp.path().join("config"))
        .env("PORTCTL_REGISTRY_DIR", tmp.path().join("registry"))
        .args(["check", &port.to_string(), "--json"])
        .output()
        .expect("run portctl check");

    drop(listener);

    assert!(out.status.success());
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from portctl check");
    assert_eq!(json["port"], port);
    assert_eq!(json["is_listening"], true);
    assert!(
        json["pid"].is_null(),
        "nonzero lsof partial stdout must not attribute ownership: {}",
        json
    );
    assert!(
        json["listeners"].as_array().unwrap().is_empty(),
        "nonzero lsof partial stdout must yield empty listeners: {}",
        json
    );
}

#[test]
fn test_parse_lsof_fields_retains_unknown_pid_records_alongside_valid_pid() {
    // Mixed valid PID + unknown ('?'), empty, invalid, and missing-p listener records
    let fixture = "\
f10
n127.0.0.1:4100
TST=LISTEN
p4242
cnode
Lalice
f20
n127.0.0.1:4100
TST=LISTEN
p?
crootproc
Lroot
f21
n[::1]:4100
TST=LISTEN
p
cemptyproc
f22
tIPv4
n*:4100
TST=LISTEN
p-7
cbadproc
f23
tIPv6
n*:4100
TST=LISTEN
";
    let listeners = parse_lsof_listeners(fixture, Some(4100));
    assert_eq!(
        listeners.len(),
        5,
        "all unknown PID records must be retained alongside valid PID: {:?}",
        listeners
    );
    assert!(listeners
        .iter()
        .any(|l| l.pid == "4242" && l.address == "127.0.0.1:4100"));
    assert_eq!(listeners.iter().filter(|l| l.pid == "?").count(), 4);

    let probe = SocketProbe::from_listeners(true, listeners);
    assert!(probe.is_listening);
    assert_eq!(probe.pid, None);
    assert_eq!(probe.command, None);
    assert_eq!(probe.user, None);
    assert!(probe.has_ambiguous_owners());
}

#[test]
fn test_parse_lsof_tabular_retains_unknown_pid_records_alongside_valid_pid() {
    let fixture = "\
COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
node     1001   alice  21u  IPv4 0x1111      0t0  TCP 127.0.0.1:4400 (LISTEN)
unknown     ?   root    7u  IPv6 0x2222      0t0  TCP [::1]:4400 (LISTEN)
";
    let listeners = parse_lsof_listeners(fixture, Some(4400));
    assert_eq!(listeners.len(), 2);
    assert_eq!(listeners[0].pid, "1001");
    assert_eq!(listeners[1].pid, "?");
    assert_eq!(listeners[1].address, "[::1]:4400");

    let probe = SocketProbe::from_listeners(true, listeners);
    assert!(probe.is_listening);
    assert_eq!(probe.pid, None);
    assert!(probe.has_ambiguous_owners());
}

#[test]
fn test_killer_refuses_mixed_valid_and_unknown_lsof_owners_even_with_force() {
    let (_tmp, registry) = temp_registry();

    // Parse raw lsof -F output mixing a valid owner with an unknown-PID owner on the same port
    let lsof_stdout = "\
p4242
cnode
Lalice
f20
n127.0.0.1:4100
TST=LISTEN
p?
cprivproc
Lroot
f21
n[::1]:4100
TST=LISTEN
";
    let listeners = parse_lsof_output(true, lsof_stdout, Some(4100))
        .expect("valid lsof exit should parse listeners");
    let mixed_probe = SocketProbe::from_listeners(true, listeners);
    assert_eq!(mixed_probe.pid, None);
    assert_eq!(mixed_probe.listeners.len(), 2);

    let valid_id = make_identity(4242, "node", "alice", 1_700_000_000);

    // Without --force: must refuse and send zero signals
    let control_normal = MockProcessControl::new(mixed_probe.clone(), Some(valid_id.clone()));
    let err_normal = kill_target_with_control(&registry, "4100", false, &control_normal)
        .expect_err("mixed valid+unknown ownership must be refused");
    assert!(err_normal.contains("unknown or invalid PID"));
    assert!(control_normal.signals().is_empty());

    // With --force: must STILL refuse and send zero signals
    let control_force = MockProcessControl::new(mixed_probe, Some(valid_id.clone()));
    let err_force = kill_target_with_control(&registry, "4100", true, &control_force)
        .expect_err("mixed valid+unknown ownership must be refused even with --force");
    assert!(err_force.contains("unknown or invalid PID"));
    assert!(control_force.signals().is_empty());

    // Nonzero lsof fallback (unknown owner, empty listeners) must also refuse even with --force
    assert_eq!(parse_lsof_output(false, lsof_stdout, Some(4100)), None);
    let fallback_probe = SocketProbe::from_listeners(true, Vec::new());
    let control_fallback = MockProcessControl::new(fallback_probe, Some(valid_id));
    let err_fallback = kill_target_with_control(&registry, "4100", true, &control_fallback)
        .expect_err("nonzero lsof fallback probe must be refused even with --force");
    assert!(err_fallback.contains("could not be determined"));
    assert!(control_fallback.signals().is_empty());
}
