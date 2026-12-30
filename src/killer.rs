use std::time::Duration;

use crate::constants::get_sensitive_ports;
use crate::probe::{probe_port, Listener, SocketProbe};
use crate::registry::PortRegistry;

#[derive(Debug, Clone)]
pub struct KillResult {
    pub target: String,
    pub port: u16,
    pub pid: Option<String>,
    pub process_name: Option<String>,
    pub signal_sent: &'static str,
    pub socket_released: bool,
    pub in_time_wait: bool,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationSignal {
    Term,
    Kill,
}

impl TerminationSignal {
    fn as_str(self) -> &'static str {
        match self {
            TerminationSignal::Term => "SIGTERM",
            TerminationSignal::Kill => "SIGKILL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalOutcome {
    Delivered,
    NoSuchProcess,
    PermissionDenied,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: i32,
    pub command: String,
    pub user: String,
    pub start_time: Option<u64>,
}

pub trait ProcessControl {
    fn probe_port(&self, port: u16) -> SocketProbe;
    fn inspect_process(&self, pid: i32) -> Option<ProcessIdentity>;
    fn is_process_accessible(&self, pid: i32) -> SignalOutcome;
    fn send_signal(&self, pid: i32, signal: TerminationSignal) -> SignalOutcome;
    fn sleep(&self, duration: Duration);
}

struct OsProcessControl;

impl ProcessControl for OsProcessControl {
    fn probe_port(&self, port: u16) -> SocketProbe {
        probe_port(port)
    }

    fn inspect_process(&self, pid: i32) -> Option<ProcessIdentity> {
        if pid <= 0 {
            return None;
        }

        let sys_pid = sysinfo::Pid::from_u32(pid as u32);
        let mut system = sysinfo::System::new().ok()?;
        let refresh =
            sysinfo::ProcessRefreshKind::nothing().with_user(sysinfo::UpdateKind::OnlyIfNotSet);
        if system.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[sys_pid]),
            true,
            refresh,
        ) == 0
        {
            return None;
        }

        let process = system.process(sys_pid)?;
        if process.status() == sysinfo::ProcessStatus::Zombie {
            return None;
        }

        let command = process.name().to_string_lossy().into_owned();
        let start_time = match process.start_time() {
            0 => None,
            ts => Some(ts),
        };
        let user = if let Some(uid) = process.user_id() {
            sysinfo::Users::new_with_refreshed_list()
                .ok()
                .and_then(|users| users.get_user_by_id(uid).map(|u| u.name().to_string()))
                .unwrap_or_else(|| uid.to_string())
        } else {
            String::new()
        };

        Some(ProcessIdentity {
            pid,
            command,
            user,
            start_time,
        })
    }

    #[cfg(unix)]
    fn is_process_accessible(&self, pid: i32) -> SignalOutcome {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            SignalOutcome::Delivered
        } else {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EPERM) => SignalOutcome::PermissionDenied,
                Some(libc::ESRCH) => SignalOutcome::NoSuchProcess,
                _ => SignalOutcome::NoSuchProcess,
            }
        }
    }

    #[cfg(not(unix))]
    fn is_process_accessible(&self, pid: i32) -> SignalOutcome {
        if self.inspect_process(pid).is_some() {
            SignalOutcome::Delivered
        } else {
            SignalOutcome::NoSuchProcess
        }
    }

    #[cfg(unix)]
    fn send_signal(&self, pid: i32, signal: TerminationSignal) -> SignalOutcome {
        let sig = match signal {
            TerminationSignal::Term => libc::SIGTERM,
            TerminationSignal::Kill => libc::SIGKILL,
        };
        let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
        if rc == 0 {
            SignalOutcome::Delivered
        } else {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EPERM) => SignalOutcome::PermissionDenied,
                Some(libc::ESRCH) => SignalOutcome::NoSuchProcess,
                _ => SignalOutcome::NoSuchProcess,
            }
        }
    }

    #[cfg(not(unix))]
    fn send_signal(&self, pid: i32, _signal: TerminationSignal) -> SignalOutcome {
        use std::process::Command;

        match Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output()
        {
            Ok(out) if out.status.success() => SignalOutcome::Delivered,
            Ok(_) => SignalOutcome::PermissionDenied,
            Err(_) => SignalOutcome::NoSuchProcess,
        }
    }

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

pub fn kill_target(
    registry: &PortRegistry,
    target: &str,
    force: bool,
) -> Result<KillResult, String> {
    kill_target_with_control(registry, target, force, &OsProcessControl)
}

pub fn kill_target_with_control<C: ProcessControl>(
    registry: &PortRegistry,
    target: &str,
    force: bool,
    control: &C,
) -> Result<KillResult, String> {
    // 1. Resolve target to port number
    let (port, app_display) = if let Ok(parsed_port) = target.parse::<u16>() {
        (parsed_port, format!("port {}", parsed_port))
    } else if let Some(entry) = registry.find_by_name(target) {
        (
            entry.port,
            format!("app '{}' (port {})", target, entry.port),
        )
    } else {
        return Err(format!(
            "Target '{}' is neither an active port number nor a registered application.",
            target
        ));
    };

    // 2. Security guardrail: sensitive port blacklist
    let sensitive = get_sensitive_ports();
    if sensitive.contains(&port) && !force {
        return Err(format!(
            "[SECURITY GUARDRAIL] Port {} is in the sensitive/system blacklist. Use '--force' if you intentionally wish to terminate this process.",
            port
        ));
    }

    // 3. Inspect socket and verify unambiguous owning PID
    let probe = control.probe_port(port);
    if !probe.is_listening {
        return Ok(KillResult {
            target: target.to_string(),
            port,
            pid: None,
            process_name: None,
            signal_sent: "NONE",
            socket_released: true,
            in_time_wait: false,
            message: format!("Port {} is already idle (no process listening).", port),
        });
    }

    let listener = resolve_unique_listener(port, target, &probe)?;
    let pid: i32 = listener
        .pid
        .trim()
        .parse()
        .map_err(|_| format!("Invalid PID '{}' returned by process probe.", listener.pid))?;

    // Always refuse non-positive PIDs (0 targets process group, -1 targets all processes)
    if pid <= 0 {
        return Err(format!(
            "[SECURITY GUARDRAIL] Refusing to terminate invalid PID {}.",
            pid
        ));
    }

    // Refuse to kill PID 1 unless forced
    if pid == 1 && !force {
        return Err(format!(
            "[SECURITY GUARDRAIL] Refusing to terminate root process with PID {}. Use '--force' to override.",
            pid
        ));
    }

    // Capture and verify baseline OS process identity
    let baseline = control.inspect_process(pid).ok_or_else(|| {
        format!(
            "Refusing to terminate PID {} on port {}: owning process identity could not be verified.",
            pid, port
        )
    })?;

    if !identity_matches_probe(&probe, &baseline) {
        return Err(format!(
            "Refusing to terminate PID {} on port {}: process identity mismatch (socket reported '{}'/'{}', OS reports '{}'/'{}').",
            pid, port, listener.command, listener.user, baseline.command, baseline.user
        ));
    }

    // 4. Terminate process with revalidation before each signal (SIGTERM -> 3000ms -> SIGKILL)
    terminate_process_with_control(&baseline, port, target, &app_display, control)
}

fn resolve_unique_listener(
    port: u16,
    target: &str,
    probe: &SocketProbe,
) -> Result<Listener, String> {
    if probe.listeners.is_empty() {
        return Err(format!(
            "Port {} is actively listening, but its owning PID could not be determined. Run with elevated privileges: 'sudo portctl kill {}'",
            port, target
        ));
    }

    let mut distinct_pids: Vec<String> = Vec::new();
    let mut representative: Option<Listener> = None;

    for listener in &probe.listeners {
        let pid_trimmed = listener.pid.trim();
        if pid_trimmed.is_empty() || pid_trimmed == "?" || pid_trimmed.parse::<i32>().is_err() {
            return Err(format!(
                "Refusing to terminate port {}: listener on '{}' has unknown or invalid PID '{}'.",
                port, listener.address, listener.pid
            ));
        }

        if !distinct_pids.iter().any(|p| p == pid_trimmed) {
            distinct_pids.push(pid_trimmed.to_string());
        }
        if representative.is_none() {
            representative = Some(listener.clone());
        }
    }

    if distinct_pids.len() > 1 {
        let details: Vec<String> = probe
            .listeners
            .iter()
            .map(|l| format!("PID {} ('{}' @ {})", l.pid, l.command, l.address))
            .collect();
        return Err(format!(
            "Refusing to terminate port {}: ambiguous ownership across multiple processes ({}). Terminate the intended PID manually.",
            port,
            details.join(", ")
        ));
    }

    representative.ok_or_else(|| {
        format!(
            "Port {} is actively listening, but its owning PID could not be determined. Run with elevated privileges: 'sudo portctl kill {}'",
            port, target
        )
    })
}

fn identity_matches_listener(listener: &Listener, identity: &ProcessIdentity) -> bool {
    if listener.pid.trim().parse::<i32>().ok() != Some(identity.pid) {
        return false;
    }

    let l_cmd = listener.command.trim();
    let i_cmd = identity.command.trim();
    if l_cmd.is_empty() || l_cmd == "?" || i_cmd.is_empty() || i_cmd == "?" {
        return false;
    }

    let l_lower = l_cmd.to_lowercase();
    let i_lower = i_cmd.to_lowercase();
    let cmd_matches = l_lower == i_lower
        || (l_lower.len() >= 9 && i_lower.starts_with(&l_lower))
        || (i_lower.len() >= 9 && l_lower.starts_with(&i_lower));
    if !cmd_matches {
        return false;
    }

    let l_user = listener.user.trim();
    let i_user = identity.user.trim();
    if l_user.is_empty() || l_user == "?" || i_user.is_empty() || i_user == "?" {
        return false;
    }

    let l_is_numeric = l_user.chars().all(|c| c.is_ascii_digit());
    let i_is_numeric = i_user.chars().all(|c| c.is_ascii_digit());
    l_is_numeric != i_is_numeric || l_user == i_user
}

fn identity_matches_probe(probe: &SocketProbe, identity: &ProcessIdentity) -> bool {
    !probe.listeners.is_empty()
        && probe
            .listeners
            .iter()
            .all(|listener| identity_matches_listener(listener, identity))
}

enum Revalidation {
    Confirmed,
    SocketReleased,
    ProcessExited,
}

fn revalidate_before_signal<C: ProcessControl>(
    port: u16,
    target: &str,
    baseline: &ProcessIdentity,
    signal: TerminationSignal,
    control: &C,
) -> Result<Revalidation, String> {
    let reprobe = control.probe_port(port);
    if !reprobe.is_listening {
        return Ok(Revalidation::SocketReleased);
    }

    let listener = resolve_unique_listener(port, target, &reprobe).map_err(|e| {
        format!(
            "Refusing to send {} to PID {}: {}",
            signal.as_str(),
            baseline.pid,
            e
        )
    })?;

    let expected_pid = baseline.pid.to_string();
    if listener.pid.trim() != expected_pid {
        return Err(format!(
            "Refusing to send {} to PID {}: port {} ownership changed to PID {} ('{}' @ {}).",
            signal.as_str(),
            baseline.pid,
            port,
            listener.pid,
            listener.command,
            listener.address
        ));
    }

    let Some(current_identity) = control.inspect_process(baseline.pid) else {
        return Ok(Revalidation::ProcessExited);
    };

    if current_identity != *baseline || !identity_matches_probe(&reprobe, &current_identity) {
        return Err(format!(
            "Refusing to send {} to PID {}: process identity changed before signaling (expected '{}'/'{}', found '{}'/'{}').",
            signal.as_str(),
            baseline.pid,
            baseline.command,
            baseline.user,
            current_identity.command,
            current_identity.user
        ));
    }

    Ok(Revalidation::Confirmed)
}

fn process_still_matches<C: ProcessControl>(baseline: &ProcessIdentity, control: &C) -> bool {
    if matches!(
        control.is_process_accessible(baseline.pid),
        SignalOutcome::NoSuchProcess
    ) {
        return false;
    }

    match control.inspect_process(baseline.pid) {
        Some(current) => current == *baseline,
        None => false,
    }
}

fn terminate_process_with_control<C: ProcessControl>(
    baseline: &ProcessIdentity,
    port: u16,
    target: &str,
    app_display: &str,
    control: &C,
) -> Result<KillResult, String> {
    let pid = baseline.pid;
    let cmd_name = baseline.command.as_str();

    // Check if process is accessible
    match control.is_process_accessible(pid) {
        SignalOutcome::PermissionDenied => {
            return Err(format!(
                "Permission denied attempting to terminate PID {} (process '{}'). Run with elevated privileges: 'sudo portctl kill {}'",
                pid, cmd_name, target
            ));
        }
        SignalOutcome::NoSuchProcess => {
            let post_probe = control.probe_port(port);
            if !post_probe.is_listening {
                return Ok(KillResult {
                    target: target.to_string(),
                    port,
                    pid: Some(pid.to_string()),
                    process_name: Some(cmd_name.to_string()),
                    signal_sent: "NONE",
                    socket_released: true,
                    in_time_wait: false,
                    message: format!(
                        "Process PID {} ('{}') already exited. Socket {} is free.",
                        pid, cmd_name, port
                    ),
                });
            }
            return Err(format!(
                "Refusing to terminate PID {}: process exited while port {} remains occupied.",
                pid, port
            ));
        }
        SignalOutcome::Delivered => {}
    }

    // Revalidate socket ownership and process identity right before SIGTERM
    match revalidate_before_signal(port, target, baseline, TerminationSignal::Term, control)? {
        Revalidation::SocketReleased => {
            return Ok(KillResult {
                target: target.to_string(),
                port,
                pid: Some(pid.to_string()),
                process_name: Some(cmd_name.to_string()),
                signal_sent: "NONE",
                socket_released: true,
                in_time_wait: false,
                message: format!(
                    "Port {} became idle before signaling PID {} ('{}').",
                    port, pid, cmd_name
                ),
            });
        }
        Revalidation::ProcessExited => {
            let post_probe = control.probe_port(port);
            let socket_released = !post_probe.is_listening;
            return Ok(KillResult {
                target: target.to_string(),
                port,
                pid: Some(pid.to_string()),
                process_name: Some(cmd_name.to_string()),
                signal_sent: "NONE",
                socket_released,
                in_time_wait: !socket_released,
                message: if socket_released {
                    format!(
                        "Process PID {} ('{}') exited before signaling. Socket {} is free.",
                        pid, cmd_name, port
                    )
                } else {
                    format!(
                        "Process PID {} ('{}') exited before signaling, but socket {} remains occupied.",
                        pid, cmd_name, port
                    )
                },
            });
        }
        Revalidation::Confirmed => {}
    }

    // Send SIGTERM
    let mut is_dead = false;
    match control.send_signal(pid, TerminationSignal::Term) {
        SignalOutcome::PermissionDenied => {
            return Err(format!(
                "Permission denied attempting to terminate PID {} (process '{}'). Run with elevated privileges: 'sudo portctl kill {}'",
                pid, cmd_name, target
            ));
        }
        SignalOutcome::NoSuchProcess => {
            is_dead = true;
        }
        SignalOutcome::Delivered => {}
    }

    let mut signal_sent = "SIGTERM";

    // Poll every 100ms up to 3000ms (30 attempts)
    if !is_dead {
        for _ in 0..30 {
            if !process_still_matches(baseline, control) {
                is_dead = true;
                break;
            }
            control.sleep(Duration::from_millis(100));
        }
    }

    // If still alive, revalidate socket & process identity again before escalating to SIGKILL
    if !is_dead {
        match revalidate_before_signal(port, target, baseline, TerminationSignal::Kill, control)? {
            Revalidation::SocketReleased => {
                return Ok(KillResult {
                    target: target.to_string(),
                    port,
                    pid: Some(pid.to_string()),
                    process_name: Some(cmd_name.to_string()),
                    signal_sent,
                    socket_released: true,
                    in_time_wait: false,
                    message: format!(
                        "Successfully terminated PID {} ('{}') on {}. Socket is free.",
                        pid, cmd_name, app_display
                    ),
                });
            }
            Revalidation::ProcessExited => {
                is_dead = true;
            }
            Revalidation::Confirmed => match control.send_signal(pid, TerminationSignal::Kill) {
                SignalOutcome::PermissionDenied => {
                    return Err(format!(
                            "Permission denied attempting to terminate PID {} (process '{}'). Run with elevated privileges: 'sudo portctl kill {}'",
                            pid, cmd_name, target
                        ));
                }
                SignalOutcome::NoSuchProcess => {
                    is_dead = true;
                }
                SignalOutcome::Delivered => {
                    signal_sent = "SIGKILL";
                    control.sleep(Duration::from_millis(200));
                    if !process_still_matches(baseline, control) {
                        is_dead = true;
                    }
                }
            },
        }
    }

    // Verify socket availability
    let post_probe = control.probe_port(port);
    let socket_released = !post_probe.is_listening;
    let in_time_wait = is_dead && !socket_released;

    let message = if socket_released {
        format!(
            "Successfully terminated PID {} ('{}') on {}. Socket is free.",
            pid, cmd_name, app_display
        )
    } else if in_time_wait {
        format!(
            "Process PID {} ('{}') terminated. Socket {} is in TIME_WAIT and will be reclaimed by the OS kernel.",
            pid, cmd_name, port
        )
    } else {
        format!(
            "Signal {} sent to PID {}, but socket {} remains occupied.",
            signal_sent, pid, port
        )
    };

    Ok(KillResult {
        target: target.to_string(),
        port,
        pid: Some(pid.to_string()),
        process_name: Some(cmd_name.to_string()),
        signal_sent,
        socket_released,
        in_time_wait,
        message,
    })
}
