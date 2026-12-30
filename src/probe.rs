use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
#[cfg(not(unix))]
use std::net::TcpListener;
use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listener {
    pub pid: String,
    pub command: String,
    pub user: String,
    pub address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SocketProbe {
    pub is_listening: bool,
    pub pid: Option<String>,
    pub command: Option<String>,
    pub user: Option<String>,
    pub listeners: Vec<Listener>,
}

impl SocketProbe {
    pub fn from_listeners(is_listening: bool, listeners: Vec<Listener>) -> Self {
        let listening = is_listening || !listeners.is_empty();
        let all_valid =
            !listeners.is_empty() && listeners.iter().all(|l| is_valid_pid(l.pid.trim()));
        let unique_pids = collect_unique_pids(&listeners);

        let (pid, command, user) = if all_valid && unique_pids.len() == 1 {
            let first = &listeners[0];
            (
                Some(first.pid.clone()),
                (!first.command.is_empty()).then(|| first.command.clone()),
                (!first.user.is_empty()).then(|| first.user.clone()),
            )
        } else {
            (None, None, None)
        };

        SocketProbe {
            is_listening: listening,
            pid,
            command,
            user,
            listeners,
        }
    }

    pub fn unique_pids(&self) -> Vec<String> {
        let from_listeners = collect_unique_pids(&self.listeners);
        if !from_listeners.is_empty() {
            return from_listeners;
        }
        if let Some(ref pid) = self.pid {
            let trimmed = pid.trim();
            if is_valid_pid(trimmed) {
                return vec![trimmed.to_string()];
            }
        }
        Vec::new()
    }

    pub fn has_ambiguous_owners(&self) -> bool {
        let unique = self.unique_pids();
        unique.len() > 1
            || (!unique.is_empty() && self.listeners.iter().any(|l| !is_valid_pid(l.pid.trim())))
    }
}

fn collect_unique_pids(listeners: &[Listener]) -> Vec<String> {
    let mut pids = Vec::new();
    for listener in listeners {
        let trimmed = listener.pid.trim();
        if is_valid_pid(trimmed) && !pids.iter().any(|p| p == trimmed) {
            pids.push(trimmed.to_string());
        }
    }
    pids
}

#[derive(Debug, Clone, Serialize)]
pub struct WaitResult {
    pub port: u16,
    pub mode: String,
    pub ready: bool,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone)]
pub enum WaitError {
    Timeout {
        port: u16,
        timeout_secs: u64,
        elapsed_ms: u128,
    },
    InvalidMode(String),
}

impl std::fmt::Display for WaitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WaitError::Timeout {
                port,
                timeout_secs,
                elapsed_ms,
            } => write!(
                f,
                "Timeout: Port {} was not ready within {}s (waited {}ms)",
                port, timeout_secs, elapsed_ms
            ),
            WaitError::InvalidMode(mode) => write!(
                f,
                "Invalid probe mode '{}'. Supported modes: tcp, http",
                mode
            ),
        }
    }
}

impl std::error::Error for WaitError {}

fn remaining_before(deadline: Option<Instant>) -> Option<Duration> {
    match deadline {
        Some(dl) => dl
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero()),
        None => Some(Duration::MAX),
    }
}

pub fn wait_for_port(
    port: u16,
    mode: &str,
    path: &str,
    timeout_secs: u64,
    interval_ms: u64,
) -> Result<WaitResult, WaitError> {
    let mode_lower = mode.to_lowercase();
    if mode_lower != "tcp" && mode_lower != "http" {
        return Err(WaitError::InvalidMode(mode.to_string()));
    }

    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs);
    let deadline = start.checked_add(timeout);
    let interval = Duration::from_millis(interval_ms.max(10));
    let addrs: [SocketAddr; 2] = [
        SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
    ];

    let make_timeout_err = || WaitError::Timeout {
        port,
        timeout_secs,
        elapsed_ms: start.elapsed().as_millis(),
    };

    loop {
        if remaining_before(deadline).is_none() {
            return Err(make_timeout_err());
        }

        for addr in addrs {
            let Some(remaining) = remaining_before(deadline) else {
                return Err(make_timeout_err());
            };
            let connect_timeout = remaining.min(Duration::from_millis(200));

            if mode_lower == "http" {
                if let Ok(mut stream) = TcpStream::connect_timeout(&addr, connect_timeout) {
                    let Some(write_rem) = remaining_before(deadline) else {
                        return Err(make_timeout_err());
                    };
                    let write_timeout = write_rem.min(Duration::from_millis(500));
                    if stream.set_write_timeout(Some(write_timeout)).is_err() {
                        continue;
                    }

                    let clean_path = if path.starts_with('/') {
                        path.to_string()
                    } else {
                        format!("/{}", path)
                    };
                    let host = if addr.is_ipv6() {
                        format!("[::1]:{}", port)
                    } else {
                        format!("127.0.0.1:{}", port)
                    };
                    let req = format!(
                        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                        clean_path, host
                    );
                    if stream.write_all(req.as_bytes()).is_ok() {
                        let Some(read_rem) = remaining_before(deadline) else {
                            return Err(make_timeout_err());
                        };
                        let read_timeout = read_rem.min(Duration::from_millis(500));
                        if stream.set_read_timeout(Some(read_timeout)).is_err() {
                            continue;
                        }

                        let mut buf = [0u8; 256];
                        if let Ok(n) = stream.read(&mut buf) {
                            let response = String::from_utf8_lossy(&buf[..n]);
                            // Accept any 2xx or 3xx HTTP response as server ready
                            if response.starts_with("HTTP/1.0 2")
                                || response.starts_with("HTTP/1.1 2")
                                || response.starts_with("HTTP/1.0 3")
                                || response.starts_with("HTTP/1.1 3")
                            {
                                let elapsed = start.elapsed();
                                if elapsed >= timeout {
                                    return Err(WaitError::Timeout {
                                        port,
                                        timeout_secs,
                                        elapsed_ms: elapsed.as_millis(),
                                    });
                                }
                                return Ok(WaitResult {
                                    port,
                                    mode: "http".to_string(),
                                    ready: true,
                                    elapsed_ms: elapsed.as_millis(),
                                });
                            }
                        }
                    }
                }
            } else if TcpStream::connect_timeout(&addr, connect_timeout).is_ok() {
                let elapsed = start.elapsed();
                if elapsed >= timeout {
                    return Err(WaitError::Timeout {
                        port,
                        timeout_secs,
                        elapsed_ms: elapsed.as_millis(),
                    });
                }
                return Ok(WaitResult {
                    port,
                    mode: "tcp".to_string(),
                    ready: true,
                    elapsed_ms: elapsed.as_millis(),
                });
            }
        }

        let Some(remaining) = remaining_before(deadline) else {
            return Err(make_timeout_err());
        };

        std::thread::sleep(interval.min(remaining));
    }
}

pub fn extract_port_from_address(address: &str) -> Option<u16> {
    let trimmed = address.trim();
    let cleaned = trimmed.strip_suffix(" (LISTEN)").unwrap_or(trimmed).trim();
    if cleaned.is_empty() || cleaned.contains("->") {
        return None;
    }

    let port_str = if cleaned.starts_with('[') {
        let (_, after_bracket) = cleaned.split_once("]:")?;
        after_bracket
    } else {
        let (host, port_part) = cleaned.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        port_part
    };

    port_str.parse::<u16>().ok()
}

fn unescape_lsof_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    if (0x20..=0x7e).contains(&val) {
                        out.push(val as char);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn clean_listener_address(raw: &str, addr_family: Option<&str>) -> Option<String> {
    let trimmed = raw.trim();
    let cleaned = trimmed.strip_suffix(" (LISTEN)").unwrap_or(trimmed).trim();
    if cleaned.is_empty() || cleaned.contains("->") {
        return None;
    }
    let port = extract_port_from_address(cleaned)?;
    if cleaned.starts_with("*:") {
        match addr_family {
            Some(fam) if fam.eq_ignore_ascii_case("IPv4") => {
                return Some(format!("0.0.0.0:{}", port));
            }
            Some(fam) if fam.eq_ignore_ascii_case("IPv6") => {
                return Some(format!("[::]:{}", port));
            }
            _ => {}
        }
    }
    Some(cleaned.to_string())
}

fn is_valid_pid(pid: &str) -> bool {
    !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) && pid.parse::<u32>().is_ok()
}

pub fn parse_lsof_listeners(stdout: &str, filter_port: Option<u16>) -> Vec<Listener> {
    let first_non_empty = stdout.lines().map(str::trim).find(|l| !l.is_empty());
    let Some(first_line) = first_non_empty else {
        return Vec::new();
    };

    if first_line.starts_with("COMMAND") && first_line.contains("PID") {
        parse_lsof_tabular(stdout, filter_port)
    } else {
        parse_lsof_fields(stdout, filter_port)
    }
}

pub fn parse_lsof_listeners_by_port(
    stdout: &str,
    start_port: u16,
    end_port: u16,
) -> BTreeMap<u16, Vec<Listener>> {
    let mut by_port: BTreeMap<u16, Vec<Listener>> = BTreeMap::new();
    if start_port > end_port {
        return by_port;
    }

    for listener in parse_lsof_listeners(stdout, None) {
        if let Some(port) = extract_port_from_address(&listener.address) {
            if port >= start_port && port <= end_port {
                by_port.entry(port).or_default().push(listener);
            }
        }
    }

    by_port
}

fn parse_lsof_fields(stdout: &str, filter_port: Option<u16>) -> Vec<Listener> {
    let mut listeners = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    let mut cur_pid: Option<String> = None;
    let mut cur_cmd = String::new();
    let mut cur_login: Option<String> = None;
    let mut cur_uid: Option<String> = None;

    let mut cur_addr: Option<String> = None;
    let mut cur_fd_type: Option<String> = None;
    let mut cur_tcp_state: Option<String> = None;

    let flush_fd = |cur_pid: &Option<String>,
                    cur_cmd: &str,
                    cur_login: &Option<String>,
                    cur_uid: &Option<String>,
                    cur_addr: &mut Option<String>,
                    cur_fd_type: &mut Option<String>,
                    cur_tcp_state: &mut Option<String>,
                    listeners: &mut Vec<Listener>,
                    seen: &mut HashSet<(String, String)>| {
        let raw_addr = cur_addr.take();
        let fd_type = cur_fd_type.take();
        let tcp_state = cur_tcp_state.take();

        let Some(raw_addr) = raw_addr else {
            return;
        };

        if let Some(ref st) = tcp_state {
            if !st.eq_ignore_ascii_case("LISTEN") {
                return;
            }
        }

        let Some(address) = clean_listener_address(&raw_addr, fd_type.as_deref()) else {
            return;
        };

        if let Some(expected_port) = filter_port {
            if extract_port_from_address(&address) != Some(expected_port) {
                return;
            }
        }

        let pid = match cur_pid.as_deref().map(str::trim) {
            Some(p) if is_valid_pid(p) => p.to_string(),
            _ => "?".to_string(),
        };

        let user = cur_login
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| cur_uid.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("")
            .to_string();

        if seen.insert((pid.clone(), address.clone())) {
            listeners.push(Listener {
                pid,
                command: cur_cmd.to_string(),
                user,
                address,
            });
        }
    };

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }

        let mut chars = line.chars();
        let Some(tag) = chars.next() else {
            continue;
        };
        let val = chars.as_str();

        match tag {
            'p' => {
                flush_fd(
                    &cur_pid,
                    &cur_cmd,
                    &cur_login,
                    &cur_uid,
                    &mut cur_addr,
                    &mut cur_fd_type,
                    &mut cur_tcp_state,
                    &mut listeners,
                    &mut seen,
                );
                let trimmed = val.trim();
                cur_pid = if is_valid_pid(trimmed) {
                    Some(trimmed.to_string())
                } else {
                    Some("?".to_string())
                };
                cur_cmd.clear();
                cur_login = None;
                cur_uid = None;
            }
            'c' => {
                cur_cmd = unescape_lsof_field(val.trim());
            }
            'L' => {
                cur_login = Some(val.trim().to_string());
            }
            'u' => {
                cur_uid = Some(val.trim().to_string());
            }
            'f' => {
                flush_fd(
                    &cur_pid,
                    &cur_cmd,
                    &cur_login,
                    &cur_uid,
                    &mut cur_addr,
                    &mut cur_fd_type,
                    &mut cur_tcp_state,
                    &mut listeners,
                    &mut seen,
                );
            }
            't' => {
                cur_fd_type = Some(val.trim().to_string());
            }
            'n' => {
                if cur_addr.is_some() {
                    flush_fd(
                        &cur_pid,
                        &cur_cmd,
                        &cur_login,
                        &cur_uid,
                        &mut cur_addr,
                        &mut cur_fd_type,
                        &mut cur_tcp_state,
                        &mut listeners,
                        &mut seen,
                    );
                }
                cur_addr = Some(val.trim().to_string());
            }
            'T' => {
                if let Some(st) = val.strip_prefix("ST=") {
                    cur_tcp_state = Some(st.trim().to_string());
                }
            }
            _ => {}
        }
    }

    flush_fd(
        &cur_pid,
        &cur_cmd,
        &cur_login,
        &cur_uid,
        &mut cur_addr,
        &mut cur_fd_type,
        &mut cur_tcp_state,
        &mut listeners,
        &mut seen,
    );

    listeners
}

fn parse_lsof_tabular(stdout: &str, filter_port: Option<u16>) -> Vec<Listener> {
    let mut listeners = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() || (line.starts_with("COMMAND") && line.contains("PID")) {
            continue;
        }

        // Skip explicit non-LISTEN states or peer connections
        if line.contains("->") {
            continue;
        }
        let body = if let Some(stripped) = line.strip_suffix("(LISTEN)") {
            stripped.trim_end()
        } else if line.ends_with(')') {
            // Another TCP state such as (ESTABLISHED), (CLOSE_WAIT), (SYN_SENT)
            continue;
        } else {
            line
        };

        let parts: Vec<&str> = body.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }

        let Some(raw_addr) = parts.last() else {
            continue;
        };
        let addr_family = parts
            .iter()
            .copied()
            .find(|tok| tok.eq_ignore_ascii_case("IPv4") || tok.eq_ignore_ascii_case("IPv6"));
        let Some(address) = clean_listener_address(raw_addr, addr_family) else {
            continue;
        };

        if let Some(expected_port) = filter_port {
            if extract_port_from_address(&address) != Some(expected_port) {
                continue;
            }
        }

        // Locate PID column (first numeric token after command, allowing spaces in command).
        // If no valid numeric PID is present, retain the listener with pid "?" so
        // mixed valid+unknown ownership never collapses to a single valid PID.
        let (command, pid, user) = if let Some(pid_idx) =
            (1..parts.len().saturating_sub(2)).find(|&i| is_valid_pid(parts[i]))
        {
            (
                unescape_lsof_field(&parts[..pid_idx].join(" ")),
                parts[pid_idx].to_string(),
                parts[pid_idx + 1].to_string(),
            )
        } else {
            let unknown_idx =
                (1..parts.len().saturating_sub(2)).find(|&i| parts[i] == "?" || parts[i] == "-");
            let command = match unknown_idx {
                Some(idx) => unescape_lsof_field(&parts[..idx].join(" ")),
                None => unescape_lsof_field(parts[0]),
            };
            let user = unknown_idx
                .and_then(|idx| parts.get(idx + 1))
                .copied()
                .unwrap_or("")
                .to_string();
            (command, "?".to_string(), user)
        };

        if seen.insert((pid.clone(), address.clone())) {
            listeners.push(Listener {
                pid,
                command,
                user,
                address,
            });
        }
    }

    listeners
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindCheck {
    Free,
    InUse,
    PermissionDenied,
}

#[cfg(unix)]
struct FdGuard(libc::c_int);

#[cfg(unix)]
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(unix)]
fn open_cloexec_tcp_socket(domain: libc::c_int) -> Result<FdGuard, std::io::Error> {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    let sock_type = libc::SOCK_STREAM;

    let fd = unsafe { libc::socket(domain, sock_type, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let guard = FdGuard(fd);

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }

    Ok(guard)
}

#[cfg(unix)]
fn try_raw_bind_ipv4(ip: [u8; 4], port: u16, reuse_addr: bool) -> Result<(), std::io::Error> {
    let guard = open_cloexec_tcp_socket(libc::AF_INET)?;
    let fd = guard.0;

    if reuse_addr {
        let opt: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&opt as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    }
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = port.to_be();
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip),
    };

    let rc = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn try_raw_bind_ipv6(ip: [u8; 16], port: u16, reuse_addr: bool) -> Result<(), std::io::Error> {
    let guard = open_cloexec_tcp_socket(libc::AF_INET6)?;
    let fd = guard.0;

    let v6only: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&v6only as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    if reuse_addr {
        let opt: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&opt as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        addr.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
    }
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_port = port.to_be();
    addr.sin6_addr = libc::in6_addr { s6_addr: ip };

    let rc = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_in6).cast(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn check_port_strict(port: u16) -> BindCheck {
    let mut saw_permission_denied = false;

    for res in [
        try_raw_bind_ipv4([0, 0, 0, 0], port, false),
        try_raw_bind_ipv6([0; 16], port, false),
    ] {
        if let Err(err) = res {
            match err.kind() {
                std::io::ErrorKind::AddrInUse => return BindCheck::InUse,
                std::io::ErrorKind::PermissionDenied => saw_permission_denied = true,
                _ => {}
            }
        }
    }

    if saw_permission_denied {
        BindCheck::PermissionDenied
    } else {
        BindCheck::Free
    }
}

#[cfg(unix)]
fn check_port_reuse_addr(port: u16) -> BindCheck {
    let mut saw_permission_denied = false;

    let checks = [
        try_raw_bind_ipv4([127, 0, 0, 1], port, true),
        try_raw_bind_ipv4([0, 0, 0, 0], port, true),
        try_raw_bind_ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], port, true),
        try_raw_bind_ipv6([0; 16], port, true),
    ];

    for res in checks {
        if let Err(err) = res {
            match err.kind() {
                std::io::ErrorKind::AddrInUse => return BindCheck::InUse,
                std::io::ErrorKind::PermissionDenied => saw_permission_denied = true,
                _ => {}
            }
        }
    }

    if saw_permission_denied {
        BindCheck::PermissionDenied
    } else {
        BindCheck::Free
    }
}

#[cfg(not(unix))]
fn check_port_strict(port: u16) -> BindCheck {
    check_port_reuse_addr(port)
}

#[cfg(not(unix))]
fn check_port_reuse_addr(port: u16) -> BindCheck {
    let addrs: [SocketAddr; 4] = [
        SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::from(([0, 0, 0, 0], port)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], port)),
    ];
    let mut saw_permission_denied = false;

    for addr in addrs {
        if let Err(err) = TcpListener::bind(addr) {
            match err.kind() {
                std::io::ErrorKind::AddrInUse => return BindCheck::InUse,
                std::io::ErrorKind::PermissionDenied => saw_permission_denied = true,
                _ => {}
            }
        }
    }

    if saw_permission_denied {
        BindCheck::PermissionDenied
    } else {
        BindCheck::Free
    }
}

fn can_connect_loopback(port: u16) -> bool {
    let addrs: [SocketAddr; 2] = [
        SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
    ];
    addrs
        .iter()
        .any(|addr| TcpStream::connect_timeout(addr, Duration::from_millis(50)).is_ok())
}

pub fn parse_lsof_output(
    success: bool,
    stdout: &str,
    filter_port: Option<u16>,
) -> Option<Vec<Listener>> {
    if !success {
        return None;
    }

    if stdout.trim().is_empty() {
        return Some(Vec::new());
    }

    Some(parse_lsof_listeners(stdout, filter_port))
}

fn query_lsof_port(port: u16) -> Option<Vec<Listener>> {
    let output = Command::new("lsof")
        .args([
            "-nP",
            &format!("-iTCP:{}", port),
            "-sTCP:LISTEN",
            "-F",
            "pcLuntT",
        ])
        .output()
        .ok()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_lsof_output(output.status.success(), &stdout, Some(port))
}

pub fn probe_port(port: u16) -> SocketProbe {
    if port == 0 {
        return SocketProbe::from_listeners(false, Vec::new());
    }

    // 1. Fast IPv4 + IPv6 socket bind check across loopback and wildcard addresses
    let strict_state = check_port_strict(port);
    if strict_state == BindCheck::Free {
        return SocketProbe::from_listeners(false, Vec::new());
    }

    // 2. Fetch all listening PIDs/addresses via lsof
    if let Some(listeners) = query_lsof_port(port) {
        if !listeners.is_empty() {
            return SocketProbe::from_listeners(true, listeners);
        }
    }

    // 3. No visible lsof listeners (e.g. root-owned socket, TIME_WAIT, or no lsof)
    match strict_state {
        BindCheck::InUse => {
            let reuse_state = check_port_reuse_addr(port);
            let is_listening = reuse_state == BindCheck::InUse || can_connect_loopback(port);
            SocketProbe::from_listeners(is_listening, Vec::new())
        }
        BindCheck::PermissionDenied => {
            let is_listening = can_connect_loopback(port);
            SocketProbe::from_listeners(is_listening, Vec::new())
        }
        BindCheck::Free => SocketProbe::from_listeners(false, Vec::new()),
    }
}

pub fn probe_port_range(start_port: u16, end_port: u16) -> BTreeMap<u16, SocketProbe> {
    let mut results = BTreeMap::new();
    if start_port > end_port {
        return results;
    }

    if let Ok(output) = Command::new("lsof")
        .args([
            "-nP",
            &format!("-iTCP:{}-{}", start_port, end_port),
            "-sTCP:LISTEN",
            "-F",
            "pcLuntT",
        ])
        .output()
    {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let grouped = parse_lsof_listeners_by_port(&stdout, start_port, end_port);
            for (port, listeners) in grouped {
                results.insert(port, SocketProbe::from_listeners(true, listeners));
            }
            return results;
        }
    }

    // Fallback when lsof is unavailable: fast bind-only probe across the range
    for port in start_port..=end_port {
        let state = check_port_reuse_addr(port);
        if state == BindCheck::InUse {
            results.insert(port, SocketProbe::from_listeners(true, Vec::new()));
        }
    }

    results
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortLiveness {
    Free,
    InUse,
    Unverifiable(String),
}

pub(crate) fn is_port_strictly_free(port: u16) -> bool {
    port != 0 && check_port_strict(port) == BindCheck::Free
}

/// Conservatively classify whether a port is strictly free, in use, or unverifiable.
/// Unlike `probe_port`, permission-denied or unsupported-family states are never
/// reported as `Free`, keeping stale-entry cleanup conservative.
#[cfg(unix)]
pub(crate) fn check_port_liveness(port: u16) -> PortLiveness {
    if port == 0 {
        return PortLiveness::Unverifiable("port 0 is invalid".to_string());
    }

    // Strict wildcard IPv4 (0.0.0.0) and IPv6-only ([::], IPV6_V6ONLY=1) probes
    // with SO_REUSEADDR=0 detect listeners on any loopback or wildcard address
    // without sequentially re-binding overlapping addresses on the same port
    // (which can self-collide on Unix if a sibling thread forks mid-probe).
    let checks = [
        ("0.0.0.0", try_raw_bind_ipv4([0, 0, 0, 0], port, false)),
        ("[::]", try_raw_bind_ipv6([0; 16], port, false)),
    ];

    let mut checked_any = false;
    let mut saw_permission_denied = false;
    let mut other_err: Option<String> = None;

    for (label, result) in checks {
        match result {
            Ok(()) => {
                checked_any = true;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                return PortLiveness::InUse;
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                saw_permission_denied = true;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
                ) || matches!(
                    err.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
                ) =>
            {
                continue;
            }
            Err(err) => {
                if other_err.is_none() {
                    other_err = Some(format!("bind {}:{} failed: {}", label, port, err));
                }
            }
        }
    }

    if saw_permission_denied {
        return PortLiveness::Unverifiable("permission denied during bind probe".to_string());
    }
    if let Some(msg) = other_err {
        return PortLiveness::Unverifiable(msg);
    }

    if checked_any {
        PortLiveness::Free
    } else {
        PortLiveness::Unverifiable("no supported IPv4/IPv6 address family available".to_string())
    }
}

#[cfg(not(unix))]
pub(crate) fn check_port_liveness(port: u16) -> PortLiveness {
    if port == 0 {
        return PortLiveness::Unverifiable("port 0 is invalid".to_string());
    }

    match check_port_strict(port) {
        BindCheck::InUse => return PortLiveness::InUse,
        BindCheck::PermissionDenied => {
            return PortLiveness::Unverifiable("permission denied during bind probe".to_string());
        }
        BindCheck::Free => {}
    }

    let addrs = [
        SocketAddr::from(([127, 0, 0, 1], port)),
        SocketAddr::from(([0, 0, 0, 0], port)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], port)),
    ];

    let mut checked_any = false;
    for addr in addrs {
        match std::net::TcpListener::bind(addr) {
            Ok(listener) => {
                drop(listener);
                checked_any = true;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                return PortLiveness::InUse;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
                ) =>
            {
                continue;
            }
            #[cfg(windows)]
            Err(err) if matches!(err.raw_os_error(), Some(10043 | 10046 | 10047)) => {
                continue;
            }
            Err(err) => {
                return PortLiveness::Unverifiable(format!("bind {} failed: {}", addr, err));
            }
        }
    }

    if checked_any {
        PortLiveness::Free
    } else {
        PortLiveness::Unverifiable("no supported IPv4/IPv6 address family available".to_string())
    }
}
