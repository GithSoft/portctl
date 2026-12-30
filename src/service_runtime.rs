//! Multi-service local process orchestrator for `portctl`.
//!
//! This module is intentionally decoupled from manifest parsing and registry
//! types. Callers pass validated [`ProcessSpec`] values and a private,
//! machine-local `state_dir` scoped to a canonical manifest + worktree while
//! holding the exclusive registry lock across mutating operations.
//!
//! Design invariants:
//! - Direct foreground command execution only (no shell interpolation, no
//!   inherited stdin).
//! - Stdout and stderr are redirected to protected per-service local log files
//!   (`0700` logs dir, `0600` log files on Unix, symlink-resistant).
//! - Environment values and command arguments are never persisted to disk and
//!   are redacted from `Debug` output and runtime errors.
//! - Every managed process is bound to its recorded OS identity (PID, start
//!   time, process name, executable path when available, and owner ID). Signals
//!   are never sent by port alone, and ambiguous, stale/reused, missing, or
//!   unrelated processes are always refused.
//! - State persistence is atomic (write temp file, set private permissions,
//!   fsync, atomic replace). Failed group launches (including immediate exits
//!   or state-write failures) roll back only newly launched children and
//!   preserve prior persisted state.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub const STATE_SCHEMA_VERSION: u32 = 1;
pub const STATE_FILE_NAME: &str = "runtime-state.json";
pub const STATE_LOCK_FILE_NAME: &str = ".lock";
pub const LOGS_DIR_NAME: &str = "logs";

const STATE_LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const STATE_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);

pub const DEFAULT_STARTUP_GRACE: Duration = Duration::from_millis(150);
pub const DEFAULT_STOP_GRACE: Duration = Duration::from_millis(3_000);
pub const DEFAULT_FORCE_KILL_WAIT: Duration = Duration::from_millis(1_000);
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(25);

pub const DEFAULT_LOG_MAX_LINES: usize = 200;
pub const DEFAULT_LOG_MAX_BYTES: usize = 64 * 1024;
pub const HARD_MAX_LOG_LINES: usize = 10_000;
pub const HARD_MAX_LOG_BYTES: usize = 1024 * 1024;
pub const DEFAULT_LOG_ROTATE_BYTES: u64 = 5 * 1024 * 1024;

const MAX_STATE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SERVICE_ID_LEN: usize = 64;

#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Process specification for a single direct foreground service.
///
/// Never implements `Serialize`, and its `Debug` output intentionally redacts
/// command arguments and environment values so secrets are not leaked in logs
/// or crash diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct ProcessSpec {
    pub service_id: String,
    pub command: Vec<String>,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub port: u16,
}

impl fmt::Debug for ProcessSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let program = self
            .command
            .first()
            .map(String::as_str)
            .unwrap_or("<empty>");
        let arg_count = self.command.len().saturating_sub(1);
        let env_keys: Vec<&str> = self.env.keys().map(String::as_str).collect();
        f.debug_struct("ProcessSpec")
            .field("service_id", &self.service_id)
            .field("program", &program)
            .field("arg_count", &arg_count)
            .field("cwd", &self.cwd)
            .field("env_keys", &env_keys)
            .field("env_values", &"<redacted>")
            .field("port", &self.port)
            .finish()
    }
}

/// Configurable lifecycle and log bounds for [`ServiceRuntime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeOptions {
    /// Time to observe a newly spawned child before treating it as stable.
    pub startup_grace: Duration,
    /// Graceful wait window after sending a termination signal before forcing.
    pub stop_grace: Duration,
    /// Maximum time to wait for OS exit confirmation after a force kill.
    pub force_kill_wait: Duration,
    /// Poll cadence used during startup stability and shutdown waits.
    pub poll_interval: Duration,
    /// Rotate an existing per-service log before spawning a new process if it
    /// meets or exceeds this size (0 disables rotation).
    pub log_rotate_bytes: u64,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            startup_grace: DEFAULT_STARTUP_GRACE,
            stop_grace: DEFAULT_STOP_GRACE,
            force_kill_wait: DEFAULT_FORCE_KILL_WAIT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            log_rotate_bytes: DEFAULT_LOG_ROTATE_BYTES,
        }
    }
}

/// Bounds applied when reading per-service logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogReadOptions {
    pub max_lines: usize,
    pub max_bytes: usize,
}

impl Default for LogReadOptions {
    fn default() -> Self {
        Self {
            max_lines: DEFAULT_LOG_MAX_LINES,
            max_bytes: DEFAULT_LOG_MAX_BYTES,
        }
    }
}

/// Persisted OS identity bound to a managed service process.
///
/// Contains no command arguments and no environment variables.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordedProcessIdentity {
    pub pid: u32,
    pub start_time_secs: u64,
    pub process_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
}

/// Live OS identity observed while inspecting a PID.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ObservedProcessIdentity {
    pub pid: u32,
    pub start_time_secs: Option<u64>,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub user_id: Option<String>,
}

/// Classification of a service's live process status.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Running,
    Stopped,
    StaleExited,
    StalePidReused,
    UnrelatedProcess,
    UnsafeIdentity,
}

/// Status snapshot for one service.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceStatus {
    pub service_id: String,
    pub state: ServiceState,
    pub port: Option<u16>,
    pub recorded: Option<RecordedProcessIdentity>,
    pub observed: Option<ObservedProcessIdentity>,
    pub started_at_unix_secs: Option<u64>,
    pub log_path: PathBuf,
    pub detail: String,
}

/// Outcome for a single service in a start operation.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartOutcome {
    Started,
    AlreadyRunning,
    ReplacedStaleExited,
    ReplacedStalePidReused,
}

/// Report for starting one service.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceStartReport {
    pub service_id: String,
    pub port: u16,
    pub outcome: StartOutcome,
    pub identity: RecordedProcessIdentity,
    pub log_path: PathBuf,
}

/// Report for starting a group of services.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GroupStartReport {
    pub services: Vec<ServiceStartReport>,
}

/// Signal escalated during process shutdown.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TerminationSignal {
    Term,
    Kill,
}

impl TerminationSignal {
    pub fn as_str(self) -> &'static str {
        match self {
            TerminationSignal::Term => "SIGTERM",
            TerminationSignal::Kill => "SIGKILL",
        }
    }
}

/// Outcome for stopping one service cleanly.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StopOutcome {
    Stopped,
    AlreadyStopped,
    CleanedStaleExited,
}

/// Report for a cleanly handled service stop.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceStopReport {
    pub service_id: String,
    pub port: Option<u16>,
    pub pid: Option<u32>,
    pub outcome: StopOutcome,
    pub signal_sent: Option<TerminationSignal>,
    pub detail: String,
}

/// Structured reason why the runtime refused to signal or reuse a process.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    InvalidPid,
    MissingIdentity,
    UnverifiableIdentity,
    AmbiguousOwnership,
    StalePidReused,
    UnrelatedProcess,
    PermissionDenied,
    TerminationFailed,
}

/// Failure/refusal entry inside a [`GroupStopReport`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceStopFailure {
    pub service_id: String,
    pub pid: Option<u32>,
    pub reason: RefusalReason,
    pub detail: String,
}

/// Aggregate result for stopping multiple services.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GroupStopReport {
    pub stopped: Vec<ServiceStopReport>,
    pub failures: Vec<ServiceStopFailure>,
}

/// Report for restarting a single service.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceRestartReport {
    pub service_id: String,
    pub port: u16,
    pub previous_pid: Option<u32>,
    pub stop_outcome: StopOutcome,
    pub identity: RecordedProcessIdentity,
    pub log_path: PathBuf,
}

/// Bounded tail of a per-service log file.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceLogs {
    pub service_id: String,
    pub log_path: PathBuf,
    pub exists: bool,
    pub lines: Vec<String>,
    pub truncated: bool,
    pub bytes_read: usize,
    pub total_bytes: u64,
}

/// Errors returned by [`ServiceRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    InvalidSpec(String),
    UnsafePath(String),
    CorruptState(String),
    PortConflict {
        service_id: String,
        port: u16,
        conflicting_service_id: String,
    },
    RunningPortMismatch {
        service_id: String,
        running_port: u16,
        requested_port: u16,
    },
    ProcessRefused {
        service_id: String,
        pid: Option<u32>,
        reason: RefusalReason,
        detail: String,
    },
    LaunchFailed {
        service_id: String,
        detail: String,
        rollback_errors: Vec<String>,
    },
    ImmediateExit {
        service_id: String,
        exit_code: Option<i32>,
        signal: Option<i32>,
        log_path: PathBuf,
        rollback_errors: Vec<String>,
    },
    StatePersistenceFailed {
        detail: String,
        rollback_errors: Vec<String>,
    },
    GroupStopFailed {
        report: GroupStopReport,
    },
    Io(String),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeError::InvalidSpec(msg) => write!(f, "invalid service specification: {}", msg),
            RuntimeError::UnsafePath(msg) => write!(f, "unsafe runtime path: {}", msg),
            RuntimeError::CorruptState(msg) => write!(f, "corrupt runtime state: {}", msg),
            RuntimeError::PortConflict {
                service_id,
                port,
                conflicting_service_id,
            } => write!(
                f,
                "port {} for service '{}' conflicts with already running service '{}'",
                port, service_id, conflicting_service_id
            ),
            RuntimeError::RunningPortMismatch {
                service_id,
                running_port,
                requested_port,
            } => write!(
                f,
                "service '{}' is already running on port {}, which differs from requested port {}",
                service_id, running_port, requested_port
            ),
            RuntimeError::ProcessRefused {
                service_id,
                pid,
                reason,
                detail,
            } => {
                if let Some(pid) = pid {
                    write!(
                        f,
                        "refused to signal service '{}' (PID {}, {:?}): {}",
                        service_id, pid, reason, detail
                    )
                } else {
                    write!(
                        f,
                        "refused to operate on service '{}' ({:?}): {}",
                        service_id, reason, detail
                    )
                }
            }
            RuntimeError::LaunchFailed {
                service_id,
                detail,
                rollback_errors,
            } => {
                write!(f, "failed to launch service '{}': {}", service_id, detail)?;
                if !rollback_errors.is_empty() {
                    write!(f, " (rollback issues: {})", rollback_errors.join("; "))?;
                }
                Ok(())
            }
            RuntimeError::ImmediateExit {
                service_id,
                exit_code,
                signal,
                log_path,
                rollback_errors,
            } => {
                let status_desc = match (exit_code, signal) {
                    (Some(code), _) => format!("exit code {}", code),
                    (None, Some(sig)) => format!("signal {}", sig),
                    (None, None) => "unknown exit status".to_string(),
                };
                write!(
                    f,
                    "service '{}' exited immediately after launch ({}); inspect log '{}'",
                    service_id,
                    status_desc,
                    log_path.display()
                )?;
                if !rollback_errors.is_empty() {
                    write!(f, " (rollback issues: {})", rollback_errors.join("; "))?;
                }
                Ok(())
            }
            RuntimeError::StatePersistenceFailed {
                detail,
                rollback_errors,
            } => {
                write!(f, "failed to persist runtime state: {}", detail)?;
                if !rollback_errors.is_empty() {
                    write!(f, " (rollback issues: {})", rollback_errors.join("; "))?;
                }
                Ok(())
            }
            RuntimeError::GroupStopFailed { report } => {
                let details: Vec<String> = report
                    .failures
                    .iter()
                    .map(|fail| format!("{} ({:?}: {})", fail.service_id, fail.reason, fail.detail))
                    .collect();
                write!(
                    f,
                    "failed to stop {} service(s) ({} stopped cleanly): {}",
                    report.failures.len(),
                    report.stopped.len(),
                    details.join("; ")
                )
            }
            RuntimeError::Io(msg) => write!(f, "runtime I/O error: {}", msg),
        }
    }
}

impl Error for RuntimeError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PersistedState {
    schema_version: u32,
    #[serde(default)]
    services: BTreeMap<String, PersistedServiceRecord>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            services: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PersistedServiceRecord {
    service_id: String,
    port: u16,
    identity: RecordedProcessIdentity,
    started_at_unix_secs: u64,
    log_file: String,
}

/// Validates a service ID for safe path derivation across Unix and Windows.
pub fn validate_service_id(service_id: &str) -> Result<(), RuntimeError> {
    if service_id.is_empty() {
        return Err(RuntimeError::InvalidSpec(
            "service_id must not be empty".to_string(),
        ));
    }
    if service_id.len() > MAX_SERVICE_ID_LEN {
        return Err(RuntimeError::InvalidSpec(format!(
            "service_id '{}' exceeds maximum length of {} bytes",
            service_id, MAX_SERVICE_ID_LEN
        )));
    }
    if service_id.contains("..") || service_id.ends_with('.') {
        return Err(RuntimeError::InvalidSpec(format!(
            "service_id '{}' contains unsafe path characters",
            service_id
        )));
    }
    let mut chars = service_id.chars();
    let Some(first) = chars.next() else {
        return Err(RuntimeError::InvalidSpec(
            "service_id must not be empty".to_string(),
        ));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(RuntimeError::InvalidSpec(format!(
            "service_id '{}' must start with an ASCII letter or digit",
            service_id
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return Err(RuntimeError::InvalidSpec(format!(
            "service_id '{}' may only contain ASCII letters, digits, '-', '_', and '.'",
            service_id
        )));
    }
    Ok(())
}

/// Validates a single [`ProcessSpec`] before any process is launched.
pub fn validate_spec(spec: &ProcessSpec) -> Result<(), RuntimeError> {
    validate_service_id(&spec.service_id)?;

    if spec.port == 0 {
        return Err(RuntimeError::InvalidSpec(format!(
            "service '{}' has invalid port 0",
            spec.service_id
        )));
    }

    if spec.command.is_empty() {
        return Err(RuntimeError::InvalidSpec(format!(
            "service '{}' command must not be empty",
            spec.service_id
        )));
    }

    if spec.command[0].trim().is_empty() {
        return Err(RuntimeError::InvalidSpec(format!(
            "service '{}' command executable must not be empty",
            spec.service_id
        )));
    }

    for (idx, part) in spec.command.iter().enumerate() {
        if part.contains('\0') {
            return Err(RuntimeError::InvalidSpec(format!(
                "service '{}' command element {} contains a NUL byte",
                spec.service_id, idx
            )));
        }
    }

    if spec.cwd.as_os_str().is_empty() {
        return Err(RuntimeError::InvalidSpec(format!(
            "service '{}' cwd must not be empty",
            spec.service_id
        )));
    }

    match fs::metadata(&spec.cwd) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(RuntimeError::InvalidSpec(format!(
                "service '{}' cwd '{}' is not a directory",
                spec.service_id,
                spec.cwd.display()
            )));
        }
        Err(e) => {
            return Err(RuntimeError::InvalidSpec(format!(
                "service '{}' cwd '{}' is not accessible: {}",
                spec.service_id,
                spec.cwd.display(),
                e
            )));
        }
    }

    for (key, val) in &spec.env {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(RuntimeError::InvalidSpec(format!(
                "service '{}' contains an invalid environment variable name",
                spec.service_id
            )));
        }
        if val.contains('\0') {
            return Err(RuntimeError::InvalidSpec(format!(
                "service '{}' environment variable '{}' contains a NUL byte",
                spec.service_id, key
            )));
        }
    }

    Ok(())
}

fn validate_spec_group(specs: &[ProcessSpec]) -> Result<(), RuntimeError> {
    if specs.is_empty() {
        return Err(RuntimeError::InvalidSpec(
            "at least one service specification is required".to_string(),
        ));
    }

    let mut seen_ids: HashSet<String> = HashSet::with_capacity(specs.len());
    let mut seen_ports: HashSet<u16> = HashSet::with_capacity(specs.len());

    for spec in specs {
        validate_spec(spec)?;

        let lower_id = spec.service_id.to_ascii_lowercase();
        if !seen_ids.insert(lower_id) {
            return Err(RuntimeError::InvalidSpec(format!(
                "duplicate or case-colliding service_id '{}' in group",
                spec.service_id
            )));
        }

        if !seen_ports.insert(spec.port) {
            return Err(RuntimeError::InvalidSpec(format!(
                "duplicate port {} in group (service '{}')",
                spec.port, spec.service_id
            )));
        }
    }

    Ok(())
}

fn expected_relative_log_file(service_id: &str) -> String {
    format!("{}/service-{}.log", LOGS_DIR_NAME, service_id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChildExit {
    code: Option<i32>,
    signal: Option<i32>,
}

impl From<ExitStatus> for ChildExit {
    fn from(status: ExitStatus) -> Self {
        #[cfg(unix)]
        let signal = status.signal();
        #[cfg(not(unix))]
        let signal = None;

        Self {
            code: status.code(),
            signal,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalOutcome {
    Delivered,
    NoSuchProcess,
    PermissionDenied,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProcessProbe {
    Alive(ObservedProcessIdentity),
    NotFound,
    PermissionDenied,
    Unreadable(String),
}

trait SpawnedChild {
    fn pid(&self) -> u32;
    fn try_wait(&mut self) -> Result<Option<ChildExit>, String>;
    fn kill_and_reap(&mut self) -> Result<(), String>;
}

struct OsSpawnedChild {
    child: Child,
}

impl SpawnedChild for OsSpawnedChild {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Result<Option<ChildExit>, String> {
        self.child
            .try_wait()
            .map(|opt| opt.map(ChildExit::from))
            .map_err(|e| format!("failed to poll child process {}: {}", self.child.id(), e))
    }

    fn kill_and_reap(&mut self) -> Result<(), String> {
        let pid = self.child.id();
        if self
            .child
            .try_wait()
            .map_err(|e| format!("failed to check child {} before kill: {}", pid, e))?
            .is_some()
        {
            return Ok(());
        }
        #[cfg(unix)]
        {
            if pid > 1 && pid <= i32::MAX as u32 {
                let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
                if pgid == pid as libc::pid_t {
                    unsafe {
                        let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                    }
                }
            }
        }
        if let Err(e) = self.child.kill() {
            if e.kind() != std::io::ErrorKind::InvalidInput {
                // Re-check if child already exited before failing.
                if self
                    .child
                    .try_wait()
                    .map_err(|we| format!("failed to reap child {}: {}", pid, we))?
                    .is_some()
                {
                    return Ok(());
                }
                return Err(format!("failed to kill child process {}: {}", pid, e));
            }
        }
        self.child
            .wait()
            .map(|_| ())
            .map_err(|e| format!("failed to wait on killed child process {}: {}", pid, e))
    }
}

trait ProcessBackend {
    fn current_pid(&self) -> u32;
    fn require_user_id_in_record(&self) -> bool;
    fn case_insensitive_identity(&self) -> bool;
    fn inspect_process(&self, pid: u32) -> ProcessProbe;
    fn spawn_process(
        &self,
        spec: &ProcessSpec,
        stdout_file: File,
        stderr_file: File,
    ) -> Result<Box<dyn SpawnedChild>, String>;
    fn send_signal(&self, pid: u32, signal: TerminationSignal) -> SignalOutcome;
    fn try_reap(&self, pid: u32);
    fn sleep(&self, duration: Duration);
    fn now_unix_secs(&self) -> u64;
    fn persist_state_bytes(
        &self,
        state_dir: &Path,
        state_path: &Path,
        bytes: &[u8],
    ) -> Result<(), RuntimeError>;
}

struct OsProcessBackend;

impl OsProcessBackend {
    fn inspect_with_sysinfo(pid: u32) -> Option<ProcessProbe> {
        let sys_pid = sysinfo::Pid::from_u32(pid);
        let mut system = sysinfo::System::new().ok()?;
        let refresh = sysinfo::ProcessRefreshKind::nothing()
            .with_exe(sysinfo::UpdateKind::Always)
            .with_user(sysinfo::UpdateKind::Always);
        if system.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[sys_pid]),
            true,
            refresh,
        ) == 0
        {
            return None;
        }
        let process = system.process(sys_pid)?;
        if matches!(
            process.status(),
            sysinfo::ProcessStatus::Zombie | sysinfo::ProcessStatus::Dead
        ) {
            return Some(ProcessProbe::NotFound);
        }

        let start_time_secs = match process.start_time() {
            0 => None,
            ts => Some(ts),
        };
        let process_name = process.name().to_string_lossy().into_owned();
        let exe_path = process
            .exe()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_string_lossy().into_owned());
        let user_id = process.user_id().map(|uid| uid.to_string());

        Some(ProcessProbe::Alive(ObservedProcessIdentity {
            pid,
            start_time_secs,
            process_name,
            exe_path,
            user_id,
        }))
    }
}

impl ProcessBackend for OsProcessBackend {
    fn current_pid(&self) -> u32 {
        std::process::id()
    }

    fn require_user_id_in_record(&self) -> bool {
        cfg!(unix)
    }

    fn case_insensitive_identity(&self) -> bool {
        cfg!(windows)
    }

    fn inspect_process(&self, pid: u32) -> ProcessProbe {
        if pid <= 1 {
            return ProcessProbe::Unreadable(format!("invalid PID {}", pid));
        }

        #[cfg(unix)]
        if pid > i32::MAX as u32 {
            return ProcessProbe::Unreadable(format!("PID {} exceeds Unix pid_t range", pid));
        }

        if let Some(probe) = Self::inspect_with_sysinfo(pid) {
            return probe;
        }

        #[cfg(unix)]
        {
            let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
            if rc == 0 {
                // If this PID is an already-exited direct child zombie of the current
                // process, non-blocking waitpid reaps it without affecting live or
                // third-party processes.
                let mut status: libc::c_int = 0;
                let reaped =
                    unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
                if reaped == pid as libc::pid_t {
                    return ProcessProbe::NotFound;
                }
                #[cfg(target_os = "linux")]
                if is_linux_proc_zombie(pid) {
                    return ProcessProbe::NotFound;
                }
                ProcessProbe::Unreadable(format!(
                    "PID {} exists but OS process identity could not be read",
                    pid
                ))
            } else {
                match std::io::Error::last_os_error().raw_os_error() {
                    Some(libc::EPERM) => ProcessProbe::PermissionDenied,
                    Some(libc::ESRCH) => ProcessProbe::NotFound,
                    other => ProcessProbe::Unreadable(format!(
                        "unable to verify PID {} (errno {:?})",
                        pid, other
                    )),
                }
            }
        }

        #[cfg(not(unix))]
        {
            ProcessProbe::NotFound
        }
    }

    fn spawn_process(
        &self,
        spec: &ProcessSpec,
        stdout_file: File,
        stderr_file: File,
    ) -> Result<Box<dyn SpawnedChild>, String> {
        let program = &spec.command[0];
        let args = &spec.command[1..];

        let mut command = Command::new(program);
        command
            .args(args)
            .current_dir(&spec.cwd)
            .envs(&spec.env)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));

        #[cfg(unix)]
        {
            // Place direct service command in its own process group so interactive
            // terminal signals do not unexpectedly terminate detached services.
            command.process_group(0);
        }

        #[cfg(windows)]
        {
            command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        }

        let child = command
            .spawn()
            .map_err(|e| format!("failed to spawn program '{}': {}", program, e))?;

        Ok(Box::new(OsSpawnedChild { child }))
    }

    #[cfg(unix)]
    fn send_signal(&self, pid: u32, signal: TerminationSignal) -> SignalOutcome {
        if pid <= 1 || pid > i32::MAX as u32 || pid == std::process::id() {
            return SignalOutcome::PermissionDenied;
        }
        let sig = match signal {
            TerminationSignal::Term => libc::SIGTERM,
            TerminationSignal::Kill => libc::SIGKILL,
        };
        // Signal the entire service process group when `pid` is still its own
        // group leader (created via `process_group(0)`), preventing orphaned
        // grandchildren (e.g. `npm run dev` -> `node`).
        let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
        let own_pgid = unsafe { libc::getpgrp() };
        let target = if pgid == pid as libc::pid_t && pgid != own_pgid {
            -(pid as libc::pid_t)
        } else {
            pid as libc::pid_t
        };
        let rc = unsafe { libc::kill(target, sig) };
        if rc == 0 {
            SignalOutcome::Delivered
        } else {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EPERM) => SignalOutcome::PermissionDenied,
                Some(libc::ESRCH) => SignalOutcome::NoSuchProcess,
                _ => SignalOutcome::PermissionDenied,
            }
        }
    }

    #[cfg(not(unix))]
    fn send_signal(&self, pid: u32, signal: TerminationSignal) -> SignalOutcome {
        if pid <= 1 || pid == std::process::id() {
            return SignalOutcome::PermissionDenied;
        }

        let pid_str = pid.to_string();
        let mut cmd = Command::new("taskkill");
        cmd.stdin(Stdio::null());
        match signal {
            TerminationSignal::Term => {
                cmd.args(["/PID", &pid_str, "/T"]);
            }
            TerminationSignal::Kill => {
                cmd.args(["/PID", &pid_str, "/T", "/F"]);
            }
        }

        match cmd.output() {
            Ok(out) if out.status.success() => SignalOutcome::Delivered,
            Ok(out) => {
                if matches!(self.inspect_process(pid), ProcessProbe::NotFound) {
                    return SignalOutcome::NoSuchProcess;
                }
                let stderr_lower = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                if stderr_lower.contains("access is denied") {
                    return SignalOutcome::PermissionDenied;
                }
                match signal {
                    // Console applications without a message loop reject non-forced
                    // taskkill; allow the stop loop to revalidate identity and escalate.
                    TerminationSignal::Term => SignalOutcome::Delivered,
                    TerminationSignal::Kill => SignalOutcome::PermissionDenied,
                }
            }
            Err(_) => {
                if matches!(self.inspect_process(pid), ProcessProbe::NotFound) {
                    SignalOutcome::NoSuchProcess
                } else {
                    SignalOutcome::PermissionDenied
                }
            }
        }
    }

    #[cfg(unix)]
    fn try_reap(&self, pid: u32) {
        if pid > 1 && pid <= i32::MAX as u32 {
            let mut status: libc::c_int = 0;
            unsafe {
                let _ = libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG);
            }
        }
    }

    #[cfg(not(unix))]
    fn try_reap(&self, _pid: u32) {}

    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn persist_state_bytes(
        &self,
        state_dir: &Path,
        state_path: &Path,
        bytes: &[u8],
    ) -> Result<(), RuntimeError> {
        atomic_write_private_file(state_dir, state_path, bytes)
    }
}

enum ProcessClassification {
    Running(ObservedProcessIdentity),
    StaleExited,
    StalePidReused {
        observed: ObservedProcessIdentity,
        detail: String,
    },
    UnrelatedProcess {
        observed: ObservedProcessIdentity,
        detail: String,
    },
    Unsafe {
        reason: RefusalReason,
        observed: Option<ObservedProcessIdentity>,
        detail: String,
    },
}

struct LaunchedChild {
    service_id: String,
    port: u16,
    child: Box<dyn SpawnedChild>,
    identity: Option<RecordedProcessIdentity>,
    started_at_unix_secs: u64,
    log_file: String,
    log_path: PathBuf,
    outcome: StartOutcome,
}

enum PlannedStart {
    AlreadyRunning {
        service_id: String,
        port: u16,
        identity: RecordedProcessIdentity,
        log_path: PathBuf,
    },
    Launch {
        spec_index: usize,
        outcome: StartOutcome,
    },
}

/// Multi-service local process orchestrator bound to a private machine-local
/// `state_dir`.
///
/// Callers must pass a private directory unique to the canonical manifest and
/// worktree and hold the exclusive registry lock across mutating operations.
pub struct ServiceRuntime {
    inner: ServiceRuntimeCore<OsProcessBackend>,
}

impl ServiceRuntime {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self::with_options(state_dir, RuntimeOptions::default())
    }

    pub fn with_options(state_dir: impl Into<PathBuf>, options: RuntimeOptions) -> Self {
        Self {
            inner: ServiceRuntimeCore::new(state_dir.into(), options, OsProcessBackend),
        }
    }

    pub fn state_dir(&self) -> &Path {
        self.inner.state_dir()
    }

    pub fn state_file_path(&self) -> PathBuf {
        self.inner.state_file_path()
    }

    pub fn service_log_path(&self, service_id: &str) -> Result<PathBuf, RuntimeError> {
        self.inner.service_log_path(service_id)
    }

    /// Starts a group of services as one unit.
    ///
    /// Already-running verified services with matching ports are preserved
    /// idempotently. Stale entries are replaced without signaling unrelated
    /// PIDs. If any launch fails (including immediate exit or state write
    /// failure), only newly launched children are stopped and prior state is
    /// preserved.
    pub fn start_group(&self, specs: &[ProcessSpec]) -> Result<GroupStartReport, RuntimeError> {
        self.with_state_lock(true, || self.inner.start_group(specs))
    }

    /// Starts a single service while preserving unrelated tracked services.
    pub fn start_service(&self, spec: &ProcessSpec) -> Result<ServiceStartReport, RuntimeError> {
        self.with_state_lock(true, || self.inner.start_service(spec))
    }

    /// Inspects all services recorded in `state_dir`.
    pub fn status_all(&self) -> Result<Vec<ServiceStatus>, RuntimeError> {
        self.inner.status_all()
    }

    /// Inspects one service by ID (returns `ServiceState::Stopped` when untracked).
    pub fn status_service(&self, service_id: &str) -> Result<ServiceStatus, RuntimeError> {
        self.inner.status_service(service_id)
    }

    /// Inspects a caller-supplied ordered list of service IDs.
    pub fn status_for(&self, service_ids: &[String]) -> Result<Vec<ServiceStatus>, RuntimeError> {
        self.inner.status_for(service_ids)
    }

    /// Stops one service after verifying its recorded OS process identity.
    pub fn stop_service(&self, service_id: &str) -> Result<ServiceStopReport, RuntimeError> {
        self.with_state_lock(false, || self.inner.stop_service(service_id))
    }

    /// Stops a specific set of services while leaving unrelated services intact.
    pub fn stop_services(&self, service_ids: &[String]) -> Result<GroupStopReport, RuntimeError> {
        self.with_state_lock(false, || self.inner.stop_services(service_ids))
    }

    /// Stops all tracked services in `state_dir`.
    pub fn stop_all(&self) -> Result<GroupStopReport, RuntimeError> {
        self.with_state_lock(false, || self.inner.stop_all())
    }

    /// Restarts a single service without disturbing unrelated tracked services.
    pub fn restart_service(
        &self,
        spec: &ProcessSpec,
    ) -> Result<ServiceRestartReport, RuntimeError> {
        self.with_state_lock(true, || self.inner.restart_service(spec))
    }

    /// Reads a bounded tail of a service's protected local log file.
    pub fn read_logs(
        &self,
        service_id: &str,
        options: LogReadOptions,
    ) -> Result<ServiceLogs, RuntimeError> {
        self.inner.read_logs(service_id, options)
    }

    fn with_state_lock<F, T>(&self, create_dir: bool, f: F) -> Result<T, RuntimeError>
    where
        F: FnOnce() -> Result<T, RuntimeError>,
    {
        let state_dir = self.inner.state_dir();
        if !create_dir {
            check_optional_dir_not_symlink(state_dir)?;
            if !state_dir.exists() {
                return f();
            }
        } else {
            ensure_private_dir(state_dir)?;
        }

        let lock_path = state_dir.join(STATE_LOCK_FILE_NAME);
        match fs::symlink_metadata(&lock_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(RuntimeError::UnsafePath(format!(
                        "refusing to use symlinked state lock file '{}'",
                        lock_path.display()
                    )));
                }
                if !meta.file_type().is_file() {
                    return Err(RuntimeError::UnsafePath(format!(
                        "state lock path '{}' is not a regular file",
                        lock_path.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(RuntimeError::Io(format!(
                    "failed to inspect state lock file '{}': {}",
                    lock_path.display(),
                    e
                )));
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let lock_file = opts.open(&lock_path).map_err(|e| {
            RuntimeError::Io(format!(
                "failed to open state lock file '{}': {}",
                lock_path.display(),
                e
            ))
        })?;
        #[cfg(unix)]
        {
            let _ = lock_file.set_permissions(fs::Permissions::from_mode(0o600));
        }

        let mut rw_lock = fd_lock::RwLock::new(lock_file);
        let deadline = Instant::now() + STATE_LOCK_WAIT_TIMEOUT;
        let _guard = loop {
            match rw_lock.try_write() {
                Ok(guard) => break guard,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(RuntimeError::Io(format!(
                            "timed out waiting for exclusive project runtime lock '{}'",
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(STATE_LOCK_POLL_INTERVAL);
                }
                Err(e) => {
                    return Err(RuntimeError::Io(format!(
                        "failed to acquire project runtime lock '{}': {}",
                        lock_path.display(),
                        e
                    )));
                }
            }
        };

        f()
    }
}

struct ServiceRuntimeCore<B: ProcessBackend> {
    state_dir: PathBuf,
    options: RuntimeOptions,
    backend: B,
}

impl<B: ProcessBackend> ServiceRuntimeCore<B> {
    fn new(state_dir: PathBuf, options: RuntimeOptions, backend: B) -> Self {
        Self {
            state_dir,
            options,
            backend,
        }
    }

    fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    fn state_file_path(&self) -> PathBuf {
        self.state_dir.join(STATE_FILE_NAME)
    }

    fn logs_dir_path(&self) -> PathBuf {
        self.state_dir.join(LOGS_DIR_NAME)
    }

    fn service_log_path(&self, service_id: &str) -> Result<PathBuf, RuntimeError> {
        validate_service_id(service_id)?;
        Ok(self.state_dir.join(expected_relative_log_file(service_id)))
    }

    fn effective_poll_interval(&self) -> Duration {
        if self.options.poll_interval.is_zero() {
            Duration::from_millis(5)
        } else {
            self.options.poll_interval
        }
    }

    fn start_service(&self, spec: &ProcessSpec) -> Result<ServiceStartReport, RuntimeError> {
        let mut group = self.start_group(std::slice::from_ref(spec))?;
        group.services.pop().ok_or_else(|| {
            RuntimeError::Io("internal error: single-service start produced no report".to_string())
        })
    }

    fn start_group(&self, specs: &[ProcessSpec]) -> Result<GroupStartReport, RuntimeError> {
        validate_spec_group(specs)?;
        ensure_private_dir(&self.state_dir)?;
        let prior_state = self.load_state()?;

        let requested_ids: HashSet<&str> = specs.iter().map(|s| s.service_id.as_str()).collect();

        // Reject case-colliding IDs against existing tracked services.
        for spec in specs {
            for existing_id in prior_state.services.keys() {
                if existing_id.eq_ignore_ascii_case(&spec.service_id)
                    && existing_id != &spec.service_id
                {
                    return Err(RuntimeError::InvalidSpec(format!(
                        "service_id '{}' collides case-insensitively with tracked service '{}'",
                        spec.service_id, existing_id
                    )));
                }
            }
        }

        // Check port conflicts against unrelated currently-running services.
        for (existing_id, record) in &prior_state.services {
            if requested_ids.contains(existing_id.as_str()) {
                continue;
            }
            if matches!(
                self.classify_record(record, &prior_state),
                ProcessClassification::Running(_)
            ) {
                for spec in specs {
                    if spec.port == record.port {
                        return Err(RuntimeError::PortConflict {
                            service_id: spec.service_id.clone(),
                            port: spec.port,
                            conflicting_service_id: existing_id.clone(),
                        });
                    }
                }
            }
        }

        // Pre-flight classify all requested services before launching anything.
        let mut plan: Vec<PlannedStart> = Vec::with_capacity(specs.len());
        let mut any_to_launch = false;

        for (idx, spec) in specs.iter().enumerate() {
            let log_path = self.service_log_path(&spec.service_id)?;
            if let Some(existing) = prior_state.services.get(&spec.service_id) {
                match self.classify_record(existing, &prior_state) {
                    ProcessClassification::Running(_) => {
                        if existing.port != spec.port {
                            return Err(RuntimeError::RunningPortMismatch {
                                service_id: spec.service_id.clone(),
                                running_port: existing.port,
                                requested_port: spec.port,
                            });
                        }
                        plan.push(PlannedStart::AlreadyRunning {
                            service_id: spec.service_id.clone(),
                            port: existing.port,
                            identity: existing.identity.clone(),
                            log_path,
                        });
                    }
                    ProcessClassification::StaleExited => {
                        any_to_launch = true;
                        plan.push(PlannedStart::Launch {
                            spec_index: idx,
                            outcome: StartOutcome::ReplacedStaleExited,
                        });
                    }
                    ProcessClassification::StalePidReused { .. } => {
                        // Old process is confirmed gone and PID belongs to a third party.
                        // Never signal that PID; launch fresh and replace the stale record.
                        any_to_launch = true;
                        plan.push(PlannedStart::Launch {
                            spec_index: idx,
                            outcome: StartOutcome::ReplacedStalePidReused,
                        });
                    }
                    ProcessClassification::UnrelatedProcess { detail, .. } => {
                        return Err(RuntimeError::ProcessRefused {
                            service_id: spec.service_id.clone(),
                            pid: Some(existing.identity.pid),
                            reason: RefusalReason::UnrelatedProcess,
                            detail,
                        });
                    }
                    ProcessClassification::Unsafe { reason, detail, .. } => {
                        return Err(RuntimeError::ProcessRefused {
                            service_id: spec.service_id.clone(),
                            pid: Some(existing.identity.pid),
                            reason,
                            detail,
                        });
                    }
                }
            } else {
                any_to_launch = true;
                plan.push(PlannedStart::Launch {
                    spec_index: idx,
                    outcome: StartOutcome::Started,
                });
            }
        }

        // Pure idempotent start: everything requested is already running cleanly.
        if !any_to_launch {
            let services = plan
                .into_iter()
                .map(|item| match item {
                    PlannedStart::AlreadyRunning {
                        service_id,
                        port,
                        identity,
                        log_path,
                    } => ServiceStartReport {
                        service_id,
                        port,
                        outcome: StartOutcome::AlreadyRunning,
                        identity,
                        log_path,
                    },
                    PlannedStart::Launch { .. } => unreachable!(),
                })
                .collect();
            return Ok(GroupStartReport { services });
        }

        let logs_dir = self.logs_dir_path();
        ensure_private_dir(&logs_dir)?;

        let mut launched: Vec<LaunchedChild> = Vec::new();
        let mut launched_by_id: BTreeMap<String, usize> = BTreeMap::new();

        for item in &plan {
            let PlannedStart::Launch {
                spec_index,
                outcome,
            } = item
            else {
                continue;
            };
            let spec = &specs[*spec_index];
            let log_rel = expected_relative_log_file(&spec.service_id);
            let log_path = self.state_dir.join(&log_rel);

            let (stdout_file, stderr_file) = match open_protected_log_handles(
                &logs_dir,
                &log_path,
                self.options.log_rotate_bytes,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    let rollback_errors = self.rollback_launched_children(&mut launched);
                    return Err(RuntimeError::LaunchFailed {
                        service_id: spec.service_id.clone(),
                        detail: err.to_string(),
                        rollback_errors,
                    });
                }
            };

            let mut child = match self.backend.spawn_process(spec, stdout_file, stderr_file) {
                Ok(c) => c,
                Err(detail) => {
                    let rollback_errors = self.rollback_launched_children(&mut launched);
                    return Err(RuntimeError::LaunchFailed {
                        service_id: spec.service_id.clone(),
                        detail,
                        rollback_errors,
                    });
                }
            };

            // Observe the newly launched child during startup_grace to detect
            // immediate failures or unsupported self-daemonizing commands.
            match self.wait_startup_stability(child.as_mut()) {
                Ok(None) => {}
                Ok(Some(exit)) => {
                    let rollback_errors = self.rollback_launched_children(&mut launched);
                    return Err(RuntimeError::ImmediateExit {
                        service_id: spec.service_id.clone(),
                        exit_code: exit.code,
                        signal: exit.signal,
                        log_path,
                        rollback_errors,
                    });
                }
                Err(detail) => {
                    let mut rollback_errors = Vec::new();
                    if let Err(e) = child.kill_and_reap() {
                        rollback_errors.push(format!("{}: {}", spec.service_id, e));
                    }
                    rollback_errors.extend(self.rollback_launched_children(&mut launched));
                    return Err(RuntimeError::LaunchFailed {
                        service_id: spec.service_id.clone(),
                        detail,
                        rollback_errors,
                    });
                }
            }

            let pid = child.pid();
            let identity = match self.capture_new_process_identity(pid) {
                Ok(id) => id,
                Err(detail) => {
                    let mut rollback_errors = Vec::new();
                    if let Err(e) = child.kill_and_reap() {
                        rollback_errors.push(format!("{}: {}", spec.service_id, e));
                    }
                    rollback_errors.extend(self.rollback_launched_children(&mut launched));
                    return Err(RuntimeError::LaunchFailed {
                        service_id: spec.service_id.clone(),
                        detail,
                        rollback_errors,
                    });
                }
            };

            // Final check immediately after identity capture so we never record a dead child.
            match child.try_wait() {
                Ok(None) => {}
                Ok(Some(exit)) => {
                    let rollback_errors = self.rollback_launched_children(&mut launched);
                    return Err(RuntimeError::ImmediateExit {
                        service_id: spec.service_id.clone(),
                        exit_code: exit.code,
                        signal: exit.signal,
                        log_path,
                        rollback_errors,
                    });
                }
                Err(detail) => {
                    let mut rollback_errors = Vec::new();
                    if let Err(e) = child.kill_and_reap() {
                        rollback_errors.push(format!("{}: {}", spec.service_id, e));
                    }
                    rollback_errors.extend(self.rollback_launched_children(&mut launched));
                    return Err(RuntimeError::LaunchFailed {
                        service_id: spec.service_id.clone(),
                        detail,
                        rollback_errors,
                    });
                }
            }

            let idx = launched.len();
            launched_by_id.insert(spec.service_id.clone(), idx);
            launched.push(LaunchedChild {
                service_id: spec.service_id.clone(),
                port: spec.port,
                child,
                identity: Some(identity),
                started_at_unix_secs: self.backend.now_unix_secs(),
                log_file: log_rel,
                log_path,
                outcome: *outcome,
            });
        }

        // Build next state preserving all prior unrelated & already-running entries.
        let mut next_state = prior_state;
        next_state.schema_version = STATE_SCHEMA_VERSION;
        for entry in &launched {
            let identity = entry.identity.clone().expect("captured identity");
            next_state.services.insert(
                entry.service_id.clone(),
                PersistedServiceRecord {
                    service_id: entry.service_id.clone(),
                    port: entry.port,
                    identity,
                    started_at_unix_secs: entry.started_at_unix_secs,
                    log_file: entry.log_file.clone(),
                },
            );
        }

        // Atomically persist state; on failure, roll back ONLY newly launched children.
        if let Err(err) = self.save_state(&next_state) {
            let rollback_errors = self.rollback_launched_children(&mut launched);
            return Err(RuntimeError::StatePersistenceFailed {
                detail: err.to_string(),
                rollback_errors,
            });
        }

        // Detach child handles cleanly now that state is durably persisted.
        let mut reports = Vec::with_capacity(plan.len());
        for item in plan {
            match item {
                PlannedStart::AlreadyRunning {
                    service_id,
                    port,
                    identity,
                    log_path,
                } => reports.push(ServiceStartReport {
                    service_id,
                    port,
                    outcome: StartOutcome::AlreadyRunning,
                    identity,
                    log_path,
                }),
                PlannedStart::Launch { spec_index, .. } => {
                    let sid = &specs[spec_index].service_id;
                    let idx = launched_by_id[sid];
                    let entry = &launched[idx];
                    reports.push(ServiceStartReport {
                        service_id: entry.service_id.clone(),
                        port: entry.port,
                        outcome: entry.outcome,
                        identity: entry.identity.clone().expect("captured identity"),
                        log_path: entry.log_path.clone(),
                    });
                }
            }
        }

        Ok(GroupStartReport { services: reports })
    }

    fn status_all(&self) -> Result<Vec<ServiceStatus>, RuntimeError> {
        let state = self.load_state()?;
        let mut out = Vec::with_capacity(state.services.len());
        for record in state.services.values() {
            out.push(self.build_status_for_record(record, &state)?);
        }
        Ok(out)
    }

    fn status_service(&self, service_id: &str) -> Result<ServiceStatus, RuntimeError> {
        validate_service_id(service_id)?;
        let state = self.load_state()?;
        if let Some(record) = state.services.get(service_id) {
            self.build_status_for_record(record, &state)
        } else {
            Ok(ServiceStatus {
                service_id: service_id.to_string(),
                state: ServiceState::Stopped,
                port: None,
                recorded: None,
                observed: None,
                started_at_unix_secs: None,
                log_path: self.service_log_path(service_id)?,
                detail: "service is not tracked as running".to_string(),
            })
        }
    }

    fn status_for(&self, service_ids: &[String]) -> Result<Vec<ServiceStatus>, RuntimeError> {
        for service_id in service_ids {
            validate_service_id(service_id)?;
        }
        let state = self.load_state()?;
        let mut statuses = Vec::with_capacity(service_ids.len());
        for service_id in service_ids {
            if let Some(record) = state.services.get(service_id) {
                statuses.push(self.build_status_for_record(record, &state)?);
            } else {
                statuses.push(ServiceStatus {
                    service_id: service_id.clone(),
                    state: ServiceState::Stopped,
                    port: None,
                    recorded: None,
                    observed: None,
                    started_at_unix_secs: None,
                    log_path: self.service_log_path(service_id)?,
                    detail: "service is not tracked as running".to_string(),
                });
            }
        }
        Ok(statuses)
    }

    fn stop_service(&self, service_id: &str) -> Result<ServiceStopReport, RuntimeError> {
        validate_service_id(service_id)?;
        let mut state = self.load_state()?;
        let Some(record) = state.services.get(service_id).cloned() else {
            return Ok(ServiceStopReport {
                service_id: service_id.to_string(),
                port: None,
                pid: None,
                outcome: StopOutcome::AlreadyStopped,
                signal_sent: None,
                detail: "service is already stopped".to_string(),
            });
        };

        let report = self.stop_recorded_service(&record, &state)?;
        state.services.remove(service_id);
        self.save_state(&state)?;
        Ok(report)
    }

    fn stop_services(&self, service_ids: &[String]) -> Result<GroupStopReport, RuntimeError> {
        if service_ids.is_empty() {
            return Err(RuntimeError::InvalidSpec(
                "at least one service_id is required to stop".to_string(),
            ));
        }

        let mut seen = HashSet::with_capacity(service_ids.len());
        for service_id in service_ids {
            validate_service_id(service_id)?;
            if !seen.insert(service_id.as_str()) {
                return Err(RuntimeError::InvalidSpec(format!(
                    "duplicate service_id '{}' in stop request",
                    service_id
                )));
            }
        }

        let mut state = self.load_state()?;
        self.stop_selected_in_state(&mut state, service_ids)
    }

    fn stop_all(&self) -> Result<GroupStopReport, RuntimeError> {
        let mut state = self.load_state()?;
        if state.services.is_empty() {
            return Ok(GroupStopReport {
                stopped: Vec::new(),
                failures: Vec::new(),
            });
        }
        let ids: Vec<String> = state.services.keys().cloned().collect();
        self.stop_selected_in_state(&mut state, &ids)
    }

    fn stop_selected_in_state(
        &self,
        state: &mut PersistedState,
        service_ids: &[String],
    ) -> Result<GroupStopReport, RuntimeError> {
        let snapshot = state.clone();
        let mut stopped = Vec::new();
        let mut failures = Vec::new();

        for service_id in service_ids {
            let Some(record) = state.services.get(service_id).cloned() else {
                stopped.push(ServiceStopReport {
                    service_id: service_id.clone(),
                    port: None,
                    pid: None,
                    outcome: StopOutcome::AlreadyStopped,
                    signal_sent: None,
                    detail: "service is already stopped".to_string(),
                });
                continue;
            };

            match self.stop_recorded_service(&record, &snapshot) {
                Ok(report) => {
                    state.services.remove(service_id);
                    if let Err(err) = self.save_state(state) {
                        return Err(RuntimeError::StatePersistenceFailed {
                            detail: err.to_string(),
                            rollback_errors: Vec::new(),
                        });
                    }
                    stopped.push(report);
                }
                Err(RuntimeError::ProcessRefused {
                    service_id,
                    pid,
                    reason,
                    detail,
                }) => {
                    failures.push(ServiceStopFailure {
                        service_id,
                        pid,
                        reason,
                        detail,
                    });
                }
                Err(other) => {
                    failures.push(ServiceStopFailure {
                        service_id: service_id.clone(),
                        pid: Some(record.identity.pid),
                        reason: RefusalReason::TerminationFailed,
                        detail: other.to_string(),
                    });
                }
            }
        }

        let report = GroupStopReport { stopped, failures };
        if report.failures.is_empty() {
            Ok(report)
        } else {
            Err(RuntimeError::GroupStopFailed { report })
        }
    }

    fn restart_service(&self, spec: &ProcessSpec) -> Result<ServiceRestartReport, RuntimeError> {
        // Validate replacement spec and check unrelated port conflicts BEFORE stopping.
        validate_spec(spec)?;
        ensure_private_dir(&self.state_dir)?;
        let prior_state = self.load_state()?;

        for (existing_id, record) in &prior_state.services {
            if existing_id == &spec.service_id {
                continue;
            }
            if existing_id.eq_ignore_ascii_case(&spec.service_id) {
                return Err(RuntimeError::InvalidSpec(format!(
                    "service_id '{}' collides case-insensitively with tracked service '{}'",
                    spec.service_id, existing_id
                )));
            }
            if record.port == spec.port
                && matches!(
                    self.classify_record(record, &prior_state),
                    ProcessClassification::Running(_)
                )
            {
                return Err(RuntimeError::PortConflict {
                    service_id: spec.service_id.clone(),
                    port: spec.port,
                    conflicting_service_id: existing_id.clone(),
                });
            }
        }

        let stop_report = self.stop_service(&spec.service_id)?;
        let start_report = self.start_service(spec)?;

        Ok(ServiceRestartReport {
            service_id: start_report.service_id,
            port: start_report.port,
            previous_pid: stop_report.pid,
            stop_outcome: stop_report.outcome,
            identity: start_report.identity,
            log_path: start_report.log_path,
        })
    }

    fn read_logs(
        &self,
        service_id: &str,
        options: LogReadOptions,
    ) -> Result<ServiceLogs, RuntimeError> {
        validate_service_id(service_id)?;
        let log_path = self.service_log_path(service_id)?;

        // Check state_dir and logs_dir are not symlinks if they exist.
        check_optional_dir_not_symlink(&self.state_dir)?;
        check_optional_dir_not_symlink(&self.logs_dir_path())?;

        match fs::symlink_metadata(&log_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(RuntimeError::UnsafePath(format!(
                        "refusing to read symlinked log file '{}'",
                        log_path.display()
                    )));
                }
                if !meta.file_type().is_file() {
                    return Err(RuntimeError::UnsafePath(format!(
                        "log path '{}' is not a regular file",
                        log_path.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ServiceLogs {
                    service_id: service_id.to_string(),
                    log_path,
                    exists: false,
                    lines: Vec::new(),
                    truncated: false,
                    bytes_read: 0,
                    total_bytes: 0,
                });
            }
            Err(e) => {
                return Err(RuntimeError::Io(format!(
                    "failed to inspect log file '{}': {}",
                    log_path.display(),
                    e
                )));
            }
        }

        let mut file = open_regular_file_read_only(&log_path)?;
        let total_bytes = file
            .metadata()
            .map_err(|e| {
                RuntimeError::Io(format!(
                    "failed to read metadata for '{}': {}",
                    log_path.display(),
                    e
                ))
            })?
            .len();

        let max_lines = options.max_lines.min(HARD_MAX_LOG_LINES);
        let max_bytes = options.max_bytes.min(HARD_MAX_LOG_BYTES);

        if max_lines == 0 || max_bytes == 0 || total_bytes == 0 {
            return Ok(ServiceLogs {
                service_id: service_id.to_string(),
                log_path,
                exists: true,
                lines: Vec::new(),
                truncated: total_bytes > 0,
                bytes_read: 0,
                total_bytes,
            });
        }

        let window_bytes = total_bytes.min(max_bytes as u64);
        let start_offset = total_bytes.saturating_sub(window_bytes);
        let landed_mid_line = if start_offset > 0 {
            file.seek(SeekFrom::Start(start_offset - 1)).map_err(|e| {
                RuntimeError::Io(format!(
                    "failed to seek log file '{}': {}",
                    log_path.display(),
                    e
                ))
            })?;
            let mut prev = [0u8; 1];
            file.read_exact(&mut prev).map_err(|e| {
                RuntimeError::Io(format!(
                    "failed to read log boundary byte in '{}': {}",
                    log_path.display(),
                    e
                ))
            })?;
            prev[0] != b'\n'
        } else {
            file.seek(SeekFrom::Start(0)).map_err(|e| {
                RuntimeError::Io(format!(
                    "failed to seek log file '{}': {}",
                    log_path.display(),
                    e
                ))
            })?;
            false
        };

        let mut buf = Vec::with_capacity(window_bytes as usize);
        file.take(window_bytes).read_to_end(&mut buf).map_err(|e| {
            RuntimeError::Io(format!(
                "failed to read log file '{}': {}",
                log_path.display(),
                e
            ))
        })?;

        let bytes_read = buf.len();
        let truncated_by_bytes = start_offset > 0 || total_bytes > bytes_read as u64;

        let text = String::from_utf8_lossy(&buf);
        let mut all_lines: Vec<String> = text
            .lines()
            .map(|line| line.trim_end_matches('\r').to_string())
            .collect();

        // When reading from mid-line, drop the leading partial fragment if there
        // is at least one complete line after the first newline.
        if landed_mid_line {
            if let Some(newline_pos) = text.find('\n') {
                let remainder = &text[newline_pos + 1..];
                if !remainder.is_empty() {
                    all_lines = remainder
                        .lines()
                        .map(|line| line.trim_end_matches('\r').to_string())
                        .collect();
                }
            }
        }

        let truncated_by_lines = all_lines.len() > max_lines;
        let lines = if truncated_by_lines {
            all_lines.split_off(all_lines.len() - max_lines)
        } else {
            all_lines
        };

        Ok(ServiceLogs {
            service_id: service_id.to_string(),
            log_path,
            exists: true,
            lines,
            truncated: truncated_by_bytes || truncated_by_lines,
            bytes_read,
            total_bytes,
        })
    }

    fn wait_startup_stability(
        &self,
        child: &mut dyn SpawnedChild,
    ) -> Result<Option<ChildExit>, String> {
        let poll = self.effective_poll_interval();
        let deadline = Instant::now() + self.options.startup_grace;

        loop {
            if let Some(exit) = child.try_wait()? {
                return Ok(Some(exit));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(now);
            self.backend.sleep(poll.min(remaining));
        }
    }

    fn capture_new_process_identity(&self, pid: u32) -> Result<RecordedProcessIdentity, String> {
        if pid <= 1 || pid == self.backend.current_pid() {
            return Err(format!("refusing to record unsafe spawned PID {}", pid));
        }
        #[cfg(unix)]
        if pid > i32::MAX as u32 {
            return Err(format!("refusing to record out-of-range Unix PID {}", pid));
        }

        match self.backend.inspect_process(pid) {
            ProcessProbe::Alive(observed) => {
                let start_time_secs =
                    observed
                        .start_time_secs
                        .filter(|&ts| ts > 0)
                        .ok_or_else(|| {
                            format!(
                                "OS did not expose a valid start time for newly spawned PID {}",
                                pid
                            )
                        })?;
                if observed.process_name.trim().is_empty() {
                    return Err(format!(
                        "OS did not expose a process name for newly spawned PID {}",
                        pid
                    ));
                }
                if self.backend.require_user_id_in_record()
                    && observed
                        .user_id
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                {
                    return Err(format!(
                        "OS did not expose a user ID for newly spawned PID {}",
                        pid
                    ));
                }
                Ok(RecordedProcessIdentity {
                    pid,
                    start_time_secs,
                    process_name: observed.process_name,
                    exe_path: observed.exe_path,
                    user_id: observed.user_id,
                })
            }
            ProcessProbe::NotFound => Err(format!(
                "newly spawned PID {} exited before identity capture completed",
                pid
            )),
            ProcessProbe::PermissionDenied => Err(format!(
                "permission denied inspecting newly spawned PID {}",
                pid
            )),
            ProcessProbe::Unreadable(msg) => Err(format!(
                "failed to capture process identity for PID {}: {}",
                pid, msg
            )),
        }
    }

    fn rollback_launched_children(&self, launched: &mut Vec<LaunchedChild>) -> Vec<String> {
        let mut errors = Vec::new();
        let poll = self.effective_poll_interval();
        let mut pending: Vec<LaunchedChild> = Vec::new();
        let mut signaled_any = false;

        // Phase 1: check already-exited children and send SIGTERM to all verified
        // running rolled-back children first so they share one stop_grace deadline.
        for mut entry in launched.drain(..).rev() {
            match entry.child.try_wait() {
                Ok(Some(_)) => continue,
                Ok(None) => {}
                Err(e) => {
                    errors.push(format!("{}: {}", entry.service_id, e));
                    continue;
                }
            }

            if let Some(ref recorded) = entry.identity {
                let dummy_state = PersistedState {
                    schema_version: STATE_SCHEMA_VERSION,
                    services: BTreeMap::from([(
                        entry.service_id.clone(),
                        PersistedServiceRecord {
                            service_id: entry.service_id.clone(),
                            port: entry.port,
                            identity: recorded.clone(),
                            started_at_unix_secs: entry.started_at_unix_secs,
                            log_file: entry.log_file.clone(),
                        },
                    )]),
                };
                let rec = &dummy_state.services[&entry.service_id];
                if matches!(
                    self.classify_record(rec, &dummy_state),
                    ProcessClassification::Running(_)
                ) {
                    let _ = self
                        .backend
                        .send_signal(recorded.pid, TerminationSignal::Term);
                    signaled_any = true;
                    pending.push(entry);
                    continue;
                }
            }

            if let Err(e) = entry.child.kill_and_reap() {
                errors.push(format!("{}: {}", entry.service_id, e));
            }
        }

        // Phase 2: share a single stop_grace deadline across all SIGTERM'd children.
        if signaled_any && !pending.is_empty() {
            let deadline = Instant::now() + self.options.stop_grace;
            loop {
                let mut still_running = Vec::with_capacity(pending.len());
                for mut entry in pending.drain(..) {
                    match entry.child.try_wait() {
                        Ok(Some(_)) => {}
                        Ok(None) => still_running.push(entry),
                        Err(e) => errors.push(format!("{}: {}", entry.service_id, e)),
                    }
                }
                pending = still_running;
                if pending.is_empty() {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                self.backend.sleep(poll.min(remaining));
            }
        }

        // Phase 3: force-kill and reap any remaining children that ignored SIGTERM.
        for mut entry in pending {
            if let Err(e) = entry.child.kill_and_reap() {
                errors.push(format!("{}: {}", entry.service_id, e));
            }
        }

        errors
    }

    fn stop_recorded_service(
        &self,
        record: &PersistedServiceRecord,
        state: &PersistedState,
    ) -> Result<ServiceStopReport, RuntimeError> {
        let pid = record.identity.pid;

        // Initial classification.
        match self.classify_record(record, state) {
            ProcessClassification::StaleExited => {
                return Ok(ServiceStopReport {
                    service_id: record.service_id.clone(),
                    port: Some(record.port),
                    pid: Some(pid),
                    outcome: StopOutcome::CleanedStaleExited,
                    signal_sent: None,
                    detail: format!(
                        "recorded PID {} is no longer running; cleaned stale state entry",
                        pid
                    ),
                });
            }
            ProcessClassification::StalePidReused { detail, .. } => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason: RefusalReason::StalePidReused,
                    detail,
                });
            }
            ProcessClassification::UnrelatedProcess { detail, .. } => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason: RefusalReason::UnrelatedProcess,
                    detail,
                });
            }
            ProcessClassification::Unsafe { reason, detail, .. } => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason,
                    detail,
                });
            }
            ProcessClassification::Running(_) => {}
        }

        // Revalidate identity immediately before sending SIGTERM.
        match self.classify_record(record, state) {
            ProcessClassification::Running(_) => {}
            ProcessClassification::StaleExited => {
                return Ok(ServiceStopReport {
                    service_id: record.service_id.clone(),
                    port: Some(record.port),
                    pid: Some(pid),
                    outcome: StopOutcome::Stopped,
                    signal_sent: None,
                    detail: format!("PID {} exited before termination signal was sent", pid),
                });
            }
            ProcessClassification::StalePidReused { detail, .. } => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason: RefusalReason::StalePidReused,
                    detail,
                });
            }
            ProcessClassification::UnrelatedProcess { detail, .. } => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason: RefusalReason::UnrelatedProcess,
                    detail,
                });
            }
            ProcessClassification::Unsafe { reason, detail, .. } => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason,
                    detail,
                });
            }
        }

        // Send graceful termination signal.
        match self.backend.send_signal(pid, TerminationSignal::Term) {
            SignalOutcome::PermissionDenied => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason: RefusalReason::PermissionDenied,
                    detail: format!("permission denied sending SIGTERM to PID {}", pid),
                });
            }
            SignalOutcome::NoSuchProcess => {
                self.backend.try_reap(pid);
                return Ok(ServiceStopReport {
                    service_id: record.service_id.clone(),
                    port: Some(record.port),
                    pid: Some(pid),
                    outcome: StopOutcome::Stopped,
                    signal_sent: Some(TerminationSignal::Term),
                    detail: format!("PID {} already exited as SIGTERM was delivered", pid),
                });
            }
            SignalOutcome::Delivered => {}
        }

        // Poll until our verified process exits or grace window elapses.
        let poll = self.effective_poll_interval();
        let grace_deadline = Instant::now() + self.options.stop_grace;
        loop {
            self.backend.try_reap(pid);
            match self.classify_record(record, state) {
                ProcessClassification::StaleExited => {
                    return Ok(ServiceStopReport {
                        service_id: record.service_id.clone(),
                        port: Some(record.port),
                        pid: Some(pid),
                        outcome: StopOutcome::Stopped,
                        signal_sent: Some(TerminationSignal::Term),
                        detail: format!("stopped PID {} cleanly with SIGTERM", pid),
                    });
                }
                ProcessClassification::StalePidReused { .. } => {
                    // Our verified process exited after SIGTERM and the OS reused its PID.
                    // Never escalate to SIGKILL on the new process.
                    return Ok(ServiceStopReport {
                        service_id: record.service_id.clone(),
                        port: Some(record.port),
                        pid: Some(pid),
                        outcome: StopOutcome::Stopped,
                        signal_sent: Some(TerminationSignal::Term),
                        detail: format!(
                            "PID {} exited after SIGTERM (PID subsequently reused by another process; skipped SIGKILL)",
                            pid
                        ),
                    });
                }
                ProcessClassification::UnrelatedProcess { detail, .. } => {
                    return Err(RuntimeError::ProcessRefused {
                        service_id: record.service_id.clone(),
                        pid: Some(pid),
                        reason: RefusalReason::UnrelatedProcess,
                        detail: format!(
                            "aborted SIGKILL escalation because PID {} identity changed: {}",
                            pid, detail
                        ),
                    });
                }
                ProcessClassification::Unsafe {
                    reason: RefusalReason::UnverifiableIdentity,
                    ..
                } => {
                    // On Unix (notably macOS), a process mid-teardown after SIGTERM can
                    // briefly return unreadable metadata from proc_pidinfo while kill(pid, 0)
                    // still succeeds. Keep polling until teardown finishes or grace expires;
                    // the pre-SIGKILL gate below still refuses escalation if unverifiable.
                }
                ProcessClassification::Unsafe { reason, detail, .. } => {
                    return Err(RuntimeError::ProcessRefused {
                        service_id: record.service_id.clone(),
                        pid: Some(pid),
                        reason,
                        detail: format!(
                            "aborted SIGKILL escalation because PID {} became unverifiable: {}",
                            pid, detail
                        ),
                    });
                }
                ProcessClassification::Running(_) => {}
            }

            let now = Instant::now();
            if now >= grace_deadline {
                break;
            }
            let remaining = grace_deadline.saturating_duration_since(now);
            self.backend.sleep(poll.min(remaining));
        }

        // Revalidate identity immediately before escalating to SIGKILL.
        self.backend.try_reap(pid);
        match self.classify_record(record, state) {
            ProcessClassification::Running(_) => {}
            ProcessClassification::StaleExited => {
                return Ok(ServiceStopReport {
                    service_id: record.service_id.clone(),
                    port: Some(record.port),
                    pid: Some(pid),
                    outcome: StopOutcome::Stopped,
                    signal_sent: Some(TerminationSignal::Term),
                    detail: format!("stopped PID {} cleanly with SIGTERM", pid),
                });
            }
            ProcessClassification::StalePidReused { .. } => {
                return Ok(ServiceStopReport {
                    service_id: record.service_id.clone(),
                    port: Some(record.port),
                    pid: Some(pid),
                    outcome: StopOutcome::Stopped,
                    signal_sent: Some(TerminationSignal::Term),
                    detail: format!(
                        "PID {} exited after SIGTERM (PID subsequently reused; skipped SIGKILL)",
                        pid
                    ),
                });
            }
            ProcessClassification::UnrelatedProcess { detail, .. } => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason: RefusalReason::UnrelatedProcess,
                    detail: format!(
                        "refusing SIGKILL because PID {} identity changed: {}",
                        pid, detail
                    ),
                });
            }
            ProcessClassification::Unsafe { reason, detail, .. } => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason,
                    detail: format!(
                        "refusing SIGKILL because PID {} could not be verified: {}",
                        pid, detail
                    ),
                });
            }
        }

        match self.backend.send_signal(pid, TerminationSignal::Kill) {
            SignalOutcome::PermissionDenied => {
                return Err(RuntimeError::ProcessRefused {
                    service_id: record.service_id.clone(),
                    pid: Some(pid),
                    reason: RefusalReason::PermissionDenied,
                    detail: format!("permission denied sending SIGKILL to PID {}", pid),
                });
            }
            SignalOutcome::NoSuchProcess => {
                self.backend.try_reap(pid);
                return Ok(ServiceStopReport {
                    service_id: record.service_id.clone(),
                    port: Some(record.port),
                    pid: Some(pid),
                    outcome: StopOutcome::Stopped,
                    signal_sent: Some(TerminationSignal::Term),
                    detail: format!("PID {} exited just before SIGKILL", pid),
                });
            }
            SignalOutcome::Delivered => {}
        }

        let kill_deadline = Instant::now() + self.options.force_kill_wait;
        loop {
            self.backend.try_reap(pid);
            match self.classify_record(record, state) {
                ProcessClassification::StaleExited
                | ProcessClassification::StalePidReused { .. } => {
                    return Ok(ServiceStopReport {
                        service_id: record.service_id.clone(),
                        port: Some(record.port),
                        pid: Some(pid),
                        outcome: StopOutcome::Stopped,
                        signal_sent: Some(TerminationSignal::Kill),
                        detail: format!("terminated PID {} with SIGKILL", pid),
                    });
                }
                ProcessClassification::Running(_)
                | ProcessClassification::Unsafe {
                    reason: RefusalReason::UnverifiableIdentity,
                    ..
                } => {}
                ProcessClassification::UnrelatedProcess { .. }
                | ProcessClassification::Unsafe { .. } => {
                    // Original process is no longer matching; do not send any more signals.
                    return Ok(ServiceStopReport {
                        service_id: record.service_id.clone(),
                        port: Some(record.port),
                        pid: Some(pid),
                        outcome: StopOutcome::Stopped,
                        signal_sent: Some(TerminationSignal::Kill),
                        detail: format!("terminated PID {} with SIGKILL", pid),
                    });
                }
            }

            let now = Instant::now();
            if now >= kill_deadline {
                break;
            }
            let remaining = kill_deadline.saturating_duration_since(now);
            self.backend.sleep(poll.min(remaining));
        }

        Err(RuntimeError::ProcessRefused {
            service_id: record.service_id.clone(),
            pid: Some(pid),
            reason: RefusalReason::TerminationFailed,
            detail: format!(
                "PID {} is still running after SIGTERM and SIGKILL escalation",
                pid
            ),
        })
    }

    fn build_status_for_record(
        &self,
        record: &PersistedServiceRecord,
        state: &PersistedState,
    ) -> Result<ServiceStatus, RuntimeError> {
        let log_path = self.service_log_path(&record.service_id)?;
        let (service_state, observed, detail) = match self.classify_record(record, state) {
            ProcessClassification::Running(obs) => (
                ServiceState::Running,
                Some(obs),
                format!(
                    "running (PID {}, verified start time {})",
                    record.identity.pid, record.identity.start_time_secs
                ),
            ),
            ProcessClassification::StaleExited => (
                ServiceState::StaleExited,
                None,
                format!(
                    "stale entry: recorded PID {} is no longer running",
                    record.identity.pid
                ),
            ),
            ProcessClassification::StalePidReused { observed, detail } => {
                (ServiceState::StalePidReused, Some(observed), detail)
            }
            ProcessClassification::UnrelatedProcess { observed, detail } => {
                (ServiceState::UnrelatedProcess, Some(observed), detail)
            }
            ProcessClassification::Unsafe {
                observed, detail, ..
            } => (ServiceState::UnsafeIdentity, observed, detail),
        };

        Ok(ServiceStatus {
            service_id: record.service_id.clone(),
            state: service_state,
            port: Some(record.port),
            recorded: Some(record.identity.clone()),
            observed,
            started_at_unix_secs: Some(record.started_at_unix_secs),
            log_path,
            detail,
        })
    }

    fn classify_record(
        &self,
        record: &PersistedServiceRecord,
        state: &PersistedState,
    ) -> ProcessClassification {
        let pid = record.identity.pid;

        // 1. Refuse ambiguous ownership if multiple tracked services claim the same PID.
        let owners: Vec<&str> = state
            .services
            .values()
            .filter(|r| r.identity.pid == pid)
            .map(|r| r.service_id.as_str())
            .collect();
        if owners.len() > 1 {
            return ProcessClassification::Unsafe {
                reason: RefusalReason::AmbiguousOwnership,
                observed: None,
                detail: format!(
                    "ambiguous state: PID {} is claimed by multiple services ({})",
                    pid,
                    owners.join(", ")
                ),
            };
        }

        // 2. Refuse invalid or self PIDs.
        if pid <= 1 || pid == self.backend.current_pid() {
            return ProcessClassification::Unsafe {
                reason: RefusalReason::InvalidPid,
                observed: None,
                detail: format!("recorded PID {} is invalid or reserved", pid),
            };
        }
        #[cfg(unix)]
        if pid > i32::MAX as u32 {
            return ProcessClassification::Unsafe {
                reason: RefusalReason::InvalidPid,
                observed: None,
                detail: format!("recorded PID {} exceeds Unix pid_t range", pid),
            };
        }

        // 3. Refuse missing required identity fields in state.
        if record.identity.start_time_secs == 0 {
            return ProcessClassification::Unsafe {
                reason: RefusalReason::MissingIdentity,
                observed: None,
                detail: format!("recorded PID {} is missing process start time", pid),
            };
        }
        if record.identity.process_name.trim().is_empty() {
            return ProcessClassification::Unsafe {
                reason: RefusalReason::MissingIdentity,
                observed: None,
                detail: format!("recorded PID {} is missing process name", pid),
            };
        }
        if self.backend.require_user_id_in_record()
            && record
                .identity
                .user_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return ProcessClassification::Unsafe {
                reason: RefusalReason::MissingIdentity,
                observed: None,
                detail: format!("recorded PID {} is missing process user ID", pid),
            };
        }

        // 4. Inspect live OS process.
        let observed = match self.backend.inspect_process(pid) {
            ProcessProbe::NotFound => return ProcessClassification::StaleExited,
            ProcessProbe::PermissionDenied => {
                return ProcessClassification::Unsafe {
                    reason: RefusalReason::PermissionDenied,
                    observed: None,
                    detail: format!("permission denied inspecting live PID {}", pid),
                };
            }
            ProcessProbe::Unreadable(msg) => {
                return ProcessClassification::Unsafe {
                    reason: RefusalReason::UnverifiableIdentity,
                    observed: None,
                    detail: msg,
                };
            }
            ProcessProbe::Alive(obs) => obs,
        };

        // 5. Verify live start time (primary PID-reuse defense).
        let Some(live_start_time) = observed.start_time_secs.filter(|&ts| ts > 0) else {
            return ProcessClassification::Unsafe {
                reason: RefusalReason::UnverifiableIdentity,
                observed: Some(observed),
                detail: format!("live PID {} does not expose a verifiable start time", pid),
            };
        };

        if live_start_time != record.identity.start_time_secs {
            let detail = format!(
                "stale entry: PID {} was reused by '{}' (recorded start time {}, observed {})",
                pid, observed.process_name, record.identity.start_time_secs, live_start_time
            );
            return ProcessClassification::StalePidReused { observed, detail };
        }

        // 6. Verify owner user ID when recorded.
        if let Some(ref expected_uid) = record.identity.user_id {
            match observed.user_id.as_deref() {
                None => {
                    return ProcessClassification::Unsafe {
                        reason: RefusalReason::UnverifiableIdentity,
                        observed: Some(observed),
                        detail: format!("live PID {} does not expose owner user ID", pid),
                    };
                }
                Some(live_uid)
                    if !strings_match(
                        expected_uid,
                        live_uid,
                        self.backend.case_insensitive_identity(),
                    ) =>
                {
                    let detail = format!(
                        "PID {} belongs to a different user (recorded '{}', observed '{}')",
                        pid, expected_uid, live_uid
                    );
                    return ProcessClassification::UnrelatedProcess { observed, detail };
                }
                Some(_) => {}
            }
        }

        // 7. Verify executable path when recorded.
        let mut exe_path_verified = false;
        if let Some(ref expected_exe) = record.identity.exe_path {
            match observed.exe_path.as_deref() {
                None => {
                    return ProcessClassification::Unsafe {
                        reason: RefusalReason::UnverifiableIdentity,
                        observed: Some(observed),
                        detail: format!("live PID {} does not expose executable path", pid),
                    };
                }
                Some(live_exe)
                    if !strings_match(
                        expected_exe,
                        live_exe,
                        self.backend.case_insensitive_identity(),
                    ) =>
                {
                    let detail = format!(
                        "PID {} executable does not match recorded service (recorded '{}', observed '{}')",
                        pid, expected_exe, live_exe
                    );
                    return ProcessClassification::UnrelatedProcess { observed, detail };
                }
                Some(_) => {
                    exe_path_verified = true;
                }
            }
        }

        // 8. Verify process name.
        // When exe_path is already verified alongside PID, start_time, and user_id,
        // allow runtime process.title / PR_SET_NAME mutations (e.g. Next.js, Node,
        // or Python workers renaming themselves after startup).
        if !exe_path_verified {
            if observed.process_name.trim().is_empty() {
                return ProcessClassification::Unsafe {
                    reason: RefusalReason::UnverifiableIdentity,
                    observed: Some(observed),
                    detail: format!("live PID {} has empty process name", pid),
                };
            }
            if !strings_match(
                &record.identity.process_name,
                &observed.process_name,
                self.backend.case_insensitive_identity(),
            ) {
                let detail = format!(
                    "PID {} process name does not match recorded service (recorded '{}', observed '{}')",
                    pid, record.identity.process_name, observed.process_name
                );
                return ProcessClassification::UnrelatedProcess { observed, detail };
            }
        }

        ProcessClassification::Running(observed)
    }

    fn load_state(&self) -> Result<PersistedState, RuntimeError> {
        check_optional_dir_not_symlink(&self.state_dir)?;
        let state_path = self.state_file_path();

        match fs::symlink_metadata(&state_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(RuntimeError::UnsafePath(format!(
                        "refusing to read symlinked state file '{}'",
                        state_path.display()
                    )));
                }
                if !meta.file_type().is_file() {
                    return Err(RuntimeError::UnsafePath(format!(
                        "state path '{}' is not a regular file",
                        state_path.display()
                    )));
                }
                if meta.len() > MAX_STATE_FILE_BYTES {
                    return Err(RuntimeError::CorruptState(format!(
                        "state file '{}' exceeds maximum size of {} bytes",
                        state_path.display(),
                        MAX_STATE_FILE_BYTES
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PersistedState::default());
            }
            Err(e) => {
                return Err(RuntimeError::Io(format!(
                    "failed to inspect state file '{}': {}",
                    state_path.display(),
                    e
                )));
            }
        }

        let file = open_regular_file_read_only(&state_path)?;
        let mut raw = String::new();
        file.take(MAX_STATE_FILE_BYTES + 1)
            .read_to_string(&mut raw)
            .map_err(|e| {
                RuntimeError::Io(format!(
                    "failed to read state file '{}': {}",
                    state_path.display(),
                    e
                ))
            })?;

        if raw.len() as u64 > MAX_STATE_FILE_BYTES {
            return Err(RuntimeError::CorruptState(format!(
                "state file '{}' exceeds maximum size of {} bytes",
                state_path.display(),
                MAX_STATE_FILE_BYTES
            )));
        }

        let parsed: PersistedState = serde_json::from_str(&raw).map_err(|e| {
            RuntimeError::CorruptState(format!(
                "invalid JSON in state file '{}': {}",
                state_path.display(),
                e
            ))
        })?;

        if parsed.schema_version != STATE_SCHEMA_VERSION {
            return Err(RuntimeError::CorruptState(format!(
                "unsupported runtime state schema version {} (expected {})",
                parsed.schema_version, STATE_SCHEMA_VERSION
            )));
        }

        for (key, rec) in &parsed.services {
            validate_service_id(key).map_err(|e| {
                RuntimeError::CorruptState(format!("invalid service key in state file: {}", e))
            })?;
            if key != &rec.service_id {
                return Err(RuntimeError::CorruptState(format!(
                    "state entry key '{}' does not match record service_id '{}'",
                    key, rec.service_id
                )));
            }
            if rec.port == 0 {
                return Err(RuntimeError::CorruptState(format!(
                    "state entry '{}' has invalid port 0",
                    key
                )));
            }
            let expected_log = expected_relative_log_file(key);
            if rec.log_file != expected_log {
                return Err(RuntimeError::CorruptState(format!(
                    "state entry '{}' has unexpected log path '{}'",
                    key, rec.log_file
                )));
            }
        }

        Ok(parsed)
    }

    fn save_state(&self, state: &PersistedState) -> Result<(), RuntimeError> {
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| RuntimeError::Io(format!("failed to serialize runtime state: {}", e)))?;
        self.backend
            .persist_state_bytes(&self.state_dir, &self.state_file_path(), &bytes)
    }
}

#[cfg(target_os = "linux")]
fn is_linux_proc_zombie(pid: u32) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{}/stat", pid)) else {
        return false;
    };
    // Process name in parens may contain spaces; the state char follows the last ") ".
    let Some(pos) = stat.rfind(") ") else {
        return false;
    };
    matches!(stat.as_bytes().get(pos + 2), Some(b'Z' | b'X' | b'x'))
}

fn strings_match(a: &str, b: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn check_optional_dir_not_symlink(dir: &Path) -> Result<(), RuntimeError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RuntimeError::UnsafePath(format!(
                    "refusing to use symlinked directory '{}'",
                    dir.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(RuntimeError::UnsafePath(format!(
                    "path '{}' is not a directory",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(RuntimeError::Io(format!(
            "failed to inspect directory '{}': {}",
            dir.display(),
            e
        ))),
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), RuntimeError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RuntimeError::UnsafePath(format!(
                    "refusing to use symlinked directory '{}'",
                    dir.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(RuntimeError::UnsafePath(format!(
                    "path '{}' is not a directory",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            builder.mode(0o700);
            builder.create(dir).map_err(|ce| {
                RuntimeError::Io(format!(
                    "failed to create private directory '{}': {}",
                    dir.display(),
                    ce
                ))
            })?;
        }
        Err(e) => {
            return Err(RuntimeError::Io(format!(
                "failed to inspect directory '{}': {}",
                dir.display(),
                e
            )));
        }
    }

    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            RuntimeError::Io(format!(
                "failed to enforce 0700 permissions on '{}': {}",
                dir.display(),
                e
            ))
        })?;
    }

    Ok(())
}

fn ensure_not_symlink_or_non_regular(path: &Path) -> Result<Option<fs::Metadata>, RuntimeError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RuntimeError::UnsafePath(format!(
                    "refusing to operate on symlink '{}'",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(RuntimeError::UnsafePath(format!(
                    "path '{}' is not a regular file",
                    path.display()
                )));
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(RuntimeError::Io(format!(
            "failed to inspect '{}': {}",
            path.display(),
            e
        ))),
    }
}

fn open_regular_file_read_only(path: &Path) -> Result<File, RuntimeError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);

    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return RuntimeError::UnsafePath(format!(
                "refusing to follow symlink '{}'",
                path.display()
            ));
        }
        RuntimeError::Io(format!("failed to open '{}': {}", path.display(), e))
    })?;

    let meta = file.metadata().map_err(|e| {
        RuntimeError::Io(format!(
            "failed to read metadata for '{}': {}",
            path.display(),
            e
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(RuntimeError::UnsafePath(format!(
            "opened path '{}' is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

fn open_protected_log_handles(
    logs_dir: &Path,
    log_path: &Path,
    rotate_bytes: u64,
) -> Result<(File, File), RuntimeError> {
    ensure_private_dir(logs_dir)?;

    if let Some(meta) = ensure_not_symlink_or_non_regular(log_path)? {
        if rotate_bytes > 0 && meta.len() >= rotate_bytes {
            let prev_path = PathBuf::from(format!("{}.prev", log_path.display()));
            if ensure_not_symlink_or_non_regular(&prev_path)?.is_some() {
                let _ = fs::remove_file(&prev_path);
            }
            fs::rename(log_path, &prev_path).map_err(|e| {
                RuntimeError::Io(format!(
                    "failed to rotate oversized log '{}': {}",
                    log_path.display(),
                    e
                ))
            })?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let stdout_file = opts.open(log_path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return RuntimeError::UnsafePath(format!(
                "refusing to write symlinked log '{}'",
                log_path.display()
            ));
        }
        RuntimeError::Io(format!(
            "failed to open service log '{}': {}",
            log_path.display(),
            e
        ))
    })?;

    let meta = stdout_file.metadata().map_err(|e| {
        RuntimeError::Io(format!(
            "failed to inspect opened log '{}': {}",
            log_path.display(),
            e
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(RuntimeError::UnsafePath(format!(
            "opened log path '{}' is not a regular file",
            log_path.display()
        )));
    }

    #[cfg(unix)]
    {
        stdout_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                RuntimeError::Io(format!(
                    "failed to enforce 0600 permissions on log '{}': {}",
                    log_path.display(),
                    e
                ))
            })?;
    }

    let stderr_file = stdout_file.try_clone().map_err(|e| {
        RuntimeError::Io(format!(
            "failed to duplicate log handle for '{}': {}",
            log_path.display(),
            e
        ))
    })?;

    Ok((stdout_file, stderr_file))
}

fn atomic_write_private_file(
    state_dir: &Path,
    state_path: &Path,
    bytes: &[u8],
) -> Result<(), RuntimeError> {
    ensure_private_dir(state_dir)?;
    let _ = ensure_not_symlink_or_non_regular(state_path)?;

    let mut temp = tempfile::Builder::new()
        .prefix(".runtime-state.tmp-")
        .tempfile_in(state_dir)
        .map_err(|e| {
            RuntimeError::Io(format!(
                "failed to create temporary state file in '{}': {}",
                state_dir.display(),
                e
            ))
        })?;

    #[cfg(unix)]
    {
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                RuntimeError::Io(format!(
                    "failed to set 0600 permissions on temporary state file: {}",
                    e
                ))
            })?;
    }

    temp.write_all(bytes)
        .map_err(|e| RuntimeError::Io(format!("failed to write temporary state file: {}", e)))?;
    temp.flush()
        .map_err(|e| RuntimeError::Io(format!("failed to flush temporary state file: {}", e)))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| RuntimeError::Io(format!("failed to sync temporary state file: {}", e)))?;

    // Re-verify target has not been swapped for a symlink before atomic replace.
    let _ = ensure_not_symlink_or_non_regular(state_path)?;

    temp.persist(state_path).map_err(|e| {
        RuntimeError::Io(format!(
            "failed to atomically persist state file '{}': {}",
            state_path.display(),
            e.error
        ))
    })?;

    #[cfg(unix)]
    {
        if let Ok(dir_handle) = File::open(state_dir) {
            let _ = dir_handle.sync_all();
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn fast_options() -> RuntimeOptions {
        RuntimeOptions {
            startup_grace: Duration::from_millis(80),
            stop_grace: Duration::from_millis(1_500),
            force_kill_wait: Duration::from_millis(1_000),
            poll_interval: Duration::from_millis(15),
            log_rotate_bytes: DEFAULT_LOG_ROTATE_BYTES,
        }
    }

    #[cfg(unix)]
    fn long_running_cmd(seconds: u32) -> Vec<String> {
        vec!["sleep".to_string(), seconds.to_string()]
    }

    #[cfg(windows)]
    fn long_running_cmd(seconds: u32) -> Vec<String> {
        vec![
            "powershell".to_string(),
            "-NoProfile".to_string(),
            "-Command".to_string(),
            format!("Start-Sleep -Seconds {}", seconds),
        ]
    }

    #[cfg(unix)]
    fn immediate_exit_cmd(code: i32) -> Vec<String> {
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("exit {}", code),
        ]
    }

    #[cfg(windows)]
    fn immediate_exit_cmd(code: i32) -> Vec<String> {
        vec![
            "cmd".to_string(),
            "/C".to_string(),
            format!("exit {}", code),
        ]
    }

    fn make_spec(service_id: &str, command: Vec<String>, cwd: &Path, port: u16) -> ProcessSpec {
        let mut env = BTreeMap::new();
        env.insert("PORT".to_string(), port.to_string());
        ProcessSpec {
            service_id: service_id.to_string(),
            command,
            cwd: cwd.to_path_buf(),
            env,
            port,
        }
    }

    struct CleanupGuard {
        runtime: ServiceRuntime,
    }

    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            let _ = self.runtime.stop_all();
        }
    }

    #[test]
    fn test_start_status_idempotent_and_stop_group_real_processes() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, fast_options()),
        };
        let rt = &guard.runtime;

        let specs = vec![
            make_spec("api", long_running_cmd(30), &work_dir, 4501),
            make_spec("web", long_running_cmd(30), &work_dir, 4502),
        ];

        let started = rt.start_group(&specs).unwrap();
        assert_eq!(started.services.len(), 2);
        assert_eq!(started.services[0].outcome, StartOutcome::Started);
        assert_eq!(started.services[1].outcome, StartOutcome::Started);
        let api_pid = started.services[0].identity.pid;
        let web_pid = started.services[1].identity.pid;
        assert_ne!(api_pid, web_pid);

        // Status reports both running with recorded identity.
        let statuses = rt.status_all().unwrap();
        assert_eq!(statuses.len(), 2);
        assert!(statuses.iter().all(|s| s.state == ServiceState::Running));

        // Idempotent second start reuses existing verified PIDs without spawning duplicates.
        let second = rt.start_group(&specs).unwrap();
        assert_eq!(second.services[0].outcome, StartOutcome::AlreadyRunning);
        assert_eq!(second.services[1].outcome, StartOutcome::AlreadyRunning);
        assert_eq!(second.services[0].identity.pid, api_pid);
        assert_eq!(second.services[1].identity.pid, web_pid);

        // Stop all cleanly terminates both.
        let stopped = rt.stop_all().unwrap();
        assert_eq!(stopped.stopped.len(), 2);
        assert!(stopped.failures.is_empty());
        assert!(rt.status_all().unwrap().is_empty());

        // Stopping again is idempotent.
        let stopped_again = rt.stop_service("api").unwrap();
        assert_eq!(stopped_again.outcome, StopOutcome::AlreadyStopped);
    }

    #[test]
    fn test_restart_and_stop_single_service_preserves_unrelated_services() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, fast_options()),
        };
        let rt = &guard.runtime;

        let api_spec = make_spec("api", long_running_cmd(30), &work_dir, 4511);
        let worker_spec = make_spec("worker", long_running_cmd(30), &work_dir, 4512);

        let started = rt.start_group(&[api_spec.clone(), worker_spec]).unwrap();
        let old_api_pid = started.services[0].identity.pid;
        let worker_pid = started.services[1].identity.pid;

        // Restart only `api`.
        let restarted = rt.restart_service(&api_spec).unwrap();
        assert_eq!(restarted.previous_pid, Some(old_api_pid));
        assert_eq!(restarted.stop_outcome, StopOutcome::Stopped);
        assert_ne!(restarted.identity.pid, old_api_pid);

        // `worker` must remain untouched and running with its original PID.
        let worker_status = rt.status_service("worker").unwrap();
        assert_eq!(worker_status.state, ServiceState::Running);
        assert_eq!(worker_status.recorded.unwrap().pid, worker_pid);

        // Stop only `api`; `worker` remains running.
        let api_stop = rt.stop_service("api").unwrap();
        assert_eq!(api_stop.outcome, StopOutcome::Stopped);
        assert_eq!(
            rt.status_service("api").unwrap().state,
            ServiceState::Stopped
        );
        assert_eq!(
            rt.status_service("worker").unwrap().state,
            ServiceState::Running
        );
    }

    #[test]
    fn test_group_launch_immediate_exit_rolls_back_only_newly_launched_and_preserves_prior_state() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, fast_options()),
        };
        let rt = &guard.runtime;

        // Start a pre-existing running service.
        let existing_spec = make_spec("existing", long_running_cmd(30), &work_dir, 4521);
        let existing = rt.start_service(&existing_spec).unwrap();
        let prior_raw_state = fs::read(rt.state_file_path()).unwrap();

        // Attempt a group start containing:
        // 1. already-running `existing`
        // 2. newly launched healthy `fresh-ok`
        // 3. newly launched immediate-exit `fresh-crash`
        let specs = vec![
            existing_spec,
            make_spec("fresh-ok", long_running_cmd(30), &work_dir, 4522),
            make_spec("fresh-crash", immediate_exit_cmd(17), &work_dir, 4523),
        ];

        let err = rt.start_group(&specs).unwrap_err();
        match err {
            RuntimeError::ImmediateExit {
                service_id,
                exit_code,
                rollback_errors,
                ..
            } => {
                assert_eq!(service_id, "fresh-crash");
                assert_eq!(exit_code, Some(17));
                assert!(rollback_errors.is_empty());
            }
            other => panic!("expected ImmediateExit, got {:?}", other),
        }

        // Prior state file must be byte-for-byte preserved.
        assert_eq!(fs::read(rt.state_file_path()).unwrap(), prior_raw_state);

        // Pre-existing service must still be running with the exact same PID.
        let existing_status = rt.status_service("existing").unwrap();
        assert_eq!(existing_status.state, ServiceState::Running);
        assert_eq!(existing_status.recorded.unwrap().pid, existing.identity.pid);
        assert_eq!(
            rt.status_service("fresh-ok").unwrap().state,
            ServiceState::Stopped
        );
    }

    struct FailPersistAfterNBackend {
        fail_on_persist_call: usize,
        persist_calls: AtomicUsize,
        spawned_pids: Mutex<Vec<u32>>,
    }

    impl ProcessBackend for FailPersistAfterNBackend {
        fn current_pid(&self) -> u32 {
            OsProcessBackend.current_pid()
        }
        fn require_user_id_in_record(&self) -> bool {
            OsProcessBackend.require_user_id_in_record()
        }
        fn case_insensitive_identity(&self) -> bool {
            OsProcessBackend.case_insensitive_identity()
        }
        fn inspect_process(&self, pid: u32) -> ProcessProbe {
            OsProcessBackend.inspect_process(pid)
        }
        fn spawn_process(
            &self,
            spec: &ProcessSpec,
            stdout_file: File,
            stderr_file: File,
        ) -> Result<Box<dyn SpawnedChild>, String> {
            let child = OsProcessBackend.spawn_process(spec, stdout_file, stderr_file)?;
            self.spawned_pids.lock().unwrap().push(child.pid());
            Ok(child)
        }
        fn send_signal(&self, pid: u32, signal: TerminationSignal) -> SignalOutcome {
            OsProcessBackend.send_signal(pid, signal)
        }
        fn try_reap(&self, pid: u32) {
            OsProcessBackend.try_reap(pid);
        }
        fn sleep(&self, duration: Duration) {
            OsProcessBackend.sleep(duration);
        }
        fn now_unix_secs(&self) -> u64 {
            OsProcessBackend.now_unix_secs()
        }
        fn persist_state_bytes(
            &self,
            state_dir: &Path,
            state_path: &Path,
            bytes: &[u8],
        ) -> Result<(), RuntimeError> {
            let call = self.persist_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == self.fail_on_persist_call {
                return Err(RuntimeError::Io("injected state write failure".to_string()));
            }
            OsProcessBackend.persist_state_bytes(state_dir, state_path, bytes)
        }
    }

    #[test]
    fn test_state_write_failure_rolls_back_only_newly_launched_and_preserves_prior_state() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let core = ServiceRuntimeCore::new(
            state_dir.clone(),
            fast_options(),
            FailPersistAfterNBackend {
                fail_on_persist_call: 2,
                persist_calls: AtomicUsize::new(0),
                spawned_pids: Mutex::new(Vec::new()),
            },
        );

        let existing_spec = make_spec("existing", long_running_cmd(30), &work_dir, 4531);
        let existing = core.start_service(&existing_spec).unwrap();
        let prior_raw = fs::read(core.state_file_path()).unwrap();

        let err = core
            .start_group(&[
                existing_spec,
                make_spec("new-a", long_running_cmd(30), &work_dir, 4532),
                make_spec("new-b", long_running_cmd(30), &work_dir, 4533),
            ])
            .unwrap_err();

        match err {
            RuntimeError::StatePersistenceFailed {
                rollback_errors, ..
            } => assert!(rollback_errors.is_empty()),
            other => panic!("expected StatePersistenceFailed, got {:?}", other),
        }

        // Prior state file must remain untouched.
        assert_eq!(fs::read(core.state_file_path()).unwrap(), prior_raw);

        // Both newly launched real OS children must be dead; `existing` must still be alive.
        let pids = core.backend.spawned_pids.lock().unwrap().clone();
        assert_eq!(pids.len(), 3);
        assert_eq!(pids[0], existing.identity.pid);
        assert!(matches!(
            OsProcessBackend.inspect_process(pids[0]),
            ProcessProbe::Alive(_)
        ));
        assert_eq!(
            OsProcessBackend.inspect_process(pids[1]),
            ProcessProbe::NotFound
        );
        assert_eq!(
            OsProcessBackend.inspect_process(pids[2]),
            ProcessProbe::NotFound
        );

        // Clean up `existing`.
        core.stop_all().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_no_shell_interpolation_no_inherited_stdin_and_protected_bounded_logs() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let marker = work_dir.join("shell-should-not-create-this");
        let literal_arg = format!("$(touch {}) ; echo injected | cat", marker.display());

        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, fast_options()),
        };
        let rt = &guard.runtime;

        // Direct `/bin/sh` receives `-c` script with `$1` as an argv parameter (no shell
        // interpolation by portctl), checks stdin EOF, prints `$1` + stderr + many lines,
        // and stays running so startup stability succeeds.
        let script = r#"
if read line; then
  echo "STDIN_NOT_EOF:$line"
else
  echo "STDIN_EOF_OK"
fi
printf 'ARG=%s\n' "$1"
echo "STDERR_LINE" >&2
i=1
while [ "$i" -le 30 ]; do
  echo "LOG_LINE_$i"
  i=$((i + 1))
done
exec sleep 30
"#;
        let spec = make_spec(
            "logger",
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                script.to_string(),
                "fixture".to_string(),
                literal_arg.clone(),
            ],
            &work_dir,
            4541,
        );

        let started = rt.start_service(&spec).unwrap();
        assert!(
            !marker.exists(),
            "shell metacharacters must not be executed"
        );

        // Verify private permissions on state_dir, logs/, state file, and log file.
        assert_eq!(
            fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(state_dir.join(LOGS_DIR_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(rt.state_file_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&started.log_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Wait briefly for the shell loop to flush lines.
        std::thread::sleep(Duration::from_millis(80));

        let full_logs = rt
            .read_logs(
                "logger",
                LogReadOptions {
                    max_lines: 100,
                    max_bytes: 16 * 1024,
                },
            )
            .unwrap();
        assert!(full_logs.exists);
        assert!(!full_logs.truncated);
        assert!(full_logs.lines.iter().any(|l| l == "STDIN_EOF_OK"));
        assert!(full_logs
            .lines
            .iter()
            .any(|l| l == &format!("ARG={}", literal_arg)));
        assert!(full_logs.lines.iter().any(|l| l == "STDERR_LINE"));
        assert!(full_logs.lines.iter().any(|l| l == "LOG_LINE_30"));

        // Bounded by max_lines.
        let tail_lines = rt
            .read_logs(
                "logger",
                LogReadOptions {
                    max_lines: 5,
                    max_bytes: 16 * 1024,
                },
            )
            .unwrap();
        assert!(tail_lines.truncated);
        assert_eq!(tail_lines.lines.len(), 5);
        assert_eq!(tail_lines.lines.last().unwrap(), "LOG_LINE_30");

        // Bounded by max_bytes.
        let tail_bytes = rt
            .read_logs(
                "logger",
                LogReadOptions {
                    max_lines: 100,
                    max_bytes: 40,
                },
            )
            .unwrap();
        assert!(tail_bytes.truncated);
        assert!(tail_bytes.bytes_read <= 40);
        assert!(!tail_bytes.lines.is_empty());
        assert_eq!(tail_bytes.lines.last().unwrap(), "LOG_LINE_30");

        // Missing log file returns exists=false cleanly.
        let missing = rt
            .read_logs("no-such-svc", LogReadOptions::default())
            .unwrap();
        assert!(!missing.exists);
        assert!(missing.lines.is_empty());
    }

    #[test]
    fn test_never_persists_or_redacts_command_and_env_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, fast_options()),
        };
        let rt = &guard.runtime;

        let secret_env = "SUPER_SECRET_API_TOKEN_987654321";
        let secret_arg = "SECRET_CLI_FLAG_VALUE_123456789";

        let mut env = BTreeMap::new();
        env.insert("PORT".to_string(), "4551".to_string());
        env.insert("API_SECRET".to_string(), secret_env.to_string());

        #[cfg(unix)]
        let command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "exec sleep 30".to_string(),
            "svc".to_string(),
            secret_arg.to_string(),
        ];
        #[cfg(windows)]
        let command = vec![
            "powershell".to_string(),
            "-NoProfile".to_string(),
            "-Command".to_string(),
            format!("$x = '{}'; Start-Sleep -Seconds 30", secret_arg),
        ];

        let spec = ProcessSpec {
            service_id: "secret-svc".to_string(),
            command,
            cwd: work_dir.clone(),
            env,
            port: 4551,
        };

        // Debug representation of ProcessSpec must redact env values and args.
        let spec_debug = format!("{:?}", spec);
        assert!(!spec_debug.contains(secret_env));
        assert!(!spec_debug.contains(secret_arg));

        let started = rt.start_service(&spec).unwrap();
        let report_debug = format!("{:?}", started);
        assert!(!report_debug.contains(secret_env));
        assert!(!report_debug.contains(secret_arg));

        // Persisted state on disk must never contain secrets or env keys.
        let state_raw = fs::read_to_string(rt.state_file_path()).unwrap();
        assert!(!state_raw.contains(secret_env));
        assert!(!state_raw.contains(secret_arg));
        assert!(!state_raw.contains("API_SECRET"));
    }

    #[test]
    fn test_stale_exited_classification_cleanup_and_start_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, fast_options()),
        };
        let rt = &guard.runtime;

        let spec = make_spec("ephemeral", long_running_cmd(30), &work_dir, 4561);
        let started = rt.start_service(&spec).unwrap();

        // Simulate external process crash/exit outside runtime.
        let _ = OsProcessBackend.send_signal(started.identity.pid, TerminationSignal::Kill);
        for _ in 0..40 {
            OsProcessBackend.try_reap(started.identity.pid);
            if OsProcessBackend.inspect_process(started.identity.pid) == ProcessProbe::NotFound {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        // Status classifies entry as StaleExited.
        let st = rt.status_service("ephemeral").unwrap();
        assert_eq!(st.state, ServiceState::StaleExited);

        // Start replaces stale entry cleanly.
        let restarted = rt.start_service(&spec).unwrap();
        assert_eq!(restarted.outcome, StartOutcome::ReplacedStaleExited);
        assert_eq!(
            rt.status_service("ephemeral").unwrap().state,
            ServiceState::Running
        );

        // Kill externally again, then verify stop_service cleans stale entry without error.
        let _ = OsProcessBackend.send_signal(restarted.identity.pid, TerminationSignal::Kill);
        for _ in 0..40 {
            OsProcessBackend.try_reap(restarted.identity.pid);
            if OsProcessBackend.inspect_process(restarted.identity.pid) == ProcessProbe::NotFound {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let cleaned = rt.stop_service("ephemeral").unwrap();
        assert_eq!(cleaned.outcome, StopOutcome::CleanedStaleExited);
        assert_eq!(
            rt.status_service("ephemeral").unwrap().state,
            ServiceState::Stopped
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_symlink_state_and_log_paths_are_rejected() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let target_file = tmp.path().join("outside.txt");
        fs::write(&target_file, "do-not-touch").unwrap();

        // 1. Symlinked runtime-state.json
        let state_dir_1 = tmp.path().join("s1");
        fs::create_dir_all(&state_dir_1).unwrap();
        symlink(&target_file, state_dir_1.join(STATE_FILE_NAME)).unwrap();
        let rt1 = ServiceRuntime::with_options(&state_dir_1, fast_options());
        assert!(matches!(rt1.status_all(), Err(RuntimeError::UnsafePath(_))));

        // 2. Symlinked log file
        let state_dir_2 = tmp.path().join("s2");
        let logs_dir_2 = state_dir_2.join(LOGS_DIR_NAME);
        fs::create_dir_all(&logs_dir_2).unwrap();
        symlink(&target_file, logs_dir_2.join("service-api.log")).unwrap();
        let rt2 = ServiceRuntime::with_options(&state_dir_2, fast_options());
        assert!(matches!(
            rt2.read_logs("api", LogReadOptions::default()),
            Err(RuntimeError::UnsafePath(_))
        ));

        // 3. Symlinked logs directory
        let state_dir_3 = tmp.path().join("s3");
        let outside_dir = tmp.path().join("outside-dir");
        fs::create_dir_all(&state_dir_3).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        symlink(&outside_dir, state_dir_3.join(LOGS_DIR_NAME)).unwrap();
        let rt3 = ServiceRuntime::with_options(&state_dir_3, fast_options());
        assert!(matches!(
            rt3.read_logs("api", LogReadOptions::default()),
            Err(RuntimeError::UnsafePath(_))
        ));
    }

    // ---- Deterministic mock backend for identity-refusal & TOCTOU tests ----

    struct MockChild {
        pid: u32,
        alive: Arc<AtomicBool>,
    }

    impl SpawnedChild for MockChild {
        fn pid(&self) -> u32 {
            self.pid
        }
        fn try_wait(&mut self) -> Result<Option<ChildExit>, String> {
            if self.alive.load(Ordering::SeqCst) {
                Ok(None)
            } else {
                Ok(Some(ChildExit {
                    code: Some(0),
                    signal: None,
                }))
            }
        }
        fn kill_and_reap(&mut self) -> Result<(), String> {
            self.alive.store(false, Ordering::SeqCst);
            Ok(())
        }
    }

    type SignalHook =
        Box<dyn FnMut(u32, TerminationSignal, &mut HashMap<u32, ProcessProbe>) -> SignalOutcome>;

    struct MockBackend {
        current_pid: u32,
        next_pid: AtomicUsize,
        probes: RefCell<HashMap<u32, ProcessProbe>>,
        signals_sent: RefCell<Vec<(u32, TerminationSignal)>>,
        on_signal: RefCell<Option<SignalHook>>,
        require_uid: bool,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                current_pid: 9999,
                next_pid: AtomicUsize::new(5000),
                probes: RefCell::new(HashMap::new()),
                signals_sent: RefCell::new(Vec::new()),
                on_signal: RefCell::new(None),
                require_uid: true,
            }
        }

        fn set_probe(&self, pid: u32, probe: ProcessProbe) {
            self.probes.borrow_mut().insert(pid, probe);
        }

        fn signals(&self) -> Vec<(u32, TerminationSignal)> {
            self.signals_sent.borrow().clone()
        }
    }

    impl ProcessBackend for MockBackend {
        fn current_pid(&self) -> u32 {
            self.current_pid
        }
        fn require_user_id_in_record(&self) -> bool {
            self.require_uid
        }
        fn case_insensitive_identity(&self) -> bool {
            false
        }
        fn inspect_process(&self, pid: u32) -> ProcessProbe {
            self.probes
                .borrow()
                .get(&pid)
                .cloned()
                .unwrap_or(ProcessProbe::NotFound)
        }
        fn spawn_process(
            &self,
            spec: &ProcessSpec,
            _stdout_file: File,
            _stderr_file: File,
        ) -> Result<Box<dyn SpawnedChild>, String> {
            let pid = self.next_pid.fetch_add(1, Ordering::SeqCst) as u32;
            self.probes.borrow_mut().insert(
                pid,
                ProcessProbe::Alive(ObservedProcessIdentity {
                    pid,
                    start_time_secs: Some(1_700_000_500),
                    process_name: spec.command[0].clone(),
                    exe_path: Some(format!("/usr/bin/{}", spec.command[0])),
                    user_id: Some("501".to_string()),
                }),
            );
            Ok(Box::new(MockChild {
                pid,
                alive: Arc::new(AtomicBool::new(true)),
            }))
        }
        fn send_signal(&self, pid: u32, signal: TerminationSignal) -> SignalOutcome {
            self.signals_sent.borrow_mut().push((pid, signal));
            if let Some(cb) = self.on_signal.borrow_mut().as_mut() {
                return cb(pid, signal, &mut self.probes.borrow_mut());
            }
            self.probes.borrow_mut().insert(pid, ProcessProbe::NotFound);
            SignalOutcome::Delivered
        }
        fn try_reap(&self, _pid: u32) {}
        fn sleep(&self, _duration: Duration) {}
        fn now_unix_secs(&self) -> u64 {
            1_700_000_500
        }
        fn persist_state_bytes(
            &self,
            state_dir: &Path,
            state_path: &Path,
            bytes: &[u8],
        ) -> Result<(), RuntimeError> {
            atomic_write_private_file(state_dir, state_path, bytes)
        }
    }

    fn write_test_state(state_dir: &Path, state: &PersistedState) {
        let bytes = serde_json::to_vec_pretty(state).unwrap();
        atomic_write_private_file(state_dir, &state_dir.join(STATE_FILE_NAME), &bytes).unwrap();
    }

    fn make_record(
        service_id: &str,
        port: u16,
        pid: u32,
        start_time_secs: u64,
        process_name: &str,
        exe_path: Option<&str>,
        user_id: Option<&str>,
    ) -> PersistedServiceRecord {
        PersistedServiceRecord {
            service_id: service_id.to_string(),
            port,
            identity: RecordedProcessIdentity {
                pid,
                start_time_secs,
                process_name: process_name.to_string(),
                exe_path: exe_path.map(ToString::to_string),
                user_id: user_id.map(ToString::to_string),
            },
            started_at_unix_secs: 1_700_000_000,
            log_file: expected_relative_log_file(service_id),
        }
    }

    #[test]
    fn test_refuses_stale_pid_reused_unrelated_missing_identity_and_ambiguous_without_signaling() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let backend = MockBackend::new();

        // 1. Stale PID reused (different start_time_secs)
        backend.set_probe(
            2001,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 2001,
                start_time_secs: Some(1_700_009_999),
                process_name: "third-party".to_string(),
                exe_path: Some("/usr/bin/third-party".to_string()),
                user_id: Some("501".to_string()),
            }),
        );

        // 2. Unrelated process (same start_time_secs, different executable/name)
        backend.set_probe(
            2002,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 2002,
                start_time_secs: Some(1_700_000_100),
                process_name: "postgres".to_string(),
                exe_path: Some("/usr/bin/postgres".to_string()),
                user_id: Some("501".to_string()),
            }),
        );

        // 3. Missing recorded start_time_secs
        backend.set_probe(
            2003,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 2003,
                start_time_secs: Some(1_700_000_100),
                process_name: "node".to_string(),
                exe_path: Some("/usr/bin/node".to_string()),
                user_id: Some("501".to_string()),
            }),
        );

        // 4. Ambiguous ownership: two services claiming PID 2004
        backend.set_probe(
            2004,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 2004,
                start_time_secs: Some(1_700_000_100),
                process_name: "node".to_string(),
                exe_path: Some("/usr/bin/node".to_string()),
                user_id: Some("501".to_string()),
            }),
        );

        // 5. Permission denied on inspect
        backend.set_probe(2005, ProcessProbe::PermissionDenied);

        // 6. Unverifiable live start time (None)
        backend.set_probe(
            2006,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 2006,
                start_time_secs: None,
                process_name: "node".to_string(),
                exe_path: Some("/usr/bin/node".to_string()),
                user_id: Some("501".to_string()),
            }),
        );

        let mut services = BTreeMap::new();
        services.insert(
            "reused".to_string(),
            make_record(
                "reused",
                4601,
                2001,
                1_700_000_100,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        services.insert(
            "unrelated".to_string(),
            make_record(
                "unrelated",
                4602,
                2002,
                1_700_000_100,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        services.insert(
            "missing-ts".to_string(),
            make_record(
                "missing-ts",
                4603,
                2003,
                0,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        services.insert(
            "dup-a".to_string(),
            make_record(
                "dup-a",
                4604,
                2004,
                1_700_000_100,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        services.insert(
            "dup-b".to_string(),
            make_record(
                "dup-b",
                4605,
                2004,
                1_700_000_100,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        services.insert(
            "perm".to_string(),
            make_record(
                "perm",
                4606,
                2005,
                1_700_000_100,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        services.insert(
            "no-live-ts".to_string(),
            make_record(
                "no-live-ts",
                4607,
                2006,
                1_700_000_100,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        write_test_state(
            &state_dir,
            &PersistedState {
                schema_version: STATE_SCHEMA_VERSION,
                services,
            },
        );

        let core = ServiceRuntimeCore::new(state_dir, fast_options(), backend);

        assert_eq!(
            core.status_service("reused").unwrap().state,
            ServiceState::StalePidReused
        );
        assert_eq!(
            core.status_service("unrelated").unwrap().state,
            ServiceState::UnrelatedProcess
        );
        assert_eq!(
            core.status_service("missing-ts").unwrap().state,
            ServiceState::UnsafeIdentity
        );
        assert_eq!(
            core.status_service("dup-a").unwrap().state,
            ServiceState::UnsafeIdentity
        );
        assert_eq!(
            core.status_service("perm").unwrap().state,
            ServiceState::UnsafeIdentity
        );
        assert_eq!(
            core.status_service("no-live-ts").unwrap().state,
            ServiceState::UnsafeIdentity
        );

        let cases = [
            ("reused", RefusalReason::StalePidReused),
            ("unrelated", RefusalReason::UnrelatedProcess),
            ("missing-ts", RefusalReason::MissingIdentity),
            ("dup-a", RefusalReason::AmbiguousOwnership),
            ("perm", RefusalReason::PermissionDenied),
            ("no-live-ts", RefusalReason::UnverifiableIdentity),
        ];

        for (sid, expected_reason) in cases {
            match core.stop_service(sid) {
                Err(RuntimeError::ProcessRefused { reason, .. }) => {
                    assert_eq!(reason, expected_reason, "unexpected reason for {}", sid);
                }
                other => panic!("expected ProcessRefused for {}, got {:?}", sid, other),
            }
        }

        // Restart must also refuse `reused` without signaling PID 2001.
        let reused_spec = make_spec("reused", vec!["node".to_string()], &work_dir, 4601);
        assert!(matches!(
            core.restart_service(&reused_spec),
            Err(RuntimeError::ProcessRefused {
                reason: RefusalReason::StalePidReused,
                ..
            })
        ));

        // Start on `reused` replaces stale entry without sending any signal to PID 2001.
        let started = core.start_service(&reused_spec).unwrap();
        assert_eq!(started.outcome, StartOutcome::ReplacedStalePidReused);
        assert_ne!(started.identity.pid, 2001);

        // ZERO signals must have been sent to any third-party or unsafe PID.
        assert!(core.backend.signals().is_empty());
    }

    #[test]
    fn test_toctou_pid_reuse_between_term_and_kill_skips_sigkill() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");

        let backend = MockBackend::new();
        backend.set_probe(
            3001,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 3001,
                start_time_secs: Some(1_700_000_200),
                process_name: "node".to_string(),
                exe_path: Some("/usr/bin/node".to_string()),
                user_id: Some("501".to_string()),
            }),
        );

        // After SIGTERM is delivered, simulate immediate exit + OS PID reuse by another process.
        *backend.on_signal.borrow_mut() = Some(Box::new(|pid, sig, probes| {
            assert_eq!(sig, TerminationSignal::Term);
            probes.insert(
                pid,
                ProcessProbe::Alive(ObservedProcessIdentity {
                    pid,
                    start_time_secs: Some(1_700_009_999),
                    process_name: "unrelated".to_string(),
                    exe_path: Some("/usr/bin/unrelated".to_string()),
                    user_id: Some("501".to_string()),
                }),
            );
            SignalOutcome::Delivered
        }));

        let mut services = BTreeMap::new();
        services.insert(
            "api".to_string(),
            make_record(
                "api",
                4610,
                3001,
                1_700_000_200,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        write_test_state(
            &state_dir,
            &PersistedState {
                schema_version: STATE_SCHEMA_VERSION,
                services,
            },
        );

        let core = ServiceRuntimeCore::new(state_dir, fast_options(), backend);
        let report = core.stop_service("api").unwrap();
        assert_eq!(report.outcome, StopOutcome::Stopped);
        assert_eq!(report.signal_sent, Some(TerminationSignal::Term));
        assert_eq!(
            core.backend.signals(),
            vec![(3001, TerminationSignal::Term)]
        );
        assert!(core.status_all().unwrap().is_empty());
    }

    #[test]
    fn test_group_stop_stops_verified_services_and_reports_refusals() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");

        let backend = MockBackend::new();
        backend.set_probe(
            4001,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 4001,
                start_time_secs: Some(1_700_000_300),
                process_name: "node".to_string(),
                exe_path: Some("/usr/bin/node".to_string()),
                user_id: Some("501".to_string()),
            }),
        );
        backend.set_probe(
            4002,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 4002,
                start_time_secs: Some(1_700_008_888),
                process_name: "other".to_string(),
                exe_path: Some("/usr/bin/other".to_string()),
                user_id: Some("501".to_string()),
            }),
        );

        let mut services = BTreeMap::new();
        services.insert(
            "api".to_string(),
            make_record(
                "api",
                4620,
                4001,
                1_700_000_300,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        services.insert(
            "reused".to_string(),
            make_record(
                "reused",
                4621,
                4002,
                1_700_000_300,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        write_test_state(
            &state_dir,
            &PersistedState {
                schema_version: STATE_SCHEMA_VERSION,
                services,
            },
        );

        let core = ServiceRuntimeCore::new(state_dir, fast_options(), backend);
        let err = core.stop_all().unwrap_err();
        match err {
            RuntimeError::GroupStopFailed { report } => {
                assert_eq!(report.stopped.len(), 1);
                assert_eq!(report.stopped[0].service_id, "api");
                assert_eq!(report.failures.len(), 1);
                assert_eq!(report.failures[0].service_id, "reused");
                assert_eq!(report.failures[0].reason, RefusalReason::StalePidReused);
            }
            other => panic!("expected GroupStopFailed, got {:?}", other),
        }

        // Only PID 4001 was signaled; PID 4002 was never touched.
        assert_eq!(
            core.backend.signals(),
            vec![(4001, TerminationSignal::Term)]
        );
        // `api` was removed from state while `reused` remains classified as stale.
        assert_eq!(
            core.status_service("api").unwrap().state,
            ServiceState::Stopped
        );
        assert_eq!(
            core.status_service("reused").unwrap().state,
            ServiceState::StalePidReused
        );
    }

    #[test]
    fn test_validation_rejects_invalid_specs_before_spawning() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();
        let not_a_dir = work_dir.join("file.txt");
        fs::write(&not_a_dir, "x").unwrap();

        let rt = ServiceRuntime::with_options(&state_dir, fast_options());

        // Empty group
        assert!(matches!(
            rt.start_group(&[]),
            Err(RuntimeError::InvalidSpec(_))
        ));

        // Bad service IDs
        for bad_id in [
            "",
            "../escape",
            "a/b",
            "a\\b",
            ".hidden",
            "trailing.",
            "a..b",
            "bad space",
        ] {
            let spec = make_spec(bad_id, long_running_cmd(5), &work_dir, 4701);
            assert!(
                matches!(rt.start_service(&spec), Err(RuntimeError::InvalidSpec(_))),
                "expected InvalidSpec for '{}'",
                bad_id
            );
        }

        // Port 0
        assert!(matches!(
            rt.start_service(&make_spec("api", long_running_cmd(5), &work_dir, 0)),
            Err(RuntimeError::InvalidSpec(_))
        ));

        // Empty command
        assert!(matches!(
            rt.start_service(&make_spec("api", vec![], &work_dir, 4702)),
            Err(RuntimeError::InvalidSpec(_))
        ));

        // Missing or file cwd
        assert!(matches!(
            rt.start_service(&make_spec(
                "api",
                long_running_cmd(5),
                &work_dir.join("missing"),
                4703
            )),
            Err(RuntimeError::InvalidSpec(_))
        ));
        assert!(matches!(
            rt.start_service(&make_spec("api", long_running_cmd(5), &not_a_dir, 4704)),
            Err(RuntimeError::InvalidSpec(_))
        ));

        // Bad env key
        let mut bad_env_spec = make_spec("api", long_running_cmd(5), &work_dir, 4705);
        bad_env_spec
            .env
            .insert("BAD=KEY".to_string(), "val".to_string());
        assert!(matches!(
            rt.start_service(&bad_env_spec),
            Err(RuntimeError::InvalidSpec(_))
        ));

        // Duplicate / case-colliding IDs & duplicate ports in group
        assert!(matches!(
            rt.start_group(&[
                make_spec("api", long_running_cmd(5), &work_dir, 4706),
                make_spec("API", long_running_cmd(5), &work_dir, 4707),
            ]),
            Err(RuntimeError::InvalidSpec(_))
        ));
        assert!(matches!(
            rt.start_group(&[
                make_spec("api", long_running_cmd(5), &work_dir, 4708),
                make_spec("web", long_running_cmd(5), &work_dir, 4708),
            ]),
            Err(RuntimeError::InvalidSpec(_))
        ));

        // State file must never have been created by rejected pre-flight validations.
        assert!(!rt.state_file_path().exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_sigterm_ignored_escalates_to_sigkill_after_revalidation() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let opts = RuntimeOptions {
            startup_grace: Duration::from_millis(80),
            stop_grace: Duration::from_millis(200),
            force_kill_wait: Duration::from_millis(1_000),
            poll_interval: Duration::from_millis(15),
            log_rotate_bytes: DEFAULT_LOG_ROTATE_BYTES,
        };
        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, opts),
        };
        let rt = &guard.runtime;

        // Ignore SIGTERM in a foreground loop so stop_service must revalidate and escalate to SIGKILL.
        let spec = make_spec(
            "stubborn",
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "trap '' TERM; while :; do sleep 1; done".to_string(),
            ],
            &work_dir,
            4720,
        );

        let started = rt.start_service(&spec).unwrap();
        let stopped = rt.stop_service("stubborn").unwrap();
        assert_eq!(stopped.outcome, StopOutcome::Stopped);
        assert_eq!(stopped.signal_sent, Some(TerminationSignal::Kill));
        assert_eq!(stopped.pid, Some(started.identity.pid));
        assert_eq!(
            rt.status_service("stubborn").unwrap().state,
            ServiceState::Stopped
        );
    }

    #[test]
    fn test_corrupt_state_port_conflicts_running_port_mismatch_and_status_for() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        // 1. Corrupt JSON state fails safely without silently wiping state.
        let corrupt_dir = tmp.path().join("corrupt");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join(STATE_FILE_NAME), "{not-valid-json").unwrap();
        let corrupt_rt = ServiceRuntime::with_options(&corrupt_dir, fast_options());
        assert!(matches!(
            corrupt_rt.status_all(),
            Err(RuntimeError::CorruptState(_))
        ));

        // 2. Unsupported schema version fails safely.
        let bad_ver_dir = tmp.path().join("bad-ver");
        fs::create_dir_all(&bad_ver_dir).unwrap();
        fs::write(
            bad_ver_dir.join(STATE_FILE_NAME),
            r#"{"schema_version": 999, "services": {}}"#,
        )
        .unwrap();
        let bad_ver_rt = ServiceRuntime::with_options(&bad_ver_dir, fast_options());
        assert!(matches!(
            bad_ver_rt.status_all(),
            Err(RuntimeError::CorruptState(_))
        ));

        // 3. Running port mismatch, unrelated port conflict, and ordered status_for.
        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, fast_options()),
        };
        let rt = &guard.runtime;

        let api_spec = make_spec("api", long_running_cmd(30), &work_dir, 4730);
        rt.start_service(&api_spec).unwrap();

        // Starting `api` again with a different port fails before spawning.
        let api_diff_port = make_spec("api", long_running_cmd(30), &work_dir, 4731);
        assert!(matches!(
            rt.start_service(&api_diff_port),
            Err(RuntimeError::RunningPortMismatch {
                running_port: 4730,
                requested_port: 4731,
                ..
            })
        ));

        // Starting a different service on `api`'s active port fails with PortConflict.
        let web_conflict = make_spec("web", long_running_cmd(30), &work_dir, 4730);
        assert!(matches!(
            rt.start_service(&web_conflict),
            Err(RuntimeError::PortConflict {
                port: 4730,
                ref conflicting_service_id,
                ..
            }) if conflicting_service_id == "api"
        ));

        // `status_for` preserves caller order and reports untracked services as Stopped.
        let statuses = rt
            .status_for(&["web".to_string(), "api".to_string()])
            .unwrap();
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].service_id, "web");
        assert_eq!(statuses[0].state, ServiceState::Stopped);
        assert_eq!(statuses[1].service_id, "api");
        assert_eq!(statuses[1].state, ServiceState::Running);
    }

    #[test]
    fn test_bounded_logs_exact_boundary_non_utf8_and_rotation() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let opts = RuntimeOptions {
            log_rotate_bytes: 32,
            ..fast_options()
        };
        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, opts),
        };
        let rt = &guard.runtime;

        let logs_dir = state_dir.join(LOGS_DIR_NAME);
        fs::create_dir_all(&logs_dir).unwrap();
        let log_path = rt.service_log_path("api").unwrap();

        // Include exact newline boundary and invalid UTF-8 bytes.
        let mut raw = b"line1\nline2\nline3\n".to_vec();
        raw.extend_from_slice(&[0xff, 0xfe, b'!', b'\n']);
        fs::write(&log_path, &raw).unwrap();

        // Exact line boundary: last 10 bytes are "line3\n\xff\xfe!\n" preceded by '\n'.
        let exact = rt
            .read_logs(
                "api",
                LogReadOptions {
                    max_lines: 10,
                    max_bytes: 10,
                },
            )
            .unwrap();
        assert!(exact.exists);
        assert!(exact.truncated);
        assert_eq!(exact.lines.len(), 2);
        assert_eq!(exact.lines[0], "line3");
        assert!(exact.lines[1].ends_with('!'));

        // Zero bounds return empty lines safely.
        let zero = rt
            .read_logs(
                "api",
                LogReadOptions {
                    max_lines: 0,
                    max_bytes: 1024,
                },
            )
            .unwrap();
        assert!(zero.exists);
        assert!(zero.truncated);
        assert!(zero.lines.is_empty());

        // Write >32 bytes so starting the service rotates the oversized log to .prev.
        fs::write(&log_path, vec![b'x'; 64]).unwrap();
        let spec = make_spec("api", long_running_cmd(30), &work_dir, 4740);
        rt.start_service(&spec).unwrap();
        let prev_path = PathBuf::from(format!("{}.prev", log_path.display()));
        assert!(prev_path.exists());
        assert_eq!(fs::metadata(&prev_path).unwrap().len(), 64);
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn test_unreaped_exited_child_is_classified_as_stale_exited() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();

        let opts = RuntimeOptions {
            startup_grace: Duration::from_millis(50),
            ..fast_options()
        };
        let guard = CleanupGuard {
            runtime: ServiceRuntime::with_options(&state_dir, opts),
        };
        let rt = &guard.runtime;

        // Survives startup_grace (50ms), then exits on its own (~250ms) without caller reaping it.
        let spec = make_spec(
            "shortlived",
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 0.25".to_string(),
            ],
            &work_dir,
            4745,
        );
        rt.start_service(&spec).unwrap();
        assert_eq!(
            rt.status_service("shortlived").unwrap().state,
            ServiceState::Running
        );

        std::thread::sleep(Duration::from_millis(450));
        // Even without external reaping, status_service classifies the exited child as StaleExited.
        assert_eq!(
            rt.status_service("shortlived").unwrap().state,
            ServiceState::StaleExited
        );
    }

    #[test]
    fn test_process_title_change_allowed_when_exe_path_matches_and_refused_without_exe() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");

        let backend = MockBackend::new();
        // 1. Renamed process_name ("next-server") with identical pid, start_time, user_id, and exe_path.
        backend.set_probe(
            5001,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 5001,
                start_time_secs: Some(1_700_000_500),
                process_name: "next-server (v15)".to_string(),
                exe_path: Some("/usr/bin/node".to_string()),
                user_id: Some("501".to_string()),
            }),
        );
        // 2. Without recorded exe_path, a mismatched process_name must still be refused.
        backend.set_probe(
            5002,
            ProcessProbe::Alive(ObservedProcessIdentity {
                pid: 5002,
                start_time_secs: Some(1_700_000_500),
                process_name: "other-proc".to_string(),
                exe_path: None,
                user_id: Some("501".to_string()),
            }),
        );

        let mut services = BTreeMap::new();
        services.insert(
            "web".to_string(),
            make_record(
                "web",
                4650,
                5001,
                1_700_000_500,
                "node",
                Some("/usr/bin/node"),
                Some("501"),
            ),
        );
        services.insert(
            "worker".to_string(),
            make_record(
                "worker",
                4651,
                5002,
                1_700_000_500,
                "python3",
                None,
                Some("501"),
            ),
        );
        write_test_state(
            &state_dir,
            &PersistedState {
                schema_version: STATE_SCHEMA_VERSION,
                services,
            },
        );

        let core = ServiceRuntimeCore::new(state_dir, fast_options(), backend);
        assert_eq!(
            core.status_service("web").unwrap().state,
            ServiceState::Running
        );
        assert_eq!(
            core.status_service("worker").unwrap().state,
            ServiceState::UnrelatedProcess
        );
        let stop_ok = core.stop_service("web").unwrap();
        assert_eq!(stop_ok.outcome, StopOutcome::Stopped);
        let stop_refused = core.stop_service("worker").unwrap_err();
        assert!(matches!(
            stop_refused,
            RuntimeError::ProcessRefused {
                reason: RefusalReason::UnrelatedProcess,
                ..
            }
        ));
    }
}
