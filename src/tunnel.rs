use serde_yaml::{Mapping, Value};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use crate::constants::{
    get_sensitive_ports, get_system_tunnel_config_path, get_tunnel_config_path,
};
use crate::registry::{
    CanonicalAppsFile, FixedServicesFile, MachineAllocationFile, MergedPortItem, PortRegistry,
};

#[derive(Debug, Clone)]
pub struct ExposeResult {
    pub url: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedAllocation<'a> {
    pub name: &'a str,
    pub port: u16,
    pub scope: &'a str,
    pub description: &'a str,
}

impl<'a> ExpectedAllocation<'a> {
    pub fn from_entry(entry: &'a MergedPortItem) -> Self {
        Self {
            name: &entry.name,
            port: entry.port,
            scope: &entry.scope,
            description: &entry.description,
        }
    }
}

struct ExposeOptions<'a> {
    app_name: &'a str,
    domain: &'a str,
    force: bool,
    expected: Option<ExpectedAllocation<'a>>,
}

fn validate_expected_allocation(
    current: &MergedPortItem,
    expected: &ExpectedAllocation<'_>,
) -> Result<(), String> {
    let mut diffs = Vec::new();
    if current.name != expected.name {
        diffs.push(format!(
            "name (expected '{}', found '{}')",
            expected.name, current.name
        ));
    }
    if current.port != expected.port {
        diffs.push(format!(
            "port (expected {}, found {})",
            expected.port, current.port
        ));
    }
    if current.scope != expected.scope {
        diffs.push(format!(
            "scope (expected '{}', found '{}')",
            expected.scope, current.scope
        ));
    }
    if current.description != expected.description {
        diffs.push(format!(
            "description (expected '{}', found '{}')",
            expected.description, current.description
        ));
    }
    if !diffs.is_empty() {
        return Err(format!(
            "Registry allocation for '{}' changed before expose: mismatched {} (no changes were applied)",
            expected.name,
            diffs.join(", ")
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct UnexposeResult {
    pub app_name: String,
    pub domain: Option<String>,
    pub port: u16,
    pub rules_removed: usize,
}

pub trait TunnelProvider {
    fn id(&self) -> &'static str;
    fn expose(&self, app_name: &str, domain: &str, force: bool) -> Result<ExposeResult, String>;
    fn unexpose(&self, app_name: &str, domain_opt: Option<&str>) -> Result<UnexposeResult, String>;
}

pub fn is_valid_rfc1123_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    true
}

trait CommandRunner {
    fn run(&self, program: &str, args: &[OsString]) -> Result<Output, std::io::Error>;

    fn replace_system_config(
        &self,
        system_config_path: &Path,
        content: &str,
    ) -> Result<(), String> {
        atomic_replace_yaml_preserving_mode(system_config_path, content)
    }
}

struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[OsString]) -> Result<Output, std::io::Error> {
        Command::new(program).args(args).output()
    }
}

fn os_args<I, S>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    args.into_iter()
        .map(|s| s.as_ref().to_os_string())
        .collect()
}

fn format_command_failure(action: &str, output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        "no output".to_string()
    };
    format!("{} failed ({}): {}", action, output.status, detail)
}

fn format_partial_failure(reason: &str, completed_changes: &[String]) -> String {
    if completed_changes.is_empty() {
        format!("{} (no changes were applied)", reason)
    } else {
        format!(
            "{}. Partial changes already applied: {}",
            reason,
            completed_changes.join("; ")
        )
    }
}

fn validate_ingress_yaml(
    runner: &dyn CommandRunner,
    updated_yaml: &str,
    temp_prefix: &str,
) -> Result<(), String> {
    let mut temp_file = tempfile::Builder::new()
        .prefix(temp_prefix)
        .suffix(".yml")
        .tempfile()
        .map_err(|e| format!("Failed to create temporary validation file: {}", e))?;

    #[cfg(unix)]
    {
        let permissions = fs::Permissions::from_mode(0o600);
        fs::set_permissions(temp_file.path(), permissions)
            .map_err(|e| format!("Failed to set permissions on validation file: {}", e))?;
    }

    temp_file
        .write_all(updated_yaml.as_bytes())
        .map_err(|e| format!("Failed to write to validation file: {}", e))?;
    temp_file
        .flush()
        .map_err(|e| format!("Failed to flush validation file: {}", e))?;

    let args = vec![
        OsString::from("tunnel"),
        OsString::from("--config"),
        temp_file.path().as_os_str().to_os_string(),
        OsString::from("ingress"),
        OsString::from("validate"),
    ];

    let output = runner.run("cloudflared", &args).map_err(|e| {
        format!(
            "Pre-flight ingress validation failed: could not execute 'cloudflared': {} (no changes were applied)",
            e
        )
    })?;

    if !output.status.success() {
        return Err(format!(
            "{} (no changes were applied)",
            format_command_failure("Pre-flight ingress validation", &output)
        ));
    }

    Ok(())
}

fn copy_to_system_config(
    runner: &dyn CommandRunner,
    tunnel_config_path: &Path,
    system_config_path: &Path,
    completed_changes: &mut Vec<String>,
) -> Result<(), String> {
    if system_config_path == tunnel_config_path {
        return Ok(());
    }

    let meta = match fs::symlink_metadata(system_config_path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            let guidance = if e.kind() == std::io::ErrorKind::PermissionDenied {
                format!(
                    "; insufficient permissions to inspect system config — manually copy '{}' to a temporary file in the target directory, preserve permissions, atomically move it to '{}', and restart cloudflared",
                    tunnel_config_path.display(),
                    system_config_path.display()
                )
            } else {
                String::new()
            };
            return Err(format_partial_failure(
                &format!(
                    "Failed to inspect system tunnel config '{}': {}{}",
                    system_config_path.display(),
                    e,
                    guidance
                ),
                completed_changes,
            ));
        }
    };

    let file_type = meta.file_type();
    if file_type.is_symlink() {
        return Err(format_partial_failure(
            &format!(
                "Refusing to overwrite system tunnel config '{}': path is a symlink",
                system_config_path.display()
            ),
            completed_changes,
        ));
    }
    if !file_type.is_file() {
        return Err(format_partial_failure(
            &format!(
                "Refusing to overwrite system tunnel config '{}': path is not a regular file",
                system_config_path.display()
            ),
            completed_changes,
        ));
    }

    let content = fs::read_to_string(tunnel_config_path).map_err(|e| {
        format_partial_failure(
            &format!(
                "Failed to read local tunnel config '{}' before syncing to '{}': {}",
                tunnel_config_path.display(),
                system_config_path.display(),
                e
            ),
            completed_changes,
        )
    })?;

    runner
        .replace_system_config(system_config_path, &content)
        .map_err(|e| {
            format_partial_failure(
                &format!(
                    "Copying tunnel config to '{}' failed: {}. If permissions are insufficient, manually copy '{}' to a temporary file in the target directory, preserve permissions, atomically move it to '{}', and restart cloudflared",
                    system_config_path.display(),
                    e,
                    tunnel_config_path.display(),
                    system_config_path.display()
                ),
                completed_changes,
            )
        })?;

    completed_changes.push(format!(
        "copied tunnel config to system path ({})",
        system_config_path.display()
    ));
    Ok(())
}

fn restart_cloudflared_daemon(
    runner: &dyn CommandRunner,
    completed_changes: &mut Vec<String>,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let args = os_args([
            "launchctl",
            "kickstart",
            "-k",
            "system/com.cloudflare.cloudflared",
        ]);
        let output = runner.run("sudo", &args).map_err(|e| {
            format_partial_failure(
                &format!(
                    "Failed to execute 'sudo launchctl' to restart cloudflared: {}",
                    e
                ),
                completed_changes,
            )
        })?;
        if !output.status.success() {
            return Err(format_partial_failure(
                &format_command_failure("Restarting cloudflared daemon", &output),
                completed_changes,
            ));
        }
        completed_changes.push("restarted cloudflared daemon".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let args = os_args(["systemctl", "restart", "cloudflared"]);
        let output = runner.run("sudo", &args).map_err(|e| {
            format_partial_failure(
                &format!(
                    "Failed to execute 'sudo systemctl' to restart cloudflared: {}",
                    e
                ),
                completed_changes,
            )
        })?;
        if !output.status.success() {
            return Err(format_partial_failure(
                &format_command_failure("Restarting cloudflared daemon", &output),
                completed_changes,
            ));
        }
        completed_changes.push("restarted cloudflared daemon".to_string());
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (runner, completed_changes);
    }

    Ok(())
}

fn rule_hostname(rule: &Value) -> Option<&str> {
    rule.as_mapping()?
        .get(Value::String("hostname".to_string()))
        .and_then(|v| v.as_str())
}

fn rule_service(rule: &Value) -> Option<&str> {
    rule.as_mapping()?
        .get(Value::String("service".to_string()))
        .and_then(|v| v.as_str())
}

fn is_catch_all_404_rule(rule: &Value) -> bool {
    let Some(map) = rule.as_mapping() else {
        return false;
    };
    let has_hostname = map
        .get(Value::String("hostname".to_string()))
        .is_some_and(|v| !v.is_null());
    if has_hostname {
        return false;
    }
    let has_path = map
        .get(Value::String("path".to_string()))
        .is_some_and(|v| !v.is_null());
    if has_path {
        return false;
    }
    rule_service(rule) == Some("http_status:404")
}

fn active_tunnel(tunnel: &Option<String>) -> Option<&str> {
    tunnel
        .as_deref()
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataTarget {
    Canonical,
    Fixed,
}

fn resolve_metadata_target(
    app_name: &str,
    entry: &MergedPortItem,
    canonical: &CanonicalAppsFile,
    fixed: &FixedServicesFile,
    machines: &HashMap<String, MachineAllocationFile>,
    reject_shadowed_machine_tunnel: bool,
) -> Result<MetadataTarget, String> {
    let target = if canonical.apps.contains_key(app_name) {
        MetadataTarget::Canonical
    } else if fixed.services.contains_key(app_name) {
        MetadataTarget::Fixed
    } else {
        return Err(format!(
            "Application '{}' has unsupported registry scope '{}' for tunnel management (no changes were applied)",
            app_name, entry.scope
        ));
    };

    if reject_shadowed_machine_tunnel {
        let has_machine_tunnel = machines.values().any(|m| {
            m.allocated
                .get(app_name)
                .and_then(|item| active_tunnel(&item.tunnel))
                .is_some()
        });
        if has_machine_tunnel {
            return Err(format!(
                "Application '{}' has tunnel metadata in an unsupported machine-scoped registry file (no changes were applied)",
                app_name
            ));
        }
    }

    Ok(target)
}

fn find_app_active_tunnel<'a>(
    app_name: &str,
    entry: &'a MergedPortItem,
    fixed: &'a FixedServicesFile,
    canonical: &'a CanonicalAppsFile,
    machines: &'a HashMap<String, MachineAllocationFile>,
) -> Option<&'a str> {
    if let Some(domain) = active_tunnel(&entry.tunnel) {
        return Some(domain);
    }
    if let Some(domain) = canonical
        .apps
        .get(app_name)
        .and_then(|app| active_tunnel(&app.tunnel))
    {
        return Some(domain);
    }
    if let Some(domain) = fixed
        .services
        .get(app_name)
        .and_then(|svc| active_tunnel(&svc.tunnel))
    {
        return Some(domain);
    }

    let mut machine_ids: Vec<&String> = machines.keys().collect();
    machine_ids.sort();
    for m_id in machine_ids {
        if let Some(domain) = machines
            .get(m_id)
            .and_then(|m| m.allocated.get(app_name))
            .and_then(|item| active_tunnel(&item.tunnel))
        {
            return Some(domain);
        }
    }

    None
}

fn find_other_domain_owner<'a>(
    app_name: &str,
    domain: &str,
    all_entries: &'a [MergedPortItem],
    fixed: &'a FixedServicesFile,
    canonical: &'a CanonicalAppsFile,
    machines: &'a HashMap<String, MachineAllocationFile>,
) -> Option<(&'a str, u16)> {
    if let Some(other) = all_entries.iter().find(|item| {
        item.name != app_name
            && active_tunnel(&item.tunnel).is_some_and(|d| d.eq_ignore_ascii_case(domain))
    }) {
        return Some((other.name.as_str(), other.port));
    }

    let mut canonical_names: Vec<&String> = canonical.apps.keys().collect();
    canonical_names.sort();
    for name in canonical_names {
        if name != app_name {
            if let Some(app) = canonical.apps.get(name) {
                if active_tunnel(&app.tunnel).is_some_and(|d| d.eq_ignore_ascii_case(domain)) {
                    return Some((name.as_str(), app.port));
                }
            }
        }
    }

    let mut fixed_names: Vec<&String> = fixed.services.keys().collect();
    fixed_names.sort();
    for name in fixed_names {
        if name != app_name {
            if let Some(svc) = fixed.services.get(name) {
                if active_tunnel(&svc.tunnel).is_some_and(|d| d.eq_ignore_ascii_case(domain)) {
                    return Some((name.as_str(), svc.port));
                }
            }
        }
    }

    let mut machine_ids: Vec<&String> = machines.keys().collect();
    machine_ids.sort();
    for m_id in machine_ids {
        if let Some(m) = machines.get(m_id) {
            let mut alloc_names: Vec<&String> = m.allocated.keys().collect();
            alloc_names.sort();
            for name in alloc_names {
                if name != app_name {
                    if let Some(item) = m.allocated.get(name) {
                        if active_tunnel(&item.tunnel)
                            .is_some_and(|d| d.eq_ignore_ascii_case(domain))
                        {
                            return Some((name.as_str(), item.port));
                        }
                    }
                }
            }
        }
    }

    None
}

const TUNNEL_YAML_LOCK_TIMEOUT: Duration = Duration::from_millis(10_000);

fn ensure_regular_tunnel_config_path(path: &Path) -> Result<fs::Metadata, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "Cloudflare Tunnel config file not found at: {:?}",
                path
            ));
        }
        Err(e) => {
            return Err(format!(
                "Failed to inspect tunnel config '{}': {}",
                path.display(),
                e
            ));
        }
    };

    if meta.file_type().is_symlink() {
        return Err(format!(
            "Refusing to modify tunnel config '{}': path is a symlink",
            path.display()
        ));
    }

    if !meta.file_type().is_file() {
        return Err(format!(
            "Tunnel config path '{}' is not a regular file",
            path.display()
        ));
    }

    Ok(meta)
}

fn tunnel_yaml_lock_path(tunnel_config_path: &Path) -> Result<PathBuf, String> {
    let parent = tunnel_config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = fs::canonicalize(parent).map_err(|e| {
        format!(
            "Failed to resolve tunnel config directory '{}': {}",
            parent.display(),
            e
        )
    })?;
    let file_name = tunnel_config_path.file_name().ok_or_else(|| {
        format!(
            "Tunnel config path '{}' has no file name",
            tunnel_config_path.display()
        )
    })?;
    let mut lock_name = OsString::from(".");
    lock_name.push(file_name);
    lock_name.push(".portctl.lock");
    Ok(canonical_parent.join(lock_name))
}

fn with_tunnel_yaml_lock<F, R>(tunnel_config_path: &Path, f: F) -> Result<R, String>
where
    F: FnOnce() -> Result<R, String>,
{
    with_tunnel_yaml_lock_timeout(tunnel_config_path, TUNNEL_YAML_LOCK_TIMEOUT, f)
}

fn with_tunnel_yaml_lock_timeout<F, R>(
    tunnel_config_path: &Path,
    timeout: Duration,
    f: F,
) -> Result<R, String>
where
    F: FnOnce() -> Result<R, String>,
{
    let lock_path = tunnel_yaml_lock_path(tunnel_config_path)
        .map_err(|e| format!("{} (no changes were applied)", e))?;

    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to use tunnel config lockfile '{}': path is a symlink (no changes were applied)",
                lock_path.display()
            ));
        }
    }

    let mut open_opts = fs::OpenOptions::new();
    open_opts
        .read(true)
        .write(true)
        .create(true)
        .truncate(false);
    #[cfg(unix)]
    open_opts.custom_flags(libc::O_NOFOLLOW);

    let file = open_opts.open(&lock_path).map_err(|e| {
        format!(
            "Failed to open tunnel config lockfile '{}': {} (no changes were applied)",
            lock_path.display(),
            e
        )
    })?;

    #[cfg(unix)]
    {
        let permissions = fs::Permissions::from_mode(0o600);
        let _ = fs::set_permissions(&lock_path, permissions);
    }

    let mut lock = fd_lock::RwLock::new(file);
    let start = Instant::now();
    let mut poll_ms = 5u64;

    let _guard = loop {
        match lock.try_write() {
            Ok(guard) => break guard,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if start.elapsed() >= timeout {
                    return Err(format!(
                        "Timeout acquiring exclusive tunnel config lock after {}ms on '{}' (no changes were applied)",
                        timeout.as_millis(),
                        lock_path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(25);
            }
            Err(e) => {
                return Err(format!(
                    "Error acquiring tunnel config lock on '{}': {} (no changes were applied)",
                    lock_path.display(),
                    e
                ));
            }
        }
    };

    f()
}

fn atomic_replace_yaml_preserving_mode(path: &Path, content: &str) -> Result<(), String> {
    let existing_meta = ensure_regular_tunnel_config_path(path)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.yml");
    let prefix = format!(".{}.tmp-", file_name);

    let mut temp_file = tempfile::Builder::new()
        .prefix(&prefix)
        .tempfile_in(parent)
        .map_err(|e| {
            format!(
                "Failed to create temporary tunnel config in '{}': {}",
                parent.display(),
                e
            )
        })?;

    temp_file
        .write_all(content.as_bytes())
        .map_err(|e| format!("Failed to write temporary tunnel config: {}", e))?;
    temp_file
        .flush()
        .map_err(|e| format!("Failed to flush temporary tunnel config: {}", e))?;
    temp_file
        .as_file()
        .sync_all()
        .map_err(|e| format!("Failed to sync temporary tunnel config: {}", e))?;

    #[cfg(unix)]
    {
        let mode = existing_meta.permissions().mode() & 0o7777;
        temp_file
            .as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| {
                format!(
                    "Failed to preserve permissions ({:o}) on temporary tunnel config: {}",
                    mode, e
                )
            })?;
    }
    #[cfg(not(unix))]
    {
        temp_file
            .as_file()
            .set_permissions(existing_meta.permissions())
            .map_err(|e| {
                format!(
                    "Failed to preserve permissions on temporary tunnel config: {}",
                    e
                )
            })?;
    }

    // Re-verify target is still a regular file (not swapped for a symlink) before replacement
    ensure_regular_tunnel_config_path(path)?;

    temp_file.persist(path).map_err(|e| {
        format!(
            "Failed to atomically replace tunnel config '{}': {}",
            path.display(),
            e.error
        )
    })?;

    Ok(())
}

pub struct TunnelManager<'a> {
    registry: &'a PortRegistry,
}

impl<'a> TunnelManager<'a> {
    pub fn new(registry: &'a PortRegistry) -> Self {
        Self { registry }
    }

    fn persist_tunnel_metadata_unlocked(
        &self,
        target: MetadataTarget,
        app_name: &str,
        new_tunnel: Option<String>,
        fixed: &mut FixedServicesFile,
        canonical: &mut CanonicalAppsFile,
        machines: &HashMap<String, MachineAllocationFile>,
    ) -> Result<Option<String>, (String, bool)> {
        let previous = match target {
            MetadataTarget::Canonical => {
                let app = canonical.apps.get_mut(app_name).ok_or_else(|| {
                    (
                        format!(
                            "Application '{}' was not found in canonical-apps.json",
                            app_name
                        ),
                        false,
                    )
                })?;
                let prev = app.tunnel.clone();
                app.tunnel = new_tunnel;
                prev
            }
            MetadataTarget::Fixed => {
                let svc = fixed.services.get_mut(app_name).ok_or_else(|| {
                    (
                        format!(
                            "Application '{}' was not found in fixed-services.json",
                            app_name
                        ),
                        false,
                    )
                })?;
                let prev = svc.tunnel.clone();
                svc.tunnel = new_tunnel;
                prev
            }
        };

        let write_primary_res = match target {
            MetadataTarget::Canonical => self.registry.write_canonical_apps_unlocked(canonical),
            MetadataTarget::Fixed => self.registry.write_fixed_services_unlocked(fixed),
        };
        if let Err(e) = write_primary_res {
            match target {
                MetadataTarget::Canonical => {
                    if let Some(app) = canonical.apps.get_mut(app_name) {
                        app.tunnel = previous;
                    }
                }
                MetadataTarget::Fixed => {
                    if let Some(svc) = fixed.services.get_mut(app_name) {
                        svc.tunnel = previous;
                    }
                }
            }
            return Err((e, false));
        }

        let merged = PortRegistry::merge_state(fixed, canonical, machines);
        if let Err(e) = self.registry.write_ports_json_from_merged_unlocked(&merged) {
            let rollback_res = match target {
                MetadataTarget::Canonical => {
                    if let Some(app) = canonical.apps.get_mut(app_name) {
                        app.tunnel = previous.clone();
                    }
                    self.registry.write_canonical_apps_unlocked(canonical)
                }
                MetadataTarget::Fixed => {
                    if let Some(svc) = fixed.services.get_mut(app_name) {
                        svc.tunnel = previous.clone();
                    }
                    self.registry.write_fixed_services_unlocked(fixed)
                }
            };
            return match rollback_res {
                Ok(()) => Err((e, false)),
                Err(rb_err) => Err((format!("{} (rollback failed: {})", e, rb_err), true)),
            };
        }

        Ok(previous)
    }

    pub fn expose(
        &self,
        app_name: &str,
        domain: &str,
        force: bool,
    ) -> Result<ExposeResult, String> {
        let tunnel_config_path = get_tunnel_config_path();
        let system_config_path = PathBuf::from(get_system_tunnel_config_path());
        self.expose_with(
            app_name,
            domain,
            force,
            &tunnel_config_path,
            &system_config_path,
            &SystemCommandRunner,
        )
    }

    pub fn expose_expected(
        &self,
        app_name: &str,
        domain: &str,
        force: bool,
        expected: &ExpectedAllocation<'_>,
    ) -> Result<ExposeResult, String> {
        let tunnel_config_path = get_tunnel_config_path();
        let system_config_path = PathBuf::from(get_system_tunnel_config_path());
        self.expose_with_options(
            ExposeOptions {
                app_name,
                domain,
                force,
                expected: Some(*expected),
            },
            &tunnel_config_path,
            &system_config_path,
            &SystemCommandRunner,
        )
    }

    fn expose_with(
        &self,
        app_name: &str,
        domain: &str,
        force: bool,
        tunnel_config_path: &Path,
        system_config_path: &Path,
        runner: &dyn CommandRunner,
    ) -> Result<ExposeResult, String> {
        self.expose_with_options(
            ExposeOptions {
                app_name,
                domain,
                force,
                expected: None,
            },
            tunnel_config_path,
            system_config_path,
            runner,
        )
    }

    fn expose_with_options(
        &self,
        options: ExposeOptions<'_>,
        tunnel_config_path: &Path,
        system_config_path: &Path,
        runner: &dyn CommandRunner,
    ) -> Result<ExposeResult, String> {
        let ExposeOptions {
            app_name,
            domain,
            force,
            expected,
        } = options;

        // 1. Validate RFC 1123 domain
        if !is_valid_rfc1123_domain(domain) {
            return Err(format!(
                "Domain '{}' is invalid according to RFC 1123.",
                domain
            ));
        }

        self.registry.with_write_lock(|| {
            // 2. Fresh strict read of all registry state under exclusive lock
            let mut fixed = self.registry.try_load_fixed_services()?;
            let mut canonical = self.registry.try_load_canonical_apps()?;
            let machines = self.registry.try_load_all_machines()?;
            let all_entries = PortRegistry::merge_state(&fixed, &canonical, &machines);

            let entry = all_entries
                .iter()
                .find(|item| item.name == app_name)
                .cloned()
                .ok_or_else(|| {
                    if let Some(expected) = expected {
                        if expected.name != app_name {
                            format!(
                                "Registry allocation for '{}' changed before expose: mismatched name (expected '{}', requested '{}') and '{}' is not registered (no changes were applied)",
                                expected.name, expected.name, app_name, app_name
                            )
                        } else {
                            format!(
                                "Registry allocation for '{}' changed before expose: application '{}' is not registered (expected port {}, scope '{}', description '{}') (no changes were applied)",
                                expected.name, app_name, expected.port, expected.scope, expected.description
                            )
                        }
                    } else {
                        format!(
                            "Application '{}' is not registered. Run 'portctl assign' first.",
                            app_name
                        )
                    }
                })?;

            // 2b. Verify expected allocation identity under exclusive lock before any mutations
            if let Some(expected) = expected {
                validate_expected_allocation(&entry, &expected)?;
            }

            // 3. Fail closed on unsupported registry scopes before any side effects
            let target =
                resolve_metadata_target(app_name, &entry, &canonical, &fixed, &machines, false)?;

            let port = entry.port;

            // 4. Security guardrail: blacklist check
            let sensitive = get_sensitive_ports();
            if sensitive.contains(&port) && !force {
                return Err(format!(
                    "[SECURITY GUARDRAIL] Port {} is in the sensitive/database/debug blacklist and cannot be exposed to the Internet! Use --force if you intentionally wish to proceed.",
                    port
                ));
            }

            // 5. Reject changing domain without unexposing first
            if let Some(existing_domain) =
                find_app_active_tunnel(app_name, &entry, &fixed, &canonical, &machines)
            {
                if !existing_domain.eq_ignore_ascii_case(domain) {
                    return Err(format!(
                        "Application '{}' is already exposed on domain '{}'. Run 'portctl unexpose {}' before changing domains (no changes were applied)",
                        app_name, existing_domain, app_name
                    ));
                }
            }

            // 6. Reject stealing a domain registered to another application
            if let Some((owner_name, owner_port)) = find_other_domain_owner(
                app_name,
                domain,
                &all_entries,
                &fixed,
                &canonical,
                &machines,
            ) {
                return Err(format!(
                    "Domain '{}' is already registered to application '{}' (port {}), cannot expose '{}' (port {}) (no changes were applied)",
                    domain, owner_name, owner_port, app_name, port
                ));
            }

            ensure_regular_tunnel_config_path(tunnel_config_path)
                .map_err(|e| format!("{} (no changes were applied)", e))?;

            with_tunnel_yaml_lock(tunnel_config_path, || {
                ensure_regular_tunnel_config_path(tunnel_config_path)
                    .map_err(|e| format!("{} (no changes were applied)", e))?;

                // 7. Parse YAML
                let raw_yaml = fs::read_to_string(tunnel_config_path)
                    .map_err(|e| format!("Failed to read tunnel config: {}", e))?;

                let mut doc: Value = serde_yaml::from_str(&raw_yaml)
                    .map_err(|e| format!("Failed to parse YAML: {}", e))?;

                let root_map = doc
                    .as_mapping_mut()
                    .ok_or_else(|| "Tunnel config root must be a YAML mapping".to_string())?;

                let tunnel_id = root_map
                    .get(Value::String("tunnel".to_string()))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("default")
                    .to_string();

                let ingress_key = Value::String("ingress".to_string());
                if !root_map.contains_key(&ingress_key) {
                    root_map.insert(ingress_key.clone(), Value::Sequence(Vec::new()));
                }

                let ingress_seq = root_map
                    .get_mut(&ingress_key)
                    .and_then(|v| v.as_sequence_mut())
                    .ok_or_else(|| "'ingress' in tunnel config must be a YAML sequence".to_string())?;

                // Format target service URL
                let service_url = format!("http://localhost:{}", port);

                // Check existing ingress rules: enforce one-to-one mapping between domain and service_url
                let mut found = false;
                for rule in ingress_seq.iter() {
                    if is_catch_all_404_rule(rule) {
                        continue;
                    }
                    let hostname = rule_hostname(rule);
                    let existing_service = rule_service(rule);
                    let matches_domain = hostname.is_some_and(|h| h.eq_ignore_ascii_case(domain));
                    let matches_service = existing_service == Some(service_url.as_str());

                    if matches_domain {
                        if matches_service {
                            found = true;
                        } else {
                            return Err(format!(
                                "Domain '{}' is already routed in tunnel config to '{}' (expected '{}'); refusing to overwrite existing ingress rule (no changes were applied)",
                                domain,
                                existing_service.unwrap_or("<missing>"),
                                service_url
                            ));
                        }
                    } else if matches_service {
                        return Err(format!(
                            "Service '{}' for application '{}' is already routed in tunnel config via '{}' (cannot also route '{}'); manually remove or update the conflicting ingress rule before exposing (no changes were applied)",
                            service_url,
                            app_name,
                            hostname
                                .filter(|h| !h.trim().is_empty())
                                .unwrap_or("<no hostname>"),
                            domain
                        ));
                    }
                }

                if !found {
                    let mut new_rule = Mapping::new();
                    new_rule.insert(
                        Value::String("hostname".to_string()),
                        Value::String(domain.to_string()),
                    );
                    new_rule.insert(
                        Value::String("service".to_string()),
                        Value::String(service_url),
                    );

                    // Insert before exact catch-all http_status:404 rule if present
                    if let Some(last_pos) = ingress_seq.iter().rposition(is_catch_all_404_rule) {
                        ingress_seq.insert(last_pos, Value::Mapping(new_rule));
                    } else {
                        ingress_seq.push(Value::Mapping(new_rule));
                    }
                }

                // Ensure exact catch-all http_status:404 rule exists
                let has_404 = ingress_seq.iter().any(is_catch_all_404_rule);

                if !has_404 {
                    let mut catch_all = Mapping::new();
                    catch_all.insert(
                        Value::String("service".to_string()),
                        Value::String("http_status:404".to_string()),
                    );
                    ingress_seq.push(Value::Mapping(catch_all));
                }

                let updated_yaml = serde_yaml::to_string(&doc)
                    .map_err(|e| format!("Failed to serialize updated tunnel YAML: {}", e))?;

                // 8. Pre-flight Sandboxed Ingress Validation (fail closed)
                validate_ingress_yaml(runner, &updated_yaml, ".cloudflared-validate-")?;

                let mut completed_changes: Vec<String> = Vec::new();

                // 9. Persist registry tunnel metadata BEFORE mutating local YAML or live services
                // so a partial live route cannot become untracked and let delete recycle the port.
                let previous_tunnel = match self.persist_tunnel_metadata_unlocked(
                    target,
                    app_name,
                    Some(domain.to_string()),
                    &mut fixed,
                    &mut canonical,
                    &machines,
                ) {
                    Ok(prev) => prev,
                    Err((e, primary_modified)) => {
                        if primary_modified {
                            completed_changes.push(format!(
                                "recorded tunnel metadata '{}' for '{}' in registry",
                                domain, app_name
                            ));
                        }
                        return Err(format_partial_failure(
                            &format!(
                                "Failed to update registry tunnel metadata for '{}': {}",
                                app_name, e
                            ),
                            &completed_changes,
                        ));
                    }
                };

                // 10. Atomically replace local tunnel config (temp file in same directory, preserve mode)
                if let Err(write_err) =
                    atomic_replace_yaml_preserving_mode(tunnel_config_path, &updated_yaml)
                {
                    // Local YAML was not modified or truncated; roll back newly written registry metadata
                    if previous_tunnel.as_deref() != Some(domain) {
                        if let Err((rb_err, _)) = self.persist_tunnel_metadata_unlocked(
                            target,
                            app_name,
                            previous_tunnel,
                            &mut fixed,
                            &mut canonical,
                            &machines,
                        ) {
                            completed_changes.push(format!(
                                "recorded tunnel metadata '{}' for '{}' in registry (rollback failed: {})",
                                domain, app_name, rb_err
                            ));
                        }
                    }
                    return Err(format_partial_failure(
                        &format!(
                            "Failed to write updated tunnel config ({}): {}",
                            tunnel_config_path.display(),
                            write_err
                        ),
                        &completed_changes,
                    ));
                }

                completed_changes.push(format!(
                    "recorded tunnel metadata '{}' for '{}' in registry",
                    domain, app_name
                ));
                completed_changes.push(format!(
                    "updated local tunnel config ({})",
                    tunnel_config_path.display()
                ));

                // 11. Copy to system config if appropriate (fail closed)
                copy_to_system_config(
                    runner,
                    tunnel_config_path,
                    system_config_path,
                    &mut completed_changes,
                )?;

                // 12. Route DNS (fail closed)
                let dns_args = os_args(["tunnel", "route", "dns", &tunnel_id, domain]);
                let dns_output = runner.run("cloudflared", &dns_args).map_err(|e| {
                    format_partial_failure(
                        &format!(
                            "Failed to execute 'cloudflared' for DNS routing of '{}': {}",
                            domain, e
                        ),
                        &completed_changes,
                    )
                })?;
                if !dns_output.status.success() {
                    return Err(format_partial_failure(
                        &format_command_failure(
                            &format!("Cloudflare DNS routing for '{}'", domain),
                            &dns_output,
                        ),
                        &completed_changes,
                    ));
                }
                completed_changes.push(format!(
                    "routed DNS for '{}' on tunnel '{}'",
                    domain, tunnel_id
                ));

                // 13. Kickstart / restart daemon (fail closed)
                restart_cloudflared_daemon(runner, &mut completed_changes)?;

                Ok(ExposeResult {
                    url: format!("https://{}", domain),
                    port,
                })
            })
        })
    }

    pub fn unexpose(
        &self,
        app_name: &str,
        domain_opt: Option<&str>,
    ) -> Result<UnexposeResult, String> {
        let tunnel_config_path = get_tunnel_config_path();
        let system_config_path = PathBuf::from(get_system_tunnel_config_path());
        self.unexpose_with(
            app_name,
            domain_opt,
            &tunnel_config_path,
            &system_config_path,
            &SystemCommandRunner,
        )
    }

    fn unexpose_with(
        &self,
        app_name: &str,
        domain_opt: Option<&str>,
        tunnel_config_path: &Path,
        system_config_path: &Path,
        runner: &dyn CommandRunner,
    ) -> Result<UnexposeResult, String> {
        self.registry.with_write_lock(|| {
            let mut fixed = self.registry.try_load_fixed_services()?;
            let mut canonical = self.registry.try_load_canonical_apps()?;
            let machines = self.registry.try_load_all_machines()?;
            let all_entries = PortRegistry::merge_state(&fixed, &canonical, &machines);

            let entry = all_entries
                .iter()
                .find(|item| item.name == app_name)
                .cloned()
                .ok_or_else(|| {
                    format!(
                        "Application '{}' is not registered in portctl registry.",
                        app_name
                    )
                })?;

            // Fail closed on unsupported registry scopes before any side effects
            let target =
                resolve_metadata_target(app_name, &entry, &canonical, &fixed, &machines, true)?;

            let port = entry.port;
            let service_url = format!("http://localhost:{}", port);
            let registered_domain = active_tunnel(&entry.tunnel);

            let target_domain = match domain_opt {
                Some(req_domain) => {
                    if !is_valid_rfc1123_domain(req_domain) {
                        return Err(format!(
                            "Domain '{}' is invalid according to RFC 1123.",
                            req_domain
                        ));
                    }
                    if let Some(reg_domain) = registered_domain {
                        if !req_domain.eq_ignore_ascii_case(reg_domain) {
                            return Err(format!(
                                "Requested domain '{}' does not match registered tunnel domain '{}' for application '{}' (no changes were applied)",
                                req_domain, reg_domain, app_name
                            ));
                        }
                    }
                    req_domain
                }
                None => match registered_domain {
                    Some(reg_domain) => reg_domain,
                    None => {
                        return Err(format!(
                            "Application '{}' has no registered tunnel domain; specify --domain <domain> to unexpose a specific route (no changes were applied)",
                            app_name
                        ));
                    }
                },
            };

            if let Some((owner_name, owner_port)) = find_other_domain_owner(
                app_name,
                target_domain,
                &all_entries,
                &fixed,
                &canonical,
                &machines,
            ) {
                return Err(format!(
                    "Domain '{}' is registered to application '{}' (port {}), not '{}' (port {}) (no changes were applied)",
                    target_domain, owner_name, owner_port, app_name, port
                ));
            }

            ensure_regular_tunnel_config_path(tunnel_config_path)
                .map_err(|e| format!("{} (no changes were applied)", e))?;

            with_tunnel_yaml_lock(tunnel_config_path, || {
                ensure_regular_tunnel_config_path(tunnel_config_path)
                    .map_err(|e| format!("{} (no changes were applied)", e))?;

                let raw_yaml = fs::read_to_string(tunnel_config_path)
                    .map_err(|e| format!("Failed to read tunnel config: {}", e))?;

                let mut doc: Value = serde_yaml::from_str(&raw_yaml)
                    .map_err(|e| format!("Failed to parse YAML: {}", e))?;

                let root_map = doc
                    .as_mapping_mut()
                    .ok_or_else(|| "Tunnel config root must be a YAML mapping".to_string())?;

                let ingress_key = Value::String("ingress".to_string());
                let ingress_seq = root_map
                    .get_mut(&ingress_key)
                    .and_then(|v| v.as_sequence_mut())
                    .ok_or_else(|| "No ingress configuration found in tunnel config".to_string())?;

                let mut matching_rules = 0usize;
                let mut mismatched_domain_services: Vec<String> = Vec::new();
                let mut other_service_hostnames: Vec<String> = Vec::new();

                for rule in ingress_seq.iter() {
                    if is_catch_all_404_rule(rule) {
                        continue;
                    }
                    let hostname = rule_hostname(rule);
                    let service = rule_service(rule);
                    let matches_domain =
                        hostname.is_some_and(|h| h.eq_ignore_ascii_case(target_domain));
                    let matches_service = service == Some(service_url.as_str());

                    match (matches_domain, matches_service) {
                        (true, true) => matching_rules += 1,
                        (true, false) => {
                            mismatched_domain_services
                                .push(service.unwrap_or("<missing>").to_string());
                        }
                        (false, true) => {
                            other_service_hostnames.push(
                                hostname
                                    .filter(|h| !h.trim().is_empty())
                                    .unwrap_or("<no hostname>")
                                    .to_string(),
                            );
                        }
                        (false, false) => {}
                    }
                }

                if !mismatched_domain_services.is_empty() {
                    return Err(format!(
                        "Ingress mismatch for '{}' (expected {}): domain '{}' points to {} (no changes were applied)",
                        app_name,
                        service_url,
                        target_domain,
                        mismatched_domain_services.join(", ")
                    ));
                }

                if !other_service_hostnames.is_empty() {
                    if matching_rules == 0 {
                        return Err(format!(
                            "Ingress mismatch for '{}' ({}): domain '{}' was not found, while service is routed under {}; tunnel metadata was kept; manually remove or update the conflicting ingress rule(s) in tunnel config before unexposing (no changes were applied)",
                            app_name,
                            service_url,
                            target_domain,
                            other_service_hostnames.join(", ")
                        ));
                    }
                    return Err(format!(
                        "Ingress mismatch for '{}' ({}): service is also routed under {} in addition to '{}'; refusing to unexpose or clear tunnel metadata while another ingress route uses this port; manually remove or update the extra ingress rule(s) in tunnel config and retry (no changes were applied)",
                        app_name,
                        service_url,
                        other_service_hostnames.join(", "),
                        target_domain
                    ));
                }

                if matching_rules == 0 && registered_domain.is_none() {
                    return Err(format!(
                        "No matching ingress rule found for '{}' ({}) and domain '{}' (no changes were applied)",
                        app_name, service_url, target_domain
                    ));
                }

                let initial_len = ingress_seq.len();

                // Retain all rules except those matching BOTH the intended domain and registered app service
                ingress_seq.retain(|rule| {
                    if is_catch_all_404_rule(rule) {
                        return true;
                    }
                    let matches_domain =
                        rule_hostname(rule).is_some_and(|h| h.eq_ignore_ascii_case(target_domain));
                    let matches_service = rule_service(rule) == Some(service_url.as_str());
                    !(matches_domain && matches_service)
                });

                let removed = initial_len - ingress_seq.len();

                // Defense in depth: never clear metadata if a route for target_domain or service_url is still present
                let route_still_present = ingress_seq.iter().any(|rule| {
                    !is_catch_all_404_rule(rule)
                        && (rule_hostname(rule)
                            .is_some_and(|h| h.eq_ignore_ascii_case(target_domain))
                            || rule_service(rule) == Some(service_url.as_str()))
                });
                if route_still_present {
                    return Err(format!(
                        "Refusing to clear tunnel metadata for '{}': ingress route for '{}' is still present in tunnel config (no changes were applied)",
                        app_name, target_domain
                    ));
                }

                let mut completed_changes: Vec<String> = Vec::new();

                if removed > 0 {
                    let updated_yaml = serde_yaml::to_string(&doc)
                        .map_err(|e| format!("Failed to serialize updated tunnel YAML: {}", e))?;

                    // Pre-flight validation (fail closed)
                    validate_ingress_yaml(runner, &updated_yaml, ".cloudflared-unexpose-")?;

                    // Atomically replace local config (temp file in same directory, preserve mode)
                    atomic_replace_yaml_preserving_mode(tunnel_config_path, &updated_yaml)
                        .map_err(|e| {
                            format_partial_failure(
                                &format!(
                                    "Failed to write updated tunnel config ({}): {}",
                                    tunnel_config_path.display(),
                                    e
                                ),
                                &completed_changes,
                            )
                        })?;
                    completed_changes.push(format!(
                        "updated local tunnel config ({})",
                        tunnel_config_path.display()
                    ));
                } else {
                    validate_ingress_yaml(runner, &raw_yaml, ".cloudflared-unexpose-")?;
                    ensure_regular_tunnel_config_path(tunnel_config_path)
                        .map_err(|e| format_partial_failure(&e, &completed_changes))?;
                }

                // Copy to system config if appropriate (fail closed)
                copy_to_system_config(
                    runner,
                    tunnel_config_path,
                    system_config_path,
                    &mut completed_changes,
                )?;

                // Kickstart / restart daemon (fail closed)
                restart_cloudflared_daemon(runner, &mut completed_changes)?;

                // Clear tunnel domain in registry only after route removal & reload succeed
                if let Err((e, _)) = self.persist_tunnel_metadata_unlocked(
                    target,
                    app_name,
                    None,
                    &mut fixed,
                    &mut canonical,
                    &machines,
                ) {
                    return Err(format_partial_failure(
                        &format!(
                            "Failed to clear registry tunnel metadata for '{}': {}",
                            app_name, e
                        ),
                        &completed_changes,
                    ));
                }

                Ok(UnexposeResult {
                    app_name: app_name.to_string(),
                    domain: Some(target_domain.to_string()),
                    port,
                    rules_removed: removed,
                })
            })
        })
    }
}

impl<'a> TunnelProvider for TunnelManager<'a> {
    fn id(&self) -> &'static str {
        "cloudflare"
    }

    fn expose(&self, app_name: &str, domain: &str, force: bool) -> Result<ExposeResult, String> {
        self.expose(app_name, domain, force)
    }

    fn unexpose(&self, app_name: &str, domain_opt: Option<&str>) -> Result<UnexposeResult, String> {
        self.unexpose(app_name, domain_opt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{
        CanonicalAppItem, CanonicalAppsFile, FixedServiceItem, FixedServicesFile,
        MachineAllocationItem,
    };
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc, Barrier, Mutex};
    use std::time::Duration;

    enum MockStep {
        Ok,
        FailStatus(i32, &'static str),
        SpawnErr(&'static str),
    }

    struct MockRunner {
        steps: Mutex<VecDeque<MockStep>>,
        calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl MockRunner {
        fn new(steps: Vec<MockStep>) -> Self {
            Self {
                steps: Mutex::new(VecDeque::from(steps)),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.calls.lock().unwrap().clone()
        }

        fn assert_expose_calls(&self, sys_cfg: &Path, tunnel_id: &str, domain: &str) {
            let calls = self.calls();
            let expected_len = if cfg!(any(target_os = "macos", target_os = "linux")) {
                4
            } else {
                3
            };
            assert_eq!(
                calls.len(),
                expected_len,
                "unexpected expose call sequence: {:?}",
                calls
            );
            assert_validate_call(&calls[0], ".cloudflared-validate-");
            assert_system_copy_call(&calls[1], sys_cfg);
            assert_dns_route_call(&calls[2], tunnel_id, domain);
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            assert_restart_call(&calls[3]);
        }

        fn assert_expose_calls_before_restart(
            &self,
            sys_cfg: &Path,
            tunnel_id: &str,
            domain: &str,
        ) {
            let calls = self.calls();
            assert_eq!(
                calls.len(),
                3,
                "unexpected expose call sequence before restart: {:?}",
                calls
            );
            assert_validate_call(&calls[0], ".cloudflared-validate-");
            assert_system_copy_call(&calls[1], sys_cfg);
            assert_dns_route_call(&calls[2], tunnel_id, domain);
        }

        fn assert_unexpose_calls(&self, sys_cfg: &Path) {
            let calls = self.calls();
            let expected_len = if cfg!(any(target_os = "macos", target_os = "linux")) {
                3
            } else {
                2
            };
            assert_eq!(
                calls.len(),
                expected_len,
                "unexpected unexpose call sequence: {:?}",
                calls
            );
            assert_validate_call(&calls[0], ".cloudflared-unexpose-");
            assert_system_copy_call(&calls[1], sys_cfg);
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            assert_restart_call(&calls[2]);
        }
    }

    fn assert_validate_call(call: &(String, Vec<String>), expected_prefix: &str) {
        assert_eq!(call.0, "cloudflared");
        assert_eq!(call.1.len(), 5, "unexpected validate argv: {:?}", call.1);
        assert_eq!(call.1[0], "tunnel");
        assert_eq!(call.1[1], "--config");
        let file_name = Path::new(&call.1[2])
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        assert!(
            file_name.starts_with(expected_prefix) && file_name.ends_with(".yml"),
            "unexpected validation temp config path: {}",
            call.1[2]
        );
        assert_eq!(call.1[3], "ingress");
        assert_eq!(call.1[4], "validate");
    }

    fn assert_system_copy_call(call: &(String, Vec<String>), sys_cfg: &Path) {
        assert_eq!(call.0, "replace_system_config");
        assert_eq!(call.1, vec![sys_cfg.to_string_lossy().to_string()]);
    }

    fn assert_dns_route_call(call: &(String, Vec<String>), tunnel_id: &str, domain: &str) {
        assert_eq!(call.0, "cloudflared");
        assert_eq!(
            call.1,
            vec![
                "tunnel".to_string(),
                "route".to_string(),
                "dns".to_string(),
                tunnel_id.to_string(),
                domain.to_string(),
            ]
        );
    }

    #[cfg(target_os = "macos")]
    fn expected_restart_command() -> (&'static str, &'static [&'static str]) {
        (
            "sudo",
            &[
                "launchctl",
                "kickstart",
                "-k",
                "system/com.cloudflare.cloudflared",
            ],
        )
    }

    #[cfg(target_os = "linux")]
    fn expected_restart_command() -> (&'static str, &'static [&'static str]) {
        ("sudo", &["systemctl", "restart", "cloudflared"])
    }

    #[cfg(target_os = "macos")]
    const EXPECTED_RESTART_SPAWN_ERR_PREFIX: &str =
        "Failed to execute 'sudo launchctl' to restart cloudflared:";

    #[cfg(target_os = "linux")]
    const EXPECTED_RESTART_SPAWN_ERR_PREFIX: &str =
        "Failed to execute 'sudo systemctl' to restart cloudflared:";

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn assert_restart_call(call: &(String, Vec<String>)) {
        let (expected_program, expected_args) = expected_restart_command();
        let expected_argv: Vec<String> = expected_args.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(call.0, expected_program);
        assert_eq!(call.1, expected_argv);
    }

    #[cfg(unix)]
    fn exit_status_from_code(code: i32) -> std::process::ExitStatus {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(code << 8)
    }

    #[cfg(windows)]
    fn exit_status_from_code(code: i32) -> std::process::ExitStatus {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(code as u32)
    }

    impl CommandRunner for MockRunner {
        fn run(&self, program: &str, args: &[OsString]) -> Result<Output, std::io::Error> {
            self.calls.lock().unwrap().push((
                program.to_string(),
                args.iter()
                    .map(|a| a.to_string_lossy().to_string())
                    .collect(),
            ));

            let step = self
                .steps
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(MockStep::Ok);

            match step {
                MockStep::Ok => Ok(Output {
                    status: exit_status_from_code(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                }),
                MockStep::FailStatus(code, stderr) => Ok(Output {
                    status: exit_status_from_code(code),
                    stdout: Vec::new(),
                    stderr: stderr.as_bytes().to_vec(),
                }),
                MockStep::SpawnErr(msg) => Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    msg.to_string(),
                )),
            }
        }

        fn replace_system_config(
            &self,
            system_config_path: &Path,
            content: &str,
        ) -> Result<(), String> {
            self.calls.lock().unwrap().push((
                "replace_system_config".to_string(),
                vec![system_config_path.to_string_lossy().to_string()],
            ));

            let step = self
                .steps
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(MockStep::Ok);

            match step {
                MockStep::Ok => atomic_replace_yaml_preserving_mode(system_config_path, content),
                MockStep::FailStatus(code, stderr) => {
                    Err(format!("exit status {}: {}", code, stderr))
                }
                MockStep::SpawnErr(msg) => Err(msg.to_string()),
            }
        }
    }

    fn setup_fixture(
        tmp: &tempfile::TempDir,
        app_name: &str,
        port: u16,
        existing_tunnel: Option<&str>,
    ) -> (PortRegistry, PathBuf, PathBuf) {
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            app_name.to_string(),
            CanonicalAppItem {
                port,
                tunnel: existing_tunnel.map(|s| s.to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let yaml = if let Some(host) = existing_tunnel {
            format!(
                "tunnel: test-tunnel-id\ningress:\n  - hostname: {}\n    service: http://localhost:{}\n  - service: http_status:404\n",
                host, port
            )
        } else {
            "tunnel: test-tunnel-id\ningress:\n  - service: http_status:404\n".to_string()
        };
        fs::write(&local_cfg, &yaml).unwrap();
        fs::write(&sys_cfg, &yaml).unwrap();

        (registry, local_cfg, sys_cfg)
    }

    #[test]
    fn test_expose_fails_closed_when_cloudflared_missing_for_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);
        let before = fs::read_to_string(&local_cfg).unwrap();

        let runner = MockRunner::new(vec![MockStep::SpawnErr("cloudflared not found")]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();

        assert!(err.contains("Pre-flight ingress validation failed"));
        assert!(err.contains("no changes were applied"));
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), before);
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());
    }

    #[test]
    fn test_expose_fails_closed_on_system_copy_error_and_reports_partial_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);

        let runner = MockRunner::new(vec![
            MockStep::Ok,                              // validate
            MockStep::FailStatus(1, "sudo cp denied"), // copy
        ]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();

        assert!(err.contains("Copying tunnel config"));
        assert!(err.contains("sudo cp denied"));
        assert!(err.contains("Partial changes already applied"));
        assert!(err.contains("recorded tunnel metadata"));
        assert!(err.contains("updated local tunnel config"));
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert_validate_call(&calls[0], ".cloudflared-validate-");
        assert_system_copy_call(&calls[1], &sys_cfg);
        // Partial local route must remain tracked so delete cannot recycle the port
        assert_eq!(
            registry.find_by_name("demo-app").unwrap().tunnel.as_deref(),
            Some("demo.example.com")
        );
        let del_err = registry.delete_app("demo-app").unwrap_err();
        assert!(del_err.contains("associated with tunnel"));
    }

    #[test]
    fn test_copy_to_system_config_atomic_copy_preserves_mode_and_skips_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let local_cfg = tmp.path().join("local-config.yml");
        let new_yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: app.example.com\n    service: http://localhost:4123\n  - service: http_status:404\n";
        fs::write(&local_cfg, new_yaml).unwrap();

        // 1. NotFound skips cleanly without error or side effects
        let missing_sys_cfg = tmp.path().join("missing-dir").join("config.yml");
        let mut skipped_changes = Vec::new();
        copy_to_system_config(
            &SystemCommandRunner,
            &local_cfg,
            &missing_sys_cfg,
            &mut skipped_changes,
        )
        .unwrap();
        assert!(skipped_changes.is_empty());
        assert!(!missing_sys_cfg.exists());

        // 2. Existing regular file is atomically replaced without elevated commands and preserves mode
        let sys_dir = tmp.path().join("sys-dir");
        fs::create_dir_all(&sys_dir).unwrap();
        let sys_cfg = sys_dir.join("config.yml");
        fs::write(
            &sys_cfg,
            "tunnel: test-tunnel-id\ningress:\n  - service: http_status:404\n",
        )
        .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&sys_cfg, fs::Permissions::from_mode(0o640)).unwrap();

        let mut completed = vec!["updated local tunnel config".to_string()];
        copy_to_system_config(&SystemCommandRunner, &local_cfg, &sys_cfg, &mut completed).unwrap();

        assert_eq!(fs::read_to_string(&sys_cfg).unwrap(), new_yaml);
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&sys_cfg).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        let dir_entries: Vec<_> = fs::read_dir(&sys_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(dir_entries, vec!["config.yml".to_string()]);
        assert!(completed
            .iter()
            .any(|c| c.contains("copied tunnel config to system path")));

        // 3. Insufficient permissions on parent dir fails closed with manual guidance and preserves target
        #[cfg(unix)]
        {
            let next_yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: next.example.com\n    service: http://localhost:4123\n  - service: http_status:404\n";
            fs::write(&local_cfg, next_yaml).unwrap();
            fs::set_permissions(&sys_dir, fs::Permissions::from_mode(0o500)).unwrap();
            let mut ro_completed = vec!["updated local tunnel config".to_string()];
            let ro_res = copy_to_system_config(
                &SystemCommandRunner,
                &local_cfg,
                &sys_cfg,
                &mut ro_completed,
            );
            fs::set_permissions(&sys_dir, fs::Permissions::from_mode(0o700)).unwrap();

            let ro_err = ro_res.unwrap_err();
            assert!(ro_err.contains("Copying tunnel config"));
            assert!(ro_err.contains("manually"));
            assert!(ro_err.contains("Partial changes already applied"));
            assert_eq!(fs::read_to_string(&sys_cfg).unwrap(), new_yaml);
            assert_eq!(
                fs::metadata(&sys_cfg).unwrap().permissions().mode() & 0o7777,
                0o640
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_copy_to_system_config_fails_closed_on_enotdir_inspection_error() {
        let tmp = tempfile::tempdir().unwrap();
        let local_cfg = tmp.path().join("local-config.yml");
        fs::write(
            &local_cfg,
            "tunnel: id\ningress:\n  - service: http_status:404\n",
        )
        .unwrap();

        // Parent component is a regular file -> symlink_metadata fails with ENOTDIR (not NotFound)
        let not_a_dir = tmp.path().join("not-a-dir");
        fs::write(&not_a_dir, "blocking file").unwrap();
        let sys_cfg = not_a_dir.join("config.yml");

        let runner = MockRunner::new(vec![]);
        let mut completed = vec!["updated local tunnel config".to_string()];
        let err = copy_to_system_config(&runner, &local_cfg, &sys_cfg, &mut completed).unwrap_err();

        assert!(err.contains("Failed to inspect system tunnel config"));
        assert!(err.contains("Partial changes already applied"));
        assert!(runner.calls().is_empty());
        assert_eq!(completed.len(), 1);
    }

    #[test]
    fn test_copy_to_system_config_fails_closed_on_nonregular_target() {
        let tmp = tempfile::tempdir().unwrap();
        let local_cfg = tmp.path().join("local-config.yml");
        fs::write(
            &local_cfg,
            "tunnel: id\ningress:\n  - service: http_status:404\n",
        )
        .unwrap();

        let sys_dir_target = tmp.path().join("system-config-dir");
        fs::create_dir_all(&sys_dir_target).unwrap();

        let runner = MockRunner::new(vec![]);
        let mut completed = vec!["updated local tunnel config".to_string()];
        let err = copy_to_system_config(&runner, &local_cfg, &sys_dir_target, &mut completed)
            .unwrap_err();

        assert!(err.contains("not a regular file"));
        assert!(err.contains("Partial changes already applied"));
        assert!(runner.calls().is_empty());
        assert_eq!(completed.len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn test_copy_to_system_config_fails_closed_on_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let local_cfg = tmp.path().join("local-config.yml");
        fs::write(
            &local_cfg,
            "tunnel: id\ningress:\n  - hostname: new.example.com\n    service: http://localhost:4123\n  - service: http_status:404\n",
        )
        .unwrap();

        // 1. Symlink pointing to an existing regular file must fail closed without touching target
        let target_cfg = tmp.path().join("target-config.yml");
        let original_target = "tunnel: id\ningress:\n  - service: http_status:404\n";
        fs::write(&target_cfg, original_target).unwrap();
        let symlink_cfg = tmp.path().join("system-config-link.yml");
        std::os::unix::fs::symlink(&target_cfg, &symlink_cfg).unwrap();

        let runner = MockRunner::new(vec![]);
        let mut completed = vec!["updated local tunnel config".to_string()];
        let err =
            copy_to_system_config(&runner, &local_cfg, &symlink_cfg, &mut completed).unwrap_err();

        assert!(err.contains("symlink"));
        assert!(err.contains("Partial changes already applied"));
        assert!(runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&target_cfg).unwrap(), original_target);
        assert_eq!(completed.len(), 1);

        // 2. Dangling symlink must also fail closed rather than skipping as NotFound
        let dangling_link = tmp.path().join("dangling-system-config.yml");
        std::os::unix::fs::symlink(tmp.path().join("missing-target.yml"), &dangling_link).unwrap();

        let mut dangling_completed = vec!["updated local tunnel config".to_string()];
        let dangling_err =
            copy_to_system_config(&runner, &local_cfg, &dangling_link, &mut dangling_completed)
                .unwrap_err();

        assert!(dangling_err.contains("symlink"));
        assert!(dangling_err.contains("Partial changes already applied"));
        assert!(runner.calls().is_empty());
        assert_eq!(dangling_completed.len(), 1);
    }

    #[test]
    fn test_expose_fails_closed_on_dns_error_and_reports_partial_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);

        let runner = MockRunner::new(vec![
            MockStep::Ok,                                  // validate
            MockStep::Ok,                                  // copy
            MockStep::FailStatus(1, "dns route conflict"), // dns
        ]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();

        assert!(err.contains("Cloudflare DNS routing"));
        assert!(err.contains("dns route conflict"));
        assert!(err.contains("Partial changes already applied"));
        assert!(err.contains("recorded tunnel metadata"));
        assert!(err.contains("updated local tunnel config"));
        assert!(err.contains("copied tunnel config to system path"));
        runner.assert_expose_calls_before_restart(&sys_cfg, "test-tunnel-id", "demo.example.com");
        // Partial route must remain tracked so delete cannot recycle the port
        assert_eq!(
            registry.find_by_name("demo-app").unwrap().tunnel.as_deref(),
            Some("demo.example.com")
        );
        let del_err = registry.delete_app("demo-app").unwrap_err();
        assert!(del_err.contains("associated with tunnel"));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn test_expose_fails_closed_on_restart_error_and_reports_partial_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);

        let runner = MockRunner::new(vec![
            MockStep::Ok,                                  // validate
            MockStep::Ok,                                  // copy
            MockStep::Ok,                                  // dns
            MockStep::FailStatus(1, "daemon restart err"), // restart
        ]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();

        assert!(err.contains("Restarting cloudflared daemon"));
        assert!(err.contains("daemon restart err"));
        assert!(err.contains("Partial changes already applied"));
        assert!(err.contains("recorded tunnel metadata"));
        assert!(err.contains("updated local tunnel config"));
        assert!(err.contains("copied tunnel config to system path"));
        assert!(err.contains("routed DNS"));
        runner.assert_expose_calls(&sys_cfg, "test-tunnel-id", "demo.example.com");
        assert!(fs::read_to_string(&local_cfg)
            .unwrap()
            .contains("demo.example.com"));
        assert!(fs::read_to_string(&sys_cfg)
            .unwrap()
            .contains("demo.example.com"));
        // Partial live route stays tracked so delete cannot recycle the port
        assert_eq!(
            registry.find_by_name("demo-app").unwrap().tunnel.as_deref(),
            Some("demo.example.com")
        );
        let del_err = registry.delete_app("demo-app").unwrap_err();
        assert!(del_err.contains("associated with tunnel"));

        // Re-exposing the same domain is idempotent and can recover
        let retry_runner =
            MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let retry_res = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &retry_runner,
            )
            .unwrap();
        assert_eq!(retry_res.url, "https://demo.example.com");
        retry_runner.assert_expose_calls(&sys_cfg, "test-tunnel-id", "demo.example.com");

        // Unexpose cleans up and allows delete afterward
        let unexpose_runner = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        tm.unexpose_with("demo-app", None, &local_cfg, &sys_cfg, &unexpose_runner)
            .unwrap();
        unexpose_runner.assert_unexpose_calls(&sys_cfg);
        assert!(registry.delete_app("demo-app").unwrap().is_some());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn test_expose_fails_closed_on_restart_spawn_error_and_reports_partial_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);

        let runner = MockRunner::new(vec![
            MockStep::Ok,                         // validate
            MockStep::Ok,                         // copy
            MockStep::Ok,                         // dns
            MockStep::SpawnErr("sudo not found"), // restart spawn error
        ]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();

        runner.assert_expose_calls(&sys_cfg, "test-tunnel-id", "demo.example.com");
        assert!(err.contains(EXPECTED_RESTART_SPAWN_ERR_PREFIX));
        assert!(err.contains("sudo not found"));
        assert!(err.contains("Partial changes already applied"));
        assert!(err.contains("recorded tunnel metadata"));
        assert!(err.contains("updated local tunnel config"));
        assert!(err.contains("copied tunnel config to system path"));
        assert!(err.contains("routed DNS"));
        assert!(fs::read_to_string(&local_cfg)
            .unwrap()
            .contains("demo.example.com"));
        assert!(fs::read_to_string(&sys_cfg)
            .unwrap()
            .contains("demo.example.com"));
        assert_eq!(
            registry.find_by_name("demo-app").unwrap().tunnel.as_deref(),
            Some("demo.example.com")
        );
        let del_err = registry.delete_app("demo-app").unwrap_err();
        assert!(del_err.contains("associated with tunnel"));
    }

    #[cfg(unix)]
    #[test]
    fn test_expose_fails_closed_on_registry_error_without_creating_untracked_route() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);
        let before = fs::read_to_string(&local_cfg).unwrap();

        // Make registry directory read-only so atomic_write_json cannot create temp file
        fs::set_permissions(&registry.registry_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let runner = MockRunner::new(vec![
            MockStep::Ok, // validate
            MockStep::Ok, // copy (must not be reached)
            MockStep::Ok, // dns (must not be reached)
            MockStep::Ok, // restart (must not be reached)
        ]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();

        // Restore permissions so tempdir cleanup succeeds
        fs::set_permissions(&registry.registry_dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(err.contains("Failed to update registry tunnel metadata"));
        assert!(err.contains("no changes were applied"));
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), before);
        assert_eq!(runner.calls().len(), 1);
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());
    }

    #[test]
    fn test_expose_and_unexpose_happy_path_updates_registry_and_yaml() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);

        let runner = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let tm = TunnelManager::new(&registry);
        let res = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap();

        assert_eq!(res.url, "https://demo.example.com");
        assert_eq!(res.port, 4123);
        assert_eq!(
            registry.find_by_name("demo-app").unwrap().tunnel.as_deref(),
            Some("demo.example.com")
        );
        let yaml_after = fs::read_to_string(&local_cfg).unwrap();
        assert!(yaml_after.contains("demo.example.com"));
        assert!(yaml_after.contains("http://localhost:4123"));
        assert_eq!(fs::read_to_string(&sys_cfg).unwrap(), yaml_after);
        runner.assert_expose_calls(&sys_cfg, "test-tunnel-id", "demo.example.com");

        // Unexpose
        let unexpose_runner = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let unres = tm
            .unexpose_with("demo-app", None, &local_cfg, &sys_cfg, &unexpose_runner)
            .unwrap();
        assert_eq!(unres.rules_removed, 1);
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());
        let yaml_cleaned = fs::read_to_string(&local_cfg).unwrap();
        assert!(!yaml_cleaned.contains("demo.example.com"));
        assert_eq!(fs::read_to_string(&sys_cfg).unwrap(), yaml_cleaned);
        unexpose_runner.assert_unexpose_calls(&sys_cfg);
    }

    #[test]
    fn test_unexpose_fails_closed_on_validation_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) =
            setup_fixture(&tmp, "demo-app", 4123, Some("demo.example.com"));
        let before = fs::read_to_string(&local_cfg).unwrap();

        let runner = MockRunner::new(vec![MockStep::SpawnErr("cloudflared missing")]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .unexpose_with("demo-app", None, &local_cfg, &sys_cfg, &runner)
            .unwrap_err();

        assert!(err.contains("Pre-flight ingress validation failed"));
        assert!(err.contains("no changes were applied"));
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), before);
        assert_eq!(
            registry.find_by_name("demo-app").unwrap().tunnel.as_deref(),
            Some("demo.example.com")
        );
    }

    #[test]
    fn test_is_catch_all_404_rule_matches_exact_catch_all_only() {
        let exact: Value = serde_yaml::from_str("service: http_status:404").unwrap();
        let with_hostname: Value =
            serde_yaml::from_str("hostname: status.example.com\nservice: http_status:404").unwrap();
        let with_path: Value =
            serde_yaml::from_str("path: /blocked\nservice: http_status:404").unwrap();
        let port_4040_with_host: Value =
            serde_yaml::from_str("hostname: demo4040.example.com\nservice: http://localhost:4040")
                .unwrap();
        let port_4040_no_host: Value =
            serde_yaml::from_str("service: http://localhost:4040").unwrap();
        let status_4040: Value = serde_yaml::from_str("service: http_status:4040").unwrap();

        assert!(is_catch_all_404_rule(&exact));
        assert!(!is_catch_all_404_rule(&with_hostname));
        assert!(!is_catch_all_404_rule(&with_path));
        assert!(!is_catch_all_404_rule(&port_4040_with_host));
        assert!(!is_catch_all_404_rule(&port_4040_no_host));
        assert!(!is_catch_all_404_rule(&status_4040));
    }

    #[test]
    fn test_unexpose_port_4040_removes_route_and_preserves_catch_all() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) =
            setup_fixture(&tmp, "demo-4040", 4040, Some("demo4040.example.com"));

        let runner = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let tm = TunnelManager::new(&registry);
        let res = tm
            .unexpose_with("demo-4040", None, &local_cfg, &sys_cfg, &runner)
            .unwrap();

        assert_eq!(res.app_name, "demo-4040");
        assert_eq!(res.domain.as_deref(), Some("demo4040.example.com"));
        assert_eq!(res.port, 4040);
        assert_eq!(res.rules_removed, 1);
        assert!(registry.find_by_name("demo-4040").unwrap().tunnel.is_none());

        let doc: Value = serde_yaml::from_str(&fs::read_to_string(&local_cfg).unwrap()).unwrap();
        let ingress = doc.get("ingress").unwrap().as_sequence().unwrap();
        assert_eq!(ingress.len(), 1);
        assert!(is_catch_all_404_rule(&ingress[0]));
    }

    #[test]
    fn test_expose_with_port_4040_appends_and_orders_exact_catch_all() {
        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "app-4040".to_string(),
            CanonicalAppItem {
                port: 4040,
                tunnel: Some("app4040.example.com".to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps.apps.insert(
            "app-4123".to_string(),
            CanonicalAppItem {
                port: 4123,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps.apps.insert(
            "app-4124".to_string(),
            CanonicalAppItem {
                port: 4124,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let initial_yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: app4040.example.com\n    service: http://localhost:4040\n  - hostname: status404.example.com\n    service: http_status:404\n";
        fs::write(&local_cfg, initial_yaml).unwrap();
        fs::write(&sys_cfg, initial_yaml).unwrap();

        let tm = TunnelManager::new(&registry);
        let runner1 = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        tm.expose_with(
            "app-4123",
            "app4123.example.com",
            false,
            &local_cfg,
            &sys_cfg,
            &runner1,
        )
        .unwrap();

        let doc1: Value = serde_yaml::from_str(&fs::read_to_string(&local_cfg).unwrap()).unwrap();
        let ingress1 = doc1.get("ingress").unwrap().as_sequence().unwrap();
        assert_eq!(ingress1.len(), 4);
        assert_eq!(rule_hostname(&ingress1[2]), Some("app4123.example.com"));
        assert!(is_catch_all_404_rule(&ingress1[3]));

        let runner2 = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        tm.expose_with(
            "app-4124",
            "app4124.example.com",
            false,
            &local_cfg,
            &sys_cfg,
            &runner2,
        )
        .unwrap();

        let doc2: Value = serde_yaml::from_str(&fs::read_to_string(&local_cfg).unwrap()).unwrap();
        let ingress2 = doc2.get("ingress").unwrap().as_sequence().unwrap();
        assert_eq!(ingress2.len(), 5);
        assert_eq!(rule_hostname(&ingress2[3]), Some("app4124.example.com"));
        assert!(is_catch_all_404_rule(&ingress2[4]));
    }

    #[test]
    fn test_unexpose_removes_only_intended_app_and_domain() {
        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "app-a".to_string(),
            CanonicalAppItem {
                port: 4040,
                tunnel: Some("a.example.com".to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps.apps.insert(
            "app-b".to_string(),
            CanonicalAppItem {
                port: 4050,
                tunnel: Some("b.example.com".to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let conflicting_yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: a.example.com\n    service: http://localhost:4040\n  - hostname: extra.example.com\n    service: http://localhost:4040\n  - hostname: b.example.com\n    service: http://localhost:4050\n  - service: http_status:404\n";
        fs::write(&local_cfg, conflicting_yaml).unwrap();
        fs::write(&sys_cfg, conflicting_yaml).unwrap();

        let tm = TunnelManager::new(&registry);

        // 1. Refuse unexpose without side effects when the same service has another hostname
        let fail_runner = MockRunner::new(vec![]);
        let err = tm
            .unexpose_with("app-a", None, &local_cfg, &sys_cfg, &fail_runner)
            .unwrap_err();
        assert!(err.contains("extra.example.com"));
        assert!(err.contains("manually"));
        assert!(err.contains("no changes were applied"));
        assert!(fail_runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), conflicting_yaml);
        assert_eq!(fs::read_to_string(&sys_cfg).unwrap(), conflicting_yaml);
        assert_eq!(
            registry.find_by_name("app-a").unwrap().tunnel.as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            registry.find_by_name("app-b").unwrap().tunnel.as_deref(),
            Some("b.example.com")
        );

        // 2. After manually dropping the conflicting extra route, normal removal succeeds and preserves app-b
        let cleaned_yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: a.example.com\n    service: http://localhost:4040\n  - hostname: b.example.com\n    service: http://localhost:4050\n  - service: http_status:404\n";
        fs::write(&local_cfg, cleaned_yaml).unwrap();
        fs::write(&sys_cfg, cleaned_yaml).unwrap();

        let runner = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let res = tm
            .unexpose_with("app-a", None, &local_cfg, &sys_cfg, &runner)
            .unwrap();

        assert_eq!(res.rules_removed, 1);
        assert!(registry.find_by_name("app-a").unwrap().tunnel.is_none());
        assert_eq!(
            registry.find_by_name("app-b").unwrap().tunnel.as_deref(),
            Some("b.example.com")
        );

        let doc: Value = serde_yaml::from_str(&fs::read_to_string(&local_cfg).unwrap()).unwrap();
        let ingress = doc.get("ingress").unwrap().as_sequence().unwrap();
        assert_eq!(ingress.len(), 2);
        assert_eq!(rule_hostname(&ingress[0]), Some("b.example.com"));
        assert_eq!(rule_service(&ingress[0]), Some("http://localhost:4050"));
        assert!(is_catch_all_404_rule(&ingress[1]));
    }

    #[test]
    fn test_unexpose_fails_closed_on_domain_mismatch_and_preserves_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "app-a".to_string(),
            CanonicalAppItem {
                port: 4040,
                tunnel: Some("a.example.com".to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps.apps.insert(
            "app-b".to_string(),
            CanonicalAppItem {
                port: 4050,
                tunnel: Some("b.example.com".to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: a.example.com\n    service: http://localhost:4040\n  - hostname: b.example.com\n    service: http://localhost:4050\n  - service: http_status:404\n";
        fs::write(&local_cfg, yaml).unwrap();
        fs::write(&sys_cfg, yaml).unwrap();

        let runner = MockRunner::new(vec![]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .unexpose_with(
                "app-a",
                Some("b.example.com"),
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();

        assert!(err.contains("does not match registered tunnel domain"));
        assert!(runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), yaml);
        assert_eq!(
            registry.find_by_name("app-a").unwrap().tunnel.as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            registry.find_by_name("app-b").unwrap().tunnel.as_deref(),
            Some("b.example.com")
        );
    }

    #[test]
    fn test_unexpose_fails_closed_on_service_port_mismatch_and_preserves_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) =
            setup_fixture(&tmp, "app-a", 4040, Some("a.example.com"));
        let mismatched_yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: a.example.com\n    service: http://localhost:5000\n  - service: http_status:404\n";
        fs::write(&local_cfg, mismatched_yaml).unwrap();
        fs::write(&sys_cfg, mismatched_yaml).unwrap();

        let runner = MockRunner::new(vec![]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .unexpose_with("app-a", None, &local_cfg, &sys_cfg, &runner)
            .unwrap_err();

        assert!(err.contains("Ingress mismatch"));
        assert!(err.contains("http://localhost:5000"));
        assert!(runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), mismatched_yaml);
        assert_eq!(
            registry.find_by_name("app-a").unwrap().tunnel.as_deref(),
            Some("a.example.com")
        );
    }

    #[test]
    fn test_unexpose_fails_closed_when_only_other_domain_uses_port_and_preserves_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) =
            setup_fixture(&tmp, "app-a", 4040, Some("a.example.com"));
        let mismatched_yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: other.example.com\n    service: http://localhost:4040\n  - service: http_status:404\n";
        fs::write(&local_cfg, mismatched_yaml).unwrap();
        fs::write(&sys_cfg, mismatched_yaml).unwrap();

        let runner = MockRunner::new(vec![]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .unexpose_with("app-a", None, &local_cfg, &sys_cfg, &runner)
            .unwrap_err();

        assert!(err.contains("Ingress mismatch"));
        assert!(err.contains("other.example.com"));
        assert!(runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), mismatched_yaml);
        assert_eq!(
            registry.find_by_name("app-a").unwrap().tunnel.as_deref(),
            Some("a.example.com")
        );
    }

    #[test]
    fn test_unexpose_unregistered_tunnel_requires_matching_domain_and_blocks_other_app_domain() {
        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "app-a".to_string(),
            CanonicalAppItem {
                port: 4040,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps.apps.insert(
            "app-b".to_string(),
            CanonicalAppItem {
                port: 4050,
                tunnel: Some("b.example.com".to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: manual.example.com\n    service: http://localhost:4040\n  - hostname: b.example.com\n    service: http://localhost:4050\n  - service: http_status:404\n";
        fs::write(&local_cfg, yaml).unwrap();
        fs::write(&sys_cfg, yaml).unwrap();

        let tm = TunnelManager::new(&registry);

        // No --domain and no registered tunnel -> fail closed
        let runner_none = MockRunner::new(vec![]);
        let err_none = tm
            .unexpose_with("app-a", None, &local_cfg, &sys_cfg, &runner_none)
            .unwrap_err();
        assert!(err_none.contains("has no registered tunnel domain"));
        assert!(runner_none.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), yaml);

        // --domain owned by app-b -> fail closed
        let runner_other = MockRunner::new(vec![]);
        let err_other = tm
            .unexpose_with(
                "app-a",
                Some("b.example.com"),
                &local_cfg,
                &sys_cfg,
                &runner_other,
            )
            .unwrap_err();
        assert!(err_other.contains("registered to application 'app-b'"));
        assert!(runner_other.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), yaml);

        // Explicit --domain matching app-a's port -> succeeds and preserves app-b
        let runner_ok = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let res = tm
            .unexpose_with(
                "app-a",
                Some("manual.example.com"),
                &local_cfg,
                &sys_cfg,
                &runner_ok,
            )
            .unwrap();
        assert_eq!(res.rules_removed, 1);
        let doc: Value = serde_yaml::from_str(&fs::read_to_string(&local_cfg).unwrap()).unwrap();
        let ingress = doc.get("ingress").unwrap().as_sequence().unwrap();
        assert_eq!(ingress.len(), 2);
        assert_eq!(rule_hostname(&ingress[0]), Some("b.example.com"));
        assert_eq!(rule_service(&ingress[0]), Some("http://localhost:4050"));
        assert!(is_catch_all_404_rule(&ingress[1]));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn test_unexpose_fails_closed_on_restart_error_and_preserves_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) =
            setup_fixture(&tmp, "demo-4040", 4040, Some("demo4040.example.com"));

        let runner = MockRunner::new(vec![
            MockStep::Ok,                                  // validate
            MockStep::Ok,                                  // copy
            MockStep::FailStatus(1, "daemon restart err"), // restart
        ]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .unexpose_with("demo-4040", None, &local_cfg, &sys_cfg, &runner)
            .unwrap_err();

        runner.assert_unexpose_calls(&sys_cfg);
        assert!(err.contains("Restarting cloudflared daemon"));
        assert!(err.contains("daemon restart err"));
        assert!(err.contains("Partial changes already applied"));
        assert!(err.contains("updated local tunnel config"));
        assert!(err.contains("copied tunnel config to system path"));
        assert!(!fs::read_to_string(&local_cfg)
            .unwrap()
            .contains("demo4040.example.com"));
        assert!(!fs::read_to_string(&sys_cfg)
            .unwrap()
            .contains("demo4040.example.com"));
        assert_eq!(
            registry
                .find_by_name("demo-4040")
                .unwrap()
                .tunnel
                .as_deref(),
            Some("demo4040.example.com")
        );
        assert!(registry.delete_app("demo-4040").is_err());

        // Retrying unexpose succeeds, re-invokes the platform restart command, and clears metadata
        let retry_runner = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let retry_res = tm
            .unexpose_with("demo-4040", None, &local_cfg, &sys_cfg, &retry_runner)
            .unwrap();
        assert_eq!(retry_res.rules_removed, 0);
        retry_runner.assert_unexpose_calls(&sys_cfg);
        assert!(registry.find_by_name("demo-4040").unwrap().tunnel.is_none());
        assert!(registry.delete_app("demo-4040").unwrap().is_some());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn test_unexpose_fails_closed_on_restart_spawn_error_and_preserves_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) =
            setup_fixture(&tmp, "demo-4040", 4040, Some("demo4040.example.com"));

        let runner = MockRunner::new(vec![
            MockStep::Ok,                         // validate
            MockStep::Ok,                         // copy
            MockStep::SpawnErr("sudo not found"), // restart spawn error
        ]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .unexpose_with("demo-4040", None, &local_cfg, &sys_cfg, &runner)
            .unwrap_err();

        runner.assert_unexpose_calls(&sys_cfg);
        assert!(err.contains(EXPECTED_RESTART_SPAWN_ERR_PREFIX));
        assert!(err.contains("sudo not found"));
        assert!(err.contains("Partial changes already applied"));
        assert!(err.contains("updated local tunnel config"));
        assert!(err.contains("copied tunnel config to system path"));
        assert!(!fs::read_to_string(&local_cfg)
            .unwrap()
            .contains("demo4040.example.com"));
        assert!(!fs::read_to_string(&sys_cfg)
            .unwrap()
            .contains("demo4040.example.com"));
        assert_eq!(
            registry
                .find_by_name("demo-4040")
                .unwrap()
                .tunnel
                .as_deref(),
            Some("demo4040.example.com")
        );
        let del_err = registry.delete_app("demo-4040").unwrap_err();
        assert!(del_err.contains("associated with tunnel"));
    }

    struct SerialTrackingRunner {
        in_flight: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        delay: Duration,
        steps: Mutex<VecDeque<MockStep>>,
        on_first_call: Mutex<Option<mpsc::Sender<()>>>,
    }

    impl SerialTrackingRunner {
        fn new(
            in_flight: Arc<AtomicUsize>,
            max_in_flight: Arc<AtomicUsize>,
            delay: Duration,
            steps: Vec<MockStep>,
            on_first_call: Option<mpsc::Sender<()>>,
        ) -> Self {
            Self {
                in_flight,
                max_in_flight,
                delay,
                steps: Mutex::new(VecDeque::from(steps)),
                on_first_call: Mutex::new(on_first_call),
            }
        }
    }

    impl CommandRunner for SerialTrackingRunner {
        fn run(&self, _program: &str, _args: &[OsString]) -> Result<Output, std::io::Error> {
            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(active, Ordering::SeqCst);

            if let Some(tx) = self.on_first_call.lock().unwrap().take() {
                let _ = tx.send(());
            }

            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }

            let step = self
                .steps
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(MockStep::Ok);

            self.in_flight.fetch_sub(1, Ordering::SeqCst);

            match step {
                MockStep::Ok => Ok(Output {
                    status: exit_status_from_code(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                }),
                MockStep::FailStatus(code, stderr) => Ok(Output {
                    status: exit_status_from_code(code),
                    stdout: Vec::new(),
                    stderr: stderr.as_bytes().to_vec(),
                }),
                MockStep::SpawnErr(msg) => Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    msg.to_string(),
                )),
            }
        }

        fn replace_system_config(
            &self,
            system_config_path: &Path,
            content: &str,
        ) -> Result<(), String> {
            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(active, Ordering::SeqCst);

            if let Some(tx) = self.on_first_call.lock().unwrap().take() {
                let _ = tx.send(());
            }

            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }

            let step = self
                .steps
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(MockStep::Ok);

            let res = match step {
                MockStep::Ok => atomic_replace_yaml_preserving_mode(system_config_path, content),
                MockStep::FailStatus(code, stderr) => {
                    Err(format!("exit status {}: {}", code, stderr))
                }
                MockStep::SpawnErr(msg) => Err(msg.to_string()),
            };

            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            res
        }
    }

    #[test]
    fn test_concurrent_expose_serializes_and_preserves_both_yaml_writes_and_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let reg_dir = tmp.path().join("registry");
        let cfg_dir = tmp.path().join("config");
        let registry = PortRegistry::with_dirs(reg_dir.clone(), cfg_dir.clone());

        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "app-a".to_string(),
            CanonicalAppItem {
                port: 4101,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps.apps.insert(
            "app-b".to_string(),
            CanonicalAppItem {
                port: 4102,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let yaml = "tunnel: test-tunnel-id\ningress:\n  - service: http_status:404\n";
        fs::write(&local_cfg, yaml).unwrap();
        fs::write(&sys_cfg, yaml).unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));

        let h1 = {
            let barrier = Arc::clone(&barrier);
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let reg_dir = reg_dir.clone();
            let cfg_dir = cfg_dir.clone();
            let local_cfg = local_cfg.clone();
            let sys_cfg = sys_cfg.clone();
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                let tm = TunnelManager::new(&reg);
                let runner = SerialTrackingRunner::new(
                    in_flight,
                    max_in_flight,
                    Duration::from_millis(25),
                    vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok],
                    None,
                );
                barrier.wait();
                tm.expose_with(
                    "app-a",
                    "a.example.com",
                    false,
                    &local_cfg,
                    &sys_cfg,
                    &runner,
                )
            })
        };

        let h2 = {
            let barrier = Arc::clone(&barrier);
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let reg_dir = reg_dir.clone();
            let cfg_dir = cfg_dir.clone();
            let local_cfg = local_cfg.clone();
            let sys_cfg = sys_cfg.clone();
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                let tm = TunnelManager::new(&reg);
                let runner = SerialTrackingRunner::new(
                    in_flight,
                    max_in_flight,
                    Duration::from_millis(25),
                    vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok],
                    None,
                );
                barrier.wait();
                tm.expose_with(
                    "app-b",
                    "b.example.com",
                    false,
                    &local_cfg,
                    &sys_cfg,
                    &runner,
                )
            })
        };

        assert!(h1.join().unwrap().is_ok());
        assert!(h2.join().unwrap().is_ok());
        assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);

        let doc: Value = serde_yaml::from_str(&fs::read_to_string(&local_cfg).unwrap()).unwrap();
        let ingress = doc.get("ingress").unwrap().as_sequence().unwrap();
        assert_eq!(ingress.len(), 3);
        assert!(ingress.iter().any(|r| {
            rule_hostname(r) == Some("a.example.com")
                && rule_service(r) == Some("http://localhost:4101")
        }));
        assert!(ingress.iter().any(|r| {
            rule_hostname(r) == Some("b.example.com")
                && rule_service(r) == Some("http://localhost:4102")
        }));
        assert!(is_catch_all_404_rule(ingress.last().unwrap()));

        assert_eq!(
            registry.find_by_name("app-a").unwrap().tunnel.as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            registry.find_by_name("app-b").unwrap().tunnel.as_deref(),
            Some("b.example.com")
        );
        let ports_json = fs::read_to_string(cfg_dir.join("ports.json")).unwrap();
        assert!(ports_json.contains("a.example.com"));
        assert!(ports_json.contains("b.example.com"));
    }

    #[test]
    fn test_concurrent_expose_and_unexpose_serialize_without_lost_yaml_updates() {
        let tmp = tempfile::tempdir().unwrap();
        let reg_dir = tmp.path().join("registry");
        let cfg_dir = tmp.path().join("config");
        let registry = PortRegistry::with_dirs(reg_dir.clone(), cfg_dir.clone());

        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "app-a".to_string(),
            CanonicalAppItem {
                port: 4101,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps.apps.insert(
            "app-b".to_string(),
            CanonicalAppItem {
                port: 4102,
                tunnel: Some("b.example.com".to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: b.example.com\n    service: http://localhost:4102\n  - service: http_status:404\n";
        fs::write(&local_cfg, yaml).unwrap();
        fs::write(&sys_cfg, yaml).unwrap();

        let barrier = Arc::new(Barrier::new(2));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));

        let h1 = {
            let barrier = Arc::clone(&barrier);
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let reg_dir = reg_dir.clone();
            let cfg_dir = cfg_dir.clone();
            let local_cfg = local_cfg.clone();
            let sys_cfg = sys_cfg.clone();
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                let tm = TunnelManager::new(&reg);
                let runner = SerialTrackingRunner::new(
                    in_flight,
                    max_in_flight,
                    Duration::from_millis(25),
                    vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok],
                    None,
                );
                barrier.wait();
                tm.expose_with(
                    "app-a",
                    "a.example.com",
                    false,
                    &local_cfg,
                    &sys_cfg,
                    &runner,
                )
            })
        };

        let h2 = {
            let barrier = Arc::clone(&barrier);
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let reg_dir = reg_dir.clone();
            let cfg_dir = cfg_dir.clone();
            let local_cfg = local_cfg.clone();
            let sys_cfg = sys_cfg.clone();
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                let tm = TunnelManager::new(&reg);
                let runner = SerialTrackingRunner::new(
                    in_flight,
                    max_in_flight,
                    Duration::from_millis(25),
                    vec![MockStep::Ok, MockStep::Ok, MockStep::Ok],
                    None,
                );
                barrier.wait();
                tm.unexpose_with("app-b", None, &local_cfg, &sys_cfg, &runner)
            })
        };

        assert!(h1.join().unwrap().is_ok());
        assert!(h2.join().unwrap().is_ok());
        assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);

        let doc: Value = serde_yaml::from_str(&fs::read_to_string(&local_cfg).unwrap()).unwrap();
        let ingress = doc.get("ingress").unwrap().as_sequence().unwrap();
        assert_eq!(ingress.len(), 2);
        assert_eq!(rule_hostname(&ingress[0]), Some("a.example.com"));
        assert_eq!(rule_service(&ingress[0]), Some("http://localhost:4101"));
        assert!(is_catch_all_404_rule(&ingress[1]));
        assert_eq!(
            registry.find_by_name("app-a").unwrap().tunnel.as_deref(),
            Some("a.example.com")
        );
        assert!(registry.find_by_name("app-b").unwrap().tunnel.is_none());
    }

    #[test]
    fn test_expose_waits_for_lock_and_rejects_stale_deleted_registration() {
        let tmp = tempfile::tempdir().unwrap();
        let reg_dir = tmp.path().join("registry");
        let cfg_dir = tmp.path().join("config");
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "stale-app", 4123, None);
        let before = fs::read_to_string(&local_cfg).unwrap();

        let (lock_tx, lock_rx) = mpsc::channel::<()>();

        let deleter = {
            let reg_dir = reg_dir.clone();
            let cfg_dir = cfg_dir.clone();
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                reg.with_write_lock(|| {
                    lock_tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(50));
                    let fixed = reg.try_load_fixed_services()?;
                    let mut canonical = reg.try_load_canonical_apps()?;
                    let machines = reg.try_load_all_machines()?;
                    canonical.apps.remove("stale-app");
                    reg.write_canonical_apps_unlocked(&canonical)?;
                    let merged = PortRegistry::merge_state(&fixed, &canonical, &machines);
                    reg.write_ports_json_from_merged_unlocked(&merged)
                })
                .unwrap();
            })
        };

        lock_rx.recv().unwrap();

        let runner = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .expose_with(
                "stale-app",
                "stale.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();

        deleter.join().unwrap();

        assert!(err.contains("is not registered"));
        assert!(runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), before);
    }

    #[test]
    fn test_concurrent_delete_waits_for_partial_expose_and_blocks_port_recycling() {
        let tmp = tempfile::tempdir().unwrap();
        let reg_dir = tmp.path().join("registry");
        let cfg_dir = tmp.path().join("config");
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "race-app", 4123, None);

        let (started_tx, started_rx) = mpsc::channel::<()>();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));

        let exposer = {
            let reg_dir = reg_dir.clone();
            let cfg_dir = cfg_dir.clone();
            let local_cfg = local_cfg.clone();
            let sys_cfg = sys_cfg.clone();
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                let tm = TunnelManager::new(&reg);
                let runner = SerialTrackingRunner::new(
                    in_flight,
                    max_in_flight,
                    Duration::from_millis(40),
                    vec![
                        MockStep::Ok,                          // validate
                        MockStep::Ok,                          // copy
                        MockStep::FailStatus(1, "dns failed"), // dns
                    ],
                    Some(started_tx),
                );
                tm.expose_with(
                    "race-app",
                    "race.example.com",
                    false,
                    &local_cfg,
                    &sys_cfg,
                    &runner,
                )
            })
        };

        started_rx.recv().unwrap();
        let del_err = registry.delete_app("race-app").unwrap_err();
        let expose_err = exposer.join().unwrap().unwrap_err();

        assert!(expose_err.contains("Cloudflare DNS routing"));
        assert!(del_err.contains("associated with tunnel"));
        assert!(del_err.contains("race.example.com"));
        assert_eq!(
            registry.find_by_name("race-app").unwrap().tunnel.as_deref(),
            Some("race.example.com")
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_atomic_yaml_preserves_mode_and_does_not_truncate_on_write_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "demo-app".to_string(),
            CanonicalAppItem {
                port: 4123,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let cfg_dir = tmp.path().join("yaml-dir");
        fs::create_dir_all(&cfg_dir).unwrap();
        let local_cfg = cfg_dir.join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let initial_yaml = "tunnel: test-tunnel-id\ningress:\n  - service: http_status:404\n";
        fs::write(&local_cfg, initial_yaml).unwrap();
        fs::write(&sys_cfg, initial_yaml).unwrap();
        fs::set_permissions(&local_cfg, fs::Permissions::from_mode(0o640)).unwrap();

        let tm = TunnelManager::new(&registry);

        // 0. Unavailable read-only parent dir before lockfile exists fails closed without side effects
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let lock_fail_runner = MockRunner::new(vec![]);
        let lock_fail_err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &lock_fail_runner,
            )
            .unwrap_err();
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(lock_fail_err.contains("lockfile"));
        assert!(lock_fail_err.contains("no changes were applied"));
        assert!(lock_fail_runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), initial_yaml);
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());

        // Pre-create stable sibling lockfile so read-only dir exercises atomic replacement failure + rollback
        let lock_path = tunnel_yaml_lock_path(&local_cfg).unwrap();
        fs::write(&lock_path, "").unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

        // 1. Atomic write failure on expose (read-only parent dir) must not truncate YAML and must roll back metadata
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let fail_runner = MockRunner::new(vec![
            MockStep::Ok, // validate
            MockStep::Ok, // copy (must not run)
            MockStep::Ok, // dns (must not run)
            MockStep::Ok, // restart (must not run)
        ]);
        let expose_fail_err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &fail_runner,
            )
            .unwrap_err();
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(expose_fail_err.contains("Failed to write updated tunnel config"));
        assert!(expose_fail_err.contains("no changes were applied"));
        assert_eq!(fail_runner.calls().len(), 1);
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), initial_yaml);
        assert_eq!(
            fs::metadata(&local_cfg).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());

        // 2. Happy-path expose preserves mode 0o640 and leaves no stray temp files
        let ok_runner =
            MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        tm.expose_with(
            "demo-app",
            "demo.example.com",
            false,
            &local_cfg,
            &sys_cfg,
            &ok_runner,
        )
        .unwrap();
        let exposed_yaml = fs::read_to_string(&local_cfg).unwrap();
        assert_eq!(
            fs::metadata(&local_cfg).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        let mut dir_entries: Vec<_> = fs::read_dir(&cfg_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        dir_entries.sort();
        assert_eq!(
            dir_entries,
            vec![
                ".local-config.yml.portctl.lock".to_string(),
                "local-config.yml".to_string(),
            ]
        );

        // 3. Atomic write failure on unexpose must not truncate YAML and must preserve metadata
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let unexpose_fail_runner = MockRunner::new(vec![
            MockStep::Ok, // validate
            MockStep::Ok, // copy (must not run)
            MockStep::Ok, // restart (must not run)
        ]);
        let unexpose_fail_err = tm
            .unexpose_with(
                "demo-app",
                None,
                &local_cfg,
                &sys_cfg,
                &unexpose_fail_runner,
            )
            .unwrap_err();
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert!(unexpose_fail_err.contains("Failed to write updated tunnel config"));
        assert!(unexpose_fail_err.contains("no changes were applied"));
        assert_eq!(unexpose_fail_runner.calls().len(), 1);
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), exposed_yaml);
        assert_eq!(
            fs::metadata(&local_cfg).unwrap().permissions().mode() & 0o7777,
            0o640
        );
        assert_eq!(
            registry.find_by_name("demo-app").unwrap().tunnel.as_deref(),
            Some("demo.example.com")
        );
        assert!(registry.delete_app("demo-app").is_err());

        // 4. Happy-path unexpose also preserves mode 0o640
        let unexpose_ok_runner = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        tm.unexpose_with("demo-app", None, &local_cfg, &sys_cfg, &unexpose_ok_runner)
            .unwrap();
        assert_eq!(
            fs::metadata(&local_cfg).unwrap().permissions().mode() & 0o7777,
            0o640
        );
    }

    #[test]
    fn test_expose_rejects_changing_domain_without_unexposing_and_stealing_domains() {
        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "app-a".to_string(),
            CanonicalAppItem {
                port: 4040,
                tunnel: Some("a.example.com".to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps.apps.insert(
            "app-b".to_string(),
            CanonicalAppItem {
                port: 4050,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: a.example.com\n    service: http://localhost:4040\n  - hostname: external.example.com\n    service: http://localhost:9000\n  - service: http_status:404\n";
        fs::write(&local_cfg, yaml).unwrap();
        fs::write(&sys_cfg, yaml).unwrap();

        let tm = TunnelManager::new(&registry);

        // 1. Changing domain on an already exposed app without unexposing -> reject
        let runner1 = MockRunner::new(vec![]);
        let err1 = tm
            .expose_with(
                "app-a",
                "new-a.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner1,
            )
            .unwrap_err();
        assert!(err1.contains("already exposed on domain 'a.example.com'"));
        assert!(err1.contains("unexpose"));
        assert!(runner1.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), yaml);
        assert_eq!(
            registry.find_by_name("app-a").unwrap().tunnel.as_deref(),
            Some("a.example.com")
        );

        // 2. Stealing a domain registered to another app (case-insensitive) -> reject
        let runner2 = MockRunner::new(vec![]);
        let err2 = tm
            .expose_with(
                "app-b",
                "A.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner2,
            )
            .unwrap_err();
        assert!(err2.contains("already registered to application 'app-a'"));
        assert!(runner2.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), yaml);
        assert!(registry.find_by_name("app-b").unwrap().tunnel.is_none());

        // 3. Stealing a domain already routed in tunnel YAML to another service (case-insensitive) -> reject
        let runner3 = MockRunner::new(vec![]);
        let err3 = tm
            .expose_with(
                "app-b",
                "EXTERNAL.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner3,
            )
            .unwrap_err();
        assert!(err3.contains("already routed in tunnel config"));
        assert!(err3.contains("http://localhost:9000"));
        assert!(runner3.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), yaml);
        assert!(registry.find_by_name("app-b").unwrap().tunnel.is_none());
    }

    #[test]
    fn test_expose_and_unexpose_support_fixed_scope_and_fail_closed_on_machine_scope() {
        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));

        let mut fixed = FixedServicesFile::default();
        fixed.services.insert(
            "fixed-svc".to_string(),
            FixedServiceItem {
                port: 4201,
                scope: Some("machine-local".to_string()),
                category: Some("general".to_string()),
                description: None,
                tunnel: None,
            },
        );
        registry.save_fixed_services(&fixed).unwrap();

        registry
            .save_machine_allocation(
                "node-1",
                "machine-app",
                MachineAllocationItem {
                    port: 4202,
                    tunnel: None,
                    repo: None,
                    description: None,
                    updated_at: None,
                },
            )
            .unwrap();
        registry
            .save_machine_allocation(
                "node-1",
                "machine-exposed",
                MachineAllocationItem {
                    port: 4203,
                    tunnel: Some("m.example.com".to_string()),
                    repo: None,
                    description: None,
                    updated_at: None,
                },
            )
            .unwrap();

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let initial_yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: m.example.com\n    service: http://localhost:4203\n  - service: http_status:404\n";
        fs::write(&local_cfg, initial_yaml).unwrap();
        fs::write(&sys_cfg, initial_yaml).unwrap();

        let tm = TunnelManager::new(&registry);

        // 1. Machine-scoped expose fails closed before any side effects
        let runner_m1 = MockRunner::new(vec![]);
        let err_m1 = tm
            .expose_with(
                "machine-app",
                "m-app.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner_m1,
            )
            .unwrap_err();
        assert!(err_m1.contains("unsupported registry scope"));
        assert!(err_m1.contains("no changes were applied"));
        assert!(runner_m1.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), initial_yaml);

        // 2. Machine-scoped unexpose fails closed before any side effects
        let runner_m2 = MockRunner::new(vec![]);
        let err_m2 = tm
            .unexpose_with("machine-exposed", None, &local_cfg, &sys_cfg, &runner_m2)
            .unwrap_err();
        assert!(err_m2.contains("unsupported registry scope"));
        assert!(err_m2.contains("no changes were applied"));
        assert!(runner_m2.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), initial_yaml);
        assert_eq!(
            registry
                .find_by_name("machine-exposed")
                .unwrap()
                .tunnel
                .as_deref(),
            Some("m.example.com")
        );

        // 3. Fixed service scope persists and clears tunnel metadata via write_fixed_services_unlocked
        let runner_f1 =
            MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        tm.expose_with(
            "fixed-svc",
            "fixed.example.com",
            false,
            &local_cfg,
            &sys_cfg,
            &runner_f1,
        )
        .unwrap();
        assert_eq!(
            registry
                .try_load_fixed_services()
                .unwrap()
                .services
                .get("fixed-svc")
                .unwrap()
                .tunnel
                .as_deref(),
            Some("fixed.example.com")
        );

        let runner_f2 = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        tm.unexpose_with("fixed-svc", None, &local_cfg, &sys_cfg, &runner_f2)
            .unwrap();
        assert!(registry
            .try_load_fixed_services()
            .unwrap()
            .services
            .get("fixed-svc")
            .unwrap()
            .tunnel
            .is_none());
    }

    #[test]
    fn test_expose_fails_closed_on_corrupt_registry_json() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);
        let before = fs::read_to_string(&local_cfg).unwrap();

        fs::write(registry.registry_dir.join("fixed-services.json"), "{broken").unwrap();

        let runner = MockRunner::new(vec![]);
        let tm = TunnelManager::new(&registry);
        let err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &local_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();

        assert!(err.contains("Corrupt JSON"));
        assert!(runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), before);
    }

    #[test]
    fn test_two_separate_registries_sharing_yaml_serialize_expose_and_unexpose() {
        let tmp = tempfile::tempdir().unwrap();
        let reg_a_dir = tmp.path().join("reg-a");
        let cfg_a_dir = tmp.path().join("cfg-a");
        let reg_b_dir = tmp.path().join("reg-b");
        let cfg_b_dir = tmp.path().join("cfg-b");

        let reg_a = PortRegistry::with_dirs(reg_a_dir.clone(), cfg_a_dir.clone());
        let mut apps_a = CanonicalAppsFile::default();
        apps_a.apps.insert(
            "app-a".to_string(),
            CanonicalAppItem {
                port: 4301,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps_a.apps.insert(
            "app-c".to_string(),
            CanonicalAppItem {
                port: 4303,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        reg_a.save_canonical_apps(&apps_a).unwrap();

        let reg_b = PortRegistry::with_dirs(reg_b_dir.clone(), cfg_b_dir.clone());
        let mut apps_b = CanonicalAppsFile::default();
        apps_b.apps.insert(
            "app-b".to_string(),
            CanonicalAppItem {
                port: 4302,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        reg_b.save_canonical_apps(&apps_b).unwrap();

        let real_yaml_dir = tmp.path().join("real-yaml-dir");
        fs::create_dir_all(&real_yaml_dir).unwrap();
        let shared_cfg_a = real_yaml_dir.join("shared-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let initial_yaml = "tunnel: test-tunnel-id\ningress:\n  - service: http_status:404\n";
        fs::write(&shared_cfg_a, initial_yaml).unwrap();
        fs::write(&sys_cfg, initial_yaml).unwrap();

        // On Unix, access the same shared YAML via a symlinked parent dir from registry B
        // to prove parent canonicalization synchronizes both registries on one sibling lockfile.
        #[cfg(unix)]
        let shared_cfg_b = {
            let link_dir = tmp.path().join("link-yaml-dir");
            std::os::unix::fs::symlink(&real_yaml_dir, &link_dir).unwrap();
            link_dir.join("shared-config.yml")
        };
        #[cfg(not(unix))]
        let shared_cfg_b = shared_cfg_a.clone();

        // 1. Concurrent expose from 2 separate registries sharing one tunnel YAML
        let barrier1 = Arc::new(Barrier::new(2));
        let in_flight1 = Arc::new(AtomicUsize::new(0));
        let max_in_flight1 = Arc::new(AtomicUsize::new(0));

        let h1 = {
            let barrier = Arc::clone(&barrier1);
            let in_flight = Arc::clone(&in_flight1);
            let max_in_flight = Arc::clone(&max_in_flight1);
            let reg_dir = reg_a_dir.clone();
            let cfg_dir = cfg_a_dir.clone();
            let local_cfg = shared_cfg_a.clone();
            let sys_cfg = sys_cfg.clone();
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                let tm = TunnelManager::new(&reg);
                let runner = SerialTrackingRunner::new(
                    in_flight,
                    max_in_flight,
                    Duration::from_millis(25),
                    vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok],
                    None,
                );
                barrier.wait();
                tm.expose_with(
                    "app-a",
                    "a.example.com",
                    false,
                    &local_cfg,
                    &sys_cfg,
                    &runner,
                )
            })
        };

        let h2 = {
            let barrier = Arc::clone(&barrier1);
            let in_flight = Arc::clone(&in_flight1);
            let max_in_flight = Arc::clone(&max_in_flight1);
            let reg_dir = reg_b_dir.clone();
            let cfg_dir = cfg_b_dir.clone();
            let local_cfg = shared_cfg_b.clone();
            let sys_cfg = sys_cfg.clone();
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                let tm = TunnelManager::new(&reg);
                let runner = SerialTrackingRunner::new(
                    in_flight,
                    max_in_flight,
                    Duration::from_millis(25),
                    vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok],
                    None,
                );
                barrier.wait();
                tm.expose_with(
                    "app-b",
                    "b.example.com",
                    false,
                    &local_cfg,
                    &sys_cfg,
                    &runner,
                )
            })
        };

        assert!(h1.join().unwrap().is_ok());
        assert!(h2.join().unwrap().is_ok());
        assert_eq!(max_in_flight1.load(Ordering::SeqCst), 1);

        let doc1: Value =
            serde_yaml::from_str(&fs::read_to_string(&shared_cfg_a).unwrap()).unwrap();
        let ingress1 = doc1.get("ingress").unwrap().as_sequence().unwrap();
        assert_eq!(ingress1.len(), 3);
        assert!(ingress1.iter().any(|r| {
            rule_hostname(r) == Some("a.example.com")
                && rule_service(r) == Some("http://localhost:4301")
        }));
        assert!(ingress1.iter().any(|r| {
            rule_hostname(r) == Some("b.example.com")
                && rule_service(r) == Some("http://localhost:4302")
        }));
        assert!(is_catch_all_404_rule(ingress1.last().unwrap()));
        assert_eq!(
            reg_a.find_by_name("app-a").unwrap().tunnel.as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            reg_b.find_by_name("app-b").unwrap().tunnel.as_deref(),
            Some("b.example.com")
        );

        // 2. Concurrent expose (registry A) + unexpose (registry B) sharing the same YAML
        let barrier2 = Arc::new(Barrier::new(2));
        let in_flight2 = Arc::new(AtomicUsize::new(0));
        let max_in_flight2 = Arc::new(AtomicUsize::new(0));

        let h3 = {
            let barrier = Arc::clone(&barrier2);
            let in_flight = Arc::clone(&in_flight2);
            let max_in_flight = Arc::clone(&max_in_flight2);
            let reg_dir = reg_a_dir.clone();
            let cfg_dir = cfg_a_dir.clone();
            let local_cfg = shared_cfg_a.clone();
            let sys_cfg = sys_cfg.clone();
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                let tm = TunnelManager::new(&reg);
                let runner = SerialTrackingRunner::new(
                    in_flight,
                    max_in_flight,
                    Duration::from_millis(25),
                    vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok],
                    None,
                );
                barrier.wait();
                tm.expose_with(
                    "app-c",
                    "c.example.com",
                    false,
                    &local_cfg,
                    &sys_cfg,
                    &runner,
                )
            })
        };

        let h4 = {
            let barrier = Arc::clone(&barrier2);
            let in_flight = Arc::clone(&in_flight2);
            let max_in_flight = Arc::clone(&max_in_flight2);
            let reg_dir = reg_b_dir.clone();
            let cfg_dir = cfg_b_dir.clone();
            let local_cfg = shared_cfg_b.clone();
            let sys_cfg = sys_cfg.clone();
            std::thread::spawn(move || {
                let reg = PortRegistry::with_dirs(reg_dir, cfg_dir);
                let tm = TunnelManager::new(&reg);
                let runner = SerialTrackingRunner::new(
                    in_flight,
                    max_in_flight,
                    Duration::from_millis(25),
                    vec![MockStep::Ok, MockStep::Ok, MockStep::Ok],
                    None,
                );
                barrier.wait();
                tm.unexpose_with("app-b", None, &local_cfg, &sys_cfg, &runner)
            })
        };

        assert!(h3.join().unwrap().is_ok());
        assert!(h4.join().unwrap().is_ok());
        assert_eq!(max_in_flight2.load(Ordering::SeqCst), 1);

        let doc2: Value =
            serde_yaml::from_str(&fs::read_to_string(&shared_cfg_a).unwrap()).unwrap();
        let ingress2 = doc2.get("ingress").unwrap().as_sequence().unwrap();
        assert_eq!(ingress2.len(), 3);
        assert!(ingress2.iter().any(|r| {
            rule_hostname(r) == Some("a.example.com")
                && rule_service(r) == Some("http://localhost:4301")
        }));
        assert!(ingress2.iter().any(|r| {
            rule_hostname(r) == Some("c.example.com")
                && rule_service(r) == Some("http://localhost:4303")
        }));
        assert!(!ingress2
            .iter()
            .any(|r| rule_hostname(r) == Some("b.example.com")));
        assert!(is_catch_all_404_rule(ingress2.last().unwrap()));
        assert_eq!(
            reg_a.find_by_name("app-c").unwrap().tunnel.as_deref(),
            Some("c.example.com")
        );
        assert!(reg_b.find_by_name("app-b").unwrap().tunnel.is_none());

        let mut dir_entries: Vec<_> = fs::read_dir(&real_yaml_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        dir_entries.sort();
        assert_eq!(
            dir_entries,
            vec![
                ".shared-config.yml.portctl.lock".to_string(),
                "shared-config.yml".to_string(),
            ]
        );
    }

    #[test]
    fn test_yaml_lock_bounded_wait_times_out_and_unavailable_path_makes_no_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);

        // 1. Bounded wait times out cleanly when another holder owns the sibling YAML lock
        let lock_path = tunnel_yaml_lock_path(&local_cfg).unwrap();
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        let mut holder = fd_lock::RwLock::new(lock_file);
        let _guard = holder.try_write().unwrap();

        let started = Instant::now();
        let err = with_tunnel_yaml_lock_timeout(&local_cfg, Duration::from_millis(60), || Ok(()))
            .unwrap_err();
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(err.contains("Timeout acquiring exclusive tunnel config lock"));
        assert!(err.contains("no changes were applied"));
        drop(_guard);

        // 2. Unavailable path (missing file in nonexistent parent dir) fails closed without creating dir/lockfile
        let missing_dir = tmp.path().join("does-not-exist");
        let missing_cfg = missing_dir.join("config.yml");
        let runner = MockRunner::new(vec![]);
        let tm = TunnelManager::new(&registry);
        let missing_err = tm
            .expose_with(
                "demo-app",
                "demo.example.com",
                false,
                &missing_cfg,
                &sys_cfg,
                &runner,
            )
            .unwrap_err();
        assert!(missing_err.contains("Cloudflare Tunnel config file not found"));
        assert!(missing_err.contains("no changes were applied"));
        assert!(runner.calls().is_empty());
        assert!(!missing_dir.exists());
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn test_expose_and_unexpose_reject_yaml_symlink_and_preserve_link() {
        struct SwapToSymlinkOnValidateRunner {
            path_to_swap: PathBuf,
            symlink_target: PathBuf,
            calls: Mutex<Vec<(String, Vec<String>)>>,
        }

        impl CommandRunner for SwapToSymlinkOnValidateRunner {
            fn run(&self, program: &str, args: &[OsString]) -> Result<Output, std::io::Error> {
                let call_idx = {
                    let mut calls = self.calls.lock().unwrap();
                    calls.push((
                        program.to_string(),
                        args.iter()
                            .map(|a| a.to_string_lossy().to_string())
                            .collect(),
                    ));
                    calls.len()
                };
                if call_idx == 1 {
                    fs::remove_file(&self.path_to_swap).unwrap();
                    std::os::unix::fs::symlink(&self.symlink_target, &self.path_to_swap).unwrap();
                }
                Ok(Output {
                    status: exit_status_from_code(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let mut apps = CanonicalAppsFile::default();
        apps.apps.insert(
            "app-unexposed".to_string(),
            CanonicalAppItem {
                port: 4401,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        apps.apps.insert(
            "app-exposed".to_string(),
            CanonicalAppItem {
                port: 4402,
                tunnel: Some("exposed.example.com".to_string()),
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&apps).unwrap();

        let real_cfg = tmp.path().join("real-config.yml");
        let symlink_cfg = tmp.path().join("symlink-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let initial_yaml = "tunnel: test-tunnel-id\ningress:\n  - hostname: exposed.example.com\n    service: http://localhost:4402\n  - service: http_status:404\n";
        fs::write(&real_cfg, initial_yaml).unwrap();
        fs::write(&sys_cfg, initial_yaml).unwrap();
        std::os::unix::fs::symlink(&real_cfg, &symlink_cfg).unwrap();

        let tm = TunnelManager::new(&registry);

        // 1. Pre-mutation symlink rejection on expose preserves symlink, target, and metadata
        let runner1 = MockRunner::new(vec![]);
        let err1 = tm
            .expose_with(
                "app-unexposed",
                "new.example.com",
                false,
                &symlink_cfg,
                &sys_cfg,
                &runner1,
            )
            .unwrap_err();
        assert!(err1.contains("symlink"));
        assert!(err1.contains("no changes were applied"));
        assert!(runner1.calls().is_empty());
        assert!(fs::symlink_metadata(&symlink_cfg)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&symlink_cfg).unwrap(), real_cfg);
        assert_eq!(fs::read_to_string(&real_cfg).unwrap(), initial_yaml);
        assert!(registry
            .find_by_name("app-unexposed")
            .unwrap()
            .tunnel
            .is_none());

        // 2. Pre-mutation symlink rejection on unexpose preserves symlink, target, and metadata
        let runner2 = MockRunner::new(vec![]);
        let err2 = tm
            .unexpose_with("app-exposed", None, &symlink_cfg, &sys_cfg, &runner2)
            .unwrap_err();
        assert!(err2.contains("symlink"));
        assert!(err2.contains("no changes were applied"));
        assert!(runner2.calls().is_empty());
        assert!(fs::symlink_metadata(&symlink_cfg)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&symlink_cfg).unwrap(), real_cfg);
        assert_eq!(fs::read_to_string(&real_cfg).unwrap(), initial_yaml);
        assert_eq!(
            registry
                .find_by_name("app-exposed")
                .unwrap()
                .tunnel
                .as_deref(),
            Some("exposed.example.com")
        );

        // 3. Dangling symlink is rejected as a symlink and preserved
        let dangling_cfg = tmp.path().join("dangling-config.yml");
        let missing_target = tmp.path().join("missing-target.yml");
        std::os::unix::fs::symlink(&missing_target, &dangling_cfg).unwrap();
        let runner3 = MockRunner::new(vec![]);
        let err3 = tm
            .expose_with(
                "app-unexposed",
                "new.example.com",
                false,
                &dangling_cfg,
                &sys_cfg,
                &runner3,
            )
            .unwrap_err();
        assert!(err3.contains("symlink"));
        assert!(err3.contains("no changes were applied"));
        assert!(runner3.calls().is_empty());
        assert!(fs::symlink_metadata(&dangling_cfg)
            .unwrap()
            .file_type()
            .is_symlink());

        // 4. Symlink swapped in before replacement on expose: rejected, link preserved, metadata rolled back
        let swap_expose_cfg = tmp.path().join("swap-expose-config.yml");
        let victim_cfg = tmp.path().join("victim-config.yml");
        let victim_yaml = "tunnel: victim-id\ningress:\n  - service: http_status:404\n";
        fs::write(&swap_expose_cfg, initial_yaml).unwrap();
        fs::write(&victim_cfg, victim_yaml).unwrap();

        let swap_expose_runner = SwapToSymlinkOnValidateRunner {
            path_to_swap: swap_expose_cfg.clone(),
            symlink_target: victim_cfg.clone(),
            calls: Mutex::new(Vec::new()),
        };
        let err4 = tm
            .expose_with(
                "app-unexposed",
                "new.example.com",
                false,
                &swap_expose_cfg,
                &sys_cfg,
                &swap_expose_runner,
            )
            .unwrap_err();
        assert!(err4.contains("symlink"));
        assert!(err4.contains("no changes were applied"));
        assert_eq!(swap_expose_runner.calls.lock().unwrap().len(), 1);
        assert!(fs::symlink_metadata(&swap_expose_cfg)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&swap_expose_cfg).unwrap(), victim_cfg);
        assert_eq!(fs::read_to_string(&victim_cfg).unwrap(), victim_yaml);
        assert!(registry
            .find_by_name("app-unexposed")
            .unwrap()
            .tunnel
            .is_none());

        // 5. Symlink swapped in before replacement on unexpose: rejected, link preserved, metadata preserved
        let swap_unexpose_cfg = tmp.path().join("swap-unexpose-config.yml");
        fs::write(&swap_unexpose_cfg, initial_yaml).unwrap();

        let swap_unexpose_runner = SwapToSymlinkOnValidateRunner {
            path_to_swap: swap_unexpose_cfg.clone(),
            symlink_target: victim_cfg.clone(),
            calls: Mutex::new(Vec::new()),
        };
        let err5 = tm
            .unexpose_with(
                "app-exposed",
                None,
                &swap_unexpose_cfg,
                &sys_cfg,
                &swap_unexpose_runner,
            )
            .unwrap_err();
        assert!(err5.contains("symlink"));
        assert!(err5.contains("no changes were applied"));
        assert_eq!(swap_unexpose_runner.calls.lock().unwrap().len(), 1);
        assert!(fs::symlink_metadata(&swap_unexpose_cfg)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&swap_unexpose_cfg).unwrap(), victim_cfg);
        assert_eq!(fs::read_to_string(&victim_cfg).unwrap(), victim_yaml);
        assert_eq!(
            registry
                .find_by_name("app-exposed")
                .unwrap()
                .tunnel
                .as_deref(),
            Some("exposed.example.com")
        );
    }

    #[test]
    fn test_expose_expected_guard_rejects_reassignment_between_allocate_and_expose() {
        use crate::allocator::PortAllocator;

        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let allocator = PortAllocator::new(&registry);
        let tm = TunnelManager::new(&registry);

        let local_cfg = tmp.path().join("local-config.yml");
        let sys_cfg = tmp.path().join("system-config.yml");
        let initial_yaml = "tunnel: test-tunnel-id\ningress:\n  - service: http_status:404\n";
        fs::write(&local_cfg, initial_yaml).unwrap();
        fs::write(&sys_cfg, initial_yaml).unwrap();

        let alloc = allocator
            .allocate(
                "race-app",
                Some(4510),
                Some("global"),
                None,
                Some("original desc"),
                Some("https://example.com/race-app.git"),
            )
            .unwrap();
        let expected = ExpectedAllocation::from_entry(&alloc.entry);

        // 1. Reassigned to a different port between allocate and expose -> fail before mutations
        registry.delete_app("race-app").unwrap();
        allocator
            .allocate(
                "race-app",
                Some(4511),
                Some("global"),
                None,
                Some("original desc"),
                Some("https://example.com/race-app.git"),
            )
            .unwrap();
        let port_runner = MockRunner::new(vec![]);
        let port_err = tm
            .expose_with_options(
                ExposeOptions {
                    app_name: "race-app",
                    domain: "race.example.com",
                    force: false,
                    expected: Some(expected),
                },
                &local_cfg,
                &sys_cfg,
                &port_runner,
            )
            .unwrap_err();
        assert!(port_err.contains("changed before expose"));
        assert!(port_err.contains("port (expected 4510, found 4511)"));
        assert!(port_err.contains("no changes were applied"));
        assert!(port_runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), initial_yaml);
        assert_eq!(fs::read_to_string(&sys_cfg).unwrap(), initial_yaml);
        assert!(registry.find_by_name("race-app").unwrap().tunnel.is_none());

        // 2. Reassigned to a different scope -> fail before mutations
        registry.delete_app("race-app").unwrap();
        allocator
            .allocate(
                "race-app",
                Some(4510),
                Some("local"),
                None,
                Some("original desc"),
                Some("https://example.com/race-app.git"),
            )
            .unwrap();
        let scope_runner = MockRunner::new(vec![]);
        let scope_err = tm
            .expose_with_options(
                ExposeOptions {
                    app_name: "race-app",
                    domain: "race.example.com",
                    force: false,
                    expected: Some(expected),
                },
                &local_cfg,
                &sys_cfg,
                &scope_runner,
            )
            .unwrap_err();
        assert!(scope_err.contains("scope"));
        assert!(scope_err.contains("no changes were applied"));
        assert!(scope_runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), initial_yaml);
        assert!(registry.find_by_name("race-app").unwrap().tunnel.is_none());

        // Clear fixed local service created in step 2 (delete_app does not remove fixed services)
        registry
            .save_fixed_services(&FixedServicesFile::default())
            .unwrap();

        // 3. Reassigned with a different description -> fail before mutations
        registry.delete_app("race-app").unwrap();
        allocator
            .allocate(
                "race-app",
                Some(4510),
                Some("global"),
                None,
                Some("mutated desc"),
                Some("https://example.com/race-app.git"),
            )
            .unwrap();
        let desc_runner = MockRunner::new(vec![]);
        let desc_err = tm
            .expose_with_options(
                ExposeOptions {
                    app_name: "race-app",
                    domain: "race.example.com",
                    force: false,
                    expected: Some(expected),
                },
                &local_cfg,
                &sys_cfg,
                &desc_runner,
            )
            .unwrap_err();
        assert!(desc_err.contains("description"));
        assert!(desc_err.contains("no changes were applied"));
        assert!(desc_runner.calls().is_empty());
        assert_eq!(fs::read_to_string(&local_cfg).unwrap(), initial_yaml);
        assert!(registry.find_by_name("race-app").unwrap().tunnel.is_none());

        // 4. Mismatched expected name -> fail before mutations
        let name_runner = MockRunner::new(vec![]);
        let name_err = tm
            .expose_with_options(
                ExposeOptions {
                    app_name: "race-app",
                    domain: "race.example.com",
                    force: false,
                    expected: Some(ExpectedAllocation {
                        name: "other-app",
                        ..expected
                    }),
                },
                &local_cfg,
                &sys_cfg,
                &name_runner,
            )
            .unwrap_err();
        assert!(name_err.contains("name (expected 'other-app', found 'race-app')"));
        assert!(name_err.contains("no changes were applied"));
        assert!(name_runner.calls().is_empty());

        // 5. Deleted between allocate and expose -> fail before mutations
        registry.delete_app("race-app").unwrap();
        let deleted_runner = MockRunner::new(vec![]);
        let deleted_err = tm
            .expose_with_options(
                ExposeOptions {
                    app_name: "race-app",
                    domain: "race.example.com",
                    force: false,
                    expected: Some(expected),
                },
                &local_cfg,
                &sys_cfg,
                &deleted_runner,
            )
            .unwrap_err();
        assert!(deleted_err.contains("changed before expose"));
        assert!(deleted_err.contains("is not registered"));
        assert!(deleted_err.contains("no changes were applied"));
        assert!(deleted_runner.calls().is_empty());

        // 6. Matching allocation succeeds and exposes the verified port
        allocator
            .allocate(
                "race-app",
                Some(4510),
                Some("global"),
                None,
                Some("original desc"),
                Some("https://example.com/race-app.git"),
            )
            .unwrap();
        let ok_runner =
            MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let res = tm
            .expose_with_options(
                ExposeOptions {
                    app_name: "race-app",
                    domain: "race.example.com",
                    force: false,
                    expected: Some(expected),
                },
                &local_cfg,
                &sys_cfg,
                &ok_runner,
            )
            .unwrap();
        assert_eq!(res.url, "https://race.example.com");
        assert_eq!(res.port, 4510);
        assert_eq!(
            registry.find_by_name("race-app").unwrap().tunnel.as_deref(),
            Some("race.example.com")
        );
        let yaml_after = fs::read_to_string(&local_cfg).unwrap();
        assert!(yaml_after.contains("race.example.com"));
        assert!(yaml_after.contains("http://localhost:4510"));
    }
}
