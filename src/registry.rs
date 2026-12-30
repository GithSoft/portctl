use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::constants::{get_portctl_config_dir, get_registry_dir};
use crate::worktree::WorktreeMetadata;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixedServiceItem {
    pub port: u16,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub tunnel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FixedServicesFile {
    #[serde(default)]
    pub services: HashMap<String, FixedServiceItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalAppItem {
    pub port: u16,
    #[serde(default)]
    pub tunnel: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<WorktreeMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CanonicalAppsFile {
    #[serde(default)]
    pub apps: HashMap<String, CanonicalAppItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineAllocationItem {
    pub port: u16,
    #[serde(default)]
    pub tunnel: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MachineAllocationFile {
    pub node_id: String,
    #[serde(default)]
    pub allocated: HashMap<String, MachineAllocationItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergedPortItem {
    pub name: String,
    pub port: u16,
    pub scope: String,
    #[serde(rename = "type")]
    pub entry_type: String,
    pub tunnel: Option<String>,
    pub repo: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<WorktreeMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyPortItem {
    pub name: String,
    pub port: u16,
    pub github: String,
    pub tunnel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyPortsFile {
    pub version: String,
    #[serde(default)]
    pub last_updated: Option<String>,
    pub ports: Vec<LegacyPortItem>,
}

pub fn atomic_write_json<T: Serialize>(path: &Path, data: &T) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory {:?}: {}", parent, e))?;
    }

    let mut temp_file = tempfile::Builder::new()
        .prefix(".portctl-tmp-")
        .tempfile_in(parent)
        .map_err(|e| format!("Failed to create temporary file in {:?}: {}", parent, e))?;

    // Set 0600 permissions
    #[cfg(unix)]
    {
        let permissions = fs::Permissions::from_mode(0o600);
        let _ = fs::set_permissions(temp_file.path(), permissions);
    }

    let json_bytes =
        serde_json::to_vec_pretty(data).map_err(|e| format!("Failed to serialize JSON: {}", e))?;

    temp_file
        .write_all(&json_bytes)
        .map_err(|e| format!("Failed to write to temporary file: {}", e))?;
    temp_file
        .flush()
        .map_err(|e| format!("Failed to flush temporary file: {}", e))?;

    temp_file
        .persist(path)
        .map_err(|e| format!("Failed to persist file to {:?}: {}", path, e))?;

    Ok(())
}

fn read_existing_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Failed to inspect registry file {:?}: {}", path, e)),
    }

    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read registry file {:?}: {}", path, e))?;

    let parsed = serde_json::from_str::<T>(&content)
        .map_err(|e| format!("Corrupt JSON in registry file {:?}: {}", path, e))?;

    Ok(Some(parsed))
}

fn build_canonical_from_legacy(
    legacy: &LegacyPortsFile,
) -> Result<Option<CanonicalAppsFile>, String> {
    if legacy.ports.is_empty() {
        return Ok(None);
    }

    let mut canonical = CanonicalAppsFile::default();
    let mut seen_ports = HashSet::new();

    for p in &legacy.ports {
        let trimmed = p.name.trim();
        if trimmed.is_empty() || trimmed != p.name {
            return Err(format!("Invalid legacy app name: {:?}", p.name));
        }
        if p.port == 0 {
            return Err(format!("Invalid legacy port 0 for '{}'", p.name));
        }
        if canonical.apps.contains_key(&p.name) {
            return Err(format!("Duplicate legacy app name '{}'", p.name));
        }
        if !seen_ports.insert(p.port) {
            return Err(format!("Duplicate legacy port {}", p.port));
        }

        canonical.apps.insert(
            p.name.clone(),
            CanonicalAppItem {
                port: p.port,
                tunnel: p.tunnel.clone(),
                repo: if p.github.trim().is_empty() {
                    None
                } else {
                    Some(p.github.clone())
                },
                description: None,
                worktree: None,
            },
        );
    }

    Ok(Some(canonical))
}

fn active_tunnel(tunnel: &Option<String>) -> Option<&str> {
    tunnel
        .as_deref()
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
}

pub struct PortRegistry {
    pub registry_dir: PathBuf,
    pub config_dir: PathBuf,
    bootstrap_error: Option<String>,
}

impl Default for PortRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PortRegistry {
    pub fn new() -> Self {
        let config_dir = get_portctl_config_dir();
        let registry_dir = get_registry_dir();

        let mut registry = PortRegistry {
            registry_dir,
            config_dir,
            bootstrap_error: None,
        };
        registry.ensure_dirs();
        if let Err(e) = registry.migrate_legacy_home_ports_if_safe() {
            registry.bootstrap_error = Some(e);
        } else if let Err(e) = registry.bootstrap_if_empty() {
            registry.bootstrap_error = Some(e);
        }
        registry
    }

    pub fn with_dirs(registry_dir: PathBuf, config_dir: PathBuf) -> Self {
        let mut registry = PortRegistry {
            registry_dir,
            config_dir,
            bootstrap_error: None,
        };
        registry.ensure_dirs();
        if let Err(e) = registry.bootstrap_if_empty() {
            registry.bootstrap_error = Some(e);
        }
        registry
    }

    pub fn bootstrap_error(&self) -> Option<&str> {
        self.bootstrap_error.as_deref()
    }

    fn check_bootstrap_error(&self) -> Result<(), String> {
        if let Some(err) = &self.bootstrap_error {
            return Err(err.clone());
        }
        Ok(())
    }

    /// Validates a legacy `ports.json` file when it is the sole registry state.
    /// Directories at that path are ignored here so non-writing reads still work while
    /// writes/syncs fail when persisting `ports.json`.
    fn inspect_legacy_ports_file(legacy_file: &Path) -> Result<Option<CanonicalAppsFile>, String> {
        match fs::symlink_metadata(legacy_file) {
            Ok(meta) if meta.is_dir() => return Ok(None),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "Failed to inspect legacy ports file {:?}: {}",
                    legacy_file, e
                ));
            }
        }

        match read_existing_json::<LegacyPortsFile>(legacy_file)? {
            Some(legacy) => build_canonical_from_legacy(&legacy)
                .map_err(|e| format!("Invalid legacy ports file {:?}: {}", legacy_file, e)),
            None => Ok(None),
        }
    }

    fn ensure_bootstrap_valid_unlocked(&self) -> Result<(), String> {
        self.check_bootstrap_error()?;
        if self.is_registry_empty_unlocked()? {
            let legacy_file = self.config_dir.join("ports.json");
            let _ = Self::inspect_legacy_ports_file(&legacy_file)?;
        }
        Ok(())
    }

    pub fn ensure_dirs(&self) {
        if !self.registry_dir.exists() {
            let _ = fs::create_dir_all(&self.registry_dir);
        }
        let machines_dir = self.registry_dir.join("machines");
        if !machines_dir.exists() {
            let _ = fs::create_dir_all(&machines_dir);
        }
    }

    /// Dedicated advisory lockfile in `registry_dir` for cross-process mutations,
    /// ensuring separate config roots sharing a registry synchronize on the same lock.
    /// Never unlinked or renamed to preserve POSIX inode stability.
    pub fn get_lock_path(&self) -> PathBuf {
        self.registry_dir.join(".lock")
    }

    /// Execute a closure under exclusive advisory write lock with a bounded deadline.
    pub fn with_write_lock<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce() -> Result<R, String>,
    {
        self.check_bootstrap_error()?;
        self.with_write_lock_timeout(Duration::from_millis(10_000), || {
            self.ensure_bootstrap_valid_unlocked()?;
            f()
        })
    }

    fn with_write_lock_timeout<F, R>(&self, timeout: Duration, f: F) -> Result<R, String>
    where
        F: FnOnce() -> Result<R, String>,
    {
        let lock_path = self.get_lock_path();
        let parent = lock_path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create lock directory {:?}: {}", parent, e))?;
        }

        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("Failed to open lockfile {:?}: {}", lock_path, e))?;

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
                            "Timeout acquiring exclusive registry write lock after {}ms on {:?}",
                            timeout.as_millis(),
                            lock_path
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(poll_ms));
                    poll_ms = (poll_ms * 2).min(25);
                }
                Err(e) => return Err(format!("Error acquiring lock on {:?}: {}", lock_path, e)),
            }
        };

        f()
    }

    /// Returns Ok(true) only when no registry files exist anywhere in `registry_dir`.
    /// Any existing file (even corrupt/unreadable) or unreadable directory returns Ok(false) or Err.
    fn is_registry_empty_unlocked(&self) -> Result<bool, String> {
        for filename in ["canonical-apps.json", "fixed-services.json"] {
            let path = self.registry_dir.join(filename);
            match fs::symlink_metadata(&path) {
                Ok(_) => return Ok(false),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Failed to inspect registry file {:?}: {}", path, e)),
            }
        }

        let machines_dir = self.registry_dir.join("machines");
        match fs::symlink_metadata(&machines_dir) {
            Ok(_) => {
                let entries = fs::read_dir(&machines_dir).map_err(|e| {
                    format!(
                        "Failed to read machines directory {:?}: {}",
                        machines_dir, e
                    )
                })?;
                for entry_res in entries {
                    let entry = entry_res.map_err(|e| {
                        format!(
                            "Failed to read entry in machines directory {:?}: {}",
                            machines_dir, e
                        )
                    })?;
                    if entry.path().extension().and_then(|s| s.to_str()) == Some("json") {
                        return Ok(false);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Failed to inspect machines directory {:?}: {}",
                    machines_dir, e
                ))
            }
        }

        Ok(true)
    }

    fn migrate_legacy_home_ports_if_safe(&self) -> Result<(), String> {
        // Never import from the user's real ~/port-manager/ports.json when custom/isolated dirs are configured.
        if env::var_os("PORTCTL_CONFIG_DIR").is_some()
            || env::var_os("PORTCTL_REGISTRY_DIR").is_some()
            || env::var_os("XDG_CONFIG_HOME").is_some()
        {
            return Ok(());
        }

        let home = match dirs::home_dir() {
            Some(h) => h,
            None => return Ok(()),
        };
        let legacy_path = home.join("port-manager/ports.json");
        match fs::symlink_metadata(&legacy_path) {
            Ok(meta) if meta.is_dir() => return Ok(()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "Failed to inspect legacy ports file {:?}: {}",
                    legacy_path, e
                ));
            }
        }

        let config_ports = self.config_dir.join("ports.json");
        match fs::symlink_metadata(&config_ports) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Ok(()),
        }

        for filename in ["canonical-apps.json", "fixed-services.json"] {
            let path = self.registry_dir.join(filename);
            match fs::symlink_metadata(&path) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Failed to inspect registry file {:?}: {}", path, e)),
            }
        }

        self.with_write_lock_timeout(Duration::from_millis(10_000), || {
            match fs::symlink_metadata(&config_ports) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Ok(()),
            }
            if !self.is_registry_empty_unlocked()? {
                return Ok(());
            }

            if let Some(legacy) = read_existing_json::<LegacyPortsFile>(&legacy_path)? {
                if build_canonical_from_legacy(&legacy)
                    .map_err(|e| format!("Invalid legacy ports file {:?}: {}", legacy_path, e))?
                    .is_some()
                {
                    atomic_write_json(&config_ports, &legacy)?;
                }
            }

            Ok(())
        })
    }

    fn bootstrap_if_empty(&self) -> Result<(), String> {
        // Fast path: skip locking when no legacy ports.json exists (or it is a directory)
        // or primary registry files already exist.
        let legacy_file = self.config_dir.join("ports.json");
        match fs::symlink_metadata(&legacy_file) {
            Ok(meta) if meta.is_dir() => return Ok(()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "Failed to inspect legacy ports file {:?}: {}",
                    legacy_file, e
                ));
            }
        }

        for filename in ["canonical-apps.json", "fixed-services.json"] {
            let path = self.registry_dir.join(filename);
            match fs::symlink_metadata(&path) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Failed to inspect registry file {:?}: {}", path, e)),
            }
        }

        self.with_write_lock_timeout(Duration::from_millis(10_000), || {
            // Re-check under the exclusive lock so concurrent startups or non-empty registries cannot be clobbered.
            if !self.is_registry_empty_unlocked()? {
                return Ok(());
            }

            if let Some(canonical) = Self::inspect_legacy_ports_file(&legacy_file)? {
                self.write_canonical_apps_unlocked(&canonical)?;
            }

            Ok(())
        })
    }

    pub fn try_load_fixed_services(&self) -> Result<FixedServicesFile, String> {
        self.ensure_bootstrap_valid_unlocked()?;
        let path = self.registry_dir.join("fixed-services.json");
        Ok(read_existing_json(&path)?.unwrap_or_default())
    }

    pub fn try_load_canonical_apps(&self) -> Result<CanonicalAppsFile, String> {
        self.ensure_bootstrap_valid_unlocked()?;
        let path = self.registry_dir.join("canonical-apps.json");
        Ok(read_existing_json(&path)?.unwrap_or_default())
    }

    pub fn try_load_machine_allocations(
        &self,
        node_id: &str,
    ) -> Result<MachineAllocationFile, String> {
        self.ensure_bootstrap_valid_unlocked()?;
        let path = self
            .registry_dir
            .join("machines")
            .join(format!("{}.json", node_id));
        Ok(
            read_existing_json(&path)?.unwrap_or_else(|| MachineAllocationFile {
                node_id: node_id.to_string(),
                allocated: HashMap::new(),
            }),
        )
    }

    pub fn try_load_all_machines(&self) -> Result<HashMap<String, MachineAllocationFile>, String> {
        self.ensure_bootstrap_valid_unlocked()?;
        let mut result = HashMap::new();
        let machines_dir = self.registry_dir.join("machines");

        match fs::symlink_metadata(&machines_dir) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(result),
            Err(e) => {
                return Err(format!(
                    "Failed to inspect machines registry directory {:?}: {}",
                    machines_dir, e
                ))
            }
        }

        let entries = fs::read_dir(&machines_dir).map_err(|e| {
            format!(
                "Failed to read machines registry directory {:?}: {}",
                machines_dir, e
            )
        })?;

        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                format!(
                    "Failed to read entry in machines registry directory {:?}: {}",
                    machines_dir, e
                )
            })?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("json") {
                if let Some(file_stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let content = fs::read_to_string(&path).map_err(|e| {
                        format!("Failed to read machine registry file {:?}: {}", path, e)
                    })?;
                    let m =
                        serde_json::from_str::<MachineAllocationFile>(&content).map_err(|e| {
                            format!("Corrupt JSON in machine registry file {:?}: {}", path, e)
                        })?;
                    result.insert(file_stem.to_string(), m);
                }
            }
        }

        Ok(result)
    }

    pub fn try_get_all_merged(&self) -> Result<Vec<MergedPortItem>, String> {
        self.ensure_bootstrap_valid_unlocked()?;
        let fixed = self.try_load_fixed_services()?;
        let canonical = self.try_load_canonical_apps()?;
        let machines = self.try_load_all_machines()?;
        Ok(Self::merge_state(&fixed, &canonical, &machines))
    }

    pub fn load_fixed_services(&self) -> FixedServicesFile {
        self.try_load_fixed_services().unwrap_or_default()
    }

    pub fn load_canonical_apps(&self) -> CanonicalAppsFile {
        self.try_load_canonical_apps().unwrap_or_default()
    }

    pub fn load_machine_allocations(&self, node_id: &str) -> MachineAllocationFile {
        self.try_load_machine_allocations(node_id)
            .unwrap_or_else(|_| MachineAllocationFile {
                node_id: node_id.to_string(),
                allocated: HashMap::new(),
            })
    }

    pub fn load_all_machines(&self) -> HashMap<String, MachineAllocationFile> {
        self.try_load_all_machines().unwrap_or_default()
    }

    pub(crate) fn write_fixed_services_unlocked(
        &self,
        data: &FixedServicesFile,
    ) -> Result<(), String> {
        self.check_bootstrap_error()?;
        let path = self.registry_dir.join("fixed-services.json");
        atomic_write_json(&path, data)
    }

    pub(crate) fn write_canonical_apps_unlocked(
        &self,
        data: &CanonicalAppsFile,
    ) -> Result<(), String> {
        self.check_bootstrap_error()?;
        let path = self.registry_dir.join("canonical-apps.json");
        atomic_write_json(&path, data)
    }

    pub(crate) fn write_ports_json_from_merged_unlocked(
        &self,
        merged: &[MergedPortItem],
    ) -> Result<(), String> {
        self.check_bootstrap_error()?;
        let legacy = LegacyPortsFile {
            version: "2.0.0".to_string(),
            last_updated: Some(chrono_iso_now()),
            ports: merged
                .iter()
                .map(|m| LegacyPortItem {
                    name: m.name.clone(),
                    port: m.port,
                    github: m.repo.clone(),
                    tunnel: m.tunnel.clone(),
                })
                .collect(),
        };

        let config_ports_path = self.config_dir.join("ports.json");
        atomic_write_json(&config_ports_path, &legacy)
    }

    pub(crate) fn merge_state(
        fixed: &FixedServicesFile,
        canonical: &CanonicalAppsFile,
        machines: &HashMap<String, MachineAllocationFile>,
    ) -> Vec<MergedPortItem> {
        let mut merged: Vec<MergedPortItem> = Vec::new();
        let mut seen_names: HashSet<&str> = HashSet::new();

        // 1. Canonical apps
        for (name, app) in &canonical.apps {
            seen_names.insert(name.as_str());
            merged.push(MergedPortItem {
                name: name.clone(),
                port: app.port,
                scope: "canonical-global".to_string(),
                entry_type: "custom".to_string(),
                tunnel: app.tunnel.clone(),
                repo: app.repo.clone().unwrap_or_else(|| "Local Only".to_string()),
                description: app.description.clone().unwrap_or_default(),
                worktree: app.worktree.clone(),
            });
        }

        // 2. Fixed services
        for (name, svc) in &fixed.services {
            if seen_names.insert(name.as_str()) {
                merged.push(MergedPortItem {
                    name: name.clone(),
                    port: svc.port,
                    scope: svc
                        .scope
                        .clone()
                        .unwrap_or_else(|| "machine-local".to_string()),
                    entry_type: "fixed_third_party".to_string(),
                    tunnel: svc.tunnel.clone(),
                    repo: "Local Only".to_string(),
                    description: svc.description.clone().unwrap_or_default(),
                    worktree: None,
                });
            }
        }

        // 3. Machine-specific allocations (deterministic order by machine id)
        let mut machine_ids: Vec<&String> = machines.keys().collect();
        machine_ids.sort();
        for m_id in machine_ids {
            if let Some(m_data) = machines.get(m_id) {
                for (name, alloc) in &m_data.allocated {
                    if seen_names.insert(name.as_str()) {
                        merged.push(MergedPortItem {
                            name: name.clone(),
                            port: alloc.port,
                            scope: format!("machine:{}", m_id),
                            entry_type: "machine_allocated".to_string(),
                            tunnel: alloc.tunnel.clone(),
                            repo: alloc
                                .repo
                                .clone()
                                .unwrap_or_else(|| "Local Only".to_string()),
                            description: alloc.description.clone().unwrap_or_default(),
                            worktree: None,
                        });
                    }
                }
            }
        }

        merged.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.name.cmp(&b.name)));
        merged
    }

    pub fn save_fixed_services(&self, data: &FixedServicesFile) -> Result<(), String> {
        self.with_write_lock(|| {
            let _ = self.try_load_fixed_services()?;
            let canonical = self.try_load_canonical_apps()?;
            let machines = self.try_load_all_machines()?;

            self.write_fixed_services_unlocked(data)?;
            let merged = Self::merge_state(data, &canonical, &machines);
            self.write_ports_json_from_merged_unlocked(&merged)
        })
    }

    pub fn save_canonical_apps(&self, data: &CanonicalAppsFile) -> Result<(), String> {
        self.with_write_lock(|| {
            let fixed = self.try_load_fixed_services()?;
            let _ = self.try_load_canonical_apps()?;
            let machines = self.try_load_all_machines()?;

            self.write_canonical_apps_unlocked(data)?;
            let merged = Self::merge_state(&fixed, data, &machines);
            self.write_ports_json_from_merged_unlocked(&merged)
        })
    }

    pub fn update_canonical_apps(
        &self,
        f: impl FnOnce(&mut CanonicalAppsFile) -> Result<(), String>,
    ) -> Result<(), String> {
        self.with_write_lock(|| {
            let fixed = self.try_load_fixed_services()?;
            let mut canonical = self.try_load_canonical_apps()?;
            let machines = self.try_load_all_machines()?;

            f(&mut canonical)?;

            self.write_canonical_apps_unlocked(&canonical)?;
            let merged = Self::merge_state(&fixed, &canonical, &machines);
            self.write_ports_json_from_merged_unlocked(&merged)
        })
    }

    pub fn save_machine_allocation(
        &self,
        node_id: &str,
        app_name: &str,
        item: MachineAllocationItem,
    ) -> Result<(), String> {
        self.with_write_lock(|| {
            let fixed = self.try_load_fixed_services()?;
            let canonical = self.try_load_canonical_apps()?;
            let mut machines = self.try_load_all_machines()?;
            let mut machine_data = self.try_load_machine_allocations(node_id)?;

            let path = self
                .registry_dir
                .join("machines")
                .join(format!("{}.json", node_id));
            machine_data.node_id = node_id.to_string();
            machine_data.allocated.insert(app_name.to_string(), item);
            atomic_write_json(&path, &machine_data)?;

            machines.insert(node_id.to_string(), machine_data);
            let merged = Self::merge_state(&fixed, &canonical, &machines);
            self.write_ports_json_from_merged_unlocked(&merged)
        })
    }

    pub fn get_all_merged(&self) -> Vec<MergedPortItem> {
        let fixed = self.load_fixed_services();
        let canonical = self.load_canonical_apps();
        let machines = self.load_all_machines();
        Self::merge_state(&fixed, &canonical, &machines)
    }

    pub fn find_by_name(&self, name: &str) -> Option<MergedPortItem> {
        let all = self.get_all_merged();
        all.into_iter().find(|m| m.name == name)
    }

    pub fn find_by_port(&self, port: u16) -> Option<MergedPortItem> {
        let all = self.get_all_merged();
        all.into_iter().find(|m| m.port == port)
    }

    pub fn delete_app(&self, app_name: &str) -> Result<Option<MergedPortItem>, String> {
        self.with_write_lock(|| {
            let fixed = self.try_load_fixed_services()?;
            let mut canonical = self.try_load_canonical_apps()?;
            let mut machines = self.try_load_all_machines()?;

            let mut machine_ids: Vec<String> = machines.keys().cloned().collect();
            machine_ids.sort();

            let associated_tunnel = canonical
                .apps
                .get(app_name)
                .and_then(|app| active_tunnel(&app.tunnel))
                .or_else(|| {
                    fixed
                        .services
                        .get(app_name)
                        .and_then(|svc| active_tunnel(&svc.tunnel))
                })
                .or_else(|| {
                    machine_ids.iter().find_map(|m_id| {
                        machines
                            .get(m_id)
                            .and_then(|m| m.allocated.get(app_name))
                            .and_then(|item| active_tunnel(&item.tunnel))
                    })
                });

            if let Some(domain) = associated_tunnel {
                return Err(format!(
                    "Cannot delete '{}': associated with tunnel '{}'. Run 'portctl unexpose {}' first.",
                    app_name, domain, app_name
                ));
            }

            let mut removed_item = None;
            let mut canonical_changed = false;

            // 1. Remove from canonical
            if let Some(app) = canonical.apps.remove(app_name) {
                canonical_changed = true;
                removed_item = Some(MergedPortItem {
                    name: app_name.to_string(),
                    port: app.port,
                    scope: "canonical-global".to_string(),
                    entry_type: "canonical".to_string(),
                    tunnel: app.tunnel,
                    repo: app.repo.unwrap_or_default(),
                    description: app.description.unwrap_or_default(),
                    worktree: app.worktree,
                });
            }

            // 2. Remove from machine allocations
            let mut modified_machines: Vec<String> = Vec::new();
            for m_id in machine_ids {
                if let Some(m) = machines.get_mut(&m_id) {
                    if let Some(item) = m.allocated.remove(app_name) {
                        modified_machines.push(m_id);
                        if removed_item.is_none() {
                            removed_item = Some(MergedPortItem {
                                name: app_name.to_string(),
                                port: item.port,
                                scope: "machine-local".to_string(),
                                entry_type: "machine".to_string(),
                                tunnel: item.tunnel,
                                repo: item.repo.unwrap_or_default(),
                                description: item.description.unwrap_or_default(),
                                worktree: None,
                            });
                        }
                    }
                }
            }

            if canonical_changed {
                self.write_canonical_apps_unlocked(&canonical)?;
            }

            for m_id in modified_machines {
                if let Some(m) = machines.get(&m_id) {
                    let path = self
                        .registry_dir
                        .join("machines")
                        .join(format!("{}.json", m_id));
                    atomic_write_json(&path, m)?;
                }
            }

            if removed_item.is_some() {
                let merged = Self::merge_state(&fixed, &canonical, &machines);
                self.write_ports_json_from_merged_unlocked(&merged)?;
            }

            Ok(removed_item)
        })
    }

    pub fn rename_app(&self, old_name: &str, new_name: &str) -> Result<MergedPortItem, String> {
        let clean_new = new_name.trim();
        if clean_new.is_empty() {
            return Err("New application name cannot be empty".to_string());
        }
        if old_name == clean_new {
            return Err("Old name and new name are identical".to_string());
        }

        self.with_write_lock(|| {
            let fixed = self.try_load_fixed_services()?;
            let mut canonical = self.try_load_canonical_apps()?;
            let mut machines = self.try_load_all_machines()?;

            let current_merged = Self::merge_state(&fixed, &canonical, &machines);
            if let Some(existing) = current_merged.iter().find(|m| m.name == clean_new) {
                return Err(format!(
                    "Cannot rename: '{}' already exists in registry with port {}",
                    clean_new, existing.port
                ));
            }

            // 1. Try canonical apps
            if let Some(mut app) = canonical.apps.remove(old_name) {
                if let Some(ref mut wt) = app.worktree {
                    if wt.is_linked {
                        let old_matches = crate::worktree::split_worktree_key(old_name)
                            .is_some_and(|(old_base, old_id)| {
                                old_id == wt.id && old_base == wt.base_name
                            });
                        match (old_matches, crate::worktree::split_worktree_key(clean_new)) {
                            (true, Some((new_base, new_id))) if new_id == wt.id => {
                                wt.base_name = new_base.to_string();
                            }
                            _ => {
                                app.worktree = None;
                            }
                        }
                    }
                }
                canonical.apps.insert(clean_new.to_string(), app.clone());
                self.write_canonical_apps_unlocked(&canonical)?;
                let merged = Self::merge_state(&fixed, &canonical, &machines);
                self.write_ports_json_from_merged_unlocked(&merged)?;
                return Ok(MergedPortItem {
                    name: clean_new.to_string(),
                    port: app.port,
                    scope: "canonical-global".to_string(),
                    entry_type: "canonical".to_string(),
                    tunnel: app.tunnel,
                    repo: app.repo.unwrap_or_default(),
                    description: app.description.unwrap_or_default(),
                    worktree: app.worktree,
                });
            }

            // 2. Try machine allocations
            let mut machine_ids: Vec<String> = machines.keys().cloned().collect();
            machine_ids.sort();
            for m_id in machine_ids {
                if let Some(m) = machines.get_mut(&m_id) {
                    if let Some(item) = m.allocated.remove(old_name) {
                        m.allocated.insert(clean_new.to_string(), item.clone());
                        let path = self
                            .registry_dir
                            .join("machines")
                            .join(format!("{}.json", m_id));
                        atomic_write_json(&path, m)?;
                        let merged = Self::merge_state(&fixed, &canonical, &machines);
                        self.write_ports_json_from_merged_unlocked(&merged)?;
                        return Ok(MergedPortItem {
                            name: clean_new.to_string(),
                            port: item.port,
                            scope: "machine-local".to_string(),
                            entry_type: "machine".to_string(),
                            tunnel: item.tunnel,
                            repo: item.repo.unwrap_or_default(),
                            description: item.description.unwrap_or_default(),
                            worktree: None,
                        });
                    }
                }
            }

            Err(format!("Application '{}' not found in registry", old_name))
        })
    }

    pub fn sync_ports_json(&self) -> Result<(), String> {
        self.with_write_lock(|| {
            let merged = self.try_get_all_merged()?;
            self.write_ports_json_from_merged_unlocked(&merged)
        })
    }
}

fn chrono_iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (Gregorian calendar from 1970-01-01)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, minute, second
    )
}
