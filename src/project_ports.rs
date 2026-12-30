//! Grouped project port allocation and read-only lookup for multi-service projects (#29).

use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::allocator::AllocationOptions;
use crate::constants::{get_sensitive_ports, DEFAULT_PORT_RANGE};
use crate::detector::{get_git_remote_url, get_machine_node_id};
use crate::probe::{check_port_liveness, PortLiveness};
use crate::registry::{CanonicalAppItem, PortRegistry};
use crate::worktree::{build_allocation_options, resolve_name, WorktreeConfig};

/// Assignment for a single service in a grouped project allocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServicePortAssignment {
    pub service_id: String,
    pub registry_key: String,
    pub port: u16,
    pub is_new: bool,
}

/// Result of a grouped project port allocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectPortAllocation {
    pub project_id: String,
    pub services: BTreeMap<String, ServicePortAssignment>,
}

impl ProjectPortAllocation {
    /// Return a deterministic `service_id -> port` map for all allocated services.
    pub fn ports(&self) -> BTreeMap<String, u16> {
        self.services
            .iter()
            .map(|(service_id, item)| (service_id.clone(), item.port))
            .collect()
    }
}

struct PlannedServiceSpec {
    service_id: String,
    effective_key: String,
    preferred_port: Option<u16>,
    options: AllocationOptions,
}

enum FileSnapshot {
    Missing,
    Bytes(Vec<u8>),
    UnmodifiedOther,
}

/// Format the canonical base registry key (`<project_id>:<service_id>`) prior to
/// linked-worktree scoping.
pub fn canonical_service_key(project_id: &str, service_id: &str) -> Result<String, String> {
    validate_identifier("Project ID", project_id)?;
    validate_identifier("Service ID", service_id)?;
    Ok(format!("{}:{}", project_id, service_id))
}

/// Read-only lookup returning existing `service_id -> port` mappings without allocating
/// or mutating any registry state.
///
/// Services that do not yet exist in the registry are omitted from the returned map.
pub fn lookup_project_ports<I, S>(
    registry: &PortRegistry,
    project_root: &Path,
    project_id: &str,
    service_ids: I,
    shared: bool,
) -> Result<BTreeMap<String, u16>, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    validate_identifier("Project ID", project_id)?;

    let mut targets: Vec<(String, String)> = Vec::new();
    let mut seen_services: HashSet<String> = HashSet::new();
    for raw_service_id in service_ids {
        let service_id = raw_service_id.as_ref();
        let base_key = canonical_service_key(project_id, service_id)?;
        if seen_services.insert(service_id.to_string()) {
            let resolved = resolve_name(project_root, Some(&base_key), shared);
            targets.push((service_id.to_string(), resolved.effective_name));
        }
    }

    let merged = registry.try_get_all_merged()?;
    let port_by_key: HashMap<&str, u16> = merged
        .iter()
        .map(|item| (item.name.as_str(), item.port))
        .collect();

    let mut result = BTreeMap::new();
    for (service_id, effective_key) in targets {
        if let Some(&port) = port_by_key.get(effective_key.as_str()) {
            result.insert(service_id, port);
        }
    }

    Ok(result)
}

/// Atomically allocate or reuse ports for a selected group of project services.
pub fn allocate_project_ports(
    registry: &PortRegistry,
    project_root: &Path,
    project_id: &str,
    services: &BTreeMap<String, Option<u16>>,
    worktree_config: &WorktreeConfig,
) -> Result<ProjectPortAllocation, String> {
    allocate_project_ports_with_callback(
        registry,
        project_root,
        project_id,
        services,
        worktree_config,
        |allocation| Ok(allocation.clone()),
    )
}

/// Atomically allocate or reuse ports for a selected group of project services and invoke
/// `on_allocated` inside the exclusive registry write lock after persistence and before unlock.
///
/// - Existing registry mappings are preserved untouched.
/// - Planning happens deterministically in memory before any write; allocation failures
///   never mutate files and never invoke `on_allocated`.
/// - All newly planned canonical entries and legacy `ports.json` are persisted once before
///   invoking `on_allocated`.
/// - If persisting `ports.json` fails or `on_allocated` returns `Err`, any newly written
///   registry state is rolled back before releasing the lock.
pub fn allocate_project_ports_with_callback<T, F>(
    registry: &PortRegistry,
    project_root: &Path,
    project_id: &str,
    services: &BTreeMap<String, Option<u16>>,
    worktree_config: &WorktreeConfig,
    on_allocated: F,
) -> Result<T, String>
where
    F: FnOnce(&ProjectPortAllocation) -> Result<T, String>,
{
    validate_identifier("Project ID", project_id)?;
    validate_worktree_config(worktree_config)?;

    // Resolve worktree keys, ranges, and metadata outside the exclusive registry write lock.
    let mut specs = Vec::with_capacity(services.len());
    let mut seen_effective_keys: HashMap<String, String> = HashMap::new();
    for (service_id, preferred_port) in services {
        let base_key = canonical_service_key(project_id, service_id)?;
        if *preferred_port == Some(0) {
            return Err(format!(
                "Port 0 is not a valid preferred port for service '{}'",
                service_id
            ));
        }

        let resolved = resolve_name(project_root, Some(&base_key), worktree_config.shared);
        let options = build_allocation_options(&resolved, worktree_config)?;
        validate_allocation_options(&options)?;

        if let Some(prev_service) =
            seen_effective_keys.insert(resolved.effective_name.clone(), service_id.clone())
        {
            return Err(format!(
                "Duplicate resolved registry key '{}' for services '{}' and '{}'",
                resolved.effective_name, prev_service, service_id
            ));
        }

        specs.push(PlannedServiceSpec {
            service_id: service_id.clone(),
            effective_key: resolved.effective_name,
            preferred_port: *preferred_port,
            options,
        });
    }

    let repo = get_git_remote_url(project_root);
    let description = format!("Allocated on {}", get_machine_node_id());

    registry.with_write_lock(|| {
        // 1. Strictly load all registry files under the exclusive lock.
        let fixed = registry.try_load_fixed_services()?;
        let original_canonical = registry.try_load_canonical_apps()?;
        let machines = registry.try_load_all_machines()?;
        let original_merged = PortRegistry::merge_state(&fixed, &original_canonical, &machines);

        let existing_by_name: HashMap<&str, u16> = original_merged
            .iter()
            .map(|item| (item.name.as_str(), item.port))
            .collect();
        let mut reserved_ports: HashSet<u16> =
            original_merged.iter().map(|item| item.port).collect();
        let sensitive = get_sensitive_ports();

        // 2. Deterministically plan the entire group in memory.
        let mut assigned: BTreeMap<String, ServicePortAssignment> = BTreeMap::new();
        let mut existing_group_ports: HashMap<u16, String> = HashMap::new();

        // Pass 0: keep existing mappings untouched and verify no duplicate ports inside the group.
        for spec in &specs {
            if let Some(&port) = existing_by_name.get(spec.effective_key.as_str()) {
                if let Some(other_service) =
                    existing_group_ports.insert(port, spec.service_id.clone())
                {
                    return Err(format!(
                        "Port conflict among existing project services: '{}' and '{}' are both assigned to port {}",
                        other_service, spec.service_id, port
                    ));
                }
                assigned.insert(
                    spec.service_id.clone(),
                    ServicePortAssignment {
                        service_id: spec.service_id.clone(),
                        registry_key: spec.effective_key.clone(),
                        port,
                        is_new: false,
                    },
                );
            }
        }

        // Pass 1: honor preferred ports for new services when free and allowed.
        // Linked worktrees without an explicit range override skip preferred_port so
        // they deterministically use their isolated worktree namespace instead of
        // stealing primary checkout ports (e.g. 4000-4099) or bypassing --worktree-offset.
        for spec in &specs {
            if assigned.contains_key(&spec.service_id) {
                continue;
            }
            if spec.options.worktree.is_some() && spec.options.explicit_range.is_none() {
                continue;
            }
            if let Some(preferred_port) = spec.preferred_port {
                if is_port_allowed(preferred_port, spec.options.explicit_range, &sensitive)
                    && is_port_free(preferred_port, &reserved_ports)
                {
                    reserved_ports.insert(preferred_port);
                    assigned.insert(
                        spec.service_id.clone(),
                        ServicePortAssignment {
                            service_id: spec.service_id.clone(),
                            registry_key: spec.effective_key.clone(),
                            port: preferred_port,
                            is_new: true,
                        },
                    );
                }
            }
        }

        // Pass 2: allocate remaining new services respecting explicit range or worktree slot + fallback.
        for spec in &specs {
            if assigned.contains_key(&spec.service_id) {
                continue;
            }
            let port = find_next_available_port(&spec.options, &reserved_ports, &sensitive)?;
            reserved_ports.insert(port);
            assigned.insert(
                spec.service_id.clone(),
                ServicePortAssignment {
                    service_id: spec.service_id.clone(),
                    registry_key: spec.effective_key.clone(),
                    port,
                    is_new: true,
                },
            );
        }

        // 3. Persist all new canonical entries once, then legacy derived ports.json.
        let has_new_entries = assigned.values().any(|item| item.is_new);
        let canonical_path = registry.registry_dir.join("canonical-apps.json");
        let ports_json_path = registry.config_dir.join("ports.json");
        let mut rollback_state: Option<(FileSnapshot, FileSnapshot)> = None;

        if has_new_entries {
            let canonical_snapshot = capture_file_snapshot(&canonical_path)?;
            let ports_snapshot = capture_file_snapshot(&ports_json_path)?;

            let mut updated_canonical = original_canonical.clone();
            for spec in &specs {
                if let Some(item) = assigned.get(&spec.service_id) {
                    if item.is_new {
                        updated_canonical.apps.insert(
                            item.registry_key.clone(),
                            CanonicalAppItem {
                                port: item.port,
                                tunnel: None,
                                repo: Some(repo.clone()),
                                description: Some(description.clone()),
                                worktree: spec.options.worktree.clone(),
                            },
                        );
                    }
                }
            }

            registry.write_canonical_apps_unlocked(&updated_canonical)?;

            let updated_merged = PortRegistry::merge_state(&fixed, &updated_canonical, &machines);
            if let Err(write_err) = registry.write_ports_json_from_merged_unlocked(&updated_merged)
            {
                return Err(rollback_with_error(
                    write_err,
                    restore_file_snapshot(&canonical_path, &canonical_snapshot),
                    Ok(()),
                ));
            }

            rollback_state = Some((canonical_snapshot, ports_snapshot));
        }

        let allocation = ProjectPortAllocation {
            project_id: project_id.to_string(),
            services: assigned,
        };

        // 4. Invoke launch callback inside the lock after persistence and before unlock.
        match on_allocated(&allocation) {
            Ok(result) => Ok(result),
            Err(callback_err) => {
                if let Some((canonical_snapshot, ports_snapshot)) = rollback_state {
                    return Err(rollback_with_error(
                        callback_err,
                        restore_file_snapshot(&canonical_path, &canonical_snapshot),
                        restore_file_snapshot(&ports_json_path, &ports_snapshot),
                    ));
                }
                Err(callback_err)
            }
        }
    })
}

fn validate_identifier(kind: &str, value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{} cannot be empty", kind));
    }
    if trimmed != value {
        return Err(format!(
            "Invalid {} '{}': leading or trailing whitespace is not allowed",
            kind, value
        ));
    }
    if value.contains(':') {
        return Err(format!("Invalid {} '{}': ':' is not allowed", kind, value));
    }
    Ok(())
}

fn validate_worktree_config(cfg: &WorktreeConfig) -> Result<(), String> {
    if let Some((start, end)) = cfg.explicit_range {
        if start == 0 || start > end {
            return Err(format!("Invalid port range {}-{}", start, end));
        }
    }
    if cfg.worktree_range_size == 0 {
        return Err("Worktree range size must be at least 1".to_string());
    }
    Ok(())
}

fn validate_allocation_options(options: &AllocationOptions) -> Result<(), String> {
    if let Some((start, end)) = options.explicit_range {
        if start == 0 || start > end {
            return Err(format!("Invalid port range {}-{}", start, end));
        }
    }
    if let Some((start, end)) = options.outer_range {
        if start == 0 || start > end {
            return Err(format!("Invalid port range {}-{}", start, end));
        }
    }
    if let Some((start, end)) = options.preferred_range {
        if start == 0 || start > end {
            return Err(format!("Invalid preferred port range {}-{}", start, end));
        }
    }
    Ok(())
}

fn is_port_allowed(
    port: u16,
    explicit_range: Option<(u16, u16)>,
    sensitive: &HashSet<u16>,
) -> bool {
    if port == 0 || sensitive.contains(&port) {
        return false;
    }
    if let Some((start, end)) = explicit_range {
        if port < start || port > end {
            return false;
        }
    }
    true
}

fn is_port_free(port: u16, reserved_ports: &HashSet<u16>) -> bool {
    !reserved_ports.contains(&port) && check_port_liveness(port) == PortLiveness::Free
}

fn find_next_available_port(
    options: &AllocationOptions,
    reserved_ports: &HashSet<u16>,
    sensitive: &HashSet<u16>,
) -> Result<u16, String> {
    if let Some((start, end)) = options.explicit_range {
        for port in start..=end {
            if !sensitive.contains(&port) && is_port_free(port, reserved_ports) {
                return Ok(port);
            }
        }
        return Err(format!("No available port in range {}-{}", start, end));
    }

    let (outer_start, outer_end) = options.outer_range.unwrap_or(DEFAULT_PORT_RANGE);

    if let Some((pref_start, pref_end)) = options.preferred_range {
        let clamped_start = pref_start.max(outer_start);
        let clamped_end = pref_end.min(outer_end);
        if clamped_start <= clamped_end {
            for port in clamped_start..=clamped_end {
                if !sensitive.contains(&port) && is_port_free(port, reserved_ports) {
                    return Ok(port);
                }
            }
        }
        for port in outer_start..=outer_end {
            if clamped_start <= clamped_end && port >= clamped_start && port <= clamped_end {
                continue;
            }
            if !sensitive.contains(&port) && is_port_free(port, reserved_ports) {
                return Ok(port);
            }
        }
        return Err(format!(
            "No available port in range {}-{}",
            outer_start, outer_end
        ));
    }

    for port in outer_start..=outer_end {
        if !sensitive.contains(&port) && is_port_free(port, reserved_ports) {
            return Ok(port);
        }
    }

    Err(format!(
        "No available port in range {}-{}",
        outer_start, outer_end
    ))
}

fn capture_file_snapshot(path: &Path) -> Result<FileSnapshot, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(FileSnapshot::UnmodifiedOther),
        Ok(_) => fs::read(path)
            .map(FileSnapshot::Bytes)
            .map_err(|e| format!("Failed to read existing file {:?}: {}", path, e)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(FileSnapshot::Missing),
        Err(err) => Err(format!("Failed to inspect file {:?}: {}", path, err)),
    }
}

fn restore_file_snapshot(path: &Path, snapshot: &FileSnapshot) -> Result<(), String> {
    match snapshot {
        FileSnapshot::Missing => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(format!("Failed to remove {:?}: {}", path, err)),
        },
        FileSnapshot::Bytes(bytes) => atomic_write_bytes(path, bytes),
        FileSnapshot::UnmodifiedOther => Ok(()),
    }
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create directory {:?}: {}", parent, e))?;
    }

    let mut temp_file = tempfile::Builder::new()
        .prefix(".portctl-tmp-")
        .tempfile_in(parent)
        .map_err(|e| format!("Failed to create temporary file in {:?}: {}", parent, e))?;

    #[cfg(unix)]
    {
        let permissions = fs::Permissions::from_mode(0o600);
        let _ = fs::set_permissions(temp_file.path(), permissions);
    }

    temp_file
        .write_all(bytes)
        .map_err(|e| format!("Failed to write temporary file for {:?}: {}", path, e))?;
    temp_file
        .flush()
        .map_err(|e| format!("Failed to flush temporary file for {:?}: {}", path, e))?;
    temp_file
        .persist(path)
        .map_err(|e| format!("Failed to persist {:?}: {}", path, e))?;

    Ok(())
}

fn rollback_with_error(
    primary_error: String,
    canonical_rollback: Result<(), String>,
    ports_rollback: Result<(), String>,
) -> String {
    let mut rollback_errors = Vec::new();
    if let Err(err) = canonical_rollback {
        rollback_errors.push(format!("canonical-apps.json rollback failed: {}", err));
    }
    if let Err(err) = ports_rollback {
        rollback_errors.push(format!("ports.json rollback failed: {}", err));
    }
    if rollback_errors.is_empty() {
        primary_error
    } else {
        format!("{} ({})", primary_error, rollback_errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::CanonicalAppsFile;
    use std::net::TcpListener;

    fn test_registry() -> (tempfile::TempDir, PortRegistry, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let registry_dir = tmp.path().join("registry");
        let config_dir = tmp.path().join("config");
        let project_root = tmp.path().join("project");
        fs::create_dir_all(&project_root).unwrap();
        let registry = PortRegistry::with_dirs(registry_dir, config_dir);
        (tmp, registry, project_root)
    }

    fn find_free_block(len: u16) -> u16 {
        use std::sync::atomic::{AtomicU16, Ordering};
        static NEXT_BLOCK: AtomicU16 = AtomicU16::new(44_000);
        let sensitive = get_sensitive_ports();
        let step = len.max(10) + 10;
        loop {
            let start = NEXT_BLOCK.fetch_add(step, Ordering::SeqCst);
            assert!(
                start <= 60_000u16.saturating_sub(len),
                "could not find {} contiguous free ports for test",
                len
            );
            let all_free = (start..start + len)
                .all(|p| !sensitive.contains(&p) && check_port_liveness(p) == PortLiveness::Free);
            if all_free {
                return start;
            }
        }
    }

    #[test]
    fn test_stable_group_and_readonly_lookup() {
        let (_tmp, registry, project_root) = test_registry();
        let base = find_free_block(6);
        let cfg = WorktreeConfig {
            explicit_range: Some((base, base + 5)),
            ..WorktreeConfig::default()
        };

        // Read-only lookup on an empty registry returns empty without creating files.
        let initial =
            lookup_project_ports(&registry, &project_root, "demo", ["api", "web"], false).unwrap();
        assert!(initial.is_empty());
        assert!(!registry.registry_dir.join("canonical-apps.json").exists());
        assert!(!registry.config_dir.join("ports.json").exists());

        // Allocate group; preferred port for "web" is honored even though "api" sorts first.
        let mut services = BTreeMap::new();
        services.insert("api".to_string(), None);
        services.insert("web".to_string(), Some(base + 2));

        let first =
            allocate_project_ports(&registry, &project_root, "demo", &services, &cfg).unwrap();
        assert_eq!(first.services["api"].port, base);
        assert_eq!(first.services["api"].registry_key, "demo:api");
        assert!(first.services["api"].is_new);
        assert_eq!(first.services["web"].port, base + 2);
        assert_eq!(first.services["web"].registry_key, "demo:web");
        assert!(first.services["web"].is_new);

        // Re-running keeps existing mappings stable even if preferred port changes.
        let mut changed_pref = BTreeMap::new();
        changed_pref.insert("api".to_string(), Some(base + 4));
        changed_pref.insert("web".to_string(), Some(base + 3));

        let second =
            allocate_project_ports(&registry, &project_root, "demo", &changed_pref, &cfg).unwrap();
        assert_eq!(second.ports(), first.ports());
        assert!(!second.services["api"].is_new);
        assert!(!second.services["web"].is_new);

        // Read-only lookup returns mapped services and omits unallocated ones.
        let looked_up = lookup_project_ports(
            &registry,
            &project_root,
            "demo",
            ["api", "web", "worker"],
            false,
        )
        .unwrap();
        assert_eq!(looked_up, first.ports());
        assert!(!looked_up.contains_key("worker"));
    }

    #[test]
    fn test_conflicts_and_atomic_group_failure() {
        let (_tmp, registry, project_root) = test_registry();
        let base = find_free_block(6);

        // Seed an existing registry claim on `base`.
        let mut existing = CanonicalAppsFile::default();
        existing.apps.insert(
            "other-app".to_string(),
            CanonicalAppItem {
                port: base,
                tunnel: None,
                repo: None,
                description: None,
                worktree: None,
            },
        );
        registry.save_canonical_apps(&existing).unwrap();

        // Actively bind `base + 1` to simulate a live non-registered listener.
        let _listener = TcpListener::bind(("127.0.0.1", base + 1)).unwrap();

        // Both services prefer `base + 2`; `api` wins preferred, `web` falls back to `base + 3`.
        let cfg = WorktreeConfig {
            explicit_range: Some((base, base + 3)),
            ..WorktreeConfig::default()
        };
        let mut services = BTreeMap::new();
        services.insert("api".to_string(), Some(base + 2));
        services.insert("web".to_string(), Some(base + 2));

        let allocated =
            allocate_project_ports(&registry, &project_root, "demo", &services, &cfg).unwrap();
        assert_eq!(allocated.services["api"].port, base + 2);
        assert_eq!(allocated.services["web"].port, base + 3);

        // Group that cannot fit inside explicit range fails atomically with no writes or callback.
        let _tight_listener = TcpListener::bind(("127.0.0.1", base + 5)).unwrap();
        let tight_cfg = WorktreeConfig {
            explicit_range: Some((base + 4, base + 5)),
            ..WorktreeConfig::default()
        };
        let mut tight_services = BTreeMap::new();
        tight_services.insert("a".to_string(), None);
        tight_services.insert("b".to_string(), None);

        let mut callback_called = false;
        let err = allocate_project_ports_with_callback(
            &registry,
            &project_root,
            "tight",
            &tight_services,
            &tight_cfg,
            |_| {
                callback_called = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            err.contains("No available port"),
            "unexpected error: {}",
            err
        );
        assert!(!callback_called);

        let canonical = registry.try_load_canonical_apps().unwrap();
        assert!(!canonical.apps.contains_key("tight:a"));
        assert!(!canonical.apps.contains_key("tight:b"));
        assert!(canonical.apps.contains_key("demo:api"));
        assert!(canonical.apps.contains_key("demo:web"));
    }

    #[test]
    fn test_rollback_on_callback_err_and_failed_write() {
        // Part 1: rollback on launch callback Err preserves prior group entries.
        let (_tmp, registry, project_root) = test_registry();
        let base = find_free_block(4);
        let cfg = WorktreeConfig {
            explicit_range: Some((base, base + 3)),
            ..WorktreeConfig::default()
        };

        let mut initial_services = BTreeMap::new();
        initial_services.insert("web".to_string(), Some(base));
        let initial =
            allocate_project_ports(&registry, &project_root, "demo", &initial_services, &cfg)
                .unwrap();
        assert_eq!(initial.services["web"].port, base);

        let canonical_before = fs::read(registry.registry_dir.join("canonical-apps.json")).unwrap();
        let ports_before = fs::read(registry.config_dir.join("ports.json")).unwrap();

        let mut expanded_services = BTreeMap::new();
        expanded_services.insert("web".to_string(), Some(base));
        expanded_services.insert("api".to_string(), Some(base + 1));

        let err = allocate_project_ports_with_callback(
            &registry,
            &project_root,
            "demo",
            &expanded_services,
            &cfg,
            |alloc| {
                // Persistence must already be visible on disk before the callback runs.
                assert_eq!(alloc.services["api"].port, base + 1);
                let live_canonical = registry.try_load_canonical_apps().unwrap();
                assert!(live_canonical.apps.contains_key("demo:api"));
                let live_ports =
                    fs::read_to_string(registry.config_dir.join("ports.json")).unwrap();
                assert!(live_ports.contains("demo:api"));
                Err::<(), String>("process spawn failed".to_string())
            },
        )
        .unwrap_err();
        assert_eq!(err, "process spawn failed");

        assert_eq!(
            fs::read(registry.registry_dir.join("canonical-apps.json")).unwrap(),
            canonical_before
        );
        assert_eq!(
            fs::read(registry.config_dir.join("ports.json")).unwrap(),
            ports_before
        );

        // Part 2: rollback canonical-apps.json when legacy ports.json write fails.
        let (_tmp2, registry2, project_root2) = test_registry();
        fs::create_dir_all(registry2.config_dir.join("ports.json")).unwrap();

        let mut callback_called = false;
        let write_err = allocate_project_ports_with_callback(
            &registry2,
            &project_root2,
            "demo",
            &expanded_services,
            &cfg,
            |_| {
                callback_called = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!write_err.is_empty());
        assert!(!callback_called);
        assert!(!registry2.registry_dir.join("canonical-apps.json").exists());
    }

    #[test]
    fn test_linked_worktree_does_not_steal_primary_preferred_port() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = PortRegistry::with_dirs(tmp.path().join("reg"), tmp.path().join("cfg"));
        let primary = tmp.path().join("repo");
        let linked = tmp.path().join("repo-wt");
        fs::create_dir_all(&primary).unwrap();

        let run_git = |args: &[&str]| {
            let mut cmd = std::process::Command::new("git");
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
            let out = cmd.args(args).current_dir(&primary).output().unwrap();
            assert!(out.status.success());
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test"]);
        fs::write(primary.join("README.md"), "hi\n").unwrap();
        run_git(&["add", "README.md"]);
        run_git(&["commit", "-m", "init"]);
        run_git(&["worktree", "add", "-b", "feat", linked.to_str().unwrap()]);

        let mut services = BTreeMap::new();
        services.insert("api".to_string(), Some(4001));

        let cfg = WorktreeConfig {
            worktree_offset: 1000,
            ..WorktreeConfig::default()
        };

        let linked_alloc =
            allocate_project_ports(&registry, &linked, "demo", &services, &cfg).unwrap();
        let linked_port = linked_alloc.services["api"].port;
        assert!(
            (5000..=5999).contains(&linked_port),
            "linked worktree must stay inside shifted namespace 5000..=5999, got {}",
            linked_port
        );
        assert_ne!(linked_port, 4001);
    }
}
