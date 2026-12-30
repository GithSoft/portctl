use crate::constants::{get_sensitive_ports, DEFAULT_PORT_RANGE};
use crate::detector::{get_git_remote_url, get_machine_node_id};
use crate::registry::{CanonicalAppItem, FixedServiceItem, MergedPortItem, PortRegistry};
use crate::worktree::WorktreeMetadata;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};

#[derive(Debug, Clone)]
pub struct AllocationResult {
    pub port: u16,
    pub is_new: bool,
    pub entry: MergedPortItem,
}

#[derive(Debug, Clone, Default)]
pub struct AllocationOptions {
    /// Explicit range override (`--range` / `PORTCTL_PORT_RANGE`). Takes strict
    /// precedence over derived worktree ranges (but below `--fixed`).
    pub explicit_range: Option<(u16, u16)>,
    /// Outer allocation range for dynamic linked-worktree allocations.
    pub outer_range: Option<(u16, u16)>,
    /// Preferred per-worktree slot searched first within `outer_range`.
    pub preferred_range: Option<(u16, u16)>,
    /// Optional linked-worktree metadata persisted with the registry entry.
    pub worktree: Option<WorktreeMetadata>,
}

pub struct PortAllocator<'a> {
    registry: &'a PortRegistry,
}

impl<'a> PortAllocator<'a> {
    pub fn new(registry: &'a PortRegistry) -> Self {
        Self { registry }
    }

    pub fn allocate(
        &self,
        app_name: &str,
        fixed_port: Option<u16>,
        scope: Option<&str>,
        domain: Option<&str>,
        desc: Option<&str>,
        repo: Option<&str>,
    ) -> Result<AllocationResult, String> {
        self.allocate_with_options(
            app_name,
            fixed_port,
            scope,
            domain,
            desc,
            repo,
            &AllocationOptions::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn allocate_with_options(
        &self,
        app_name: &str,
        fixed_port: Option<u16>,
        scope: Option<&str>,
        domain: Option<&str>,
        desc: Option<&str>,
        repo: Option<&str>,
        options: &AllocationOptions,
    ) -> Result<AllocationResult, String> {
        if app_name.trim().is_empty() {
            return Err("Application name cannot be empty".to_string());
        }
        if fixed_port == Some(0) {
            return Err("Port 0 is not a valid fixed port".to_string());
        }
        if let Some((s, e)) = options.explicit_range {
            if s == 0 || s > e {
                return Err(format!("Invalid port range {}-{}", s, e));
            }
        }
        if let Some((s, e)) = options.outer_range {
            if s == 0 || s > e {
                return Err(format!("Invalid port range {}-{}", s, e));
            }
        }
        if let Some((s, e)) = options.preferred_range {
            if s == 0 || s > e {
                return Err(format!("Invalid preferred port range {}-{}", s, e));
            }
        }

        // Gather external metadata outside the registry write lock to keep lock hold time minimal.
        let effective_repo = repo
            .map(|r| r.to_string())
            .unwrap_or_else(|| get_git_remote_url(&std::env::current_dir().unwrap_or_default()));
        let dynamic_desc = if fixed_port.is_none() && desc.is_none() {
            Some(format!("Allocated on {}", get_machine_node_id()))
        } else {
            desc.map(|s| s.to_string())
        };

        self.registry.with_write_lock(|| {
            // 1. Strictly load all existing registry files under the exclusive lock.
            // Rejects corrupt or unreadable existing files before any mutation.
            let mut fixed = self.registry.try_load_fixed_services()?;
            let mut canonical = self.registry.try_load_canonical_apps()?;
            let machines = self.registry.try_load_all_machines()?;
            let merged = PortRegistry::merge_state(&fixed, &canonical, &machines);

            // 2. If already exists: return existing when compatible, conflict on explicit fixed port mismatch.
            if let Some(existing) = merged.iter().find(|m| m.name == app_name).cloned() {
                if let Some(requested_port) = fixed_port {
                    if requested_port != existing.port {
                        return Err(format!(
                            "Port conflict: '{}' is already assigned to port {} (requested fixed port {})",
                            app_name, existing.port, requested_port
                        ));
                    }
                }
                return Ok(AllocationResult {
                    port: existing.port,
                    is_new: false,
                    entry: existing,
                });
            }

            // 3. Explicit fixed port requested
            if let Some(port) = fixed_port {
                if let Some(conflict) = merged.iter().find(|m| m.port == port) {
                    if conflict.name != app_name {
                        return Err(format!(
                            "Port {} already claimed by service '{}'!",
                            port, conflict.name
                        ));
                    }
                }

                if scope == Some("local") {
                    fixed.services.insert(
                        app_name.to_string(),
                        FixedServiceItem {
                            port,
                            scope: Some("machine-local".to_string()),
                            category: Some("general".to_string()),
                            description: desc.map(|s| s.to_string()),
                            tunnel: domain.map(|s| s.to_string()),
                        },
                    );
                    self.registry.write_fixed_services_unlocked(&fixed)?;
                } else {
                    canonical.apps.insert(
                        app_name.to_string(),
                        CanonicalAppItem {
                            port,
                            tunnel: domain.map(|s| s.to_string()),
                            repo: Some(effective_repo),
                            description: desc.map(|s| s.to_string()),
                            worktree: options.worktree.clone(),
                        },
                    );
                    self.registry.write_canonical_apps_unlocked(&canonical)?;
                }

                let updated_merged = PortRegistry::merge_state(&fixed, &canonical, &machines);
                self.registry
                    .write_ports_json_from_merged_unlocked(&updated_merged)?;

                let entry = updated_merged
                    .into_iter()
                    .find(|m| m.name == app_name)
                    .ok_or_else(|| "Failed to retrieve saved port entry".to_string())?;

                return Ok(AllocationResult {
                    port,
                    is_new: true,
                    entry,
                });
            }

            // 4. Dynamic auto-allocation (explicit range > derived worktree slot + fallback > default range)
            let next_port = if let Some((start, end)) = options.explicit_range {
                Self::find_next_available_from_merged(&merged, start, end)?
            } else {
                let outer = options.outer_range.unwrap_or(DEFAULT_PORT_RANGE);
                Self::find_next_available_preferred_from_merged(
                    &merged,
                    outer.0,
                    outer.1,
                    options.preferred_range,
                )?
            };

            canonical.apps.insert(
                app_name.to_string(),
                CanonicalAppItem {
                    port: next_port,
                    tunnel: domain.map(|s| s.to_string()),
                    repo: Some(effective_repo),
                    description: dynamic_desc,
                    worktree: options.worktree.clone(),
                },
            );
            self.registry.write_canonical_apps_unlocked(&canonical)?;

            let updated_merged = PortRegistry::merge_state(&fixed, &canonical, &machines);
            self.registry
                .write_ports_json_from_merged_unlocked(&updated_merged)?;

            let entry = updated_merged
                .into_iter()
                .find(|m| m.name == app_name)
                .ok_or_else(|| "Failed to retrieve saved port entry".to_string())?;

            Ok(AllocationResult {
                port: next_port,
                is_new: true,
                entry,
            })
        })
    }

    pub fn find_next_available(&self, start: u16, end: u16) -> Result<u16, String> {
        let all = self.registry.try_get_all_merged()?;
        Self::find_next_available_from_merged(&all, start, end)
    }

    fn find_next_available_preferred_from_merged(
        all: &[MergedPortItem],
        outer_start: u16,
        outer_end: u16,
        preferred: Option<(u16, u16)>,
    ) -> Result<u16, String> {
        let used_ports: HashSet<u16> = all.iter().map(|item| item.port).collect();
        let sensitive = get_sensitive_ports();

        if let Some((pref_start, pref_end)) = preferred {
            let clamped_start = pref_start.max(outer_start);
            let clamped_end = pref_end.min(outer_end);
            if clamped_start <= clamped_end {
                for p in clamped_start..=clamped_end {
                    if !used_ports.contains(&p)
                        && !sensitive.contains(&p)
                        && is_port_available_for_assignment(p)
                    {
                        return Ok(p);
                    }
                }
            }
            for p in outer_start..=outer_end {
                if p >= clamped_start && p <= clamped_end {
                    continue;
                }
                if !used_ports.contains(&p)
                    && !sensitive.contains(&p)
                    && is_port_available_for_assignment(p)
                {
                    return Ok(p);
                }
            }
            return Err(format!(
                "No available port in range {}-{}",
                outer_start, outer_end
            ));
        }

        Self::find_next_available_from_merged(all, outer_start, outer_end)
    }

    fn find_next_available_from_merged(
        all: &[MergedPortItem],
        start: u16,
        end: u16,
    ) -> Result<u16, String> {
        let used_ports: HashSet<u16> = all.iter().map(|item| item.port).collect();
        let sensitive = get_sensitive_ports();

        for p in start..=end {
            // Must not be registered in registry
            if used_ports.contains(&p) {
                continue;
            }

            // Must not be sensitive blacklist port
            if sensitive.contains(&p) {
                continue;
            }

            // Must not be actively bound on IPv4/IPv6 wildcard or loopback addresses
            if !is_port_available_for_assignment(p) {
                continue;
            }

            return Ok(p);
        }

        Err(format!("No available port in range {}-{}", start, end))
    }
}

fn is_unsupported_family_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
    ) {
        return true;
    }

    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
    ) {
        return true;
    }

    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10043 | 10046 | 10047)) {
        return true;
    }

    false
}

/// Checks whether `port` is free for assignment without spawning `lsof` or making
/// network connections.
///
/// First runs `probe::is_port_strictly_free` (no `SO_REUSEADDR` on Unix) so specific-interface
/// listeners such as `127.0.0.1:4000` on macOS cannot be shadowed by wildcard binds, then also
/// verifies explicit IPv4/IPv6 loopback and wildcard `TcpListener::bind` calls.
///
/// Unsupported address families are skipped, and the check is conservative: if any supported
/// address cannot bind (or neither family is supported), the port is treated as busy.
fn is_port_available_for_assignment(port: u16) -> bool {
    if port == 0 {
        return false;
    }

    if !crate::probe::is_port_strictly_free(port) {
        return false;
    }

    let addrs = [
        SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)),
    ];

    let mut checked_any = false;
    for addr in addrs {
        match TcpListener::bind(addr) {
            Ok(listener) => {
                drop(listener);
                checked_any = true;
            }
            Err(err) if is_unsupported_family_error(&err) => continue,
            Err(_) => return false,
        }
    }

    checked_any
}
