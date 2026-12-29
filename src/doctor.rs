use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::constants::{get_tunnel_config_path, DEFAULT_PORT_RANGE};
use crate::probe::{probe_port, probe_port_range, SocketProbe};
use crate::registry::PortRegistry;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticIssue {
    pub category: String,
    pub severity: String, // "ERROR", "WARNING", "INFO"
    pub description: String,
    pub fixable: bool,
    pub fixed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub issues: Vec<DiagnosticIssue>,
    pub total_issues: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub fixed_count: usize,
    pub is_healthy: bool,
}

pub struct DoctorEngine<'a> {
    registry: &'a PortRegistry,
}

impl<'a> DoctorEngine<'a> {
    pub fn new(registry: &'a PortRegistry) -> Self {
        Self { registry }
    }

    pub fn diagnose(&self, auto_fix: bool) -> DoctorReport {
        #[cfg(unix)]
        {
            self.diagnose_with_chmod(auto_fix, |path, mode| {
                fs::set_permissions(path, fs::Permissions::from_mode(mode))
            })
        }
        #[cfg(not(unix))]
        {
            let mut issues = Vec::new();
            self.finish_diagnose(&mut issues, auto_fix)
        }
    }

    #[cfg(unix)]
    pub fn diagnose_with_chmod<F>(&self, auto_fix: bool, set_mode: F) -> DoctorReport
    where
        F: FnMut(&Path, u32) -> std::io::Result<()>,
    {
        let mut issues = Vec::new();

        // 1. Audit Permissions
        self.check_permissions_with(set_mode, &mut issues, auto_fix);

        self.finish_diagnose(&mut issues, auto_fix)
    }

    fn finish_diagnose(&self, issues: &mut Vec<DiagnosticIssue>, auto_fix: bool) -> DoctorReport {
        // 2. Audit Rogue ports in full allocation range (DEFAULT_PORT_RANGE)
        self.check_rogue_ports(issues);

        // 3. Audit Ghost entries
        self.check_ghost_entries(issues);

        // 4. Audit Dangling Cloudflare Ingress rules
        self.check_dangling_tunnels(issues);

        // 5. Audit Port Hijacks
        self.check_port_hijacks(issues);

        // 6. If auto_fix, refresh ports.json and report any failure as an unresolved ERROR
        if auto_fix {
            if let Err(e) = self.registry.sync_ports_json() {
                issues.push(DiagnosticIssue {
                    category: "Registry Sync".to_string(),
                    severity: "ERROR".to_string(),
                    description: format!("Failed to refresh ports.json: {}", e),
                    fixable: true,
                    fixed: false,
                });
            }
        }

        let error_count = issues.iter().filter(|i| i.severity == "ERROR").count();
        let warning_count = issues.iter().filter(|i| i.severity == "WARNING").count();
        let fixed_count = issues.iter().filter(|i| i.fixed).count();
        let total_issues = issues.len();
        let is_healthy = error_count == 0;

        DoctorReport {
            issues: std::mem::take(issues),
            total_issues,
            error_count,
            warning_count,
            fixed_count,
            is_healthy,
        }
    }

    #[cfg(unix)]
    pub fn check_permissions_with<F>(
        &self,
        mut set_mode: F,
        issues: &mut Vec<DiagnosticIssue>,
        auto_fix: bool,
    ) where
        F: FnMut(&Path, u32) -> std::io::Result<()>,
    {
        let config_dir = &self.registry.config_dir;
        if config_dir.exists() {
            match fs::metadata(config_dir) {
                Ok(meta) => {
                    let mode = meta.permissions().mode() & 0o777;
                    if mode != 0o700 {
                        let (severity, description, fixed) = if auto_fix {
                            match set_mode(config_dir, 0o700) {
                                Ok(()) => (
                                    "WARNING".to_string(),
                                    format!(
                                        "Directory {:?} permissions are 0{:o} (recommended: 0700).",
                                        config_dir, mode
                                    ),
                                    true,
                                ),
                                Err(e) => (
                                    "ERROR".to_string(),
                                    format!(
                                        "Directory {:?} permissions are 0{:o} (recommended: 0700); failed to fix permissions: {}.",
                                        config_dir, mode, e
                                    ),
                                    false,
                                ),
                            }
                        } else {
                            (
                                "WARNING".to_string(),
                                format!(
                                    "Directory {:?} permissions are 0{:o} (recommended: 0700).",
                                    config_dir, mode
                                ),
                                false,
                            )
                        };
                        issues.push(DiagnosticIssue {
                            category: "Permissions".to_string(),
                            severity,
                            description,
                            fixable: true,
                            fixed,
                        });
                    }
                }
                Err(e) if auto_fix => {
                    issues.push(DiagnosticIssue {
                        category: "Permissions".to_string(),
                        severity: "ERROR".to_string(),
                        description: format!(
                            "Failed to inspect directory {:?} permissions: {}.",
                            config_dir, e
                        ),
                        fixable: true,
                        fixed: false,
                    });
                }
                Err(_) => {}
            }
        }

        let registry_dir = &self.registry.registry_dir;
        if registry_dir.exists() {
            match fs::read_dir(registry_dir) {
                Ok(entries) => {
                    for entry in entries.flatten() {
                        let path = entry.path();
                        if path.is_file() {
                            match fs::metadata(&path) {
                                Ok(meta) => {
                                    let mode = meta.permissions().mode() & 0o777;
                                    if mode != 0o600 {
                                        let (severity, description, fixed) = if auto_fix {
                                            match set_mode(&path, 0o600) {
                                                Ok(()) => (
                                                    "WARNING".to_string(),
                                                    format!(
                                                        "File {:?} permissions are 0{:o} (recommended: 0600).",
                                                        path.file_name().unwrap_or_default(),
                                                        mode
                                                    ),
                                                    true,
                                                ),
                                                Err(e) => (
                                                    "ERROR".to_string(),
                                                    format!(
                                                        "File {:?} permissions are 0{:o} (recommended: 0600); failed to fix permissions: {}.",
                                                        path.file_name().unwrap_or_default(),
                                                        mode,
                                                        e
                                                    ),
                                                    false,
                                                ),
                                            }
                                        } else {
                                            (
                                                "WARNING".to_string(),
                                                format!(
                                                    "File {:?} permissions are 0{:o} (recommended: 0600).",
                                                    path.file_name().unwrap_or_default(),
                                                    mode
                                                ),
                                                false,
                                            )
                                        };
                                        issues.push(DiagnosticIssue {
                                            category: "Permissions".to_string(),
                                            severity,
                                            description,
                                            fixable: true,
                                            fixed,
                                        });
                                    }
                                }
                                Err(e) if auto_fix => {
                                    issues.push(DiagnosticIssue {
                                        category: "Permissions".to_string(),
                                        severity: "ERROR".to_string(),
                                        description: format!(
                                            "Failed to inspect file {:?} permissions: {}.",
                                            path.file_name().unwrap_or_default(),
                                            e
                                        ),
                                        fixable: true,
                                        fixed: false,
                                    });
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
                Err(e) if auto_fix => {
                    issues.push(DiagnosticIssue {
                        category: "Permissions".to_string(),
                        severity: "ERROR".to_string(),
                        description: format!(
                            "Failed to inspect registry directory {:?} permissions: {}.",
                            registry_dir, e
                        ),
                        fixable: true,
                        fixed: false,
                    });
                }
                Err(_) => {}
            }
        }
    }

    fn check_rogue_ports(&self, issues: &mut Vec<DiagnosticIssue>) {
        // Single batched range scan aligned with DEFAULT_PORT_RANGE (4000..=4999)
        let probes = probe_port_range(DEFAULT_PORT_RANGE.0, DEFAULT_PORT_RANGE.1);
        self.check_rogue_ports_from_probes(&probes, issues);
    }

    pub fn check_rogue_ports_from_probes(
        &self,
        probes: &BTreeMap<u16, SocketProbe>,
        issues: &mut Vec<DiagnosticIssue>,
    ) {
        let registered_ports: HashSet<u16> = self
            .registry
            .get_all_merged()
            .into_iter()
            .map(|item| item.port)
            .collect();

        for (&port, probe) in probes {
            if port < DEFAULT_PORT_RANGE.0 || port > DEFAULT_PORT_RANGE.1 {
                continue;
            }
            if registered_ports.contains(&port) || !probe.is_listening {
                continue;
            }

            let description = if probe.has_ambiguous_owners() && !probe.listeners.is_empty() {
                let details: Vec<String> = probe
                    .listeners
                    .iter()
                    .map(|l| format!("PID {} ({} @ {})", l.pid, l.command, l.address))
                    .collect();
                format!(
                    "Port {} is listening ({}) but is not registered in portctl.",
                    port,
                    details.join(", ")
                )
            } else {
                format!(
                    "Port {} is listening (PID {:?}, cmd {:?}) but is not registered in portctl.",
                    port,
                    probe.pid.clone().unwrap_or_else(|| "?".to_string()),
                    probe.command.clone().unwrap_or_else(|| "?".to_string())
                )
            };

            issues.push(DiagnosticIssue {
                category: "Rogue Port".to_string(),
                severity: "WARNING".to_string(),
                description,
                fixable: false,
                fixed: false,
            });
        }
    }

    fn check_ghost_entries(&self, issues: &mut Vec<DiagnosticIssue>) {
        let canonical = self.registry.load_canonical_apps();
        for (name, item) in canonical.apps {
            if let Some(ref repo) = item.repo {
                if repo.starts_with('/') && !Path::new(repo).exists() {
                    issues.push(DiagnosticIssue {
                        category: "Ghost Entry".to_string(),
                        severity: "INFO".to_string(),
                        description: format!(
                            "App '{}' (port {}) references a local directory that no longer exists: '{}'.",
                            name, item.port, repo
                        ),
                        fixable: false,
                        fixed: false,
                    });
                }
            }
        }
    }

    fn check_dangling_tunnels(&self, issues: &mut Vec<DiagnosticIssue>) {
        let tunnel_config_path = get_tunnel_config_path();
        if !tunnel_config_path.exists() {
            return;
        }

        if let Ok(raw_yaml) = fs::read_to_string(&tunnel_config_path) {
            if let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(&raw_yaml) {
                if let Some(ingress_seq) = doc.get("ingress").and_then(|v| v.as_sequence()) {
                    for rule in ingress_seq {
                        if let Some(svc) = rule.get("service").and_then(|v| v.as_str()) {
                            if let Some(port_str) = svc.strip_prefix("http://localhost:") {
                                if let Ok(port) = port_str.parse::<u16>() {
                                    if self.registry.find_by_port(port).is_none() {
                                        let hostname = rule
                                            .get("hostname")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("unknown");
                                        issues.push(DiagnosticIssue {
                                            category: "Dangling Ingress".to_string(),
                                            severity: "WARNING".to_string(),
                                            description: format!(
                                                "Cloudflare Tunnel ingress for '{}' points to port {}, which is not registered in portctl.",
                                                hostname, port
                                            ),
                                            fixable: false,
                                            fixed: false,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn check_port_hijacks(&self, issues: &mut Vec<DiagnosticIssue>) {
        self.check_port_hijacks_with(probe_port, issues);
    }

    pub fn check_port_hijacks_with<F>(&self, prober: F, issues: &mut Vec<DiagnosticIssue>)
    where
        F: Fn(u16) -> SocketProbe,
    {
        let all = self.registry.get_all_merged();
        for item in all {
            if item.name.contains("docker")
                || item.name.contains("postgres")
                || item.name.contains("redis")
            {
                continue;
            }

            let probe = prober(item.port);
            if !probe.is_listening {
                continue;
            }

            if !probe.listeners.is_empty() {
                let mut reported_pids: HashSet<String> = HashSet::new();
                for listener in &probe.listeners {
                    if listener.command.to_lowercase().contains("docker-proxy")
                        && reported_pids.insert(listener.pid.clone())
                    {
                        issues.push(DiagnosticIssue {
                            category: "Potential Hijack".to_string(),
                            severity: "WARNING".to_string(),
                            description: format!(
                                "Port {} (assigned to '{}') is listening under docker-proxy (PID {:?}).",
                                item.port, item.name, listener.pid
                            ),
                            fixable: false,
                            fixed: false,
                        });
                    }
                }
            } else if let Some(ref cmd) = probe.command {
                if cmd.to_lowercase().contains("docker-proxy") {
                    issues.push(DiagnosticIssue {
                        category: "Potential Hijack".to_string(),
                        severity: "WARNING".to_string(),
                        description: format!(
                            "Port {} (assigned to '{}') is listening under docker-proxy (PID {:?}).",
                            item.port,
                            item.name,
                            probe.pid.unwrap_or_else(|| "?".to_string())
                        ),
                        fixable: false,
                        fixed: false,
                    });
                }
            }
        }
    }
}
