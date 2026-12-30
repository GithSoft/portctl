use clap::Subcommand;
use colored::Colorize;
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, Color, Row, Table};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::process;

use portctl::manifest::{Manifest, ServiceSpec};
use portctl::project_ports::{
    allocate_project_ports, allocate_project_ports_with_callback, lookup_project_ports,
};
use portctl::registry::PortRegistry;
use portctl::service_runtime::{
    LogReadOptions, ProcessSpec, RuntimeError, ServiceRuntime, ServiceState, DEFAULT_LOG_MAX_BYTES,
    DEFAULT_LOG_MAX_LINES,
};
use portctl::worktree::{
    detect_worktree, load_worktree_config, resolve_shared_flag, CliWorktreeOverrides,
};

#[derive(Subcommand)]
pub enum ProjectCommands {
    /// Allocate or reuse ports for services declared in portctl.toml
    Assign {
        /// Optional manifest file path (defaults to ./portctl.toml)
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,

        /// Opt out of linked-worktree isolation and use shared keys/ranges
        #[arg(long)]
        shared: bool,

        /// Offset applied to the default port range start for linked worktrees
        #[arg(long)]
        worktree_offset: Option<u16>,

        /// Explicit port range override (START-END, e.g. 4500-4599)
        #[arg(long)]
        range: Option<String>,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,

        /// Optional service IDs to allocate (defaults to all declared services)
        services: Vec<String>,
    },

    /// Allocate ports and start project services from portctl.toml
    Start {
        /// Optional manifest file path (defaults to ./portctl.toml)
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,

        /// Opt out of linked-worktree isolation and use shared keys/ranges
        #[arg(long)]
        shared: bool,

        /// Offset applied to the default port range start for linked worktrees
        #[arg(long)]
        worktree_offset: Option<u16>,

        /// Explicit port range override (START-END, e.g. 4500-4599)
        #[arg(long)]
        range: Option<String>,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,

        /// Optional service IDs to start (defaults to all declared services)
        services: Vec<String>,
    },

    /// Stop managed project services after verifying OS process identity
    Stop {
        /// Optional manifest file path (defaults to ./portctl.toml)
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,

        /// Opt out of linked-worktree isolation and target shared project state
        #[arg(long)]
        shared: bool,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,

        /// Optional service IDs to stop (defaults to all managed services in the project)
        services: Vec<String>,
    },

    /// Restart one or more project services while preserving ports and unrelated services
    Restart {
        /// Optional manifest file path (defaults to ./portctl.toml)
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,

        /// Opt out of linked-worktree isolation and use shared keys/ranges
        #[arg(long)]
        shared: bool,

        /// Offset applied to the default port range start for linked worktrees
        #[arg(long)]
        worktree_offset: Option<u16>,

        /// Explicit port range override (START-END, e.g. 4500-4599)
        #[arg(long)]
        range: Option<String>,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,

        /// Optional service IDs to restart (defaults to all declared services)
        services: Vec<String>,
    },

    /// Inspect port assignments and live process status for project services
    Status {
        /// Optional manifest file path (defaults to ./portctl.toml)
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,

        /// Opt out of linked-worktree isolation and inspect shared keys/state
        #[arg(long)]
        shared: bool,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,

        /// Optional service IDs to inspect (defaults to all declared services)
        services: Vec<String>,
    },

    /// Read-only inspection of assigned ports for project services
    Ports {
        /// Optional manifest file path (defaults to ./portctl.toml)
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,

        /// Opt out of linked-worktree isolation and inspect shared keys
        #[arg(long)]
        shared: bool,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,

        /// Optional service IDs to inspect (defaults to all declared services)
        services: Vec<String>,
    },

    /// Read bounded local logs for a managed project service
    Logs {
        /// Declared service ID from portctl.toml
        service: String,

        /// Optional manifest file path (defaults to ./portctl.toml)
        #[arg(short = 'f', long)]
        file: Option<PathBuf>,

        /// Maximum number of trailing lines to return
        #[arg(short = 'n', long, default_value_t = DEFAULT_LOG_MAX_LINES)]
        lines: usize,

        /// Maximum number of trailing bytes to read
        #[arg(long, default_value_t = DEFAULT_LOG_MAX_BYTES)]
        bytes: usize,

        /// Opt out of linked-worktree isolation and read shared project logs
        #[arg(long)]
        shared: bool,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,
    },
}

impl ProjectCommands {
    pub fn wants_json(&self) -> bool {
        match self {
            ProjectCommands::Assign { json, .. }
            | ProjectCommands::Start { json, .. }
            | ProjectCommands::Stop { json, .. }
            | ProjectCommands::Restart { json, .. }
            | ProjectCommands::Status { json, .. }
            | ProjectCommands::Ports { json, .. }
            | ProjectCommands::Logs { json, .. } => *json,
        }
    }
}

#[derive(Debug, Serialize)]
struct ProjectStatusEntryJson {
    port: Option<u16>,
    running: bool,
    pid: Option<u32>,
    state: ServiceState,
    log_path: String,
    detail: String,
}

#[derive(Debug, Serialize)]
struct ProjectStatusJson {
    project: String,
    services: BTreeMap<String, ProjectStatusEntryJson>,
}

pub fn handle_project_command(registry: &PortRegistry, action: ProjectCommands) {
    match action {
        ProjectCommands::Assign {
            file,
            shared,
            worktree_offset,
            range,
            json,
            services,
        } => {
            let manifest = load_manifest_or_exit(file.as_deref(), json);
            let selected = select_services_or_exit(&manifest, &services, json);
            let wt_cfg = match load_worktree_config(
                &registry.config_dir,
                CliWorktreeOverrides {
                    shared,
                    worktree_offset,
                    range: range.as_deref(),
                },
            ) {
                Ok(cfg) => cfg,
                Err(e) => print_error_and_exit(&e, json),
            };

            let service_prefs = build_service_preferences(&manifest, &selected);
            let allocation = match allocate_project_ports(
                registry,
                manifest.project_root(),
                manifest.project(),
                &service_prefs,
                &wt_cfg,
            ) {
                Ok(alloc) => alloc,
                Err(e) => print_error_and_exit(&e, json),
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&allocation).unwrap());
                return;
            }

            println!(
                "\n✅ Assigned ports for project '{}':\n",
                manifest.project().cyan().bold()
            );
            for (service_id, item) in &allocation.services {
                let tag = if item.is_new { "new" } else { "reused" };
                println!(
                    "  • {} -> {} ({}, key: {})",
                    service_id.bold(),
                    item.port.to_string().yellow().bold(),
                    tag,
                    item.registry_key.dimmed()
                );
            }
            println!();
        }

        ProjectCommands::Start {
            file,
            shared,
            worktree_offset,
            range,
            json,
            services,
        } => {
            let manifest = load_manifest_or_exit(file.as_deref(), json);
            let selected = select_services_or_exit(&manifest, &services, json);
            let wt_cfg = match load_worktree_config(
                &registry.config_dir,
                CliWorktreeOverrides {
                    shared,
                    worktree_offset,
                    range: range.as_deref(),
                },
            ) {
                Ok(cfg) => cfg,
                Err(e) => print_error_and_exit(&e, json),
            };

            let state_dir = resolve_project_state_dir(registry, &manifest, wt_cfg.shared);
            let runtime = ServiceRuntime::new(state_dir);
            let service_prefs = build_service_preferences(&manifest, &selected);

            let report = match allocate_project_ports_with_callback(
                registry,
                manifest.project_root(),
                manifest.project(),
                &service_prefs,
                &wt_cfg,
                |allocation| {
                    let specs = build_process_specs(&manifest, &selected, allocation)?;
                    runtime.start_group(&specs).map_err(|e| e.to_string())
                },
            ) {
                Ok(report) => report,
                Err(e) => print_error_and_exit(&e, json),
            };

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "success",
                        "project": manifest.project(),
                        "services": report.services,
                    }))
                    .unwrap()
                );
                return;
            }

            println!(
                "\n🚀 Started project '{}':\n",
                manifest.project().cyan().bold()
            );
            for svc in &report.services {
                println!(
                    "  • {} -> port {} (PID {}, {:?}, log: {})",
                    svc.service_id.bold(),
                    svc.port.to_string().yellow().bold(),
                    svc.identity.pid,
                    svc.outcome,
                    svc.log_path.display()
                );
            }
            println!();
        }

        ProjectCommands::Stop {
            file,
            shared,
            json,
            services,
        } => {
            let manifest = load_manifest_or_exit(file.as_deref(), json);
            let shared = match resolve_shared_flag(shared) {
                Ok(val) => val,
                Err(e) => print_error_and_exit(&e, json),
            };

            let selected_opt = if services.is_empty() {
                None
            } else {
                Some(select_services_or_exit(&manifest, &services, json))
            };

            let state_dir = resolve_project_state_dir(registry, &manifest, shared);
            let runtime = ServiceRuntime::new(state_dir);

            let stop_result = match &selected_opt {
                Some(ids) => runtime.stop_services(ids),
                None => runtime.stop_all(),
            };

            match stop_result {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": "success",
                                "project": manifest.project(),
                                "stopped": report.stopped,
                                "failures": report.failures,
                            }))
                            .unwrap()
                        );
                        return;
                    }

                    println!(
                        "\n🛑 Stopped project '{}':\n",
                        manifest.project().cyan().bold()
                    );
                    if report.stopped.is_empty() {
                        println!("  No running services were tracked for this project.");
                    } else {
                        for svc in &report.stopped {
                            println!(
                                "  • {} -> {:?} ({})",
                                svc.service_id.bold(),
                                svc.outcome,
                                svc.detail
                            );
                        }
                    }
                    println!();
                }
                Err(RuntimeError::GroupStopFailed { report }) => {
                    let err_msg = RuntimeError::GroupStopFailed {
                        report: report.clone(),
                    }
                    .to_string();
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": "error",
                                "project": manifest.project(),
                                "stopped": report.stopped,
                                "failures": report.failures,
                                "error": err_msg,
                            }))
                            .unwrap()
                        );
                    } else {
                        eprintln!("{} {}", "❌ Error:".bold().red(), err_msg);
                    }
                    process::exit(1);
                }
                Err(e) => print_error_and_exit(&e.to_string(), json),
            }
        }

        ProjectCommands::Restart {
            file,
            shared,
            worktree_offset,
            range,
            json,
            services,
        } => {
            let manifest = load_manifest_or_exit(file.as_deref(), json);
            let selected = select_services_or_exit(&manifest, &services, json);
            let wt_cfg = match load_worktree_config(
                &registry.config_dir,
                CliWorktreeOverrides {
                    shared,
                    worktree_offset,
                    range: range.as_deref(),
                },
            ) {
                Ok(cfg) => cfg,
                Err(e) => print_error_and_exit(&e, json),
            };

            let state_dir = resolve_project_state_dir(registry, &manifest, wt_cfg.shared);
            let runtime = ServiceRuntime::new(state_dir);
            let service_prefs = build_service_preferences(&manifest, &selected);

            // Commit/reuse port assignments under the fast registry lock before restarting
            // processes so slow shutdown waits never starve the global registry lock and
            // already-restarted services never end up running on rolled-back ports.
            let allocation = match allocate_project_ports(
                registry,
                manifest.project_root(),
                manifest.project(),
                &service_prefs,
                &wt_cfg,
            ) {
                Ok(alloc) => alloc,
                Err(e) => print_error_and_exit(&e, json),
            };
            let specs = match build_process_specs(&manifest, &selected, &allocation) {
                Ok(specs) => specs,
                Err(e) => print_error_and_exit(&e, json),
            };

            let mut restarted = Vec::with_capacity(specs.len());
            let mut failures = Vec::new();
            for spec in &specs {
                match runtime.restart_service(spec) {
                    Ok(rep) => restarted.push(rep),
                    Err(e) => failures.push(serde_json::json!({
                        "service_id": spec.service_id,
                        "port": spec.port,
                        "error": e.to_string(),
                    })),
                }
            }

            if !failures.is_empty() {
                let err_msg = format!(
                    "failed to restart {} service(s) ({} restarted)",
                    failures.len(),
                    restarted.len()
                );
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "error",
                            "project": manifest.project(),
                            "services": restarted,
                            "failures": failures,
                            "error": err_msg,
                        }))
                        .unwrap()
                    );
                } else {
                    eprintln!("{} {}", "❌ Error:".bold().red(), err_msg);
                    for fail in &failures {
                        eprintln!(
                            "  • {}: {}",
                            fail["service_id"].as_str().unwrap_or("?"),
                            fail["error"].as_str().unwrap_or("unknown error")
                        );
                    }
                }
                process::exit(1);
            }

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "success",
                        "project": manifest.project(),
                        "services": restarted,
                    }))
                    .unwrap()
                );
                return;
            }

            println!(
                "\n🔄 Restarted service(s) in project '{}':\n",
                manifest.project().cyan().bold()
            );
            for svc in &restarted {
                println!(
                    "  • {} -> port {} (PID {}, previous PID: {:?})",
                    svc.service_id.bold(),
                    svc.port.to_string().yellow().bold(),
                    svc.identity.pid,
                    svc.previous_pid
                );
            }
            println!();
        }

        ProjectCommands::Status {
            file,
            shared,
            json,
            services,
        } => {
            let manifest = load_manifest_or_exit(file.as_deref(), json);
            let selected = select_services_or_exit(&manifest, &services, json);
            let shared = match resolve_shared_flag(shared) {
                Ok(val) => val,
                Err(e) => print_error_and_exit(&e, json),
            };

            let looked_up = match lookup_project_ports(
                registry,
                manifest.project_root(),
                manifest.project(),
                &selected,
                shared,
            ) {
                Ok(map) => map,
                Err(e) => print_error_and_exit(&e, json),
            };

            let state_dir = resolve_project_state_dir(registry, &manifest, shared);
            let runtime = ServiceRuntime::new(state_dir);
            let rt_statuses = match runtime.status_for(&selected) {
                Ok(statuses) => statuses,
                Err(e) => print_error_and_exit(&e.to_string(), json),
            };

            let mut entries = BTreeMap::new();
            for st in rt_statuses {
                let port = looked_up.get(&st.service_id).copied().or(st.port);
                let running = st.state == ServiceState::Running;
                let pid = if running {
                    st.observed
                        .as_ref()
                        .map(|o| o.pid)
                        .or_else(|| st.recorded.as_ref().map(|r| r.pid))
                } else {
                    None
                };
                entries.insert(
                    st.service_id,
                    ProjectStatusEntryJson {
                        port,
                        running,
                        pid,
                        state: st.state,
                        log_path: st.log_path.to_string_lossy().into_owned(),
                        detail: st.detail,
                    },
                );
            }

            let payload = ProjectStatusJson {
                project: manifest.project().to_string(),
                services: entries,
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
                return;
            }

            println!(
                "\n📦 {} ({})\n",
                "PROJECT STATUS".bold(),
                payload.project.cyan().bold()
            );

            let mut table = Table::new();
            table
                .load_style(UTF8_FULL.with_rounded_corners())
                .set_header(vec![
                    Cell::new("Service").fg(Color::Cyan),
                    Cell::new("Port").fg(Color::Yellow),
                    Cell::new("State").fg(Color::Green),
                    Cell::new("PID").fg(Color::White),
                    Cell::new("Detail").fg(Color::DarkGrey),
                ]);

            for (name, svc) in &payload.services {
                let port_cell = match svc.port {
                    Some(p) => Cell::new(p.to_string()).fg(Color::Yellow),
                    None => Cell::new("-").fg(Color::DarkGrey),
                };
                let state_cell = if svc.running {
                    Cell::new("running").fg(Color::Green)
                } else {
                    Cell::new(format!("{:?}", svc.state).to_lowercase()).fg(Color::DarkGrey)
                };
                let pid_cell = match svc.pid {
                    Some(pid) => Cell::new(pid.to_string()).fg(Color::White),
                    None => Cell::new("-").fg(Color::DarkGrey),
                };
                table.add_row(Row::from(vec![
                    Cell::new(name).fg(Color::White),
                    port_cell,
                    state_cell,
                    pid_cell,
                    Cell::new(&svc.detail).fg(Color::DarkGrey),
                ]));
            }

            println!("{}\n", table);
        }

        ProjectCommands::Ports {
            file,
            shared,
            json,
            services,
        } => {
            let manifest = load_manifest_or_exit(file.as_deref(), json);
            let selected = select_services_or_exit(&manifest, &services, json);
            let shared = match resolve_shared_flag(shared) {
                Ok(val) => val,
                Err(e) => print_error_and_exit(&e, json),
            };

            let ports = match lookup_project_ports(
                registry,
                manifest.project_root(),
                manifest.project(),
                &selected,
                shared,
            ) {
                Ok(map) => map,
                Err(e) => print_error_and_exit(&e, json),
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&ports).unwrap());
                return;
            }

            for service_id in &selected {
                match ports.get(service_id) {
                    Some(port) => println!("{}={}", service_id, port),
                    None => println!("{}=unassigned", service_id),
                }
            }
        }

        ProjectCommands::Logs {
            service,
            file,
            lines,
            bytes,
            shared,
            json,
        } => {
            let manifest = load_manifest_or_exit(file.as_deref(), json);
            if manifest.service(&service).is_none() {
                let available: Vec<&str> = manifest.service_ids().collect();
                let msg = format!(
                    "Service '{}' is not declared in '{}' (available: {})",
                    service,
                    manifest.manifest_path().display(),
                    available.join(", ")
                );
                print_error_and_exit(&msg, json);
            }

            let shared = match resolve_shared_flag(shared) {
                Ok(val) => val,
                Err(e) => print_error_and_exit(&e, json),
            };

            let state_dir = resolve_project_state_dir(registry, &manifest, shared);
            let runtime = ServiceRuntime::new(state_dir);
            let logs = match runtime.read_logs(
                &service,
                LogReadOptions {
                    max_lines: lines,
                    max_bytes: bytes,
                },
            ) {
                Ok(logs) => logs,
                Err(e) => print_error_and_exit(&e.to_string(), json),
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&logs).unwrap());
                return;
            }

            for line in &logs.lines {
                println!("{}", line);
            }
        }
    }
}

fn load_manifest_or_exit(file: Option<&Path>, json: bool) -> Manifest {
    let result = match file {
        Some(path) => Manifest::load(path),
        None => {
            let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            Manifest::load_from_dir(&cwd)
        }
    };
    match result {
        Ok(manifest) => manifest,
        Err(e) => print_error_and_exit(&e.to_string(), json),
    }
}

fn select_services_or_exit(manifest: &Manifest, requested: &[String], json: bool) -> Vec<String> {
    match select_services(manifest, requested) {
        Ok(list) => list,
        Err(e) => print_error_and_exit(&e, json),
    }
}

fn select_services(manifest: &Manifest, requested: &[String]) -> Result<Vec<String>, String> {
    if requested.is_empty() {
        return Ok(manifest.service_ids().map(str::to_string).collect());
    }

    let mut seen = HashSet::with_capacity(requested.len());
    let mut selected = Vec::with_capacity(requested.len());
    for id in requested {
        if manifest.service(id).is_none() {
            let available: Vec<&str> = manifest.service_ids().collect();
            return Err(format!(
                "Service '{}' is not declared in '{}' (available: {})",
                id,
                manifest.manifest_path().display(),
                available.join(", ")
            ));
        }
        if !seen.insert(id.as_str()) {
            return Err(format!("Duplicate service selector '{}'", id));
        }
        selected.push(id.clone());
    }
    Ok(selected)
}

fn build_service_preferences(
    manifest: &Manifest,
    selected: &[String],
) -> BTreeMap<String, Option<u16>> {
    let mut map = BTreeMap::new();
    for id in selected {
        if let Some(svc) = manifest.service(id) {
            map.insert(id.clone(), svc.preferred_port());
        }
    }
    map
}

fn build_process_specs(
    manifest: &Manifest,
    selected: &[String],
    allocation: &portctl::project_ports::ProjectPortAllocation,
) -> Result<Vec<ProcessSpec>, String> {
    let mut specs = Vec::with_capacity(selected.len());
    for id in selected {
        let svc = manifest
            .service(id)
            .ok_or_else(|| format!("Service '{}' missing from manifest", id))?;
        let assigned = allocation
            .services
            .get(id)
            .ok_or_else(|| format!("Missing allocated port for service '{}'", id))?;
        specs.push(build_process_spec(svc, assigned.port));
    }
    Ok(specs)
}

fn build_process_spec(svc: &ServiceSpec, port: u16) -> ProcessSpec {
    let mut env_map = svc.env().clone();
    env_map.insert(svc.port_env().to_string(), port.to_string());
    ProcessSpec {
        service_id: svc.id().to_string(),
        command: svc.command().to_vec(),
        cwd: svc.resolved_cwd().to_path_buf(),
        env: env_map,
        port,
    }
}

fn resolve_project_state_base(registry: &PortRegistry) -> PathBuf {
    if let Ok(state_dir) = env::var("PORTCTL_STATE_DIR") {
        let trimmed = state_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("projects");
        }
    }
    if let Ok(config_dir) = env::var("PORTCTL_CONFIG_DIR") {
        if !config_dir.trim().is_empty() {
            return registry.config_dir.join("projects");
        }
    }
    if let Ok(xdg_state) = env::var("XDG_STATE_HOME") {
        let trimmed = xdg_state.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("portctl").join("projects");
        }
    }
    registry.config_dir.join("projects")
}

fn resolve_project_state_dir(
    registry: &PortRegistry,
    manifest: &Manifest,
    shared: bool,
) -> PathBuf {
    let base = resolve_project_state_base(registry);
    let scope_id = compute_project_scope_id(manifest, shared);
    base.join(format!("proj-{}", scope_id))
}

fn compute_project_scope_id(manifest: &Manifest, shared: bool) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"portctl-project-state-v1\0");

    if let Some(wt) = detect_worktree(manifest.project_root()) {
        let manifest_rel = manifest
            .manifest_path()
            .strip_prefix(&wt.root)
            .unwrap_or_else(|_| manifest.manifest_path());
        if shared || !wt.is_linked {
            hasher.update(b"git-shared\0");
            hasher.update(wt.common_dir.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            hasher.update(manifest_rel.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            hasher.update(manifest.project().as_bytes());
        } else {
            hasher.update(b"git-linked\0");
            hasher.update(wt.common_dir.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            hasher.update(wt.id.as_bytes());
            hasher.update(b"\0");
            hasher.update(manifest_rel.to_string_lossy().as_bytes());
            hasher.update(b"\0");
            hasher.update(manifest.project().as_bytes());
        }
    } else {
        hasher.update(b"non-git\0");
        hasher.update(manifest.manifest_path().to_string_lossy().as_bytes());
        hasher.update(b"\0");
        hasher.update(manifest.project().as_bytes());
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    hex
}

fn print_error_and_exit(err: &str, json: bool) -> ! {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "error",
                "error": err
            }))
            .unwrap()
        );
    } else {
        eprintln!("{} {}", "❌ Error:".bold().red(), err);
    }
    process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn run_git(dir: &Path, args: &[&str]) {
        let mut cmd = Command::new("git");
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
        let out = cmd.args(args).current_dir(dir).output().expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_project_scope_id_consistent_across_shared_and_worktrees() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Non-Git directory: --shared is a no-op and maps to identical state scope.
        let non_git = tmp.path().join("plain");
        fs::create_dir_all(&non_git).unwrap();
        let manifest_content =
            "project = \"demo\"\n[services.api]\ncommand = [\"node\", \"a.js\"]\n";
        fs::write(non_git.join("portctl.toml"), manifest_content).unwrap();
        let non_git_manifest = Manifest::load_from_dir(&non_git).unwrap();
        assert_eq!(
            compute_project_scope_id(&non_git_manifest, false),
            compute_project_scope_id(&non_git_manifest, true)
        );

        // 2. Git primary + linked worktree: primary(false) == primary(true) == linked(true) != linked(false).
        let primary = tmp.path().join("repo");
        let linked = tmp.path().join("repo-wt");
        fs::create_dir_all(&primary).unwrap();
        run_git(&primary, &["init", "-b", "main"]);
        run_git(&primary, &["config", "user.email", "test@example.com"]);
        run_git(&primary, &["config", "user.name", "Test"]);
        fs::write(primary.join("portctl.toml"), manifest_content).unwrap();
        run_git(&primary, &["add", "portctl.toml"]);
        run_git(&primary, &["commit", "-m", "init"]);
        run_git(
            &primary,
            &["worktree", "add", "-b", "feat", linked.to_str().unwrap()],
        );

        let primary_manifest = Manifest::load_from_dir(&primary).unwrap();
        let linked_manifest = Manifest::load_from_dir(&linked).unwrap();

        let p_default = compute_project_scope_id(&primary_manifest, false);
        let p_shared = compute_project_scope_id(&primary_manifest, true);
        let l_default = compute_project_scope_id(&linked_manifest, false);
        let l_shared = compute_project_scope_id(&linked_manifest, true);

        assert_eq!(p_default, p_shared);
        assert_eq!(p_default, l_shared);
        assert_ne!(p_default, l_default);
    }
}
