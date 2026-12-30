use clap::{Parser, Subcommand};
use colored::Colorize;
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, Color, Row, Table};
use std::env;
use std::fs;
use std::process;

use portctl::allocator::{AllocationResult, PortAllocator};
use portctl::detector::{detect_project_name, get_machine_node_id};
use portctl::doctor::DoctorEngine;
use portctl::killer::kill_target;
use portctl::probe::{probe_port, wait_for_port, SocketProbe};
use portctl::registry::PortRegistry;
use portctl::runner::execute_with_port;
use portctl::tunnel::{is_valid_rfc1123_domain, ExpectedAllocation, ExposeResult, TunnelManager};

#[derive(Parser)]
#[command(name = "portctl", author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List all registered ports and active process socket statuses
    List {
        /// Output results in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Get allocated port for an app (defaults to current project directory)
    Get {
        /// App or service name
        app_name: Option<String>,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Allocate a new port or register a fixed service
    Assign {
        /// App or service name (defaults to current project directory)
        app_name: Option<String>,

        /// Register a fixed port number (for 3rd-party or static services)
        #[arg(short, long)]
        fixed: Option<u16>,

        /// Scope: local (machine-local) or global (canonical-global)
        #[arg(short, long, default_value = "global")]
        scope: String,

        /// Associated Cloudflare Tunnel subdomain
        #[arg(short, long)]
        domain: Option<String>,

        /// Description of the service
        #[arg(long)]
        desc: Option<String>,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Inspect socket status and process owning a port or app
    Check {
        /// Target port number or application name (defaults to current directory)
        target: Option<String>,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Expose an application to the Internet via Cloudflare Tunnel
    Expose {
        /// Application name
        app_name: String,

        /// Public domain name (e.g. app.example.com)
        #[arg(short, long)]
        domain: String,

        /// Bypass security blacklist check for sensitive ports
        #[arg(long)]
        force: bool,
    },

    /// Remove an application's ingress rule from Cloudflare Tunnel
    Unexpose {
        /// Application name
        app_name: String,

        /// Optional domain name override to unbind
        #[arg(short, long)]
        domain: Option<String>,
    },

    /// Gracefully terminate process occupying a port or assigned to an app
    Kill {
        /// Target port number or application name
        target: String,

        /// Bypass security guardrail for sensitive ports or root processes
        #[arg(long)]
        force: bool,
    },

    /// Rename a registered application while preserving its allocated port and tunnel
    Rename {
        /// Current application name
        old_name: String,

        /// New application name
        new_name: String,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Remove an application registration and release its allocated port
    #[command(alias = "remove")]
    Delete {
        /// Application name to unregister
        app_name: String,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Run comprehensive system health check and diagnostics
    Doctor {
        /// Automatically repair detected file permissions and sync issues
        #[arg(long)]
        fix: bool,

        /// Output diagnostic report in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Wait until a port or application service is listening and ready
    Wait {
        /// Target port number or application name (defaults to current project directory)
        target: Option<String>,

        /// Verification mode: tcp (default) or http
        #[arg(short, long, default_value = "tcp")]
        mode: String,

        /// Maximum seconds to wait before timeout (default: 30)
        #[arg(short, long, default_value_t = 30)]
        timeout: u64,

        /// Polling interval in milliseconds (default: 250)
        #[arg(short, long, default_value_t = 250)]
        interval: u64,

        /// Expected HTTP request path for http mode (default: "/")
        #[arg(long, default_value = "/")]
        path: String,

        /// Output results in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Generate shell completion scripts for bash, zsh, fish, etc.
    Completion {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Generate or update PORT environment variable
    Env {
        /// Write or update PORT in .env or .env.local file
        #[arg(short, long)]
        write: bool,

        /// Print shell export command (export PORT=xxxx)
        #[arg(short, long)]
        export: bool,
    },

    /// Execute any command with $PORT injected into environment
    Run {
        /// Command to execute (e.g. npm run dev, cargo run, python -m http.server)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Sync port registry with local disk and system state
    Sync,
}

impl Commands {
    fn wants_json(&self) -> bool {
        match self {
            Commands::List { json }
            | Commands::Get { json, .. }
            | Commands::Assign { json, .. }
            | Commands::Check { json, .. }
            | Commands::Rename { json, .. }
            | Commands::Delete { json, .. }
            | Commands::Doctor { json, .. }
            | Commands::Wait { json, .. } => *json,
            Commands::Expose { .. }
            | Commands::Unexpose { .. }
            | Commands::Kill { .. }
            | Commands::Completion { .. }
            | Commands::Env { .. }
            | Commands::Run { .. }
            | Commands::Sync => false,
        }
    }
}

fn main() {
    let cli = Cli::parse();

    if let Commands::Completion { shell } = cli.command {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let bin_name = cmd.get_name().to_string();
        clap_complete::generate(shell, &mut cmd, bin_name, &mut std::io::stdout());
        return;
    }

    let wants_json = cli.command.wants_json();
    let registry = PortRegistry::new();
    let initial_merged = match registry.try_get_all_merged() {
        Ok(items) => items,
        Err(e) => {
            if wants_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": "error",
                        "error": e
                    }))
                    .unwrap()
                );
            } else {
                eprintln!("{} {}", "Error:".bold().red(), e);
            }
            process::exit(1);
        }
    };

    match cli.command {
        Commands::List { json } => {
            let all = initial_merged;
            let node_id = get_machine_node_id();

            if json {
                if let Ok(serialized) = serde_json::to_string_pretty(&all) {
                    println!("{}", serialized);
                }
                return;
            }

            println!(
                "\n📌 {} (Node: {})\n",
                "PORTCTL REGISTRY".bold(),
                node_id.cyan().bold()
            );

            let mut table = Table::new();
            table
                .load_style(UTF8_FULL.with_rounded_corners())
                .set_header(vec![
                    Cell::new("Service / App Name").fg(Color::Cyan),
                    Cell::new("Port").fg(Color::Yellow),
                    Cell::new("Scope").fg(Color::White),
                    Cell::new("Status").fg(Color::Green),
                    Cell::new("Ingress Domain / Tunnel").fg(Color::Blue),
                ]);

            for item in all {
                let probe = probe_port(item.port);
                let status_cell = if probe.is_listening {
                    Cell::new(format!(
                        "ON (PID {})",
                        probe.pid.unwrap_or_else(|| "?".to_string())
                    ))
                    .fg(Color::Green)
                } else {
                    Cell::new("OFFLINE").fg(Color::DarkGrey)
                };

                let tunnel_cell = match item.tunnel {
                    Some(ref t) => Cell::new(format!("🔗 {}", t)).fg(Color::Blue),
                    None => Cell::new("-").fg(Color::DarkGrey),
                };

                table.add_row(Row::from(vec![
                    Cell::new(item.name).fg(Color::White),
                    Cell::new(item.port.to_string()).fg(Color::Yellow),
                    Cell::new(item.scope).fg(Color::Cyan),
                    status_cell,
                    tunnel_cell,
                ]));
            }

            println!("{}\n", table);
        }

        Commands::Get { app_name, json } => {
            let cwd = env::current_dir().unwrap_or_default();
            let target_name = app_name.unwrap_or_else(|| detect_project_name(&cwd));

            if let Some(entry) = registry.find_by_name(&target_name) {
                if json {
                    if let Ok(serialized) = serde_json::to_string_pretty(&entry) {
                        println!("{}", serialized);
                    }
                } else {
                    println!("{}", entry.port);
                }
            } else {
                let err_msg = format!(
                    "No port configuration found for '{}'. Run 'portctl assign' to allocate one.",
                    target_name
                );
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "status": "error",
                            "app_name": target_name,
                            "error": err_msg
                        }))
                        .unwrap()
                    );
                } else {
                    eprintln!("{} {}", "Error:".bold().red(), err_msg);
                }
                process::exit(1);
            }
        }

        Commands::Assign {
            app_name,
            fixed,
            scope,
            domain,
            desc,
            json,
        } => {
            let cwd = env::current_dir().unwrap_or_default();
            let target_name = app_name.unwrap_or_else(|| detect_project_name(&cwd));

            if let Some(ref d) = domain {
                if !is_valid_rfc1123_domain(d) {
                    let err_msg = format!("Domain '{}' is invalid according to RFC 1123.", d);
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": "error",
                                "app_name": target_name,
                                "error": err_msg
                            }))
                            .unwrap()
                        );
                    } else {
                        eprintln!(
                            "{} {}",
                            "❌ Tunnel configuration failed:".bold().red(),
                            err_msg
                        );
                    }
                    process::exit(1);
                }
            }

            let allocator = PortAllocator::new(&registry);
            match allocator.allocate(
                &target_name,
                fixed,
                Some(&scope),
                None,
                desc.as_deref(),
                None,
            ) {
                Ok(result) => {
                    if let Some(ref d) = domain {
                        if !json {
                            if result.is_new {
                                println!(
                                    "✅ Successfully allocated for '{}': Port {}",
                                    target_name.cyan(),
                                    result.port.to_string().bold().green()
                                );
                            } else {
                                println!(
                                    "ℹ️ '{}' already assigned: Port {}",
                                    target_name.cyan(),
                                    result.port.to_string().bold().green()
                                );
                            }
                            println!("Configuring Cloudflare Tunnel for {}...", d);
                        }

                        let tunnel = TunnelManager::new(&registry);
                        let expected = ExpectedAllocation::from_entry(&result.entry);
                        match tunnel.expose_expected(&target_name, d, false, &expected) {
                            Ok(expose_res) => {
                                if json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&build_assign_exposed_json(
                                            &result,
                                            d,
                                            &expose_res,
                                        ))
                                        .unwrap()
                                    );
                                } else {
                                    println!("✅ Successfully exposed!");
                                    println!("   Public URL  : {}", expose_res.url.bold().blue());
                                    println!(
                                        "   Local Target: http://localhost:{}",
                                        expose_res.port
                                    );
                                }
                            }
                            Err(e) => {
                                let partial_change = if result.is_new {
                                    format!(
                                        "allocated port {} for '{}' in registry",
                                        result.port, target_name
                                    )
                                } else {
                                    format!(
                                        "kept existing port {} for '{}' in registry",
                                        result.port, target_name
                                    )
                                };
                                let full_err = if result.is_new {
                                    format!(
                                        "Port {} was allocated for '{}' in registry, but Cloudflare Tunnel setup for '{}' failed: {}",
                                        result.port, target_name, d, e
                                    )
                                } else {
                                    format!(
                                        "Existing port {} for '{}' was kept in registry, but Cloudflare Tunnel setup for '{}' failed: {}",
                                        result.port, target_name, d, e
                                    )
                                };
                                if json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&serde_json::json!({
                                            "status": "error",
                                            "name": result.entry.name,
                                            "port": result.port,
                                            "is_new": result.is_new,
                                            "scope": result.entry.scope,
                                            "tunnel": result.entry.tunnel,
                                            "partial_changes": [partial_change],
                                            "error": full_err
                                        }))
                                        .unwrap()
                                    );
                                } else {
                                    eprintln!(
                                        "{} {}",
                                        "❌ Tunnel configuration failed:".bold().red(),
                                        full_err
                                    );
                                }
                                process::exit(1);
                            }
                        }
                    } else if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": "success",
                                "name": result.entry.name,
                                "port": result.port,
                                "is_new": result.is_new,
                                "scope": result.entry.scope,
                                "tunnel": result.entry.tunnel,
                                "description": result.entry.description
                            }))
                            .unwrap()
                        );
                    } else if result.is_new {
                        println!(
                            "✅ Successfully allocated for '{}': Port {}",
                            target_name.cyan(),
                            result.port.to_string().bold().green()
                        );
                    } else {
                        println!(
                            "ℹ️ '{}' already assigned: Port {}",
                            target_name.cyan(),
                            result.port.to_string().bold().green()
                        );
                    }
                }
                Err(e) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": "error",
                                "app_name": target_name,
                                "error": e
                            }))
                            .unwrap()
                        );
                    } else {
                        eprintln!("{} {}", "❌ Port allocation failed:".bold().red(), e);
                    }
                    process::exit(1);
                }
            }
        }

        Commands::Check { target, json } => {
            let cwd = env::current_dir().unwrap_or_default();
            let (port, target_name) = match target {
                None => {
                    let name = detect_project_name(&cwd);
                    let p = registry.find_by_name(&name).map(|e| e.port);
                    (p, Some(name))
                }
                Some(t) => {
                    if let Ok(p) = t.parse::<u16>() {
                        (Some(p), None)
                    } else {
                        let p = registry.find_by_name(&t).map(|e| e.port);
                        (p, Some(t))
                    }
                }
            };

            let port = match port {
                Some(p) => p,
                None => {
                    let missing_target = target_name.unwrap_or_else(|| "unknown".to_string());
                    let err_msg =
                        format!("Target '{}' not found in port registry.", missing_target);
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": "error",
                                "target": missing_target,
                                "error": err_msg
                            }))
                            .unwrap()
                        );
                    } else {
                        eprintln!("{} {}", "Error:".bold().red(), err_msg);
                    }
                    process::exit(1);
                }
            };

            let entry = registry.find_by_port(port);
            let probe = probe_port(port);

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "port": port,
                        "registered": entry.is_some(),
                        "registry": entry,
                        "is_listening": probe.is_listening,
                        "pid": probe.pid,
                        "command": probe.command,
                        "user": probe.user,
                        "listeners": probe.listeners
                    }))
                    .unwrap()
                );
                return;
            }

            println!(
                "\n🔍 Socket Inspection for Port {}:",
                port.to_string().bold().yellow()
            );
            if let Some(entry) = entry {
                println!(
                    "- Registry: Claimed by '{}' (Scope: {})",
                    entry.name.cyan(),
                    entry.scope
                );
            } else {
                println!("- Registry: Not registered.");
            }

            if probe.is_listening {
                println!("- Status: {}", "LISTENING".bold().green());
                for line in format_probe_listeners(&probe) {
                    println!("{}", line);
                }
            } else {
                println!(
                    "- Status: {}",
                    "PORT IS IDLE (No process listening)".dimmed()
                );
            }
            println!();
        }

        Commands::Expose {
            app_name,
            domain,
            force,
        } => {
            println!(
                "🚀 Exposing '{}' to {}...",
                app_name.cyan(),
                domain.bold().green()
            );
            let tunnel = TunnelManager::new(&registry);
            match tunnel.expose(&app_name, &domain, force) {
                Ok(res) => {
                    println!("✅ Successfully exposed!");
                    println!("   Public URL  : {}", res.url.bold().blue());
                    println!("   Local Target: http://localhost:{}", res.port);
                }
                Err(e) => {
                    eprintln!("{} {}", "❌ Ingress failed:".bold().red(), e);
                    process::exit(1);
                }
            }
        }

        Commands::Unexpose { app_name, domain } => {
            println!(
                "🧹 Removing tunnel ingress rule for '{}'...",
                app_name.cyan()
            );
            let tunnel = TunnelManager::new(&registry);
            match tunnel.unexpose(&app_name, domain.as_deref()) {
                Ok(res) => {
                    println!(
                        "✅ Successfully unexposed '{}'!",
                        res.app_name.bold().green()
                    );
                    if let Some(d) = res.domain {
                        println!("   Revoked Domain: {}", d.dimmed());
                    }
                    println!("   Port Released : {}", res.port);
                    println!("   Rules Removed : {}", res.rules_removed);
                }
                Err(e) => {
                    eprintln!("{} {}", "❌ Unexpose failed:".bold().red(), e);
                    process::exit(1);
                }
            }
        }

        Commands::Kill { target, force } => {
            println!("🔍 Investigating target '{}'...", target.cyan());
            match kill_target(&registry, &target, force) {
                Ok(res) => {
                    if res.socket_released {
                        println!("✅ {}", res.message.bold().green());
                    } else if res.in_time_wait {
                        println!("⏳ {}", res.message.bold().yellow());
                    } else {
                        println!("⚠️ {}", res.message.bold().yellow());
                    }
                }
                Err(e) => {
                    eprintln!("{} {}", "❌ Kill failed:".bold().red(), e);
                    process::exit(1);
                }
            }
        }

        Commands::Rename {
            old_name,
            new_name,
            json,
        } => match registry.rename_app(&old_name, &new_name) {
            Ok(item) => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "success",
                            "action": "rename",
                            "old_name": old_name,
                            "new_name": item.name,
                            "port": item.port,
                            "tunnel": item.tunnel
                        })
                    );
                } else {
                    println!(
                        "{} Renamed '{}' -> '{}' (port {} preserved)",
                        "✅".green(),
                        old_name.cyan(),
                        item.name.bold().green(),
                        item.port.to_string().yellow()
                    );
                }
            }
            Err(e) => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "error",
                            "error": e
                        })
                    );
                } else {
                    eprintln!("{} {}", "❌ Error:".bold().red(), e);
                }
                process::exit(1);
            }
        },

        Commands::Delete { app_name, json } => match registry.delete_app(&app_name) {
            Ok(Some(item)) => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "success",
                            "action": "delete",
                            "app_name": item.name,
                            "released_port": item.port
                        })
                    );
                } else {
                    println!(
                        "{} Removed application '{}' (released port {})",
                        "✅".green(),
                        item.name.cyan(),
                        item.port.to_string().yellow()
                    );
                }
            }
            Ok(None) => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "error",
                            "error": format!("Application '{}' not found in registry", app_name)
                        })
                    );
                } else {
                    eprintln!(
                        "{} Application '{}' not found in registry",
                        "❌".red(),
                        app_name
                    );
                }
                process::exit(1);
            }
            Err(e) => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "error",
                            "error": e
                        })
                    );
                } else {
                    eprintln!("{} {}", "❌ Error:".bold().red(), e);
                }
                process::exit(1);
            }
        },

        Commands::Doctor { fix, json } => {
            let engine = DoctorEngine::new(&registry);
            let report = engine.diagnose(fix);
            let has_failed_repair = fix
                && report
                    .issues
                    .iter()
                    .any(|i| i.severity == "ERROR" && !i.fixed);

            if json {
                if let Ok(serialized) = serde_json::to_string_pretty(&report) {
                    println!("{}", serialized);
                }
                if has_failed_repair {
                    process::exit(1);
                }
                return;
            }

            println!("\n🩺 {}", "PORTCTL SYSTEM DIAGNOSTIC REPORT".bold());
            println!("{}\n", "─".repeat(50).dimmed());

            if report.issues.is_empty() {
                println!(
                    "✅ {}",
                    "Everything looks healthy! No issues detected."
                        .bold()
                        .green()
                );
            } else {
                for issue in &report.issues {
                    let badge = match issue.severity.as_str() {
                        "ERROR" => "❌ [ERROR]".bold().red(),
                        "WARNING" => "⚠️  [WARN] ".bold().yellow(),
                        _ => "ℹ️  [INFO] ".bold().cyan(),
                    };
                    let fix_status = if issue.fixed {
                        " [REPAIRED]".green().bold()
                    } else if issue.fixable {
                        if fix {
                            " [REPAIR FAILED]".red().bold()
                        } else {
                            " (Run 'portctl doctor --fix' to repair)".dimmed()
                        }
                    } else {
                        "".normal()
                    };
                    println!(
                        "{} {}: {}{}",
                        badge,
                        issue.category.bold(),
                        issue.description,
                        fix_status
                    );
                }
            }

            println!(
                "\nSummary: {} issue(s) detected ({} fixed).",
                report.total_issues, report.fixed_count
            );
            if !report.is_healthy && !fix {
                println!(
                    "{}",
                    "Run 'portctl doctor --fix' to automatically resolve fixable issues.".dimmed()
                );
            }
            println!();

            if has_failed_repair {
                process::exit(1);
            }
        }

        Commands::Wait {
            target,
            mode,
            timeout,
            interval,
            path,
            json,
        } => {
            let (port, display_name) = match target {
                Some(ref t) => {
                    if let Ok(p) = t.parse::<u16>() {
                        (p, format!("port {}", p))
                    } else if let Some(entry) = registry.find_by_name(t) {
                        (entry.port, format!("app '{}'", t))
                    } else {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "status": "error",
                                    "error": format!("App '{}' not found in registry", t)
                                })
                            );
                        } else {
                            eprintln!("{} App '{}' not found in registry", "❌".red(), t);
                        }
                        process::exit(1);
                    }
                }
                None => {
                    let cwd = env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
                    let detected_name = detect_project_name(&cwd);
                    if let Some(entry) = registry.find_by_name(&detected_name) {
                        (entry.port, format!("app '{}'", detected_name))
                    } else {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "status": "error",
                                    "error": format!("Current directory '{}' not found in registry", detected_name)
                                })
                            );
                        } else {
                            eprintln!(
                                "{} Current directory '{}' not registered in portctl",
                                "❌".red(),
                                detected_name
                            );
                        }
                        process::exit(1);
                    }
                }
            };

            if !json {
                println!(
                    "⏳ Waiting for {} on port {} (mode: {}, timeout: {}s)...",
                    display_name.cyan(),
                    port.to_string().yellow(),
                    mode.bold(),
                    timeout
                );
            }

            match wait_for_port(port, &mode, &path, timeout, interval) {
                Ok(res) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "status": "ready",
                                "port": res.port,
                                "mode": res.mode,
                                "ready": res.ready,
                                "elapsed_ms": res.elapsed_ms
                            })
                        );
                    } else {
                        println!(
                            "{} {} on port {} is ready (took {}ms)",
                            "✓".green().bold(),
                            display_name,
                            port.to_string().yellow(),
                            res.elapsed_ms
                        );
                    }
                    process::exit(0);
                }
                Err(e) => {
                    if json {
                        match &e {
                            portctl::probe::WaitError::Timeout {
                                port: err_port,
                                timeout_secs,
                                elapsed_ms,
                            } => {
                                println!(
                                    "{}",
                                    serde_json::json!({
                                        "status": "timeout",
                                        "port": err_port,
                                        "mode": mode,
                                        "ready": false,
                                        "timeout_secs": timeout_secs,
                                        "elapsed_ms": elapsed_ms,
                                        "error": e.to_string()
                                    })
                                );
                            }
                            portctl::probe::WaitError::InvalidMode(_) => {
                                println!(
                                    "{}",
                                    serde_json::json!({
                                        "status": "error",
                                        "port": port,
                                        "mode": mode,
                                        "error": e.to_string()
                                    })
                                );
                            }
                        }
                    } else {
                        eprintln!("{} {}", "✗".red().bold(), e);
                    }
                    process::exit(1);
                }
            }
        }

        Commands::Completion { .. } => {
            unreachable!("completion handled before registry initialization");
        }

        Commands::Env { write, export } => {
            let cwd = env::current_dir().unwrap_or_default();
            let app_name = detect_project_name(&cwd);

            let port = match registry.find_by_name(&app_name) {
                Some(entry) => entry.port,
                None => {
                    let allocator = PortAllocator::new(&registry);
                    match allocator.allocate(&app_name, None, None, None, None, None) {
                        Ok(res) => res.port,
                        Err(e) => {
                            eprintln!("Failed to allocate port: {}", e);
                            process::exit(1);
                        }
                    }
                }
            };

            if export {
                println!("export PORT={}", port);
                return;
            }

            if write {
                let is_next = cwd.join("next.config.js").exists()
                    || cwd.join("next.config.mjs").exists()
                    || cwd.join("next.config.ts").exists();

                let env_filename = if is_next { ".env.local" } else { ".env" };
                let env_path = cwd.join(env_filename);

                let mut content = match fs::symlink_metadata(&env_path) {
                    Ok(_) => match fs::read_to_string(&env_path) {
                        Ok(existing) => existing,
                        Err(e) => {
                            eprintln!("Failed to read existing {}: {}", env_filename, e);
                            process::exit(1);
                        }
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                    Err(e) => {
                        eprintln!("Failed to inspect {}: {}", env_filename, e);
                        process::exit(1);
                    }
                };

                let port_re = regex::Regex::new(r"(?m)^PORT=.*").unwrap();
                if port_re.is_match(&content) {
                    content = port_re
                        .replace(&content, format!("PORT={}", port))
                        .to_string();
                } else if !content.trim().is_empty() {
                    content = format!("{}\nPORT={}\n", content.trim(), port);
                } else {
                    content = format!("PORT={}\n", port);
                }

                if let Err(e) = fs::write(&env_path, content) {
                    eprintln!("Failed to write {}: {}", env_filename, e);
                    process::exit(1);
                }

                println!(
                    "✅ Updated {}: PORT={} (for '{}')",
                    env_filename,
                    port.to_string().bold().green(),
                    app_name.cyan()
                );
                return;
            }

            println!("PORT={}", port);
        }

        Commands::Run { command } => match execute_with_port(&registry, None, &command) {
            Ok(code) => process::exit(code),
            Err(e) => {
                eprintln!("{} {}", "❌ Error:".bold().red(), e);
                process::exit(1);
            }
        },

        Commands::Sync => {
            if let Err(e) = registry.sync_ports_json() {
                eprintln!("{} {}", "Failed to sync:".bold().red(), e);
                process::exit(1);
            }
            println!("✅ Successfully synchronized registry and ports.json");
        }
    }
}

fn build_assign_exposed_json(
    result: &AllocationResult,
    domain: &str,
    expose_res: &ExposeResult,
) -> serde_json::Value {
    serde_json::json!({
        "status": "success",
        "name": result.entry.name,
        "port": expose_res.port,
        "is_new": result.is_new,
        "scope": result.entry.scope,
        "tunnel": domain,
        "url": expose_res.url,
        "description": result.entry.description
    })
}

fn non_empty_or_unknown(val: &str) -> &str {
    if val.trim().is_empty() {
        "?"
    } else {
        val
    }
}

fn format_probe_listeners(probe: &SocketProbe) -> Vec<String> {
    let mut lines = Vec::new();
    if !probe.listeners.is_empty() {
        if probe.listeners.len() == 1 {
            let listener = &probe.listeners[0];
            lines.push(format!(
                "  • Process: {}",
                non_empty_or_unknown(&listener.command)
            ));
            lines.push(format!(
                "  • PID:     {}",
                non_empty_or_unknown(&listener.pid)
            ));
            lines.push(format!(
                "  • User:    {}",
                non_empty_or_unknown(&listener.user)
            ));
            if !listener.address.trim().is_empty() {
                lines.push(format!("  • Address: {}", listener.address));
            }
        } else {
            lines.push(format!("  • Listeners ({}):", probe.listeners.len()));
            for (idx, listener) in probe.listeners.iter().enumerate() {
                lines.push(format!("    [{}]", idx + 1));
                lines.push(format!(
                    "      • Process: {}",
                    non_empty_or_unknown(&listener.command)
                ));
                lines.push(format!(
                    "      • PID:     {}",
                    non_empty_or_unknown(&listener.pid)
                ));
                lines.push(format!(
                    "      • User:    {}",
                    non_empty_or_unknown(&listener.user)
                ));
                if !listener.address.trim().is_empty() {
                    lines.push(format!("      • Address: {}", listener.address));
                }
            }
        }
    } else {
        lines.push(format!(
            "  • Process: {}",
            probe.command.as_deref().unwrap_or("?")
        ));
        lines.push(format!(
            "  • PID:     {}",
            probe.pid.as_deref().unwrap_or("?")
        ));
        lines.push(format!(
            "  • User:    {}",
            probe.user.as_deref().unwrap_or("?")
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use portctl::probe::Listener;

    #[test]
    fn test_format_probe_listeners_shows_all_listeners() {
        let probe = SocketProbe {
            is_listening: true,
            pid: None,
            command: None,
            user: None,
            listeners: vec![
                Listener {
                    pid: "101".to_string(),
                    command: "node".to_string(),
                    user: "alice".to_string(),
                    address: "127.0.0.1:4000".to_string(),
                },
                Listener {
                    pid: "202".to_string(),
                    command: "python3".to_string(),
                    user: "bob".to_string(),
                    address: "[::1]:4000".to_string(),
                },
            ],
        };

        let rendered = format_probe_listeners(&probe).join("\n");
        assert!(rendered.contains("Listeners (2):"));
        assert!(rendered.contains("node"));
        assert!(rendered.contains("101"));
        assert!(rendered.contains("alice"));
        assert!(rendered.contains("127.0.0.1:4000"));
        assert!(rendered.contains("python3"));
        assert!(rendered.contains("202"));
        assert!(rendered.contains("bob"));
        assert!(rendered.contains("[::1]:4000"));
    }

    #[test]
    fn test_build_assign_exposed_json_uses_exposed_port() {
        let result = AllocationResult {
            port: 4510,
            is_new: true,
            entry: portctl::registry::MergedPortItem {
                name: "demo-app".to_string(),
                port: 4510,
                scope: "canonical-global".to_string(),
                entry_type: "custom".to_string(),
                tunnel: None,
                repo: "Local Only".to_string(),
                description: "demo".to_string(),
            },
        };
        let expose_res = ExposeResult {
            url: "https://demo.example.com".to_string(),
            port: 4599,
        };

        let payload = build_assign_exposed_json(&result, "demo.example.com", &expose_res);
        assert_eq!(payload["status"], "success");
        assert_eq!(payload["name"], "demo-app");
        assert_eq!(payload["port"], 4599);
        assert_eq!(payload["is_new"], true);
        assert_eq!(payload["scope"], "canonical-global");
        assert_eq!(payload["tunnel"], "demo.example.com");
        assert_eq!(payload["url"], "https://demo.example.com");
        assert_eq!(payload["description"], "demo");
    }
}
