use serde_yaml::{Mapping, Value};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::constants::{
    get_sensitive_ports, get_system_tunnel_config_path, get_tunnel_config_path,
};
use crate::registry::PortRegistry;

#[derive(Debug, Clone)]
pub struct ExposeResult {
    pub url: String,
    pub port: u16,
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
    if system_config_path == tunnel_config_path || !system_config_path.exists() {
        return Ok(());
    }

    let args = vec![
        OsString::from("cp"),
        tunnel_config_path.as_os_str().to_os_string(),
        system_config_path.as_os_str().to_os_string(),
    ];

    let output = runner.run("sudo", &args).map_err(|e| {
        format_partial_failure(
            &format!(
                "Failed to execute 'sudo cp' to copy tunnel config to '{}': {}",
                system_config_path.display(),
                e
            ),
            completed_changes,
        )
    })?;

    if !output.status.success() {
        return Err(format_partial_failure(
            &format_command_failure(
                &format!(
                    "Copying tunnel config to '{}'",
                    system_config_path.display()
                ),
                &output,
            ),
            completed_changes,
        ));
    }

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

pub struct TunnelManager<'a> {
    registry: &'a PortRegistry,
}

impl<'a> TunnelManager<'a> {
    pub fn new(registry: &'a PortRegistry) -> Self {
        Self { registry }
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

    fn expose_with(
        &self,
        app_name: &str,
        domain: &str,
        force: bool,
        tunnel_config_path: &Path,
        system_config_path: &Path,
        runner: &dyn CommandRunner,
    ) -> Result<ExposeResult, String> {
        // 1. Validate RFC 1123 domain
        if !is_valid_rfc1123_domain(domain) {
            return Err(format!(
                "Domain '{}' is invalid according to RFC 1123.",
                domain
            ));
        }

        // 2. Fetch port entry from registry
        let entry = self.registry.find_by_name(app_name).ok_or_else(|| {
            format!(
                "Application '{}' is not registered. Run 'portctl assign' first.",
                app_name
            )
        })?;

        let port = entry.port;

        // 3. Security guardrail: blacklist check
        let sensitive = get_sensitive_ports();
        if sensitive.contains(&port) && !force {
            return Err(format!(
                "[SECURITY GUARDRAIL] Port {} is in the sensitive/database/debug blacklist and cannot be exposed to the Internet! Use --force if you intentionally wish to proceed.",
                port
            ));
        }

        if !tunnel_config_path.exists() {
            return Err(format!(
                "Cloudflare Tunnel config file not found at: {:?}",
                tunnel_config_path
            ));
        }

        // 4. Parse YAML
        let raw_yaml = fs::read_to_string(tunnel_config_path)
            .map_err(|e| format!("Failed to read tunnel config: {}", e))?;

        let mut doc: Value =
            serde_yaml::from_str(&raw_yaml).map_err(|e| format!("Failed to parse YAML: {}", e))?;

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

        // Check if rule already exists
        let mut found = false;
        for rule in ingress_seq.iter_mut() {
            if let Some(map) = rule.as_mapping_mut() {
                if let Some(h) = map
                    .get(Value::String("hostname".to_string()))
                    .and_then(|v| v.as_str())
                {
                    if h == domain {
                        map.insert(
                            Value::String("service".to_string()),
                            Value::String(service_url.clone()),
                        );
                        found = true;
                        break;
                    }
                }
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

            // Insert before catch-all 404 rule if present
            if let Some(last_pos) = ingress_seq.iter().rposition(|r| {
                if let Some(map) = r.as_mapping() {
                    if let Some(s) = map
                        .get(Value::String("service".to_string()))
                        .and_then(|v| v.as_str())
                    {
                        return s.contains("404");
                    }
                }
                false
            }) {
                ingress_seq.insert(last_pos, Value::Mapping(new_rule));
            } else {
                ingress_seq.push(Value::Mapping(new_rule));
            }
        }

        // Ensure catch-all 404 rule exists at the end
        let has_404 = ingress_seq.iter().any(|r| {
            if let Some(map) = r.as_mapping() {
                if let Some(s) = map
                    .get(Value::String("service".to_string()))
                    .and_then(|v| v.as_str())
                {
                    return s.contains("404");
                }
            }
            false
        });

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

        // 5. Pre-flight Sandboxed Ingress Validation (fail closed)
        validate_ingress_yaml(runner, &updated_yaml, ".cloudflared-validate-")?;

        let mut completed_changes: Vec<String> = Vec::new();

        // 6. Write to local tunnel config
        fs::write(tunnel_config_path, &updated_yaml).map_err(|e| {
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

        // Copy to system config if appropriate (fail closed)
        copy_to_system_config(
            runner,
            tunnel_config_path,
            system_config_path,
            &mut completed_changes,
        )?;

        // 7. Route DNS (fail closed)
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

        // 8. Kickstart / restart daemon (fail closed)
        restart_cloudflared_daemon(runner, &mut completed_changes)?;

        // 9. Update registry canonical app tunnel metadata (fail closed, locked update)
        let reg_res = self.registry.update_canonical_apps(|canonical| {
            if let Some(app) = canonical.apps.get_mut(app_name) {
                app.tunnel = Some(domain.to_string());
                Ok(())
            } else if entry.scope == "canonical-global" {
                Err(format!(
                    "Application '{}' was not found in canonical-apps.json",
                    app_name
                ))
            } else {
                Ok(())
            }
        });
        if let Err(e) = reg_res {
            return Err(format_partial_failure(
                &format!(
                    "Failed to update registry tunnel metadata for '{}': {}",
                    app_name, e
                ),
                &completed_changes,
            ));
        }

        Ok(ExposeResult {
            url: format!("https://{}", domain),
            port,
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
        let entry = self.registry.find_by_name(app_name).ok_or_else(|| {
            format!(
                "Application '{}' is not registered in portctl registry.",
                app_name
            )
        })?;

        let port = entry.port;
        let service_url = format!("http://localhost:{}", port);
        let target_domain = domain_opt.or(entry.tunnel.as_deref());

        if !tunnel_config_path.exists() {
            return Err(format!(
                "Cloudflare Tunnel config file not found at: {:?}",
                tunnel_config_path
            ));
        }

        let raw_yaml = fs::read_to_string(tunnel_config_path)
            .map_err(|e| format!("Failed to read tunnel config: {}", e))?;

        let mut doc: Value =
            serde_yaml::from_str(&raw_yaml).map_err(|e| format!("Failed to parse YAML: {}", e))?;

        let root_map = doc
            .as_mapping_mut()
            .ok_or_else(|| "Tunnel config root must be a YAML mapping".to_string())?;

        let ingress_key = Value::String("ingress".to_string());
        let ingress_seq = root_map
            .get_mut(&ingress_key)
            .and_then(|v| v.as_sequence_mut())
            .ok_or_else(|| "No ingress configuration found in tunnel config".to_string())?;

        let initial_len = ingress_seq.len();

        // Retain rules that do NOT match target service or target domain
        ingress_seq.retain(|rule| {
            if let Some(map) = rule.as_mapping() {
                // Never remove 404 rule
                if let Some(s) = map
                    .get(Value::String("service".to_string()))
                    .and_then(|v| v.as_str())
                {
                    if s.contains("404") {
                        return true;
                    }
                    if s == service_url {
                        return false;
                    }
                }
                if let Some(d) = target_domain {
                    if let Some(h) = map
                        .get(Value::String("hostname".to_string()))
                        .and_then(|v| v.as_str())
                    {
                        if h == d {
                            return false;
                        }
                    }
                }
            }
            true
        });

        let removed = initial_len - ingress_seq.len();

        let updated_yaml = serde_yaml::to_string(&doc)
            .map_err(|e| format!("Failed to serialize updated tunnel YAML: {}", e))?;

        // Pre-flight validation (fail closed)
        validate_ingress_yaml(runner, &updated_yaml, ".cloudflared-unexpose-")?;

        let mut completed_changes: Vec<String> = Vec::new();

        // Write updated local config
        fs::write(tunnel_config_path, &updated_yaml).map_err(|e| {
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

        // Copy to system config if appropriate (fail closed)
        copy_to_system_config(
            runner,
            tunnel_config_path,
            system_config_path,
            &mut completed_changes,
        )?;

        // Kickstart / restart daemon (fail closed)
        restart_cloudflared_daemon(runner, &mut completed_changes)?;

        // Clear tunnel domain in registry (fail closed, locked update)
        let reg_res = self.registry.update_canonical_apps(|canonical| {
            if let Some(app) = canonical.apps.get_mut(app_name) {
                app.tunnel = None;
                Ok(())
            } else if entry.scope == "canonical-global" {
                Err(format!(
                    "Application '{}' was not found in canonical-apps.json",
                    app_name
                ))
            } else {
                Ok(())
            }
        });
        if let Err(e) = reg_res {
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
            domain: target_domain.map(|s| s.to_string()),
            port,
            rules_removed: removed,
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
    use crate::registry::{CanonicalAppItem, CanonicalAppsFile};
    use std::collections::VecDeque;
    use std::sync::Mutex;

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
        assert!(err.contains("updated local tunnel config"));
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());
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
        assert!(err.contains("updated local tunnel config"));
        assert!(err.contains("copied tunnel config to system path"));
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());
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
        assert!(err.contains("updated local tunnel config"));
        assert!(err.contains("copied tunnel config to system path"));
        assert!(err.contains("routed DNS"));
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn test_expose_fails_closed_on_registry_error_and_reports_partial_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let (registry, local_cfg, sys_cfg) = setup_fixture(&tmp, "demo-app", 4123, None);

        // Make registry directory read-only so atomic_write_json cannot create temp file
        fs::set_permissions(&registry.registry_dir, fs::Permissions::from_mode(0o500)).unwrap();

        let runner = MockRunner::new(vec![
            MockStep::Ok, // validate
            MockStep::Ok, // copy
            MockStep::Ok, // dns
            MockStep::Ok, // restart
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
        assert!(err.contains("Partial changes already applied"));
        assert!(err.contains("updated local tunnel config"));
        assert!(err.contains("routed DNS"));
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
        assert!(runner.calls().len() >= 3);

        // Unexpose
        let unexpose_runner = MockRunner::new(vec![MockStep::Ok, MockStep::Ok, MockStep::Ok]);
        let unres = tm
            .unexpose_with("demo-app", None, &local_cfg, &sys_cfg, &unexpose_runner)
            .unwrap();
        assert_eq!(unres.rules_removed, 1);
        assert!(registry.find_by_name("demo-app").unwrap().tunnel.is_none());
        let yaml_cleaned = fs::read_to_string(&local_cfg).unwrap();
        assert!(!yaml_cleaned.contains("demo.example.com"));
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
}
