use colored::Colorize;
use std::env;
use std::process::{Command, ExitStatus, Stdio};

use crate::allocator::PortAllocator;
use crate::detector::detect_project_name;
use crate::registry::PortRegistry;

pub fn exit_status_to_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }

    1
}

pub fn execute_with_port(
    registry: &PortRegistry,
    app_name_opt: Option<&str>,
    cmd_parts: &[String],
) -> Result<i32, String> {
    if cmd_parts.is_empty() {
        return Err("No command provided to execute.".to_string());
    }

    let cwd = env::current_dir().unwrap_or_default();
    let app_name = app_name_opt
        .map(|s| s.to_string())
        .unwrap_or_else(|| detect_project_name(&cwd));

    let allocator = PortAllocator::new(registry);
    let alloc_res = allocator.allocate(&app_name, None, None, None, None, None)?;
    let port = alloc_res.port;

    eprintln!(
        "{} Injecting PORT={} for '{}'",
        "⚡ [portctl run]".bold().yellow(),
        port.to_string().bold().green(),
        app_name.bold().cyan()
    );

    let executable = &cmd_parts[0];
    let args = &cmd_parts[1..];

    let mut command = Command::new(executable);
    command.args(args);
    command.env("PORT", port.to_string());
    command.stdin(Stdio::inherit());
    command.stdout(Stdio::inherit());
    command.stderr(Stdio::inherit());

    let mut child = command
        .spawn()
        .map_err(|e| format!("Failed to start process '{}': {}", executable, e))?;

    let exit_status = child
        .wait()
        .map_err(|e| format!("Failed to wait for process '{}': {}", executable, e))?;

    Ok(exit_status_to_code(exit_status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn test_exit_status_to_code_normal_and_signal() {
        use std::os::unix::process::ExitStatusExt;

        // Normal exit code 0
        assert_eq!(exit_status_to_code(ExitStatus::from_raw(0)), 0);
        // Normal exit code 42 (encoded in upper byte of wait status on Unix)
        assert_eq!(exit_status_to_code(ExitStatus::from_raw(42 << 8)), 42);
        // Terminated by SIGINT (2) -> 130
        assert_eq!(exit_status_to_code(ExitStatus::from_raw(2)), 130);
        // Terminated by SIGKILL (9) -> 137
        assert_eq!(exit_status_to_code(ExitStatus::from_raw(9)), 137);
        // Terminated by SIGTERM (15) -> 143
        assert_eq!(exit_status_to_code(ExitStatus::from_raw(15)), 143);
    }

    #[test]
    fn test_execute_with_port_empty_command_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let registry =
            PortRegistry::with_dirs(tmp.path().join("registry"), tmp.path().join("config"));
        let err = execute_with_port(&registry, Some("runner-empty"), &[]).unwrap_err();
        assert!(err.contains("No command provided"));
    }
}
