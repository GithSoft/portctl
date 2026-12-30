use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::env;
#[cfg(unix)]
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::allocator::AllocationOptions;
use crate::constants::DEFAULT_PORT_RANGE;
use crate::detector::detect_project_name;
use crate::probe::{check_port_liveness, PortLiveness};
use crate::registry::{CanonicalAppItem, PortRegistry};

pub const DEFAULT_WORKTREE_OFFSET: u16 = 100;
pub const DEFAULT_WORKTREE_RANGE_SIZE: u16 = 10;
const WORKTREE_KEY_MARKER: &str = "@wt-";
const WORKTREE_ID_HEX_LEN: usize = 8;

const GIT_ENV_OVERRIDES: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_SUPER_PREFIX",
    "GIT_PREFIX",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
];

const GIT_NONSTANDARD_ENV_VARS: &[&str] = &[
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_SUPER_PREFIX",
];

/// Metadata persisted on linked-worktree registry entries so cleanup and
/// diagnostics can verify the originating checkout safely.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorktreeMetadata {
    pub id: String,
    pub root: String,
    pub common_dir: String,
    pub base_name: String,
    pub is_linked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_start: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_end: Option<u16>,
}

/// Live Git worktree context resolved from Git metadata (never from branch names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeContext {
    pub root: PathBuf,
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub is_linked: bool,
    pub id: String,
    pub digest: [u8; 32],
}

impl WorktreeContext {
    pub fn scoped_key(&self, base_name: &str) -> String {
        format!("{}{}{}", base_name, WORKTREE_KEY_MARKER, self.id)
    }

    pub fn to_metadata(&self, base_name: &str, namespace: Option<(u16, u16)>) -> WorktreeMetadata {
        WorktreeMetadata {
            id: self.id.clone(),
            root: self.root.to_string_lossy().to_string(),
            common_dir: self.common_dir.to_string_lossy().to_string(),
            base_name: base_name.to_string(),
            is_linked: self.is_linked,
            namespace_start: namespace.map(|(s, _)| s),
            namespace_end: namespace.map(|(_, e)| e),
        }
    }
}

/// Effective worktree/namespace configuration after applying precedence:
/// CLI flags > environment variables > config.json > defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeConfig {
    pub shared: bool,
    pub worktree_offset: u16,
    pub worktree_range_size: u16,
    pub explicit_range: Option<(u16, u16)>,
}

impl Default for WorktreeConfig {
    fn default() -> Self {
        Self {
            shared: false,
            worktree_offset: DEFAULT_WORKTREE_OFFSET,
            worktree_range_size: DEFAULT_WORKTREE_RANGE_SIZE,
            explicit_range: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CliWorktreeOverrides<'a> {
    pub shared: bool,
    pub worktree_offset: Option<u16>,
    pub range: Option<&'a str>,
}

/// Resolved target name and optional linked-worktree context.
#[derive(Debug, Clone)]
pub struct ResolvedName {
    pub base_name: String,
    pub effective_name: String,
    pub shared: bool,
    pub worktree: Option<WorktreeContext>,
}

impl ResolvedName {
    pub fn linked_worktree(&self) -> Option<&WorktreeContext> {
        if self.shared {
            None
        } else {
            self.worktree.as_ref().filter(|wt| wt.is_linked)
        }
    }
}

/// Derived range pair for a linked worktree allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorktreeNamespace {
    pub outer_range: (u16, u16),
    pub preferred_range: (u16, u16),
}

/// Human- and machine-readable snapshot for `portctl worktree info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorktreeInfo {
    pub cwd: String,
    pub is_git: bool,
    pub is_linked: bool,
    pub shared: bool,
    pub root: Option<String>,
    pub common_dir: Option<String>,
    pub worktree_id: Option<String>,
    pub detected_name: String,
    pub effective_key: String,
    pub worktree_offset: u16,
    pub worktree_range_size: u16,
    pub explicit_range: Option<String>,
    pub namespace_start: Option<u16>,
    pub namespace_end: Option<u16>,
    pub outer_range_start: u16,
    pub outer_range_end: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupStatus {
    Stale,
    Active,
    Live,
    Exposed,
    Unverifiable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupAction {
    WouldRemove,
    Removed,
    Keep,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupEntry {
    pub name: String,
    pub port: u16,
    pub status: CleanupStatus,
    pub action: CleanupAction,
    pub root: String,
    pub common_dir: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanupSummary {
    pub stale: usize,
    pub removed: usize,
    pub would_remove: usize,
    pub active: usize,
    pub live: usize,
    pub exposed: usize,
    pub unverifiable: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupReport {
    pub mode: String,
    pub applied: bool,
    pub summary: CleanupSummary,
    pub entries: Vec<CleanupEntry>,
}

fn git_command(clean_env: bool) -> Command {
    let mut cmd = Command::new("git");
    if clean_env {
        for var in GIT_ENV_OVERRIDES {
            cmd.env_remove(var);
        }
    }
    cmd
}

fn strip_single_line_ending(raw: &str) -> &str {
    let without_lf = raw.strip_suffix('\n').unwrap_or(raw);
    without_lf.strip_suffix('\r').unwrap_or(without_lf)
}

fn run_git_rev_parse_single(start_dir: &Path, flag: &str, clean_env: bool) -> Option<String> {
    let output = git_command(clean_env)
        .args(["rev-parse", flag])
        .current_dir(start_dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    Some(strip_single_line_ending(&stdout).to_string())
}

/// Detect Git worktree identity from Git metadata (`rev-parse`) without using
/// branch names or HEAD commit hashes. If the `git` binary is not on `PATH`,
/// falls back to reading `.git` (`gitdir:` and `commondir`) directly.
pub fn detect_worktree(start_dir: &Path) -> Option<WorktreeContext> {
    // Always probe start_dir with a clean Git environment so inherited Git hook
    // variables (e.g. GIT_DIR during pre-commit) never hijack unrelated paths.
    detect_worktree_with_git(start_dir, true)
}

fn detect_worktree_with_git(start_dir: &Path, clean_env: bool) -> Option<WorktreeContext> {
    let output = match git_command(clean_env)
        .args([
            "rev-parse",
            "--show-toplevel",
            "--git-dir",
            "--git-common-dir",
        ])
        .current_dir(start_dir)
        .output()
    {
        Ok(out) => out,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return detect_worktree_from_dot_git(start_dir);
        }
        Err(_) => return None,
    };

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8(output.stdout).ok()?;
    let trimmed_stdout = strip_single_line_ending(&stdout);
    let parts: Vec<&str> = trimmed_stdout.split('\n').collect();

    let (toplevel_raw, git_dir_raw, common_dir_raw) = if parts.len() == 3 {
        (
            parts[0].strip_suffix('\r').unwrap_or(parts[0]).to_string(),
            parts[1].strip_suffix('\r').unwrap_or(parts[1]).to_string(),
            parts[2].strip_suffix('\r').unwrap_or(parts[2]).to_string(),
        )
    } else if parts.len() > 3 {
        // Paths containing embedded newlines split into extra lines; query each flag individually.
        (
            run_git_rev_parse_single(start_dir, "--show-toplevel", clean_env)?,
            run_git_rev_parse_single(start_dir, "--git-dir", clean_env)?,
            run_git_rev_parse_single(start_dir, "--git-common-dir", clean_env)?,
        )
    } else {
        return None;
    };

    let root = canonicalize_git_path(start_dir, &toplevel_raw)?;
    let git_dir = canonicalize_git_path(start_dir, &git_dir_raw)?;
    let common_dir = canonicalize_git_path(start_dir, &common_dir_raw)?;
    let is_linked = git_dir != common_dir;

    let digest = compute_worktree_digest(&common_dir, &root);
    let id = hex_encode(&digest)[..WORKTREE_ID_HEX_LEN].to_string();

    Some(WorktreeContext {
        root,
        git_dir,
        common_dir,
        is_linked,
        id,
        digest,
    })
}

fn detect_worktree_from_dot_git(start_dir: &Path) -> Option<WorktreeContext> {
    let mut current = fs::canonicalize(start_dir).ok()?;
    loop {
        let dot_git = current.join(".git");
        match fs::symlink_metadata(&dot_git) {
            Ok(meta) if meta.is_dir() => {
                let git_dir = fs::canonicalize(&dot_git).ok()?;
                let common_dir = git_dir.clone();
                let digest = compute_worktree_digest(&common_dir, &current);
                let id = hex_encode(&digest)[..WORKTREE_ID_HEX_LEN].to_string();
                return Some(WorktreeContext {
                    root: current,
                    git_dir,
                    common_dir,
                    is_linked: false,
                    id,
                    digest,
                });
            }
            Ok(meta) if meta.is_file() => {
                let content = fs::read_to_string(&dot_git).ok()?;
                let gitdir_raw = strip_single_line_ending(&content)
                    .strip_prefix("gitdir:")?
                    .trim_start_matches([' ', '\t']);
                let git_dir = canonicalize_git_path(&current, gitdir_raw)?;
                let commondir_file = git_dir.join("commondir");
                let common_dir = match fs::read_to_string(&commondir_file) {
                    Ok(raw) => {
                        let rel = strip_single_line_ending(&raw);
                        if rel.is_empty() {
                            git_dir.clone()
                        } else {
                            canonicalize_git_path(&git_dir, rel)?
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => git_dir.clone(),
                    Err(_) => return None,
                };
                let is_linked = git_dir != common_dir;
                let digest = compute_worktree_digest(&common_dir, &current);
                let id = hex_encode(&digest)[..WORKTREE_ID_HEX_LEN].to_string();
                return Some(WorktreeContext {
                    root: current,
                    git_dir,
                    common_dir,
                    is_linked,
                    id,
                    digest,
                });
            }
            Ok(_) => return None,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return None,
        }

        if !current.pop() {
            return None;
        }
    }
}

fn canonicalize_git_path(base_dir: &Path, raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let candidate = Path::new(raw);
    let resolved = if candidate.is_relative() {
        base_dir.join(candidate)
    } else {
        candidate.to_path_buf()
    };
    fs::canonicalize(resolved).ok()
}

fn compute_worktree_digest(common_dir: &Path, root: &Path) -> [u8; 32] {
    let common_bytes = common_dir.to_string_lossy();
    let root_bytes = root.to_string_lossy();
    let mut data = Vec::with_capacity(common_bytes.len() + root_bytes.len() + 16);
    data.extend_from_slice(&(common_bytes.len() as u64).to_be_bytes());
    data.extend_from_slice(common_bytes.as_bytes());
    data.extend_from_slice(&(root_bytes.len() as u64).to_be_bytes());
    data.extend_from_slice(root_bytes.as_bytes());
    sha256(&data)
}

fn worktree_id_from_paths(common_dir: &Path, root: &Path) -> String {
    let digest = compute_worktree_digest(common_dir, root);
    hex_encode(&digest)[..WORKTREE_ID_HEX_LEN].to_string()
}

pub fn is_valid_worktree_id(id: &str) -> bool {
    id.len() == WORKTREE_ID_HEX_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn split_worktree_key(name: &str) -> Option<(&str, &str)> {
    let idx = name.rfind(WORKTREE_KEY_MARKER)?;
    let base = &name[..idx];
    let id = &name[idx + WORKTREE_KEY_MARKER.len()..];
    if !base.is_empty() && is_valid_worktree_id(id) {
        Some((base, id))
    } else {
        None
    }
}

pub fn is_already_worktree_scoped(name: &str) -> bool {
    split_worktree_key(name).is_some()
}

/// Resolve an explicit or auto-detected app name consistently with linked-worktree scoping.
///
/// Rules:
/// - Primary checkouts and non-Git directories keep keys unchanged.
/// - `--shared` (or `PORTCTL_SHARED=1`) opts out and keeps keys unchanged.
/// - Explicit names that already end with `@wt-<8hex>` are kept verbatim so entries
///   copied from `portctl list` work from any directory.
/// - Plain names inside a linked worktree (without `--shared`) are scoped as
///   `<name>@wt-<id>`.
pub fn resolve_name(cwd: &Path, explicit_name: Option<&str>, shared: bool) -> ResolvedName {
    let worktree = detect_worktree(cwd);
    let base_name = explicit_name
        .map(|s| s.to_string())
        .unwrap_or_else(|| detect_project_name(cwd));

    let effective_name = if shared {
        base_name.clone()
    } else if let Some(ref wt) = worktree {
        if wt.is_linked && !is_already_worktree_scoped(&base_name) {
            wt.scoped_key(&base_name)
        } else {
            base_name.clone()
        }
    } else {
        base_name.clone()
    };

    ResolvedName {
        base_name,
        effective_name,
        shared,
        worktree,
    }
}

/// Resolve `PORTCTL_SHARED` when CLI `--shared` is not set.
pub fn resolve_shared_flag(cli_shared: bool) -> Result<bool, String> {
    if cli_shared {
        return Ok(true);
    }
    match env::var("PORTCTL_SHARED") {
        Ok(raw) => parse_bool_env("PORTCTL_SHARED", &raw),
        Err(env::VarError::NotPresent) => Ok(false),
        Err(env::VarError::NotUnicode(_)) => {
            Err("Invalid PORTCTL_SHARED value: expected UTF-8 boolean".to_string())
        }
    }
}

fn parse_bool_env(name: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        other => Err(format!(
            "Invalid {} value '{}': expected one of 1, 0, true, false, yes, no",
            name, other
        )),
    }
}

pub fn parse_port_range(raw: &str) -> Result<(u16, u16), String> {
    let trimmed = raw.trim();
    let (start_s, end_s) = trimmed.split_once('-').ok_or_else(|| {
        format!(
            "Invalid port range '{}': expected START-END (for example 4500-4599)",
            raw
        )
    })?;

    let start: u16 = start_s
        .trim()
        .parse()
        .map_err(|_| format!("Invalid start port '{}' in range '{}'", start_s.trim(), raw))?;
    let end: u16 = end_s
        .trim()
        .parse()
        .map_err(|_| format!("Invalid end port '{}' in range '{}'", end_s.trim(), raw))?;

    if start == 0 {
        return Err(format!(
            "Invalid port range '{}': start port must be >= 1",
            raw
        ));
    }
    if start > end {
        return Err(format!(
            "Invalid port range '{}': start port ({}) must be <= end port ({})",
            raw, start, end
        ));
    }

    Ok((start, end))
}

pub fn load_worktree_config(
    config_dir: &Path,
    cli: CliWorktreeOverrides<'_>,
) -> Result<WorktreeConfig, String> {
    let mut cfg = WorktreeConfig::default();

    // 1. config.json (lowest precedence above defaults)
    let config_file = config_dir.join("config.json");
    match fs::symlink_metadata(&config_file) {
        Ok(_) => {
            let content = fs::read_to_string(&config_file)
                .map_err(|e| format!("Failed to read config file {:?}: {}", config_file, e))?;
            let val: serde_json::Value = serde_json::from_str(&content)
                .map_err(|e| format!("Corrupt JSON in config file {:?}: {}", config_file, e))?;
            if !val.is_object() {
                return Err(format!(
                    "Invalid JSON in config file {:?}: expected top-level JSON object",
                    config_file
                ));
            }
            if let Some(offset_val) = val.get("worktree_offset") {
                let offset_u64 = offset_val.as_u64().ok_or_else(|| {
                    format!(
                        "Invalid 'worktree_offset' in {:?}: expected non-negative integer",
                        config_file
                    )
                })?;
                cfg.worktree_offset = u16::try_from(offset_u64).map_err(|_| {
                    format!(
                        "Invalid 'worktree_offset' in {:?}: value {} exceeds {}",
                        config_file,
                        offset_u64,
                        u16::MAX
                    )
                })?;
            }
            if let Some(size_val) = val.get("worktree_range_size") {
                let size_u64 = size_val.as_u64().ok_or_else(|| {
                    format!(
                        "Invalid 'worktree_range_size' in {:?}: expected positive integer",
                        config_file
                    )
                })?;
                let size_u16 = u16::try_from(size_u64).map_err(|_| {
                    format!(
                        "Invalid 'worktree_range_size' in {:?}: value {} exceeds {}",
                        config_file,
                        size_u64,
                        u16::MAX
                    )
                })?;
                if size_u16 == 0 {
                    return Err(format!(
                        "Invalid 'worktree_range_size' in {:?}: must be at least 1",
                        config_file
                    ));
                }
                cfg.worktree_range_size = size_u16;
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "Failed to inspect config file {:?}: {}",
                config_file, e
            ));
        }
    }

    // 2. Environment variables
    cfg.shared = resolve_shared_flag(cli.shared)?;

    match env::var("PORTCTL_WORKTREE_OFFSET") {
        Ok(offset_raw) => {
            let parsed: u16 = offset_raw.trim().parse().map_err(|_| {
                format!(
                    "Invalid PORTCTL_WORKTREE_OFFSET '{}': expected integer 0..={}",
                    offset_raw,
                    u16::MAX
                )
            })?;
            cfg.worktree_offset = parsed;
        }
        Err(env::VarError::NotPresent) => {}
        Err(env::VarError::NotUnicode(_)) => {
            return Err(
                "Invalid PORTCTL_WORKTREE_OFFSET value: expected UTF-8 integer".to_string(),
            );
        }
    }

    match env::var("PORTCTL_WORKTREE_RANGE_SIZE") {
        Ok(size_raw) => {
            let parsed: u16 = size_raw.trim().parse().map_err(|_| {
                format!(
                    "Invalid PORTCTL_WORKTREE_RANGE_SIZE '{}': expected integer 1..={}",
                    size_raw,
                    u16::MAX
                )
            })?;
            if parsed == 0 {
                return Err(
                    "Invalid PORTCTL_WORKTREE_RANGE_SIZE '0': must be at least 1".to_string(),
                );
            }
            cfg.worktree_range_size = parsed;
        }
        Err(env::VarError::NotPresent) => {}
        Err(env::VarError::NotUnicode(_)) => {
            return Err(
                "Invalid PORTCTL_WORKTREE_RANGE_SIZE value: expected UTF-8 integer".to_string(),
            );
        }
    }

    match env::var("PORTCTL_PORT_RANGE") {
        Ok(range_raw) => {
            if !range_raw.trim().is_empty() {
                cfg.explicit_range = Some(parse_port_range(&range_raw)?);
            }
        }
        Err(env::VarError::NotPresent) => {}
        Err(env::VarError::NotUnicode(_)) => {
            return Err(
                "Invalid PORTCTL_PORT_RANGE value: expected UTF-8 START-END range".to_string(),
            );
        }
    }

    // 3. CLI flags (highest precedence)
    if let Some(offset) = cli.worktree_offset {
        cfg.worktree_offset = offset;
    }
    if let Some(range_raw) = cli.range {
        cfg.explicit_range = Some(parse_port_range(range_raw)?);
    }

    Ok(cfg)
}

/// Derive a deterministic outer range and preferred slot range for a linked worktree.
///
/// - When `offset` keeps `DEFAULT_PORT_RANGE.0 + offset <= DEFAULT_PORT_RANGE.1`
///   (including default `offset = 100` -> `4100..=4999`), ports remain inside the
///   documented `4000..=4999` pool while reserving `4000..=4000+offset-1` for
///   primary/non-Git/shared checkouts.
/// - When `offset` shifts past `DEFAULT_PORT_RANGE.1` (for example `1000`), the
///   whole window shifts to `5000..=5999` (checked against `u16::MAX`).
pub fn derive_worktree_namespace(
    digest: &[u8; 32],
    offset: u16,
    slot_size: u16,
) -> Result<WorktreeNamespace, String> {
    if slot_size == 0 {
        return Err("Worktree range size must be at least 1".to_string());
    }

    let (range_start, range_end) = if offset == 0 {
        DEFAULT_PORT_RANGE
    } else {
        let shifted_start = DEFAULT_PORT_RANGE.0.checked_add(offset).ok_or_else(|| {
            format!(
                "Worktree offset {} overflows valid TCP port range (base start {})",
                offset, DEFAULT_PORT_RANGE.0
            )
        })?;
        let shifted_end = if shifted_start <= DEFAULT_PORT_RANGE.1 {
            DEFAULT_PORT_RANGE.1
        } else {
            DEFAULT_PORT_RANGE.1.checked_add(offset).ok_or_else(|| {
                format!(
                    "Worktree offset {} overflows valid TCP port range (base end {})",
                    offset, DEFAULT_PORT_RANGE.1
                )
            })?
        };
        (shifted_start, shifted_end)
    };

    if range_start == 0 || range_start > range_end {
        return Err(format!(
            "Derived worktree port range {}-{} is invalid",
            range_start, range_end
        ));
    }

    let total_ports = (range_end - range_start) as u64 + 1;
    let effective_slot = (slot_size as u64).min(total_ports);
    let num_slots = (total_ports / effective_slot).max(1);

    let seed = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let slot_index = seed % num_slots;
    let slot_start = range_start + (slot_index * effective_slot) as u16;
    let slot_end = slot_start
        .saturating_add((effective_slot - 1) as u16)
        .min(range_end);

    Ok(WorktreeNamespace {
        outer_range: (range_start, range_end),
        preferred_range: (slot_start, slot_end),
    })
}

/// Build `AllocationOptions` for a resolved name and effective worktree configuration.
///
/// Precedence:
/// 1. Explicit `--range` / `PORTCTL_PORT_RANGE` (strict override, no worktree slot offset).
/// 2. Linked worktree (when not `--shared` and not already referencing a foreign explicit key):
///    derived deterministic namespace slot with fallback inside the derived outer range.
/// 3. Primary checkout, non-Git directory, or `--shared`: default port range.
pub fn build_allocation_options(
    resolved: &ResolvedName,
    cfg: &WorktreeConfig,
) -> Result<AllocationOptions, String> {
    let mut opts = AllocationOptions {
        explicit_range: cfg.explicit_range,
        ..AllocationOptions::default()
    };

    if let Some(wt) = resolved.linked_worktree() {
        if !is_already_worktree_scoped(&resolved.base_name) {
            if cfg.explicit_range.is_none() {
                let ns = derive_worktree_namespace(
                    &wt.digest,
                    cfg.worktree_offset,
                    cfg.worktree_range_size,
                )?;
                opts.outer_range = Some(ns.outer_range);
                opts.preferred_range = Some(ns.preferred_range);
                opts.worktree = Some(wt.to_metadata(&resolved.base_name, Some(ns.preferred_range)));
            } else {
                opts.worktree = Some(wt.to_metadata(&resolved.base_name, cfg.explicit_range));
            }
        }
    }

    Ok(opts)
}

pub fn build_worktree_info(
    cwd: &Path,
    config_dir: &Path,
    cli: CliWorktreeOverrides<'_>,
) -> Result<WorktreeInfo, String> {
    let cfg = load_worktree_config(config_dir, cli)?;
    let resolved = resolve_name(cwd, None, cfg.shared);
    let linked = resolved.linked_worktree();

    let (outer_range, preferred_range) = if let Some(explicit) = cfg.explicit_range {
        (explicit, None)
    } else if let Some(wt) = linked {
        let ns =
            derive_worktree_namespace(&wt.digest, cfg.worktree_offset, cfg.worktree_range_size)?;
        (ns.outer_range, Some(ns.preferred_range))
    } else {
        (DEFAULT_PORT_RANGE, None)
    };

    Ok(WorktreeInfo {
        cwd: cwd.to_string_lossy().to_string(),
        is_git: resolved.worktree.is_some(),
        is_linked: resolved.worktree.as_ref().is_some_and(|w| w.is_linked),
        shared: cfg.shared,
        root: resolved
            .worktree
            .as_ref()
            .map(|w| w.root.to_string_lossy().to_string()),
        common_dir: resolved
            .worktree
            .as_ref()
            .map(|w| w.common_dir.to_string_lossy().to_string()),
        worktree_id: resolved.worktree.as_ref().map(|w| w.id.clone()),
        detected_name: resolved.base_name,
        effective_key: resolved.effective_name,
        worktree_offset: cfg.worktree_offset,
        worktree_range_size: cfg.worktree_range_size,
        explicit_range: cfg.explicit_range.map(|(s, e)| format!("{}-{}", s, e)),
        namespace_start: preferred_range.map(|(s, _)| s),
        namespace_end: preferred_range.map(|(_, e)| e),
        outer_range_start: outer_range.0,
        outer_range_end: outer_range.1,
    })
}

fn active_tunnel(tunnel: &Option<String>) -> Option<&str> {
    tunnel
        .as_deref()
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PorcelainWorktreeEntry {
    path: PathBuf,
    bare: bool,
    has_head: bool,
    prunable: bool,
    locked: bool,
}

fn normalize_path_for_compare(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut missing_components = Vec::new();
    let mut cursor = path;
    while let Some(name) = cursor.file_name() {
        missing_components.push(name.to_os_string());
        let Some(parent) = cursor.parent() else {
            break;
        };
        if let Ok(mut canon_parent) = fs::canonicalize(parent) {
            for comp in missing_components.into_iter().rev() {
                canon_parent.push(comp);
            }
            return canon_parent;
        }
        cursor = parent;
    }
    path.to_path_buf()
}

fn bytes_to_path_buf(bytes: &[u8]) -> Result<PathBuf, String> {
    if bytes.is_empty() || bytes.contains(&0) {
        return Err("empty or NUL-containing path in Git porcelain output".to_string());
    }
    #[cfg(unix)]
    {
        Ok(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes)
            .map(PathBuf::from)
            .map_err(|_| "non-UTF-8 path in Git porcelain output".to_string())
    }
}

fn parse_worktree_list_porcelain_z(stdout: &[u8]) -> Result<Vec<PorcelainWorktreeEntry>, String> {
    if stdout.is_empty() {
        return Err("empty 'git worktree list --porcelain -z' output".to_string());
    }
    if !stdout.ends_with(b"\0\0") {
        return Err(
            "invalid or truncated 'git worktree list --porcelain -z' output (missing NUL stanza terminator)"
                .to_string(),
        );
    }

    let mut entries = Vec::new();
    let mut current: Option<PorcelainWorktreeEntry> = None;

    for record in stdout[..stdout.len() - 1].split(|&b| b == 0) {
        if record.is_empty() {
            let Some(entry) = current.take() else {
                return Err(
                    "malformed 'git worktree list --porcelain -z' output (unexpected empty record)"
                        .to_string(),
                );
            };
            if !entry.bare && !entry.has_head {
                return Err(
                    "malformed 'git worktree list --porcelain -z' output (stanza missing HEAD/bare)"
                        .to_string(),
                );
            }
            entries.push(entry);
            continue;
        }

        if let Some(path_bytes) = record.strip_prefix(b"worktree ") {
            if current.is_some() {
                return Err(
                    "malformed 'git worktree list --porcelain -z' output (missing stanza separator)"
                        .to_string(),
                );
            }
            let path = bytes_to_path_buf(path_bytes)?;
            if !path.is_absolute() {
                return Err(
                    "malformed 'git worktree list --porcelain -z' output (non-absolute worktree path)"
                        .to_string(),
                );
            }
            current = Some(PorcelainWorktreeEntry {
                path,
                bare: false,
                has_head: false,
                prunable: false,
                locked: false,
            });
        } else if let Some(ref mut entry) = current {
            if record == b"prunable" || record.starts_with(b"prunable ") {
                entry.prunable = true;
            } else if record == b"locked" || record.starts_with(b"locked ") {
                entry.locked = true;
            } else if record == b"bare" {
                entry.bare = true;
            } else if record.starts_with(b"HEAD ") && record.len() > 5 {
                entry.has_head = true;
            }
        } else {
            return Err(
                "malformed 'git worktree list --porcelain -z' output (record outside worktree stanza)"
                    .to_string(),
            );
        }
    }

    if current.is_some() {
        return Err(
            "invalid or truncated 'git worktree list --porcelain -z' output (unterminated stanza)"
                .to_string(),
        );
    }

    if entries.is_empty() {
        return Err(
            "empty 'git worktree list --porcelain -z' output (no worktree entries)".to_string(),
        );
    }

    Ok(entries)
}

fn canonicalize_ambient_env_path(raw: &std::ffi::OsStr) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("empty path".to_string());
    }
    let candidate = Path::new(raw);
    let resolved = if candidate.is_relative() {
        env::current_dir()
            .map_err(|e| format!("failed to resolve current directory: {}", e))?
            .join(candidate)
    } else {
        candidate.to_path_buf()
    };
    fs::canonicalize(resolved).map_err(|e| format!("path could not be canonicalized ({})", e))
}

fn check_ambient_git_env(canon_common: &Path) -> Result<(), String> {
    for var in GIT_NONSTANDARD_ENV_VARS {
        if let Some(val) = env::var_os(var) {
            if !val.is_empty() {
                return Err(format!(
                    "Refusing cleanup while Git override {} is set in environment",
                    var
                ));
            }
        }
    }

    let git_dir_env = env::var_os("GIT_DIR");
    if let Some(ref raw_git_dir) = git_dir_env {
        let resolved = canonicalize_ambient_env_path(raw_git_dir)
            .map_err(|e| format!("Foreign or invalid GIT_DIR in environment ({})", e))?;
        if resolved != canon_common {
            return Err(
                "Foreign or mismatched GIT_DIR in environment does not match recorded Git common dir"
                    .to_string(),
            );
        }
    }

    if let Some(raw_common_dir) = env::var_os("GIT_COMMON_DIR") {
        let resolved = canonicalize_ambient_env_path(&raw_common_dir)
            .map_err(|e| format!("Foreign or invalid GIT_COMMON_DIR in environment ({})", e))?;
        if resolved != canon_common {
            return Err(
                "Foreign or mismatched GIT_COMMON_DIR in environment does not match recorded Git common dir"
                    .to_string(),
            );
        }
    }

    if let Some(raw_work_tree) = env::var_os("GIT_WORK_TREE") {
        if git_dir_env.is_none() {
            return Err(
                "Mismatched GIT_WORK_TREE in environment without matching GIT_DIR".to_string(),
            );
        }
        let resolved = canonicalize_ambient_env_path(&raw_work_tree)
            .map_err(|e| format!("Foreign or invalid GIT_WORK_TREE in environment ({})", e))?;
        let Some(wt_ctx) = detect_worktree_with_git(&resolved, true) else {
            return Err(
                "Foreign or mismatched GIT_WORK_TREE in environment is not a verified checkout for recorded Git common dir"
                    .to_string(),
            );
        };
        if wt_ctx.is_linked || wt_ctx.common_dir != canon_common || wt_ctx.root != resolved {
            return Err(
                "Foreign or mismatched GIT_WORK_TREE in environment does not match recorded repository primary checkout"
                    .to_string(),
            );
        }
    }

    Ok(())
}

fn verify_git_common_dir(canon_common: &Path) -> Result<(), String> {
    let output = git_command(true)
        .arg("-C")
        .arg(canon_common)
        .args([
            "rev-parse",
            "--git-dir",
            "--git-common-dir",
            "--is-inside-work-tree",
        ])
        .output()
        .map_err(|e| format!("Failed to run 'git rev-parse' on common dir: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "Recorded Git common dir failed Git verification ({})",
            if stderr.is_empty() {
                output.status.to_string()
            } else {
                stderr
            }
        ));
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| "Non-UTF-8 output from 'git rev-parse' on common dir".to_string())?;
    let trimmed = strip_single_line_ending(&stdout);
    let parts: Vec<&str> = trimmed.split('\n').collect();

    let (git_dir_raw, common_dir_raw, inside_work_tree) = if parts.len() == 3 {
        (
            parts[0].strip_suffix('\r').unwrap_or(parts[0]).to_string(),
            parts[1].strip_suffix('\r').unwrap_or(parts[1]).to_string(),
            parts[2].strip_suffix('\r').unwrap_or(parts[2]).to_string(),
        )
    } else if parts.len() > 3 {
        (
            run_git_rev_parse_single(canon_common, "--git-dir", true)
                .ok_or_else(|| "Failed to query --git-dir on common dir".to_string())?,
            run_git_rev_parse_single(canon_common, "--git-common-dir", true)
                .ok_or_else(|| "Failed to query --git-common-dir on common dir".to_string())?,
            run_git_rev_parse_single(canon_common, "--is-inside-work-tree", true)
                .ok_or_else(|| "Failed to query --is-inside-work-tree on common dir".to_string())?,
        )
    } else {
        return Err("Unexpected 'git rev-parse' output while verifying Git common dir".to_string());
    };

    if inside_work_tree != "false" {
        return Err(
            "Recorded Git common dir is inside a work tree, not an actual Git common directory"
                .to_string(),
        );
    }

    let resolved_git_dir = canonicalize_git_path(canon_common, &git_dir_raw)
        .ok_or_else(|| "Failed to resolve --git-dir for recorded Git common dir".to_string())?;
    let resolved_common_dir =
        canonicalize_git_path(canon_common, &common_dir_raw).ok_or_else(|| {
            "Failed to resolve --git-common-dir for recorded Git common dir".to_string()
        })?;

    if resolved_git_dir != canon_common || resolved_common_dir != canon_common {
        return Err("Recorded Git common dir is not an actual Git common directory".to_string());
    }

    Ok(())
}

fn evaluate_cleanup_candidate(name: &str, item: &CanonicalAppItem) -> Option<CleanupEntry> {
    let meta = item.worktree.as_ref()?;
    if !meta.is_linked {
        return None;
    }

    let root_path = Path::new(&meta.root);
    let common_path = Path::new(&meta.common_dir);

    let make_entry = |status: CleanupStatus, reason: String| CleanupEntry {
        name: name.to_string(),
        port: item.port,
        status,
        action: if status == CleanupStatus::Stale {
            CleanupAction::WouldRemove
        } else {
            CleanupAction::Keep
        },
        root: meta.root.clone(),
        common_dir: meta.common_dir.clone(),
        reason,
    };

    let has_non_normal_dot_component = |p: &Path| {
        p.components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    };

    if meta.root.trim().is_empty()
        || meta.common_dir.trim().is_empty()
        || meta.root.contains('\0')
        || meta.common_dir.contains('\0')
        || !root_path.is_absolute()
        || !common_path.is_absolute()
        || has_non_normal_dot_component(root_path)
        || has_non_normal_dot_component(common_path)
        || root_path == common_path
    {
        return Some(make_entry(
            CleanupStatus::Unverifiable,
            "Worktree metadata is incomplete or contains invalid paths".to_string(),
        ));
    }

    // 0. Verify recorded worktree identity, key suffix, base name, and recomputed digest ID
    if !is_valid_worktree_id(&meta.id) {
        return Some(make_entry(
            CleanupStatus::Unverifiable,
            "Worktree metadata contains an invalid worktree ID".to_string(),
        ));
    }
    let Some((key_base, key_id)) = split_worktree_key(name) else {
        return Some(make_entry(
            CleanupStatus::Unverifiable,
            "Registry key is not scoped with a valid '@wt-<id>' suffix".to_string(),
        ));
    };
    if key_id != meta.id {
        return Some(make_entry(
            CleanupStatus::Unverifiable,
            "Registry key '@wt-<id>' suffix does not match recorded worktree ID".to_string(),
        ));
    }
    if meta.base_name.is_empty() || meta.base_name != key_base {
        return Some(make_entry(
            CleanupStatus::Unverifiable,
            "Worktree metadata base_name does not match registry key prefix".to_string(),
        ));
    }
    let recorded_digest_id = worktree_id_from_paths(common_path, root_path);
    if meta.id != recorded_digest_id {
        return Some(make_entry(
            CleanupStatus::Unverifiable,
            "Recorded worktree ID does not match recomputed root/common_dir digest".to_string(),
        ));
    }

    // 1. Inspect recorded checkout root
    match fs::symlink_metadata(root_path) {
        Ok(_) => match detect_worktree_with_git(root_path, true) {
            Some(live_ctx) => {
                if live_ctx.is_linked
                    && live_ctx.root == normalize_path_for_compare(root_path)
                    && live_ctx.common_dir == normalize_path_for_compare(common_path)
                    && live_ctx.id == meta.id
                {
                    return Some(make_entry(
                        CleanupStatus::Active,
                        "Linked worktree still exists and matches Git metadata".to_string(),
                    ));
                }
                return Some(make_entry(
                    CleanupStatus::Unverifiable,
                    "Checkout path exists but does not match recorded linked worktree identity"
                        .to_string(),
                ));
            }
            None => {
                return Some(make_entry(
                    CleanupStatus::Unverifiable,
                    "Checkout path exists but Git metadata could not be verified".to_string(),
                ));
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Some(make_entry(
                CleanupStatus::Unverifiable,
                format!("Failed to inspect checkout path: {}", e),
            ));
        }
    }

    // 2. Root is missing — verify Git common dir is accessible and canonical (avoid unmounted disks/moved repos/symlinks)
    match fs::symlink_metadata(common_path) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Some(make_entry(
                CleanupStatus::Unverifiable,
                "Recorded Git common dir is not a real directory".to_string(),
            ));
        }
        Err(e) => {
            return Some(make_entry(
                CleanupStatus::Unverifiable,
                format!(
                    "Recorded Git common dir is inaccessible or missing ({}); repository may be moved or unmounted",
                    e
                ),
            ));
        }
    }

    let canon_common = match fs::canonicalize(common_path) {
        Ok(p) => p,
        Err(e) => {
            return Some(make_entry(
                CleanupStatus::Unverifiable,
                format!("Failed to canonicalize recorded Git common dir: {}", e),
            ));
        }
    };
    let expected_root = normalize_path_for_compare(root_path);
    if canon_common != common_path
        || expected_root == canon_common
        || meta.id != worktree_id_from_paths(&canon_common, &expected_root)
    {
        return Some(make_entry(
            CleanupStatus::Unverifiable,
            "Canonicalized root/common_dir identity does not match recorded worktree ID"
                .to_string(),
        ));
    }

    // 3. Reject foreign or mismatched ambient Git environment variables
    if let Err(reason) = check_ambient_git_env(&canon_common) {
        return Some(make_entry(CleanupStatus::Unverifiable, reason));
    }

    // 4. Verify recorded common_dir is an actual Git common directory (not a worktree, subdir, or non-Git dir)
    if let Err(reason) = verify_git_common_dir(&canon_common) {
        return Some(make_entry(CleanupStatus::Unverifiable, reason));
    }

    // 5. Cross-check `git worktree list --porcelain -z` against the verified common dir
    let wt_list_output = match git_command(true)
        .arg("-C")
        .arg(&canon_common)
        .args(["worktree", "list", "--porcelain", "-z"])
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            return Some(make_entry(
                CleanupStatus::Unverifiable,
                format!("Failed to run 'git worktree list --porcelain -z': {}", e),
            ));
        }
    };

    if !wt_list_output.status.success() {
        let stderr = String::from_utf8_lossy(&wt_list_output.stderr)
            .trim()
            .to_string();
        return Some(make_entry(
            CleanupStatus::Unverifiable,
            format!(
                "'git worktree list --porcelain -z' failed against common dir ({})",
                if stderr.is_empty() {
                    wt_list_output.status.to_string()
                } else {
                    stderr
                }
            ),
        ));
    }

    let listed = match parse_worktree_list_porcelain_z(&wt_list_output.stdout) {
        Ok(entries) => entries,
        Err(reason) => {
            return Some(make_entry(CleanupStatus::Unverifiable, reason));
        }
    };

    let primary = &listed[0];
    let primary_matches_common = if primary.bare {
        normalize_path_for_compare(&primary.path) == canon_common
    } else {
        detect_worktree_with_git(&primary.path, true)
            .is_some_and(|ctx| !ctx.is_linked && ctx.common_dir == canon_common)
    };
    if !primary_matches_common {
        return Some(make_entry(
            CleanupStatus::Unverifiable,
            "Git worktree list primary entry does not match recorded Git common dir".to_string(),
        ));
    }

    if let Some(matched) = listed
        .iter()
        .find(|entry| normalize_path_for_compare(&entry.path) == expected_root)
    {
        if matched.locked {
            return Some(make_entry(
                CleanupStatus::Unverifiable,
                "Worktree is marked locked in Git metadata".to_string(),
            ));
        }
        if !matched.prunable {
            return Some(make_entry(
                CleanupStatus::Unverifiable,
                "Worktree is still listed in Git metadata without prunable status".to_string(),
            ));
        }
    }

    // 6. Never remove tunnel-exposed entries
    if let Some(domain) = active_tunnel(&item.tunnel) {
        return Some(make_entry(
            CleanupStatus::Exposed,
            format!(
                "Entry is associated with Cloudflare Tunnel '{}'; run 'portctl unexpose' first",
                domain
            ),
        ));
    }

    // 7. Never remove entries whose port is live or unverifiable (never stop any process)
    match check_port_liveness(item.port) {
        PortLiveness::Free => Some(make_entry(
            CleanupStatus::Stale,
            "Linked worktree path is gone (verified via Git metadata) and port is free".to_string(),
        )),
        PortLiveness::InUse => Some(make_entry(
            CleanupStatus::Live,
            format!(
                "Linked worktree path is gone, but port {} is still active or in use; entry kept and process untouched",
                item.port
            ),
        )),
        PortLiveness::Unverifiable(err) => Some(make_entry(
            CleanupStatus::Unverifiable,
            format!(
                "Linked worktree path is gone, but port {} liveness could not be verified ({})",
                item.port, err
            ),
        )),
    }
}

fn summarize(entries: &[CleanupEntry]) -> CleanupSummary {
    let mut summary = CleanupSummary::default();
    for entry in entries {
        match entry.status {
            CleanupStatus::Stale => summary.stale += 1,
            CleanupStatus::Active => summary.active += 1,
            CleanupStatus::Live => summary.live += 1,
            CleanupStatus::Exposed => summary.exposed += 1,
            CleanupStatus::Unverifiable => summary.unverifiable += 1,
        }
        match entry.action {
            CleanupAction::WouldRemove => summary.would_remove += 1,
            CleanupAction::Removed => summary.removed += 1,
            CleanupAction::Keep => {}
        }
    }
    summary
}

fn evaluate_all_canonical(
    canonical_apps: &std::collections::HashMap<String, CanonicalAppItem>,
) -> Vec<CleanupEntry> {
    let mut names: Vec<&String> = canonical_apps.keys().collect();
    names.sort();

    let mut entries = Vec::new();
    for name in names {
        if let Some(item) = canonical_apps.get(name) {
            if let Some(entry) = evaluate_cleanup_candidate(name, item) {
                entries.push(entry);
            }
        }
    }
    entries
}

/// Preview or conservatively apply cleanup of stale linked-worktree entries.
///
/// - Preview (`apply == false`) never mutates the registry.
/// - Apply (`apply == true`) holds the exclusive registry write lock, re-evaluates
///   every candidate inside the lock, removes only verified stale entries whose
///   ports are strictly free and unexposed, and never stops any process.
pub fn cleanup_worktrees(registry: &PortRegistry, apply: bool) -> Result<CleanupReport, String> {
    if !apply {
        let canonical = registry.try_load_canonical_apps()?;
        let entries = evaluate_all_canonical(&canonical.apps);
        let summary = summarize(&entries);
        return Ok(CleanupReport {
            mode: "preview".to_string(),
            applied: false,
            summary,
            entries,
        });
    }

    registry.with_write_lock(|| {
        let fixed = registry.try_load_fixed_services()?;
        let mut canonical = registry.try_load_canonical_apps()?;
        let machines = registry.try_load_all_machines()?;

        let mut entries = evaluate_all_canonical(&canonical.apps);
        let stale_names: HashSet<String> = entries
            .iter()
            .filter(|e| e.status == CleanupStatus::Stale)
            .map(|e| e.name.clone())
            .collect();

        if !stale_names.is_empty() {
            for name in &stale_names {
                canonical.apps.remove(name);
            }
            registry.write_canonical_apps_unlocked(&canonical)?;
            let merged = PortRegistry::merge_state(&fixed, &canonical, &machines);
            registry.write_ports_json_from_merged_unlocked(&merged)?;

            for entry in &mut entries {
                if entry.status == CleanupStatus::Stale {
                    entry.action = CleanupAction::Removed;
                }
            }
        }

        let summary = summarize(&entries);
        Ok(CleanupReport {
            mode: "apply".to_string(),
            applied: true,
            summary,
            entries,
        })
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute SHA-256 via the `sha2` crate so worktree IDs and namespace slots
/// remain deterministic and byte-identical across Rust versions and platforms.
fn sha256(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_known_vector() {
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_parse_port_range_valid_and_invalid() {
        assert_eq!(parse_port_range("4500-4599").unwrap(), (4500, 4599));
        assert_eq!(parse_port_range(" 4200 - 4200 ").unwrap(), (4200, 4200));
        assert!(parse_port_range("0-100").is_err());
        assert!(parse_port_range("4600-4500").is_err());
        assert!(parse_port_range("4500").is_err());
        assert!(parse_port_range("abc-def").is_err());
    }

    #[test]
    fn test_is_already_worktree_scoped() {
        assert!(is_already_worktree_scoped("api@wt-3f9a12c4"));
        assert!(!is_already_worktree_scoped("api"));
        assert!(!is_already_worktree_scoped("@wt-3f9a12c4"));
        assert!(!is_already_worktree_scoped("api@wt-3F9A12C4"));
        assert!(!is_already_worktree_scoped("api@wt-123"));
    }

    #[test]
    fn test_derive_worktree_namespace_deterministic_and_offset_shift() {
        let digest = sha256(b"worktree-a");
        let ns1 = derive_worktree_namespace(&digest, 100, 10).unwrap();
        let ns2 = derive_worktree_namespace(&digest, 100, 10).unwrap();
        assert_eq!(ns1, ns2);
        assert_eq!(ns1.outer_range, (4100, 4999));
        assert!(ns1.preferred_range.0 >= 4100 && ns1.preferred_range.1 <= 4999);
        assert_eq!(ns1.preferred_range.1 - ns1.preferred_range.0, 9);

        let ns_shifted = derive_worktree_namespace(&digest, 1000, 20).unwrap();
        assert_eq!(ns_shifted.outer_range, (5000, 5999));
        assert!(ns_shifted.preferred_range.0 >= 5000 && ns_shifted.preferred_range.1 <= 5999);
        assert_eq!(
            ns_shifted.preferred_range.1 - ns_shifted.preferred_range.0,
            19
        );

        let ns_zero = derive_worktree_namespace(&digest, 0, 10).unwrap();
        assert_eq!(ns_zero.outer_range, (4000, 4999));

        assert!(derive_worktree_namespace(&digest, 65000, 10).is_err());
        assert!(derive_worktree_namespace(&digest, 100, 0).is_err());
    }

    #[test]
    fn test_parse_worktree_list_porcelain_z_valid_and_unusual_paths() {
        let sample = b"worktree /repo\0HEAD 1111111\0branch refs/heads/main\0\0\
worktree /repo-wt-a\0HEAD 2222222\0detached\0prunable gitdir file points to non-existent location\0\0\
worktree /repo with spaces\nand\ttab\0HEAD 3333333\0branch refs/heads/feat\0locked on\nremovable drive\0\0\
worktree /bare.git\0bare\0\0";

        let entries = parse_worktree_list_porcelain_z(sample).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].path, PathBuf::from("/repo"));
        assert!(!entries[0].prunable && !entries[0].locked && !entries[0].bare);
        assert_eq!(entries[1].path, PathBuf::from("/repo-wt-a"));
        assert!(entries[1].prunable && !entries[1].locked);
        assert_eq!(
            entries[2].path,
            PathBuf::from("/repo with spaces\nand\ttab")
        );
        assert!(!entries[2].prunable && entries[2].locked);
        assert_eq!(entries[3].path, PathBuf::from("/bare.git"));
        assert!(entries[3].bare);
    }

    #[test]
    fn test_parse_worktree_list_porcelain_z_rejects_empty_and_malformed() {
        assert!(parse_worktree_list_porcelain_z(b"").is_err());
        assert!(parse_worktree_list_porcelain_z(b"\0\0").is_err());
        assert!(parse_worktree_list_porcelain_z(b"worktree /repo\0HEAD 111\0").is_err());
        assert!(parse_worktree_list_porcelain_z(b"worktree /repo\0\0").is_err());
        assert!(parse_worktree_list_porcelain_z(b"HEAD 111\0\0").is_err());
        assert!(parse_worktree_list_porcelain_z(b"worktree relative/path\0HEAD 111\0\0").is_err());
        assert!(parse_worktree_list_porcelain_z(
            b"worktree /repo\0HEAD 111\0worktree /repo2\0HEAD 222\0\0"
        )
        .is_err());
        assert!(parse_worktree_list_porcelain_z(b"worktree /repo\nHEAD 111\n\n").is_err());
    }

    #[test]
    fn test_worktree_digest_id_stable() {
        let id = worktree_id_from_paths(Path::new("/repo/.git"), Path::new("/repo-wt-a"));
        assert_eq!(id.len(), WORKTREE_ID_HEX_LEN);
        assert!(is_valid_worktree_id(&id));
        // Pin exact SHA-256 digest prefix of length-prefixed ("/repo/.git", "/repo-wt-a")
        // to guarantee byte-identical IDs after switching from hand-written SHA-256 to sha2.
        assert_eq!(id, "32d519d8");
    }

    #[test]
    fn test_detect_worktree_from_dot_git_matches_git_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let wt = tmp.path().join("wt");
        fs::create_dir_all(&repo).unwrap();

        let run_clean_git = |dir: &Path, args: &[&str]| {
            let status = git_command(true)
                .current_dir(dir)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {:?} failed", args);
        };
        run_clean_git(&repo, &["init", "-b", "main"]);
        run_clean_git(&repo, &["config", "user.email", "test@example.com"]);
        run_clean_git(&repo, &["config", "user.name", "Test User"]);
        fs::write(repo.join("README.md"), "hi\n").unwrap();
        run_clean_git(&repo, &["add", "."]);
        run_clean_git(&repo, &["commit", "-m", "init"]);
        run_clean_git(
            &repo,
            &["worktree", "add", "-b", "feat", wt.to_str().unwrap()],
        );

        let via_git_main = detect_worktree(&repo).unwrap();
        let via_file_main = detect_worktree_from_dot_git(&repo).unwrap();
        assert_eq!(via_git_main, via_file_main);
        assert!(!via_file_main.is_linked);

        let via_git_wt = detect_worktree(&wt).unwrap();
        let via_file_wt = detect_worktree_from_dot_git(&wt).unwrap();
        assert_eq!(via_git_wt, via_file_wt);
        assert!(via_file_wt.is_linked);
    }
}
