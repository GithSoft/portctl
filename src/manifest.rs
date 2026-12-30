//! Explicit loader and strict validator for optional `portctl.toml` project manifests.
//!
//! A project manifest declares a project identifier and one or more named local services:
//!
//! ```toml
//! project = "demo"
//!
//! [services.api]
//! command = ["node", "server.js"]
//! cwd = "services/api"
//! preferred_port = 4001
//! port_env = "API_PORT"
//!
//! [services.api.env]
//! NODE_ENV = "development"
//! ```
//!
//! Manifests are loaded only when explicitly requested by project-aware callers; existing
//! single-service commands remain untouched. Validation runs in full before any validated
//! [`Manifest`] is returned so callers never mutate local state or spawn processes from an
//! invalid or ambiguous configuration.

use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Default manifest filename checked explicitly by project subcommands.
pub const DEFAULT_MANIFEST_FILE: &str = "portctl.toml";

/// Default environment variable injected with a service's allocated port for that child only.
pub const DEFAULT_PORT_ENV: &str = "PORT";

/// Minimum valid TCP port for `preferred_port`.
pub const MIN_PORT: u16 = 1;

/// Maximum valid TCP port for `preferred_port`.
pub const MAX_PORT: u16 = u16::MAX;

/// Maximum length in bytes/characters for project names and service IDs.
pub const MAX_ID_LEN: usize = 64;

const MAX_SYMLINK_HOPS: usize = 40;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com0", "com1", "com2", "com3", "com4", "com5", "com6", "com7",
    "com8", "com9", "lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// A fully validated `portctl.toml` project manifest.
///
/// Fields are immutable after construction so callers can rely on all validation invariants
/// (cross-platform safe IDs, deterministic ordering, valid environment keys, non-conflicting
/// port overrides, valid ports, non-empty executables, and in-root working directories).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Manifest {
    project: String,
    manifest_path: PathBuf,
    project_root: PathBuf,
    services: BTreeMap<String, ServiceSpec>,
}

/// A fully validated service entry from `[services.<id>]`.
///
/// `Debug` and `Serialize` intentionally redact `env` values and `command`
/// arguments so logging or serializing a [`Manifest`] never leaks secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    id: String,
    command: Vec<String>,
    cwd: Option<PathBuf>,
    resolved_cwd: PathBuf,
    env: BTreeMap<String, String>,
    preferred_port: Option<u16>,
    port_env: String,
}

impl fmt::Debug for ServiceSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let program = self
            .command
            .first()
            .map(String::as_str)
            .unwrap_or("<empty>");
        let arg_count = self.command.len().saturating_sub(1);
        let env_keys: Vec<&str> = self.env.keys().map(String::as_str).collect();
        f.debug_struct("ServiceSpec")
            .field("id", &self.id)
            .field("program", &program)
            .field("arg_count", &arg_count)
            .field("cwd", &self.cwd)
            .field("resolved_cwd", &self.resolved_cwd)
            .field("env_keys", &env_keys)
            .field("env_values", &"<redacted>")
            .field("preferred_port", &self.preferred_port)
            .field("port_env", &self.port_env)
            .finish()
    }
}

impl Serialize for ServiceSpec {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let program = self.command.first().map(String::as_str).unwrap_or("");
        let arg_count = self.command.len().saturating_sub(1);
        let env_keys: Vec<&str> = self.env.keys().map(String::as_str).collect();
        let mut state = serializer.serialize_struct("ServiceSpec", 8)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("program", program)?;
        state.serialize_field("arg_count", &arg_count)?;
        state.serialize_field("cwd", &self.cwd)?;
        state.serialize_field("resolved_cwd", &self.resolved_cwd)?;
        state.serialize_field("env_keys", &env_keys)?;
        state.serialize_field("preferred_port", &self.preferred_port)?;
        state.serialize_field("port_env", &self.port_env)?;
        state.end()
    }
}

/// Category of a manifest validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationErrorKind {
    NullCharacter,
    InvalidProjectId,
    EmptyServices,
    InvalidServiceId,
    DuplicateServiceId,
    EmptyCommand,
    EmptyExecutable,
    InvalidCommandArgument,
    InvalidCwd,
    CwdEscapesProjectRoot,
    InvalidPortEnv,
    InvalidEnvKey,
    DuplicateEnvKey,
    ConflictingEnvOverride,
    InvalidPreferredPort,
    DuplicatePreferredPort,
}

/// A single actionable validation failure within a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub field: String,
    pub kind: ValidationErrorKind,
    pub message: String,
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

/// Errors returned when loading, parsing, or validating a project manifest.
#[derive(Debug)]
pub enum ManifestError {
    Io {
        path: PathBuf,
        source: io::Error,
    },
    Parse {
        path: PathBuf,
        message: String,
    },
    Validation {
        path: PathBuf,
        issues: Vec<ValidationIssue>,
    },
}

impl ManifestError {
    /// Path associated with this manifest error.
    pub fn path(&self) -> &Path {
        match self {
            Self::Io { path, .. } | Self::Parse { path, .. } | Self::Validation { path, .. } => {
                path
            }
        }
    }

    /// Validation issues collected for [`ManifestError::Validation`], or an empty slice otherwise.
    pub fn issues(&self) -> &[ValidationIssue] {
        match self {
            Self::Validation { issues, .. } => issues,
            Self::Io { .. } | Self::Parse { .. } => &[],
        }
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(
                    f,
                    "Failed to read manifest '{}': {}",
                    path.display(),
                    source
                )
            }
            Self::Parse { path, message } => {
                write!(
                    f,
                    "Failed to parse manifest '{}': {}",
                    path.display(),
                    message
                )
            }
            Self::Validation { path, issues } => {
                writeln!(f, "Invalid manifest '{}':", path.display())?;
                for issue in issues {
                    writeln!(f, "  - {}", issue)?;
                }
                Ok(())
            }
        }
    }
}

impl Error for ManifestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Parse { .. } | Self::Validation { .. } => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    project: String,
    services: BTreeMap<String, RawService>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawService {
    command: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    preferred_port: Option<i64>,
    #[serde(default)]
    port_env: Option<String>,
}

/// Convenience helper equivalent to [`Manifest::load`].
pub fn load_manifest(path: impl AsRef<Path>) -> Result<Manifest, ManifestError> {
    Manifest::load(path)
}

impl Manifest {
    /// Load and strictly validate a manifest file at an explicit filesystem path.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ManifestError> {
        let requested_path = path.as_ref();
        let content = fs::read_to_string(requested_path).map_err(|source| ManifestError::Io {
            path: requested_path.to_path_buf(),
            source,
        })?;

        let raw_parent = match requested_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let project_root = fs::canonicalize(raw_parent).map_err(|source| ManifestError::Io {
            path: requested_path.to_path_buf(),
            source,
        })?;
        let manifest_path = match requested_path.file_name() {
            Some(name) => project_root.join(name),
            None => requested_path.to_path_buf(),
        };

        Self::parse_with_paths(&content, manifest_path, project_root)
    }

    /// Load and strictly validate `<dir>/portctl.toml`.
    pub fn load_from_dir(dir: impl AsRef<Path>) -> Result<Self, ManifestError> {
        Self::load(dir.as_ref().join(DEFAULT_MANIFEST_FILE))
    }

    /// Parse and strictly validate TOML manifest content anchored at `project_root`.
    ///
    /// If `project_root` exists on disk, it is canonicalized so symlink checks behave
    /// consistently across platforms (for example `/tmp` -> `/private/tmp` on macOS).
    pub fn parse_str(content: &str, project_root: impl AsRef<Path>) -> Result<Self, ManifestError> {
        let raw_root = project_root.as_ref();
        let resolved_root =
            fs::canonicalize(raw_root).unwrap_or_else(|_| normalize_lexical_path(raw_root));
        let manifest_path = resolved_root.join(DEFAULT_MANIFEST_FILE);
        Self::parse_with_paths(content, manifest_path, resolved_root)
    }

    fn parse_with_paths(
        content: &str,
        manifest_path: PathBuf,
        project_root: PathBuf,
    ) -> Result<Self, ManifestError> {
        if content.contains('\0') {
            return Err(ManifestError::Validation {
                path: manifest_path,
                issues: vec![ValidationIssue {
                    field: "manifest".to_string(),
                    kind: ValidationErrorKind::NullCharacter,
                    message: "manifest content must not contain NUL bytes".to_string(),
                }],
            });
        }

        let raw: RawManifest = toml::from_str(content).map_err(|err| ManifestError::Parse {
            path: manifest_path.clone(),
            message: err.to_string(),
        })?;

        validate_raw_manifest(raw, manifest_path, project_root)
    }

    /// Validated project identifier from top-level `project`.
    pub fn project(&self) -> &str {
        &self.project
    }

    /// Path to the loaded manifest file.
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Canonical project root directory (the directory containing the manifest).
    pub fn project_root(&self) -> &Path {
        &self.project_root
    }

    /// All validated services in deterministic lexicographical ID order.
    pub fn services(&self) -> &BTreeMap<String, ServiceSpec> {
        &self.services
    }

    /// Look up a validated service by ID.
    pub fn service(&self, id: &str) -> Option<&ServiceSpec> {
        self.services.get(id)
    }

    /// Iterate over service IDs in deterministic lexicographical order.
    pub fn service_ids(&self) -> impl Iterator<Item = &str> {
        self.services.keys().map(String::as_str)
    }
}

impl ServiceSpec {
    /// Service identifier from `[services.<id>]`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Full non-empty command vector (`[executable, arg1, ...]`).
    pub fn command(&self) -> &[String] {
        &self.command
    }

    /// Executable name or path (`command[0]`), guaranteed non-empty.
    pub fn executable(&self) -> &str {
        &self.command[0]
    }

    /// Command arguments (`command[1..]`).
    pub fn args(&self) -> &[String] {
        &self.command[1..]
    }

    /// Normalized relative working directory if explicitly declared in the manifest.
    pub fn cwd(&self) -> Option<&Path> {
        self.cwd.as_deref()
    }

    /// Resolved working directory guaranteed to remain within [`Manifest::project_root`].
    ///
    /// Defaults to [`Manifest::project_root`] when `cwd` is omitted.
    pub fn resolved_cwd(&self) -> &Path {
        &self.resolved_cwd
    }

    /// Child-only environment variables in deterministic lexicographical key order.
    pub fn env(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    /// Optional preferred TCP port in `1..=65535`, unique across services in the manifest.
    pub fn preferred_port(&self) -> Option<u16> {
        self.preferred_port
    }

    /// Environment variable name injected with this service's assigned port (defaults to `"PORT"`).
    pub fn port_env(&self) -> &str {
        &self.port_env
    }
}

/// Returns `true` if `id` satisfies the conservative cross-platform identifier rules:
///
/// - Length `1..=64`
/// - Lowercase ASCII letters/digits with optional internal `-` or `_`
/// - Starts and ends with `[a-z0-9]`
/// - Not a Windows reserved device name (`con`, `prn`, `aux`, `nul`, `com0`..`com9`, `lpt0`..`lpt9`)
pub fn is_valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ID_LEN {
        return false;
    }

    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !is_lower_alnum(first) || !is_lower_alnum(last) {
        return false;
    }

    if !bytes
        .iter()
        .all(|&b| is_lower_alnum(b) || b == b'-' || b == b'_')
    {
        return false;
    }

    !WINDOWS_RESERVED_NAMES.contains(&id)
}

/// Returns `true` if `key` is a conservative cross-platform environment variable name:
/// `[A-Za-z_][A-Za-z0-9_]*`.
pub fn is_valid_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() {
        return false;
    }

    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }

    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

fn validate_raw_manifest(
    raw: RawManifest,
    manifest_path: PathBuf,
    project_root: PathBuf,
) -> Result<Manifest, ManifestError> {
    let mut issues = Vec::new();

    // 1. Validate top-level project identifier.
    if raw.project.contains('\0') {
        issues.push(ValidationIssue {
            field: "project".to_string(),
            kind: ValidationErrorKind::NullCharacter,
            message: "project identifier must not contain NUL characters".to_string(),
        });
    } else if !is_valid_id(&raw.project) {
        issues.push(ValidationIssue {
            field: "project".to_string(),
            kind: ValidationErrorKind::InvalidProjectId,
            message: invalid_id_reason("project", &raw.project),
        });
    }

    // 2. Require at least one declared service.
    if raw.services.is_empty() {
        issues.push(ValidationIssue {
            field: "services".to_string(),
            kind: ValidationErrorKind::EmptyServices,
            message: "manifest must declare at least one service under [services.<id>]".to_string(),
        });
    }

    // 3. Validate each service in deterministic BTreeMap order.
    let mut validated_services = BTreeMap::new();
    let mut seen_service_ids_lower: BTreeMap<String, String> = BTreeMap::new();
    let mut preferred_port_owners: BTreeMap<u16, Vec<String>> = BTreeMap::new();

    for (service_id, raw_service) in raw.services {
        let prefix = format!("services.{}", service_id);

        if service_id.contains('\0') {
            issues.push(ValidationIssue {
                field: prefix.clone(),
                kind: ValidationErrorKind::NullCharacter,
                message: "service ID must not contain NUL characters".to_string(),
            });
        } else if !is_valid_id(&service_id) {
            issues.push(ValidationIssue {
                field: prefix.clone(),
                kind: ValidationErrorKind::InvalidServiceId,
                message: invalid_id_reason("service ID", &service_id),
            });
        }

        let lower_id = service_id.to_ascii_lowercase();
        if let Some(existing) = seen_service_ids_lower.get(&lower_id) {
            issues.push(ValidationIssue {
                field: prefix.clone(),
                kind: ValidationErrorKind::DuplicateServiceId,
                message: format!(
                    "service ID '{}' collides case-insensitively with '{}'",
                    service_id, existing
                ),
            });
        } else {
            seen_service_ids_lower.insert(lower_id, service_id.clone());
        }

        // Validate command and executable.
        validate_command(&prefix, &raw_service.command, &mut issues);

        // Validate and resolve cwd within project root.
        let (normalized_cwd, resolved_cwd) = match raw_service.cwd.as_deref() {
            None => (None, project_root.clone()),
            Some(raw_cwd) => match resolve_cwd_within_root(&prefix, &project_root, raw_cwd) {
                Ok((rel, resolved)) => (Some(rel), resolved),
                Err(issue) => {
                    issues.push(issue);
                    (None, project_root.clone())
                }
            },
        };

        // Validate port_env (defaults to "PORT").
        let (port_env, port_env_valid) = match raw_service.port_env {
            None => (DEFAULT_PORT_ENV.to_string(), true),
            Some(val) => {
                if val.contains('\0') {
                    issues.push(ValidationIssue {
                        field: format!("{}.port_env", prefix),
                        kind: ValidationErrorKind::NullCharacter,
                        message: "port_env must not contain NUL characters".to_string(),
                    });
                    (val, false)
                } else if !is_valid_env_key(&val) {
                    issues.push(ValidationIssue {
                        field: format!("{}.port_env", prefix),
                        kind: ValidationErrorKind::InvalidPortEnv,
                        message: format!(
                            "invalid environment variable name '{}' (expected [A-Za-z_][A-Za-z0-9_]*)",
                            val
                        ),
                    });
                    (val, false)
                } else {
                    (val, true)
                }
            }
        };

        // Validate env keys, values, case-insensitive collisions, and port_env override conflicts.
        let mut seen_env_upper: BTreeMap<String, String> = BTreeMap::new();
        for (key, value) in &raw_service.env {
            let env_field = format!("{}.env.{}", prefix, key);

            if key.contains('\0') {
                issues.push(ValidationIssue {
                    field: env_field.clone(),
                    kind: ValidationErrorKind::NullCharacter,
                    message: "environment variable key must not contain NUL characters".to_string(),
                });
            } else if !is_valid_env_key(key) {
                issues.push(ValidationIssue {
                    field: env_field.clone(),
                    kind: ValidationErrorKind::InvalidEnvKey,
                    message: format!(
                        "invalid environment variable name '{}' (expected [A-Za-z_][A-Za-z0-9_]*)",
                        key
                    ),
                });
            } else {
                let upper = key.to_ascii_uppercase();
                if let Some(existing) = seen_env_upper.get(&upper) {
                    issues.push(ValidationIssue {
                        field: env_field.clone(),
                        kind: ValidationErrorKind::DuplicateEnvKey,
                        message: format!(
                            "environment variable '{}' collides case-insensitively with '{}'",
                            key, existing
                        ),
                    });
                } else {
                    seen_env_upper.insert(upper, key.clone());
                }

                if port_env_valid && key.eq_ignore_ascii_case(&port_env) {
                    issues.push(ValidationIssue {
                        field: env_field.clone(),
                        kind: ValidationErrorKind::ConflictingEnvOverride,
                        message: format!(
                            "environment variable '{}' conflicts with port_env '{}'",
                            key, port_env
                        ),
                    });
                }
            }

            if value.contains('\0') {
                issues.push(ValidationIssue {
                    field: env_field,
                    kind: ValidationErrorKind::NullCharacter,
                    message: format!(
                        "environment variable '{}' value must not contain NUL characters",
                        key
                    ),
                });
            }
        }

        // Validate preferred_port range.
        let preferred_port = match raw_service.preferred_port {
            None => None,
            Some(port) => {
                if !(i64::from(MIN_PORT)..=i64::from(MAX_PORT)).contains(&port) {
                    issues.push(ValidationIssue {
                        field: format!("{}.preferred_port", prefix),
                        kind: ValidationErrorKind::InvalidPreferredPort,
                        message: format!(
                            "preferred_port {} is out of range (expected {}..={})",
                            port, MIN_PORT, MAX_PORT
                        ),
                    });
                    None
                } else {
                    let port_u16 = port as u16;
                    preferred_port_owners
                        .entry(port_u16)
                        .or_default()
                        .push(service_id.clone());
                    Some(port_u16)
                }
            }
        };

        validated_services.insert(
            service_id.clone(),
            ServiceSpec {
                id: service_id,
                command: raw_service.command,
                cwd: normalized_cwd,
                resolved_cwd,
                env: raw_service.env,
                preferred_port,
                port_env,
            },
        );
    }

    // 4. Reject duplicate preferred_port assignments across services in deterministic port order.
    for (port, owners) in preferred_port_owners {
        if owners.len() > 1 {
            let joined = owners.join(", ");
            for owner in &owners {
                issues.push(ValidationIssue {
                    field: format!("services.{}.preferred_port", owner),
                    kind: ValidationErrorKind::DuplicatePreferredPort,
                    message: format!(
                        "preferred_port {} is declared by multiple services ({})",
                        port, joined
                    ),
                });
            }
        }
    }

    if !issues.is_empty() {
        return Err(ManifestError::Validation {
            path: manifest_path,
            issues,
        });
    }

    Ok(Manifest {
        project: raw.project,
        manifest_path,
        project_root,
        services: validated_services,
    })
}

fn validate_command(prefix: &str, command: &[String], issues: &mut Vec<ValidationIssue>) {
    let field = format!("{}.command", prefix);
    if command.is_empty() {
        issues.push(ValidationIssue {
            field,
            kind: ValidationErrorKind::EmptyCommand,
            message: "command must contain an executable and optional arguments".to_string(),
        });
        return;
    }

    let executable = &command[0];
    if executable.contains('\0') {
        issues.push(ValidationIssue {
            field: format!("{}[0]", field),
            kind: ValidationErrorKind::NullCharacter,
            message: "executable must not contain NUL characters".to_string(),
        });
    } else if executable.trim().is_empty() {
        issues.push(ValidationIssue {
            field: format!("{}[0]", field),
            kind: ValidationErrorKind::EmptyExecutable,
            message: "executable must not be empty or whitespace".to_string(),
        });
    } else if executable.chars().any(|c| c.is_control()) {
        issues.push(ValidationIssue {
            field: format!("{}[0]", field),
            kind: ValidationErrorKind::InvalidCommandArgument,
            message: "executable must not contain control characters".to_string(),
        });
    }

    for (idx, arg) in command.iter().enumerate().skip(1) {
        if arg.contains('\0') {
            issues.push(ValidationIssue {
                field: format!("{}[{}]", field, idx),
                kind: ValidationErrorKind::NullCharacter,
                message: "command argument must not contain NUL characters".to_string(),
            });
        }
    }
}

fn invalid_id_reason(kind: &str, value: &str) -> String {
    if value.is_empty() {
        return format!("{} must not be empty", kind);
    }
    if value.len() > MAX_ID_LEN {
        return format!(
            "{} '{}' exceeds maximum length of {} characters",
            kind, value, MAX_ID_LEN
        );
    }
    if WINDOWS_RESERVED_NAMES.contains(&value) {
        return format!(
            "{} '{}' is a reserved cross-platform device name",
            kind, value
        );
    }
    format!(
        "{} '{}' must use conservative lowercase syntax: 1..={} chars of [a-z0-9_-], starting and ending with [a-z0-9]",
        kind, value, MAX_ID_LEN
    )
}

fn has_windows_drive_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn resolve_cwd_within_root(
    prefix: &str,
    project_root: &Path,
    raw_cwd: &str,
) -> Result<(PathBuf, PathBuf), ValidationIssue> {
    let field = format!("{}.cwd", prefix);

    if raw_cwd.contains('\0') {
        return Err(ValidationIssue {
            field,
            kind: ValidationErrorKind::NullCharacter,
            message: "cwd must not contain NUL characters".to_string(),
        });
    }

    if raw_cwd.trim().is_empty() {
        return Err(ValidationIssue {
            field,
            kind: ValidationErrorKind::InvalidCwd,
            message: "cwd must not be empty or whitespace (omit cwd to use project root)"
                .to_string(),
        });
    }

    if raw_cwd.chars().any(|c| c.is_control()) {
        return Err(ValidationIssue {
            field,
            kind: ValidationErrorKind::InvalidCwd,
            message: "cwd must not contain control characters".to_string(),
        });
    }

    if raw_cwd.starts_with('/')
        || raw_cwd.starts_with('\\')
        || has_windows_drive_prefix(raw_cwd)
        || Path::new(raw_cwd).is_absolute()
    {
        return Err(ValidationIssue {
            field,
            kind: ValidationErrorKind::CwdEscapesProjectRoot,
            message: format!(
                "cwd '{}' must be a relative path within project root",
                raw_cwd
            ),
        });
    }

    if raw_cwd.contains('\\') {
        return Err(ValidationIssue {
            field,
            kind: ValidationErrorKind::InvalidCwd,
            message: format!(
                "cwd '{}' must use '/' path separators for cross-platform safety",
                raw_cwd
            ),
        });
    }

    let mut queue: VecDeque<String> = raw_cwd
        .split('/')
        .filter(|seg| !seg.is_empty())
        .map(str::to_string)
        .collect();

    let mut current = project_root.to_path_buf();
    let mut symlink_hops = 0usize;

    while let Some(seg) = queue.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if current == project_root || !current.pop() || !current.starts_with(project_root) {
                return Err(ValidationIssue {
                    field,
                    kind: ValidationErrorKind::CwdEscapesProjectRoot,
                    message: format!("cwd '{}' escapes project root", raw_cwd),
                });
            }
            continue;
        }

        let candidate = current.join(&seg);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                symlink_hops += 1;
                if symlink_hops > MAX_SYMLINK_HOPS {
                    return Err(ValidationIssue {
                        field,
                        kind: ValidationErrorKind::InvalidCwd,
                        message: format!(
                            "cwd '{}' exceeds maximum symlink resolution depth ({})",
                            raw_cwd, MAX_SYMLINK_HOPS
                        ),
                    });
                }

                let target = fs::read_link(&candidate).map_err(|err| ValidationIssue {
                    field: field.clone(),
                    kind: ValidationErrorKind::InvalidCwd,
                    message: format!("failed to read symlink for cwd '{}': {}", raw_cwd, err),
                })?;

                if target.is_absolute() {
                    if let Ok(canon) = fs::canonicalize(&candidate) {
                        if !canon.starts_with(project_root) {
                            return Err(ValidationIssue {
                                field,
                                kind: ValidationErrorKind::CwdEscapesProjectRoot,
                                message: format!(
                                    "cwd '{}' resolves outside project root via symlink",
                                    raw_cwd
                                ),
                            });
                        }
                        current = canon;
                    } else if let Some(resolved_dangling) =
                        resolve_dangling_absolute_target(project_root, &target)
                    {
                        current = resolved_dangling;
                    } else {
                        return Err(ValidationIssue {
                            field,
                            kind: ValidationErrorKind::CwdEscapesProjectRoot,
                            message: format!(
                                "cwd '{}' resolves outside project root via symlink",
                                raw_cwd
                            ),
                        });
                    }
                } else {
                    let target_segments =
                        path_to_relative_segments(&target).ok_or_else(|| ValidationIssue {
                            field: field.clone(),
                            kind: ValidationErrorKind::CwdEscapesProjectRoot,
                            message: format!(
                                "cwd '{}' resolves outside project root via symlink",
                                raw_cwd
                            ),
                        })?;
                    for s in target_segments.into_iter().rev() {
                        queue.push_front(s);
                    }
                }
            }
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(ValidationIssue {
                        field,
                        kind: ValidationErrorKind::InvalidCwd,
                        message: format!(
                            "cwd '{}' traverses or targets a non-directory path",
                            raw_cwd
                        ),
                    });
                }
                current = candidate;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                current = candidate;
            }
            Err(err) => {
                return Err(ValidationIssue {
                    field,
                    kind: ValidationErrorKind::InvalidCwd,
                    message: format!("invalid cwd '{}': {}", raw_cwd, err),
                });
            }
        }
    }

    if !current.starts_with(project_root) {
        return Err(ValidationIssue {
            field,
            kind: ValidationErrorKind::CwdEscapesProjectRoot,
            message: format!("cwd '{}' escapes project root", raw_cwd),
        });
    }

    match fs::metadata(&current) {
        Ok(meta) if !meta.is_dir() => {
            return Err(ValidationIssue {
                field,
                kind: ValidationErrorKind::InvalidCwd,
                message: format!("cwd '{}' points to a non-directory path", raw_cwd),
            });
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(ValidationIssue {
                field,
                kind: ValidationErrorKind::InvalidCwd,
                message: format!("invalid cwd '{}': {}", raw_cwd, err),
            });
        }
    }

    let relative = match current.strip_prefix(project_root) {
        Ok(rel) if rel.as_os_str().is_empty() => PathBuf::from("."),
        Ok(rel) => rel.to_path_buf(),
        Err(_) => {
            return Err(ValidationIssue {
                field,
                kind: ValidationErrorKind::CwdEscapesProjectRoot,
                message: format!("cwd '{}' escapes project root", raw_cwd),
            });
        }
    };

    Ok((relative, current))
}

fn path_to_relative_segments(path: &Path) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => segments.push(".".to_string()),
            Component::ParentDir => segments.push("..".to_string()),
            Component::Normal(os) => segments.push(os.to_str()?.to_string()),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(segments)
}

enum TailComponent {
    CurDir,
    ParentDir,
    Normal(OsString),
}

fn resolve_dangling_absolute_target(project_root: &Path, target: &Path) -> Option<PathBuf> {
    // Walk up from `target` until we find the deepest existing ancestor so symlinks like
    // `/tmp` -> `/private/tmp` are canonicalized before checking containment in `project_root`.
    let mut probe = target.to_path_buf();
    let mut tail: Vec<TailComponent> = Vec::new();

    let mut base = loop {
        if let Ok(canon) = fs::canonicalize(&probe) {
            break canon;
        }
        let tail_item = {
            let mut comps = probe.components();
            match comps.next_back()? {
                Component::CurDir => TailComponent::CurDir,
                Component::ParentDir => TailComponent::ParentDir,
                Component::Normal(seg) => TailComponent::Normal(seg.to_os_string()),
                Component::RootDir | Component::Prefix(_) => return None,
            }
        };
        let parent = probe.parent()?.to_path_buf();
        if parent == probe {
            return None;
        }
        tail.push(tail_item);
        probe = parent;
    };

    if !base.starts_with(project_root) {
        return None;
    }

    for comp in tail.into_iter().rev() {
        match comp {
            TailComponent::CurDir => {}
            TailComponent::ParentDir => {
                if base == project_root || !base.pop() || !base.starts_with(project_root) {
                    return None;
                }
            }
            TailComponent::Normal(seg) => {
                base.push(seg);
            }
        }
    }

    if base.starts_with(project_root) {
        Some(base)
    } else {
        None
    }
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}
