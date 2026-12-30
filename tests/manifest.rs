use portctl::manifest::{
    is_valid_env_key, is_valid_id, load_manifest, Manifest, ManifestError, ValidationErrorKind,
    DEFAULT_MANIFEST_FILE, DEFAULT_PORT_ENV, MAX_ID_LEN, MAX_PORT, MIN_PORT,
};
use std::fs;
use std::path::{Path, PathBuf};

fn fixture_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("manifest")
        .join(rel)
}

fn assert_validation_kind(err: &ManifestError, expected: ValidationErrorKind) {
    match err {
        ManifestError::Validation { issues, .. } => {
            assert!(
                issues.iter().any(|issue| issue.kind == expected),
                "expected validation kind {:?}, got issues: {:?}",
                expected,
                issues
            );
        }
        other => panic!(
            "expected ManifestError::Validation({:?}), got: {:?}",
            expected, other
        ),
    }
}

#[test]
fn loads_valid_demo_fixture_with_deterministic_ordering_and_defaults() {
    let manifest_file = fixture_path("demo/portctl.toml");
    let manifest = Manifest::load(&manifest_file).expect("demo fixture should validate");
    let loaded_via_fn = load_manifest(&manifest_file).expect("load_manifest should match");
    let loaded_via_dir =
        Manifest::load_from_dir(fixture_path("demo")).expect("load_from_dir should match");

    assert_eq!(manifest, loaded_via_fn);
    assert_eq!(manifest, loaded_via_dir);
    assert_eq!(manifest.project(), "demo");
    assert_eq!(
        manifest.manifest_path().file_name().unwrap(),
        DEFAULT_MANIFEST_FILE
    );

    let expected_root = fs::canonicalize(fixture_path("demo")).unwrap();
    assert_eq!(manifest.project_root(), expected_root.as_path());

    // Fixture declares web -> api -> worker; validated map must be sorted lexicographically.
    let ids: Vec<&str> = manifest.service_ids().collect();
    assert_eq!(ids, vec!["api", "web", "worker"]);
    assert_eq!(manifest.services().len(), 3);
    assert!(manifest.service("missing").is_none());

    // Explicit port_env = "API_PORT" allows PORT in child env without conflict.
    let api = manifest.service("api").expect("api service present");
    assert_eq!(api.id(), "api");
    assert_eq!(api.executable(), "node");
    assert_eq!(api.args(), &["server.js", "--watch"]);
    assert_eq!(api.command(), &["node", "server.js", "--watch"]);
    assert_eq!(api.cwd(), Some(Path::new("api")));
    assert_eq!(api.resolved_cwd(), expected_root.join("api").as_path());
    assert_eq!(api.preferred_port(), Some(4002));
    assert_eq!(api.port_env(), "API_PORT");
    let api_env_keys: Vec<&str> = api.env().keys().map(String::as_str).collect();
    assert_eq!(api_env_keys, vec!["LOG_LEVEL", "PORT"]);
    assert_eq!(
        api.env().get("LOG_LEVEL").map(String::as_str),
        Some("debug")
    );
    assert_eq!(api.env().get("PORT").map(String::as_str), Some("9999"));

    // Default port_env = "PORT" when omitted.
    let web = manifest.service("web").expect("web service present");
    assert_eq!(web.executable(), "npm");
    assert_eq!(web.args(), &["run", "dev"]);
    assert_eq!(web.cwd(), Some(Path::new("web")));
    assert_eq!(web.resolved_cwd(), expected_root.join("web").as_path());
    assert_eq!(web.preferred_port(), Some(4001));
    assert_eq!(web.port_env(), DEFAULT_PORT_ENV);
    let web_env_keys: Vec<&str> = web.env().keys().map(String::as_str).collect();
    assert_eq!(web_env_keys, vec!["NODE_ENV", "PUBLIC_API_BASE"]);

    // Minimal service defaults cwd to project root, empty env, no preferred_port, port_env = PORT.
    let worker = manifest.service("worker").expect("worker service present");
    assert_eq!(worker.executable(), "python3");
    assert_eq!(worker.args(), &["worker.py"]);
    assert_eq!(worker.cwd(), None);
    assert_eq!(worker.resolved_cwd(), expected_root.as_path());
    assert!(worker.env().is_empty());
    assert_eq!(worker.preferred_port(), None);
    assert_eq!(worker.port_env(), DEFAULT_PORT_ENV);

    // Serialization is deterministic.
    let json_a = serde_json::to_string(&manifest).unwrap();
    let json_b = serde_json::to_string(&loaded_via_dir).unwrap();
    assert_eq!(json_a, json_b);
}

#[test]
fn rejects_invalid_fixtures_with_actionable_errors() {
    let unknown_err = Manifest::load(fixture_path("invalid/unknown-field.toml")).unwrap_err();
    assert!(matches!(unknown_err, ManifestError::Parse { .. }));
    assert!(unknown_err.to_string().contains("unknown field"));

    let missing_project_err =
        Manifest::load(fixture_path("invalid/missing-project.toml")).unwrap_err();
    assert!(matches!(missing_project_err, ManifestError::Parse { .. }));
    assert!(missing_project_err.to_string().contains("project"));

    let dup_port_err = Manifest::load(fixture_path("invalid/duplicate-ports.toml")).unwrap_err();
    assert_validation_kind(&dup_port_err, ValidationErrorKind::DuplicatePreferredPort);
    assert!(dup_port_err.to_string().contains("4010"));

    let conflict_env_err =
        Manifest::load(fixture_path("invalid/conflicting-env.toml")).unwrap_err();
    assert_validation_kind(
        &conflict_env_err,
        ValidationErrorKind::ConflictingEnvOverride,
    );
    assert!(conflict_env_err.to_string().contains("PORT"));

    let escape_err = Manifest::load(fixture_path("invalid/cwd-escape.toml")).unwrap_err();
    assert_validation_kind(&escape_err, ValidationErrorKind::CwdEscapesProjectRoot);
}

#[test]
fn missing_file_or_directory_path_returns_io_error() {
    let tmp = tempfile::tempdir().unwrap();
    let missing_err = Manifest::load(tmp.path().join("portctl.toml")).unwrap_err();
    assert!(matches!(missing_err, ManifestError::Io { .. }));
    assert_eq!(missing_err.issues(), &[]);

    let dir_err = Manifest::load(tmp.path()).unwrap_err();
    assert!(matches!(dir_err, ManifestError::Io { .. }));
}

#[test]
fn rejects_missing_unknown_duplicate_and_wrong_type_fields() {
    let tmp = tempfile::tempdir().unwrap();

    let parse_error_cases = [
        ("empty file", ""),
        ("missing services", r#"project = "demo""#),
        (
            "missing command",
            r#"
project = "demo"
[services.api]
preferred_port = 4001
"#,
        ),
        (
            "unknown top-level field",
            r#"
project = "demo"
version = 1
[services.api]
command = ["node", "server.js"]
"#,
        ),
        (
            "unknown service field",
            r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
dir = "api"
"#,
        ),
        (
            "nested ambiguous service subtable",
            r#"
project = "demo"
[services.api.v1]
command = ["node", "server.js"]
"#,
        ),
        (
            "duplicate top-level key",
            r#"
project = "demo"
project = "other"
[services.api]
command = ["node", "server.js"]
"#,
        ),
        (
            "duplicate service table",
            r#"
project = "demo"
[services.api]
command = ["node", "a.js"]
[services.api]
command = ["node", "b.js"]
"#,
        ),
        (
            "duplicate env key",
            r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
[services.api.env]
FOO = "1"
FOO = "2"
"#,
        ),
        (
            "command as string instead of array",
            r#"
project = "demo"
[services.api]
command = "node server.js"
"#,
        ),
        (
            "preferred_port as string",
            r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
preferred_port = "4001"
"#,
        ),
        (
            "preferred_port as float",
            r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
preferred_port = 4001.5
"#,
        ),
        (
            "env value as integer",
            r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
env = { COUNT = 3 }
"#,
        ),
        (
            "null literal in TOML",
            r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
cwd = null
"#,
        ),
    ];

    for (label, content) in parse_error_cases {
        let err = Manifest::parse_str(content, tmp.path())
            .expect_err(&format!("case '{}' should fail parsing", label));
        assert!(
            matches!(err, ManifestError::Parse { .. }),
            "case '{}' expected Parse error, got: {:?}",
            label,
            err
        );
    }

    // Empty [services] table is syntactically valid TOML but rejected by validator.
    let empty_services =
        Manifest::parse_str("project = \"demo\"\n[services]\n", tmp.path()).unwrap_err();
    assert_validation_kind(&empty_services, ValidationErrorKind::EmptyServices);
}

#[test]
fn validates_cross_platform_safe_unique_ids() {
    let max_len_id = "a".repeat(MAX_ID_LEN);
    let over_len_id = "a".repeat(MAX_ID_LEN + 1);

    for valid in [
        "a",
        "0",
        "demo",
        "web-ui",
        "bg_worker",
        "svc-2_beta",
        &max_len_id,
    ] {
        assert!(is_valid_id(valid), "expected '{}' to be a valid ID", valid);
    }

    let invalid_ids = [
        "",
        " ",
        " demo",
        "demo ",
        "Demo",
        "API",
        "-api",
        "api-",
        "_api",
        "api_",
        "a/b",
        "a\\b",
        "a:b",
        "a.b",
        ".",
        "..",
        "api server",
        "api$1",
        "café",
        "con",
        "prn",
        "aux",
        "nul",
        "com0",
        "com1",
        "com9",
        "lpt0",
        "lpt1",
        "lpt9",
        &over_len_id,
    ];

    let tmp = tempfile::tempdir().unwrap();
    for bad in invalid_ids {
        assert!(!is_valid_id(bad), "expected '{}' to be rejected", bad);

        let project_toml = format!(
            "project = {:?}\n[services.api]\ncommand = [\"node\", \"server.js\"]\n",
            bad
        );
        let err = Manifest::parse_str(&project_toml, tmp.path()).unwrap_err();
        assert_validation_kind(&err, ValidationErrorKind::InvalidProjectId);

        let service_toml = format!(
            "project = \"demo\"\n[services.{:?}]\ncommand = [\"node\", \"server.js\"]\n",
            bad
        );
        let err = Manifest::parse_str(&service_toml, tmp.path()).unwrap_err();
        assert_validation_kind(&err, ValidationErrorKind::InvalidServiceId);
    }

    // Case-insensitive collision between service IDs is explicitly flagged.
    let collision_toml = r#"
project = "demo"

[services.api]
command = ["node", "a.js"]

[services.API]
command = ["node", "b.js"]
"#;
    let err = Manifest::parse_str(collision_toml, tmp.path()).unwrap_err();
    assert_validation_kind(&err, ValidationErrorKind::InvalidServiceId);
    assert_validation_kind(&err, ValidationErrorKind::DuplicateServiceId);
}

#[test]
fn validates_env_keys_case_collisions_and_port_env_conflicts() {
    for valid in ["PORT", "API_PORT", "_INTERNAL", "http_proxy", "A1_B2"] {
        assert!(
            is_valid_env_key(valid),
            "expected '{}' to be valid env key",
            valid
        );
    }
    for invalid in [
        "", "1PORT", "MY-VAR", "MY VAR", "A=B", "A.B", "$PORT", "PORT\n",
    ] {
        assert!(
            !is_valid_env_key(invalid),
            "expected '{}' to be invalid env key",
            invalid
        );
    }

    let tmp = tempfile::tempdir().unwrap();

    // Invalid port_env.
    let bad_port_env = Manifest::parse_str(
        r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
port_env = "BAD-PORT"
"#,
        tmp.path(),
    )
    .unwrap_err();
    assert_validation_kind(&bad_port_env, ValidationErrorKind::InvalidPortEnv);

    // Invalid env key.
    let bad_env_key = Manifest::parse_str(
        r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
[services.api.env]
"BAD-KEY" = "1"
"#,
        tmp.path(),
    )
    .unwrap_err();
    assert_validation_kind(&bad_env_key, ValidationErrorKind::InvalidEnvKey);

    // Case-insensitive env key collision.
    let case_collision = Manifest::parse_str(
        r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
[services.api.env]
API_KEY = "one"
api_key = "two"
"#,
        tmp.path(),
    )
    .unwrap_err();
    assert_validation_kind(&case_collision, ValidationErrorKind::DuplicateEnvKey);

    // Conflicting override with default PORT (exact and case-insensitive).
    for key in ["PORT", "port", "Port"] {
        let content = format!(
            "project = \"demo\"\n[services.api]\ncommand = [\"node\", \"server.js\"]\n[services.api.env]\n{} = \"4001\"\n",
            key
        );
        let err = Manifest::parse_str(&content, tmp.path()).unwrap_err();
        assert_validation_kind(&err, ValidationErrorKind::ConflictingEnvOverride);
    }

    // Conflicting override with custom port_env (case-insensitive).
    let custom_conflict = Manifest::parse_str(
        r#"
project = "demo"
[services.api]
command = ["node", "server.js"]
port_env = "API_PORT"
[services.api.env]
api_port = "4001"
"#,
        tmp.path(),
    )
    .unwrap_err();
    assert_validation_kind(
        &custom_conflict,
        ValidationErrorKind::ConflictingEnvOverride,
    );

    // Custom port_env frees PORT for normal child env, and empty env values are allowed.
    let allowed = Manifest::parse_str(
        r#"
project = "demo"

[services.api]
command = ["node", "server.js"]
port_env = "API_PORT"
[services.api.env]
PORT = "8080"
EMPTY = ""

[services.web]
command = ["npm", "run", "dev"]
"#,
        tmp.path(),
    )
    .expect("child-scoped port_env should allow non-conflicting PORT and shared defaults");
    assert_eq!(allowed.service("api").unwrap().port_env(), "API_PORT");
    assert_eq!(
        allowed
            .service("api")
            .unwrap()
            .env()
            .get("EMPTY")
            .map(String::as_str),
        Some("")
    );
    assert_eq!(allowed.service("web").unwrap().port_env(), "PORT");
}

#[test]
fn validates_preferred_port_range_and_uniqueness() {
    let tmp = tempfile::tempdir().unwrap();

    // Boundary ports 1 and 65535 are accepted.
    let boundary = Manifest::parse_str(
        &format!(
            r#"
project = "demo"

[services.low]
command = ["node", "low.js"]
preferred_port = {}

[services.high]
command = ["node", "high.js"]
preferred_port = {}
"#,
            MIN_PORT, MAX_PORT
        ),
        tmp.path(),
    )
    .expect("ports 1 and 65535 should be valid");
    assert_eq!(boundary.service("low").unwrap().preferred_port(), Some(1));
    assert_eq!(
        boundary.service("high").unwrap().preferred_port(),
        Some(65535)
    );

    for bad_port in [-100_i64, -1, 0, 65536, 999_999] {
        let content = format!(
            "project = \"demo\"\n[services.api]\ncommand = [\"node\", \"server.js\"]\npreferred_port = {}\n",
            bad_port
        );
        let err = Manifest::parse_str(&content, tmp.path()).unwrap_err();
        assert_validation_kind(&err, ValidationErrorKind::InvalidPreferredPort);
    }

    // Duplicate preferred ports across services.
    let dup = Manifest::parse_str(
        r#"
project = "demo"

[services.web]
command = ["npm", "run", "dev"]
preferred_port = 4200

[services.api]
command = ["node", "server.js"]
preferred_port = 4200
"#,
        tmp.path(),
    )
    .unwrap_err();
    assert_validation_kind(&dup, ValidationErrorKind::DuplicatePreferredPort);
    assert_eq!(dup.issues().len(), 2);
    assert_eq!(dup.issues()[0].field, "services.api.preferred_port");
    assert_eq!(dup.issues()[1].field, "services.web.preferred_port");
}

#[test]
fn rejects_nul_bytes_everywhere_and_empty_executables() {
    let tmp = tempfile::tempdir().unwrap();

    // Raw NUL byte in file text.
    let raw_nul = Manifest::parse_str(
        "project = \"demo\"\0\n[services.api]\ncommand = [\"node\"]\n",
        tmp.path(),
    )
    .unwrap_err();
    assert_validation_kind(&raw_nul, ValidationErrorKind::NullCharacter);

    // TOML-escaped \u0000 in every string field.
    let nul_cases = [
        r#"project = "de\u0000mo"
[services.api]
command = ["node", "server.js"]"#,
        r#"project = "demo"
[services."a\u0000pi"]
command = ["node", "server.js"]"#,
        r#"project = "demo"
[services.api]
command = ["no\u0000de", "server.js"]"#,
        r#"project = "demo"
[services.api]
command = ["node", "ser\u0000ver.js"]"#,
        r#"project = "demo"
[services.api]
command = ["node", "server.js"]
cwd = "a\u0000pi""#,
        r#"project = "demo"
[services.api]
command = ["node", "server.js"]
port_env = "PO\u0000RT""#,
        r#"project = "demo"
[services.api]
command = ["node", "server.js"]
[services.api.env]
"FO\u0000O" = "bar""#,
        r#"project = "demo"
[services.api]
command = ["node", "server.js"]
[services.api.env]
FOO = "b\u0000ar""#,
    ];

    for case in nul_cases {
        let err = Manifest::parse_str(case, tmp.path()).unwrap_err();
        assert_validation_kind(&err, ValidationErrorKind::NullCharacter);
    }

    // Empty command, empty/whitespace executable, control-char executable.
    let empty_cmd = Manifest::parse_str(
        "project = \"demo\"\n[services.api]\ncommand = []\n",
        tmp.path(),
    )
    .unwrap_err();
    assert_validation_kind(&empty_cmd, ValidationErrorKind::EmptyCommand);

    for bad_exec in ["", "   ", "\t"] {
        let content = format!(
            "project = \"demo\"\n[services.api]\ncommand = [{:?}, \"server.js\"]\n",
            bad_exec
        );
        let err = Manifest::parse_str(&content, tmp.path()).unwrap_err();
        assert_validation_kind(&err, ValidationErrorKind::EmptyExecutable);
    }

    let ctrl_exec = Manifest::parse_str(
        "project = \"demo\"\n[services.api]\ncommand = [\"node\\n\", \"server.js\"]\n",
        tmp.path(),
    )
    .unwrap_err();
    assert_validation_kind(&ctrl_exec, ValidationErrorKind::InvalidCommandArgument);

    // Non-empty executable with empty string argument is valid.
    let empty_arg = Manifest::parse_str(
        "project = \"demo\"\n[services.api]\ncommand = [\"node\", \"--prefix\", \"\"]\n",
        tmp.path(),
    )
    .expect("empty command argument should be allowed when executable is non-empty");
    assert_eq!(empty_arg.service("api").unwrap().args(), &["--prefix", ""]);
}

#[test]
fn validates_cwd_resolution_and_containment_within_project_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    fs::create_dir_all(root.join("apps/api")).unwrap();
    fs::create_dir_all(root.join("apps/web")).unwrap();
    fs::write(root.join("README.md"), "hello").unwrap();

    // Valid relative cwds (including `.`, trailing slash, internal `..`, and future subdir).
    let valid_toml = r#"
project = "demo"

[services.root_dot]
command = ["node", "a.js"]
cwd = "."

[services.root_dot_slash]
command = ["node", "a.js"]
cwd = "./"

[services.api]
command = ["node", "server.js"]
cwd = "apps/api/"

[services.normalized]
command = ["node", "server.js"]
cwd = "apps/web/../api"

[services.future_dir]
command = ["node", "server.js"]
cwd = "generated/output"
"#;
    let manifest = Manifest::parse_str(valid_toml, &root).expect("valid cwds should pass");
    assert_eq!(
        manifest.service("root_dot").unwrap().cwd(),
        Some(Path::new("."))
    );
    assert_eq!(
        manifest.service("root_dot").unwrap().resolved_cwd(),
        root.as_path()
    );
    assert_eq!(
        manifest.service("root_dot_slash").unwrap().resolved_cwd(),
        root.as_path()
    );
    assert_eq!(
        manifest.service("api").unwrap().cwd(),
        Some(Path::new("apps/api"))
    );
    assert_eq!(
        manifest.service("api").unwrap().resolved_cwd(),
        root.join("apps/api").as_path()
    );
    assert_eq!(
        manifest.service("normalized").unwrap().resolved_cwd(),
        root.join("apps/api").as_path()
    );
    assert_eq!(
        manifest.service("future_dir").unwrap().resolved_cwd(),
        root.join("generated/output").as_path()
    );

    // Escaping paths (Unix absolute, Windows drive/UNC, parent traversal).
    for escaping in [
        "/tmp",
        "/",
        "\\windows",
        "\\\\server\\share",
        "C:/Windows",
        "C:foo",
        "..",
        "../outside",
        "apps/../../outside",
    ] {
        let content = format!(
            "project = \"demo\"\n[services.api]\ncommand = [\"node\", \"server.js\"]\ncwd = {:?}\n",
            escaping
        );
        let err = Manifest::parse_str(&content, &root).unwrap_err();
        assert_validation_kind(&err, ValidationErrorKind::CwdEscapesProjectRoot);
    }

    // Invalid cwds (empty, whitespace, backslash, control char, regular file, file-as-parent).
    for invalid in [
        "",
        "   ",
        "apps\\api",
        "apps\napi",
        "README.md",
        "README.md/nested",
        "README.md/..",
    ] {
        let content = format!(
            "project = \"demo\"\n[services.api]\ncommand = [\"node\", \"server.js\"]\ncwd = {:?}\n",
            invalid
        );
        let err = Manifest::parse_str(&content, &root).unwrap_err();
        assert_validation_kind(&err, ValidationErrorKind::InvalidCwd);
    }
}

#[cfg(unix)]
#[test]
fn validates_cwd_symlink_containment_and_loops() {
    use std::os::unix::fs::symlink;

    let outer = tempfile::tempdir().unwrap();
    let outer_canon = fs::canonicalize(outer.path()).unwrap();
    let project_root = outer_canon.join("project");
    let outside_dir = outer_canon.join("outside");

    fs::create_dir_all(project_root.join("packages/api")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    // Symlink staying inside project root -> allowed.
    symlink(
        project_root.join("packages/api"),
        project_root.join("internal_abs_link"),
    )
    .unwrap();
    symlink("packages/api", project_root.join("internal_rel_link")).unwrap();

    // Symlinks escaping project root -> rejected.
    symlink(&outside_dir, project_root.join("escape_abs_link")).unwrap();
    symlink("../outside", project_root.join("escape_rel_link")).unwrap();
    symlink(
        "../nonexistent_outside",
        project_root.join("escape_dangling_rel"),
    )
    .unwrap();
    symlink(
        outer_canon.join("nonexistent_outside/sub"),
        project_root.join("escape_dangling_abs"),
    )
    .unwrap();

    // Symlink loop -> rejected.
    symlink("loop_b", project_root.join("loop_a")).unwrap();
    symlink("loop_a", project_root.join("loop_b")).unwrap();

    let ok_manifest = Manifest::parse_str(
        r#"
project = "demo"

[services.abs_in]
command = ["node", "server.js"]
cwd = "internal_abs_link"

[services.rel_in]
command = ["node", "server.js"]
cwd = "internal_rel_link"
"#,
        &project_root,
    )
    .expect("in-root symlinks should resolve cleanly");
    assert_eq!(
        ok_manifest.service("abs_in").unwrap().resolved_cwd(),
        project_root.join("packages/api").as_path()
    );
    assert_eq!(
        ok_manifest.service("rel_in").unwrap().resolved_cwd(),
        project_root.join("packages/api").as_path()
    );

    for escaping in [
        "escape_abs_link",
        "escape_abs_link/nested",
        "escape_rel_link",
        "escape_rel_link/nested",
        "escape_dangling_rel",
        "escape_dangling_abs",
    ] {
        let content = format!(
            "project = \"demo\"\n[services.api]\ncommand = [\"node\", \"server.js\"]\ncwd = {:?}\n",
            escaping
        );
        let err = Manifest::parse_str(&content, &project_root).unwrap_err();
        assert_validation_kind(&err, ValidationErrorKind::CwdEscapesProjectRoot);
    }

    let loop_err = Manifest::parse_str(
        "project = \"demo\"\n[services.api]\ncommand = [\"node\", \"server.js\"]\ncwd = \"loop_a\"\n",
        &project_root,
    )
    .unwrap_err();
    assert_validation_kind(&loop_err, ValidationErrorKind::InvalidCwd);
}

#[test]
fn validates_full_manifest_and_reports_all_issues_in_deterministic_order() {
    let tmp = tempfile::tempdir().unwrap();
    let broken = r#"
project = "Bad Project"

[services.web]
command = [""]
cwd = "../outside"
preferred_port = 4001

[services.web.env]
PORT = "3000"

[services.api]
command = []
preferred_port = 4001
port_env = "1BAD"
"#;

    let err = Manifest::parse_str(broken, tmp.path()).unwrap_err();
    let summary: Vec<(&str, ValidationErrorKind)> = err
        .issues()
        .iter()
        .map(|issue| (issue.field.as_str(), issue.kind))
        .collect();

    assert_eq!(
        summary,
        vec![
            ("project", ValidationErrorKind::InvalidProjectId),
            ("services.api.command", ValidationErrorKind::EmptyCommand),
            ("services.api.port_env", ValidationErrorKind::InvalidPortEnv),
            (
                "services.web.command[0]",
                ValidationErrorKind::EmptyExecutable
            ),
            (
                "services.web.cwd",
                ValidationErrorKind::CwdEscapesProjectRoot
            ),
            (
                "services.web.env.PORT",
                ValidationErrorKind::ConflictingEnvOverride
            ),
            (
                "services.api.preferred_port",
                ValidationErrorKind::DuplicatePreferredPort
            ),
            (
                "services.web.preferred_port",
                ValidationErrorKind::DuplicatePreferredPort
            ),
        ]
    );
}

#[test]
fn redacts_secrets_in_debug_and_serialize_output() {
    let tmp = tempfile::tempdir().unwrap();
    let content = r#"
project = "demo"

[services.api]
command = ["node", "--token", "super-secret-arg"]
[services.api.env]
API_SECRET = "super-secret-env-value"
"#;
    let manifest = Manifest::parse_str(content, tmp.path()).unwrap();

    let dbg = format!("{:?}", manifest);
    assert!(!dbg.contains("super-secret-arg"));
    assert!(!dbg.contains("super-secret-env-value"));
    assert!(dbg.contains("API_SECRET"));

    let json = serde_json::to_string(&manifest).unwrap();
    assert!(!json.contains("super-secret-arg"));
    assert!(!json.contains("super-secret-env-value"));
    assert!(json.contains("API_SECRET"));
}
