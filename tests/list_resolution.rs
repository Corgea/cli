//! End-to-end tests for `corgea list` repo-URL project resolution (COR-1577).
//! Stubs route on the request-target path PREFIX: `/projects` carries a
//! percent-encoded query, so the full target is not a stable key.

mod common;

use common::{
    projects_empty, projects_match, scans_empty, scans_one, temp_git_repo, temp_plain_dir, Hits,
    Routes, CANON, REMOTE,
};
use std::path::Path;
use std::process::Output;

// --- stub bodies -----------------------------------------------------------

/// `/issues` returning one issue (status `ok`).
fn issues_one() -> String {
    r#"{"status":"ok","page":1,"total_pages":1,"total_issues":1,"issues":[{"id":"issue-abc","scan_id":"scan-123","status":"open","urgency":"high","created_at":"2026-01-01T00:00:00Z","classification":{"id":"CWE-89","name":"SQL Injection","description":null},"location":{"file":{"name":"app.py","language":"python","path":"src/app.py"},"line_number":42,"project":{"name":"bohappdev/dotnet-azure-web-tsb","branch":null,"git_sha":null}},"details":null,"auto_triage":{"false_positive_detection":{"status":"none","reasoning":null}},"auto_fix_suggestion":null}]}"#.to_string()
}

/// `/issues` exact-name miss (HTTP 200 `no_project_found`, mapped to 404).
fn issues_miss() -> String {
    r#"{"status":"no_project_found"}"#.to_string()
}

// --- harness ---------------------------------------------------------------

/// The three listing endpoints `list` reads.
fn spawn_stub(projects: String, scans: String, issues: String) -> (String, Hits) {
    common::spawn_resolution_stub(Routes {
        projects: Some(projects),
        scans: Some(scans),
        issues: Some(issues),
        ..Default::default()
    })
}

/// Stub serving verify + the SCA listing endpoint only.
fn spawn_sca_stub() -> (String, Hits) {
    common::spawn_resolution_stub(Routes {
        sca_issues: Some(common::sca_issues_empty()),
        ..Default::default()
    })
}

fn run_list(args: &[&str], url: &str, cwd: &Path) -> Output {
    common::run_corgea("list", args, url, cwd)
}

/// True when some request carried `project=<name>` (the `/scans` route
/// percent-encodes via reqwest; `/issues` interpolates the name raw).
fn queried_project(hits: &[String], name: &str) -> bool {
    let encoded = name.replace('/', "%2F");
    hits.iter().any(|h| {
        h.contains(&format!("project={name}")) || h.contains(&format!("project={encoded}"))
    })
}

// --- tests -----------------------------------------------------------------

#[test]
fn list_uses_canonical_name_from_repo() {
    // The checkout is `build-123`, so the canonical name can only have come
    // from resolution — and the assertion is on the query the CLI SENT, since
    // the stub answers every /scans the same way regardless.
    let (url, hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&[], &url, &repo);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains(CANON), "stdout: {stdout}");
    assert!(stdout.contains("scan-123"), "stdout: {stdout}");
    let hits = hits.lock().unwrap();
    assert!(
        queried_project(&hits, CANON),
        "the canonical project must drive /scans; hits: {hits:?}"
    );
}

#[test]
fn list_issues_json_omits_scanner_metadata_from_the_list_payload() {
    let issues = r#"{"status":"ok","page":1,"total_pages":1,"total_issues":1,"issues":[{"id":"issue-abc","scan_id":"scan-123","status":"open","urgency":"high","created_at":"2026-01-01T00:00:00Z","classification":{"id":"CWE-89","name":"SQL Injection","description":null},"location":{"file":{"name":"app.py","language":"python","path":"src/app.py"},"line_number":42,"project":{"name":"bohappdev/dotnet-azure-web-tsb","branch":null,"git_sha":null}},"details":null,"auto_triage":{"false_positive_detection":{"status":"none","reasoning":null}},"auto_fix_suggestion":null,"scanner_metadata":{"kingdom":"Encapsulation","instance_id":"6B481068"},"metadata":{"build_id":"TODS"}}]}"#;
    let (url, _hits) = spawn_stub(projects_match(), scans_one(CANON), issues.to_string());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--issues", "--json"], &url, &repo);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("stdout not JSON ({e}): {stdout}"));
    let issue = &body["results"][0];
    assert_eq!(issue["id"], "issue-abc");
    assert!(
        issue.get("scanner_metadata").is_none(),
        "list JSON must not re-emit scanner_metadata; stdout: {stdout}"
    );
    assert!(
        issue.get("metadata").is_none(),
        "list JSON must not re-emit metadata; stdout: {stdout}"
    );
    assert!(
        !stdout.contains("Encapsulation"),
        "scanner metadata leaked into list JSON; stdout: {stdout}"
    );
}

#[test]
fn list_issues_uses_canonical_name_from_repo() {
    let (url, hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--issues"], &url, &repo);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("issue-abc"), "stdout: {stdout}");
    let hits = hits.lock().unwrap();
    assert!(
        queried_project(&hits, CANON),
        "the canonical project must drive /issues; hits: {hits:?}"
    );
}

#[test]
fn list_resolves_from_a_subdirectory() {
    // Discovery walks up from src/, so the remote — not the `src` basename —
    // drives resolution.
    let (url, hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let subdir = repo.join("src");
    std::fs::create_dir(&subdir).expect("create subdir");
    let out = run_list(&[], &url, &subdir);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hits = hits.lock().unwrap();
    assert!(
        queried_project(&hits, CANON),
        "expected resolution from the subdir; hits: {hits:?}"
    );
}

#[test]
fn list_repo_flag_resolves_from_flag_not_remote() {
    // Non-git dir: no remote, so a resolved slug can ONLY have come from --repo.
    let (url, hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, dir) = temp_plain_dir("unrelated-dir");
    let out = run_list(&["--repo", CANON], &url, &dir);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hits = hits.lock().unwrap();
    assert!(
        hits.iter()
            .any(|h| h.starts_with("/api/v1/projects?repo_url=bohappdev%2Fdotnet-azure-web-tsb")),
        "expected a /projects hit carrying the flag slug; hits: {hits:?}"
    );
}

#[test]
fn list_miss_names_the_repo_and_renders_no_table() {
    // Pre-COR-1577 this silently printed an empty table and exited 0.
    let (url, _hits) = spawn_stub(projects_empty(), scans_empty(), issues_miss());
    let (_tmp, repo) = temp_git_repo("dotnet-azure-web-tsb", REMOTE);
    let out = run_list(&[], &url, &repo);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains(&format!("repo '{CANON}'")),
        "stderr: {stderr}"
    );
    assert!(
        !stdout.contains("Scan ID"),
        "should not render a table; stdout: {stdout}"
    );
}

#[test]
fn list_confirmed_project_with_no_scans_exits_zero() {
    // A confirmed project that simply has no scans is a valid empty result —
    // failing it would break CI polling.
    let (url, _hits) = spawn_stub(projects_match(), scans_empty(), issues_miss());
    let (_tmp, repo) = temp_git_repo("dotnet-azure-web-tsb", REMOTE);
    let out = run_list(&[], &url, &repo);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("has no scans yet"), "stdout: {stdout}");
}

#[test]
fn list_unconfirmed_falls_back_to_the_legacy_name() {
    // On a /projects soft miss (old or not-yet-onboarded backend) the query
    // must stay what the pre-COR-1577 CLI sent — the repo basename at the
    // worktree root — or a working setup starts missing.
    let (url, hits) = spawn_stub(
        projects_empty(),
        scans_one("dotnet-azure-web-tsb"),
        issues_one(),
    );
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&[], &url, &repo);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hits = hits.lock().unwrap();
    assert!(
        queried_project(&hits, "dotnet-azure-web-tsb"),
        "expected the repo basename, not the checkout dir; hits: {hits:?}"
    );
    assert!(
        !queried_project(&hits, "build-123"),
        "the checkout dir name must not be queried; hits: {hits:?}"
    );
}

#[test]
fn list_project_name_override_skips_resolution() {
    let (url, hits) = spawn_stub(projects_empty(), scans_one("some/name"), issues_one());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--project-name", "some/name"], &url, &dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("some/name"), "stdout: {stdout}");
    let hits = hits.lock().unwrap();
    assert!(
        !hits.iter().any(|h| h.starts_with("/api/v1/projects")),
        "an exact name needs no resolution round trip; hits: {hits:?}"
    );
}

#[test]
fn list_issues_percent_encodes_the_project_name() {
    // A project name is user- and server-supplied; interpolated raw, an `&`
    // would split the query and address the project `foo` instead.
    let (url, hits) = spawn_stub(projects_empty(), scans_empty(), issues_one());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--issues", "--project-name", "foo&bar#baz"], &url, &dir);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hits = hits.lock().unwrap();
    assert!(
        hits.iter().any(|h| h.contains("project=foo%26bar%23baz")),
        "the delimiters must be encoded, not split the query; hits: {hits:?}"
    );
}

#[test]
fn list_sca_issues_scopes_to_an_explicit_project_name() {
    // The flags are offered on every `list` mode, so with --sca-issues they
    // must actually scope the request rather than silently return every
    // project's findings. `list_sca_issues` reads `project`.
    let (url, hits) = spawn_sca_stub();
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--sca-issues", "--project-name", "some/name"], &url, &dir);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hits = hits.lock().unwrap();
    assert!(
        hits.iter()
            .any(|h| h.starts_with("/api/v1/issues/sca") && h.contains("project=some%2Fname")),
        "the SCA request must carry the named project; hits: {hits:?}"
    );
}

#[test]
fn list_sca_issues_without_a_selector_stays_unscoped() {
    // Unflagged --sca-issues has always returned the company-wide latest scan;
    // adding the flags must not silently narrow it.
    let (url, hits) = spawn_sca_stub();
    let (_tmp, repo) = temp_git_repo("dotnet-azure-web-tsb", REMOTE);
    let out = run_list(&["--sca-issues"], &url, &repo);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hits = hits.lock().unwrap();
    assert!(
        !hits.iter().any(|h| h.contains("project=")),
        "no selector means no project scope; hits: {hits:?}"
    );
    assert!(
        !hits.iter().any(|h| h.starts_with("/api/v1/projects")),
        "and no resolution round trip; hits: {hits:?}"
    );
}

#[test]
fn list_project_name_and_repo_are_mutually_exclusive() {
    let (_tmp, dir) = temp_plain_dir("whatever");
    let (mut cmd, _home) = common::corgea_isolated();
    cmd.args(["list", "--project-name", "a", "--repo", "b"])
        .env("CORGEA_URL", "http://127.0.0.1:1")
        .env("CORGEA_TOKEN", "test-token")
        .current_dir(&dir);
    let out = cmd.output().expect("spawn corgea");
    // clap rejects conflicting args at parse time with a usage error, exit 2.
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn list_json_miss_is_valid_empty_envelope() {
    let (url, _hits) = spawn_stub(projects_empty(), scans_empty(), issues_miss());
    let (_tmp, repo) = temp_git_repo("dotnet-azure-web-tsb", REMOTE);
    let out = run_list(&["--json"], &url, &repo);
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Envelope on stdout, miss on stderr, exit 1.
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("stdout not JSON ({e}): {stdout}"));
    assert_eq!(
        v["results"].as_array().map(|a| a.len()),
        Some(0),
        "results should be empty; stdout: {stdout}"
    );
    assert!(
        !stdout.contains("No Corgea project"),
        "no human prose on stdout; stdout: {stdout}"
    );
}

#[test]
fn list_issues_with_scan_id_skips_project_resolution() {
    // The scan-id issue route ignores the project, so no /projects call should
    // be made even from a real git repo where a remote IS present. (COR-1577)
    // `projects` stays unset: dialing it would 404 and show up in the hits.
    let routes = Routes {
        scan_issues: Some(common::scan_issues_empty()),
        ..Default::default()
    };
    let (url, hits) = common::spawn_recording_http_stub(move |path| {
        if path.contains("/check_blocking_rules") {
            (
                "200 OK",
                r#"{"block":false,"blocking_issues":[],"total_pages":1}"#.to_string(),
            )
        } else {
            routes.answer(path)
        }
    });
    let (_tmp, repo) = temp_git_repo("dotnet-azure-web-tsb", REMOTE);
    let out = run_list(&["--issues", "--scan-id", "scan-xyz"], &url, &repo);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hits = hits.lock().unwrap();
    assert!(
        !hits.iter().any(|h| h.starts_with("/api/v1/projects")),
        "no /projects resolution for --issues --scan-id; hits: {hits:?}"
    );
    // list only reads blocking rules; it must not be recorded as a CI gate.
    let checks: Vec<_> = hits
        .iter()
        .filter(|h| h.contains("/check_blocking_rules"))
        .collect();
    assert!(
        !checks.is_empty(),
        "list should read blocking rules; hits: {hits:?}"
    );
    assert!(
        !checks.iter().any(|h| h.contains("enforce=")),
        "list must not send enforce; hits: {hits:?}"
    );
}

// --- --projects --------------------------------------------------------------

fn projects_page() -> String {
    r#"{"status":"ok","projects":[{"id":7,"name":"API service","description":null,"repo_url":"https://github.com/acme/api.git","tags":["team-a"],"created_at":"2026-01-01T00:00:00Z"},{"id":8,"name":"local-only","description":null,"repo_url":null,"tags":[],"created_at":"2026-01-02T00:00:00Z"}],"page":1,"total_pages":1,"total_projects":2}"#.to_string()
}

fn spawn_projects_stub(projects: String) -> (String, Hits) {
    common::spawn_resolution_stub(Routes {
        projects: Some(projects),
        ..Default::default()
    })
}

#[test]
fn list_projects_shows_name_and_short_repo() {
    let (url, hits) = spawn_projects_stub(projects_page());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--projects"], &url, &dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("Project"), "stdout: {stdout}");
    // The name and the repo differ, so each cell is proven on its own.
    assert!(stdout.contains("API service"), "stdout: {stdout}");
    assert!(stdout.contains("acme/api"), "stdout: {stdout}");
    assert!(!stdout.contains("api.git"), "stdout: {stdout}");
    assert!(stdout.contains("local-only"), "stdout: {stdout}");
    assert!(stdout.contains("N/A"), "stdout: {stdout}");
    let hits = hits.lock().unwrap();
    assert!(
        hits.iter().any(|h| h.starts_with("/api/v1/projects?")),
        "hits: {hits:?}"
    );
    assert!(
        !hits.iter().any(|h| h.contains("repo_url=")),
        "an unfiltered listing must not send repo_url; hits: {hits:?}"
    );
    assert!(
        !hits.iter().any(|h| h.starts_with("/api/v1/scans")),
        "hits: {hits:?}"
    );
}

#[test]
fn list_projects_repo_filter_sends_the_repo_path() {
    // A full remote is cut down to its path, without host, `.git` or credential.
    for repo in [
        "acme/api",
        "https://user:secret@github.com/Acme/API.git",
        "git@github.com:acme/api.git",
    ] {
        let (url, hits) = spawn_projects_stub(projects_page());
        let (_tmp, dir) = temp_plain_dir("whatever");
        let out = run_list(&["--projects", "--repo", repo], &url, &dir);
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let hits = hits.lock().unwrap();
        assert!(
            hits.iter()
                .any(|h| h.starts_with("/api/v1/projects?") && h.contains("repo_url=acme%2Fapi")),
            "repo {repo}; hits: {hits:?}"
        );
        assert!(!hits.iter().any(|h| h.contains("secret")), "hits: {hits:?}");
    }
}

#[test]
fn list_projects_refuses_a_url_it_cannot_cut_down_to_a_path() {
    // No org segment, so no path can be read from it; it must not be sent
    // whole, since it carries a credential.
    let (url, hits) = spawn_projects_stub(projects_page());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(
        &[
            "--projects",
            "--repo",
            "https://user:secret@git.example/api.git",
        ],
        &url,
        &dir,
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("No org/repo path found in --repo"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hits = hits.lock().unwrap();
    assert!(
        !hits.iter().any(|h| h.starts_with("/api/v1/projects")),
        "hits: {hits:?}"
    );
}

#[test]
fn list_projects_json_is_the_api_response() {
    let (url, _hits) = spawn_projects_stub(projects_page());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--projects", "--json"], &url, &dir);
    assert_eq!(out.status.code(), Some(0));
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout must be JSON");
    let expected: serde_json::Value = serde_json::from_str(&projects_page()).unwrap();
    assert_eq!(body, expected);
}

#[test]
fn list_projects_sends_the_page_and_page_size() {
    let (url, hits) = spawn_projects_stub(projects_page());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(
        &["--projects", "--page", "2", "--page-size", "5"],
        &url,
        &dir,
    );
    assert_eq!(out.status.code(), Some(0));
    let hits = hits.lock().unwrap();
    assert!(
        hits.iter()
            .any(|h| h.contains("page=2") && h.contains("page_size=5")),
        "hits: {hits:?}"
    );
}

#[test]
fn list_projects_with_none_says_so_and_exits_zero() {
    let (url, _hits) = spawn_projects_stub(projects_empty());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--projects", "--repo", "acme/none"], &url, &dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        stdout.contains("No projects found with 'acme/none' in the repository URL."),
        "stdout: {stdout}"
    );
}

#[test]
fn list_projects_on_a_server_without_the_endpoint_exits_one() {
    let (url, _hits) = common::spawn_resolution_stub(Routes::default());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--projects"], &url, &dir);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("does not offer the project listing"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn list_projects_conflicts_with_the_other_listings() {
    let (url, _hits) = spawn_projects_stub(projects_page());
    let (_tmp, dir) = temp_plain_dir("whatever");
    for other in [
        &["--issues"][..],
        &["--sca-issues"],
        &["--code-quality"],
        &["--scan-id", "x"],
        &["--branch", "x"],
        &["--scan-type", "full"],
        &["--project-name", "x"],
    ] {
        let mut args = vec!["--projects"];
        args.extend_from_slice(other);
        let out = run_list(&args, &url, &dir);
        assert_eq!(out.status.code(), Some(2), "{other:?}");
    }
}

#[test]
fn list_branch_is_sent_to_the_scan_list() {
    let (url, hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--branch", "release/1.2"], &url, &repo);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hits = hits.lock().unwrap();
    assert!(
        hits.iter()
            .any(|h| h.starts_with("/api/v1/scans?") && h.contains("branch=release%2F1.2")),
        "hits: {hits:?}"
    );
}

#[test]
fn list_without_branch_sends_no_branch_filter() {
    let (url, hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&[], &url, &repo);
    assert_eq!(out.status.code(), Some(0));
    let hits = hits.lock().unwrap();
    assert!(
        !hits.iter().any(|h| h.contains("branch=")),
        "hits: {hits:?}"
    );
}

#[test]
fn list_branch_is_rejected_with_issue_listings() {
    let (url, _hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--issues", "--branch", "main"], &url, &repo);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn list_projects_empty_later_page_names_the_page() {
    let (url, _hits) = spawn_projects_stub(
        r#"{"status":"ok","projects":[],"page":2,"total_pages":1,"total_projects":2}"#.to_string(),
    );
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--projects", "--page", "2"], &url, &dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        stdout.contains("Page 2 has no projects."),
        "stdout: {stdout}"
    );
    assert!(!stdout.contains("No projects found"), "stdout: {stdout}");
}

#[test]
fn list_projects_server_error_is_not_reported_as_a_missing_endpoint() {
    let (url, _hits) = common::spawn_recording_http_stub(|path| {
        if path.starts_with("/api/v1/projects?") {
            ("500 Internal Server Error", "{}".to_string())
        } else {
            Routes::default().answer(path)
        }
    });
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--projects"], &url, &dir);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr.contains("Unable to fetch projects"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("does not offer"), "stderr: {stderr}");
}

#[test]
fn list_projects_answer_without_a_project_list_is_an_error() {
    let (url, _hits) = spawn_projects_stub(r#"{"status":"error","message":"boom"}"#.to_string());
    let (_tmp, dir) = temp_plain_dir("whatever");
    for args in [&["--projects"][..], &["--projects", "--json"]] {
        let out = run_list(args, &url, &dir);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
        assert!(!stdout.contains("No projects found"), "stdout: {stdout}");
    }
}

#[test]
fn list_repo_refuses_a_url_it_cannot_cut_down_to_a_path() {
    // The same check as --projects: the scan listing must not send the URL,
    // credential included, as a repo path or a project name either.
    let (url, hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(
        &["--repo", "https://user:secret@git.example/api.git"],
        &url,
        &dir,
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr.contains("No org/repo path found in --repo"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("secret"), "stderr: {stderr}");
    let hits = hits.lock().unwrap();
    assert!(!hits.iter().any(|h| h.contains("secret")), "hits: {hits:?}");
}

// --- --include-reachability ------------------------------------------------

/// A scan's issue page whose one issue carries the listing's reachability.
fn scan_issues_with_reachability() -> String {
    r#"{"status":"ok","page":1,"total_pages":1,"total_issues":1,"issues":[{"id":"issue-abc","scan_id":"scan-xyz","status":"open","urgency":"high","created_at":"2026-01-01T00:00:00Z","classification":{"id":"CWE-89","name":"SQL Injection","description":null},"location":{"file":{"name":"app.py","language":"python","path":"src/app.py"},"line_number":42,"project":{"name":"p","branch":null,"git_sha":null}},"details":null,"auto_triage":{"false_positive_detection":{"status":"none","reasoning":null}},"auto_fix_suggestion":null,"reachability":{"is_reachable":true,"endpoint_count":3}}]}"#.to_string()
}

fn sca_issues_with_reachability() -> String {
    r#"{"status":"ok","page":1,"total_pages":1,"total_issues":1,"issues":[{"id":"sca-1","created_at":"2026-01-01T00:00:00Z","description":null,"details":null,"severity":"HIGH","classification":"vulnerable","cve":"CVE-2026-0001","package":{"name":"lodash","version":"4.17.0","ecosystem":"npm","fix_version":"4.17.21"},"location":{"path":"package-lock.json"},"reachability":{"status":"vulnerable_usage_reachable","description":"The vulnerable function is reachable"}}]}"#.to_string()
}

fn spawn_scan_issues_stub(scan_issues: String) -> (String, Hits) {
    let routes = Routes {
        scan_issues: Some(scan_issues),
        ..Default::default()
    };
    common::spawn_recording_http_stub(move |path| {
        if path.contains("/check_blocking_rules") {
            (
                "200 OK",
                r#"{"block":false,"blocking_issues":[],"total_pages":1}"#.to_string(),
            )
        } else {
            routes.answer(path)
        }
    })
}

#[test]
fn list_issues_include_reachability_asks_for_it_and_adds_columns() {
    let (url, hits) = spawn_scan_issues_stub(scan_issues_with_reachability());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(
        &[
            "--issues",
            "--scan-id",
            "scan-xyz",
            "--include-reachability",
        ],
        &url,
        &dir,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        hits.lock()
            .unwrap()
            .iter()
            .any(|h| h.starts_with("/api/v1/scan/scan-xyz/issues")
                && h.contains("include_reachability=true")),
        "hits: {hits:?}"
    );
    assert!(stdout.contains("Reachable"), "stdout: {stdout}");
    assert!(stdout.contains("Endpoints"), "stdout: {stdout}");
    assert!(stdout.contains("true"), "stdout: {stdout}");
}

#[test]
fn list_issues_include_reachability_json_passes_the_object_through() {
    let (url, _hits) = spawn_scan_issues_stub(scan_issues_with_reachability());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(
        &[
            "--issues",
            "--scan-id",
            "scan-xyz",
            "--include-reachability",
            "--json",
        ],
        &url,
        &dir,
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout must be JSON");
    assert_eq!(
        body["results"][0]["reachability"],
        serde_json::json!({"is_reachable": true, "endpoint_count": 3})
    );
}

#[test]
fn list_issues_without_the_flag_sends_no_reachability_param_or_columns() {
    let (url, hits) = spawn_scan_issues_stub(scan_issues_with_reachability());
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--issues", "--scan-id", "scan-xyz"], &url, &dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        !hits
            .lock()
            .unwrap()
            .iter()
            .any(|h| h.contains("include_reachability")),
        "hits: {hits:?}"
    );
    assert!(!stdout.contains("Reachable"), "stdout: {stdout}");
}

#[test]
fn list_issues_include_reachability_shows_na_when_the_server_sends_none() {
    // A server predating the parameter ignores it and sends no object.
    let (url, _hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--issues", "--include-reachability"], &url, &repo);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout.contains("Reachable"), "stdout: {stdout}");
    assert!(stdout.contains("N/A"), "stdout: {stdout}");
}

#[test]
fn list_sca_issues_include_reachability_asks_for_it_and_adds_the_status() {
    let (url, hits) = common::spawn_resolution_stub(Routes {
        sca_issues: Some(sca_issues_with_reachability()),
        ..Default::default()
    });
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--sca-issues", "--include-reachability"], &url, &dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        hits.lock()
            .unwrap()
            .iter()
            .any(|h| h.starts_with("/api/v1/issues/sca")
                && h.contains("include_reachability=true")),
        "hits: {hits:?}"
    );
    assert!(stdout.contains("Reachability"), "stdout: {stdout}");
    assert!(
        stdout.contains("vulnerable_usage_reachable"),
        "stdout: {stdout}"
    );

    let out = run_list(
        &["--sca-issues", "--include-reachability", "--json"],
        &url,
        &dir,
    );
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout must be JSON");
    assert_eq!(
        body["results"][0]["reachability"]["status"],
        "vulnerable_usage_reachable"
    );
}

#[test]
fn list_include_reachability_needs_an_issue_listing() {
    let (url, _hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--include-reachability"], &url, &repo);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--issues or --sca-issues"));
    let out = run_list(&["--code-quality", "--include-reachability"], &url, &repo);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn list_projects_json_leaves_out_a_credential_stored_in_a_repo_url() {
    let (url, _hits) = spawn_projects_stub(
        r#"{"status":"ok","projects":[{"id":7,"name":"api","repo_url":"https://user:secret@github.com/acme/api"}],"page":1,"total_pages":1,"total_projects":1}"#.to_string(),
    );
    let (_tmp, dir) = temp_plain_dir("whatever");
    let out = run_list(&["--projects", "--json"], &url, &dir);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout.contains("secret"), "stdout: {stdout}");
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout must be JSON");
    assert_eq!(
        body["projects"][0]["repo_url"],
        "https://github.com/acme/api"
    );
}

#[test]
fn list_scan_type_is_sent_to_the_scan_list() {
    for scan_type in ["full", "partial"] {
        let (url, hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
        let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
        let out = run_list(&["--scan-type", scan_type], &url, &repo);
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let hits = hits.lock().unwrap();
        assert!(
            hits.iter().any(|h| h.starts_with("/api/v1/scans?")
                && h.contains(&format!("scan_type={scan_type}"))),
            "hits: {hits:?}"
        );
    }
}

#[test]
fn list_without_scan_type_sends_no_scan_type_filter() {
    let (url, hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&[], &url, &repo);
    assert_eq!(out.status.code(), Some(0));
    let hits = hits.lock().unwrap();
    assert!(
        !hits.iter().any(|h| h.contains("scan_type=")),
        "hits: {hits:?}"
    );
}

#[test]
fn list_scan_type_rejects_unknown_values_and_issue_listings() {
    let (url, _hits) = spawn_stub(projects_match(), scans_one(CANON), issues_one());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--scan-type", "incremental"], &url, &repo);
    assert_eq!(out.status.code(), Some(2));
    let out = run_list(&["--issues", "--scan-type", "full"], &url, &repo);
    assert_eq!(out.status.code(), Some(2));
}

/// `/scans` that has one scan, which no `branch` or `scan_type` filter matches.
fn spawn_stub_with_scans_only_outside_the_filter(projects: String) -> (String, Hits) {
    let routes = Routes {
        projects: Some(projects),
        ..Default::default()
    };
    common::spawn_recording_http_stub(move |path| {
        if !path.starts_with("/api/v1/scans?") {
            routes.answer(path)
        } else if path.contains("branch=") || path.contains("scan_type=") {
            ("200 OK", scans_empty())
        } else {
            ("200 OK", scans_one(CANON))
        }
    })
}

#[test]
fn list_filter_matching_nothing_in_a_confirmed_project_exits_zero() {
    for (args, message) in [
        (&["--branch", "nope"][..], "has no scans on branch 'nope'."),
        (&["--scan-type", "partial"], "has no partial scans."),
        (
            &["--scan-type", "full", "--branch", "nope"],
            "has no full scans on branch 'nope'.",
        ),
    ] {
        let (url, _hits) = spawn_stub(projects_match(), scans_empty(), issues_miss());
        let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
        let out = run_list(args, &url, &repo);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains(message), "stdout: {stdout}");
    }
}

#[test]
fn list_filter_on_a_project_that_was_not_found_exits_one() {
    // No project matched the repo and the name has no scans at all, filtered
    // or not: the filter does not explain the empty page.
    for args in [&["--branch", "nope"][..], &["--scan-type", "partial"]] {
        let (url, _hits) = spawn_stub(projects_empty(), scans_empty(), issues_miss());
        let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
        let out = run_list(args, &url, &repo);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
        assert!(
            stderr.contains("No Corgea project found"),
            "stderr: {stderr}"
        );
        assert!(!stdout.contains("has no"), "stdout: {stdout}");
    }
}

#[test]
fn list_filter_matching_nothing_in_an_unconfirmed_project_with_scans_exits_zero() {
    // The repo lookup found nothing, but the legacy name has scans: the
    // project exists and only the filter is empty.
    for (args, message) in [
        (&["--branch", "nope"][..], "has no scans on branch 'nope'."),
        (&["--scan-type", "partial"], "has no partial scans."),
    ] {
        let (url, hits) = spawn_stub_with_scans_only_outside_the_filter(projects_empty());
        let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
        let out = run_list(args, &url, &repo);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains(message), "stdout: {stdout}");
        let hits = hits.lock().unwrap();
        assert!(
            hits.iter().any(|h| h.starts_with("/api/v1/scans?")
                && !h.contains("branch=")
                && !h.contains("scan_type=")),
            "the project must be asked for any scan; hits: {hits:?}"
        );
    }
}

#[test]
fn list_filter_whose_project_check_fails_reports_the_failure_not_a_missing_project() {
    // The filtered page is empty and the unfiltered request fails: that is a
    // failed request, not proof the project is missing.
    let routes = Routes {
        projects: Some(projects_empty()),
        ..Default::default()
    };
    let (url, _hits) = common::spawn_recording_http_stub(move |path| {
        if !path.starts_with("/api/v1/scans?") {
            routes.answer(path)
        } else if path.contains("scan_type=") {
            ("200 OK", scans_empty())
        } else {
            ("403 Forbidden", r#"{"status":"error"}"#.to_string())
        }
    });
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--scan-type", "partial"], &url, &repo);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr.contains("Unable to check whether the project has any scans"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("No Corgea project found"),
        "stderr: {stderr}"
    );
}

#[test]
fn list_empty_later_page_names_the_page() {
    let (url, _hits) = spawn_stub(
        projects_match(),
        r#"{"status":"ok","page":2,"total_pages":1,"scans":[]}"#.to_string(),
        issues_miss(),
    );
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--scan-type", "full", "--page", "2"], &url, &repo);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout.contains("Page 2 has no scans."), "stdout: {stdout}");
    assert!(!stdout.contains("has no full scans"), "stdout: {stdout}");
}

/// `/scans` with one scan on page 1 and nothing on any later page.
fn spawn_stub_with_one_page_of_scans(projects: String, first_page: String) -> (String, Hits) {
    let routes = Routes {
        projects: Some(projects),
        ..Default::default()
    };
    common::spawn_recording_http_stub(move |path| {
        if !path.starts_with("/api/v1/scans?") {
            routes.answer(path)
        } else if path.contains("page=1&") {
            ("200 OK", first_page.clone())
        } else {
            (
                "200 OK",
                r#"{"status":"ok","page":2,"total_pages":1,"scans":[]}"#.to_string(),
            )
        }
    })
}

#[test]
fn list_page_past_the_end_of_an_unconfirmed_project_names_the_page() {
    // No filter: the repo lookup found nothing, page 2 is empty, but the
    // project has a scan on page 1, so it is not missing.
    let (url, _hits) = spawn_stub_with_one_page_of_scans(projects_empty(), scans_one(CANON));
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--page", "2"], &url, &repo);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("Page 2 has no scans."), "stdout: {stdout}");
}

#[test]
fn list_page_past_the_end_of_a_project_that_was_not_found_exits_one() {
    let (url, _hits) = spawn_stub_with_one_page_of_scans(projects_empty(), scans_empty());
    let (_tmp, repo) = temp_git_repo("build-123", REMOTE);
    let out = run_list(&["--page", "2"], &url, &repo);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr.contains("No Corgea project found"),
        "stderr: {stderr}"
    );
}
