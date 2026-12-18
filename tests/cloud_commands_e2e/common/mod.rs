use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tempfile::TempDir;

pub(crate) const TOKEN: &str = "opaque-test-token";
pub(crate) const SOURCE_BODY: &str = "print(\"cloud contract\")\n";
pub(crate) const REPORT_BODY: &str =
    r#"{"version":"semgrep.dev/v1","results":[{"path":"src/main.py"}]}"#;

#[derive(Debug, Clone)]
pub(crate) struct CapturedRequest {
    method: Method,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

pub(crate) type RequestCheck = dyn Fn(&CapturedRequest) -> Result<(), String> + Send;

pub(crate) struct ExpectedRequest {
    label: &'static str,
    check: Box<RequestCheck>,
    response: StubResponse,
}

/// What the stub answers a matched request with.
///
/// Bytes rather than a string because not every endpoint serves JSON: a file
/// manifest is gzip, and handing it back as text would corrupt it into
/// something the client is right to reject.
#[derive(Clone)]
pub(crate) struct StubResponse {
    status: StatusCode,
    content_type: &'static str,
    body: Vec<u8>,
}

pub(crate) struct ApiState {
    expected: VecDeque<ExpectedRequest>,
    captured: Vec<CapturedRequest>,
    failures: Vec<String>,
}

pub(crate) struct ApiStub {
    base_url: String,
    state: Arc<Mutex<ApiState>>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<std::thread::JoinHandle<()>>,
}

impl ApiStub {
    pub(crate) fn start(expected: Vec<ExpectedRequest>) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind API stub");
        listener
            .set_nonblocking(true)
            .expect("make API listener nonblocking");
        let base_url = format!(
            "http://127.0.0.1:{}",
            listener.local_addr().expect("API listener address").port()
        );
        let state = Arc::new(Mutex::new(ApiState {
            expected: expected.into(),
            captured: Vec::new(),
            failures: Vec::new(),
        }));
        let server_state = Arc::clone(&state);
        let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build API stub runtime");
            runtime.block_on(async move {
                let listener =
                    tokio::net::TcpListener::from_std(listener).expect("adopt API listener");
                let mut shutdown_rx = shutdown_rx;
                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accepted = listener.accept() => {
                            let (stream, _) = accepted.expect("accept API connection");
                            let state = Arc::clone(&server_state);
                            tokio::task::spawn(async move {
                                let service_state = Arc::clone(&state);
                                let service = service_fn(move |request| {
                                    handle_request(request, Arc::clone(&service_state))
                                });
                                if let Err(error) = http1::Builder::new()
                                    .serve_connection(TokioIo::new(stream), service)
                                    .await
                                {
                                    let mut state = state.lock().expect("lock API state");
                                    state.failures.push(format!(
                                        "failed to serve API connection: {error}"
                                    ));
                                }
                            });
                        }
                    }
                }
            });
        });

        Self {
            base_url,
            state,
            shutdown: Some(shutdown),
            server: Some(server),
        }
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    pub(crate) fn transcript(&self) -> String {
        let state = self.state.lock().expect("lock API transcript");
        format_transcript(&state.captured)
    }

    pub(crate) fn assert_finished(mut self) -> String {
        self.stop();
        let state = self.state.lock().expect("lock finished API state");
        let remaining = state
            .expected
            .iter()
            .map(|request| request.label)
            .collect::<Vec<_>>();
        let transcript = format_transcript(&state.captured);
        assert!(
            state.failures.is_empty() && remaining.is_empty(),
            "API contract did not finish\nfailures:\n{}\nremaining: {:?}\ntranscript:\n{}",
            state.failures.join("\n"),
            remaining,
            transcript
        );
        transcript
    }

    pub(crate) fn stop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(server) = self.server.take() {
            server.join().expect("join API stub");
        }
    }
}

impl Drop for ApiStub {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

pub(crate) async fn handle_request(
    request: Request<Incoming>,
    state: Arc<Mutex<ApiState>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let (parts, body) = request.into_parts();
    let body = body.collect().await?.to_bytes().to_vec();
    let captured = CapturedRequest {
        method: parts.method,
        target: parts
            .uri
            .path_and_query()
            .map(|value| value.as_str().to_string())
            .unwrap_or_else(|| parts.uri.path().to_string()),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value
                        .to_str()
                        .map(str::to_string)
                        .unwrap_or_else(|_| format!("{value:?}")),
                )
            })
            .collect(),
        body,
    };

    let response = {
        let mut state = state.lock().expect("lock API request state");
        state.captured.push(captured.clone());
        let failure = match state.expected.pop_front() {
            Some(expected) => match (expected.check)(&captured) {
                Ok(()) => None,
                Err(error) => Some(format!("{}: {}", expected.label, error)),
            }
            .map_or_else(|| Ok(expected.response), Err),
            None => Err(format!(
                "unexpected extra request: {} {}",
                captured.method, captured.target
            )),
        };
        match failure {
            Ok(response) => response,
            Err(error) => {
                state.failures.push(error.clone());
                json_response_with_status(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({"status": "error", "message": error}),
                )
            }
        }
    };

    Ok(Response::builder()
        .status(response.status)
        .header(hyper::header::CONTENT_TYPE, response.content_type)
        .body(Full::new(Bytes::from(response.body)))
        .expect("build API response"))
}

pub(crate) fn expected_request<F>(
    label: &'static str,
    check: F,
    response: StubResponse,
) -> ExpectedRequest
where
    F: Fn(&CapturedRequest) -> Result<(), String> + Send + 'static,
{
    ExpectedRequest {
        label,
        check: Box::new(check),
        response,
    }
}

pub(crate) fn json_response(body: Value) -> StubResponse {
    json_response_with_status(StatusCode::OK, body)
}

pub(crate) fn json_response_with_status(status: StatusCode, body: Value) -> StubResponse {
    StubResponse {
        status,
        content_type: "application/json",
        body: body.to_string().into_bytes(),
    }
}

/// A body served verbatim, for endpoints that do not answer in JSON.
pub(crate) fn raw_response(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Vec<u8>>,
) -> StubResponse {
    StubResponse {
        status,
        content_type,
        body: body.into(),
    }
}

pub(crate) fn target_path_and_query(target: &str) -> (&str, Vec<(String, String)>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let query = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    (path, query)
}

pub(crate) fn assert_method_and_path(
    request: &CapturedRequest,
    method: Method,
    path: &str,
) -> Result<(), String> {
    let (actual_path, _) = target_path_and_query(&request.target);
    if request.method != method {
        return Err(format!("expected method {method}, got {}", request.method));
    }
    if actual_path != path {
        return Err(format!("expected path {path}, got {actual_path}"));
    }
    Ok(())
}

pub(crate) fn assert_opaque_auth(request: &CapturedRequest) -> Result<(), String> {
    match header_value(request, "corgea-token") {
        Some(value) if value == TOKEN => Ok(()),
        Some(value) => Err(format!("expected CORGEA-TOKEN {TOKEN}, got {value}")),
        None => Err("missing CORGEA-TOKEN header".to_string()),
    }
}

pub(crate) fn assert_authenticated_request(
    request: &CapturedRequest,
    method: Method,
    path: &str,
) -> Result<(), String> {
    assert_method_and_path(request, method, path)?;
    assert_opaque_auth(request)
}

pub(crate) fn assert_query(
    request: &CapturedRequest,
    key: &str,
    expected: &str,
) -> Result<(), String> {
    let (_, query) = target_path_and_query(&request.target);
    match query.iter().find(|(name, _)| name == key) {
        Some((_, value)) if value == expected => Ok(()),
        Some((_, value)) => Err(format!("expected query {key}={expected}, got {value}")),
        None => Err(format!("missing query field {key}")),
    }
}

pub(crate) fn assert_scan_list_request(
    request: &CapturedRequest,
    project: &str,
) -> Result<(), String> {
    assert_authenticated_request(request, Method::GET, "/api/v1/scans")?;
    assert_query(request, "page", "1")?;
    assert_query(request, "page_size", "30")?;
    assert_query(request, "project", project)
}

/// Where a labelled step sits in a plan, for a test that has to answer one of
/// them differently from the rest.
pub(crate) fn plan_step(plan: &[ExpectedRequest], label: &str) -> usize {
    plan.iter()
        .position(|step| step.label == label)
        .unwrap_or_else(|| panic!("no {label:?} step in this plan"))
}

/// Every baseline lookup a fixture repo makes when nothing turns up.
///
/// The scans of this checkout's recent commits on any branch first, since the
/// nearest scanned ancestor is the best baseline there could be; the fixture's
/// history fits in one batch. Then the branch being scanned, then the two trunk
/// names, since the fixture records no origin/HEAD. Each branch lookup is two
/// walks. The first takes a baseline of either kind,
/// so it cannot let the server drop scans that are not known-clean; the second
/// asks for exactly those once no checksums have been found, so a clean scan
/// behind a page budget's worth of dirty ones is still reachable.
pub(crate) fn baseline_lookups_finding_nothing(project: &'static str) -> Vec<ExpectedRequest> {
    let (own, trunks) = BASELINE_BRANCH_ORDER.split_at(1);
    let branch_walks = |branches: &[&'static str]| -> Vec<ExpectedRequest> {
        [false, true]
            .into_iter()
            .flat_map(|require_clean| {
                branches.iter().map(move |&branch| {
                    expected_request(
                        "look up a baseline scan to diff against",
                        move |request| {
                            assert_baseline_lookup_request(
                                request,
                                project,
                                Some(branch),
                                require_clean,
                            )
                        },
                        json_response(scans_response(Vec::new())),
                    )
                })
            })
            .collect()
    };
    let mut lookups = vec![expected_request(
        "look up a baseline scan of a recent commit",
        move |request| assert_ancestor_lookup_request(request, project, None, false),
        json_response(scans_response(Vec::new())),
    )];
    lookups.extend(branch_walks(own));
    lookups.extend(branch_walks(trunks));
    lookups
}

/// The lookup by commit: the checkout's recent commits in one `sha` list, on
/// any branch. `shas`, when given, is the exact list expected, nearest first;
/// otherwise any list of full commit hashes passes.
pub(crate) fn assert_ancestor_lookup_request(
    request: &CapturedRequest,
    project: &str,
    shas: Option<&[String]>,
    require_clean: bool,
) -> Result<(), String> {
    assert_authenticated_request(request, Method::GET, "/api/v1/scans")?;
    assert_query(request, "page", "1")?;
    assert_query(request, "page_size", "50")?;
    assert_upload_project(request, project)?;
    assert_query(request, "engine", "corgea-blast")?;
    assert_query(request, "status", "complete")?;
    assert_query(request, "exclude_pull_requests", "true")?;
    assert_query(request, "full_project_state", "true")?;
    assert_default_run_scan_configs(request)?;
    if let Ok(branch) = query_value(request, "branch") {
        return Err(format!(
            "a lookup by commit must not ask for branch {branch}"
        ));
    }
    match (require_clean, query_value(request, "worktree_dirty")) {
        (true, Ok(value)) if value == "false" => {}
        (false, Err(_)) => {}
        (_, value) => return Err(format!("unexpected worktree_dirty filter {value:?}")),
    }
    let sent = query_value(request, "sha")?;
    match shas {
        Some(shas) if sent != shas.join(",") => {
            Err(format!("expected sha={}, got {sent}", shas.join(",")))
        }
        Some(_) => Ok(()),
        None if sent
            .split(',')
            .all(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())) =>
        {
            Ok(())
        }
        None => Err(format!("expected a list of commit hashes, got sha={sent}")),
    }
}

/// One baseline lookup an incremental scan makes before uploading.
///
/// Asserting the filters is the point: they keep this to one request per
/// candidate branch instead of a page walk, and a server dropping them silently
/// returns pull-request scans for the client to reject. `branch` is asserted
/// because a baseline may only come from the branch being scanned or from
/// trunk; pass `None` for the lookup a clone with no git makes, which can name
/// neither.
///
/// `require_clean` says which of the two walks this is, and is asserted either
/// way. A run carrying its own file checksums can diff against a scan that
/// reported no dirty flag -- every scan uploaded without git reports none -- so
/// the first walk must not let the server drop them. The second must, or a
/// clean scan sitting behind a page budget's worth of dirty ones is a baseline
/// the project has and this never finds.
pub(crate) fn assert_baseline_lookup_request(
    request: &CapturedRequest,
    project: &str,
    branch: Option<&str>,
    require_clean: bool,
) -> Result<(), String> {
    assert_scan_list_request(request, project)?;
    assert_upload_project(request, project)?;
    assert_query(request, "engine", "corgea-blast")?;
    assert_query(request, "status", "complete")?;
    assert_query(request, "exclude_pull_requests", "true")?;
    assert_default_run_scan_configs(request)?;
    match (require_clean, query_value(request, "worktree_dirty")) {
        (true, Ok(value)) if value == "false" => {}
        (true, _) => return Err("the second walk must ask for clean scans only".to_string()),
        (false, Ok(_)) => {
            return Err("the first walk must not filter on worktree_dirty".to_string())
        }
        (false, Err(_)) => {}
    }
    let Some(branch) = branch else {
        return match query_value(request, "branch") {
            Ok(branch) => Err(format!(
                "baseline lookup without a trunk to name must not ask for branch {branch}"
            )),
            Err(_) => Ok(()),
        };
    };
    assert_query(request, "full_project_state", "true")?;
    assert_query(request, "branch", branch)
}

/// Every lookup for this run's own scans names the project by name, for a
/// server predating `project_id`, and by the id `/scan/configs` gave. Asked by
/// name alone, a server can answer with another project of that name while
/// the upload's own goes by another.
pub(crate) fn assert_upload_project(
    request: &CapturedRequest,
    project: &str,
) -> Result<(), String> {
    assert_query(request, "project", project)?;
    assert_query(request, "project_id", &UPLOAD_PROJECT_ID.to_string())
}

/// A run without `--scan-type` uploads no `scan_configs`, and says so on every
/// baseline lookup with an empty value. Present rather than omitted, because
/// the parameter being there is what makes the server drop scans whose
/// settings differ from this run's.
fn assert_default_run_scan_configs(request: &CapturedRequest) -> Result<(), String> {
    assert_query(request, "comparable_scan_configs", "")?;
    assert_query(request, "comparable_target_policies", "")
}

pub(crate) fn query_value(request: &CapturedRequest, key: &str) -> Result<String, String> {
    let (_, query) = target_path_and_query(&request.target);
    query
        .into_iter()
        .find_map(|(name, value)| (name == key).then_some(value))
        .ok_or_else(|| format!("missing query field {key}"))
}

pub(crate) fn assert_body_contains(
    request: &CapturedRequest,
    expected: &[u8],
) -> Result<(), String> {
    if request
        .body
        .windows(expected.len())
        .any(|window| window == expected)
    {
        Ok(())
    } else {
        Err(format!(
            "request body does not contain {:?}",
            String::from_utf8_lossy(expected)
        ))
    }
}

pub(crate) fn header_value<'a>(request: &'a CapturedRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

pub(crate) fn assert_content_type(request: &CapturedRequest, expected: &str) -> Result<(), String> {
    match header_value(request, "content-type") {
        Some(value) if value.starts_with(expected) => Ok(()),
        Some(value) => Err(format!("expected content type {expected}, got {value}")),
        None => Err("missing Content-Type header".to_string()),
    }
}

pub(crate) fn assert_header(
    request: &CapturedRequest,
    name: &str,
    expected: &str,
) -> Result<(), String> {
    match header_value(request, name) {
        Some(value) if value == expected => Ok(()),
        Some(value) => Err(format!("expected header {name}: {expected}, got {value}")),
        None => Err(format!("missing {name} header")),
    }
}

pub(crate) fn assert_multipart_text_field(
    request: &CapturedRequest,
    name: &str,
    value: &str,
) -> Result<(), String> {
    let expected = format!("name=\"{name}\"\r\n\r\n{value}\r\n");
    if request
        .body
        .windows(expected.len())
        .any(|window| window == expected.as_bytes())
    {
        Ok(())
    } else {
        Err(format!("missing multipart field {name}={value:?}"))
    }
}

/// Proves a field was left off the form entirely. Some fields are only safe in
/// pairs, so "absent" is as much the contract as any value.
pub(crate) fn assert_no_multipart_field(
    request: &CapturedRequest,
    name: &str,
) -> Result<(), String> {
    let needle = format!("name=\"{name}\"");
    if request
        .body
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
    {
        return Err(format!("unexpected multipart field {name}"));
    }
    Ok(())
}

pub(crate) fn format_transcript(requests: &[CapturedRequest]) -> String {
    if requests.is_empty() {
        return "<no requests>".to_string();
    }
    requests
        .iter()
        .enumerate()
        .map(|(index, request)| {
            let preview_len = request.body.len().min(512);
            let preview = String::from_utf8_lossy(&request.body[..preview_len]);
            format!(
                "{}. {} {}\nheaders: {:?}\nbody ({} bytes): {}{}",
                index + 1,
                request.method,
                request.target,
                request.headers,
                request.body.len(),
                preview,
                if request.body.len() > preview_len {
                    "…"
                } else {
                    ""
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn run_with_timeout(mut command: Command, api: &ApiStub) -> Output {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn corgea");
    let deadline = Instant::now() + Duration::from_secs(10);

    loop {
        if child.try_wait().expect("poll corgea").is_some() {
            return child.wait_with_output().expect("collect corgea output");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().expect("reap timed-out corgea");
            panic!(
                "corgea timed out\nstatus: {}\nstdout:\n{}\nstderr:\n{}\nAPI transcript:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
                api.transcript(),
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

pub(crate) fn output_context(output: &Output, transcript: &str) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}\nAPI transcript:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        transcript
    )
}

pub(crate) fn parse_output_json(output: &Output, transcript: &str) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "failed to parse CLI stdout as JSON: {error}\n{}",
            output_context(output, transcript)
        )
    })
}

pub(crate) fn cloud_command(api: &ApiStub, path: &Path) -> (Command, TempDir) {
    let (mut command, home) = crate::repo_common::corgea_isolated();
    command
        .current_dir(path)
        .env("CORGEA_TOKEN", TOKEN)
        .env("CORGEA_URL", api.base_url())
        // Covered by `cli_webapp_version`. These contracts pin each command's
        // own requests, so the advisory pre-flight stays out of them.
        .env("CORGEA_SKIP_WEBAPP_VERSION_CHECK", "1");
    (command, home)
}

pub(crate) struct ReportProject {
    root: TempDir,
    report_path: PathBuf,
}

/// The fixture repo's branch. Deliberately neither `main` nor `master`, so a
/// lookup that asked about trunk when it should have asked about the branch
/// being scanned shows up as a failure rather than agreeing by coincidence.
pub(crate) const FIXTURE_BRANCH: &str = "e2e-main";

/// Branches the fixture repo's scans ask about, in order: the one being
/// scanned, then the trunk names, since the fixture records no origin/HEAD.
pub(crate) const BASELINE_BRANCH_ORDER: [&str; 3] = [FIXTURE_BRANCH, "main", "master"];

pub(crate) struct GitProject {
    root: TempDir,
    pub(crate) sha: String,
}

impl GitProject {
    pub(crate) fn path(&self) -> &Path {
        self.root.path()
    }
}

impl ReportProject {
    pub(crate) fn path(&self) -> &Path {
        self.root.path()
    }

    pub(crate) fn report_path(&self) -> &Path {
        &self.report_path
    }
}

pub(crate) fn report_project() -> ReportProject {
    let root = TempDir::new().expect("create report project");
    let source_dir = root.path().join("src");
    std::fs::create_dir(&source_dir).expect("create source directory");
    std::fs::write(source_dir.join("main.py"), SOURCE_BODY).expect("write source");
    let report_path = root.path().join("semgrep.json");
    std::fs::write(&report_path, REPORT_BODY).expect("write report");
    ReportProject { root, report_path }
}

/// A report referencing two source files, so a test can tell "one upload
/// stopped" from "every upload was attempted".
pub(crate) fn two_source_report_project() -> ReportProject {
    let root = TempDir::new().expect("create report project");
    let source_dir = root.path().join("src");
    std::fs::create_dir(&source_dir).expect("create source directory");
    for name in ["main.py", "helper.py"] {
        std::fs::write(source_dir.join(name), SOURCE_BODY).expect("write source");
    }
    let report_path = root.path().join("semgrep.json");
    std::fs::write(
        &report_path,
        r#"{"version":"semgrep.dev/v1","results":[{"path":"src/main.py"},{"path":"src/helper.py"}]}"#,
    )
    .expect("write report");
    ReportProject { root, report_path }
}

pub(crate) fn git_project() -> GitProject {
    let root = TempDir::new().expect("create Git project");
    for args in [
        vec!["init"],
        vec!["config", "user.email", "cloud-e2e@example.com"],
        vec!["config", "user.name", "Cloud E2E"],
        vec!["checkout", "-b", FIXTURE_BRANCH],
        vec![
            "remote",
            "add",
            "origin",
            "https://github.com/corgea/cloud-e2e.git",
        ],
    ] {
        run_git(root.path(), &args);
    }
    std::fs::write(root.path().join("main.py"), SOURCE_BODY).expect("write Git source");
    run_git(root.path(), &["add", "main.py"]);
    run_git(root.path(), &["commit", "-m", "fixture"]);
    let output = run_git(root.path(), &["rev-parse", "HEAD"]);
    let sha = String::from_utf8(output.stdout)
        .expect("UTF-8 Git SHA")
        .trim()
        .to_string();
    assert_eq!(sha.len(), 40, "expected full Git SHA, got {sha}");
    GitProject { root, sha }
}

pub(crate) fn run_git(path: &Path, args: &[&str]) -> Output {
    // Git exports GIT_DIR, GIT_INDEX_FILE and friends to hooks; inherited,
    // they would point these commands at the hook's repository, not `path`.
    // Drop git's own list of them, the one `./harness pre-commit` unsets, and
    // keep the rest (author, global config, SSH) as the caller set them.
    static LOCAL_ENV_VARS: OnceLock<String> = OnceLock::new();
    let local_env_vars = LOCAL_ENV_VARS.get_or_init(|| {
        let output = Command::new("git")
            .args(["rev-parse", "--local-env-vars"])
            .output()
            .expect("run git rev-parse --local-env-vars");
        assert!(
            output.status.success(),
            "git rev-parse --local-env-vars failed"
        );
        String::from_utf8(output.stdout).expect("UTF-8 variable names")
    });
    let mut command = Command::new("git");
    for name in local_env_vars.lines() {
        command.env_remove(name);
    }
    let output = command
        .args(args)
        .current_dir(path)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

pub(crate) fn temp_project_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .expect("UTF-8 temp project name")
        .to_string()
}

pub(crate) fn verify_request() -> ExpectedRequest {
    expected_request(
        "verify token",
        |request| assert_authenticated_request(request, Method::GET, "/api/v1/verify"),
        json_response(json!({"status": "ok"})),
    )
}

/// The project the fixture's BLAST uploads land in, as both `/scan/configs` and
/// the upload response name it.
pub(crate) const UPLOAD_PROJECT_ID: i64 = 91;

/// Every BLAST run reads the project's include rules before deciding whether a
/// previous scan can be reused and before packaging, so files Corgea would
/// classify away can still be forced into the archive. The same answer names
/// the project the upload will land in.
pub(crate) fn scan_settings_request(project: &str) -> ExpectedRequest {
    scan_settings_request_with(project, &[])
}

/// `scan_settings_request` answering with the given project include rules.
pub(crate) fn scan_settings_request_with(project: &str, include_paths: &[&str]) -> ExpectedRequest {
    let project = project.to_string();
    let body = json!({
        "status": "ok",
        "project": {"id": UPLOAD_PROJECT_ID, "name": project},
        "settings": {"include_paths": include_paths, "ignore_paths": []}
    });
    expected_request(
        "read project include rules",
        move |request| {
            assert_authenticated_request(request, Method::GET, "/api/v1/scan/configs")?;
            assert_query(request, "project_name", &project)
        },
        json_response(body),
    )
}

pub(crate) fn scan_response(scan_id: &str, project: &str, status: &str) -> Value {
    json!({
        "id": scan_id,
        "project": project,
        "repo": null,
        "branch": null,
        "status": status,
        "engine": "semgrep",
        "created_at": "2026-07-30T12:00:00Z",
        "git_sha": null
    })
}

pub(crate) fn scans_response(scans: Vec<Value>) -> Value {
    json!({
        "status": "ok",
        "page": 1,
        "total_pages": 1,
        "scans": scans
    })
}

pub(crate) fn regular_issue(issue_id: &str, scan_id: &str, project: &str, urgency: &str) -> Value {
    json!({
        "id": issue_id,
        "scan_id": scan_id,
        "status": "open",
        "urgency": urgency,
        "created_at": "2026-07-30T12:00:00Z",
        "classification": {
            "id": format!("class-{issue_id}"),
            "name": format!("{urgency} test issue"),
            "description": null
        },
        "location": {
            "file": {
                "name": "main.py",
                "language": "python",
                "path": "src/main.py"
            },
            "line_number": 7,
            "project": {
                "name": project,
                "branch": null,
                "git_sha": null
            }
        },
        "details": null,
        "auto_triage": {
            "false_positive_detection": {
                "status": "not_started",
                "reasoning": null
            }
        },
        "auto_fix_suggestion": null
    })
}

pub(crate) fn regular_issue_page(scan_id: &str, project: &str) -> Value {
    let issues = vec![
        regular_issue("issue-cr", scan_id, project, "CR"),
        regular_issue("issue-hi-1", scan_id, project, "HI"),
        regular_issue("issue-hi-2", scan_id, project, "HI"),
        regular_issue("issue-me", scan_id, project, "ME"),
    ];
    json!({
        "status": "ok",
        "issues": issues,
        "page": 1,
        "total_pages": 1,
        "total_issues": 4
    })
}

pub(crate) fn empty_issue_page() -> Value {
    json!({
        "status": "ok",
        "issues": [],
        "page": 1,
        "total_pages": 1,
        "total_issues": 0
    })
}

pub(crate) fn malicious_sca_issue_page() -> Value {
    json!({
        "status": "ok",
        "issues": [{
            "id": "sca-malicious-1",
            "created_at": "2026-07-30T12:00:00Z",
            "description": "malicious dependency",
            "details": null,
            "severity": "critical",
            "classification": "malicious",
            "cve": null,
            "package": {
                "name": "bad-package",
                "version": "1.0.0",
                "ecosystem": "npm",
                "fix_version": null
            },
            "location": {
                "path": "package-lock.json"
            }
        }],
        "page": 1,
        "total_pages": 1,
        "total_issues": 1
    })
}

pub(crate) fn upload_plan(scan_id: &str, project_id: i64) -> Vec<ExpectedRequest> {
    let run_id = Arc::new(Mutex::new(None::<String>));
    let code_run_id = Arc::clone(&run_id);
    let scan_run_id = Arc::clone(&run_id);
    vec![
        verify_request(),
        expected_request(
            "upload referenced source",
            move |request| {
                assert_authenticated_request(request, Method::POST, "/api/v1/code-upload")?;
                assert_query(request, "path", "src/main.py")?;
                assert_content_type(request, "multipart/form-data")?;
                assert_body_contains(request, SOURCE_BODY.as_bytes())?;
                let value = query_value(request, "run_id")?;
                *code_run_id.lock().expect("lock upload run ID") = Some(value);
                Ok(())
            },
            json_response(json!({"status": "ok"})),
        ),
        expected_request(
            "upload report",
            move |request| {
                assert_authenticated_request(request, Method::POST, "/api/v1/scan-upload")?;
                assert_query(request, "engine", "semgrep")?;
                assert_query(request, "project", "upload-contract")?;
                assert_query(request, "ci", "false")?;
                assert_query(request, "ci_platform", "unknown")?;
                assert_content_type(request, "application/json")?;
                assert_body_contains(request, REPORT_BODY.as_bytes())?;
                let value = query_value(request, "run_id")?;
                let expected = scan_run_id
                    .lock()
                    .expect("lock upload run ID")
                    .clone()
                    .ok_or_else(|| "source upload did not capture run_id".to_string())?;
                if value != expected {
                    return Err(format!(
                        "scan upload run_id {value} does not match source upload {expected}"
                    ));
                }
                let (_, query) = target_path_and_query(&request.target);
                if query.iter().any(|(key, _)| key == "repo_data") {
                    return Err("unexpected repo_data query field".to_string());
                }
                Ok(())
            },
            json_response(json!({
                "status": "ok",
                "sast_scan_id": scan_id,
                "project_id": project_id
            })),
        ),
    ]
}

pub(crate) fn append_wait_plan(
    expected: &mut Vec<ExpectedRequest>,
    project: &str,
    scan_id: &str,
    statuses: &[&str],
) {
    for (index, status) in statuses.iter().enumerate() {
        let path = format!("/api/v1/scan/{scan_id}");
        let body = scan_response(scan_id, project, status);
        expected.push(expected_request(
            if index == 0 {
                "read initial scan status"
            } else {
                "poll scan status"
            },
            move |request| assert_authenticated_request(request, Method::GET, &path),
            json_response(body),
        ));
    }

    let issue_path = format!("/api/v1/scan/{scan_id}/issues");
    expected.push(expected_request(
        "read completed scan issues",
        move |request| {
            assert_authenticated_request(request, Method::GET, &issue_path)?;
            assert_summary_issue_query(request)
        },
        json_response(regular_issue_page(scan_id, project)),
    ));
    expected.push(sca_issues_request(scan_id, empty_issue_page()));
}

/// The summary's read of the scan's dependency findings, which follows the
/// code-issue read on every `scan` and `wait`.
pub(crate) fn sca_issues_request(scan_id: &str, page: Value) -> ExpectedRequest {
    let path = format!("/api/v1/scan/{scan_id}/issues/sca");
    expected_request(
        "read SCA issues",
        move |request| {
            assert_authenticated_request(request, Method::GET, &path)?;
            assert_query(request, "page", "1")?;
            assert_query(request, "page_size", "30")
        },
        json_response(page),
    )
}

pub(crate) fn assert_issue_summary(stdout: &str, context: &str) {
    let plain = regex::Regex::new("\x1b\\[[0-9;]*m")
        .unwrap()
        .replace_all(stdout, "");
    for line in [
        "4 findings in this scan: 4 open, 0 in other states, 0 in dependencies.",
        "Total open                           1     2       1    0      4",
        "Open                                 1     2       1    0      4",
    ] {
        assert!(plain.contains(line), "missing {line:?}\n{context}");
    }
}

pub(crate) fn assert_summary_issue_query(request: &CapturedRequest) -> Result<(), String> {
    assert_query(request, "page", "1")?;
    assert_query(request, "page_size", "30")?;
    assert_query(request, "show_false_positives", "true")
}

/// `plan` with the request labeled `label` answered by `response` instead.
pub(crate) fn answer_with(
    mut plan: Vec<ExpectedRequest>,
    label: &str,
    response: StubResponse,
) -> Vec<ExpectedRequest> {
    let request = plan
        .iter_mut()
        .find(|request| request.label == label)
        .unwrap_or_else(|| panic!("no request labeled {label:?} in the plan"));
    request.response = response;
    plan
}

pub(crate) fn blast_plan(sha: &str) -> Vec<ExpectedRequest> {
    blast_upload_plan(sha, false, true)
}

/// BLAST upload contract. `malicious_dependency` makes the scan's dependency
/// findings hold one malicious package; otherwise it has none.
pub(crate) fn blast_upload_plan(
    sha: &str,
    dirty: bool,
    malicious_dependency: bool,
) -> Vec<ExpectedRequest> {
    blast_plan_for(sha, dirty, malicious_dependency, true)
}

/// The same contract for `--target`, which names the files to upload and so
/// never looks for a baseline: findings cannot be carried forward for files
/// the archive no longer holds.
pub(crate) fn blast_targeted_upload_plan(sha: &str) -> Vec<ExpectedRequest> {
    blast_plan_for(sha, true, false, false)
}

/// The same contract for `--exclude`, which narrows the whole-project walk
/// rather than choosing what to pack. Its archive is still a project state, so
/// it looks for a baseline like any other run — and reports dirty, because it
/// is not an exact snapshot of the commit.
pub(crate) fn blast_excluded_upload_plan(sha: &str) -> Vec<ExpectedRequest> {
    blast_plan_for(sha, true, false, true)
}

fn blast_plan_for(
    sha: &str,
    dirty: bool,
    malicious_dependency: bool,
    look_for_baseline: bool,
) -> Vec<ExpectedRequest> {
    let patch_sha = sha.to_string();
    let dirty_value = if dirty { "true" } else { "false" }.to_string();
    let patch_path = "/api/v1/start-scan/transfer-123/".to_string();
    let detail_path = "/api/v1/scan/blast-scan-123".to_string();
    let issue_path = "/api/v1/scan/blast-scan-123/issues".to_string();
    let mut plan = vec![verify_request(), scan_settings_request("cloud-e2e")];
    // Scans are incremental by default, so every run looks for a baseline
    // before uploading -- once per candidate branch. A dirty tree asks too: the
    // baseline's stored checksums describe the files on disk, so they can diff
    // one. Answering with no scans keeps this the full-scan contract: nothing
    // to diff from, no incremental fields on the upload.
    if look_for_baseline {
        plan.extend(baseline_lookups_finding_nothing("cloud-e2e"));
    }
    plan.extend([
        expected_request(
            "start BLAST upload",
            |request| {
                assert_authenticated_request(request, Method::POST, "/api/v1/start-scan")?;
                assert_query(request, "scan_type", "blast")?;
                assert_content_type(request, "multipart/form-data")
            },
            json_response(json!({"transfer_id": "transfer-123"})),
        ),
        expected_request(
            "upload BLAST archive",
            move |request| {
                assert_authenticated_request(request, Method::PATCH, &patch_path)?;
                assert_query(request, "scan_type", "blast")?;
                assert_content_type(request, "multipart/form-data")?;
                assert_header(request, "upload-offset", "0")?;
                assert_header(request, "upload-name", "cloud-e2e.zip")?;
                let upload_length = header_value(request, "upload-length")
                    .ok_or_else(|| "missing Upload-Length header".to_string())?;
                let parsed_length = upload_length
                    .parse::<u64>()
                    .map_err(|error| format!("invalid Upload-Length {upload_length}: {error}"))?;
                if parsed_length == 0 {
                    return Err("Upload-Length must be positive".to_string());
                }
                assert_multipart_text_field(request, "file_size", upload_length)?;
                assert_multipart_text_field(request, "project_name", "cloud-e2e")?;
                assert_multipart_text_field(request, "branch", FIXTURE_BRANCH)?;
                assert_multipart_text_field(
                    request,
                    "repo_url",
                    "https://github.com/corgea/cloud-e2e.git",
                )?;
                assert_multipart_text_field(request, "sha", &patch_sha)?;
                assert_multipart_text_field(request, "dirty", &dirty_value)?;
                assert_body_contains(request, b"name=\"chunk_data\"")
            },
            json_response(json!({
                "scan_id": "blast-scan-123",
                "project_id": 91
            })),
        ),
        expected_request(
            "read completed BLAST scan",
            move |request| assert_authenticated_request(request, Method::GET, &detail_path),
            json_response(scan_response("blast-scan-123", "cloud-e2e", "complete")),
        ),
        expected_request(
            "read regular BLAST issues",
            move |request| {
                assert_authenticated_request(request, Method::GET, &issue_path)?;
                assert_summary_issue_query(request)
            },
            json_response(empty_issue_page()),
        ),
        sca_issues_request(
            "blast-scan-123",
            if malicious_dependency {
                malicious_sca_issue_page()
            } else {
                empty_issue_page()
            },
        ),
    ]);
    plan
}

/// Git exports `GIT_DIR` and `GIT_INDEX_FILE` to hooks, and `./harness
/// pre-commit` runs this suite from one. The fixture must still build its own
/// repository, not rewrite the one the hook points at, and keep the git
/// settings that are not about a repository, such as the author.
#[test]
fn git_project_leaves_the_hook_repository_alone() {
    let hook_repo = TempDir::new().expect("create hook repository");
    run_git(hook_repo.path(), &["init", "--quiet"]);
    std::fs::write(hook_repo.path().join("kept.txt"), "kept\n").expect("write file");
    run_git(hook_repo.path(), &["add", "kept.txt"]);
    let git_dir = hook_repo.path().join(".git");
    let before = snapshot(&git_dir);

    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "common::git_project_under_a_hook_environment",
            "--ignored",
        ])
        .env("GIT_DIR", &git_dir)
        .env("GIT_INDEX_FILE", git_dir.join("index"))
        .env("GIT_AUTHOR_NAME", HOOK_AUTHOR)
        .output()
        .expect("run fixture under a hook environment");

    let after = snapshot(&git_dir);
    let changed: Vec<_> = before
        .keys()
        .chain(after.keys())
        .filter(|path| before.get(*path) != after.get(*path))
        .collect();
    assert!(
        changed.is_empty(),
        "fixture wrote to the hook repository: {changed:?}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success()
            && stdout.contains("test common::git_project_under_a_hook_environment ... ok"),
        "fixture failed under a hook environment\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

const HOOK_AUTHOR: &str = "Hook Author";

/// Every file under `dir` with its bytes, keyed by path.
fn snapshot(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).expect("read hook repository") {
            let path = entry.expect("read hook repository entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("read hook repository file");
                files.insert(path, bytes);
            }
        }
    }
    files
}

#[test]
#[ignore = "run by git_project_leaves_the_hook_repository_alone with a hook's git environment"]
fn git_project_under_a_hook_environment() {
    let project = git_project();
    // The parent sets the author; a direct `--ignored` run only builds the fixture.
    if std::env::var("GIT_AUTHOR_NAME").as_deref() == Ok(HOOK_AUTHOR) {
        let author = run_git(project.path(), &["log", "-1", "--format=%an"]);
        assert_eq!(String::from_utf8_lossy(&author.stdout).trim(), HOOK_AUTHOR);
    }
}
