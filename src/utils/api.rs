use crate::incremental::{BaselineRef, FullScanReason, IncrementalPlan};
use crate::log::debug;
use crate::manifest::EncodedManifest;
use crate::utils;
use corgea::vuln_api::{auth_header, default_headers, source};
use reqwest::header::HeaderMap;
use reqwest::{
    blocking::multipart,
    blocking::multipart::{Form, Part},
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::Value;
use std::collections::HashMap;
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

const BYTES_PER_MB: usize = 1024 * 1024;
/// Largest archive chunk one request carries, and the default.
const MAX_UPLOAD_CHUNK_MB: usize = 50;
/// Lowers the archive chunk size, in whole MB. Each chunk has to arrive within
/// `REQUEST_TIMEOUT`, so on a slow link a 50 MB chunk times out on every
/// attempt where a smaller one gets through.
const UPLOAD_CHUNK_SIZE_ENV: &str = "CORGEA_UPLOAD_CHUNK_SIZE_MB";
const API_BASE: &str = "/api/v1";
const DIRTY_TRUE: &str = "true";
const DIRTY_FALSE: &str = "false";
/// How long any one request may take before the client gives up.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(150);

/// Budget for the pre-scan project-settings lookup. Short on purpose: the run
/// continues without the project's include rules if it fails, so waiting out
/// the default would delay every scan for no gain.
const SETTINGS_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Unversioned on purpose: the webapp serves its own version outside the
/// versioned API so clients can read it before agreeing on an API version.
const WEBAPP_VERSION_PATH: &str = "/api/version";

/// Far below the shared client's timeout, because this request is advisory and
/// runs ahead of every authenticated command: a deployment that stalls this one
/// route must not hold the command the user actually asked for.
const WEBAPP_VERSION_TIMEOUT: Duration = Duration::from_secs(5);

fn auth_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let (name, value) = auth_header(token);
    headers.insert(name, value.parse().unwrap());
    headers.insert("CORGEA-SOURCE", source().parse().unwrap());
    headers
}

static AUTH_TOKEN: std::sync::LazyLock<std::sync::RwLock<String>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(String::new()));

pub fn set_auth_token(token: &str) {
    *AUTH_TOKEN.write().unwrap() = token.to_string();
}

static COOKIE_JAR: std::sync::LazyLock<std::sync::Arc<reqwest::cookie::Jar>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(reqwest::cookie::Jar::default()));

static SHARED_CLIENT: std::sync::LazyLock<reqwest::blocking::Client> =
    std::sync::LazyLock::new(|| {
        let mut builder = reqwest::blocking::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .default_headers(default_headers())
            .cookie_provider(COOKIE_JAR.clone());

        if let Ok(https_proxy) = std::env::var("https_proxy") {
            debug(&format!("https_proxy detected: {}", https_proxy));

            if std::env::var("CORGEA_ACCEPT_CERT").is_ok() {
                debug("Skipping CA cert validation");
                builder = builder.danger_accept_invalid_certs(true);
            }
        }

        builder.build().expect("Failed to build http client")
    });

pub struct HttpClient {
    inner: reqwest::blocking::Client,
}

pub struct DebugRequestBuilder {
    client: reqwest::blocking::Client,
    inner: reqwest::blocking::RequestBuilder,
}

impl HttpClient {
    pub fn get<U: reqwest::IntoUrl>(&self, url: U) -> DebugRequestBuilder {
        DebugRequestBuilder {
            client: self.inner.clone(),
            inner: self.inner.get(url),
        }
    }

    pub fn post<U: reqwest::IntoUrl>(&self, url: U) -> DebugRequestBuilder {
        DebugRequestBuilder {
            client: self.inner.clone(),
            inner: self.inner.post(url),
        }
    }

    pub fn patch<U: reqwest::IntoUrl>(&self, url: U) -> DebugRequestBuilder {
        DebugRequestBuilder {
            client: self.inner.clone(),
            inner: self.inner.patch(url),
        }
    }
}

impl DebugRequestBuilder {
    pub fn header<K, V>(self, key: K, value: V) -> Self
    where
        reqwest::header::HeaderName: TryFrom<K>,
        <reqwest::header::HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        reqwest::header::HeaderValue: TryFrom<V>,
        <reqwest::header::HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        Self {
            inner: self.inner.header(key, value),
            client: self.client,
        }
    }

    pub fn query<T: Serialize + ?Sized>(self, query: &T) -> Self {
        Self {
            inner: self.inner.query(query),
            client: self.client,
        }
    }

    pub fn multipart(self, form: reqwest::blocking::multipart::Form) -> Self {
        Self {
            inner: self.inner.multipart(form),
            client: self.client,
        }
    }

    pub fn body<T: Into<reqwest::blocking::Body>>(self, body: T) -> Self {
        Self {
            inner: self.inner.body(body),
            client: self.client,
        }
    }

    /// Shorten this one request's timeout, never lengthen it past
    /// `REQUEST_TIMEOUT`.
    pub fn timeout(self, timeout: Duration) -> Self {
        Self {
            inner: self.inner.timeout(timeout.min(REQUEST_TIMEOUT)),
            client: self.client,
        }
    }

    pub fn send(self) -> reqwest::Result<reqwest::blocking::Response> {
        use reqwest::cookie::CookieStore;

        let DebugRequestBuilder { client, inner } = self;

        let token = AUTH_TOKEN.read().unwrap().clone();
        let builder = if !token.is_empty() {
            inner.headers(auth_headers(&token))
        } else {
            inner
        };

        let mut request = builder.build()?;

        debug(&format!("→ {} {}", request.method(), request.url()));
        debug(&format!("  Request headers: {:?}", request.headers()));
        match COOKIE_JAR.cookies(request.url()) {
            Some(cookies) => debug(&format!(
                "  Cookie: {}",
                cookies.to_str().unwrap_or("<binary>")
            )),
            None => debug("  Cookie: (none in jar for this URL)"),
        }

        // Read off the request now: sending it consumes it, and the retry
        // policy needs the method for every attempt.
        let method = request.method().clone();
        let mut retries = TransientRetries::new(format!("{} {}", method, request.url().path()));
        loop {
            // Cloned before the send, which consumes the request.
            let replay = request.try_clone();
            let response = client.execute(request)?;

            debug(&format!("← {} {}", response.status(), response.url()));
            debug(&format!("  Response headers: {:?}", response.headers()));

            let Some(replay) = replay else {
                // A streamed body has nothing to clone. The uploads that have
                // one come through `send_with_retries`, which rebuilds the
                // whole request instead of replaying this one.
                if should_retry(response.status(), &method) {
                    debug("  Not retrying here: this request's body cannot be re-sent.");
                }
                return Ok(response);
            };
            if RetryLoopGuard::outer_loop_active()
                || !retries.wait_for_retry(
                    response.status(),
                    &method,
                    retry_after(response.headers()),
                )
            {
                return Ok(response);
            }
            request = replay;
        }
    }
}

/// Cloudflare's own statuses for failing to get an answer from the origin.
/// They have no `StatusCode` constants because no RFC defines them.
const CLOUDFLARE_UNKNOWN_ERROR: u16 = 520;
const CLOUDFLARE_WEB_SERVER_DOWN: u16 = 521;
const CLOUDFLARE_CONNECTION_TIMED_OUT: u16 = 522;
const CLOUDFLARE_ORIGIN_UNREACHABLE: u16 = 523;
const CLOUDFLARE_TIMEOUT_OCCURRED: u16 = 524;

/// Statuses where a proxy in front of the API failed to get an answer from it.
///
/// - `502 Bad Gateway` and `504 Gateway Timeout` from any proxy.
/// - `520 Unknown Error`: the origin reset the connection or sent back
///   something that was not an HTTP response.
/// - `521 Web Server Is Down`: the origin refused Cloudflare's connection.
/// - `522 Connection Timed Out`: covers the connection never opening, but also
///   the request going out and never being acknowledged.
/// - `523 Origin Is Unreachable`: Cloudflare found no route to the origin.
/// - `524 A Timeout Occurred`: Cloudflare delivered the request and the origin
///   did not answer within the proxy read timeout (125s by default) — which
///   is the API still working on it, not the API never seeing it.
fn is_gateway_error(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
    ) || matches!(
        status.as_u16(),
        CLOUDFLARE_UNKNOWN_ERROR
            | CLOUDFLARE_WEB_SERVER_DOWN
            | CLOUDFLARE_CONNECTION_TIMED_OUT
            | CLOUDFLARE_ORIGIN_UNREACHABLE
            | CLOUDFLARE_TIMEOUT_OCCURRED
    )
}

/// Statuses the CLI answers with a retry rather than a failure.
///
/// A `429` is Corgea's rate limiter turning the request away and a gateway
/// error is a proxy in front of Corgea failing to get an answer from the API.
/// Neither is the API rejecting the request on its merits, so under the
/// parallel scanning load that produces them a retry succeeds where failing the
/// pipeline would not.
pub fn is_transient_error(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || is_gateway_error(status)
}

/// Whether `status` is worth sending this `method` again.
///
/// Every transient status is worth retrying, but they promise different things
/// about what happened to the request, and only one is safe to answer by
/// re-sending a write:
///
/// - `429 Too Many Requests` is the rate limiter declining the request before
///   the API sees it. Nothing was created, so any method can be sent again —
///   which matters most for the writes, since a rate-limited upload that failed
///   the command leaves a pipeline to be re-run by hand.
/// - A gateway error comes from a proxy, so it is not the API's word on what
///   happened to the request. Only a request that changes nothing is sent
///   again, because every write the CLI sends creates something.
///   `POST /start-scan` mints a transfer, `POST /scan-upload` takes a whole
///   report, and the archive `PATCH` that fills the last of `Upload-Length` is
///   the one that answers with `scan_id` — on an archive no larger than one
///   chunk, the only chunk. Re-sending one of those does not finish the first scan,
///   it starts a second.
fn should_retry(status: StatusCode, method: &Method) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || (is_gateway_error(status) && method.is_safe())
}

/// Pauses before each retry: a transient error has to survive four attempts
/// spread over 90 seconds before a command fails.
///
/// The schedule belongs to one request. Any other answer ends it, so the next
/// transient error — on this request or a later one — starts again at the first
/// pause.
const TRANSIENT_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(50),
];

/// The longest a single `Retry-After` may hold up one request, so a header the
/// CLI cannot sanity-check cannot stall a pipeline indefinitely.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(120);

/// The pause Corgea asked for, when it named one.
///
/// Only the delta-seconds form is read. `Retry-After` also allows an HTTP date,
/// which would need the CLI to trust its own clock against the server's, and
/// which a rate limiter has no reason to send.
fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let seconds: u64 = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER))
}

/// Overrides the pauses above with a comma-separated list of milliseconds, so
/// the retry path can be exercised end to end without spending 90 seconds.
const RETRY_DELAYS_OVERRIDE_ENV: &str = "DEBUG_CORGEA_OVERRIDE_RETRY_DELAYS_MS";

fn parse_retry_delays(raw: Option<&str>) -> Vec<Duration> {
    let Some(raw) = raw else {
        return TRANSIENT_RETRY_DELAYS.to_vec();
    };
    let parsed: Option<Vec<Duration>> = raw
        .split(',')
        .map(|part| part.trim().parse::<u64>().ok().map(Duration::from_millis))
        .collect();
    match parsed.filter(|delays| !delays.is_empty()) {
        Some(delays) => delays,
        // A bad override must not silently take the retries away.
        None => {
            log::warn!(
                "Ignoring {}='{}': expected a comma-separated list of whole milliseconds. Retrying on the default schedule instead.",
                RETRY_DELAYS_OVERRIDE_ENV,
                raw
            );
            TRANSIENT_RETRY_DELAYS.to_vec()
        }
    }
}

fn transient_retry_delays() -> &'static [Duration] {
    static DELAYS: std::sync::LazyLock<Vec<Duration>> = std::sync::LazyLock::new(|| {
        parse_retry_delays(std::env::var(RETRY_DELAYS_OVERRIDE_ENV).ok().as_deref())
    });
    DELAYS.as_slice()
}

#[cfg(test)]
thread_local! {
    /// The pauses `wait_before_retry` was asked for, so a test can read the
    /// schedule's decisions off it without spending them.
    static RECORDED_WAITS: std::cell::RefCell<Vec<Duration>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Unit tests exercise the schedule, not the waiting.
#[cfg(test)]
fn wait_before_retry(delay: Duration) {
    RECORDED_WAITS.with(|waits| waits.borrow_mut().push(delay));
}

#[cfg(not(test))]
fn wait_before_retry(delay: Duration) {
    std::thread::sleep(delay);
}

fn format_delay(delay: Duration) -> String {
    if delay >= Duration::from_secs(1) {
        format!("{}s", delay.as_secs())
    } else {
        format!("{}ms", delay.as_millis())
    }
}

/// One request's progress through `TRANSIENT_RETRY_DELAYS`, and the log lines a
/// pipeline needs to tell a retried blip from a real outage.
struct TransientRetries {
    operation: String,
    retries_spent: usize,
}

impl TransientRetries {
    fn new(operation: impl Into<String>) -> Self {
        Self {
            operation: operation.into(),
            retries_spent: 0,
        }
    }

    /// Whether to send `operation` again, having waited for the next pause.
    ///
    /// `false` means this response is the answer: either it is not one this
    /// method may be retried for — which resets the schedule, so a later
    /// transient error gets the full run of retries again — or the retries are
    /// spent and the caller should fail.
    fn wait_for_retry(
        &mut self,
        status: StatusCode,
        method: &Method,
        asked_for: Option<Duration>,
    ) -> bool {
        if !should_retry(status, method) {
            self.retries_spent = 0;
            return false;
        }
        let delays = transient_retry_delays();
        let Some(scheduled) = delays.get(self.retries_spent) else {
            log::error!(
                "Corgea answered {} with {} on {} attempts. Giving up.",
                self.operation,
                status,
                delays.len() + 1
            );
            return false;
        };
        // A rate limiter that names its own window knows better than the
        // schedule does, and coming back sooner than it asked only spends a
        // retry to be told the same thing. Never earlier than either, though:
        // the schedule is the floor that keeps a retry from becoming a hammer.
        let delay = asked_for.unwrap_or(*scheduled).max(*scheduled);
        self.retries_spent += 1;
        log::warn!(
            "Corgea answered {} with {}. Retrying in {}... ({}/{})",
            self.operation,
            status,
            format_delay(delay),
            self.retries_spent,
            delays.len()
        );
        wait_before_retry(delay);
        true
    }
}

thread_local! {
    /// Set while `send_with_retries` is running the schedule itself, so `send`
    /// does not stack a second one underneath it — four attempts each would be
    /// sixteen requests and six minutes of waiting.
    static IN_RETRY_LOOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct RetryLoopGuard(bool);

impl RetryLoopGuard {
    fn enter() -> Self {
        Self(IN_RETRY_LOOP.with(|active| active.replace(true)))
    }

    fn outer_loop_active() -> bool {
        IN_RETRY_LOOP.with(|active| active.get())
    }
}

impl Drop for RetryLoopGuard {
    fn drop(&mut self) {
        IN_RETRY_LOOP.with(|active| active.set(self.0));
    }
}

/// Send a request that has to be rebuilt for every attempt, retrying both
/// network errors and transient statuses.
///
/// `send` replays a request it can clone; a multipart body is a stream with
/// nothing to clone, so the upload call sites come through here and build a
/// fresh form each time. `operation` names the request in the retry logs.
///
/// `method` is the one the closure sends. `send` reads the method off the
/// request it built, but a closure is opaque, so the call site has to name it
/// for `should_retry` to rule on.
pub fn send_with_retries<F>(
    operation: &str,
    method: &Method,
    mut make_request: F,
) -> reqwest::Result<reqwest::blocking::Response>
where
    F: FnMut() -> reqwest::Result<reqwest::blocking::Response>,
{
    let _guard = RetryLoopGuard::enter();
    let mut retries = TransientRetries::new(operation);
    loop {
        let response = retry_on_network_error(operation, &mut make_request)?;
        if !retries.wait_for_retry(response.status(), method, retry_after(response.headers())) {
            return Ok(response);
        }
    }
}

pub fn http_client() -> HttpClient {
    HttpClient {
        inner: SHARED_CLIENT.clone(),
    }
}

/// Returns true when the `warning` header carries an RFC 7234 code `299`,
/// which Corgea uses to signal a deprecated CLI version.
fn should_warn_deprecated(headers: &HeaderMap) -> bool {
    headers
        .get("warning")
        .and_then(|v| v.to_str().ok())
        .map(|text| {
            text.split(',')
                .any(|w| w.trim().split(' ').next() == Some("299"))
        })
        .unwrap_or(false)
}

#[cfg(not(test))]
const RETRY_BACKOFF_SECS: &[u64] = &[1, 2, 4, 8, 16, 32];

#[cfg(test)]
const RETRY_BACKOFF_SECS: &[u64] = &[0, 0, 0, 0, 0, 0];

pub fn retry_on_network_error<F, T>(operation: &str, mut make_request: F) -> reqwest::Result<T>
where
    F: FnMut() -> reqwest::Result<T>,
{
    let mut attempt = 0usize;
    loop {
        match make_request() {
            Ok(result) => return Ok(result),
            Err(e) if (e.is_connect() || e.is_timeout()) && attempt < RETRY_BACKOFF_SECS.len() => {
                let delay = RETRY_BACKOFF_SECS[attempt];
                log::warn!(
                    "Network error during {}: {}. Retrying in {}s... ({}/{})",
                    operation,
                    e,
                    delay,
                    attempt + 1,
                    RETRY_BACKOFF_SECS.len()
                );
                std::thread::sleep(std::time::Duration::from_secs(delay));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// What to do just before the process exits from inside a request: the
/// full-screen window gives the terminal back here.
static BEFORE_EXIT: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

pub fn set_before_exit(hook: fn()) {
    let _ = BEFORE_EXIT.set(hook);
}

fn check_for_warnings(headers: &HeaderMap, status: StatusCode) {
    if should_warn_deprecated(headers) {
        log::warn!("This version of the Corgea plugin is deprecated. Please upgrade to the latest version to ensure continued support and better performance.");
    }
    if status == StatusCode::GONE {
        if let Some(before_exit) = BEFORE_EXIT.get() {
            before_exit();
        }
        log::error!("Support for this extension version has dropped. Please upgrade Corgea extension immediately to continue using it.");
        std::process::exit(1);
    }
}

pub struct UploadZipResult {
    pub scan_id: String,
    pub project_id: Option<String>,
}

/// Per-scan settings travelling with the archive without being part of it.
#[derive(Debug)]
pub struct UploadOptions {
    /// The `scan_configs` field as sent, from `uploaded_scan_configs`. The
    /// baseline lookup is given the same value, so the two cannot disagree.
    pub scan_configs: Option<String>,
    pub policy: Option<String>,
    pub metadata: Option<String>,
    /// The diff for the server to analyze instead of the whole project, or why
    /// this run has none.
    pub incremental: Result<IncrementalPlan, FullScanReason>,
    /// `--disable-incremental`. Stops the server deriving its own SCM diff.
    pub disable_incremental: bool,
    /// `--include` patterns for this run. The project's own include rules are
    /// already stored server-side, so only the flag values are sent.
    pub include_paths: Vec<String>,
    /// Digests of everything in the archive, stored with the scan for a later
    /// run to diff against. Set only when the archive is the whole project.
    pub file_manifest: Option<EncodedManifest>,
    /// Zip entry names to analyze out of a whole-project archive. Set, even
    /// when empty, for a partial scan, which the server registers the way it
    /// does a pull request scan: findings for these files only, never standing
    /// in for the branch's state.
    pub partial_files: Option<Vec<String>>,
}

/// What `--scan-type` becomes in the upload's `scan_configs` field, `None` when
/// the field is not sent.
///
/// The one place this is worked out. The server compares a scan's settings as
/// they were uploaded, so a baseline lookup that described this run any other
/// way would be offered scans the upload is then refused for.
pub fn uploaded_scan_configs(scan_type: Option<&str>) -> Option<String> {
    let scan_configs: Vec<&str> = scan_type?
        .split(',')
        .map(|scan_type| match scan_type.trim() {
            "blast" => "base",
            other => other,
        })
        .collect();
    Some(scan_configs.join(","))
}

/// Bytes per archive chunk, from the value of `CORGEA_UPLOAD_CHUNK_SIZE_MB`.
///
/// The value can only lower the size: the default is also the ceiling, since a
/// larger request is not known to pass the proxies in front of the API. A
/// value outside 1..=50 is reported and the default used, so a typo does not
/// fail the scan.
fn upload_chunk_size(configured_mb: Option<&str>) -> usize {
    let default = MAX_UPLOAD_CHUNK_MB * BYTES_PER_MB;
    let Some(value) = configured_mb else {
        return default;
    };
    match value.trim().parse::<usize>() {
        Ok(mb) if (1..=MAX_UPLOAD_CHUNK_MB).contains(&mb) => {
            debug(&format!("Uploading the scan archive in {mb} MB chunks"));
            mb * BYTES_PER_MB
        }
        _ => {
            log::warn!(
                "Ignoring {UPLOAD_CHUNK_SIZE_ENV}='{value}': expected a whole number of MB from 1 to {MAX_UPLOAD_CHUNK_MB}. Using {MAX_UPLOAD_CHUNK_MB} MB."
            );
            default
        }
    }
}

pub fn upload_zip(
    file_path: &str,
    url: &str,
    project_name: &str,
    repo_info: Option<utils::generic::RepoInfo>,
    options: UploadOptions,
) -> Result<UploadZipResult, Box<dyn std::error::Error>> {
    let chunk_size = upload_chunk_size(std::env::var(UPLOAD_CHUNK_SIZE_ENV).ok().as_deref());
    upload_zip_in_chunks(file_path, url, project_name, repo_info, options, chunk_size)
}

fn upload_zip_in_chunks(
    file_path: &str,
    url: &str,
    project_name: &str,
    repo_info: Option<utils::generic::RepoInfo>,
    options: UploadOptions,
    chunk_size: usize,
) -> Result<UploadZipResult, Box<dyn std::error::Error>> {
    let UploadOptions {
        scan_configs,
        policy,
        metadata,
        incremental,
        disable_incremental,
        include_paths,
        file_manifest,
        partial_files,
    } = options;
    let include_paths_field = match include_paths.is_empty() {
        true => None,
        false => match serde_json::to_string(&include_paths) {
            Ok(json) => Some(json),
            Err(e) => {
                debug(&format!("Could not serialize the --include patterns: {e}"));
                None
            }
        },
    };
    // JSON rather than the comma-separated form the server also accepts: a
    // path may contain a comma. Failing here, rather than dropping the list,
    // keeps a partial scan from registering as a full one.
    let partial_files_field = partial_files
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| format!("Could not serialize the files to scan: {e}"))?;
    let client = http_client();
    let file_size = std::fs::metadata(file_path)?.len();
    let file_name = Path::new(file_path).file_name().unwrap().to_str().unwrap();
    let json_object = json!({
        "file_name": file_name,
        "file_size": file_size
    });

    // The form is built per attempt: a multipart body is a stream, so a retry
    // has nothing to replay unless the whole request is made again.
    let response_object = send_with_retries("the scan start request", &Method::POST, || {
        let form = reqwest::blocking::multipart::Form::new()
            .part(
                "files",
                reqwest::blocking::multipart::Part::bytes(Vec::new())
                    .file_name(file_name.to_string()),
            )
            .text("json", json_object.to_string());
        client
            .post(format!("{}{}/start-scan", url, API_BASE))
            .query(&[("scan_type", "blast")])
            .multipart(form)
            .send()
    });
    let response_object = match response_object {
        Ok(response) => {
            check_for_warnings(response.headers(), response.status());
            response
        }
        Err(err) => {
            return Err(format!(
                "Network error: Unable to reach the server. Please try again later. Error: {}",
                err
            )
            .into())
        }
    };
    let response_status = response_object.status();
    let response_text = response_object.text()?;

    if response_status != StatusCode::OK {
        debug(&format!(
            "Initial scan request failed with status: {}. Response body: {}",
            response_status, response_text
        ));

        if response_status == StatusCode::BAD_REQUEST {
            if let Ok(error_response) =
                serde_json::from_str::<HashMap<String, Value>>(&response_text)
            {
                if let Some(message) = error_response.get("message").and_then(Value::as_str) {
                    return Err(format!("Request failed: {}", message).into());
                }
            }
            return Err(format!("Request failed (400): {}", response_text).into());
        }

        return Err("Error getting server response, Please try again later.".into());
    }

    let response: HashMap<String, Value> = match serde_json::from_str(&response_text) {
        Ok(json) => json,
        Err(_) => {
            debug(&format!(
                "Failed to parse initial scan response as JSON. Response body: {}",
                response_text
            ));
            return Err("Error getting server response, Please try again later.".into());
        }
    };

    let transfer_id = match response["transfer_id"].as_str() {
        Some(transfer_id) => transfer_id,
        None => return Err(
            "Failed to retrieve transfer ID. Please check the request parameters and try again."
                .into(),
        ),
    };
    let mut file = File::open(file_path)?;
    let mut buffer = vec![0; chunk_size];
    let mut offset: u64 = 0;

    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }

        let chunk = &buffer[..bytes_read];
        // The scan is registered on the chunk that completes the archive, and
        // that is the only request whose fields the server reads. Sending the
        // manifest with every chunk would re-upload it once per chunk for a
        // server that discards all but the last copy.
        let final_chunk = offset + bytes_read as u64 >= file_size;

        // Rebuilt per attempt: a multipart body is a stream, so a retry has
        // nothing to replay unless the whole request is made again.
        let response =
            match send_with_retries("a scan archive chunk upload", &Method::PATCH, || {
                let mut form = Form::new()
                    .part(
                        "chunk_data",
                        Part::bytes(chunk.to_vec())
                            .file_name(file_name.to_string())
                            .mime_str("application/octet-stream")?,
                    )
                    .part(
                        "project_name",
                        multipart::Part::text(project_name.to_string()),
                    )
                    .part("file_size", multipart::Part::text(file_size.to_string()));
                if let Some(ref info) = repo_info {
                    if let Some(branch) = &info.branch {
                        form = form.part("branch", multipart::Part::text(branch.to_string()));
                    }
                    if let Some(repo_url) = &info.repo_url {
                        form = form.part("repo_url", multipart::Part::text(repo_url.to_string()));
                    }
                    if let Some(sha) = &info.sha {
                        form = form.part("sha", multipart::Part::text(sha.to_string()));
                    }
                    // Always send: omitted = old CLI; false = clean HEAD snapshot.
                    form = form.part(
                        "dirty",
                        multipart::Part::text(if info.dirty { DIRTY_TRUE } else { DIRTY_FALSE }),
                    );
                }
                if let Some(scan_configs) = &scan_configs {
                    form = form.part("scan_configs", multipart::Part::text(scan_configs.clone()));
                }
                if let Some(policy) = policy.clone() {
                    form = form.part("target_policies", multipart::Part::text(policy.to_string()));
                }
                if let Some(meta) = &metadata {
                    form = form.part("metadata", multipart::Part::text(meta.clone()));
                }
                if let Some(patterns) = &include_paths_field {
                    form = form.part("include_paths", multipart::Part::text(patterns.clone()));
                }
                if let Some(files) = &partial_files_field {
                    form = form
                        .part("partial_scan", multipart::Part::text("true"))
                        .part("files_to_scan", multipart::Part::text(files.clone()));
                }
                match &incremental {
                    // Stored on the scan, so a full scan that was expected to
                    // be incremental can be explained after the fact.
                    Err(reason) => {
                        form = form
                            .part(
                                "incremental_skipped_reason",
                                multipart::Part::text(reason.cause.code()),
                            )
                            .part(
                                "incremental_skipped_detail",
                                multipart::Part::text(reason.detail.clone()),
                            );
                    }
                    // Both fields or neither: the list is only safe next to the
                    // commit it was measured from, and a server seeing one
                    // without the other would guess a baseline. A list that
                    // will not serialize drops both, leaving a full scan.
                    Ok(plan) => match serde_json::to_string(&plan.changed_files) {
                        Ok(changed_files) => {
                            // Which scan the diff was measured from. A commit
                            // when git produced it, and the scan itself when
                            // its stored checksums did -- that upload may have
                            // had no commit to name, and naming the scan is
                            // exact where a commit several scans share is not.
                            let (field, value) = match &plan.base {
                                BaselineRef::Commit(sha) => ("incremental_base_sha", sha),
                                BaselineRef::Scan(id) => ("incremental_base_scan_id", id),
                            };
                            form = form.part(field, multipart::Part::text(value.clone()));
                            form = form.part(
                                "incremental_changed_files",
                                multipart::Part::text(changed_files),
                            );
                            // Tells the server the list describes the working tree,
                            // not just a commit range, which is the only way it can
                            // accept a diff from a dirty upload.
                            if plan.covers_worktree {
                                form = form.part(
                                    "incremental_covers_worktree",
                                    multipart::Part::text("true"),
                                );
                            }
                            // Without it, a server seeing that the baseline's
                            // ignore rules were lifted scans every file, since
                            // only this says the list covers what they hid.
                            if let Some(rules) = plan
                                .ignore_rules
                                .as_ref()
                                .and_then(|rules| serde_json::to_string(rules).ok())
                            {
                                form = form
                                    .part("incremental_ignore_rules", multipart::Part::text(rules));
                            }
                        }
                        Err(e) => debug(&format!(
                        "Could not serialize the incremental file list, scanning every file: {e}"
                    )),
                    },
                }
                // No file list means "try the SCM diff". This field means "analyze every file".
                if disable_incremental {
                    form = form.part("disable_incremental", multipart::Part::text("true"));
                }
                // Root and version travel beside the bytes rather than inside
                // them: the server recomputes the root from what it
                // decompressed and refuses a mismatch, so a truncated manifest
                // costs a full scan instead of reading as a tree that shrank.
                if let (true, Some(manifest)) = (final_chunk, &file_manifest) {
                    form = form
                        .part(
                            "file_manifest",
                            Part::bytes(manifest.body.clone())
                                .file_name("file_manifest.txt.gz")
                                .mime_str("application/gzip")?,
                        )
                        .part(
                            "file_manifest_root",
                            multipart::Part::text(manifest.root.clone()),
                        )
                        .part(
                            "file_manifest_version",
                            multipart::Part::text(crate::manifest::MANIFEST_VERSION),
                        );
                }

                client
                    .patch(format!("{}{}/start-scan/{}/", url, API_BASE, transfer_id))
                    .header("Upload-Offset", offset.to_string())
                    .header("Upload-Length", file_size.to_string())
                    .header("Upload-Name", file_name)
                    .query(&[("scan_type", "blast")])
                    .multipart(form)
                    .send()
            }) {
                Ok(response) => {
                    check_for_warnings(response.headers(), response.status());
                    response
                }
                Err(e) => {
                    return Err(format!("Failed to send request: {}", e).into());
                }
            };
        if !response.status().is_success() {
            let status_code = response.status();
            let response_text = response
                .text()
                .unwrap_or_else(|_| "Unable to read response body".to_string());
            debug(&format!(
                "Chunk upload failed with status: {}. Response body: {}",
                status_code, response_text
            ));

            if status_code.is_client_error() && response_text.contains("Invalid policy ids") {
                return Err(
                    "Invalid policy ids passed. Please check the policy ids and try again.".into(),
                );
            }

            if status_code == StatusCode::BAD_REQUEST {
                if let Ok(error_response) =
                    serde_json::from_str::<HashMap<String, Value>>(&response_text)
                {
                    if let Some(message) = error_response.get("message").and_then(Value::as_str) {
                        return Err(format!("Upload failed: {}", message).into());
                    }
                }
                return Err(format!("Upload failed (400): {}", response_text).into());
            }

            return Err(format!("Failed to upload file: {}", status_code).into());
        }
        utils::terminal::show_progress_bar(offset as f32 / file_size as f32);
        offset += bytes_read as u64;

        if final_chunk {
            utils::terminal::show_progress_bar(1.0);
            if corgea::output_format::decorations_enabled() {
                println!();
            }
            let body: HashMap<String, Value> = response.json()?;
            if let Some(scan_id_value) = body.get("scan_id") {
                let scan_id = scan_id_value.as_str().unwrap().to_string();
                let project_id = body.get("project_id").and_then(|v| {
                    v.as_str()
                        .map(|s| s.to_string())
                        .or_else(|| v.as_i64().map(|n| n.to_string()))
                });
                return Ok(UploadZipResult {
                    scan_id,
                    project_id,
                });
            } else {
                return Err("Failed to get scan_id from response".into());
            }
        }
    }

    Err("Failed to upload file".into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FalsePositives {
    Include,
    Exclude,
}

// shortcut: pages 30 issues per request, so a scan with 1M findings costs ~33k
// requests; move the summary to a server-side count endpoint once doghouse has one.
pub fn get_all_issues(
    url: &str,
    project: &str,
    scan_id: Option<String>,
    false_positives: FalsePositives,
) -> Result<Vec<Issue>, Box<dyn std::error::Error>> {
    let mut all_issues = Vec::new();
    let mut current_page: u32 = 1;

    loop {
        let response = match get_scan_issues(
            url,
            project,
            Some(current_page as u16),
            Some(30),
            scan_id.clone(),
            false_positives == FalsePositives::Include,
            false,
        ) {
            Ok(response) => response,
            Err(e) => return Err(format!("Failed to get scan issues: {}", e).into()),
        };

        if let Some(mut issues) = response.issues {
            if issues.is_empty() {
                break;
            }
            all_issues.append(&mut issues);
            if let Some(total_pages) = response.total_pages {
                if current_page >= total_pages {
                    break;
                }
            }
            current_page += 1;
        } else {
            return Err("No issues found in response".into());
        }
    }

    Ok(all_issues)
}

pub fn get_scan_issues(
    url: &str,
    project: &str,
    page: Option<u16>,
    page_size: Option<u16>,
    scan_id: Option<String>,
    show_false_positives: bool,
    include_reachability: bool,
) -> Result<ProjectIssuesResponse, Box<dyn std::error::Error>> {
    request_scan_issues(
        url,
        project,
        page,
        page_size,
        scan_id,
        show_false_positives,
        if include_reachability {
            vec![("include_reachability", "true".to_string())]
        } else {
            Vec::new()
        },
    )
}

/// What an issue listing is narrowed to. The server does the narrowing, so a
/// filter covers the whole scan, not only the pages already fetched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IssueFilters {
    /// Matched against the classification and the file path.
    pub search: String,
    /// Any of `CR`, `HI`, `ME`, `LO`. Empty means every urgency.
    pub urgencies: Vec<String>,
    /// Any of the issue statuses (`open`, `fixed`, ...). Empty means every
    /// status but false positive, which a listing leaves out unless asked.
    pub statuses: Vec<String>,
    /// CWE ids such as `CWE-798`; an issue of any of them matches. Empty
    /// means every classification.
    pub cwes: Vec<String>,
    /// CWE ids whose issues are left out. An issue with no CWE is kept.
    pub cwes_excluded: Vec<String>,
    /// The path of the one file whose issues are wanted, matched whole.
    pub file: Option<String>,
}

impl IssueFilters {
    pub fn is_empty(&self) -> bool {
        self.search.trim().is_empty()
            && self.urgencies.is_empty()
            && self.statuses.is_empty()
            && self.cwes.is_empty()
            && self.cwes_excluded.is_empty()
            && self.file.is_none()
    }

    /// A listing leaves false positives out unless asked for them.
    fn wants_false_positives(&self) -> bool {
        self.statuses
            .iter()
            .any(|status| status == "false_positive")
    }

    fn query_params(&self) -> Vec<(&'static str, String)> {
        let mut params = Vec::new();
        if !self.search.trim().is_empty() {
            params.push(("search", self.search.trim().to_string()));
        }
        if !self.urgencies.is_empty() {
            params.push(("urgency", self.urgencies.join(",")));
        }
        if !self.statuses.is_empty() {
            params.push(("status", self.statuses.join(",")));
        }
        if !self.cwes.is_empty() {
            params.push(("cwe", self.cwes.join(",")));
        }
        if !self.cwes_excluded.is_empty() {
            params.push(("cwe_exclude", self.cwes_excluded.join(",")));
        }
        if let Some(file) = &self.file {
            params.push(("file_path_exact", file.clone()));
        }
        params
    }
}

/// What a listing of issue groups groups by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IssueGrouping {
    Cwe,
    FilePath,
}

impl IssueGrouping {
    fn code(self) -> &'static str {
        match self {
            IssueGrouping::Cwe => "cwe",
            IssueGrouping::FilePath => "file_path",
        }
    }
}

#[derive(Deserialize, Debug)]
pub struct IssueGroupsResponse {
    pub status: String,
    #[serde(default)]
    pub groups: Vec<IssueGroup>,
    #[serde(default)]
    pub total_pages: u32,
    #[serde(default)]
    pub total_groups: u32,
}

/// The issues of one CWE or of one file, counted.
#[derive(Deserialize, Debug, Clone)]
pub struct IssueGroup {
    pub cwe: Option<IssueGroupCwe>,
    pub file: Option<IssueGroupFile>,
    pub issue_count: u32,
    pub breakdown: Option<IssueGroupBreakdown>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct IssueGroupCwe {
    pub id: String,
    pub name: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct IssueGroupFile {
    pub path: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct IssueGroupBreakdown {
    /// Keyed by urgency code: `CR`, `HI`, `ME`, `LO`.
    #[serde(default)]
    pub by_urgency: HashMap<String, u32>,
}

/// Which groups of issues to ask for.
pub struct IssueGroupsQuery<'a> {
    pub project: &'a str,
    /// The scan whose issues are grouped; the project's latest without one.
    pub scan_id: Option<&'a str>,
    /// The code-quality issues instead of the security ones.
    pub quality: bool,
    pub grouping: IssueGrouping,
    pub filters: &'a IssueFilters,
    pub page: u16,
    pub page_size: u16,
}

fn issue_groups_request(
    url: &str,
    query: &IssueGroupsQuery,
) -> (String, Vec<(&'static str, String)>) {
    let project = vec![("project", query.project.to_string())];
    let (endpoint, mut query_params) = match (query.scan_id, query.quality) {
        (Some(scan_id), false) => (
            format!("{url}{API_BASE}/scan/{scan_id}/issues/groups"),
            vec![],
        ),
        (Some(scan_id), true) => (
            format!("{url}{API_BASE}/scan/{scan_id}/issues/quality/groups"),
            vec![],
        ),
        (None, false) => (format!("{url}{API_BASE}/issues/groups"), project),
        (None, true) => (
            format!("{url}{API_BASE}/issues/code-quality/groups"),
            project,
        ),
    };
    query_params.push(("group_by", query.grouping.code().to_string()));
    query_params.push(("breakdown", "true".to_string()));
    query_params.push(("page", query.page.to_string()));
    query_params.push(("page_size", query.page_size.to_string()));
    if query.filters.wants_false_positives() {
        query_params.push(("show_false_positives", "true".to_string()));
    }
    query_params.extend(query.filters.query_params());
    (endpoint, query_params)
}

/// The issues a query's filters leave, grouped and counted by the server.
pub fn get_issue_groups(
    url: &str,
    query: &IssueGroupsQuery,
) -> Result<IssueGroupsResponse, Box<dyn std::error::Error>> {
    let (endpoint, query_params) = issue_groups_request(url, query);
    debug(&format!("Sending request to URL: {}", endpoint));
    debug(&format!("Query params: {:?}", query_params));
    let response = http_client()
        .get(&endpoint)
        .query(&query_params)
        .send()
        .map_err(|e| format!("Failed to send request: {}", e))?;
    check_for_warnings(response.headers(), response.status());
    let status = response.status();
    if !status.is_success() {
        return Err(format!("Request failed with status: {}", status).into());
    }
    let groups: IssueGroupsResponse = response
        .json()
        .map_err(|e| format!("Failed to parse response: {}", e))?;
    if groups.status == "no_project_found" {
        return Err("Project not found 404".into());
    }
    Ok(groups)
}

/// `get_scan_issues` narrowed by `filters`.
pub fn get_filtered_scan_issues(
    url: &str,
    project: &str,
    page: u16,
    page_size: u16,
    scan_id: Option<String>,
    filters: &IssueFilters,
) -> Result<ProjectIssuesResponse, Box<dyn std::error::Error>> {
    request_scan_issues(
        url,
        project,
        Some(page),
        Some(page_size),
        scan_id,
        filters.wants_false_positives(),
        filters.query_params(),
    )
}

fn request_scan_issues(
    url: &str,
    project: &str,
    page: Option<u16>,
    page_size: Option<u16>,
    scan_id: Option<String>,
    show_false_positives: bool,
    filter_params: Vec<(&'static str, String)>,
) -> Result<ProjectIssuesResponse, Box<dyn std::error::Error>> {
    // Project names can contain `&`/`?`/`#`, so use `query`, not `format!`.
    let (url, mut query_params) = match scan_id {
        Some(scan_id) => (
            format!("{}{}/scan/{}/issues", url, API_BASE, scan_id),
            vec![],
        ),
        None => (
            format!("{}{}/issues", url, API_BASE),
            vec![("project", project.to_string())],
        ),
    };
    if let Some(p) = page {
        query_params.push(("page", p.to_string()));
    }
    query_params.push(("page_size", page_size.unwrap_or(30).to_string()));
    if show_false_positives {
        query_params.push(("show_false_positives", "true".to_string()));
    }
    query_params.extend(filter_params);
    let client = http_client();

    debug(&format!("Sending request to URL: {}", url));
    debug(&format!("Query params: {:?}", query_params));

    let response = match client.get(&url).query(&query_params).send() {
        Ok(res) => {
            check_for_warnings(res.headers(), res.status());
            res
        }
        Err(e) => return Err(format!("Failed to send request: {}", e).into()),
    };
    // A 5xx body is the gateway's or the server's, not the API's JSON, and
    // reading it as a parse failure hides the status a pipeline needs. 4xx
    // still goes through the body, which carries `no_project_found`.
    let status = response.status();
    if status.is_server_error() {
        let body = response.text().unwrap_or_default();
        debug(&format!(
            "Issue listing failed: HTTP {}. Response body: {}",
            status, body
        ));
        return Err(format!("Request failed with status: {}", status).into());
    }
    let response_text = response.text()?;
    let project_issues_response: ProjectIssuesResponse = serde_json::from_str(&response_text)
        .map_err(|e| {
            debug(&format!(
                "Failed to parse response: {}. Response body: {}",
                e, response_text
            ));
            format!("Failed to parse response: {}", e)
        })?;

    if project_issues_response.status == "ok" {
        Ok(project_issues_response)
    } else if project_issues_response.status == "no_project_found" {
        Err("Project not found 404".into())
    } else {
        Err("Server error 500".into())
    }
}

/// Endpoint and query for a code quality listing. The backend serves code
/// quality from paths parallel to — but not named like — the security routes:
/// `/scan/{id}/issues/quality` for a scan, `/issues/code-quality` otherwise.
fn quality_issues_request(
    url: &str,
    project: &str,
    page: Option<u16>,
    page_size: Option<u16>,
    scan_id: Option<&str>,
) -> (String, Vec<(&'static str, String)>) {
    // Project names can contain `&`/`?`/`#`, so use `query`, not `format!`.
    let (endpoint, mut query_params) = match scan_id {
        Some(scan_id) => (
            format!("{}{}/scan/{}/issues/quality", url, API_BASE, scan_id),
            vec![],
        ),
        None => (
            format!("{}{}/issues/code-quality", url, API_BASE),
            vec![("project", project.to_string())],
        ),
    };
    if let Some(p) = page {
        query_params.push(("page", p.to_string()));
    }
    query_params.push(("page_size", page_size.unwrap_or(30).to_string()));
    (endpoint, query_params)
}

pub fn get_quality_issues(
    url: &str,
    project: &str,
    page: Option<u16>,
    page_size: Option<u16>,
    scan_id: Option<String>,
) -> Result<ProjectIssuesResponse, Box<dyn std::error::Error>> {
    let (endpoint, query_params) =
        quality_issues_request(url, project, page, page_size, scan_id.as_deref());
    send_quality_issues_request(&endpoint, &query_params)
}

/// `get_quality_issues` narrowed by `filters`.
pub fn get_filtered_quality_issues(
    url: &str,
    project: &str,
    page: u16,
    page_size: u16,
    scan_id: Option<String>,
    filters: &IssueFilters,
) -> Result<ProjectIssuesResponse, Box<dyn std::error::Error>> {
    let (endpoint, mut query_params) = quality_issues_request(
        url,
        project,
        Some(page),
        Some(page_size),
        scan_id.as_deref(),
    );
    if filters.wants_false_positives() {
        query_params.push(("show_false_positives", "true".to_string()));
    }
    query_params.extend(filters.query_params());
    send_quality_issues_request(&endpoint, &query_params)
}

fn send_quality_issues_request(
    endpoint: &str,
    query_params: &[(&'static str, String)],
) -> Result<ProjectIssuesResponse, Box<dyn std::error::Error>> {
    let client = http_client();

    debug(&format!("Sending request to URL: {}", endpoint));
    debug(&format!("Query params: {:?}", query_params));

    let response = match client.get(endpoint).query(query_params).send() {
        Ok(res) => {
            check_for_warnings(res.headers(), res.status());
            res
        }
        Err(e) => return Err(format!("Failed to send request: {}", e).into()),
    };
    // Unlike the security routes, these endpoints answer a missing scan with a
    // bare HTTP 404 rather than a `no_project_found` body, so the status has to
    // be read before the parse or the miss surfaces as a parse failure.
    let status = response.status();
    if !status.is_success() {
        let body = response.text().unwrap_or_default();
        debug(&format!(
            "Code quality request failed: HTTP {}. Response body: {}",
            status, body
        ));
        if status == StatusCode::NOT_FOUND {
            return Err("Code quality issues not found 404".into());
        }
        return Err(format!("Request failed with status: {}", status).into());
    }
    let response_text = response.text()?;
    let project_issues_response: ProjectIssuesResponse = serde_json::from_str(&response_text)
        .map_err(|e| {
            debug(&format!(
                "Failed to parse response: {}. Response body: {}",
                e, response_text
            ));
            format!("Failed to parse response: {}", e)
        })?;

    if project_issues_response.status == "ok" {
        Ok(project_issues_response)
    } else if project_issues_response.status == "no_project_found" {
        Err("Project not found 404".into())
    } else {
        Err("Server error 500".into())
    }
}

/// Why a status read failed, kept apart so a poll can tell a scan the server
/// cannot see from a server it cannot reach.
#[derive(Debug)]
pub enum ScanStatusError {
    /// No answer came back: the request could not be sent, or timed out.
    Transport(String),
    /// The server answered with something other than the scan. `message` is
    /// what its body said about it, when the body said anything readable.
    Rejected {
        status: StatusCode,
        message: Option<String>,
    },
    /// The server answered 2xx with a body that is not a scan.
    Malformed(String),
}

impl ScanStatusError {
    /// The status the server rejected the read with, if it answered at all.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Rejected { status, .. } => Some(*status),
            Self::Transport(_) | Self::Malformed(_) => None,
        }
    }

    pub fn is_not_found(&self) -> bool {
        self.status() == Some(StatusCode::NOT_FOUND)
    }
}

impl std::fmt::Display for ScanStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "Failed to send request: {}", e),
            Self::Rejected {
                status,
                message: Some(message),
            } => write!(
                f,
                "Unable to fetch scan status. Status code: {} ({})",
                status, message
            ),
            Self::Rejected {
                status,
                message: None,
            } => write!(f, "Unable to fetch scan status. Status code: {}", status),
            Self::Malformed(e) => write!(f, "Failed to parse response: {}", e),
        }
    }
}

impl std::error::Error for ScanStatusError {}

/// What an error body said, in a form fit for one terminal line.
///
/// Corgea answers `{"status": "error", "message": "..."}`; a proxy in front
/// of it answers an HTML page. Which one spoke is the difference between "the
/// scan is not visible to this token" and "the request never reached Corgea",
/// and a status code alone cannot tell them apart.
fn server_message(body: &str) -> Option<String> {
    const MAX_CHARS: usize = 200;
    let body = body.trim();
    if body.is_empty() {
        return None;
    }
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        if let Some(message) = ["message", "error", "detail"]
            .iter()
            .find_map(|key| value.get(key).and_then(Value::as_str))
        {
            return Some(message.to_string());
        }
    }
    if body.starts_with('<') {
        return Some("an HTML page rather than JSON, so the answer may not be Corgea's".into());
    }
    let one_line = body.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(if one_line.chars().count() > MAX_CHARS {
        format!("{}…", one_line.chars().take(MAX_CHARS).collect::<String>())
    } else {
        one_line
    })
}

/// `GET /scan/{id}`, with the failure kept typed for `wait_for_scan`.
///
/// `deadline` caps this single read, so a caller polling against a budget is
/// not held past it by a stalled request. `None` uses `REQUEST_TIMEOUT`.
pub fn read_scan_status(
    url: &str,
    scan_id: &str,
    deadline: Option<Duration>,
) -> Result<ScanResponse, ScanStatusError> {
    let url = format!("{}{}/scan/{}", url, API_BASE, scan_id);

    let client = http_client();
    debug(&format!("Sending request to URL: {}", url));
    let mut request = client.get(&url);
    if let Some(deadline) = deadline {
        request = request.timeout(deadline);
    }
    let response = request
        .send()
        .map_err(|e| ScanStatusError::Transport(e.to_string()))?;

    check_for_warnings(response.headers(), response.status());

    let status = response.status();
    let response_text = response
        .text()
        .map_err(|e| ScanStatusError::Transport(e.to_string()))?;
    if !status.is_success() {
        debug(&format!(
            "Scan status read answered {}. Response body: {}",
            status, response_text
        ));
        return Err(ScanStatusError::Rejected {
            status,
            message: server_message(&response_text),
        });
    }
    serde_json::from_str(&response_text).map_err(|e| {
        debug(&format!(
            "Failed to parse response: {}. Response body: {}",
            e, response_text
        ));
        ScanStatusError::Malformed(e.to_string())
    })
}

/// `read_scan_status` for callers that only need the failure's message.
pub fn get_scan(
    url: &str,
    scan_id: &str,
    deadline: Option<Duration>,
) -> Result<ScanResponse, Box<dyn std::error::Error>> {
    read_scan_status(url, scan_id, deadline).map_err(Into::into)
}

pub fn get_scan_report(
    url: &str,
    scan_id: &str,
    format: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let url = if let Some(fmt) = format {
        format!("{}{}/scan/{}/report?format={}", url, API_BASE, scan_id, fmt)
    } else {
        format!("{}{}/scan/{}/report", url, API_BASE, scan_id)
    };

    let client = http_client();

    debug(&format!("Sending request to URL: {}", url));

    let response = client
        .get(&url)
        .send()
        .map_err(|e| format!("Failed to send request: {}", e))?;

    check_for_warnings(response.headers(), response.status());

    if response.status().is_success() {
        Ok(response.text()?)
    } else {
        Err(format!(
            "Error: Unable to fetch scan report. Status code: {}",
            response.status()
        )
        .into())
    }
}

/// One issue in full. `include_reachability` also asks for whether an
/// endpoint reaches it, and by which call pathways.
pub fn get_issue(
    url: &str,
    issue: &str,
    include_reachability: bool,
) -> Result<FullIssueResponse, Box<dyn std::error::Error>> {
    request_issue(url, issue, false, include_reachability)
}

/// `get_issue`, also asking the server to start generating a fix when the
/// issue has none. It answers at once: while the fix is being made the issue's
/// `auto_fix_suggestion.status` reads `generating`, and asking again is how to
/// find out it is done. A server without on-demand fixes ignores the request.
pub fn get_issue_generating_fix(
    url: &str,
    issue: &str,
) -> Result<FullIssueResponse, Box<dyn std::error::Error>> {
    request_issue(url, issue, true, false)
}

fn request_issue(
    url: &str,
    issue: &str,
    generate_fix: bool,
    include_reachability: bool,
) -> Result<FullIssueResponse, Box<dyn std::error::Error>> {
    let mut url = format!("{}{}/issue/{}?include_metadata=true", url, API_BASE, issue);
    if generate_fix {
        url.push_str("&generate_fix=true");
    }
    if include_reachability {
        url.push_str("&include_reachability=true");
    }
    let client = http_client();
    debug(&format!("Sending request to URL: {}", url));
    let response = match client.get(&url).send() {
        Ok(res) => {
            check_for_warnings(res.headers(), res.status());
            res
        }
        Err(e) => return Err(format!("Failed to send request: {}", e).into()),
    };
    let response_text = response.text()?;
    match serde_json::from_str::<FullIssueResponse>(&response_text) {
        Ok(body) => Ok(body),
        Err(e) => {
            debug(&format!(
                "Failed to parse response: {}. Response body: {}",
                e, response_text
            ));
            Err(format!("Failed to parse response: {}", e).into())
        }
    }
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct SkillInfo {
    pub name: String,
    pub slug: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub is_installable: bool,
    #[serde(default)]
    pub latest_approved_version: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct SkillVersionInfo {
    pub version: String,
    pub status: String,
    #[serde(default)]
    pub is_installable: bool,
    #[serde(default)]
    pub security_concerns: String,
    #[serde(default)]
    pub content: Option<String>,
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub struct SkillResponse {
    #[serde(default)]
    pub status: String,
    pub skill: SkillInfo,
    #[serde(default)]
    pub version: Option<SkillVersionInfo>,
}

/// Fetch a single skill (optionally a specific version) for installation.
///
/// Returns `Ok(None)` when no skill/version matches (HTTP 404), `Ok(Some(..))`
/// on success, and `Err(..)` for auth or other failures.
pub fn get_skill(
    url: &str,
    slug: &str,
    version: Option<&str>,
) -> Result<Option<SkillResponse>, Box<dyn Error>> {
    let mut request_url = format!("{}{}/skills/{}", url, API_BASE, slug);
    if let Some(v) = version {
        request_url = format!("{}?version={}", request_url, v);
    }

    let client = http_client();
    debug(&format!("Sending request to URL: {}", request_url));

    let response = client
        .get(&request_url)
        .send()
        .map_err(|e| format!("Failed to send request: {}", e))?;

    check_for_warnings(response.headers(), response.status());

    let status = response.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if status == StatusCode::UNAUTHORIZED {
        return Err("Authentication failed. Please run 'corgea login'.".into());
    }
    if status == StatusCode::FORBIDDEN {
        return Err("Permission denied: you do not have access to skills.".into());
    }
    if !status.is_success() {
        return Err(format!("Unable to fetch skill. Status code: {}", status).into());
    }

    let response_text = response.text()?;
    let skill_response: SkillResponse = serde_json::from_str(&response_text).map_err(|e| {
        debug(&format!(
            "Failed to parse response: {}. Response body: {}",
            e, response_text
        ));
        format!("Failed to parse response: {}", e)
    })?;
    Ok(Some(skill_response))
}

/// The `scan_type` filter of `GET /scans`: a partial scan covered a list of
/// files, a full scan the whole project.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum ScanTypeFilter {
    Full,
    Partial,
}

impl ScanTypeFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanTypeFilter::Full => "full",
            ScanTypeFilter::Partial => "partial",
        }
    }
}

pub fn query_scan_list(
    url: &str,
    project: Option<&str>,
    page: Option<u16>,
    page_size: Option<u16>,
    branch: Option<&str>,
    scan_type: Option<ScanTypeFilter>,
) -> Result<ScansResponse, Box<dyn Error>> {
    let page = page.unwrap_or(1);
    let mut query_params = vec![
        ("page", page.to_string()),
        ("page_size", page_size.unwrap_or(30).to_string()),
    ];
    if let Some(project) = project {
        query_params.push(("project", project.to_string()));
    }
    if let Some(branch) = branch {
        query_params.push(("branch", branch.to_string()));
    }
    if let Some(scan_type) = scan_type {
        query_params.push(("scan_type", scan_type.as_str().to_string()));
    }
    request_scan_list(url, query_params)
}

/// What every baseline lookup of one run asks for, however it searches.
pub struct BaselineQuery<'a> {
    /// The project the upload lands in: asked for by id where known, and
    /// only its scans are kept.
    pub project: ProjectScope<'a>,
    pub engine: &'a str,
    /// The `scan_configs` this run will upload, from `uploaded_scan_configs`.
    pub scan_configs: Option<&'a str>,
    /// The `target_policies` this run will upload: `--policy` as given.
    pub policy: Option<&'a str>,
}

/// One page of the project's scans that could be diffed against, newest first.
///
/// Filters are server-side, so the answer is usually the first entry of page
/// one. A backend predating them ignores the unknown parameters and returns
/// scans of every kind, so the caller must still re-check each scan it acts on
/// — see `incremental::is_usable_baseline`.
///
/// `branch` is `None` for a caller that cannot say which branch is trunk,
/// which is also the caller whose baseline may name no branch at all. Asking
/// for one would then exclude exactly the scans it is looking for.
///
/// `require_clean` likewise excludes what a git diff cannot use and a checksum
/// diff can: a scan that reported no dirty flag has unknown scope for a commit
/// comparison, but its stored checksums describe its contents exactly.
pub fn query_baseline_scans(
    url: &str,
    query: &BaselineQuery<'_>,
    branch: Option<&str>,
    require_clean: bool,
    page: u16,
    page_size: u16,
) -> Result<ScansResponse, Box<dyn Error>> {
    let mut query_params = baseline_scan_params(query, require_clean, page, page_size);
    if let Some(branch) = branch {
        query_params.push(("branch", branch.to_string()));
    }
    request_scan_list(url, query_params)
}

/// One page of the project's scans of any of `shas` that could be diffed
/// against, on any branch, newest first.
///
/// A backend that takes a single `sha` reads the list as one literal commit
/// and matches nothing. One predating the `sha` filter ignores it and answers
/// with scans at any commit, so callers must re-check `git_sha` on every scan
/// they act on.
pub fn query_baseline_scans_at_commits(
    url: &str,
    query: &BaselineQuery<'_>,
    shas: &[String],
    require_clean: bool,
    page: u16,
    page_size: u16,
) -> Result<ScansResponse, Box<dyn Error>> {
    let mut query_params = baseline_scan_params(query, require_clean, page, page_size);
    query_params.push(("sha", shas.join(",")));
    request_scan_list(url, query_params)
}

fn baseline_scan_params(
    query: &BaselineQuery<'_>,
    require_clean: bool,
    page: u16,
    page_size: u16,
) -> Vec<(&'static str, String)> {
    let mut query_params = vec![
        ("page", page.to_string()),
        ("page_size", page_size.to_string()),
        ("engine", query.engine.to_string()),
        ("status", "complete".to_string()),
        ("exclude_pull_requests", "true".to_string()),
        // A partial scan's findings cover only the files it was pointed at,
        // so copying forward from one would drop everything else.
        ("full_project_state", "true".to_string()),
        // The server refuses a base whose scan settings differ from the
        // upload's and scans everything, so ask only for scans run with the
        // settings this one will send. Always sent, empty for a run that
        // uploads no `scan_configs`: its presence is what turns the filter
        // on. A backend predating it ignores the parameter and answers with
        // scans of any settings, and the scan list does not report settings
        // to re-check here, so there a mismatched base is still refused on
        // upload, as before.
        (
            "comparable_scan_configs",
            query.scan_configs.unwrap_or_default().to_string(),
        ),
        // The same for `--policy`: a scan limited to some policies holds
        // policy findings of those alone, so the server refuses it as a base
        // for a run of other policies. Empty is a run of every policy.
        (
            "comparable_target_policies",
            query.policy.unwrap_or_default().to_string(),
        ),
    ];
    query_params.extend(query.project.list_params());
    if require_clean {
        query_params.push(("worktree_dirty", "false".to_string()));
    }
    query_params
}

/// One page of the project's scans at exactly `sha`, newest first.
///
/// The `sha` filter is server-side, but a backend that predates it ignores the
/// unknown parameter and answers with the project's scans at any commit, so
/// callers must re-check `git_sha` on every scan they act on.
pub fn query_scans_for_commit(
    url: &str,
    project: ProjectScope<'_>,
    sha: &str,
    page: u16,
    page_size: u16,
) -> Result<ScansResponse, Box<dyn Error>> {
    let mut query_params = vec![
        ("page", page.to_string()),
        ("page_size", page_size.to_string()),
        ("sha", sha.to_string()),
    ];
    query_params.extend(project.list_params());
    request_scan_list(url, query_params)
}

/// The gzipped file manifest stored with `scan_id`.
///
/// Returned as bytes rather than parsed here: the server keeps them verbatim
/// and never reads them, so the only thing that can tell whether they survived
/// is the digest check `Manifest::decode` does against the root the scan list
/// reported.
pub fn download_scan_file_manifest(url: &str, scan_id: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let url = format!("{}{}/scan/{}/file-manifest", url, API_BASE, scan_id);
    debug(&format!("Sending request to URL: {}", url));
    let response = http_client()
        .get(url)
        .send()
        .map_err(|e| format!("API request failed: {}", e))?;
    check_for_warnings(response.headers(), response.status());
    if !response.status().is_success() {
        return Err(format!("API request failed with status: {}", response.status()).into());
    }
    Ok(response.bytes()?.to_vec())
}

fn request_scan_list(
    url: &str,
    query_params: Vec<(&str, String)>,
) -> Result<ScansResponse, Box<dyn Error>> {
    let url = format!("{}{}/scans", url, API_BASE);
    let client = http_client();
    debug(&format!("Sending request to URL: {}", url));
    let response = match client.get(url).query(&query_params).send() {
        Ok(res) => {
            check_for_warnings(res.headers(), res.status());
            res
        }
        Err(e) => return Err(format!("API request failed: {}", e).into()),
    };
    if response.status().is_success() {
        let response_text = response.text()?;
        let api_response: ScansResponse = serde_json::from_str(&response_text).map_err(|e| {
            debug(&format!(
                "Failed to parse response: {}. Response body: {}",
                e, response_text
            ));
            format!("Failed to parse response: {}", e)
        })?;
        Ok(api_response)
    } else {
        Err(format!("API request failed with status: {}", response.status()).into())
    }
}

/// Project-level path rules a client needs before it packages a scan.
#[derive(Deserialize, Debug, Default, PartialEq, Eq)]
pub struct ScanSettings {
    /// Patterns that force files into the scan even when Corgea would classify
    /// them as vendored, third-party, generated or test code.
    #[serde(default, deserialize_with = "patterns_without_nulls")]
    pub include_paths: Vec<String>,
    #[serde(default, deserialize_with = "patterns_without_nulls")]
    pub ignore_paths: Vec<String>,
}

/// A rule saved without a pattern is listed as `null`. It matches nothing, so
/// it is dropped rather than failing the whole read.
fn patterns_without_nulls<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<Option<String>>>::deserialize(deserializer)?
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect())
}

/// The project an upload lands in, which `/scan/configs` resolves from the
/// same name and repository URL the upload sends, the way the upload will.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum UploadProject {
    /// An existing project, by id.
    Existing(String),
    /// No project holds this repository yet (or this name, without one).
    New,
    /// The server did not say, as a backend predating the endpoint does. Its
    /// scans carry no project id either, so they match on name.
    #[default]
    Unknown,
    /// The lookup failed. A backend that has the endpoint lists scans with
    /// their project ids, and none can be shown to be this upload's.
    LookupFailed,
}

/// Why an upload has no scans of its own project to read.
#[derive(Debug)]
pub enum Unscoped {
    /// The upload creates its project, which has no scans yet.
    NewProject,
    /// Which project the upload lands in could not be looked up.
    LookupFailed,
}

impl UploadProject {
    /// The scope of an upload named `name`. Other projects may share the name,
    /// but their scans are not this project's.
    pub fn scope<'a>(&'a self, name: &'a str) -> Result<ProjectScope<'a>, Unscoped> {
        let id = match self {
            UploadProject::Existing(id) => Some(id.as_str()),
            UploadProject::Unknown => None,
            UploadProject::New => return Err(Unscoped::NewProject),
            UploadProject::LookupFailed => return Err(Unscoped::LookupFailed),
        };
        Ok(ProjectScope { name, id })
    }
}

/// Whose scans an upload may use: the project it lands in.
///
/// A name is not unique. Doghouse keys a project by its repository URL, so
/// clones with different remotes land in different projects of the same name,
/// and the project an upload lands in can carry another name than the one this
/// run was given while an older project carries that one. The server copies
/// findings only from a scan of the upload's own project, and only that
/// project's scan can stand in for the upload.
#[derive(Clone, Copy)]
pub struct ProjectScope<'a> {
    pub name: &'a str,
    /// `None` when the server could not say which project that is.
    id: Option<&'a str>,
}

impl ProjectScope<'_> {
    /// The scan-list parameters that ask for this project's scans: its id when
    /// the server named it, which the server matches in place of the name, and
    /// the name, which a server predating `project_id` matches instead. Asked by
    /// name alone, a server can answer with only another project's scans,
    /// which `holds` then discards, and the upload's own go unseen.
    pub fn list_params(&self) -> Vec<(&'static str, String)> {
        let mut params = vec![("project", self.name.to_string())];
        if let Some(id) = self.id {
            params.push(("project_id", id.to_string()));
        }
        params
    }

    /// Whether `scan` belongs to the upload's project. The two ids must match.
    /// A scan whose ownership cannot be shown either way is passed over, so
    /// the name-only match every earlier release used survives only where
    /// neither side carries an id: a backend that predates both.
    pub fn holds(&self, scan: &ScanResponse) -> bool {
        match (self.id, scan.project_id.as_deref()) {
            (Some(ours), Some(theirs)) => ours == theirs,
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        }
    }
}

#[derive(Deserialize, Debug, Default)]
pub struct ScanSettingsResponse {
    #[serde(default)]
    pub settings: ScanSettings,
    /// Missing says nothing either way, so it stays `Unknown`.
    #[serde(default, deserialize_with = "upload_project")]
    pub project: UploadProject,
}

/// `null` is a project the upload will create, an id one it lands in. A
/// project without an id is a broken answer, so the whole lookup fails.
fn upload_project<'de, D>(deserializer: D) -> Result<UploadProject, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Project {
        #[serde(default, deserialize_with = "id_as_string")]
        id: Option<String>,
    }
    match Option::<Project>::deserialize(deserializer)? {
        None => Ok(UploadProject::New),
        Some(Project { id: Some(id) }) => Ok(UploadProject::Existing(id)),
        Some(Project { id: None }) => Err(serde::de::Error::missing_field("project.id")),
    }
}

/// GET /api/v1/scan/configs — the project's ignore and include rules, and the
/// project an upload with this name and repository URL lands in.
///
/// `Ok(None)` only for a 404, which is a backend predating the endpoint: it has
/// no rules to apply, so the caller proceeds with just its own flags. Anything
/// else is an `Err`, because reading zero rules from a broken lookup and
/// reading zero rules from a project that has none are not the same thing.
pub fn query_scan_settings(
    url: &str,
    project_name: &str,
    repo_url: Option<&str>,
) -> Result<Option<ScanSettingsResponse>, Box<dyn Error>> {
    let request_url = format!("{}{}/scan/configs", url, API_BASE);
    let client = http_client();
    let mut query = vec![("project_name", project_name.to_string())];
    if let Some(repo_url) = repo_url {
        // A git origin can embed a token (`https://oauth2:glpat-x@host/...`).
        // Strip it before it reaches a query string, a proxy log, or --verbose.
        query.push((
            "repo_url",
            utils::generic::strip_remote_credentials(repo_url),
        ));
    }
    debug(&format!(
        "Reading project scan settings from {} ({:?})",
        request_url, query
    ));
    // Pre-flight lookup whose failure path is "run without the project's
    // rules", so it must not sit behind the 150s default: a hung endpoint would
    // otherwise add minutes to every scan before falling back.
    let response = client
        .get(&request_url)
        .query(&query)
        .timeout(SETTINGS_REQUEST_TIMEOUT)
        .send()?;
    check_for_warnings(response.headers(), response.status());
    let status = response.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("/scan/configs request failed: HTTP {}", status).into());
    }
    let text = response.text()?;
    match serde_json::from_str::<ScanSettingsResponse>(&text) {
        Ok(parsed) => Ok(Some(parsed)),
        Err(e) => {
            debug(&format!("/scan/configs response body: {}", text));
            Err(format!("Failed to parse the /scan/configs response: {}", e).into())
        }
    }
}

#[derive(Deserialize, Debug)]
pub struct ProjectSummary {
    pub name: String,
    #[serde(default)]
    pub repo_url: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct ProjectsResponse {
    /// Deliberately no `#[serde(default)]`: a 200 missing this key must fail
    /// the parse, not read as "no matches" and take the legacy-name fallback.
    pub projects: Vec<ProjectSummary>,
    #[serde(default)]
    pub total_pages: Option<u32>,
    #[serde(default)]
    pub total_projects: Option<u32>,
}

/// One page of the projects the caller can see, by name. A non-empty `name`
/// keeps only the projects whose name contains it.
pub fn list_projects(
    url: &str,
    name: &str,
    page: u16,
    page_size: u16,
) -> Result<ProjectsResponse, Box<dyn std::error::Error>> {
    let request_url = format!("{}{}/projects", url, API_BASE);
    let mut query = vec![
        ("sort_by", "name".to_string()),
        ("page", page.to_string()),
        ("page_size", page_size.to_string()),
    ];
    if !name.is_empty() {
        query.push(("name", name.to_string()));
    }
    let response = http_client().get(&request_url).query(&query).send()?;
    check_for_warnings(response.headers(), response.status());
    let status = response.status();
    if !status.is_success() {
        return Err(format!("/projects request failed: HTTP {}", status).into());
    }
    Ok(serde_json::from_str(&response.text()?)?)
}

const PROJECTS_PAGE_SIZE: u16 = 50;

/// Ceiling on pages walked looking for an exact repo match, so a bogus
/// server-reported `total_pages` cannot drive an unbounded request loop.
const PROJECTS_MAX_PAGES: u32 = 20;

/// True when a stored `repo_url` points at exactly `expected_path` (a whole
/// post-host path, already lowercased). Comparing whole paths keeps the
/// backend's `repo_url__icontains` results honest: neither the sibling
/// `acme/api-v2` nor the nested `…/mirrors/acme/api` passes for `acme/api`.
/// Falls back to a normalized compare for a stored bare `acme/api`.
fn repo_url_matches_path(repo_url: &str, expected_path: &str) -> bool {
    if let Some(path) = utils::generic::extract_repo_path(repo_url) {
        return path == expected_path;
    }
    let r = repo_url.trim().trim_end_matches('/');
    let r = r.strip_suffix(".git").unwrap_or(r).to_lowercase();
    r == expected_path
}

/// True when a candidate is stored on exactly `expected_host`.
fn repo_url_on_host(repo_url: &str, expected_host: &str) -> bool {
    utils::generic::extract_repo_host(repo_url).as_deref() == Some(expected_host)
}

/// One page of GET /api/v1/projects?repo_url=…
///
/// `Ok(None)` only for a 404 (a backend without the endpoint). A 5xx or a body
/// that does not parse is an `Err`: both are hard failures, and treating them
/// as a clean miss would silently fall back to the CWD-name path.
fn fetch_projects_page(
    url: &str,
    repo_path: &str,
    page: u32,
) -> Result<Option<ProjectsResponse>, Box<dyn std::error::Error>> {
    let request_url = format!("{}{}/projects", url, API_BASE);
    let client = http_client();
    debug(&format!(
        "Resolving project via {} (repo_url={}, page={})",
        request_url, repo_path, page
    ));
    let (page, page_size) = (page.to_string(), PROJECTS_PAGE_SIZE.to_string());
    let response = client
        .get(&request_url)
        .query(&[
            ("repo_url", repo_path),
            ("page", &page),
            ("page_size", &page_size),
        ])
        .send()?;
    check_for_warnings(response.headers(), response.status());
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("/projects request failed: HTTP {}", status).into());
    }
    let text = response.text()?;
    match serde_json::from_str(&text) {
        Ok(parsed) => Ok(Some(parsed)),
        Err(e) => {
            debug(&format!("/projects response body: {}", text));
            Err(format!("Failed to parse the /projects response: {}", e).into())
        }
    }
}

/// One page of GET /api/v1/projects as the server sent it, for `corgea list
/// --projects`. `repo` narrows it to projects whose repository URL contains
/// that text. `Ok(None)` only for a 404, a server without the endpoint.
pub fn get_projects_page_json(
    url: &str,
    repo: Option<&str>,
    page: u16,
    page_size: Option<u16>,
) -> Result<Option<Value>, Box<dyn std::error::Error>> {
    let request_url = format!("{}{}/projects", url, API_BASE);
    let mut query_params = vec![
        ("page", page.to_string()),
        ("page_size", page_size.unwrap_or(30).to_string()),
    ];
    if let Some(repo) = repo {
        query_params.push(("repo_url", repo.to_string()));
    }
    debug(&format!("Sending request to URL: {}", request_url));
    debug(&format!("Query params: {:?}", query_params));
    let response = http_client()
        .get(&request_url)
        .query(&query_params)
        .send()
        .map_err(|e| format!("Failed to send request: {}", e))?;
    check_for_warnings(response.headers(), response.status());
    let status = response.status();
    if status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("Request failed with status: {}", status).into());
    }
    let text = response.text()?;
    match serde_json::from_str(&text) {
        Ok(parsed) => Ok(Some(parsed)),
        Err(e) => {
            debug(&format!(
                "Failed to parse response: {}. Response body: {}",
                e, text
            ));
            Err(format!("Failed to parse response: {}", e).into())
        }
    }
}

/// Resolve the canonical project for a repo path via GET /api/v1/projects?repo_url=…
///
/// The backend filters `repo_url__icontains` over a paginated list, so the
/// exact repo can sit behind a page of siblings (`acme/api-v2`, …) — pages are
/// walked until it turns up or they run out.
///
/// Old-backend safety guard: a pre-COR-1426 backend ignores the unknown
/// `repo_url` param and returns ALL company projects, so every candidate is
/// re-checked against the path here — on such a backend none match, and the
/// caller falls back to the CWD-name path.
///
/// The host is a tie-breaker, not a gate: it settles which of several
/// same-path candidates is ours (`github.com/acme/api` is not
/// `gitlab.com/acme/api`), but a lone path match is accepted whatever its
/// host — an SSH-config alias origin (`corp-github:acme/api`) never matches
/// the stored `github.com` and must still resolve. Several path matches with
/// none on our host — or several on it — is genuinely ambiguous and errors
/// rather than guessing.
///
/// `Err` for hard failures (network/auth/5xx/unparseable body/ambiguity); a
/// clean "no match" (or a 404 from a backend without the endpoint) is a soft
/// `Ok(None)`.
pub fn resolve_project_by_repo(
    url: &str,
    repo_path: &str,
    expected_host: Option<&str>,
) -> Result<Option<ProjectSummary>, Box<dyn std::error::Error>> {
    let expected = repo_path.to_lowercase();
    let mut host_matches: Vec<ProjectSummary> = Vec::new();
    let mut candidates: Vec<ProjectSummary> = Vec::new();
    let mut page = 1;
    loop {
        let Some(parsed) = fetch_projects_page(url, repo_path, page)? else {
            // Only page 1 can be a backend without the endpoint; a 404 once the
            // walk is under way (a concurrent delete shrinking the filtered set)
            // would discard the matches already found and read as a clean miss.
            if page == 1 {
                return Ok(None);
            }
            return Err(format!(
                "/projects page {} returned 404 after pagination started",
                page
            )
            .into());
        };
        let total_pages = parsed.total_pages.unwrap_or(1);
        if parsed.projects.is_empty() {
            break;
        }
        for project in parsed.projects {
            let Some(repo_url) = project.repo_url.as_deref() else {
                continue;
            };
            if !repo_url_matches_path(repo_url, &expected) {
                continue;
            }
            // A host match is preferred but not returned early: two projects
            // claiming the same host+path must reach the ambiguity check
            // below, not resolve to whichever the backend listed first.
            if expected_host.is_some_and(|h| repo_url_on_host(repo_url, h)) {
                host_matches.push(project);
            } else {
                candidates.push(project);
            }
        }
        if page >= total_pages {
            break;
        }
        // Every reported page was NOT searched, so this is not a clean miss:
        // saying so would send the caller to the legacy-name fallback, which
        // can list a different same-basename project and exit 0.
        if page >= PROJECTS_MAX_PAGES {
            return Err(format!(
                "/projects reported {} pages; refusing to guess after searching {}",
                total_pages, PROJECTS_MAX_PAGES
            )
            .into());
        }
        page += 1;
    }

    let mut matches = if host_matches.is_empty() {
        candidates
    } else {
        host_matches
    };
    if matches.len() > 1 {
        let urls: Vec<&str> = matches
            .iter()
            .filter_map(|p| p.repo_url.as_deref())
            .collect();
        return Err(format!(
            "{} Corgea projects claim repo '{}' ({}); pass --project-name <NAME> to choose one",
            matches.len(),
            repo_path,
            urls.join(", ")
        )
        .into());
    }
    Ok(matches.pop())
}

/// What `list`/`wait` need to drive the existing name-based queries.
#[derive(Debug)]
pub struct ResolvedProject {
    /// Sent as `?project=` to the listing endpoints.
    pub query_name: String,
    /// True only when /projects confirmed a backend project.
    pub confirmed: bool,
    /// Pre-formatted subject of the miss message ("repo 'org/repo'", …).
    pub tried_label: String,
}

/// How the caller asked for a project: `--project-name` and `--repo` are
/// mutually exclusive at the CLI, but both travel together to the resolver.
/// One struct so the two same-typed options cannot be transposed at a call
/// site.
#[derive(Default, Clone)]
pub struct ProjectSelector {
    pub name: Option<String>,
    pub repo: Option<String>,
}

impl ProjectSelector {
    /// True when the caller named a project or repo explicitly, rather than
    /// leaving it to auto-detection.
    pub fn is_set(&self) -> bool {
        self.name.is_some() || self.repo.is_some()
    }
}

/// Resolve which project `list`/`wait` should query: `--project-name` verbatim,
/// else the repo path from `--repo` or the discovered remote. Unconfirmed, an
/// explicit `--repo` queries that path as a name and everything else falls back
/// to what the pre-COR-1577 CLI queried. `Err` only for a hard resolver failure
/// (network/auth/5xx from /projects).
pub fn resolve_project(
    url: &str,
    selector: &ProjectSelector,
) -> Result<ResolvedProject, Box<dyn std::error::Error>> {
    let repo_override = selector.repo.as_deref();
    if let Some(name) = selector.name.as_deref() {
        // Normalize before it reaches `?project=`, which the backend matches
        // exactly: `--project-name foo/` must not miss the project `foo`.
        let name = name.trim().trim_matches('/');
        if name.is_empty() {
            return Err("--project-name must name a project".into());
        }
        return Ok(ResolvedProject {
            query_name: name.to_string(),
            confirmed: false,
            tried_label: format!("project '{}'", name),
        });
    }

    // --repo may be a bare path (`org/repo`, or a GitLab `group/subgroup/repo`)
    // rather than a URL; the whole value is then the path.
    let (repo_path, repo_host) = match repo_override {
        Some(r) => {
            let repo = utils::generic::parse_repo_arg(r)?;
            (Some(repo.path), repo.host)
        }
        None => match utils::generic::discover_repo_url() {
            Some(u) => (
                utils::generic::extract_repo_path(&u),
                utils::generic::extract_repo_host(&u),
            ),
            None => (None, None),
        },
    };

    if let Some(repo_path) = repo_path {
        if let Some(project) = resolve_project_by_repo(url, &repo_path, repo_host.as_deref())? {
            return Ok(ResolvedProject {
                query_name: project.name,
                confirmed: true,
                tried_label: format!("repo '{}'", repo_path),
            });
        }
        // Unconfirmed: an explicit --repo queries that path as a name, and an
        // auto-detected remote queries exactly what the pre-COR-1577 CLI did,
        // so an old or not-yet-onboarded backend still resolves.
        let query_name = match repo_override {
            Some(_) => repo_path.clone(),
            None => utils::generic::determine_project_name(None),
        };
        return Ok(ResolvedProject {
            query_name,
            confirmed: false,
            tried_label: format!("repo '{}'", repo_path),
        });
    }

    let cwd =
        utils::generic::get_current_working_directory().unwrap_or_else(|| "unknown".to_string());
    Ok(ResolvedProject {
        tried_label: format!("directory '{}'", cwd),
        query_name: utils::generic::determine_project_name(None),
        confirmed: false,
    })
}

/// `resolve_project`, or a hard exit with the shared failure copy. Every
/// caller treats a resolver error as fatal.
pub fn resolve_project_or_exit(url: &str, selector: &ProjectSelector) -> ResolvedProject {
    match resolve_project(url, selector) {
        Ok(resolved) => resolved,
        Err(e) => {
            log::error!(
                "Unable to resolve the Corgea project. Please check your connection and ensure that:\n\
                - The server URL is reachable.\n\
                - Your authentication token is valid.\n\n\
                Check out our docs at https://docs.corgea.app/install_cli#login-with-the-cli\n\n\
                Error details: {}",
                e
            );
            std::process::exit(1);
        }
    }
}

pub fn exchange_code_for_token(
    base_url: &str,
    code: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let exchange_url = format!("{}{}/authorize", base_url, API_BASE);

    let response = SHARED_CLIENT
        .get(&exchange_url)
        .header("CORGEA-SOURCE", source())
        .query(&[("code", code)])
        .send()?;

    if response.status().is_success() {
        let response_json: HashMap<String, serde_json::Value> = response.json()?;

        if let Some(user_token) = response_json.get("user_token") {
            if let Some(user_token_str) = user_token.as_str() {
                return Ok(user_token_str.to_string());
            }
        }

        Err("User token not found in response".into())
    } else {
        let error_text = response
            .text()
            .unwrap_or_else(|_| "Unknown error".to_string());
        Err(format!("Failed to exchange code for user token: {}", error_text).into())
    }
}

pub fn verify_token(corgea_url: &str) -> Result<bool, Box<dyn Error>> {
    let url = format!("{}{}/verify", corgea_url, API_BASE);
    let client = http_client();
    debug(&format!("Sending request to URL: {}", url));

    let response = client.get(&url).send()?;

    check_for_warnings(response.headers(), response.status());

    if response.status().is_success() {
        let body_text = response.text()?;
        let body: HashMap<String, String> = match serde_json::from_str(&body_text) {
            Ok(json) => json,
            Err(e) => {
                debug(&format!(
                    "Failed to parse response as JSON: {}. Response body: {}",
                    e, body_text
                ));
                return Err("Failed to parse response".to_string().into());
            }
        };

        Ok(body.get("status").map(|s| s == "ok").unwrap_or(false))
    } else {
        Err(StatusError(response.status()).into())
    }
}

/// The server answered, with a status that is not a success. A caller that
/// treats some statuses differently reads the status here, not the message.
#[derive(Debug)]
pub struct StatusError(pub StatusCode);

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Request failed with status: {}", self.0)
    }
}

impl Error for StatusError {}

/// The version the webapp at `corgea_url` reports for itself.
///
/// `Ok(None)` means the deployment did not tell us: either it predates
/// `/api/version` (404) or it could not determine its own version (null).
///
/// A 404 is not evidence of an outdated webapp and callers must not treat it as
/// one. The endpoint ships in a release *above* `MIN_WEBAPP_VERSION`, so every
/// deployment sitting exactly at the floor answers 404 while being perfectly
/// compatible. A 404 only narrows the version to "older than the release that
/// added this route", which spans both sides of the floor.
///
/// Deliberately skips `check_for_warnings`: this runs as a pre-flight before
/// the command the user asked for, and it must not be what terminates the
/// process. The command's own requests still surface deprecation signals.
pub fn get_webapp_version(corgea_url: &str) -> Result<Option<String>, Box<dyn Error>> {
    let url = format!("{}{}", corgea_url, WEBAPP_VERSION_PATH);
    let client = http_client();
    debug(&format!("Sending request to URL: {}", url));

    let response = client.get(&url).timeout(WEBAPP_VERSION_TIMEOUT).send()?;
    let status = response.status();

    if status == StatusCode::NOT_FOUND {
        debug("Webapp does not serve /api/version");
        return Ok(None);
    }

    if !status.is_success() {
        return Err(format!("Request failed with status: {}", status).into());
    }

    let body_text = response.text()?;
    let body: WebappVersionResponse = match serde_json::from_str(&body_text) {
        Ok(json) => json,
        Err(e) => {
            debug(&format!(
                "Failed to parse response as JSON: {}. Response body: {}",
                e, body_text
            ));
            return Err("Failed to parse response".to_string().into());
        }
    };

    Ok(body
        .version
        .map(|version| version.trim().to_string())
        .filter(|version| !version.is_empty()))
}

/// Evaluate a scan against blocking rules.
///
/// `block_on` is a comma-separated list of CI rule slugs. When omitted the
/// backend falls back to evaluating every active rule, which is the legacy
/// `--fail` behavior.
///
/// `enforce` marks a scan gate, so the backend records which rules the scan
/// was checked against. `corgea list` reads the same endpoint without it.
pub fn check_blocking_rules(
    url: &str,
    sast_scan_id: &str,
    page: Option<u32>,
    block_on: Option<&str>,
    enforce: bool,
) -> Result<BlockingRuleResponse, Box<dyn Error>> {
    let url = format!(
        "{}{}/scan/{}/check_blocking_rules",
        url, API_BASE, sast_scan_id
    );
    let page = page.unwrap_or(1);
    let mut query_params = vec![("page", page.to_string())];
    if let Some(block_on) = block_on {
        query_params.push(("block_on", block_on.to_string()));
    }
    if enforce {
        query_params.push(("enforce", "1".to_string()));
    }

    let client = http_client();
    debug(&format!("Sending request to URL: {}", url));
    debug(&format!("Query params: {:?}", query_params));

    let response = match client.get(&url).query(&query_params).send() {
        Ok(res) => {
            check_for_warnings(res.headers(), res.status());
            debug(&format!("Response status: {}", res.status()));
            debug(&format!("Response headers: {:?}", res.headers()));
            res
        }
        Err(e) => return Err(format!("API request failed: {}", e).into()),
    };

    if response.status().is_success() {
        let response_text = response.text()?;
        let api_response: BlockingRuleResponse =
            serde_json::from_str(&response_text).map_err(|e| {
                debug(&format!(
                    "Failed to parse response: {}. Response body: {}",
                    e, response_text
                ));
                format!("Failed to parse response: {}", e)
            })?;
        Ok(api_response)
    } else {
        let status = response.status();
        let response_text = response.text()?;
        debug(&format!("Response body: {}", response_text));
        if status == reqwest::StatusCode::BAD_REQUEST {
            if let Ok(block_on_error) = serde_json::from_str::<BlockOnError>(&response_text) {
                return Err(block_on_error.describe().into());
            }
        }
        Err(format!("API request failed with status: {}", status).into())
    }
}

pub fn get_sca_issues(
    url: &str,
    page: Option<u16>,
    page_size: Option<u16>,
    scan_id: Option<String>,
    project: Option<&str>,
    include_reachability: bool,
) -> Result<SCAIssuesResponse, Box<dyn std::error::Error>> {
    let client = http_client();
    let mut query_params = vec![];
    if let Some(page) = page {
        query_params.push(("page", page.to_string()));
    }
    if let Some(page_size) = page_size {
        query_params.push(("page_size", page_size.to_string()));
    }
    // Scopes the scan-less route to one project (doghouse `list_sca_issues`
    // reads `project`); the scan route already keys off the scan.
    if let Some(project) = project {
        query_params.push(("project", project.to_string()));
    }
    if include_reachability {
        query_params.push(("include_reachability", "true".to_string()));
    }

    let endpoint = if let Some(scan_id) = scan_id {
        format!("{}{}/scan/{}/issues/sca", url, API_BASE, scan_id)
    } else {
        format!("{}{}/issues/sca", url, API_BASE)
    };

    debug(&format!("Sending request to URL: {}", endpoint));
    debug(&format!("Query params: {:?}", query_params));

    let response = client.get(&endpoint).query(&query_params).send();

    let response = match response {
        Ok(response) => {
            check_for_warnings(response.headers(), response.status());
            debug(&format!("Response status: {}", response.status()));
            debug(&format!("Response headers: {:?}", response.headers()));
            response
        }
        Err(err) => {
            return Err(format!(
                "Network error: Unable to reach the server. Please try again later. Error: {}",
                err
            )
            .into())
        }
    };

    let status = response.status();
    if !status.is_success() {
        if status == StatusCode::NOT_FOUND {
            return Err(
                "SCA issues not found. Please check the scan ID or ensure the scan has SCA issues."
                    .into(),
            );
        }
        return Err(format!("Request failed with status: {}", status).into());
    }

    let response_text = response.text()?;
    let response_data: SCAIssuesResponse = match serde_json::from_str(&response_text) {
        Ok(json) => json,
        Err(e) => {
            debug(&format!(
                "Failed to parse response: {}. Response body: {}",
                e, response_text
            ));
            return Err("Error parsing server response. Please try again later.".into());
        }
    };

    Ok(response_data)
}

pub fn get_all_sca_issues(
    url: &str,
    _project: &str,
    scan_id: Option<String>,
) -> Result<Vec<SCAIssue>, Box<dyn std::error::Error>> {
    let mut all_issues = Vec::new();
    let mut current_page: u32 = 1;

    loop {
        // No project scope: every caller passes a scan id, which selects the
        // scan on its own.
        let response = match get_sca_issues(
            url,
            Some(current_page as u16),
            Some(30),
            scan_id.clone(),
            None,
            false,
        ) {
            Ok(response) => response,
            Err(e) => return Err(format!("Failed to get SCA issues: {}", e).into()),
        };

        if response.issues.is_empty() {
            break;
        }

        all_issues.extend(response.issues);

        if current_page >= response.total_pages {
            break;
        }
        current_page += 1;
    }

    Ok(all_issues)
}

/// The listings of findings that are not code issues, by the path the server
/// serves each from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingKind {
    Dependencies,
    Container,
    Iac,
}

impl FindingKind {
    fn path(self) -> &'static str {
        match self {
            FindingKind::Dependencies => "sca",
            FindingKind::Container => "container",
            FindingKind::Iac => "iac",
        }
    }
}

/// What a dependency, container or IaC listing is narrowed to, on the server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindingFilters {
    pub search: String,
    /// Any of `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`. Empty means every severity.
    pub severities: Vec<String>,
    /// One of the finding statuses (`open`, `fixed`, ...). The IaC listing
    /// has no status to narrow by.
    pub status: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct FindingsResponse<T> {
    pub status: String,
    #[serde(default = "Vec::new")]
    pub issues: Vec<T>,
    #[serde(default)]
    pub total_pages: u32,
    #[serde(default)]
    pub total_issues: u32,
}

#[derive(Deserialize, Debug)]
pub struct IacIssue {
    pub id: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub message: Option<String>,
    pub resolution: Option<String>,
    pub severity: Option<String>,
    pub rule_id: Option<String>,
    pub provider: Option<String>,
    pub service: Option<String>,
    pub iac_type: Option<String>,
    pub primary_url: Option<String>,
    pub location: IacLocation,
}

#[derive(Deserialize, Debug)]
pub struct IacLocation {
    pub path: Option<String>,
    pub start_line: Option<u32>,
}

fn findings_request(
    url: &str,
    kind: FindingKind,
    project: &str,
    scan_id: Option<&str>,
    filters: &FindingFilters,
    page: u16,
    page_size: u16,
) -> (String, Vec<(&'static str, String)>) {
    // Project names can contain `&`/`?`/`#`, so use `query`, not `format!`.
    let (endpoint, mut query_params) = match scan_id {
        Some(scan_id) => (
            format!("{url}{API_BASE}/scan/{scan_id}/issues/{}", kind.path()),
            vec![],
        ),
        None => (
            format!("{url}{API_BASE}/issues/{}", kind.path()),
            vec![("project", project.to_string())],
        ),
    };
    query_params.push(("page", page.to_string()));
    query_params.push(("page_size", page_size.to_string()));
    if !filters.search.trim().is_empty() {
        query_params.push(("search", filters.search.trim().to_string()));
    }
    if !filters.severities.is_empty() {
        query_params.push(("severity", filters.severities.join(",")));
    }
    if let Some(status) = &filters.status {
        query_params.push(("status", status.clone()));
    }
    (endpoint, query_params)
}

/// One page of a scan's findings of `kind`: `scan_id`'s, or those of
/// `project`'s latest scan. Dependency and container findings are
/// `SCAIssue`s, IaC findings `IacIssue`s.
pub fn get_findings<T: serde::de::DeserializeOwned>(
    url: &str,
    kind: FindingKind,
    project: &str,
    scan_id: Option<&str>,
    filters: &FindingFilters,
    page: u16,
    page_size: u16,
) -> Result<FindingsResponse<T>, Box<dyn std::error::Error>> {
    let (endpoint, query_params) =
        findings_request(url, kind, project, scan_id, filters, page, page_size);
    debug(&format!("Sending request to URL: {}", endpoint));
    debug(&format!("Query params: {:?}", query_params));
    let response = http_client()
        .get(&endpoint)
        .query(&query_params)
        .send()
        .map_err(|e| format!("Failed to send request: {}", e))?;
    check_for_warnings(response.headers(), response.status());
    let status = response.status();
    if !status.is_success() {
        let body = response.text().unwrap_or_default();
        debug(&format!(
            "Findings request failed: HTTP {}. Response body: {}",
            status, body
        ));
        return Err(format!("Request failed with status: {}", status).into());
    }
    let response_text = response.text()?;
    let findings: FindingsResponse<T> = serde_json::from_str(&response_text).map_err(|e| {
        debug(&format!(
            "Failed to parse response: {}. Response body: {}",
            e, response_text
        ));
        format!("Failed to parse response: {}", e)
    })?;
    if findings.status == "no_project_found" {
        return Err("Project not found 404".into());
    }
    Ok(findings)
}

#[derive(Deserialize, Serialize, Debug)]
pub struct WebappVersionResponse {
    /// Null on deployments that cannot determine their own version.
    #[serde(default)]
    pub version: Option<String>,
}

/// One scanner problem reported against a scan, already sanitized server-side.
///
/// Every field is optional so a server that omits any of them still parses.
#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct ScanErrorSummary {
    pub scan_type: Option<String>,
    pub level: Option<String>,
    pub location: Option<String>,
    pub message: Option<String>,
}

impl ScanErrorSummary {
    /// Whether this entry means the scan is missing results.
    ///
    /// `info` entries are notes. Everything else counts, including absent or
    /// unrecognized levels, which the server treats as `error`.
    pub fn is_problem(&self) -> bool {
        !self
            .level
            .as_deref()
            .is_some_and(|level| level.trim().eq_ignore_ascii_case("info"))
    }
}

/// Reads a missing field, an explicit `null`, and a list all as a list.
///
/// `#[serde(default)]` alone only covers the missing case, and the API sends
/// `"scan_errors": null` for scans with nothing to report.
fn scan_errors_or_empty<'de, D>(deserializer: D) -> Result<Vec<ScanErrorSummary>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<ScanErrorSummary>>::deserialize(deserializer)?.unwrap_or_default())
}

/// A project id as the server sends it: a number from doghouse, a string
/// from older or proxied answers. Both become the string that goes into the
/// results link. Anything else, including an empty string, counts as absent.
fn id_as_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        match Option::<serde_json::Value>::deserialize(deserializer)? {
            Some(serde_json::Value::Number(n)) => Some(n.to_string()),
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => {
                Some(s.trim().to_string())
            }
            _ => None,
        },
    )
}

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct ScanResponse {
    pub id: String,
    pub project: String,
    /// The project's numeric id, when the server sends one. Older servers
    /// carry only the name, and the results link then falls back to it.
    #[serde(
        default,
        deserialize_with = "id_as_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_id: Option<String>,
    pub repo: Option<String>,
    pub branch: Option<String>,
    pub status: String,
    pub engine: String,
    pub created_at: String,
    #[serde(default)]
    pub git_sha: Option<String>,
    /// Whether the scanned tree carried uncommitted changes. `None` when the
    /// scan predates the flag or came from a client that never sent it, which
    /// is not the same as a known-clean tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_dirty: Option<bool>,
    /// Set when the scan belongs to a pull request rather than to a branch
    /// build. Carried by the scan list only; `GET /scan/{id}` omits it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request_id: Option<String>,
    /// Digest of the file manifest stored with this scan, `None` when it has
    /// none — an older client, a partial upload, or a deployment predating the
    /// field. Its presence is what says the manifest is there to download.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_manifest_root: Option<String>,
    /// Serialization of that manifest. A version this client does not read is
    /// left alone rather than guessed at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_manifest_version: Option<String>,
    /// The project's ignore rules as they applied to this scan. It holds no
    /// findings for the files they matched. `None` from a backend predating
    /// the field, or for a scan predating the rules being recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_paths: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    /// Why a scan ended without finishing. Only set for failed scans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_reason: Option<String>,
    /// Per-scanner problems, present on completed scans too, where they mean a
    /// scanner's results are missing. Skipped when empty, since the scan list
    /// never carries them.
    #[serde(
        default,
        deserialize_with = "scan_errors_or_empty",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub scan_errors: Vec<ScanErrorSummary>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ProjectIssuesResponse {
    pub status: String,
    pub issues: Option<Vec<Issue>>,
    pub page: Option<u32>,
    pub total_pages: Option<u32>,
    pub total_issues: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ScansResponse {
    pub status: String,
    pub page: Option<u32>,
    pub total_pages: Option<u32>,
    pub scans: Option<Vec<ScanResponse>>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct FullIssueResponse {
    pub status: String,
    pub issue: Issue,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Issue {
    pub id: String,
    pub scan_id: Option<String>,
    pub status: String,
    pub urgency: String,
    pub created_at: String,
    pub classification: Classification,
    pub location: Location,
    pub details: Option<Details>,
    pub auto_triage: AutoTriage,
    pub auto_fix_suggestion: Option<AutoFixSuggestion>,
    /// Scanner identifiers recorded by the fix analysis. List and scan-report
    /// JSON re-emit this struct, so the maps stay off `Serialize`. `inspect
    /// --json` copies them back onto the printed object.
    #[serde(default, skip_serializing)]
    pub scanner_metadata: Option<serde_json::Map<String, Value>>,
    /// Identifiers the originating scanner reported for the finding (e.g.
    /// Fortify `instance_id`, `class_id`, `kingdom`). Sent only when the issue
    /// is fetched with `include_metadata=true`.
    #[serde(default, skip_serializing)]
    pub metadata: Option<serde_json::Map<String, Value>>,
    /// Sent only when the request carried `include_reachability=true`. A
    /// listing gives `is_reachable` and `endpoint_count`; a single issue gives
    /// `is_reachable` and the `endpoints` with their call pathways. Kept as
    /// the server sent it so JSON output passes it through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability: Option<Value>,
}

impl Issue {
    /// Both metadata sources merged for display; the issue's own scanner
    /// identifiers win over the fix analysis copy on key collisions.
    pub fn combined_scanner_metadata(&self) -> Vec<(String, String)> {
        let mut merged = std::collections::BTreeMap::new();
        for source in [&self.scanner_metadata, &self.metadata]
            .into_iter()
            .flatten()
        {
            for (key, value) in source {
                let rendered = match value {
                    Value::Null => continue,
                    Value::String(text) if text.trim().is_empty() => continue,
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                merged.insert(key.clone(), rendered);
            }
        }
        merged.into_iter().collect()
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct IssueWithBlockingRules {
    pub id: String,
    pub scan_id: Option<String>,
    pub status: String,
    pub urgency: String,
    pub created_at: String,
    pub classification: Classification,
    pub location: Location,
    pub details: Option<Details>,
    pub auto_triage: AutoTriage,
    pub auto_fix_suggestion: Option<AutoFixSuggestion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability: Option<Value>,
    pub blocked: bool,
    pub blocking_rules: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Classification {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Location {
    pub file: CorgeaFile,
    pub line_number: u32,
    pub project: Project,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CorgeaFile {
    pub name: String,
    /// Nullable on the server (`heeler.Issue.language`).
    pub language: Option<String>,
    pub path: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Project {
    pub name: String,
    pub branch: Option<String>,
    pub git_sha: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Details {
    pub explanation: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AutoFixSuggestion {
    pub id: Option<String>,
    pub status: String,
    pub patch: Option<Patch>,
    pub full_code: Option<FullCode>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Patch {
    pub diff: String,
    pub explanation: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FullCode {
    pub before: String,
    pub after: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AutoTriage {
    pub false_positive_detection: FalsePositiveDetection,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FalsePositiveDetection {
    pub status: String,
    pub reasoning: Option<String>,
}

/// Doghouse `check_blocking_rules` readiness. Missing on older backends.
pub const BLOCKING_RULES_STATUS_COMPLETE: &str = "complete";
pub const BLOCKING_RULES_STATUS_PENDING: &str = "pending";

fn default_blocking_rules_status() -> String {
    BLOCKING_RULES_STATUS_COMPLETE.to_string()
}

#[derive(Deserialize, Debug, Clone)]
pub struct BlockingRuleResponse {
    pub block: bool,
    pub blocking_issues: Vec<BlockingIssue>,
    pub total_pages: u32,
    // Totals the server computes over the whole result set before paginating.
    // Optional so the CLI keeps working against backends predating the field.
    #[serde(default)]
    pub stats: Option<BlockingRuleStats>,
    /// License-deps readiness. Omitted on older backends: treated as complete.
    #[serde(default = "default_blocking_rules_status")]
    pub status: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct BlockingRuleStats {
    #[serde(default)]
    pub blocked_issues: u32,
}

impl BlockingRuleResponse {
    pub fn is_complete(&self) -> bool {
        self.status == BLOCKING_RULES_STATUS_COMPLETE
    }

    /// How many issues violated the evaluated rules, across every page.
    ///
    /// The server counts this before paginating, so one request is enough.
    /// `blocking_issues` only holds the requested page, so it is the fallback
    /// for backends that do not send `stats` and can under-report.
    pub fn blocked_count(&self) -> usize {
        self.stats
            .as_ref()
            .map(|stats| stats.blocked_issues as usize)
            .unwrap_or_else(|| self.blocking_issues.len())
    }
}

/// Retryable during blocking-rules wait: transport errors and HTTP 429/5xx.
/// Permanent 4xx (auth, not found, bad request) stay fail-fast.
pub fn is_retryable_blocking_rules_error_message(message: &str) -> bool {
    if let Some(rest) = message.strip_prefix("API request failed with status: ") {
        return rest
            .split_whitespace()
            .next()
            .and_then(|code| code.parse::<u16>().ok())
            .is_some_and(|code| code == 429 || (500..600).contains(&code));
    }
    message.starts_with("API request failed:")
}

#[derive(Deserialize, Debug, Clone)]
pub struct BlockingIssue {
    pub id: String,
    pub triggered_by_rules: Vec<String>,
    // Optional so the CLI keeps working against backends predating rule slugs.
    #[serde(default)]
    pub triggered_by_slugs: Option<Vec<String>>,
}

/// Structured 400 body returned when `--block-on` names unusable rules.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct BlockOnError {
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub unknown_slugs: Vec<String>,
    #[serde(default)]
    pub inactive_slugs: Vec<String>,
    #[serde(default)]
    pub non_ci_slugs: Vec<String>,
}

impl BlockOnError {
    fn is_empty(&self) -> bool {
        self.unknown_slugs.is_empty()
            && self.inactive_slugs.is_empty()
            && self.non_ci_slugs.is_empty()
    }

    /// One line per failure category, naming the offending slugs.
    pub fn describe(&self) -> String {
        if self.is_empty() {
            return self
                .message
                .clone()
                .unwrap_or_else(|| "Invalid --block-on value.".to_string());
        }
        let mut lines = Vec::new();
        if !self.unknown_slugs.is_empty() {
            lines.push(format!(
                "Unknown blocking rule(s): {}",
                self.unknown_slugs.join(", ")
            ));
        }
        if !self.non_ci_slugs.is_empty() {
            lines.push(format!(
                "Rule(s) not scoped to CI: {}. Change 'Applies To' to CI in the web app, or remove them from --block-on.",
                self.non_ci_slugs.join(", ")
            ));
        }
        if !self.inactive_slugs.is_empty() {
            lines.push(format!(
                "Inactive rule(s): {}. Activate them in the web app, or remove them from --block-on.",
                self.inactive_slugs.join(", ")
            ));
        }
        lines.join("\n")
    }
}

#[derive(Deserialize, Serialize, Debug)]
pub struct SCAIssue {
    pub id: String,
    pub created_at: String,
    pub description: Option<String>,
    pub details: Option<String>,
    pub severity: Option<String>,
    pub classification: Option<String>,
    pub cve: Option<String>,
    /// Outer `None`: the server sends no `status`, as before doghouse#2913.
    /// Inner `None`: the server sends `null`, a finding with no triage record.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub status: Option<Option<String>>,
    pub package: SCAPackage,
    pub location: SCALocation,
    /// `status` and `description` of the dependency's reachability, sent only
    /// when the request carried `include_reachability=true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability: Option<Value>,
}

/// Wraps a field that is in the payload, `null` included, so an absent key
/// (left to `#[serde(default)]`) stays distinct from a `null` one.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize, Debug)]
pub struct SCAPackage {
    /// Null on the server when the scanner could not name the package.
    pub name: Option<String>,
    pub version: Option<String>,
    pub ecosystem: Option<String>,
    pub fix_version: Option<String>,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct SCALocation {
    pub path: String,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct SCAIssuesResponse {
    pub status: String,
    pub issues: Vec<SCAIssue>,
    pub page: u32,
    pub total_pages: u32,
    pub total_issues: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_filters_become_the_listing_query() {
        let filters = IssueFilters {
            search: "  sql ".to_string(),
            urgencies: vec!["CR".to_string(), "HI".to_string()],
            statuses: vec!["open".to_string(), "false_positive".to_string()],
            cwes: vec!["CWE-798".to_string(), "CWE-862".to_string()],
            cwes_excluded: vec!["CWE-89".to_string(), "CWE-79".to_string()],
            file: Some("app/db.py".to_string()),
        };
        assert_eq!(
            filters.query_params(),
            vec![
                ("search", "sql".to_string()),
                ("urgency", "CR,HI".to_string()),
                ("status", "open,false_positive".to_string()),
                ("cwe", "CWE-798,CWE-862".to_string()),
                ("cwe_exclude", "CWE-89,CWE-79".to_string()),
                ("file_path_exact", "app/db.py".to_string()),
            ]
        );
        assert!(!filters.is_empty());
        assert!(filters.wants_false_positives());
    }

    #[test]
    fn a_findings_listing_is_asked_of_the_scan_or_of_the_project() {
        let filters = FindingFilters {
            search: " yaml ".to_string(),
            severities: vec!["CRITICAL".to_string(), "HIGH".to_string()],
            status: Some("open".to_string()),
        };
        let (endpoint, query) = findings_request(
            "https://corgea.example",
            FindingKind::Container,
            "shop & co",
            None,
            &filters,
            2,
            30,
        );
        assert_eq!(endpoint, "https://corgea.example/api/v1/issues/container");
        assert_eq!(
            query,
            vec![
                ("project", "shop & co".to_string()),
                ("page", "2".to_string()),
                ("page_size", "30".to_string()),
                ("search", "yaml".to_string()),
                ("severity", "CRITICAL,HIGH".to_string()),
                ("status", "open".to_string()),
            ]
        );

        let (endpoint, query) = findings_request(
            "https://corgea.example",
            FindingKind::Iac,
            "shop",
            Some("scan-1"),
            &FindingFilters::default(),
            1,
            1,
        );
        assert_eq!(
            endpoint,
            "https://corgea.example/api/v1/scan/scan-1/issues/iac"
        );
        assert_eq!(
            query,
            vec![("page", "1".to_string()), ("page_size", "1".to_string())]
        );
    }

    #[test]
    fn issue_groups_are_asked_of_the_scan_or_of_the_project() {
        let filters = IssueFilters {
            statuses: vec!["false_positive".to_string()],
            ..IssueFilters::default()
        };
        let (endpoint, query) = issue_groups_request(
            "https://corgea.example",
            &IssueGroupsQuery {
                project: "shop",
                scan_id: None,
                quality: false,
                grouping: IssueGrouping::FilePath,
                filters: &filters,
                page: 2,
                page_size: 100,
            },
        );
        assert_eq!(endpoint, "https://corgea.example/api/v1/issues/groups");
        assert_eq!(
            query,
            vec![
                ("project", "shop".to_string()),
                ("group_by", "file_path".to_string()),
                ("breakdown", "true".to_string()),
                ("page", "2".to_string()),
                ("page_size", "100".to_string()),
                ("show_false_positives", "true".to_string()),
                ("status", "false_positive".to_string()),
            ]
        );
        let (endpoint, query) = issue_groups_request(
            "https://corgea.example",
            &IssueGroupsQuery {
                project: "shop",
                scan_id: Some("scan-1"),
                quality: true,
                grouping: IssueGrouping::Cwe,
                filters: &IssueFilters::default(),
                page: 1,
                page_size: 100,
            },
        );
        assert_eq!(
            endpoint,
            "https://corgea.example/api/v1/scan/scan-1/issues/quality/groups"
        );
        assert_eq!(query[0], ("group_by", "cwe".to_string()));
    }

    #[test]
    fn an_issue_group_reads_its_count_and_its_urgencies() {
        let answer: IssueGroupsResponse = serde_json::from_str(
            r#"{"status": "ok", "page": 1, "total_pages": 1, "total_groups": 2, "groups": [
                {"cwe": {"id": "CWE-89", "name": "SQL Injection", "description": "x"},
                 "issue_count": 3,
                 "breakdown": {"by_urgency": {"CR": 2, "HI": 1, "ME": 0, "LO": 0}, "by_status": {"open": 3}}},
                {"file": {"path": "app/db.py", "name": "db.py"}, "issue_count": 1}
            ]}"#,
        )
        .unwrap();
        assert_eq!(answer.total_groups, 2);
        assert_eq!(answer.groups[0].cwe.as_ref().unwrap().id, "CWE-89");
        assert_eq!(
            answer.groups[0].breakdown.as_ref().unwrap().by_urgency["CR"],
            2
        );
        assert_eq!(answer.groups[1].file.as_ref().unwrap().path, "app/db.py");
        assert!(answer.groups[1].breakdown.is_none());
    }

    #[test]
    fn a_findings_answer_without_a_project_has_no_rows_to_read() {
        let answer: FindingsResponse<IacIssue> =
            serde_json::from_str(r#"{"status": "no_project_found"}"#).unwrap();
        assert_eq!(answer.status, "no_project_found");
        assert!(answer.issues.is_empty());
    }

    #[test]
    fn no_issue_filters_add_nothing_to_the_query() {
        let filters = IssueFilters {
            search: "   ".to_string(),
            ..IssueFilters::default()
        };
        assert!(filters.query_params().is_empty());
        assert!(filters.is_empty());
    }

    fn baseline_param_sent(
        name: &str,
        scan_type: Option<&str>,
        policy: Option<&str>,
    ) -> Vec<String> {
        let scan_configs = uploaded_scan_configs(scan_type);
        let upload_project = UploadProject::Unknown;
        let query = BaselineQuery {
            project: upload_project.scope("proj").expect("scoped"),
            engine: "corgea-blast",
            scan_configs: scan_configs.as_deref(),
            policy,
        };
        baseline_scan_params(&query, false, 1, 30)
            .into_iter()
            .filter(|(param, _)| *param == name)
            .map(|(_, value)| value)
            .collect()
    }

    fn comparable_scan_configs_sent(scan_type: Option<&str>) -> Vec<String> {
        baseline_param_sent("comparable_scan_configs", scan_type, None)
    }

    #[test]
    fn a_baseline_lookup_names_the_policies_the_upload_will_carry() {
        assert_eq!(
            baseline_param_sent("comparable_target_policies", None, Some("3,7")),
            ["3,7"]
        );
        // Present and empty for a run of every policy, which cannot use a
        // scan that ran only some.
        assert_eq!(
            baseline_param_sent("comparable_target_policies", None, None),
            [""]
        );
    }

    #[test]
    fn a_baseline_lookup_names_the_scan_configs_the_upload_will_carry() {
        assert_eq!(
            comparable_scan_configs_sent(Some("policy,secrets")),
            ["policy,secrets"]
        );
    }

    #[test]
    fn a_baseline_lookup_for_a_default_run_sends_the_parameter_empty() {
        // Present even with nothing to say: the parameter is what asks the
        // server to drop scans this run could not use, and a default run
        // cannot use one that ran only some scan types.
        assert_eq!(comparable_scan_configs_sent(None), [""]);
    }

    #[test]
    fn blast_is_uploaded_as_base_and_the_other_scan_types_are_kept() {
        assert_eq!(
            uploaded_scan_configs(Some("blast")).as_deref(),
            Some("base")
        );
        assert_eq!(
            uploaded_scan_configs(Some("secrets,blast,pii")).as_deref(),
            Some("secrets,base,pii")
        );
        assert_eq!(
            comparable_scan_configs_sent(Some("blast,secrets")),
            ["base,secrets"]
        );
    }
    use reqwest::header::{HeaderMap, HeaderValue};

    fn sca_issue_status(status_field: &str) -> Option<Option<String>> {
        let raw = format!(
            r#"{{
                "id": "sca-1",
                "created_at": "2026-01-01T00:00:00Z",
                "description": null,
                "details": null,
                "severity": null,
                "classification": "malicious",
                "cve": null,
                {status_field}
                "package": {{"name": "evil-pkg", "version": "1.0.0", "ecosystem": "npm", "fix_version": null}},
                "location": {{"path": "package-lock.json"}}
            }}"#
        );
        serde_json::from_str::<SCAIssue>(&raw).unwrap().status
    }

    #[test]
    fn sca_issue_status_tells_an_absent_key_from_null() {
        assert_eq!(sca_issue_status(""), None);
        assert_eq!(sca_issue_status(r#""status": null,"#), Some(None));
        assert_eq!(
            sca_issue_status(r#""status": "open","#),
            Some(Some("open".into()))
        );
    }

    #[test]
    fn deserializes_sca_issue_with_unknown_package() {
        // Doghouse `DependencyIssueDetection.package`, `version` and
        // `ecosystem` are nullable and served as null.
        let raw = r#"{
            "id": "sca-2",
            "created_at": "2026-01-01T00:00:00Z",
            "package": {"name": null, "version": null, "ecosystem": null, "fix_version": null},
            "location": {"path": "requirements.txt"}
        }"#;

        let issue: SCAIssue = serde_json::from_str(raw).expect("unknown package must parse");
        assert_eq!(issue.package.name, None);
        assert_eq!(issue.location.path, "requirements.txt");
    }

    #[test]
    fn issue_json_omits_scanner_metadata_that_list_and_scan_reports_reemit() {
        // `corgea list --json` and `corgea scan --out-format json` serialize
        // `Issue` directly. The list API sends `scanner_metadata`; writing it
        // back would change those outputs, and the blocking-rules list path
        // would then drop it again.
        let raw = r#"{
            "id": "issue-1",
            "scan_id": "scan-1",
            "status": "open",
            "urgency": "HI",
            "created_at": "2026-01-01T00:00:00Z",
            "classification": {"id": "c", "name": "n", "description": null},
            "location": {
                "file": {"name": "a.py", "language": "python", "path": "a.py"},
                "line_number": 1,
                "project": {"name": "p", "branch": null, "git_sha": null}
            },
            "details": null,
            "auto_triage": {"false_positive_detection": {"status": "pending", "reasoning": null}},
            "auto_fix_suggestion": null,
            "scanner_metadata": {"kingdom": "Encapsulation", "scanner": "fortify"},
            "metadata": {"instance_id": "ABC", "kingdom": "Encapsulation"}
        }"#;

        let issue: Issue = serde_json::from_str(raw).unwrap();
        let merged = issue.combined_scanner_metadata();
        assert_eq!(
            merged
                .iter()
                .find(|(key, _)| key == "kingdom")
                .map(|(_, value)| value.as_str()),
            Some("Encapsulation")
        );
        assert!(merged.iter().any(|(key, _)| key == "scanner"));
        assert!(merged.iter().any(|(key, _)| key == "instance_id"));

        let rendered = serde_json::to_value(&issue).unwrap();
        assert!(rendered.get("scanner_metadata").is_none());
        assert!(rendered.get("metadata").is_none());
        assert_eq!(rendered["id"], "issue-1");
    }

    #[test]
    fn a_scan_from_a_deployment_without_manifests_parses_as_having_none() {
        // The fields are absent, not null, on a backend predating them. Without
        // a default that is a parse error, which would take out the whole
        // baseline lookup -- including the git diff, which needs nothing new.
        let legacy = r#"{
            "id": "scan-1",
            "project": "proj",
            "repo": null,
            "branch": "main",
            "status": "complete",
            "engine": "corgea-blast",
            "created_at": "2026-01-01T00:00:00Z",
            "git_sha": "abc123",
            "worktree_dirty": false
        }"#;

        let parsed: ScanResponse = serde_json::from_str(legacy).unwrap();

        assert_eq!(parsed.file_manifest_root, None);
        assert_eq!(parsed.file_manifest_version, None);
        assert_eq!(parsed.git_sha.as_deref(), Some("abc123"));
    }

    #[test]
    fn blocking_rule_response_defaults_status_when_missing() {
        let legacy = r#"{"block":false,"blocking_issues":[],"total_pages":1}"#;
        let parsed: BlockingRuleResponse = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.status, BLOCKING_RULES_STATUS_COMPLETE);
        assert!(parsed.is_complete());

        let pending = r#"{"block":false,"blocking_issues":[],"total_pages":1,"status":"pending"}"#;
        let parsed: BlockingRuleResponse = serde_json::from_str(pending).unwrap();
        assert_eq!(parsed.status, BLOCKING_RULES_STATUS_PENDING);
        assert!(!parsed.is_complete());

        let complete = r#"{"block":true,"blocking_issues":[],"total_pages":1,"status":"complete"}"#;
        let parsed: BlockingRuleResponse = serde_json::from_str(complete).unwrap();
        assert!(parsed.is_complete());
        assert!(parsed.block);

        let unexpected =
            r#"{"block":false,"blocking_issues":[],"total_pages":1,"status":"processing"}"#;
        let parsed: BlockingRuleResponse = serde_json::from_str(unexpected).unwrap();
        assert!(!parsed.is_complete());
    }

    #[test]
    fn retryable_blocking_rules_errors_cover_transport_429_and_5xx() {
        assert!(is_retryable_blocking_rules_error_message(
            "API request failed: connection reset"
        ));
        assert!(is_retryable_blocking_rules_error_message(
            "API request failed with status: 429 Too Many Requests"
        ));
        assert!(is_retryable_blocking_rules_error_message(
            "API request failed with status: 503 Service Unavailable"
        ));
        assert!(!is_retryable_blocking_rules_error_message(
            "API request failed with status: 401 Unauthorized"
        ));
        assert!(!is_retryable_blocking_rules_error_message(
            "API request failed with status: 404 Not Found"
        ));
        assert!(!is_retryable_blocking_rules_error_message(
            "Failed to parse response: expected value"
        ));
    }

    #[test]
    fn scan_settings_drop_rules_saved_without_a_pattern() {
        let parsed: ScanSettingsResponse = serde_json::from_str(
            r#"{"settings": {"include_paths": null, "ignore_paths": ["vendor/**", null]}}"#,
        )
        .expect("parses");
        assert_eq!(
            parsed.settings,
            ScanSettings {
                include_paths: vec![],
                ignore_paths: vec!["vendor/**".to_string()],
            }
        );
        let missing: ScanSettingsResponse =
            serde_json::from_str(r#"{"settings": {}}"#).expect("parses");
        assert_eq!(missing.settings, ScanSettings::default());
    }

    #[test]
    fn scan_settings_tell_a_project_to_be_created_from_one_never_mentioned() {
        let project = |body: &str| {
            serde_json::from_str::<ScanSettingsResponse>(body)
                .expect("parses")
                .project
        };
        assert_eq!(
            project(r#"{"project": {"id": 7040, "name": "p"}}"#),
            UploadProject::Existing("7040".to_string())
        );
        assert_eq!(project(r#"{"project": null}"#), UploadProject::New);
        assert_eq!(project("{}"), UploadProject::Unknown);
        // A project that cannot be named is a broken answer, not a missing one.
        assert!(
            serde_json::from_str::<ScanSettingsResponse>(r#"{"project": {"name": "p"}}"#).is_err()
        );
    }

    #[test]
    fn a_scan_list_lookup_asks_for_the_uploads_project_by_id_when_it_has_one() {
        let known = UploadProject::Existing("5278".to_string());
        assert_eq!(
            known.scope("app").expect("scoped").list_params(),
            [
                ("project", "app".to_string()),
                ("project_id", "5278".to_string())
            ]
        );
        let unknown = UploadProject::Unknown;
        assert_eq!(
            unknown.scope("app").expect("scoped").list_params(),
            [("project", "app".to_string())]
        );
    }

    #[test]
    fn a_scan_counts_as_the_uploads_own_only_when_the_ids_prove_it() {
        let scan = |project_id: Option<&str>| {
            let mut row = json!({"id": "s", "project": "app", "repo": null, "branch": null, "status": "complete", "engine": "corgea-blast", "created_at": "2026-11-26T09:00:00Z"});
            if let Some(id) = project_id {
                row["project_id"] = json!(id);
            }
            serde_json::from_value::<ScanResponse>(row).expect("parses")
        };
        let known = UploadProject::Existing("7".to_string());
        let known = known.scope("app").expect("scoped");
        assert!(known.holds(&scan(Some("7"))));
        assert!(!known.holds(&scan(Some("999"))));
        assert!(!known.holds(&scan(None)));

        let unknown = UploadProject::Unknown;
        let unknown = unknown.scope("app").expect("scoped");
        assert!(!unknown.holds(&scan(Some("999"))));
        assert!(unknown.holds(&scan(None)));
    }

    #[test]
    fn scan_response_deserializes_git_sha_and_defaults_when_missing() {
        let with_sha = r#"{
            "id": "s1",
            "project": "p",
            "repo": null,
            "branch": "main",
            "status": "complete",
            "engine": "corgea-blast",
            "created_at": "2026-01-01T00:00:00Z",
            "git_sha": "abcdef0123456789"
        }"#;
        let parsed: ScanResponse = serde_json::from_str(with_sha).unwrap();
        assert_eq!(parsed.git_sha.as_deref(), Some("abcdef0123456789"));

        let without_sha = r#"{
            "id": "s1",
            "project": "p",
            "repo": null,
            "branch": "main",
            "status": "complete",
            "engine": "corgea-blast",
            "created_at": "2026-01-01T00:00:00Z"
        }"#;
        let parsed: ScanResponse = serde_json::from_str(without_sha).unwrap();
        assert_eq!(parsed.git_sha, None);
        // A backend predating `ignore_paths` omits it; a scan predating the
        // stamp reports null. Neither may fail the scan list.
        assert_eq!(parsed.ignore_paths, None);
        let mut value: serde_json::Value = serde_json::from_str(without_sha).unwrap();
        value["ignore_paths"] = serde_json::Value::Null;
        let parsed: ScanResponse = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed.ignore_paths, None);
        value["ignore_paths"] = serde_json::json!(["vendor/**"]);
        let parsed: ScanResponse = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.ignore_paths, Some(vec!["vendor/**".to_string()]));
    }

    #[test]
    fn scan_response_keeps_the_project_id_as_a_string_whatever_the_server_sends() {
        let base = r#"{
            "id": "s1",
            "project": "p",
            "repo": null,
            "branch": "main",
            "status": "complete",
            "engine": "corgea-blast",
            "created_at": "2026-01-01T00:00:00Z"
        }"#;
        let mut value: serde_json::Value = serde_json::from_str(base).unwrap();

        // A server predating the field omits it.
        let parsed: ScanResponse = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed.project_id, None);

        // Doghouse sends the primary key as a number.
        value["project_id"] = serde_json::json!(7040);
        let parsed: ScanResponse = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed.project_id.as_deref(), Some("7040"));

        // A string id is kept as written; blank and null mean absent.
        value["project_id"] = serde_json::json!("7040");
        let parsed: ScanResponse = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed.project_id.as_deref(), Some("7040"));
        value["project_id"] = serde_json::json!("  ");
        let parsed: ScanResponse = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed.project_id, None);
        value["project_id"] = serde_json::Value::Null;
        let parsed: ScanResponse = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.project_id, None);
    }

    #[test]
    fn auth_headers_uses_bearer_for_jwt_tokens() {
        let headers = auth_headers("aaa.bbb.ccc");

        assert_eq!(
            headers.get("Authorization").map(|v| v.to_str().unwrap()),
            Some("Bearer aaa.bbb.ccc")
        );
        assert!(headers.get("CORGEA-TOKEN").is_none());
        assert!(headers.get("CORGEA-SOURCE").is_some());
    }

    #[test]
    fn auth_headers_uses_corgea_token_header_for_opaque_tokens() {
        let headers = auth_headers("opaque-token-xyz");

        assert_eq!(
            headers.get("CORGEA-TOKEN").map(|v| v.to_str().unwrap()),
            Some("opaque-token-xyz")
        );
        assert!(headers.get("Authorization").is_none());
        assert!(headers.get("CORGEA-SOURCE").is_some());
    }

    #[test]
    fn deserializes_code_quality_issue_response() {
        // Code quality issues carry a free-form classification label (no CWE) and
        // must deserialize into the same Issue struct used for security issues.
        let body = r#"{
            "status": "ok",
            "page": 1,
            "total_pages": 1,
            "total_issues": 1,
            "issues": [
                {
                    "id": "11111111-1111-1111-1111-111111111111",
                    "urgency": "ME",
                    "created_at": "2026-01-01T00:00:00Z",
                    "status": "open",
                    "classification": {
                        "id": "Maintainability",
                        "name": "Maintainability",
                        "description": null
                    },
                    "location": {
                        "file": {"name": "app.py", "language": "python", "path": "app/app.py"},
                        "project": {"name": "proj", "branch": "main", "git_sha": "abc"},
                        "line_number": 20
                    },
                    "auto_triage": {"false_positive_detection": {"status": "valid"}},
                    "auto_fix_suggestion": {"status": "no_fix"}
                }
            ]
        }"#;

        let parsed: ProjectIssuesResponse =
            serde_json::from_str(body).expect("should parse code quality response");
        assert_eq!(parsed.status, "ok");
        let issues = parsed.issues.expect("issues present");
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.classification.id, "Maintainability");
        assert_eq!(issue.classification.name, "Maintainability");
        assert!(issue.classification.description.is_none());
    }

    #[test]
    fn deserializes_issue_with_null_file_language() {
        // Doghouse `Issue.language` is nullable and the issues API sends it as-is.
        let body = r#"{
            "status": "ok",
            "issues": [
                {
                    "id": "22222222-2222-2222-2222-222222222222",
                    "urgency": "HI",
                    "created_at": "2026-01-01T00:00:00Z",
                    "status": "open",
                    "classification": {"id": "CWE-89", "name": "SQL Injection", "description": null},
                    "location": {
                        "file": {"name": "app.py", "language": null, "path": "app/app.py"},
                        "project": {"name": "proj", "branch": null, "git_sha": null},
                        "line_number": 7
                    },
                    "auto_triage": {"false_positive_detection": {"status": "valid"}},
                    "auto_fix_suggestion": {"status": "no_fix"}
                }
            ]
        }"#;

        let parsed: ProjectIssuesResponse =
            serde_json::from_str(body).expect("null language must not fail the issue page");
        let issue = &parsed.issues.expect("issues present")[0];
        assert_eq!(issue.location.file.language, None);
        assert_eq!(issue.location.file.path, "app/app.py");
    }

    #[test]
    fn quality_issues_request_targets_the_documented_paths() {
        // The two code quality routes are named asymmetrically on the backend,
        // so the paths are pinned here rather than derived from each other.
        let (endpoint, query) =
            quality_issues_request("https://api.example.com", "proj", Some(2), Some(10), None);
        assert_eq!(
            endpoint,
            "https://api.example.com/api/v1/issues/code-quality"
        );
        assert_eq!(
            query,
            vec![
                ("project", "proj".to_string()),
                ("page", "2".to_string()),
                ("page_size", "10".to_string()),
            ]
        );

        let (endpoint, query) = quality_issues_request(
            "https://api.example.com",
            "proj",
            Some(1),
            None,
            Some("scan-123"),
        );
        assert_eq!(
            endpoint,
            "https://api.example.com/api/v1/scan/scan-123/issues/quality"
        );
        // A scan selects its own project, and the page size defaults to 30.
        assert_eq!(
            query,
            vec![("page", "1".to_string()), ("page_size", "30".to_string())]
        );
    }

    #[test]
    fn should_warn_deprecated_false_when_no_warning_header() {
        let headers = HeaderMap::new();
        assert!(!should_warn_deprecated(&headers));
    }

    #[test]
    fn should_warn_deprecated_false_for_non_299_codes() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "warning",
            HeaderValue::from_static("199 - \"misc warning\""),
        );
        assert!(!should_warn_deprecated(&headers));
    }

    #[test]
    fn should_warn_deprecated_true_for_single_299() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "warning",
            HeaderValue::from_static("299 host \"deprecated\""),
        );
        assert!(should_warn_deprecated(&headers));
    }

    #[test]
    fn should_warn_deprecated_true_when_299_in_comma_separated_list() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "warning",
            HeaderValue::from_static("199 host \"first\", 299 host \"deprecated\""),
        );
        assert!(should_warn_deprecated(&headers));
    }

    use std::cell::Cell;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    fn connection_refused_error() -> reqwest::Error {
        let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind ephemeral port");
        let port = listener
            .local_addr()
            .expect("failed to get listener addr")
            .port();
        drop(listener);

        reqwest::blocking::Client::builder()
            .connect_timeout(Duration::from_secs(1))
            .build()
            .expect("failed to build client")
            .get(format!("http://127.0.0.1:{port}"))
            .send()
            .expect_err("expected connection error")
    }

    fn timeout_error() -> reqwest::Error {
        let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind ephemeral port");
        let port = listener
            .local_addr()
            .expect("failed to get listener addr")
            .port();

        thread::spawn(move || {
            if let Ok((_, _)) = listener.accept() {
                thread::sleep(Duration::from_secs(30));
            }
        });

        reqwest::blocking::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .expect("failed to build client")
            .get(format!("http://127.0.0.1:{port}"))
            .send()
            .expect_err("expected timeout error")
    }

    fn non_retryable_error() -> reqwest::Error {
        let err = reqwest::blocking::Client::new()
            .get("http://[::1:bad")
            .send()
            .expect_err("expected request error");

        assert!(
            !err.is_connect() && !err.is_timeout(),
            "expected a non-retryable reqwest error, got: {err}"
        );
        err
    }

    #[test]
    fn retry_on_network_error_returns_ok_on_first_success() {
        let attempts = Cell::new(0);

        let result = retry_on_network_error("test operation", || {
            attempts.set(attempts.get() + 1);
            Ok("success")
        });

        assert_eq!(result.unwrap(), "success");
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn retry_on_network_error_retries_connect_errors_then_succeeds() {
        let attempts = Cell::new(0);

        let result = retry_on_network_error("test operation", || {
            let attempt = attempts.get() + 1;
            attempts.set(attempt);
            if attempt < 3 {
                Err(connection_refused_error())
            } else {
                Ok(42)
            }
        });

        assert_eq!(result.unwrap(), 42);
        assert_eq!(attempts.get(), 3);
    }

    #[test]
    fn retry_on_network_error_retries_timeout_errors() {
        let attempts = Cell::new(0);

        let result = retry_on_network_error("test operation", || {
            let attempt = attempts.get() + 1;
            attempts.set(attempt);
            if attempt == 1 {
                Err(timeout_error())
            } else {
                Ok("recovered")
            }
        });

        assert_eq!(result.unwrap(), "recovered");
        assert_eq!(attempts.get(), 2);
    }

    #[test]
    fn retry_on_network_error_does_not_retry_non_network_errors() {
        let attempts = Cell::new(0);

        let result: reqwest::Result<()> = retry_on_network_error("test operation", || {
            attempts.set(attempts.get() + 1);
            Err(non_retryable_error())
        });

        assert!(result.is_err());
        assert_eq!(attempts.get(), 1);
    }

    // Single-response-per-connection JSON stub on an ephemeral port; returns
    // the base URL. Drains the request first: closing the socket with an
    // unread request still in the kernel buffer triggers a TCP RST that
    // surfaces on the client as hyper `UnexpectedMessage` (flaky).
    fn spawn_projects_stub(body: &'static str) -> String {
        spawn_projects_stub_status("200 OK", body)
    }

    fn spawn_projects_stub_status(status_line: &'static str, body: &'static str) -> String {
        use std::io::Write;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = corgea::vuln_api_stub::read_http_request(&mut stream);
                let resp = corgea::vuln_api_stub::http_response(status_line, "", body);
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        base
    }

    #[test]
    fn unauthenticated_requests_send_cli_version() {
        let (base, requests) = corgea::vuln_api_stub::spawn_capturing_vuln_api_stub();
        let _ = exchange_code_for_token(&base, "code");

        let requests = requests.lock().unwrap();
        assert_eq!(
            corgea::vuln_api_stub::header_value(&requests[0], corgea::vuln_api::CLI_VERSION_HEADER)
                .as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn repo_url_matches_path_compares_the_whole_path() {
        // Same repo across scheme/.git/trailing-slash/port variants.
        for stored in [
            "https://github.com/acme/api",
            "https://github.com/acme/api.git",
            "git@github.com:acme/api",
            "acme/api",
        ] {
            assert!(repo_url_matches_path(stored, "acme/api"), "{stored}");
        }
        // Sibling / prefix repo, a different org, and — since the owner must be
        // top-level on the host — a nested mirror or a deeper path.
        for stored in [
            "https://github.com/acme/api-v2",
            "https://github.com/notacme/api",
            "https://github.com/mirrors/acme/api",
        ] {
            assert!(!repo_url_matches_path(stored, "acme/api"), "{stored}");
        }
        // Multi-segment paths compare in full.
        assert!(repo_url_matches_path(
            "https://dev.azure.com/org/project/_git/repo",
            "org/project/_git/repo"
        ));
        assert!(repo_url_matches_path(
            "git@gitlab.com:group/subgroup/repo.git",
            "group/subgroup/repo"
        ));
    }

    #[test]
    fn resolve_project_by_repo_keeps_only_repo_url_matches() {
        let base = spawn_projects_stub(
            r#"{"status":"ok","projects":[{"name":"bohappdev/dotnet-azure-web-tsb","repo_url":"https://github.com/bohappdev/dotnet-azure-web-tsb"}]}"#,
        );
        let got = resolve_project_by_repo(&base, "bohappdev/dotnet-azure-web-tsb", None).unwrap();
        assert_eq!(
            got.map(|p| p.name).as_deref(),
            Some("bohappdev/dotnet-azure-web-tsb")
        );
    }

    #[test]
    fn resolve_project_by_repo_guards_against_old_backend_returning_all() {
        // A pre-COR-1426 backend ignores ?repo_url and returns every project.
        // Without the path re-check we would confirm a stranger's project and
        // list its scans.
        let base = spawn_projects_stub(
            r#"{"status":"ok","projects":[{"name":"other/repo","repo_url":"https://github.com/other/repo"},{"name":"misc/thing","repo_url":"https://github.com/misc/thing"}]}"#,
        );
        assert!(
            resolve_project_by_repo(&base, "bohappdev/dotnet-azure-web-tsb", None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn resolve_project_by_repo_rejects_sibling_prefix_repo() {
        // `repo_url__icontains` returns the sibling `acme/api-v2` for `acme/api`.
        let base = spawn_projects_stub(
            r#"{"status":"ok","projects":[{"name":"acme/api-v2","repo_url":"https://github.com/acme/api-v2"}]}"#,
        );
        assert!(resolve_project_by_repo(&base, "acme/api", None)
            .unwrap()
            .is_none());
    }

    #[test]
    fn resolve_project_by_repo_empty_and_404_are_soft_none() {
        let base = spawn_projects_stub(r#"{"status":"ok","projects":[]}"#);
        assert!(resolve_project_by_repo(&base, "org/repo", None)
            .unwrap()
            .is_none());
        // /projects absent on a very old backend -> soft miss, not a failure.
        let base = spawn_projects_stub_status("404 Not Found", r#"{"message":"not found"}"#);
        assert!(resolve_project_by_repo(&base, "org/repo", None)
            .unwrap()
            .is_none());
    }

    #[test]
    fn resolve_project_by_repo_server_error_is_hard_err() {
        // 5xx must surface, not silently fall back to the local-dir project.
        let base = spawn_projects_stub_status("500 Internal Server Error", r#"{"error":"boom"}"#);
        assert!(resolve_project_by_repo(&base, "org/repo", None).is_err());
    }

    // Serves `page_one` until a request carries `page=2`, then `page_two`.
    fn spawn_paged_projects_stub(page_one: &'static str, page_two: &'static str) -> String {
        spawn_paged_projects_stub_status(page_one, "200 OK", page_two)
    }

    fn spawn_paged_projects_stub_status(
        page_one: &'static str,
        page_two_status: &'static str,
        page_two: &'static str,
    ) -> String {
        use std::io::Write;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let request = corgea::vuln_api_stub::read_http_request(&mut stream);
                let (status, body) = if String::from_utf8_lossy(&request).contains("page=2") {
                    (page_two_status, page_two)
                } else {
                    ("200 OK", page_one)
                };
                let resp = corgea::vuln_api_stub::http_response(status, "", body);
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        base
    }

    #[test]
    fn resolve_project_by_repo_walks_past_the_first_page() {
        // `repo_url__icontains` over a 20-per-page list: enough `acme/api-*`
        // siblings push the exact `acme/api` onto page 2, and stopping at page
        // 1 would recreate the very miss this resolves.
        let base = spawn_paged_projects_stub(
            r#"{"status":"ok","total_pages":2,"projects":[{"name":"acme/api-v2","repo_url":"https://github.com/acme/api-v2"}]}"#,
            r#"{"status":"ok","total_pages":2,"projects":[{"name":"acme/api","repo_url":"https://github.com/acme/api"}]}"#,
        );
        let got = resolve_project_by_repo(&base, "acme/api", None).unwrap();
        assert_eq!(got.map(|p| p.name).as_deref(), Some("acme/api"));
    }

    #[test]
    fn resolve_project_by_repo_mid_pagination_404_is_hard_err() {
        // Django 404s a page that a concurrent delete shrank out of existence.
        // Page 1 already held the exact match, so a soft miss here would throw
        // it away and send the caller to the legacy-name fallback.
        let base = spawn_paged_projects_stub_status(
            r#"{"status":"ok","total_pages":2,"projects":[{"name":"acme/api","repo_url":"https://github.com/acme/api"}]}"#,
            "404 Not Found",
            r#"{"message":"Invalid page."}"#,
        );
        let err = resolve_project_by_repo(&base, "acme/api", None).unwrap_err();
        assert!(err.to_string().contains("page 2"), "{err}");
        assert!(err.to_string().contains("pagination"), "{err}");
    }

    #[test]
    fn resolve_project_by_repo_truncated_search_is_hard_err() {
        // The ceiling stops the walk before every reported page was searched,
        // so "no match" would be a guess — and the caller acts on it by
        // querying the legacy name, which can list a different project.
        let base = spawn_projects_stub(
            r#"{"status":"ok","total_pages":999,"projects":[{"name":"acme/api-v2","repo_url":"https://github.com/acme/api-v2"}]}"#,
        );
        let err = resolve_project_by_repo(&base, "acme/api", None).unwrap_err();
        assert!(err.to_string().contains("999 pages"), "{err}");
    }

    #[test]
    fn resolve_project_by_repo_bad_envelope_is_hard_err() {
        // `@paginated` always emits `projects`, empty array included, so a 200
        // without it — or one that is not JSON at all — is an error envelope or
        // a foreign responder, not a clean miss.
        for body in [
            r#"{"status":"error","message":"boom"}"#,
            "<html><body>Access denied</body></html>",
        ] {
            let base = spawn_projects_stub(body);
            assert!(
                resolve_project_by_repo(&base, "org/repo", None).is_err(),
                "{body}"
            );
        }
    }

    #[test]
    fn resolve_project_by_repo_picks_the_candidate_on_the_origin_host() {
        // `?repo_url=acme/api` is hostless, so `icontains` returns both forges;
        // the origin host is what says which one is ours.
        let base = spawn_projects_stub(
            r#"{"status":"ok","projects":[{"name":"gl","repo_url":"https://gitlab.com/acme/api"},{"name":"gh","repo_url":"https://github.com/acme/api"}]}"#,
        );
        let got = resolve_project_by_repo(&base, "acme/api", Some("github.com")).unwrap();
        assert_eq!(got.map(|p| p.name).as_deref(), Some("gh"));
        let got = resolve_project_by_repo(&base, "acme/api", Some("gitlab.com")).unwrap();
        assert_eq!(got.map(|p| p.name).as_deref(), Some("gl"));
    }

    #[test]
    fn resolve_project_by_repo_accepts_a_lone_match_from_an_unknown_host() {
        // An SSH-config alias origin (`corp-github:acme/api`) never equals the
        // stored `github.com`, but there is nothing to disambiguate — holding
        // out for a host match would leave COR-1577 unfixed for exactly the
        // alias remotes this repo itself uses.
        let base = spawn_projects_stub(
            r#"{"status":"ok","projects":[{"name":"acme/api","repo_url":"https://github.com/acme/api"}]}"#,
        );
        let got = resolve_project_by_repo(&base, "acme/api", Some("corp-github")).unwrap();
        assert_eq!(got.map(|p| p.name).as_deref(), Some("acme/api"));
    }

    #[test]
    fn resolve_project_by_repo_errors_when_the_path_is_claimed_twice() {
        // Two forges, neither ours: picking either would be a coin flip, and
        // reporting no match would quietly list a third project's scans.
        let base = spawn_projects_stub(
            r#"{"status":"ok","projects":[{"name":"gl","repo_url":"https://gitlab.com/acme/api"},{"name":"gh","repo_url":"https://github.com/acme/api"}]}"#,
        );
        let err = resolve_project_by_repo(&base, "acme/api", Some("corp-github")).unwrap_err();
        assert!(err.to_string().contains("--project-name"), "{err}");
    }

    #[test]
    fn resolve_project_by_repo_errors_when_two_projects_share_our_host_and_path() {
        // A host match must not short-circuit the ambiguity check: two
        // projects on the same host+path would resolve to whichever the
        // backend listed first.
        let base = spawn_projects_stub(
            r#"{"status":"ok","projects":[{"name":"first","repo_url":"https://github.com/acme/api"},{"name":"second","repo_url":"https://github.com/acme/api"}]}"#,
        );
        let err = resolve_project_by_repo(&base, "acme/api", Some("github.com")).unwrap_err();
        assert!(err.to_string().contains("--project-name"), "{err}");
    }

    #[test]
    fn resolve_project_name_override_is_normalized_and_never_empty() {
        // The name goes straight into `?project=`, which the backend matches
        // exactly, so a trailing slash would miss the project.
        let r = resolve_project(
            "http://127.0.0.1:1",
            &ProjectSelector {
                name: Some("foo/".into()),
                repo: None,
            },
        )
        .unwrap();
        assert_eq!(r.query_name, "foo");
        assert!(!r.confirmed);
        assert!(resolve_project(
            "http://127.0.0.1:1",
            &ProjectSelector {
                name: Some("/".into()),
                repo: None
            }
        )
        .is_err());
    }

    /// Answers the first `failures` requests with 502, then 200. Returns the
    /// base URL and the request counter.
    fn spawn_gateway_stub(failures: usize) -> (String, Arc<AtomicUsize>) {
        // What a proxy in front of the API actually returns: HTML, not the JSON
        // envelope every endpoint parses.
        spawn_failing_stub(
            failures,
            "502 Bad Gateway",
            "",
            "<html><body>502 Bad Gateway</body></html>",
        )
    }

    /// Answers the first `failures` requests with 429, then 200.
    fn spawn_rate_limited_stub(failures: usize) -> (String, Arc<AtomicUsize>) {
        spawn_failing_stub(
            failures,
            "429 Too Many Requests",
            "",
            r#"{"message":"rate limit exceeded"}"#,
        )
    }

    fn spawn_failing_stub(
        failures: usize,
        status_line: &'static str,
        extra_headers: &'static str,
        body: &'static str,
    ) -> (String, Arc<AtomicUsize>) {
        use std::io::Write;
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = corgea::vuln_api_stub::read_http_request(&mut stream);
                let served = counter.fetch_add(1, Ordering::SeqCst);
                let response = if served < failures {
                    corgea::vuln_api_stub::http_response(status_line, extra_headers, body)
                } else {
                    corgea::vuln_api_stub::http_response("200 OK", "", r#"{"status":"ok"}"#)
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (base, hits)
    }

    #[test]
    fn server_message_keeps_what_the_body_said() {
        assert_eq!(
            server_message(r#"{"status":"error","message":"Scan doesn't exist"}"#).as_deref(),
            Some("Scan doesn't exist")
        );
        assert_eq!(
            server_message(r#"{"error":"SAST scan not found"}"#).as_deref(),
            Some("SAST scan not found")
        );
        // A proxy's error page is named as such rather than dumped.
        let html = server_message("<html><body>error code: 1010</body></html>").unwrap();
        assert!(html.contains("HTML page"), "{html}");
        assert_eq!(server_message("  \n "), None);
        // Plain text is flattened to one line and kept short.
        assert_eq!(
            server_message("gateway\n  timed out").as_deref(),
            Some("gateway timed out")
        );
        let long = "x".repeat(500);
        let kept = server_message(&long).unwrap();
        assert_eq!(kept.chars().count(), 201);
        assert!(kept.ends_with('…'));
    }

    #[test]
    fn a_status_read_keeps_the_status_code_and_the_servers_message() {
        let (base, hits) = spawn_failing_stub(
            usize::MAX,
            "404 Not Found",
            "",
            r#"{"status":"error","message":"Scan doesn't exist"}"#,
        );

        let err = read_scan_status(&base, "s1", None).unwrap_err();

        assert!(err.is_not_found(), "{err:?}");
        assert_eq!(
            err.to_string(),
            "Unable to fetch scan status. Status code: 404 Not Found (Scan doesn't exist)"
        );
        // The decision to read again belongs to the poll, not to the client.
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn transient_retry_schedule_is_the_documented_one() {
        // The customer contract: retry after 10s, 30s and 50s, then fail.
        assert_eq!(
            TRANSIENT_RETRY_DELAYS,
            [
                Duration::from_secs(10),
                Duration::from_secs(30),
                Duration::from_secs(50)
            ]
        );
        for code in [429, 502, 504, 520, 521, 522, 523, 524] {
            assert!(is_transient_error(status(code)), "{code}");
        }
        // Everything else is the API answering for itself, including the other
        // 5xx: those are not what the pipelines are hitting, and replaying an
        // upload the server did read is not free. 525, 526 and 530 are
        // Cloudflare too, but a broken certificate or DNS record does not fix
        // itself within the schedule.
        for code in [200, 401, 404, 500, 503, 525, 526, 530] {
            assert!(!is_transient_error(status(code)), "{code}");
        }
    }

    fn status(code: u16) -> StatusCode {
        StatusCode::from_u16(code).unwrap()
    }

    #[test]
    fn retry_delay_override_falls_back_to_the_schedule_when_unusable() {
        assert_eq!(parse_retry_delays(None), TRANSIENT_RETRY_DELAYS.to_vec());
        assert_eq!(
            parse_retry_delays(Some("50, 100")),
            vec![Duration::from_millis(50), Duration::from_millis(100)]
        );
        // A typo must not quietly leave the CLI without retries.
        for raw in ["", "abc", "50,,100", "1.5"] {
            assert_eq!(
                parse_retry_delays(Some(raw)),
                TRANSIENT_RETRY_DELAYS.to_vec(),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn retry_after_reads_only_a_whole_number_of_seconds_and_is_capped() {
        let header = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(reqwest::header::RETRY_AFTER, value.parse().unwrap());
            headers
        };
        assert_eq!(
            retry_after(&header("30")),
            Some(Duration::from_secs(30)),
            "the delta-seconds form is what a rate limiter sends"
        );
        assert_eq!(
            retry_after(&header("99999")),
            Some(MAX_RETRY_AFTER),
            "one header must not be able to stall a pipeline indefinitely"
        );
        assert_eq!(retry_after(&HeaderMap::new()), None);
        // The HTTP-date form and anything malformed fall back to the schedule
        // rather than being read as a pause of zero.
        for raw in ["Wed, 21 Oct 2026 07:28:00 GMT", "", "soon", "1.5", "-5"] {
            assert_eq!(retry_after(&header(raw)), None, "{raw:?}");
        }
    }

    #[test]
    fn send_retries_bad_gateway_until_the_server_answers() {
        let (base, hits) = spawn_gateway_stub(2);

        let response = http_client().get(&base).send().expect("send");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 3, "two 502s, then the answer");
    }

    #[test]
    fn send_gives_up_after_the_last_retry() {
        let (base, hits) = spawn_gateway_stub(usize::MAX);

        let response = http_client().get(&base).send().expect("send");

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            TRANSIENT_RETRY_DELAYS.len() + 1,
            "the caller must see the 502 once the retries are spent"
        );
    }

    #[test]
    fn a_rate_limit_is_retried_for_every_method_and_a_gateway_error_only_for_reads() {
        // 429 is the rate limiter declining the request before the API sees it,
        // so nothing was created and re-sending finishes the same work.
        for method in [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ] {
            assert!(
                should_retry(StatusCode::TOO_MANY_REQUESTS, &method),
                "{method} should be retried after a rate limit"
            );
        }
        // 502 comes from the proxy, which cannot say whether the API acted, and
        // every write the CLI sends creates something.
        for method in [Method::GET, Method::HEAD, Method::OPTIONS, Method::TRACE] {
            assert!(should_retry(StatusCode::BAD_GATEWAY, &method), "{method}");
        }
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(
                !should_retry(StatusCode::BAD_GATEWAY, &method),
                "{method} must be sent once"
            );
        }
        // Nothing else is retried for any method: the API answering for itself
        // is an answer.
        for status in [
            StatusCode::OK,
            StatusCode::UNAUTHORIZED,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(!should_retry(status, &Method::GET), "{status}");
            assert!(!should_retry(status, &Method::POST), "{status}");
        }
    }

    #[test]
    fn cloudflare_gateway_errors_are_retried_only_for_reads() {
        // A proxy's word on the request, not the API's: only reads go again.
        for code in [504, 520, 521, 522, 523, 524] {
            for method in [Method::GET, Method::HEAD] {
                assert!(should_retry(status(code), &method), "{code} {method}");
            }
            for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
                assert!(
                    !should_retry(status(code), &method),
                    "{code} {method} must be sent once"
                );
            }
        }
        for code in [525, 526, 530] {
            assert!(!should_retry(status(code), &Method::GET), "{code}");
        }
    }

    #[test]
    fn send_retries_a_cloudflare_timeout_on_a_read() {
        let (base, hits) = spawn_failing_stub(
            2,
            "524 A Timeout Occurred",
            "",
            "<html><body>error code: 524</body></html>",
        );

        let response = http_client().get(&base).send().expect("send");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 3, "two 524s, then the answer");
    }

    #[test]
    fn send_leaves_a_post_at_one_attempt_on_a_cloudflare_timeout() {
        // The origin took the request and was still working on it when
        // Cloudflare gave up; sending it again would start a second scan.
        let (base, hits) = spawn_failing_stub(
            usize::MAX,
            "524 A Timeout Occurred",
            "",
            "<html><body>error code: 524</body></html>",
        );

        let response = http_client().post(&base).body("{}").send().expect("send");

        assert_eq!(response.status().as_u16(), 524);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn send_leaves_a_post_at_one_attempt_when_the_origin_is_down() {
        let (base, hits) = spawn_failing_stub(
            usize::MAX,
            "521 Web Server Is Down",
            "",
            "<html><body>error code: 521</body></html>",
        );

        let response = http_client().post(&base).body("{}").send().expect("send");

        assert_eq!(response.status().as_u16(), 521);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_schedule_stops_after_its_retries_and_any_other_answer_resets_it() {
        let mut retries = TransientRetries::new("GET /api/v1/scan/s1");
        for _ in 0..TRANSIENT_RETRY_DELAYS.len() {
            assert!(retries.wait_for_retry(StatusCode::BAD_GATEWAY, &Method::GET, None));
        }
        assert!(
            !retries.wait_for_retry(StatusCode::BAD_GATEWAY, &Method::GET, None),
            "the fourth 502 is the answer, not a fourth retry"
        );

        // Any other answer puts the full schedule back, so a later blip is
        // retried rather than counted against the last one.
        assert!(!retries.wait_for_retry(StatusCode::OK, &Method::GET, None));
        for _ in 0..TRANSIENT_RETRY_DELAYS.len() {
            assert!(retries.wait_for_retry(StatusCode::TOO_MANY_REQUESTS, &Method::GET, None));
        }
        assert!(!retries.wait_for_retry(StatusCode::TOO_MANY_REQUESTS, &Method::GET, None));
    }

    /// The pauses the schedule has asked for on this thread, forgetting them.
    fn drain_recorded_waits() -> Vec<Duration> {
        RECORDED_WAITS.with(|waits| std::mem::take(&mut *waits.borrow_mut()))
    }

    #[test]
    fn a_retry_after_lengthens_the_pause_but_never_shortens_it() {
        let asked_for = TRANSIENT_RETRY_DELAYS[0] + Duration::from_secs(5);
        let mut retries = TransientRetries::new("POST /api/v1/scan-upload");
        drain_recorded_waits();

        let rate_limited = |retries: &mut TransientRetries, header| {
            assert!(retries.wait_for_retry(StatusCode::TOO_MANY_REQUESTS, &Method::POST, header));
        };
        // A window the limiter named, longer than the schedule knows about.
        rate_limited(&mut retries, Some(asked_for));
        // "Come back immediately", which the schedule floor overrides: a retry
        // must not become a hammer.
        rate_limited(&mut retries, Some(Duration::ZERO));
        // And no header at all, which is the schedule as written.
        rate_limited(&mut retries, None);

        assert_eq!(
            drain_recorded_waits(),
            vec![
                asked_for,
                TRANSIENT_RETRY_DELAYS[1],
                TRANSIENT_RETRY_DELAYS[2]
            ]
        );
    }

    /// Answers `POST /start-scan` with a transfer and every chunk `PATCH` with
    /// a scan id. Returns the base URL and the `Upload-Offset` of each chunk.
    fn spawn_upload_stub() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::Write;
        let offsets = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&offsets);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let request = corgea::vuln_api_stub::read_http_request(&mut stream);
                let request = String::from_utf8_lossy(&request);
                let body = if request.starts_with("PATCH") {
                    let offset = corgea::vuln_api_stub::header_value(&request, "upload-offset");
                    seen.lock().unwrap().push(offset.unwrap_or_default());
                    r#"{"scan_id":"scan-1"}"#
                } else {
                    r#"{"transfer_id":"transfer-1"}"#
                };
                let response = corgea::vuln_api_stub::http_response("200 OK", "", body);
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (base, offsets)
    }

    fn upload_archive_of(bytes: usize, chunk_size: usize) -> (String, Vec<String>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("archive.zip");
        std::fs::write(&archive, vec![7u8; bytes]).expect("write archive");
        let (base, offsets) = spawn_upload_stub();

        let result = upload_zip_in_chunks(
            archive.to_str().unwrap(),
            &base,
            "proj",
            None,
            UploadOptions {
                scan_configs: None,
                policy: None,
                metadata: None,
                incremental: Err(FullScanReason::new(
                    crate::incremental::FullScanCause::DisabledByFlag,
                    "test",
                )),
                disable_incremental: true,
                include_paths: Vec::new(),
                file_manifest: None,
                partial_files: None,
            },
            chunk_size,
        )
        .expect("upload");

        let offsets = offsets.lock().unwrap().clone();
        (result.scan_id, offsets)
    }

    #[test]
    fn upload_chunk_size_defaults_to_50_mb() {
        assert_eq!(upload_chunk_size(None), 50 * 1024 * 1024);
    }

    #[test]
    fn upload_chunk_size_takes_a_smaller_size_in_mb() {
        assert_eq!(upload_chunk_size(Some("5")), 5 * 1024 * 1024);
        assert_eq!(upload_chunk_size(Some(" 50 ")), 50 * 1024 * 1024);
    }

    #[test]
    fn upload_chunk_size_falls_back_on_a_value_it_cannot_use() {
        for value in ["0", "51", "-1", "2.5", "5MB", ""] {
            assert_eq!(
                upload_chunk_size(Some(value)),
                50 * 1024 * 1024,
                "value {value:?}"
            );
        }
    }

    #[test]
    fn upload_zip_sends_the_archive_in_chunks_of_the_given_size() {
        let (scan_id, offsets) = upload_archive_of(2500, 1024);

        assert_eq!(scan_id, "scan-1");
        assert_eq!(offsets, ["0", "1024", "2048"]);
    }

    #[test]
    fn upload_zip_finishes_on_an_archive_that_is_a_whole_number_of_chunks() {
        // The last chunk is full here, so "shorter than a chunk" never marks
        // the end; the scan id it answers with must still be returned.
        let (scan_id, offsets) = upload_archive_of(2048, 1024);

        assert_eq!(scan_id, "scan-1");
        assert_eq!(offsets, ["0", "1024"]);
    }

    #[test]
    fn send_leaves_a_post_at_one_attempt_on_a_gateway_error() {
        let (base, hits) = spawn_gateway_stub(usize::MAX);

        let response = http_client().post(&base).body("{}").send().expect("send");

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a 502 on a create has to reach the caller, not be sent again"
        );
    }

    #[test]
    fn send_leaves_a_patch_at_one_attempt_on_a_gateway_error() {
        // The archive chunk names the byte range it fills, so a replay would
        // not double the bytes -- but the chunk that fills the last of them is
        // also the one that answers with `scan_id`, and on an archive no larger than
        // one chunk that is the only chunk. Replaying it risks the second
        // scan this whole policy exists to prevent.
        let (base, hits) = spawn_gateway_stub(usize::MAX);

        let response = http_client().patch(&base).body("{}").send().expect("send");

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn send_retries_a_rate_limited_post() {
        let (base, hits) = spawn_rate_limited_stub(2);

        let response = http_client().post(&base).body("{}").send().expect("send");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            3,
            "two rate limits, then the upload goes through"
        );
    }

    #[test]
    fn send_with_retries_rebuilds_a_rate_limited_multipart_upload() {
        // The archive and report uploads have streamed bodies with nothing to
        // clone, so `send` cannot replay them and the call sites rebuild the
        // form here instead. A rate limit is the case that needs it: the upload
        // never reached the API, so the CLI has to send it again or leave the
        // pipeline to be re-run by hand.
        let (base, hits) = spawn_rate_limited_stub(2);

        let response = send_with_retries("a scan upload", &Method::POST, || {
            let form = reqwest::blocking::multipart::Form::new().text("field", "value");
            http_client().post(&base).multipart(form).send()
        })
        .expect("send");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn send_with_retries_leaves_a_multipart_upload_at_one_attempt_on_a_gateway_error() {
        // Rebuilding the form per attempt must not amount to a licence to
        // replay: this is the path that turned one `corgea scan` into several
        // scans.
        let (base, hits) = spawn_gateway_stub(usize::MAX);

        let response = send_with_retries("a scan upload", &Method::POST, || {
            let form = reqwest::blocking::multipart::Form::new().text("field", "value");
            http_client().post(&base).multipart(form).send()
        })
        .expect("send");

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn nested_retry_loops_do_not_multiply_the_attempts() {
        // A body `send` can clone, inside `send_with_retries`: the two loops
        // would otherwise each run the schedule, which is sixteen requests and
        // six minutes of waiting for one upload.
        let (base, hits) = spawn_rate_limited_stub(usize::MAX);

        let response = send_with_retries("a retryable body", &Method::POST, || {
            http_client().post(&base).body("{}").send()
        })
        .expect("send");

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            TRANSIENT_RETRY_DELAYS.len() + 1
        );
    }

    #[test]
    fn retry_on_network_error_gives_up_after_max_retries() {
        let attempts = Cell::new(0);

        let result: reqwest::Result<()> = retry_on_network_error("test operation", || {
            attempts.set(attempts.get() + 1);
            Err(connection_refused_error())
        });

        assert!(result.is_err());
        assert_eq!(attempts.get(), RETRY_BACKOFF_SECS.len() + 1);
    }
}
