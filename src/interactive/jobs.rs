//! Runs what the window asks for, off the thread that draws it.
//!
//! Every [`Command`] gets its own thread: the API client blocks, and at the
//! rate a person presses keys a thread each is cheaper than a queue. Results
//! go back over a channel as [`Event`]s. A scan is a `corgea scan` child
//! process, not a call into the scan code, which prints to the terminal and
//! exits the process when it fails.

use super::app::{
    Bucket, BucketKey, Checkout, Command, Disconnected, Event, Family, Finding, Group, Page,
    Secret, LOGIC_AUTH_CWES, SECRETS_CWES, URGENCIES,
};
use super::fix;
use crate::authorize;
use crate::config::Config;
use crate::utils;
use crate::utils::api::{
    FindingFilters, FindingKind, IacIssue, IssueFilters, IssueGroup, IssueGrouping,
    IssueGroupsQuery, IssueGroupsResponse, ProjectIssuesResponse, ProjectSelector, SCAIssue,
};
use regex::Regex;
use reqwest::StatusCode;
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, LazyLock, Mutex, RwLock};
use std::thread;

const PAGE_SIZE: u16 = 30;
/// The most issues the server gives at a time. A page of SAST issues has rows
/// taken out of it, so it is asked for at this size to need fewer of them.
const LARGEST_PAGE_SIZE: u16 = 50;
/// How many of the tabs' counts are asked of the server at a time. Opening
/// the issue list asks for ten of them at once, each one or two requests.
const COUNTS_AT_A_TIME: usize = 2;
/// The most categories or files the server gives at a time.
const BUCKETS_PAGE_SIZE: u16 = 100;

/// What the requests are made to and about. It changes as the window logs
/// in, moves to another server or shows another project.
#[derive(Clone)]
pub struct Target {
    pub url: String,
    pub token: String,
    /// Empty until the server has been reached and the project worked out.
    pub project: String,
    /// The project asked for by name, on the command line or in the window;
    /// a scan is then uploaded under it.
    pub named_project: Option<String>,
    /// The project named on the command line. One chosen in the window
    /// belongs to the account it was chosen in, and goes when that changes.
    pub given_project: Option<String>,
}

#[derive(Clone)]
pub struct Jobs {
    target: Arc<RwLock<Target>>,
    /// Directories a scanned file's path may be relative to.
    roots: Vec<PathBuf>,
    events: Sender<Event>,
    scan: Arc<ScanProcess>,
    /// Set to give up the browser login in progress; each login has its own.
    login_cancelled: Arc<Mutex<Arc<AtomicBool>>>,
    counts: Arc<Gate>,
    /// The number of the newest counts asked for: older ones still waiting
    /// their turn are for tabs no longer shown, and are not asked for.
    newest_counts: Arc<AtomicU64>,
    /// What `outside_sast_by_file` answered for the list of files being
    /// loaded, kept so each further page of the list does not ask again.
    outside_sast: Arc<Mutex<Option<(u64, ByFile)>>>,
}

/// Buckets by the path of the file each is of.
type ByFile = Arc<HashMap<String, Bucket>>;

/// Lets a limited number of threads through at a time.
struct Gate {
    free: Mutex<usize>,
    freed: Condvar,
}

struct Pass<'a>(&'a Gate);

impl Gate {
    fn new(limit: usize) -> Self {
        Self {
            free: Mutex::new(limit),
            freed: Condvar::new(),
        }
    }

    /// Wait for a turn; it ends when the pass is dropped.
    fn enter(&self) -> Pass<'_> {
        let mut free = self.free.lock().unwrap();
        while *free == 0 {
            free = self.freed.wait(free).unwrap();
        }
        *free -= 1;
        Pass(self)
    }
}

impl Drop for Pass<'_> {
    fn drop(&mut self) {
        *self.0.free.lock().unwrap() += 1;
        self.0.freed.notify_one();
    }
}

#[derive(Default)]
struct ScanProcess {
    child: Mutex<Option<Child>>,
    stopped: AtomicBool,
}

impl Jobs {
    pub fn new(target: Target, roots: Vec<PathBuf>, events: Sender<Event>) -> Self {
        Self {
            target: Arc::new(RwLock::new(target)),
            roots,
            events,
            scan: Arc::default(),
            login_cancelled: Arc::default(),
            counts: Arc::new(Gate::new(COUNTS_AT_A_TIME)),
            newest_counts: Arc::default(),
            outside_sast: Arc::default(),
        }
    }

    /// How many secrets and logic & auth issues each file has: what a file's
    /// count of security issues holds that is not SAST. Asked of the server
    /// once for all the pages of a list of files.
    fn outside_sast_by_file(
        &self,
        request: u64,
        target: &Target,
        asked: &BucketsAsked,
    ) -> Result<ByFile, String> {
        let mut kept = self.outside_sast.lock().unwrap();
        if let Some((_, by_file)) = kept.as_ref().filter(|(kept, _)| *kept == request) {
            return Ok(by_file.clone());
        }
        let by_file: HashMap<String, Bucket> = outside_sast_buckets(target, asked)?
            .into_iter()
            .filter_map(|bucket| match &bucket.key {
                BucketKey::File(path) => Some((path.clone(), bucket)),
                BucketKey::Cwe(_) => None,
            })
            .collect();
        let by_file = Arc::new(by_file);
        *kept = Some((request, by_file.clone()));
        Ok(by_file)
    }

    fn target(&self) -> Target {
        self.target.read().unwrap().clone()
    }

    pub fn run(&self, command: Command) {
        // These are done before returning. Stopping: the window may be about
        // to exit, and a thread would not outlive it. Changing the project:
        // the loads that follow it must already be about the new one.
        match &command {
            Command::StopScan => return self.stop_scan(),
            // Before the thread starts, so a stop that follows at once is not
            // undone by it.
            Command::StartScan => self.scan.stopped.store(false, Ordering::SeqCst),
            Command::CancelBrowserLogin => {
                return self
                    .login_cancelled
                    .lock()
                    .unwrap()
                    .store(true, Ordering::SeqCst)
            }
            Command::UseProject(name) => {
                let mut target = self.target.write().unwrap();
                target.project = name.clone();
                target.named_project = Some(name.clone());
                return;
            }
            Command::CountIssues { request, .. } => {
                self.newest_counts.fetch_max(*request, Ordering::SeqCst);
            }
            _ => {}
        }
        let jobs = self.clone();
        thread::spawn(move || {
            let event = jobs.perform(command);
            // The window is gone when this fails; there is no one to tell.
            let _ = jobs.events.send(event);
        });
    }

    fn perform(&self, command: Command) -> Event {
        let target = self.target();
        match command {
            Command::Connect { epoch } => Event::Connected {
                epoch,
                result: self.connect(&target),
            },
            Command::LogInWithToken(Secret(token)) => {
                Event::LoggedIn(self.log_in_with_token(&target, token))
            }
            Command::LogInWithBrowser => Event::LoggedIn(self.log_in_with_browser(&target)),
            Command::LogOut => Event::LoggedOut(self.log_out()),
            Command::ChangeServer { url, keep_token } => {
                Event::ServerChanged(self.change_server(url, keep_token))
            }
            Command::LoadProjects {
                request,
                search,
                page,
            } => Event::Projects {
                request,
                page,
                result: load_projects(&target, &search, page),
            },
            Command::LoadScans { request, page } => Event::Scans {
                request,
                page,
                result: load_scans(&target, page),
            },
            Command::LoadCounts { epoch } => Event::Counts {
                epoch,
                result: load_counts(&target),
            },
            Command::LoadBuckets {
                request,
                group,
                status,
                grouping,
                scan_id,
                filters,
                page,
            } => {
                let asked = BucketsAsked {
                    group,
                    status,
                    grouping,
                    scan_id: scan_id.as_deref(),
                    narrowed: &filters,
                };
                let outside_sast = || self.outside_sast_by_file(request, &target, &asked);
                Event::Buckets {
                    request,
                    page,
                    result: load_buckets(&target, &asked, page, outside_sast),
                }
            }
            Command::LoadIssues {
                request,
                group,
                status,
                within,
                scan_id,
                filters,
                page,
            } => {
                if group.holds_code() {
                    let filters = code_filters(group, status, &filters, within.as_ref());
                    Event::Issues {
                        request,
                        page,
                        result: load_issues(&target, group, scan_id, &filters, page),
                    }
                } else {
                    let scan_id = scan_id.as_deref();
                    Event::Findings {
                        request,
                        page,
                        result: findings_page(
                            &target, group, status, scan_id, &filters, page, PAGE_SIZE,
                        ),
                    }
                }
            }
            Command::CountIssues {
                request,
                scan_id,
                family,
                status,
            } => {
                let _turn = self.counts.enter();
                let wanted = request >= self.newest_counts.load(Ordering::SeqCst);
                Event::Counted {
                    request,
                    counts: if wanted {
                        count_issues(&target, family, status, scan_id.as_deref())
                    } else {
                        Vec::new()
                    },
                }
            }
            Command::LoadIssue {
                id,
                generate_fix,
                after,
            } => {
                thread::sleep(after);
                let fetched = if generate_fix {
                    utils::api::get_issue_generating_fix(&target.url, &id)
                } else {
                    utils::api::get_issue(&target.url, &id)
                };
                Event::Issue {
                    id,
                    result: fetched
                        .map(|response| Box::new(response.issue))
                        .map_err(|e| e.to_string()),
                }
            }
            Command::ApplyFix(request) => Event::FixApplied {
                result: fix::apply_fix(&self.roots, &request),
                id: request.issue_id,
            },
            Command::RefreshCheckout => Event::Checkout(checkout()),
            Command::StartScan => Event::ScanFinished(self.run_scan(&target)),
            Command::StopScan | Command::CancelBrowserLogin | Command::UseProject(_) => {
                unreachable!("handled before a thread is spawned")
            }
        }
    }

    /// Check the token with the server, then work out which project the
    /// window is about.
    fn connect(&self, target: &Target) -> Result<String, Disconnected> {
        if target.token.is_empty() {
            return Err(Disconnected::SignedOut(None));
        }
        // A logout or a change of server since this began has taken the
        // token out of use, and this must not put it back.
        {
            let current = self.target.read().unwrap();
            if current.token != target.token || current.url != target.url {
                return Err(Disconnected::SignedOut(None));
            }
            utils::api::set_auth_token(&target.token);
        }
        token_is_accepted(&target.url)?;
        let selector = ProjectSelector {
            name: target.named_project.clone(),
            repo: None,
        };
        let project = utils::api::resolve_project(&target.url, &selector)
            .map_err(|e| Disconnected::Unreachable(e.to_string()))?
            .query_name;
        // A project chosen in the window since this began is the one to keep.
        let mut current = self.target.write().unwrap();
        if current.named_project == target.named_project {
            current.project = project.clone();
        }
        Ok(project)
    }

    /// Returns the hint of the token, once the server accepted it and it is
    /// saved. A token the server does not accept changes nothing.
    fn log_in_with_token(&self, target: &Target, token: String) -> Result<String, String> {
        utils::api::set_auth_token(&token);
        if let Err(refusal) = token_is_accepted(&target.url) {
            // Back to the token in use now, which a logout may have emptied.
            utils::api::set_auth_token(&self.target.read().unwrap().token);
            return Err(match refusal {
                Disconnected::SignedOut(_) => {
                    format!("{} did not accept that token.", target.url)
                }
                Disconnected::Unreachable(error) => {
                    format!("Could not check the token with {}: {}", target.url, error)
                }
            });
        }
        self.keep_login(&target.url, token)
    }

    fn log_in_with_browser(&self, target: &Target) -> Result<String, String> {
        let cancelled = Arc::new(AtomicBool::new(false));
        *self.login_cancelled.lock().unwrap() = cancelled.clone();
        let (port, address) =
            authorize::authorization_url(&target.url).map_err(|e| e.to_string())?;
        // The browser is opened once the port is listening: one that is
        // already signed in comes back at once.
        let code = authorize::wait_for_code(port, &cancelled, || {
            let _ = self.events.send(Event::LoginUrl(address.clone()));
            // When no browser opens, the address is on screen to open by hand.
            let _ = open::that(&address);
        })
        .map_err(|e| e.to_string())?;
        let token = utils::api::exchange_code_for_token(&target.url, &code)
            .map_err(|e| format!("The login did not complete: {e}"))?;
        if cancelled.load(Ordering::SeqCst) {
            return Err("The login was cancelled.".to_string());
        }
        self.keep_login(&target.url, token)
    }

    /// Save a token the server accepted, with the server it is for, and use
    /// it from now on.
    fn keep_login(&self, url: &str, token: String) -> Result<String, String> {
        // The token is for the server it was checked with. If the window has
        // moved to another one meanwhile, it must not be sent there.
        let mut target = self.target.write().unwrap();
        if target.url != url {
            utils::api::set_auth_token(&target.token);
            return Err("The server was changed during the login. Log in again.".to_string());
        }
        save_config(|config| {
            config.set_url(url.to_string())?;
            config.set_token(token.clone())
        })?;
        utils::api::set_auth_token(&token);
        let hint = token_hint(&token);
        target.token = token;
        Ok(hint)
    }

    fn log_out(&self) -> Result<(), String> {
        save_config(|config| config.set_token(String::new()))?;
        let mut target = self.target.write().unwrap();
        utils::api::set_auth_token("");
        target.token.clear();
        target.named_project = target.given_project.clone();
        Ok(())
    }

    /// Returns the server now in use. A saved token belongs to the server it
    /// was saved for, so it goes unless it is the environment's.
    fn change_server(&self, url: String, keep_token: bool) -> Result<String, String> {
        save_config(|config| {
            config.set_url(url.clone())?;
            if keep_token {
                return Ok(());
            }
            config.set_token(String::new())
        })?;
        let mut target = self.target.write().unwrap();
        target.url = url.clone();
        target.named_project = target.given_project.clone();
        if !keep_token {
            utils::api::set_auth_token("");
            target.token.clear();
        }
        Ok(url)
    }

    /// Run `corgea scan` to its end, sending what it prints a line at a time.
    fn run_scan(&self, target: &Target) -> Result<i32, String> {
        let corgea = std::env::current_exe()
            .map_err(|e| format!("Could not find the corgea executable: {e}"))?;
        // One pipe for both streams keeps their lines in the order written.
        let (output, writer) =
            std::io::pipe().map_err(|e| format!("Could not start the scan: {e}"))?;
        let errors = writer
            .try_clone()
            .map_err(|e| format!("Could not start the scan: {e}"))?;
        let mut command = std::process::Command::new(corgea);
        command
            .arg("scan")
            // The window's server and token, which may be newer than the
            // saved ones this process started with.
            .env("CORGEA_URL", &target.url)
            .env("CORGEA_TOKEN", &target.token)
            .stdin(Stdio::null())
            .stdout(writer)
            .stderr(errors);
        if let Some(name) = &target.named_project {
            command.args(["--project-name", name]);
        }
        let child = command
            .spawn()
            .map_err(|e| format!("Could not start the scan: {e}"))?;
        // The command holds the pipe's write ends; while it does, reading
        // never ends.
        drop(command);
        {
            let mut running = self.scan.child.lock().unwrap();
            let child = running.insert(child);
            // Asked to stop while the scan was being started.
            if self.scan.stopped.load(Ordering::SeqCst) {
                let _ = child.kill();
            }
        }

        for line in BufReader::new(output).split(b'\n') {
            let Ok(line) = line else { break };
            let _ = self
                .events
                .send(Event::ScanOutput(printable(&String::from_utf8_lossy(
                    &line,
                ))));
        }

        let child = self.scan.child.lock().unwrap().take();
        let status = match child {
            Some(mut child) => child
                .wait()
                .map_err(|e| format!("Lost track of the scan command: {e}"))?,
            None => return Err("Lost track of the scan command.".to_string()),
        };
        if self.scan.stopped.load(Ordering::SeqCst) {
            return Err(
                "Scan stopped. If it was already uploaded, it continues on Corgea.".to_string(),
            );
        }
        status
            .code()
            .ok_or_else(|| "The scan command was ended by a signal.".to_string())
    }

    fn stop_scan(&self) {
        // The lock orders this with a scan that is storing its child: it
        // either finds the child here, or sees the flag once it is stored.
        let mut running = self.scan.child.lock().unwrap();
        self.scan.stopped.store(true, Ordering::SeqCst);
        if let Some(child) = running.as_mut() {
            let _ = child.kill();
        }
    }
}

/// Ask the server whether it accepts the token in use.
fn token_is_accepted(url: &str) -> Result<(), Disconnected> {
    let refused = || {
        Disconnected::SignedOut(Some(
            "The server did not accept the saved token.".to_string(),
        ))
    };
    match utils::api::verify_token(url) {
        Ok(true) => Ok(()),
        Ok(false) => Err(refused()),
        Err(error) => {
            let answered = error
                .downcast_ref::<utils::api::StatusError>()
                .map(|answer| answer.0);
            let token_refused = matches!(
                answered,
                Some(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            );
            if token_refused {
                Err(refused())
            } else {
                Err(Disconnected::Unreachable(error.to_string()))
            }
        }
    }
}

/// Change the saved config and write it back.
fn save_config(change: impl FnOnce(&mut Config) -> std::io::Result<()>) -> Result<(), String> {
    let saved = Config::load().and_then(|mut config| change(&mut config));
    saved.map_err(|e| format!("Could not save ~/.corgea/config.toml: {e}"))
}

/// The end of a token, to tell one from another without showing it. A short
/// token shows nothing of itself.
pub fn token_hint(token: &str) -> String {
    let length = token.chars().count();
    if length < 12 {
        return String::new();
    }
    token.chars().skip(length - 4).collect()
}

fn load_projects(
    target: &Target,
    search: &str,
    page: u16,
) -> Result<Page<utils::api::ProjectSummary>, String> {
    let response = utils::api::list_projects(&target.url, search, page, PAGE_SIZE)
        .map_err(|e| e.to_string())?;
    Ok(Page {
        rows: response.projects,
        total_pages: response.total_pages.unwrap_or(1),
        total_rows: response.total_projects,
    })
}

fn load_scans(target: &Target, page: u16) -> Result<Page<utils::api::ScanResponse>, String> {
    let response = utils::api::query_scan_list(
        &target.url,
        Some(&target.project),
        Some(page),
        Some(PAGE_SIZE),
    )
    .map_err(|e| e.to_string())?;
    Ok(Page {
        rows: response.scans.unwrap_or_default(),
        total_pages: response.total_pages.unwrap_or(1),
        total_rows: None,
    })
}

/// What the server is asked for a code group's tab: the user's narrowing,
/// the tab's status, and the CWEs the group is made of.
fn code_filters(
    group: Group,
    status: &str,
    narrowed: &IssueFilters,
    within: Option<&BucketKey>,
) -> IssueFilters {
    let cwes: &[&str] = match group {
        Group::Secrets => &SECRETS_CWES,
        Group::LogicAuth => &LOGIC_AUTH_CWES,
        _ => &[],
    };
    let mut filters = IssueFilters {
        search: narrowed.search.clone(),
        urgencies: narrowed.urgencies.clone(),
        statuses: vec![status.to_string()],
        cwes: cwes.iter().map(|cwe| cwe.to_string()).collect(),
        file: None,
    };
    match within {
        // A category is one of the group's own CWEs.
        Some(BucketKey::Cwe(id)) => filters.cwes = vec![id.clone()],
        Some(BucketKey::File(path)) => filters.file = Some(path.clone()),
        None => {}
    }
    filters
}

/// Which categories or files are asked for.
struct BucketsAsked<'a> {
    group: Group,
    status: &'a str,
    grouping: IssueGrouping,
    scan_id: Option<&'a str>,
    narrowed: &'a IssueFilters,
}

fn groups_page(
    target: &Target,
    asked: &BucketsAsked,
    filters: &IssueFilters,
    page: u16,
) -> Result<IssueGroupsResponse, String> {
    let query = IssueGroupsQuery {
        project: &target.project,
        scan_id: asked.scan_id,
        quality: asked.group == Group::CodeQuality,
        grouping: asked.grouping,
        filters,
        page,
        page_size: BUCKETS_PAGE_SIZE,
    };
    utils::api::get_issue_groups(&target.url, &query).map_err(|e| findings_error(e.to_string()))
}

fn bucket_of(group: IssueGroup) -> Option<Bucket> {
    let by_urgency = group.breakdown.map(|breakdown| breakdown.by_urgency);
    let urgencies = URGENCIES.map(|(code, _)| {
        by_urgency
            .as_ref()
            .and_then(|counts| counts.get(code).copied())
            .unwrap_or(0)
    });
    let (key, name) = match (group.cwe, group.file) {
        (Some(cwe), _) => (BucketKey::Cwe(cwe.id), cwe.name.unwrap_or_default()),
        (None, Some(file)) => (BucketKey::File(file.path), String::new()),
        (None, None) => return None,
    };
    Some(Bucket {
        key,
        name,
        count: group.issue_count,
        urgencies,
    })
}

/// The secrets and the logic & auth issues `asked`'s filters leave, by what
/// `asked` groups by: one request for each hundred groups of them.
fn outside_sast_buckets(target: &Target, asked: &BucketsAsked) -> Result<Vec<Bucket>, String> {
    let mut filters = code_filters(Group::Sast, asked.status, asked.narrowed, None);
    filters.cwes = SECRETS_CWES
        .iter()
        .chain(&LOGIC_AUTH_CWES)
        .map(|cwe| cwe.to_string())
        .collect();
    let mut buckets = Vec::new();
    let mut page = 1;
    loop {
        let response = groups_page(target, asked, &filters, page)?;
        buckets.extend(response.groups.into_iter().filter_map(bucket_of));
        if u32::from(page) >= response.total_pages {
            return Ok(buckets);
        }
        page += 1;
    }
}

/// A bucket without the issues counted in `other`; None when none are left.
fn without(mut bucket: Bucket, other: Option<&Bucket>) -> Option<Bucket> {
    if let Some(other) = other {
        bucket.count = bucket.count.saturating_sub(other.count);
        for (left, taken) in bucket.urgencies.iter_mut().zip(other.urgencies) {
            *left = left.saturating_sub(taken);
        }
    }
    (bucket.count > 0).then_some(bucket)
}

fn load_buckets(
    target: &Target,
    asked: &BucketsAsked,
    page: u16,
    outside_sast_by_file: impl FnOnce() -> Result<ByFile, String>,
) -> Result<Page<Bucket>, String> {
    let filters = code_filters(asked.group, asked.status, asked.narrowed, None);
    let response = groups_page(target, asked, &filters, page)?;
    let mut rows: Vec<Bucket> = response.groups.into_iter().filter_map(bucket_of).collect();
    let mut total_rows = Some(response.total_groups);
    if asked.group == Group::Sast {
        // The server groups every security issue, so what belongs to the
        // other two groups is taken out here, and its total is not SAST's.
        total_rows = None;
        rows = match asked.grouping {
            IssueGrouping::Cwe => rows
                .into_iter()
                .filter(|bucket| !matches!(&bucket.key, BucketKey::Cwe(id) if outside_sast(id)))
                .collect(),
            IssueGrouping::FilePath => {
                let others = outside_sast_by_file()?;
                rows.into_iter()
                    .filter_map(|bucket| {
                        let other = match &bucket.key {
                            BucketKey::File(path) => others.get(path),
                            BucketKey::Cwe(_) => None,
                        };
                        without(bucket, other)
                    })
                    .collect()
            }
        };
    }
    Ok(Page {
        rows,
        total_pages: response.total_pages.max(1),
        total_rows,
    })
}

fn code_page(
    target: &Target,
    group: Group,
    scan_id: Option<String>,
    filters: &IssueFilters,
    page: u16,
    page_size: u16,
) -> Result<ProjectIssuesResponse, String> {
    let list = if group == Group::CodeQuality {
        utils::api::get_filtered_quality_issues
    } else {
        utils::api::get_filtered_scan_issues
    };
    list(
        &target.url,
        &target.project,
        page,
        page_size,
        scan_id,
        filters,
    )
    .map_err(|e| no_results_yet(e.to_string()))
}

/// The number a classification such as `CWE-089` names.
fn cwe_number(classification: &str) -> Option<u32> {
    let upper = classification.to_ascii_uppercase();
    let digits: String = upper
        .split("CWE-")
        .nth(1)?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// Whether a security issue belongs under Secrets or Logic & Auth, not SAST.
fn outside_sast(classification: &str) -> bool {
    let Some(number) = cwe_number(classification) else {
        return false;
    };
    SECRETS_CWES
        .iter()
        .chain(&LOGIC_AUTH_CWES)
        .any(|cwe| cwe_number(cwe) == Some(number))
}

fn load_issues(
    target: &Target,
    group: Group,
    scan_id: Option<String>,
    filters: &IssueFilters,
    page: u16,
) -> Result<Page<utils::api::Issue>, String> {
    let page_size = if group == Group::Sast {
        LARGEST_PAGE_SIZE
    } else {
        PAGE_SIZE
    };
    let response = code_page(target, group, scan_id, filters, page, page_size)?;
    let mut rows = response.issues.unwrap_or_default();
    let mut total_rows = response.total_issues;
    if group == Group::Sast {
        // The security listing cannot leave CWEs out, so the other two
        // groups' issues are dropped here, and its total is not SAST's.
        rows.retain(|issue| !outside_sast(&issue.classification.id));
        total_rows = None;
    }
    Ok(Page {
        rows,
        total_pages: response.total_pages.unwrap_or(1),
        total_rows,
    })
}

fn finding_filters(status: &str, narrowed: &IssueFilters) -> FindingFilters {
    let severity = |urgency: &String| {
        URGENCIES
            .iter()
            .find(|(code, _)| code == urgency)
            .map(|(_, name)| name.to_uppercase())
    };
    FindingFilters {
        search: narrowed.search.clone(),
        severities: narrowed.urgencies.iter().filter_map(severity).collect(),
        status: (!status.is_empty()).then(|| status.to_string()),
    }
}

/// A server from before it listed these findings answers 404; an unknown
/// project is told apart by its own answer.
fn findings_error(error: String) -> String {
    if error.contains("Project not found") {
        no_results_yet(error)
    } else if error.contains("404") {
        "This Corgea server does not list these findings.".to_string()
    } else {
        error
    }
}

fn findings_page(
    target: &Target,
    group: Group,
    status: &str,
    scan_id: Option<&str>,
    narrowed: &IssueFilters,
    page: u16,
    page_size: u16,
) -> Result<Page<Finding>, String> {
    let filters = finding_filters(status, narrowed);
    let (url, project) = (&target.url, &target.project);
    let found = if group == Group::Iac {
        utils::api::get_findings::<IacIssue>(
            url,
            FindingKind::Iac,
            project,
            scan_id,
            &filters,
            page,
            page_size,
        )
        .map(|response| Page {
            rows: response.issues.into_iter().map(iac_finding).collect(),
            total_pages: response.total_pages,
            total_rows: Some(response.total_issues),
        })
    } else {
        let kind = if group == Group::Container {
            FindingKind::Container
        } else {
            FindingKind::Dependencies
        };
        utils::api::get_findings::<SCAIssue>(url, kind, project, scan_id, &filters, page, page_size)
            .map(|response| Page {
                rows: response.issues.into_iter().map(package_finding).collect(),
                total_pages: response.total_pages,
                total_rows: Some(response.total_issues),
            })
    };
    found.map_err(|e| findings_error(e.to_string()))
}

/// The named values and headed paragraphs that have something in them.
fn filled(pairs: Vec<(&'static str, Option<String>)>) -> Vec<(&'static str, String)> {
    pairs
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?.trim().to_string())))
        .filter(|(_, value)| !value.is_empty())
        .collect()
}

fn package_finding(issue: SCAIssue) -> Finding {
    let package = [issue.package.name.clone(), issue.package.version.clone()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    let advisory = issue.cve.clone().filter(|cve| !cve.is_empty());
    let title = match (package.is_empty(), &advisory) {
        (false, Some(advisory)) => format!("{package} · {advisory}"),
        (false, None) => package.clone(),
        (true, _) => advisory
            .clone()
            .or(issue.description.clone())
            .unwrap_or_default(),
    };
    Finding {
        id: issue.id,
        severity: issue.severity.unwrap_or_default().to_uppercase(),
        title,
        place: issue.location.path,
        status: issue.status.flatten(),
        facts: filled(vec![
            ("Package", Some(package)),
            ("Ecosystem", issue.package.ecosystem),
            (
                "Fixed in",
                Some(
                    issue
                        .package
                        .fix_version
                        .filter(|version| !version.is_empty())
                        .unwrap_or_else(|| "no fixed version yet".to_string()),
                ),
            ),
            ("Advisory", advisory),
            ("Weakness", issue.classification),
        ]),
        text: filled(vec![
            ("Summary", issue.description),
            ("Details", issue.details),
        ]),
    }
}

fn iac_finding(issue: IacIssue) -> Finding {
    let path = issue.location.path.unwrap_or_default();
    let place = match issue.location.start_line {
        Some(line) => format!("{path}:{line}"),
        None => path,
    };
    Finding {
        id: issue.id,
        severity: issue.severity.unwrap_or_default().to_uppercase(),
        title: issue.title.or(issue.rule_id.clone()).unwrap_or_default(),
        place,
        status: None,
        facts: filled(vec![
            ("Rule", issue.rule_id),
            ("Provider", issue.provider),
            ("Service", issue.service),
            ("Type", issue.iac_type),
            ("More", issue.primary_url),
        ]),
        text: filled(vec![
            ("What is wrong", issue.description),
            ("Here", issue.message),
            ("How to fix it", issue.resolution),
        ]),
    }
}

/// How many findings each group of `family` has with `status`. A one-row
/// request each: the server's total is the count, without the findings.
fn count_issues(
    target: &Target,
    family: Family,
    status: &'static str,
    scan_id: Option<&str>,
) -> Vec<(Group, &'static str, Result<u32, String>)> {
    let nothing = IssueFilters::default();
    let code = |group: Group| {
        let filters = code_filters(group, status, &nothing, None);
        code_page(target, group, scan_id.map(str::to_string), &filters, 1, 1)?
            .total_issues
            .ok_or_else(|| "The server did not say how many issues there are.".to_string())
    };
    // The other two groups' counts in one request: their issues by CWE.
    let other_groups = || {
        let asked = BucketsAsked {
            group: Group::Sast,
            status,
            grouping: IssueGrouping::Cwe,
            scan_id,
            narrowed: &nothing,
        };
        let buckets = outside_sast_buckets(target, &asked)?;
        let count = |cwes: &[&str]| {
            buckets
                .iter()
                .filter(|bucket| {
                    matches!(&bucket.key, BucketKey::Cwe(id)
                        if cwes.iter().any(|cwe| cwe_number(cwe) == cwe_number(id)))
                })
                .map(|bucket| bucket.count)
                .sum::<u32>()
        };
        Ok::<_, String>((count(&LOGIC_AUTH_CWES), count(&SECRETS_CWES)))
    };
    let findings = |group: Group| {
        findings_page(target, group, status, scan_id, &nothing, 1, 1)
            .map(|page| page.total_rows.unwrap_or(0))
    };
    match family {
        Family::Code => {
            // Unnarrowed, the SAST request counts all three groups.
            let all = code(Group::Sast);
            let (logic, hardcoded) = match other_groups() {
                Ok((logic, hardcoded)) => (Ok(logic), Ok(hardcoded)),
                // A server from before it grouped issues: one request each.
                Err(_) => (code(Group::LogicAuth), code(Group::Secrets)),
            };
            let sast = match (&all, &logic, &hardcoded) {
                (Ok(all), Ok(logic), Ok(hardcoded)) => Ok(all.saturating_sub(logic + hardcoded)),
                _ => Err(all
                    .err()
                    .or(logic.clone().err())
                    .or(hardcoded.clone().err())
                    .unwrap_or_default()),
            };
            vec![
                (Group::Sast, status, sast),
                (Group::LogicAuth, status, logic),
                (Group::Secrets, status, hardcoded),
            ]
        }
        Family::CodeQuality => vec![(Group::CodeQuality, status, code(Group::CodeQuality))],
        Family::Dependencies => vec![(Group::Dependencies, status, findings(Group::Dependencies))],
        Family::Container => vec![(Group::Container, status, findings(Group::Container))],
        Family::Iac => vec![(Group::Iac, status, findings(Group::Iac))],
    }
}

/// One one-row request per urgency: the server's total for it is the
/// count, without fetching the issues.
fn load_counts(target: &Target) -> Result<[u32; 4], String> {
    let mut counts = [0; 4];
    for (count, (urgency, _)) in counts.iter_mut().zip(URGENCIES) {
        let filters = IssueFilters {
            urgencies: vec![urgency.to_string()],
            ..IssueFilters::default()
        };
        let response = utils::api::get_filtered_scan_issues(
            &target.url,
            &target.project,
            1,
            1,
            None,
            &filters,
        )
        .map_err(|e| no_results_yet(e.to_string()))?;
        *count = response
            .total_issues
            .ok_or("The server did not say how many issues there are.")?;
    }
    Ok(counts)
}

/// The issue listing answers an unknown project, and one never scanned, with
/// a bare 404; say what that means here.
fn no_results_yet(error: String) -> String {
    if error.contains("404") {
        "Corgea has no results for this project yet.".to_string()
    } else {
        error
    }
}

/// The branch and commit checked out in the current directory, when it is
/// inside a git repository with at least one commit.
pub fn checkout() -> Option<Checkout> {
    let repo = git2::Repository::discover(".").ok()?;
    let head = repo.head().ok()?;
    let branch = if head.is_branch() {
        // A branch can be named with escape sequences in it.
        head.shorthand().ok().map(printable)
    } else {
        None
    };
    let sha = head
        .peel_to_commit()
        .ok()
        .map(|commit| commit.id().to_string());
    Some(Checkout { branch, sha })
}

static ANSI_ESCAPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").unwrap());

/// Text from outside the window, made safe to place in it: a terminal acts on
/// escape sequences and control characters wherever they appear, so a line is
/// reduced to what it would have left on screen. Of text overwritten with
/// carriage returns, only the last version remains.
pub fn printable(text: &str) -> String {
    let text = text.trim_end_matches('\r');
    let text = text.rsplit('\r').next().unwrap_or(text);
    let mut shown = String::with_capacity(text.len());
    for c in ANSI_ESCAPE.replace_all(text, "").chars() {
        match c {
            '\t' => shown.push_str("    "),
            c if c.is_control() => {}
            c => shown.push(c),
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_connect_begun_before_a_logout_does_not_bring_its_token_back() {
        let (events, _window) = std::sync::mpsc::channel();
        let before = Target {
            url: "http://127.0.0.1:9".to_string(),
            token: "the-token-logged-out".to_string(),
            project: String::new(),
            named_project: None,
            given_project: None,
        };
        let logged_out = Target {
            token: String::new(),
            ..before.clone()
        };
        let jobs = Jobs::new(logged_out, Vec::new(), events);

        // It ends before the token is put in use or anything is sent.
        assert_eq!(jobs.connect(&before), Err(Disconnected::SignedOut(None)));
    }

    #[test]
    fn a_classification_names_its_cwe_however_it_is_written() {
        assert_eq!(cwe_number("CWE-89"), Some(89));
        assert_eq!(cwe_number("cwe-089: SQL Injection"), Some(89));
        assert_eq!(cwe_number("Hard-coded secret (CWE-798)"), Some(798));
        assert_eq!(cwe_number("complexity"), None);
        assert_eq!(cwe_number("CWE-"), None);
    }

    #[test]
    fn secrets_and_logic_issues_are_kept_out_of_sast() {
        assert!(outside_sast("CWE-798"));
        assert!(outside_sast("CWE-0862"));
        assert!(!outside_sast("CWE-89"));
        // Not CWE-79 because it starts like CWE-798, nor the other way round.
        assert!(!outside_sast("CWE-79"));
        assert!(!outside_sast("CWE-7980"));
        assert!(!outside_sast("no cwe at all"));
    }

    #[test]
    fn a_code_tab_asks_for_its_status_and_its_groups_cwes() {
        let narrowed = IssueFilters {
            search: "login".to_string(),
            urgencies: vec!["HI".to_string()],
            ..IssueFilters::default()
        };
        let secrets = code_filters(Group::Secrets, "fixed", &narrowed, None);
        assert_eq!(secrets.search, "login");
        assert_eq!(secrets.urgencies, vec!["HI"]);
        assert_eq!(secrets.statuses, vec!["fixed"]);
        assert_eq!(secrets.cwes, vec!["CWE-798"]);
        assert_eq!(
            code_filters(Group::LogicAuth, "open", &narrowed, None)
                .cwes
                .len(),
            6
        );
        // SAST is what is left of the listing, and code quality has its own.
        assert!(code_filters(Group::Sast, "open", &narrowed, None)
            .cwes
            .is_empty());
        assert!(code_filters(Group::CodeQuality, "open", &narrowed, None)
            .cwes
            .is_empty());
    }

    #[test]
    fn an_open_category_or_file_narrows_the_listing_to_it() {
        let nothing = IssueFilters::default();
        let category = BucketKey::Cwe("CWE-862".to_string());
        let filters = code_filters(Group::LogicAuth, "open", &nothing, Some(&category));
        assert_eq!(filters.cwes, vec!["CWE-862"]);
        assert_eq!(filters.file, None);

        let file = BucketKey::File("app/db.py".to_string());
        let filters = code_filters(Group::Secrets, "open", &nothing, Some(&file));
        assert_eq!(filters.cwes, vec!["CWE-798"]);
        assert_eq!(filters.file.as_deref(), Some("app/db.py"));
    }

    fn group(value: serde_json::Value) -> IssueGroup {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn a_group_of_issues_becomes_a_category_or_a_file() {
        let category = bucket_of(group(json!({
            "cwe": {"id": "CWE-89", "name": "SQL Injection"},
            "issue_count": 3,
            "breakdown": {"by_urgency": {"CR": 2, "LO": 1}}
        })))
        .unwrap();
        assert_eq!(category.key, BucketKey::Cwe("CWE-89".to_string()));
        assert_eq!(category.name, "SQL Injection");
        assert_eq!(category.count, 3);
        assert_eq!(category.urgencies, [2, 0, 0, 1]);

        let file = bucket_of(group(json!({
            "file": {"path": "app/db.py", "name": "db.py"},
            "issue_count": 1
        })))
        .unwrap();
        assert_eq!(file.key, BucketKey::File("app/db.py".to_string()));
        assert_eq!(file.urgencies, [0; 4]);

        assert_eq!(bucket_of(group(json!({"issue_count": 1}))), None);
    }

    #[test]
    fn a_files_sast_count_leaves_out_its_secrets_and_logic_issues() {
        let file = |count, urgencies| Bucket {
            key: BucketKey::File("app/settings.py".to_string()),
            name: String::new(),
            count,
            urgencies,
        };
        assert_eq!(
            without(file(5, [1, 2, 2, 0]), Some(&file(2, [1, 1, 0, 0]))),
            Some(file(3, [0, 1, 2, 0]))
        );
        assert_eq!(
            without(file(5, [1, 2, 2, 0]), None),
            Some(file(5, [1, 2, 2, 0]))
        );
        // A file with nothing but secrets is not a SAST file.
        assert_eq!(
            without(file(2, [2, 0, 0, 0]), Some(&file(2, [2, 0, 0, 0]))),
            None
        );
    }

    #[test]
    fn the_gate_lets_only_so_many_through_at_a_time() {
        use std::sync::atomic::AtomicUsize;
        let gate = Arc::new(Gate::new(2));
        let inside = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (gate, inside, most) = (gate.clone(), inside.clone(), most.clone());
                thread::spawn(move || {
                    let _turn = gate.enter();
                    let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(now, Ordering::SeqCst);
                    thread::sleep(std::time::Duration::from_millis(5));
                    inside.fetch_sub(1, Ordering::SeqCst);
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(most.load(Ordering::SeqCst), 2);
        assert_eq!(*gate.free.lock().unwrap(), 2);
    }

    #[test]
    fn a_findings_tab_asks_by_severity_name_and_status() {
        let narrowed = IssueFilters {
            search: "yaml".to_string(),
            urgencies: vec!["CR".to_string(), "ME".to_string()],
            ..IssueFilters::default()
        };
        assert_eq!(
            finding_filters("open", &narrowed),
            FindingFilters {
                search: "yaml".to_string(),
                severities: vec!["CRITICAL".to_string(), "MEDIUM".to_string()],
                status: Some("open".to_string()),
            }
        );
        assert_eq!(finding_filters("", &IssueFilters::default()).status, None);
    }

    #[test]
    fn a_dependency_finding_is_named_after_its_package_and_advisory() {
        let issue: SCAIssue = serde_json::from_value(json!({
            "id": "d1",
            "created_at": "2026-12-01T10:00:00Z",
            "description": "Unsafe loading.",
            "details": "",
            "severity": "critical",
            "classification": "CWE-20",
            "cve": "CVE-2020-14343",
            "status": "open",
            "package": {"name": "pyyaml", "version": "5.3", "ecosystem": "PyPI", "fix_version": null},
            "location": {"path": "requirements.txt"}
        }))
        .unwrap();
        let finding = package_finding(issue);
        assert_eq!(finding.title, "pyyaml 5.3 · CVE-2020-14343");
        assert_eq!(finding.severity, "CRITICAL");
        assert_eq!(finding.place, "requirements.txt");
        assert_eq!(finding.status.as_deref(), Some("open"));
        assert_eq!(
            finding.facts,
            vec![
                ("Package", "pyyaml 5.3".to_string()),
                ("Ecosystem", "PyPI".to_string()),
                ("Fixed in", "no fixed version yet".to_string()),
                ("Advisory", "CVE-2020-14343".to_string()),
                ("Weakness", "CWE-20".to_string()),
            ]
        );
        // An empty paragraph is left out.
        assert_eq!(
            finding.text,
            vec![("Summary", "Unsafe loading.".to_string())]
        );
    }

    #[test]
    fn a_dependency_finding_without_a_package_name_falls_back_on_its_advisory() {
        let issue: SCAIssue = serde_json::from_value(json!({
            "id": "d2",
            "created_at": "2026-12-01T10:00:00Z",
            "description": null,
            "details": null,
            "severity": null,
            "classification": null,
            "cve": "GHSA-aaaa",
            "package": {"name": null, "version": null, "ecosystem": null, "fix_version": "2.0"},
            "location": {"path": "Dockerfile"}
        }))
        .unwrap();
        let finding = package_finding(issue);
        assert_eq!(finding.title, "GHSA-aaaa");
        // A server from before it sent the status.
        assert_eq!(finding.status, None);
        assert_eq!(
            finding.facts,
            vec![
                ("Fixed in", "2.0".to_string()),
                ("Advisory", "GHSA-aaaa".to_string()),
            ]
        );
    }

    #[test]
    fn an_iac_finding_says_where_and_how_to_fix_it() {
        let issue: IacIssue = serde_json::from_value(json!({
            "id": "i1",
            "title": "S3 bucket allows public read",
            "description": "Anyone can read it.",
            "message": "Bucket 'assets' is public.",
            "resolution": "Make it private.",
            "severity": "HIGH",
            "rule_id": "AVD-AWS-0092",
            "provider": "AWS",
            "service": "s3",
            "iac_type": "terraform",
            "primary_url": null,
            "location": {"path": "infra/storage.tf", "start_line": 12, "end_line": 20}
        }))
        .unwrap();
        let finding = iac_finding(issue);
        assert_eq!(finding.title, "S3 bucket allows public read");
        assert_eq!(finding.place, "infra/storage.tf:12");
        assert_eq!(finding.status, None);
        assert_eq!(finding.facts[0], ("Rule", "AVD-AWS-0092".to_string()));
        assert_eq!(
            finding.text.last(),
            Some(&("How to fix it", "Make it private.".to_string()))
        );
    }

    #[test]
    fn a_findings_404_is_told_apart_from_a_project_never_scanned() {
        assert_eq!(
            findings_error("Project not found 404".to_string()),
            "Corgea has no results for this project yet."
        );
        assert_eq!(
            findings_error("Request failed with status: 404 Not Found".to_string()),
            "This Corgea server does not list these findings."
        );
        assert_eq!(findings_error("timed out".to_string()), "timed out");
    }

    #[test]
    fn printable_keeps_ordinary_text() {
        assert_eq!(
            printable("Scanning 12 files… done ✓"),
            "Scanning 12 files… done ✓"
        );
    }

    #[test]
    fn printable_drops_colors_and_control_characters() {
        assert_eq!(printable("\x1b[31mfailed\x1b[0m\x07"), "failed");
        assert_eq!(printable("a\x1b[2Kb\x1b[?25l"), "ab");
        assert_eq!(printable("\x1bcleared"), "cleared");
    }

    #[test]
    fn printable_shows_only_the_last_overwrite() {
        assert_eq!(printable("[==  ] 40%\r[====] 100%"), "[====] 100%");
        assert_eq!(printable("windows line\r"), "windows line");
    }

    #[test]
    fn printable_expands_tabs() {
        assert_eq!(printable("a\tb"), "a    b");
    }

    #[test]
    fn a_404_reads_as_no_results_yet() {
        assert_eq!(
            no_results_yet("Project not found 404".to_string()),
            "Corgea has no results for this project yet."
        );
        assert_eq!(
            no_results_yet("Request failed with status: 502".to_string()),
            "Request failed with status: 502"
        );
    }
}
