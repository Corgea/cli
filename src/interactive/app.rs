//! What the interactive window holds and how keys and results change it.
//!
//! Nothing here touches the terminal, the network or the disk. A key or a
//! result goes in, the state changes, and the work it calls for comes back as
//! [`Command`]s for `jobs` to run; their results return as [`Event`]s.
//!
//! The window is a stack of screens over a home menu: Enter opens what is
//! selected and Esc goes back. A question or a text box is a [`Modal`] over
//! the screen that asked.

use super::fix::{AppliedFix, FixRequest};
use crate::scanners::summary::Severity;
use crate::utils::api::{Issue, IssueFilters, IssueGrouping, ProjectSummary, ScanResponse};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::TableState;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// Urgency codes the server filters on, most urgent first, and their names.
/// How the issues of a group in code are listed: all of them, or gathered
/// by weakness category or by file, as the web app's Category and File views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    All,
    Category,
    File,
}

impl View {
    pub const ALL: [View; 3] = [View::All, View::Category, View::File];

    pub fn label(self) -> &'static str {
        match self {
            View::All => "All",
            View::Category => "Category",
            View::File => "File",
        }
    }

    fn grouping(self) -> Option<IssueGrouping> {
        match self {
            View::All => None,
            View::Category => Some(IssueGrouping::Cwe),
            View::File => Some(IssueGrouping::FilePath),
        }
    }

    fn next(self) -> View {
        match self {
            View::All => View::Category,
            View::Category => View::File,
            View::File => View::All,
        }
    }
}

/// What the issues gathered in a bucket share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BucketKey {
    /// A CWE id such as `CWE-89`.
    Cwe(String),
    /// A file path.
    File(String),
}

/// The issues of one category or of one file, counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bucket {
    pub key: BucketKey,
    /// The name of the category; empty for a file.
    pub name: String,
    pub count: u32,
    /// How many of them have each urgency, in the order of `URGENCIES`.
    pub urgencies: [u32; 4],
}

/// The urgencies of a code issue, as (the server's code, the name).
pub const URGENCIES: [(&str, &str); 4] = [
    (Severity::Critical.code(), Severity::Critical.label()),
    (Severity::High.code(), Severity::High.label()),
    (Severity::Medium.code(), Severity::Medium.label()),
    (Severity::Low.code(), Severity::Low.label()),
];

/// The statuses of a code issue and their names, in the order the web app's
/// status buttons have.
const CODE_STATUSES: [(&str, &str); 6] = [
    ("open", "Open"),
    ("fixed", "Fixed"),
    ("false_positive", "False positive"),
    ("accepted_risk", "Accepted risk"),
    ("fix_in_progress", "Fix in progress"),
    ("duplicate", "Duplicate"),
];

/// The statuses of a dependency or container finding.
const PACKAGE_STATUSES: [(&str, &str); 5] = [
    ("open", "Open"),
    ("fixed", "Fixed"),
    ("false_positive", "False positive"),
    ("accepted_risk", "Accepted risk"),
    ("duplicate", "Duplicate"),
];

/// The API lists IaC findings without a status, so they have one tab.
const NO_STATUSES: [(&str, &str); 1] = [("", "All")];

/// The CWEs the web app files under Secrets and under Logic & Auth; every
/// other security issue is SAST (doghouse `heeler/constants.py`).
pub const SECRETS_CWES: [&str; 1] = ["CWE-798"];
pub const LOGIC_AUTH_CWES: [&str; 6] = [
    "CWE-639", "CWE-862", "CWE-306", "CWE-284", "CWE-287", "CWE-285",
];

/// The groups a scan's findings are filed under: the web app's scan tabs, in
/// its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Group {
    Sast,
    LogicAuth,
    Secrets,
    Container,
    Dependencies,
    CodeQuality,
    Iac,
}

impl Group {
    pub const ALL: [Group; 7] = [
        Group::Sast,
        Group::LogicAuth,
        Group::Secrets,
        Group::Container,
        Group::Dependencies,
        Group::CodeQuality,
        Group::Iac,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Group::Sast => "SAST",
            Group::LogicAuth => "Logic & Auth",
            Group::Secrets => "Secrets",
            Group::Container => "Container",
            Group::Dependencies => "Dependencies",
            Group::CodeQuality => "Code Quality",
            Group::Iac => "IaC",
        }
    }

    /// The status tabs under the group, as (the server's code, the name).
    pub fn statuses(self) -> &'static [(&'static str, &'static str)] {
        match self.family() {
            Family::Code | Family::CodeQuality => &CODE_STATUSES,
            Family::Dependencies | Family::Container => &PACKAGE_STATUSES,
            Family::Iac => &NO_STATUSES,
        }
    }

    pub fn family(self) -> Family {
        match self {
            Group::Sast | Group::LogicAuth | Group::Secrets => Family::Code,
            Group::CodeQuality => Family::CodeQuality,
            Group::Dependencies => Family::Dependencies,
            Group::Container => Family::Container,
            Group::Iac => Family::Iac,
        }
    }

    /// Its findings are issues in code, which can have a fix to apply.
    pub fn holds_code(self) -> bool {
        matches!(self.family(), Family::Code | Family::CodeQuality)
    }
}

/// Groups the server lists and counts together: the three security groups
/// come from one listing, told apart by CWE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    Code,
    CodeQuality,
    Dependencies,
    Container,
    Iac,
}

/// A dependency, container or IaC finding. Its listing carries all there is
/// to show of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    /// `CRITICAL`, `HIGH`, `MEDIUM` or `LOW`.
    pub severity: String,
    pub title: String,
    /// The file it was found in, with the line when there is one.
    pub place: String,
    pub status: Option<String>,
    /// Named values, such as the package and the version that fixes it.
    pub facts: Vec<(&'static str, String)>,
    /// Headed paragraphs, such as the description.
    pub text: Vec<(&'static str, String)>,
}

/// How long to wait before asking again for a fix that is being generated.
pub const FIX_POLL_INTERVAL: Duration = Duration::from_secs(3);
/// How many times in a row an issue is re-read for its fix: five minutes.
/// A fix that takes longer is checked for again when the issue is reselected.
const MOST_FIX_POLLS: u16 = 100;

/// How long the selection rests on an issue before its details are fetched,
/// so that moving down a list does not fetch every issue passed on the way.
pub const PREVIEW_DELAY: Duration = Duration::from_millis(150);

/// A list fetches its next page when the selection is this close to the end.
const LOAD_AHEAD_ROWS: usize = 5;
/// How many pages in a row are fetched unasked to fill a list that has rows
/// taken out of its pages. More are fetched as the user moves down it.
const MOST_FILLS: u8 = 4;

/// Lines of scan output kept; older ones are dropped.
const SCAN_OUTPUT_LIMIT: usize = 5000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkout {
    pub branch: Option<String>,
    pub sha: Option<String>,
}

/// What the window is about.
#[derive(Debug, Clone)]
pub struct Context {
    /// Empty until the server has been reached and the project worked out.
    pub project: String,
    pub server: String,
    pub directory: String,
    pub checkout: Option<Checkout>,
    /// The last characters of the token in use, which may be none of them;
    /// None when there is no token.
    pub token_hint: Option<String>,
    /// CORGEA_URL decides the server, over the saved one.
    pub server_from_env: bool,
    /// CORGEA_TOKEN decides the token, over the saved one.
    pub token_from_env: bool,
}

/// Where the window stands with the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Connection {
    Connecting,
    /// No token, or one the server refused, with what the server made of it.
    SignedOut(Option<String>),
    Unreachable(String),
    Ready,
}

/// Why connecting did not end with a project to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disconnected {
    SignedOut(Option<String>),
    Unreachable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Home,
    /// The issue list, with the selected issue and its fix below it.
    Issues,
    /// The selected issue alone, to read all of it.
    Issue,
    Scans,
    ScanRun,
    Settings,
    Projects,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeItem {
    ReviewIssues,
    RunScan,
    ScanHistory,
    SwitchProject,
    LogInWithBrowser,
    LogInWithToken,
    TryAgain,
    Settings,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsItem {
    ChangeServer,
    LogInWithBrowser,
    LogInWithToken,
    LogOut,
    SwitchProject,
}

impl SettingsItem {
    pub const ALL: [SettingsItem; 5] = [
        SettingsItem::ChangeServer,
        SettingsItem::LogInWithBrowser,
        SettingsItem::LogInWithToken,
        SettingsItem::LogOut,
        SettingsItem::SwitchProject,
    ];
}

/// A token on its way to be checked. Not shown anywhere, `{:?}` included.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    /// Check the token against the server and work out the project.
    Connect {
        epoch: u64,
    },
    LogInWithToken(Secret),
    LogInWithBrowser,
    CancelBrowserLogin,
    LogOut,
    ChangeServer {
        url: String,
        /// The token is the environment's, not one saved for the old server.
        keep_token: bool,
    },
    /// Show this project from now on, and scan under its name.
    UseProject(String),
    LoadProjects {
        request: u64,
        search: String,
        page: u16,
    },
    LoadScans {
        request: u64,
        page: u16,
    },
    LoadCounts {
        epoch: u64,
    },
    /// One page of a group's findings with a status: `scan_id`'s, or the
    /// latest scan's. Code groups answer with `Event::Issues`, the others
    /// with `Event::Findings`.
    LoadIssues {
        request: u64,
        group: Group,
        /// Empty for a group without statuses.
        status: &'static str,
        /// The category or the file the issues are of, when one is open.
        within: Option<BucketKey>,
        scan_id: Option<String>,
        /// The search and the urgencies the user narrowed the list to.
        filters: IssueFilters,
        page: u16,
    },
    /// One page of the categories or the files a code group's issues with a
    /// status are in.
    LoadBuckets {
        request: u64,
        group: Group,
        status: &'static str,
        grouping: IssueGrouping,
        scan_id: Option<String>,
        filters: IssueFilters,
        page: u16,
    },
    /// How many findings of each of a family's groups have a status.
    CountIssues {
        request: u64,
        scan_id: Option<String>,
        family: Family,
        status: &'static str,
    },
    LoadIssue {
        id: String,
        generate_fix: bool,
        after: Duration,
    },
    ApplyFix(FixRequest),
    RefreshCheckout,
    StartScan,
    StopScan,
}

pub struct Page<T> {
    pub rows: Vec<T>,
    pub total_pages: u32,
    pub total_rows: Option<u32>,
}

pub enum Event {
    /// The project to show, once the server accepted the token.
    Connected {
        epoch: u64,
        result: Result<String, Disconnected>,
    },
    /// The address the browser login waits on, to show while it does.
    LoginUrl(String),
    /// The hint of the token now in use.
    LoggedIn(Result<String, String>),
    LoggedOut(Result<(), String>),
    /// The server now in use.
    ServerChanged(Result<String, String>),
    Projects {
        request: u64,
        page: u16,
        result: Result<Page<ProjectSummary>, String>,
    },
    Scans {
        request: u64,
        page: u16,
        result: Result<Page<ScanResponse>, String>,
    },
    /// Issues of the project's latest scan per urgency, in `URGENCIES` order.
    Counts {
        epoch: u64,
        result: Result<[u32; 4], String>,
    },
    Issues {
        request: u64,
        page: u16,
        result: Result<Page<Issue>, String>,
    },
    Findings {
        request: u64,
        page: u16,
        result: Result<Page<Finding>, String>,
    },
    Buckets {
        request: u64,
        page: u16,
        result: Result<Page<Bucket>, String>,
    },
    /// The count of a group's findings with a status, or why it is unknown.
    Counted {
        request: u64,
        counts: Vec<(Group, &'static str, Result<u32, String>)>,
    },
    Issue {
        id: String,
        result: Result<Box<Issue>, String>,
    },
    FixApplied {
        id: String,
        result: Result<AppliedFix, String>,
    },
    Checkout(Option<Checkout>),
    ScanOutput(String),
    /// The scan command's exit code, or why it could not be run or waited for.
    ScanFinished(Result<i32, String>),
}

/// A list that arrives a page at a time.
pub struct Paged<T> {
    pub rows: Vec<T>,
    pub table: TableState,
    pub total_rows: Option<u32>,
    pub loading: bool,
    pub error: Option<String>,
    /// The page after the ones loaded, when there is one.
    pub next_page: Option<u16>,
    /// Counts reloads, so a page of an earlier load is recognised and dropped.
    request: u64,
}

impl<T> Paged<T> {
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            table: TableState::default(),
            total_rows: None,
            loading: false,
            error: None,
            next_page: None,
            request: 0,
        }
    }

    /// Empty the list; a page still on its way to it is dropped on arrival.
    fn clear(&mut self) {
        self.request += 1;
        self.rows.clear();
        self.table = TableState::default();
        self.total_rows = None;
        self.loading = false;
        self.error = None;
        self.next_page = None;
    }

    /// Empty the list for a fresh load and return the load's number.
    fn restart(&mut self) -> u64 {
        self.clear();
        self.loading = true;
        self.request
    }

    /// Take in a page. Returns the error of a page after the first: the
    /// list keeps showing the rows it has, so the view has no room for it.
    fn receive(
        &mut self,
        request: u64,
        page: u16,
        result: Result<Page<T>, String>,
    ) -> Option<String> {
        if request != self.request {
            return None;
        }
        self.loading = false;
        match result {
            Ok(mut received) => {
                self.rows.append(&mut received.rows);
                self.total_rows = received.total_rows;
                self.next_page = (u32::from(page) < received.total_pages).then_some(page + 1);
                self.error = None;
                if self.table.selected().is_none() && !self.rows.is_empty() {
                    self.table.select(Some(0));
                }
                None
            }
            Err(error) => {
                self.error = Some(error.clone());
                (!self.rows.is_empty()).then_some(error)
            }
        }
    }

    pub fn selected(&self) -> Option<&T> {
        self.rows.get(self.table.selected()?)
    }

    fn select(&mut self, index: usize) {
        if !self.rows.is_empty() {
            self.table.select(Some(index.min(self.rows.len() - 1)));
        }
    }

    fn move_by(&mut self, by: isize) {
        let current = self.table.selected().unwrap_or(0);
        self.select(current.saturating_add_signed(by));
    }

    /// The page to fetch now, if the selection has come near the end of what
    /// is loaded and there is more.
    fn page_to_load(&mut self) -> Option<(u64, u16)> {
        let selected = self.table.selected()?;
        let near_end = selected + LOAD_AHEAD_ROWS >= self.rows.len();
        if self.loading || !near_end {
            return None;
        }
        let page = self.next_page?;
        self.loading = true;
        Some((self.request, page))
    }

    /// The page to fetch now when the list holds fewer than `rows` rows and
    /// there is more: a page can arrive with rows left out of it.
    fn page_to_fill(&mut self, rows: usize) -> Option<(u64, u16)> {
        if self.loading || self.rows.len() >= rows {
            return None;
        }
        let page = self.next_page?;
        self.loading = true;
        Some((self.request, page))
    }

    /// Up, down, page and home/end keys. True when the key moved the list.
    fn navigate(&mut self, key: KeyCode, page_rows: usize) -> bool {
        let page = page_rows.max(1) as isize;
        match key {
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::PageUp => self.move_by(-page),
            KeyCode::PageDown => self.move_by(page),
            KeyCode::Home => self.select(0),
            KeyCode::End => self.select(usize::MAX),
            _ => return false,
        }
        true
    }
}

/// Move a menu's cursor with the arrow keys, going round at either end. True
/// when the key was one that moves it.
fn step(cursor: &mut usize, count: usize, key: KeyCode) -> bool {
    let count = count.max(1);
    match key {
        KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => {
            *cursor = (*cursor + count - 1) % count
        }
        KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => *cursor = (*cursor + 1) % count,
        KeyCode::Home => *cursor = 0,
        KeyCode::End => *cursor = count - 1,
        _ => return false,
    }
    true
}

pub enum Counts {
    Loading,
    Ready([u32; 4]),
    Failed(String),
}

/// A scan whose issues are listed in place of the latest scan's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRef {
    pub id: String,
    pub label: String,
}

pub enum Loaded<T> {
    Loading,
    Ready(T),
    Failed(String),
}

/// What is known of one issue beyond its row in the list.
pub struct Detail {
    pub issue: Loaded<Box<Issue>>,
    pub scroll: usize,
    /// A fix is being generated and the issue is re-read until it is there.
    pub generating: bool,
    /// The user asked for the fix now being generated.
    asked_for_fix: bool,
    /// A request for the issue is on its way.
    pending: bool,
    /// The times in a row the issue was re-read for its fix.
    polls: u16,
    pub applying: bool,
    pub applied: Option<Result<AppliedFix, String>>,
    /// Why there is no fix, once asking for one did not produce it.
    pub fix_note: Option<String>,
}

impl Detail {
    fn loading() -> Self {
        Self {
            issue: Loaded::Loading,
            scroll: 0,
            generating: false,
            asked_for_fix: false,
            pending: false,
            polls: 0,
            applying: false,
            applied: None,
            fix_note: None,
        }
    }

    /// The fix patch, when the issue has one that changes something.
    pub fn diff(&self) -> Option<&str> {
        let Loaded::Ready(issue) = &self.issue else {
            return None;
        };
        let diff = issue
            .auto_fix_suggestion
            .as_ref()?
            .patch
            .as_ref()?
            .diff
            .as_str();
        (!diff.trim().is_empty()).then_some(diff)
    }

    pub fn fix_status(&self) -> Option<&str> {
        let Loaded::Ready(issue) = &self.issue else {
            return None;
        };
        Some(issue.auto_fix_suggestion.as_ref()?.status.as_str())
    }

    /// Whether asking the server to generate a fix could produce one: there
    /// is none, none is on its way, and nothing rules the issue out.
    pub fn can_generate_fix(&self) -> bool {
        self.diff().is_none()
            && !self.generating
            && matches!(self.fix_status(), Some("no_fix" | "fix_available"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterForm {
    pub draft: IssueFilters,
    /// 0 is the search box, then one per urgency.
    pub cursor: usize,
}

impl FilterForm {
    pub const FIELDS: usize = 1 + URGENCIES.len();

    fn toggle_at_cursor(&mut self) {
        let toggle = |values: &mut Vec<String>, value: &str| match values
            .iter()
            .position(|existing| existing == value)
        {
            Some(index) => {
                values.remove(index);
            }
            None => values.push(value.to_string()),
        };
        let urgency = self
            .cursor
            .checked_sub(1)
            .and_then(|index| URGENCIES.get(index));
        if let Some((code, _)) = urgency {
            toggle(&mut self.draft.urgencies, code);
        }
    }
}

/// Something the window asks before doing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    ApplyFix,
    RunScan,
    /// Quitting while a scan command is still running.
    Quit,
    LogOut,
    /// Moving to the server at this address.
    ChangeServer(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    ApplyFix { commit: bool },
    StartScan,
    ShowScanOutput,
    Quit,
    LogOut,
    ChangeServer,
    No,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    ServerUrl,
    Token,
    ProjectSearch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modal {
    Filter(FilterForm),
    Ask {
        question: Question,
        cursor: usize,
    },
    Input {
        field: Field,
        text: String,
    },
    /// Waiting for the login in the browser, at this address once known.
    BrowserLogin {
        url: Option<String>,
    },
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    Info,
    Success,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub kind: NoticeKind,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanState {
    Idle,
    Running,
    Finished(Result<i32, String>),
}

pub struct ScanRun {
    pub state: ScanState,
    pub lines: Vec<String>,
    /// First row shown, or None to keep the newest output in view. Rows are
    /// the lines as wrapped to the window, which the view counts.
    pub top: Option<usize>,
    /// The first row shown when the newest output is in view, as last drawn.
    pub newest_top: usize,
}

impl ScanRun {
    fn new(state: ScanState) -> Self {
        Self {
            state,
            lines: Vec::new(),
            top: None,
            newest_top: 0,
        }
    }
}

pub struct App {
    pub context: Context,
    pub connection: Connection,
    /// Counts connections and project switches, so that an answer about an
    /// earlier one is recognised and dropped.
    epoch: u64,
    /// The screens opened over the home menu, the one in view last.
    screens: Vec<Screen>,
    pub home_cursor: usize,
    /// The menu entry the cursor was put on. The menu changes with what is
    /// known, and the cursor stays on the entry, not on its place.
    home_choice: Option<HomeItem>,
    pub settings_cursor: usize,
    pub scans: Paged<ScanResponse>,
    pub counts: Counts,
    /// The group whose findings are listed, and the status tab each group
    /// was left on.
    pub group: Group,
    status_tabs: HashMap<Group, usize>,
    /// The list of a code group; `findings` is the list of the others.
    pub issues: Paged<Issue>,
    pub findings: Paged<Finding>,
    pub finding_scroll: usize,
    /// The pages fetched to fill the list since the user last pressed a key.
    fills: u8,
    pub view: View,
    /// The categories or files of the open group, when the view gathers.
    pub buckets: Paged<Bucket>,
    /// The category or file whose issues are listed.
    pub bucket: Option<Bucket>,
    /// How many findings a group has with a status, once the server said.
    pub tab_counts: HashMap<(Group, &'static str), Result<u32, String>>,
    /// The counts asked for, so that none is asked for twice.
    counts_asked: HashSet<(Family, &'static str)>,
    /// Counts the times the counts were dropped, to drop a late answer.
    counts_request: u64,
    /// None lists the issues of the project's latest scan.
    pub issues_scan: Option<ScanRef>,
    /// The search and the urgencies the list is narrowed to.
    pub filters: IssueFilters,
    /// Issues read in full, by id.
    pub details: HashMap<String, Detail>,
    /// The issue to read in full once the selection has rested on it, and
    /// since when it has.
    wanted: Option<(String, Option<Instant>)>,
    pub projects: Paged<ProjectSummary>,
    pub project_search: String,
    pub modal: Option<Modal>,
    pub scan_run: ScanRun,
    pub notice: Option<Notice>,
    /// Issues whose fix was applied in this session.
    pub applied: HashSet<String>,
    /// The browser login was given up, so its failure is no news.
    login_cancelled: bool,
    pub quit: bool,
    /// Rows the list in view shows, as last drawn: what a page key moves by.
    pub page_rows: usize,
}

impl App {
    pub fn new(context: Context) -> (Self, Vec<Command>) {
        let mut app = Self {
            context,
            connection: Connection::Connecting,
            epoch: 0,
            screens: Vec::new(),
            home_cursor: 0,
            home_choice: None,
            settings_cursor: 0,
            scans: Paged::new(),
            counts: Counts::Loading,
            group: Group::Sast,
            status_tabs: HashMap::new(),
            issues: Paged::new(),
            findings: Paged::new(),
            finding_scroll: 0,
            fills: 0,
            view: View::All,
            buckets: Paged::new(),
            bucket: None,
            tab_counts: HashMap::new(),
            counts_asked: HashSet::new(),
            counts_request: 0,
            issues_scan: None,
            filters: IssueFilters::default(),
            details: HashMap::new(),
            wanted: None,
            projects: Paged::new(),
            project_search: String::new(),
            modal: None,
            scan_run: ScanRun::new(ScanState::Idle),
            notice: None,
            applied: HashSet::new(),
            login_cancelled: false,
            quit: false,
            page_rows: 10,
        };
        let commands = app.connect();
        (app, commands)
    }

    pub fn screen(&self) -> Screen {
        self.screens.last().copied().unwrap_or(Screen::Home)
    }

    fn open(&mut self, screen: Screen) {
        if self.screen() != screen {
            self.screens.push(screen);
        }
    }

    pub fn scan_is_running(&self) -> bool {
        self.scan_run.state == ScanState::Running
    }

    /// The project was looked up and Corgea holds no scan of it.
    pub fn has_no_scans(&self) -> bool {
        self.connection == Connection::Ready
            && !self.scans.loading
            && self.scans.rows.is_empty()
            && self.scans.error.is_none()
    }

    /// What the home menu offers, which follows from where things stand.
    pub fn home_items(&self) -> Vec<HomeItem> {
        match &self.connection {
            Connection::Connecting => vec![HomeItem::Settings, HomeItem::Quit],
            Connection::SignedOut(_) => vec![
                HomeItem::LogInWithBrowser,
                HomeItem::LogInWithToken,
                HomeItem::Settings,
                HomeItem::Quit,
            ],
            Connection::Unreachable(_) => {
                vec![HomeItem::TryAgain, HomeItem::Settings, HomeItem::Quit]
            }
            Connection::Ready if self.has_no_scans() => vec![
                HomeItem::RunScan,
                HomeItem::SwitchProject,
                HomeItem::Settings,
                HomeItem::Quit,
            ],
            Connection::Ready => vec![
                HomeItem::ReviewIssues,
                HomeItem::RunScan,
                HomeItem::ScanHistory,
                HomeItem::SwitchProject,
                HomeItem::Settings,
                HomeItem::Quit,
            ],
        }
    }

    /// The answers a question offers, the one it suggests first and the one
    /// that changes nothing last.
    pub fn answers(&self, question: &Question) -> Vec<(&'static str, Answer)> {
        match question {
            Question::ApplyFix if self.context.checkout.is_some() => vec![
                ("Yes, apply and commit", Answer::ApplyFix { commit: true }),
                (
                    "Apply without committing",
                    Answer::ApplyFix { commit: false },
                ),
                ("No, go back", Answer::No),
            ],
            // Outside a git checkout there is nothing to commit to; asking
            // for the commit lets the outcome say so.
            Question::ApplyFix => vec![
                ("Yes, apply the fix", Answer::ApplyFix { commit: true }),
                ("No, go back", Answer::No),
            ],
            Question::RunScan => {
                let mut answers = vec![("Yes, scan this directory", Answer::StartScan)];
                if !self.scan_run.lines.is_empty() {
                    answers.push(("Show the last run's output", Answer::ShowScanOutput));
                }
                answers.push(("No, go back", Answer::No));
                answers
            }
            Question::Quit => vec![
                ("Yes, quit and stop the scan", Answer::Quit),
                ("No, stay", Answer::No),
            ],
            Question::LogOut => vec![
                ("Yes, log out", Answer::LogOut),
                ("No, stay signed in", Answer::No),
            ],
            Question::ChangeServer(_) => vec![
                ("Yes, change the server", Answer::ChangeServer),
                ("No, keep the current one", Answer::No),
            ],
        }
    }

    /// The id of the issue the screen in view is about.
    fn focus(&self) -> Option<String> {
        if !matches!(self.screen(), Screen::Issues | Screen::Issue) || !self.group.holds_code() {
            return None;
        }
        self.issues.selected().map(|issue| issue.id.clone())
    }

    /// True when the list is of categories or files, not of issues.
    pub fn lists_buckets(&self) -> bool {
        self.view != View::All && self.group.holds_code() && self.bucket.is_none()
    }

    /// Which of the group's status tabs is open.
    pub fn status_index(&self) -> usize {
        self.status_tabs.get(&self.group).copied().unwrap_or(0)
    }

    /// The server's code of the status tab that is open.
    fn status(&self) -> &'static str {
        self.group.statuses()[self.status_index()].0
    }

    /// How many findings `group` has with `status`: None until it is known.
    pub fn tab_count(&self, group: Group, status: &'static str) -> Option<&Result<u32, String>> {
        self.tab_counts.get(&(group, status))
    }

    /// Ask for the counts the tabs in view show and that were not asked for:
    /// every group's first status, and each status of the open group.
    fn count_commands(&mut self) -> Vec<Command> {
        let scan_id = self.issues_scan.as_ref().map(|scan| scan.id.clone());
        let first = Group::ALL.map(|group| (group.family(), group.statuses()[0].0));
        let open_group = self
            .group
            .statuses()
            .iter()
            .map(|(status, _)| (self.group.family(), *status));
        let mut commands = Vec::new();
        for (family, status) in first.into_iter().chain(open_group) {
            if self.counts_asked.insert((family, status)) {
                commands.push(Command::CountIssues {
                    request: self.counts_request,
                    scan_id: scan_id.clone(),
                    family,
                    status,
                });
            }
        }
        commands
    }

    /// Forget the counts: an answer still on its way is dropped.
    fn drop_counts(&mut self) {
        self.counts_request += 1;
        self.tab_counts.clear();
        self.counts_asked.clear();
    }

    /// Open the group `by` tabs along, going round at either end.
    fn switch_group(&mut self, by: isize) -> Vec<Command> {
        let count = Group::ALL.len() as isize;
        let current = Group::ALL
            .iter()
            .position(|group| *group == self.group)
            .unwrap_or(0) as isize;
        self.group = Group::ALL[(current + by).rem_euclid(count) as usize];
        let mut commands = vec![self.reload_listing()];
        commands.extend(self.count_commands());
        commands
    }

    /// Open the status tab `by` along, going round at either end.
    fn switch_status(&mut self, by: isize) -> Vec<Command> {
        let count = self.group.statuses().len() as isize;
        if count < 2 {
            return Vec::new();
        }
        let next = (self.status_index() as isize + by).rem_euclid(count) as usize;
        self.status_tabs.insert(self.group, next);
        vec![self.reload_listing()]
    }

    pub fn focused_detail(&self) -> Option<&Detail> {
        self.details.get(&self.focus()?)
    }

    /// Start over with the server: nothing loaded before is kept.
    fn connect(&mut self) -> Vec<Command> {
        self.epoch += 1;
        self.connection = Connection::Connecting;
        self.clear_data();
        vec![
            Command::Connect { epoch: self.epoch },
            Command::RefreshCheckout,
        ]
    }

    fn clear_data(&mut self) {
        self.scans.clear();
        self.issues.clear();
        self.findings.clear();
        self.buckets.clear();
        self.bucket = None;
        self.projects.clear();
        self.counts = Counts::Loading;
        self.drop_counts();
        self.group = Group::Sast;
        self.status_tabs.clear();
        self.issues_scan = None;
        self.details.clear();
        self.wanted = None;
        self.home_cursor = 0;
        self.home_choice = None;
        // A search or a severity is about the project it was typed for, and
        // so is the record of the fixes applied.
        self.filters = IssueFilters::default();
        self.applied.clear();
    }

    fn load_project(&mut self) -> Vec<Command> {
        self.counts = Counts::Loading;
        let mut commands = vec![
            self.reload_scans(),
            Command::LoadCounts { epoch: self.epoch },
            self.reload_listing(),
        ];
        self.drop_counts();
        // The tabs are counted when they come into view.
        if matches!(self.screen(), Screen::Issues | Screen::Issue) {
            commands.extend(self.count_commands());
        }
        commands
    }

    fn reload(&mut self) -> Vec<Command> {
        if self.connection != Connection::Ready {
            return self.connect();
        }
        let mut commands = self.load_project();
        commands.push(Command::RefreshCheckout);
        commands
    }

    fn reload_scans(&mut self) -> Command {
        Command::LoadScans {
            request: self.scans.restart(),
            page: 1,
        }
    }

    /// Reload the list of the open tab from its top level: a category or a
    /// file that was open is left.
    fn reload_listing(&mut self) -> Command {
        self.bucket = None;
        self.reload_issues()
    }

    fn reload_issues(&mut self) -> Command {
        // The issue being read may not be in the list that comes back.
        if self.screen() == Screen::Issue {
            self.screens.pop();
        }
        self.details
            .retain(|_, detail| !matches!(detail.issue, Loaded::Failed(_)));
        self.wanted = None;
        self.finding_scroll = 0;
        self.fills = 0;
        // A question about the fix of the issue that was selected is not
        // one about the issue the new list selects.
        let asks_to_apply = matches!(
            self.modal,
            Some(Modal::Ask {
                question: Question::ApplyFix,
                ..
            })
        );
        if asks_to_apply {
            self.modal = None;
        }
        if let Some(grouping) = self.view.grouping().filter(|_| self.lists_buckets()) {
            self.issues.clear();
            self.findings.clear();
            let request = self.buckets.restart();
            return self.load_buckets_page(request, grouping, 1);
        }
        if self.bucket.is_none() {
            self.buckets.clear();
        }
        // Only the open group's list is kept.
        let request = if self.group.holds_code() {
            self.findings.clear();
            self.issues.restart()
        } else {
            self.issues.clear();
            self.findings.restart()
        };
        self.load_issues_page(request, 1)
    }

    fn load_buckets_page(&self, request: u64, grouping: IssueGrouping, page: u16) -> Command {
        Command::LoadBuckets {
            request,
            group: self.group,
            status: self.status(),
            grouping,
            scan_id: self.issues_scan.as_ref().map(|scan| scan.id.clone()),
            filters: self.filters.clone(),
            page,
        }
    }

    fn load_issues_page(&self, request: u64, page: u16) -> Command {
        Command::LoadIssues {
            request,
            group: self.group,
            status: self.status(),
            within: self.bucket.as_ref().map(|bucket| bucket.key.clone()),
            scan_id: self.issues_scan.as_ref().map(|scan| scan.id.clone()),
            filters: self.filters.clone(),
            page,
        }
    }

    fn reload_projects(&mut self) -> Command {
        Command::LoadProjects {
            request: self.projects.restart(),
            search: self.project_search.clone(),
            page: 1,
        }
    }

    fn say(&mut self, kind: NoticeKind, text: impl Into<String>) {
        self.notice = Some(Notice {
            kind,
            text: text.into(),
        });
    }

    /// Note that the issue in view should be read in full, unless it has been.
    fn want_detail(&mut self) {
        self.wanted = None;
        let Some(id) = self.focus() else {
            return;
        };
        let needed = match self.details.get(&id) {
            None => true,
            // Polling for a fix rests while its issue is out of view.
            Some(detail) => detail.generating && !detail.pending,
        };
        if needed {
            self.wanted = Some((id, None));
        }
    }

    /// Called every time round the window's loop, with the time.
    pub fn on_tick(&mut self, now: Instant) -> Vec<Command> {
        let Some((id, since)) = &mut self.wanted else {
            return Vec::new();
        };
        let since = *since.get_or_insert(now);
        if now.duration_since(since) < PREVIEW_DELAY {
            return Vec::new();
        }
        let id = id.clone();
        self.wanted = None;
        self.details
            .entry(id.clone())
            .or_insert_with(Detail::loading)
            .pending = true;
        vec![Command::LoadIssue {
            id,
            generate_fix: false,
            after: Duration::ZERO,
        }]
    }

    pub fn on_key(&mut self, key: KeyEvent) -> Vec<Command> {
        // Raw mode delivers Ctrl+C as a key, so leaving on it is ours to do.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return self.leave();
        }
        self.notice = None;
        if let Some(modal) = self.modal.take() {
            return self.on_modal_key(modal, key);
        }
        match key.code {
            KeyCode::Char('q') => return self.quit_or_ask(),
            KeyCode::Char('?') => {
                self.modal = Some(Modal::Help);
                return Vec::new();
            }
            _ => {}
        }
        let screen = self.screen();
        // In the issue list the left and right arrows move along the tabs.
        let goes_back = matches!(key.code, KeyCode::Esc | KeyCode::Backspace)
            || (key.code == KeyCode::Left && screen != Screen::Issues);
        if screen != Screen::Home && goes_back {
            // Out of a category or a file, back to the list of them.
            if screen == Screen::Issues && self.bucket.take().is_some() {
                self.issues.clear();
                return Vec::new();
            }
            self.screens.pop();
            self.want_detail();
            return Vec::new();
        }
        match screen {
            Screen::Home => self.on_home_key(key),
            Screen::Issues => self.on_issues_key(key),
            Screen::Issue => self.on_issue_key(key),
            Screen::Scans => self.on_scans_key(key),
            Screen::ScanRun => self.on_scan_run_key(key),
            Screen::Settings => self.on_settings_key(key),
            Screen::Projects => self.on_projects_key(key),
        }
    }

    fn quit_or_ask(&mut self) -> Vec<Command> {
        if self.scan_is_running() {
            self.modal = Some(Modal::Ask {
                question: Question::Quit,
                cursor: 0,
            });
            return Vec::new();
        }
        self.leave()
    }

    fn leave(&mut self) -> Vec<Command> {
        self.quit = true;
        if self.scan_is_running() {
            vec![Command::StopScan]
        } else {
            Vec::new()
        }
    }

    /// Where the cursor is in the home menu as it is now.
    pub fn home_index(&self) -> usize {
        let items = self.home_items();
        items
            .iter()
            .position(|item| Some(*item) == self.home_choice)
            .unwrap_or(self.home_cursor.min(items.len().saturating_sub(1)))
    }

    fn on_home_key(&mut self, key: KeyEvent) -> Vec<Command> {
        let items = self.home_items();
        self.home_cursor = self.home_index();
        if step(&mut self.home_cursor, items.len(), key.code) {
            self.home_choice = Some(items[self.home_cursor]);
            return Vec::new();
        }
        match key.code {
            KeyCode::Enter | KeyCode::Right => self.choose_home(items[self.home_cursor]),
            KeyCode::Char('r') => self.reload(),
            _ => Vec::new(),
        }
    }

    fn choose_home(&mut self, item: HomeItem) -> Vec<Command> {
        match item {
            HomeItem::ReviewIssues => return self.open_issues(None),
            HomeItem::RunScan => self.ask_to_scan(),
            HomeItem::ScanHistory => self.open(Screen::Scans),
            HomeItem::SwitchProject => return self.open_projects(),
            HomeItem::LogInWithBrowser => return self.start_browser_login(),
            HomeItem::LogInWithToken => self.ask_for(Field::Token, String::new()),
            HomeItem::TryAgain => return self.connect(),
            HomeItem::Settings => {
                self.settings_cursor = 0;
                self.open(Screen::Settings);
            }
            HomeItem::Quit => return self.quit_or_ask(),
        }
        Vec::new()
    }

    fn ask_to_scan(&mut self) {
        if self.scan_is_running() {
            self.open(Screen::ScanRun);
        } else {
            self.modal = Some(Modal::Ask {
                question: Question::RunScan,
                cursor: 0,
            });
        }
    }

    fn ask_for(&mut self, field: Field, text: String) {
        self.modal = Some(Modal::Input { field, text });
    }

    /// Show the issues of `scan`, or of the latest scan.
    fn open_issues(&mut self, scan: Option<ScanRef>) -> Vec<Command> {
        let other_scan = self.issues_scan != scan;
        self.issues_scan = scan;
        self.open(Screen::Issues);
        if other_scan {
            self.drop_counts();
            let mut commands = vec![self.reload_listing()];
            commands.extend(self.count_commands());
            return commands;
        }
        self.want_detail();
        self.count_commands()
    }

    fn open_projects(&mut self) -> Vec<Command> {
        self.open(Screen::Projects);
        self.project_search.clear();
        vec![self.reload_projects()]
    }

    fn start_browser_login(&mut self) -> Vec<Command> {
        self.login_cancelled = false;
        self.modal = Some(Modal::BrowserLogin { url: None });
        vec![Command::LogInWithBrowser]
    }

    fn on_settings_key(&mut self, key: KeyEvent) -> Vec<Command> {
        let items = SettingsItem::ALL;
        if step(&mut self.settings_cursor, items.len(), key.code) {
            return Vec::new();
        }
        if !matches!(key.code, KeyCode::Enter | KeyCode::Right) {
            return Vec::new();
        }
        match items[self.settings_cursor] {
            SettingsItem::ChangeServer if self.context.server_from_env => self.say(
                NoticeKind::Info,
                "The server comes from CORGEA_URL in your environment. Change or unset it there.",
            ),
            SettingsItem::ChangeServer => self.ask_for(Field::ServerUrl, String::new()),
            SettingsItem::LogInWithBrowser => return self.start_browser_login(),
            SettingsItem::LogInWithToken => self.ask_for(Field::Token, String::new()),
            SettingsItem::LogOut if self.context.token_hint.is_none() => {
                self.say(NoticeKind::Info, "You are not signed in.")
            }
            SettingsItem::LogOut if self.context.token_from_env => self.say(
                NoticeKind::Info,
                "The token comes from CORGEA_TOKEN in your environment. Unset it there to log out.",
            ),
            SettingsItem::LogOut => {
                self.modal = Some(Modal::Ask {
                    question: Question::LogOut,
                    cursor: 0,
                })
            }
            SettingsItem::SwitchProject if self.connection == Connection::Ready => {
                return self.open_projects()
            }
            SettingsItem::SwitchProject => {
                self.say(NoticeKind::Info, "Log in to choose a project.")
            }
        }
        Vec::new()
    }

    fn on_projects_key(&mut self, key: KeyEvent) -> Vec<Command> {
        if self.projects.navigate(key.code, self.page_rows) {
            return self
                .projects
                .page_to_load()
                .map(|(request, page)| Command::LoadProjects {
                    request,
                    search: self.project_search.clone(),
                    page,
                })
                .into_iter()
                .collect();
        }
        match key.code {
            KeyCode::Enter | KeyCode::Right => {
                if let Some(project) = self.projects.selected() {
                    let name = project.name.clone();
                    return self.use_project(name);
                }
            }
            KeyCode::Char('/') | KeyCode::Char('f') => {
                self.ask_for(Field::ProjectSearch, self.project_search.clone())
            }
            KeyCode::Char('r') => return vec![self.reload_projects()],
            _ => {}
        }
        Vec::new()
    }

    fn use_project(&mut self, name: String) -> Vec<Command> {
        if self.connection != Connection::Ready {
            self.say(
                NoticeKind::Info,
                "Still connecting. Choose the project again in a moment.",
            );
            return Vec::new();
        }
        self.screens.clear();
        if name == self.context.project {
            self.say(NoticeKind::Info, format!("Already showing project {name}."));
            return Vec::new();
        }
        self.epoch += 1;
        self.clear_data();
        self.context.project = name.clone();
        self.say(NoticeKind::Success, format!("Now showing project {name}."));
        let mut commands = vec![Command::UseProject(name)];
        commands.extend(self.load_project());
        commands
    }

    fn on_scans_key(&mut self, key: KeyEvent) -> Vec<Command> {
        if self.scans.navigate(key.code, self.page_rows) {
            return self
                .scans
                .page_to_load()
                .map(|(request, page)| Command::LoadScans { request, page })
                .into_iter()
                .collect();
        }
        match key.code {
            KeyCode::Enter | KeyCode::Right => {
                if let Some(scan) = self.scans.selected() {
                    let scan = ScanRef {
                        id: scan.id.clone(),
                        label: scan_label(scan),
                    };
                    return self.open_issues(Some(scan));
                }
            }
            KeyCode::Char('r') => return vec![self.reload_scans()],
            _ => {}
        }
        Vec::new()
    }

    fn on_issues_key(&mut self, key: KeyEvent) -> Vec<Command> {
        let holds_code = self.group.holds_code();
        self.fills = 0;
        if let Some(grouping) = self.view.grouping().filter(|_| self.lists_buckets()) {
            if self.buckets.navigate(key.code, self.page_rows) {
                let next = self.buckets.page_to_load();
                return next
                    .map(|(request, page)| self.load_buckets_page(request, grouping, page))
                    .into_iter()
                    .collect();
            }
            if key.code == KeyCode::Enter {
                let Some(bucket) = self.buckets.selected().cloned() else {
                    return Vec::new();
                };
                self.bucket = Some(bucket);
                return vec![self.reload_issues()];
            }
        }
        let moved = if holds_code {
            self.issues.navigate(key.code, self.page_rows)
        } else {
            self.findings.navigate(key.code, self.page_rows)
        };
        if moved {
            self.want_detail();
            let rows = self.page_rows + LOAD_AHEAD_ROWS;
            let next = if holds_code {
                // A list still short of a screenful has no end to come near.
                self.issues
                    .page_to_load()
                    .or_else(|| self.issues.page_to_fill(rows))
            } else {
                self.findings.page_to_load()
            };
            return next
                .map(|(request, page)| self.load_issues_page(request, page))
                .into_iter()
                .collect();
        }
        match key.code {
            KeyCode::Right | KeyCode::Char('l') => return self.switch_group(1),
            KeyCode::Left | KeyCode::Char('h') => return self.switch_group(-1),
            KeyCode::Tab => return self.switch_status(1),
            KeyCode::BackTab => return self.switch_status(-1),
            KeyCode::Enter => {
                if let Some(id) = self.focus() {
                    if let Some(detail) = self.details.get_mut(&id) {
                        detail.scroll = 0;
                    }
                    self.open(Screen::Issue);
                } else if self.findings.selected().is_some() {
                    self.finding_scroll = 0;
                    self.open(Screen::Issue);
                }
            }
            KeyCode::Char('f') | KeyCode::Char('/') => {
                self.modal = Some(Modal::Filter(FilterForm {
                    draft: self.filters.clone(),
                    cursor: 0,
                }));
            }
            KeyCode::Char('c') if !self.filters.is_empty() => {
                self.filters = IssueFilters::default();
                return vec![self.reload_listing()];
            }
            KeyCode::Char('v') if holds_code => {
                self.view = self.view.next();
                return vec![self.reload_listing()];
            }
            KeyCode::Char('v') => self.say(
                NoticeKind::Info,
                "Only issues in code are listed by category or by file.",
            ),
            KeyCode::Char('r') => {
                self.drop_counts();
                let mut commands = vec![self.reload_issues()];
                commands.extend(self.count_commands());
                return commands;
            }
            code => return self.on_fix_key(code),
        }
        Vec::new()
    }

    fn on_issue_key(&mut self, key: KeyEvent) -> Vec<Command> {
        let page = self.page_rows.max(1);
        if !self.group.holds_code() {
            // The view clamps the offset to the document when it draws.
            let scroll = &mut self.finding_scroll;
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
                KeyCode::Down | KeyCode::Char('j') => *scroll = scroll.saturating_add(1),
                KeyCode::PageUp => *scroll = scroll.saturating_sub(page),
                KeyCode::PageDown | KeyCode::Char(' ') => *scroll = scroll.saturating_add(page),
                KeyCode::Home => *scroll = 0,
                KeyCode::End => *scroll = usize::MAX,
                code => return self.on_fix_key(code),
            }
            return Vec::new();
        }
        let Some(id) = self.focus() else {
            return Vec::new();
        };
        let Some(detail) = self.details.get_mut(&id) else {
            return self.on_fix_key(key.code);
        };
        match key.code {
            // The view clamps the offset to the document when it draws.
            KeyCode::Up | KeyCode::Char('k') => detail.scroll = detail.scroll.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => detail.scroll = detail.scroll.saturating_add(1),
            KeyCode::PageUp => detail.scroll = detail.scroll.saturating_sub(page),
            KeyCode::PageDown | KeyCode::Char(' ') => {
                detail.scroll = detail.scroll.saturating_add(page)
            }
            KeyCode::Home => detail.scroll = 0,
            KeyCode::End => detail.scroll = usize::MAX,
            // One request for the issue at a time.
            KeyCode::Char('r') if detail.pending => {}
            KeyCode::Char('r') => {
                detail.issue = Loaded::Loading;
                detail.pending = true;
                return vec![Command::LoadIssue {
                    id,
                    generate_fix: false,
                    after: Duration::ZERO,
                }];
            }
            code => return self.on_fix_key(code),
        }
        Vec::new()
    }

    /// The keys that act on the fix of the issue in view, from the list and
    /// from the issue alike.
    fn on_fix_key(&mut self, code: KeyCode) -> Vec<Command> {
        if !matches!(code, KeyCode::Char('a') | KeyCode::Char('g')) {
            return Vec::new();
        }
        if !self.group.holds_code() {
            self.say(
                NoticeKind::Info,
                "Corgea generates and applies fixes for issues in code.",
            );
            return Vec::new();
        }
        let Some(id) = self.focus() else {
            return Vec::new();
        };
        let Some(detail) = self.details.get_mut(&id) else {
            self.say(NoticeKind::Info, "The issue is still loading.");
            return Vec::new();
        };
        if code == KeyCode::Char('g') {
            if detail.can_generate_fix() {
                detail.generating = true;
                detail.asked_for_fix = true;
                detail.pending = true;
                detail.fix_note = None;
                return vec![Command::LoadIssue {
                    id,
                    generate_fix: true,
                    after: Duration::ZERO,
                }];
            }
            let why = if detail.diff().is_some() {
                "This issue already has a fix."
            } else if detail.generating {
                "A fix is already being generated."
            } else if matches!(detail.issue, Loaded::Loading) {
                "The issue is still loading."
            } else {
                "Corgea does not generate a fix for this issue."
            };
            self.say(NoticeKind::Info, why);
            return Vec::new();
        }
        if detail.applying {
            return Vec::new();
        }
        if self.applied.contains(&id) {
            self.say(NoticeKind::Info, "This fix is already applied.");
        } else if detail.diff().is_some() {
            self.modal = Some(Modal::Ask {
                question: Question::ApplyFix,
                cursor: 0,
            });
        } else if matches!(detail.issue, Loaded::Loading) {
            self.say(NoticeKind::Info, "The issue is still loading.");
        } else {
            self.say(NoticeKind::Info, "This issue has no fix to apply.");
        }
        Vec::new()
    }

    fn on_scan_run_key(&mut self, key: KeyEvent) -> Vec<Command> {
        // The view holds the offset within the output and goes back to
        // following it once the newest row is reached.
        let top = self.scan_run.top.unwrap_or(self.scan_run.newest_top);
        let page = self.page_rows.max(1);
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.scan_run.top = Some(top.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => self.scan_run.top = Some(top + 1),
            KeyCode::PageUp => self.scan_run.top = Some(top.saturating_sub(page)),
            KeyCode::PageDown => self.scan_run.top = Some(top + page),
            KeyCode::Home => self.scan_run.top = Some(0),
            KeyCode::End => self.scan_run.top = None,
            KeyCode::Char('x') if self.scan_is_running() => return vec![Command::StopScan],
            _ => {}
        }
        Vec::new()
    }

    fn on_modal_key(&mut self, modal: Modal, key: KeyEvent) -> Vec<Command> {
        match modal {
            // Any key closes the help.
            Modal::Help => Vec::new(),
            Modal::Filter(form) => self.on_filter_key(form, key),
            Modal::Ask { question, cursor } => self.on_ask_key(question, cursor, key),
            Modal::Input { field, text } => self.on_input_key(field, text, key),
            Modal::BrowserLogin { url } => {
                if key.code == KeyCode::Esc {
                    self.login_cancelled = true;
                    return vec![Command::CancelBrowserLogin];
                }
                self.modal = Some(Modal::BrowserLogin { url });
                Vec::new()
            }
        }
    }

    fn on_ask_key(&mut self, question: Question, mut cursor: usize, key: KeyEvent) -> Vec<Command> {
        let answers = self.answers(&question);
        let answer = match key.code {
            KeyCode::Enter => answers[cursor.min(answers.len() - 1)].1,
            KeyCode::Char('y') => answers[0].1,
            KeyCode::Esc | KeyCode::Char('n') => Answer::No,
            code => {
                step(&mut cursor, answers.len(), code);
                self.modal = Some(Modal::Ask { question, cursor });
                return Vec::new();
            }
        };
        match answer {
            Answer::No => {}
            Answer::ApplyFix { commit } => {
                if let Some(request) = self.fix_request(commit) {
                    if let Some(detail) = self.details.get_mut(&request.issue_id) {
                        detail.applying = true;
                        detail.applied = None;
                    }
                    return vec![Command::ApplyFix(request)];
                }
            }
            Answer::StartScan => {
                self.scan_run = ScanRun::new(ScanState::Running);
                self.open(Screen::ScanRun);
                return vec![Command::StartScan];
            }
            Answer::ShowScanOutput => self.open(Screen::ScanRun),
            Answer::Quit => return self.leave(),
            Answer::LogOut => return vec![Command::LogOut],
            Answer::ChangeServer => {
                if let Question::ChangeServer(url) = question {
                    return vec![Command::ChangeServer {
                        url,
                        keep_token: self.context.token_from_env,
                    }];
                }
            }
        }
        Vec::new()
    }

    fn fix_request(&self, commit: bool) -> Option<FixRequest> {
        let detail = self.focused_detail()?;
        let diff = detail.diff()?.to_string();
        let Loaded::Ready(issue) = &detail.issue else {
            return None;
        };
        Some(FixRequest {
            issue_id: issue.id.clone(),
            file_path: issue.location.file.path.clone(),
            diff,
            classification: issue.classification.name.clone(),
            commit,
        })
    }

    fn on_input_key(&mut self, field: Field, mut text: String, key: KeyEvent) -> Vec<Command> {
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => return Vec::new(),
            KeyCode::Enter => return self.submit(field, text),
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Char('u') if control => text.clear(),
            KeyCode::Char(typed) if !control => text.push(typed),
            _ => {}
        }
        self.modal = Some(Modal::Input { field, text });
        Vec::new()
    }

    fn submit(&mut self, field: Field, text: String) -> Vec<Command> {
        let entered = text.trim();
        match field {
            Field::ServerUrl => {
                let url = entered.trim_end_matches('/').to_string();
                let names_a_host = ["https://", "http://"].iter().any(|scheme| {
                    url.strip_prefix(scheme)
                        .is_some_and(|host| !host.is_empty())
                });
                if !names_a_host {
                    self.say(
                        NoticeKind::Error,
                        "A server URL starts with https:// or http://, such as https://www.corgea.app",
                    );
                    self.modal = Some(Modal::Input { field, text });
                } else if url == self.context.server {
                    self.say(NoticeKind::Info, "That is already the server.");
                } else {
                    self.modal = Some(Modal::Ask {
                        question: Question::ChangeServer(url),
                        cursor: 0,
                    });
                }
            }
            Field::Token => {
                if entered.is_empty() {
                    self.say(NoticeKind::Error, "Paste a token, or press Esc to cancel.");
                    self.modal = Some(Modal::Input { field, text });
                } else {
                    self.say(NoticeKind::Info, "Checking the token…");
                    return vec![Command::LogInWithToken(Secret(entered.to_string()))];
                }
            }
            Field::ProjectSearch => {
                self.project_search = entered.to_string();
                return vec![self.reload_projects()];
            }
        }
        Vec::new()
    }

    fn on_filter_key(&mut self, mut form: FilterForm, key: KeyEvent) -> Vec<Command> {
        match key.code {
            KeyCode::Esc => return Vec::new(),
            KeyCode::Enter => {
                form.draft.search = form.draft.search.trim().to_string();
                if form.draft != self.filters {
                    self.filters = form.draft;
                    return vec![self.reload_listing()];
                }
                return Vec::new();
            }
            KeyCode::Down | KeyCode::Tab => form.cursor = (form.cursor + 1) % FilterForm::FIELDS,
            KeyCode::Up | KeyCode::BackTab => {
                form.cursor = (form.cursor + FilterForm::FIELDS - 1) % FilterForm::FIELDS
            }
            KeyCode::Backspace if form.cursor == 0 => {
                form.draft.search.pop();
            }
            KeyCode::Char(typed) if form.cursor == 0 => form.draft.search.push(typed),
            KeyCode::Char(' ') | KeyCode::Char('x') => form.toggle_at_cursor(),
            _ => {}
        }
        self.modal = Some(Modal::Filter(form));
        Vec::new()
    }

    pub fn on_event(&mut self, event: Event) -> Vec<Command> {
        match event {
            Event::Connected { epoch, result } => {
                if epoch != self.epoch {
                    return Vec::new();
                }
                match result {
                    Ok(project) => {
                        self.context.project = project;
                        self.connection = Connection::Ready;
                        return self.load_project();
                    }
                    Err(Disconnected::SignedOut(why)) => {
                        self.connection = Connection::SignedOut(why)
                    }
                    Err(Disconnected::Unreachable(error)) => {
                        self.connection = Connection::Unreachable(error)
                    }
                }
            }
            Event::LoginUrl(url) => {
                if let Some(Modal::BrowserLogin { url: shown }) = &mut self.modal {
                    *shown = Some(url);
                }
            }
            Event::LoggedIn(result) => {
                if matches!(self.modal, Some(Modal::BrowserLogin { .. })) {
                    self.modal = None;
                }
                let cancelled = std::mem::take(&mut self.login_cancelled);
                match result {
                    Ok(hint) => {
                        self.context.token_hint = Some(hint);
                        self.context.token_from_env = false;
                        self.say(NoticeKind::Success, "Signed in.");
                        return self.connect();
                    }
                    Err(_) if cancelled => self.say(NoticeKind::Info, "Login cancelled."),
                    Err(error) => self.say(NoticeKind::Error, error),
                }
            }
            Event::LoggedOut(Ok(())) => {
                self.sign_out();
                self.say(
                    NoticeKind::Success,
                    "Logged out. The saved token was removed from this machine.",
                );
            }
            Event::LoggedOut(Err(error)) => self.say(NoticeKind::Error, error),
            Event::ServerChanged(Ok(url)) => {
                self.context.server = url;
                if self.context.token_from_env {
                    self.say(NoticeKind::Success, "Server changed.");
                    return self.connect();
                }
                self.sign_out();
                self.say(NoticeKind::Success, "Server changed. Log in to continue.");
            }
            Event::ServerChanged(Err(error)) => self.say(NoticeKind::Error, error),
            Event::Projects {
                request,
                page,
                result,
            } => {
                if let Some(error) = self.projects.receive(request, page, result) {
                    self.say(
                        NoticeKind::Error,
                        format!("Could not load more projects: {error}"),
                    );
                }
            }
            Event::Scans {
                request,
                page,
                result,
            } => {
                if let Some(error) = self.scans.receive(request, page, result) {
                    self.say(
                        NoticeKind::Error,
                        format!("Could not load more scans: {error}"),
                    );
                }
            }
            Event::Counts { epoch, result } => {
                if epoch == self.epoch {
                    self.counts = match result {
                        Ok(counts) => Counts::Ready(counts),
                        Err(error) => Counts::Failed(error),
                    };
                }
            }
            Event::Issues {
                request,
                page,
                result,
            } => {
                if let Some(error) = self.issues.receive(request, page, result) {
                    self.say(
                        NoticeKind::Error,
                        format!("Could not load more issues: {error}"),
                    );
                }
                self.want_detail();
                // A page of security issues arrives without the ones that
                // belong to the other two groups, so it can be short.
                let rows = self.page_rows + LOAD_AHEAD_ROWS;
                // Not after a page that failed: it would be asked for again
                // at once, and again for as long as it fails.
                let filling = self.issues.error.is_none() && self.fills < MOST_FILLS;
                if self.group == Group::Sast && filling {
                    if let Some((request, page)) = self.issues.page_to_fill(rows) {
                        self.fills += 1;
                        return vec![self.load_issues_page(request, page)];
                    }
                }
            }
            Event::Buckets {
                request,
                page,
                result,
            } => {
                if let Some(error) = self.buckets.receive(request, page, result) {
                    self.say(NoticeKind::Error, format!("Could not load more: {error}"));
                }
                // Rows are left out of a page of SAST, so it can be short.
                let rows = self.page_rows + LOAD_AHEAD_ROWS;
                let grouping = self.view.grouping().filter(|_| self.lists_buckets());
                let filling = self.buckets.error.is_none() && self.fills < MOST_FILLS;
                if let Some(grouping) = grouping.filter(|_| filling) {
                    if let Some((request, page)) = self.buckets.page_to_fill(rows) {
                        self.fills += 1;
                        return vec![self.load_buckets_page(request, grouping, page)];
                    }
                }
            }
            Event::Findings {
                request,
                page,
                result,
            } => {
                if let Some(error) = self.findings.receive(request, page, result) {
                    self.say(
                        NoticeKind::Error,
                        format!("Could not load more findings: {error}"),
                    );
                }
            }
            Event::Counted { request, counts } => {
                if request == self.counts_request {
                    for (group, status, count) in counts {
                        self.tab_counts.insert((group, status), count);
                    }
                }
            }
            Event::Issue { id, result } => return self.on_issue_loaded(id, result),
            Event::FixApplied { id, result } => {
                if result.is_ok() {
                    self.applied.insert(id.clone());
                }
                // In view, the outcome is drawn with the issue.
                let in_view = self.focus().as_deref() == Some(id.as_str());
                if !in_view {
                    match &result {
                        Ok(applied) => self.say(
                            NoticeKind::Success,
                            format!("Fix applied to {}.", applied.file.display()),
                        ),
                        Err(error) => self.say(NoticeKind::Error, error.clone()),
                    }
                }
                if let Some(detail) = self.details.get_mut(&id) {
                    detail.applying = false;
                    detail.applied = Some(result);
                    detail.scroll = 0;
                }
                return vec![Command::RefreshCheckout];
            }
            Event::Checkout(checkout) => self.context.checkout = checkout,
            Event::ScanOutput(line) => {
                let lines = &mut self.scan_run.lines;
                lines.push(line);
                if lines.len() > SCAN_OUTPUT_LIMIT {
                    let dropped = lines.len() - SCAN_OUTPUT_LIMIT;
                    lines.drain(..dropped);
                }
            }
            Event::ScanFinished(result) => {
                match &result {
                    Ok(0) => self.say(NoticeKind::Success, "Scan finished."),
                    Ok(code) => self.say(
                        NoticeKind::Error,
                        format!("The scan command exited with code {code}."),
                    ),
                    Err(error) => self.say(NoticeKind::Error, error.clone()),
                }
                let made_a_scan = result == Ok(0);
                self.scan_run.state = ScanState::Finished(result);
                // A scan that failed or was stopped left nothing new to show,
                // and what the user is reading stays as it is.
                if made_a_scan && self.connection == Connection::Ready {
                    // The scan the user was waiting for is the new latest one.
                    self.issues_scan = None;
                    return self.load_project();
                }
            }
        }
        Vec::new()
    }

    /// There is no token any more: nothing of the server's is kept on screen.
    fn sign_out(&mut self) {
        self.epoch += 1;
        self.context.token_hint = None;
        self.context.token_from_env = false;
        self.context.project.clear();
        self.connection = Connection::SignedOut(None);
        self.screens.retain(|screen| *screen == Screen::Settings);
        self.clear_data();
    }

    fn on_issue_loaded(&mut self, id: String, result: Result<Box<Issue>, String>) -> Vec<Command> {
        let in_view = self.focus().as_deref() == Some(id.as_str());
        // An answer about an issue of a project since left has no entry.
        let Some(detail) = self.details.get_mut(&id) else {
            return Vec::new();
        };
        detail.pending = false;
        match result {
            Ok(issue) => {
                detail.issue = Loaded::Ready(issue);
                if detail.fix_status() == Some("generating") {
                    detail.generating = true;
                    if !in_view {
                        return Vec::new();
                    }
                    if detail.polls >= MOST_FIX_POLLS {
                        detail.polls = 0;
                        self.say(
                            NoticeKind::Info,
                            "Corgea is still generating this fix. Select the issue again to keep checking.",
                        );
                        return Vec::new();
                    }
                    detail.polls += 1;
                    detail.pending = true;
                    return vec![Command::LoadIssue {
                        id,
                        generate_fix: false,
                        after: FIX_POLL_INTERVAL,
                    }];
                }
                detail.generating = false;
                detail.polls = 0;
                if std::mem::take(&mut detail.asked_for_fix) && detail.diff().is_none() {
                    detail.fix_note =
                        Some("Corgea could not generate a fix for this issue.".to_string());
                }
            }
            // The issue on screen is worth more than the news that it could
            // not be read again: it stays, with what it said of its fix.
            Err(error) if matches!(detail.issue, Loaded::Ready(_)) => {
                if in_view {
                    self.say(
                        NoticeKind::Error,
                        format!("Could not read the issue again: {error}. Press r to retry."),
                    );
                }
            }
            Err(error) => {
                detail.generating = false;
                detail.asked_for_fix = false;
                detail.issue = Loaded::Failed(error);
            }
        }
        Vec::new()
    }
}

/// A scan as a few words: where and when it ran, falling back to its id.
pub fn scan_label(scan: &ScanResponse) -> String {
    let short_id: String = scan.id.chars().take(8).collect();
    match &scan.branch {
        Some(branch) if !branch.is_empty() => format!("{short_id} on {branch}"),
        _ => short_id,
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use serde_json::json;

    pub fn context() -> Context {
        Context {
            project: String::new(),
            server: "https://corgea.example".to_string(),
            directory: "/work/shop".to_string(),
            checkout: Some(Checkout {
                branch: Some("main".to_string()),
                sha: Some("1a2b3c4d5e6f".to_string()),
            }),
            token_hint: Some("9f3a".to_string()),
            server_from_env: false,
            token_from_env: false,
        }
    }

    pub fn issue(id: &str, urgency: &str, fix: serde_json::Value) -> Issue {
        serde_json::from_value(json!({
            "id": id,
            "scan_id": "scan-1",
            "status": "open",
            "urgency": urgency,
            "created_at": "2026-12-01T10:00:00Z",
            "classification": {"id": "CWE-89", "name": "SQL Injection", "description": null},
            "location": {
                "file": {"name": "db.py", "language": "python", "path": "app/db.py"},
                "line_number": 42,
                "project": {"name": "shop", "branch": "main", "git_sha": "1a2b3c4"}
            },
            "details": {"explanation": "User input reaches <code>execute</code> unescaped."},
            "auto_triage": {"false_positive_detection": {"status": "valid", "reasoning": null}},
            "auto_fix_suggestion": fix
        }))
        .unwrap()
    }

    pub fn fix_with_patch() -> serde_json::Value {
        json!({
            "id": "fix-1",
            "status": "fix_available",
            "patch": {
                "diff": "--- a/app/db.py\n+++ b/app/db.py\n@@ -1,1 +1,1 @@\n-old\n+new\n",
                "explanation": "Use a parameterised query."
            }
        })
    }

    pub fn scan(id: &str, status: &str) -> ScanResponse {
        serde_json::from_value(json!({
            "id": id,
            "project": "shop",
            "repo": "https://github.com/acme/shop",
            "branch": "main",
            "status": status,
            "engine": "blast",
            "created_at": "2026-12-01T10:00:00+00:00",
            "git_sha": "1a2b3c4d5e6f"
        }))
        .unwrap()
    }

    pub fn project(name: &str) -> ProjectSummary {
        serde_json::from_value(json!({
            "name": name,
            "repo_url": format!("https://github.com/acme/{name}")
        }))
        .unwrap()
    }

    pub fn page<T>(rows: Vec<T>, total_pages: u32) -> Page<T> {
        let total_rows = Some(rows.len() as u32 * total_pages);
        Page {
            rows,
            total_pages,
            total_rows,
        }
    }

    pub fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    pub fn press(app: &mut App, text: &str) -> Vec<Command> {
        let mut commands = Vec::new();
        for typed in text.chars() {
            commands.extend(app.on_key(key(KeyCode::Char(typed))));
        }
        commands
    }

    /// Pick an entry of the home menu, as the arrows and Enter would.
    pub fn choose(app: &mut App, item: HomeItem) -> Vec<Command> {
        let items = app.home_items();
        app.home_cursor = items
            .iter()
            .position(|offered| *offered == item)
            .unwrap_or_else(|| panic!("the home menu does not offer {item:?}: {items:?}"));
        app.on_key(key(KeyCode::Enter))
    }

    /// An app the server has accepted, and the loads that followed.
    pub fn connected() -> (App, Vec<Command>) {
        let (mut app, _) = App::new(context());
        let loads = app.on_event(Event::Connected {
            epoch: 1,
            result: Ok("shop".to_string()),
        });
        (app, loads)
    }

    /// Answer the loads among `commands`: `scans`, some counts and `issues`.
    pub fn answer(
        app: &mut App,
        commands: &[Command],
        scans: Vec<ScanResponse>,
        issues: Vec<Issue>,
    ) {
        let (mut scans, mut issues) = (Some(scans), Some(issues));
        for command in commands {
            match command {
                Command::LoadScans { request, page: at } => app.on_event(Event::Scans {
                    request: *request,
                    page: *at,
                    result: Ok(page(scans.take().unwrap_or_default(), 1)),
                }),
                Command::LoadCounts { epoch } => app.on_event(Event::Counts {
                    epoch: *epoch,
                    result: Ok([1, 2, 3, 4]),
                }),
                Command::LoadIssues {
                    request, page: at, ..
                } => app.on_event(Event::Issues {
                    request: *request,
                    page: *at,
                    result: Ok(page(issues.take().unwrap_or_default(), 1)),
                }),
                _ => Vec::new(),
            };
        }
    }

    /// An app whose first loads have answered: one scan and `issues`.
    pub fn loaded_app(issues: Vec<Issue>) -> App {
        let (mut app, loads) = connected();
        answer(&mut app, &loads, vec![scan("scan-1", "complete")], issues);
        app
    }

    /// Let the selection rest long enough for the issue under it to be read.
    pub fn rest(app: &mut App) -> Vec<Command> {
        let start = Instant::now();
        let mut commands = app.on_tick(start);
        commands.extend(app.on_tick(start + PREVIEW_DELAY));
        commands
    }

    /// `loaded_app` with its one issue selected in the list and read in full.
    pub fn app_with_open_issue(fix: serde_json::Value) -> App {
        let mut app = loaded_app(vec![issue(
            "issue-1",
            "HI",
            json!({"status": "fix_available"}),
        )]);
        choose(&mut app, HomeItem::ReviewIssues);
        rest(&mut app);
        app.on_event(Event::Issue {
            id: "issue-1".to_string(),
            result: Ok(Box::new(issue("issue-1", "HI", fix))),
        });
        app
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::interactive::fix::CommitOutcome;
    use serde_json::json;
    use std::path::PathBuf;

    fn no_fix() -> serde_json::Value {
        json!({"status": "no_fix"})
    }

    fn load_issue(id: &str) -> Command {
        Command::LoadIssue {
            id: id.to_string(),
            generate_fix: false,
            after: Duration::ZERO,
        }
    }

    fn issue_event(id: &str, fix: serde_json::Value) -> Event {
        Event::Issue {
            id: id.to_string(),
            result: Ok(Box::new(issue(id, "HI", fix))),
        }
    }

    fn open_settings(app: &mut App, item: SettingsItem) -> Vec<Command> {
        choose(app, HomeItem::Settings);
        app.settings_cursor = SettingsItem::ALL
            .iter()
            .position(|offered| *offered == item)
            .unwrap();
        app.on_key(key(KeyCode::Enter))
    }

    fn notice(app: &App) -> &str {
        &app.notice.as_ref().expect("no notice").text
    }

    #[test]
    fn starts_by_connecting() {
        let (app, commands) = App::new(context());
        assert_eq!(
            commands,
            vec![Command::Connect { epoch: 1 }, Command::RefreshCheckout]
        );
        assert_eq!(app.connection, Connection::Connecting);
        assert_eq!(app.home_items(), vec![HomeItem::Settings, HomeItem::Quit]);
    }

    #[test]
    fn once_connected_it_loads_the_project() {
        let (app, loads) = connected();
        assert_eq!(app.context.project, "shop");
        assert_eq!(app.connection, Connection::Ready);
        assert!(loads.contains(&Command::LoadCounts { epoch: 1 }));
        assert!(loads
            .iter()
            .any(|load| matches!(load, Command::LoadScans { page: 1, .. })));
        assert!(loads
            .iter()
            .any(|load| matches!(load, Command::LoadIssues { page: 1, .. })));
    }

    #[test]
    fn an_answer_about_an_earlier_connection_is_dropped() {
        let (mut app, _) = App::new(context());
        let commands = app.on_event(Event::Connected {
            epoch: 0,
            result: Ok("other".to_string()),
        });
        assert_eq!(commands, vec![]);
        assert_eq!(app.connection, Connection::Connecting);
    }

    #[test]
    fn without_a_token_the_menu_offers_to_log_in() {
        let (mut app, _) = App::new(context());
        app.on_event(Event::Connected {
            epoch: 1,
            result: Err(Disconnected::SignedOut(None)),
        });
        assert_eq!(
            app.home_items(),
            vec![
                HomeItem::LogInWithBrowser,
                HomeItem::LogInWithToken,
                HomeItem::Settings,
                HomeItem::Quit
            ]
        );
    }

    #[test]
    fn an_unreachable_server_can_be_tried_again() {
        let (mut app, _) = App::new(context());
        app.on_event(Event::Connected {
            epoch: 1,
            result: Err(Disconnected::Unreachable("timed out".to_string())),
        });
        assert_eq!(
            app.home_items(),
            vec![HomeItem::TryAgain, HomeItem::Settings, HomeItem::Quit]
        );
        assert_eq!(
            choose(&mut app, HomeItem::TryAgain),
            vec![Command::Connect { epoch: 2 }, Command::RefreshCheckout]
        );
        assert_eq!(app.connection, Connection::Connecting);
    }

    #[test]
    fn a_project_without_scans_is_offered_its_first_scan() {
        let (mut app, loads) = connected();
        assert!(!app.has_no_scans(), "not known while the scans load");
        answer(&mut app, &loads, vec![], vec![]);
        assert!(app.has_no_scans());
        assert_eq!(
            app.home_items(),
            vec![
                HomeItem::RunScan,
                HomeItem::SwitchProject,
                HomeItem::Settings,
                HomeItem::Quit
            ]
        );
    }

    #[test]
    fn arrows_move_through_the_menu_and_round_its_ends() {
        let mut app = loaded_app(vec![]);
        app.on_key(key(KeyCode::Down));
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.home_items()[app.home_cursor], HomeItem::ScanHistory);
        app.on_key(key(KeyCode::Up));
        app.on_key(key(KeyCode::Up));
        app.on_key(key(KeyCode::Up));
        assert_eq!(app.home_items()[app.home_cursor], HomeItem::Quit);
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.home_items()[app.home_cursor], HomeItem::ReviewIssues);
    }

    #[test]
    fn enter_and_right_open_what_is_selected_and_esc_and_left_go_back() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ScanHistory);
        assert_eq!(app.screen(), Screen::Scans);
        app.on_key(key(KeyCode::Right));
        assert_eq!(app.screen(), Screen::Issues);
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen(), Screen::Scans);
        app.on_key(key(KeyCode::Left));
        assert_eq!(app.screen(), Screen::Home);
        // There is nothing behind the home menu.
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen(), Screen::Home);
        assert!(!app.quit);
    }

    #[test]
    fn the_selected_issue_is_read_once_the_selection_rests_on_it() {
        let mut app = loaded_app(vec![issue("i1", "HI", no_fix())]);
        choose(&mut app, HomeItem::ReviewIssues);
        let start = Instant::now();
        assert_eq!(app.on_tick(start), vec![]);
        assert_eq!(app.on_tick(start + PREVIEW_DELAY / 2), vec![]);
        assert_eq!(app.on_tick(start + PREVIEW_DELAY), vec![load_issue("i1")]);
        // Asked for once.
        assert_eq!(app.on_tick(start + PREVIEW_DELAY * 2), vec![]);
        app.on_event(issue_event("i1", fix_with_patch()));
        assert!(app.focused_detail().unwrap().diff().is_some());
    }

    #[test]
    fn issues_passed_on_the_way_down_the_list_are_not_read() {
        let mut app = loaded_app(vec![
            issue("i1", "HI", no_fix()),
            issue("i2", "HI", no_fix()),
            issue("i3", "HI", no_fix()),
        ]);
        choose(&mut app, HomeItem::ReviewIssues);
        let start = Instant::now();
        app.on_tick(start);
        app.on_key(key(KeyCode::Down));
        app.on_tick(start + PREVIEW_DELAY / 2);
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.on_tick(start + PREVIEW_DELAY), vec![]);
        assert_eq!(
            app.on_tick(start + PREVIEW_DELAY * 2),
            vec![load_issue("i3")]
        );
    }

    #[test]
    fn an_issue_read_before_is_not_read_again() {
        let mut app = loaded_app(vec![
            issue("i1", "HI", no_fix()),
            issue("i2", "HI", no_fix()),
        ]);
        choose(&mut app, HomeItem::ReviewIssues);
        assert_eq!(rest(&mut app), vec![load_issue("i1")]);
        app.on_event(issue_event("i1", fix_with_patch()));
        app.on_key(key(KeyCode::Down));
        assert_eq!(rest(&mut app), vec![load_issue("i2")]);
        app.on_key(key(KeyCode::Up));
        assert_eq!(rest(&mut app), vec![]);
    }

    fn many_issues(pages: u32) -> (App, u64) {
        let (mut app, loads) = connected();
        let request = loads
            .iter()
            .find_map(|load| match load {
                Command::LoadIssues { request, .. } => Some(*request),
                _ => None,
            })
            .unwrap();
        let rows = (0..30)
            .map(|n| issue(&format!("i{n}"), "HI", no_fix()))
            .collect();
        app.on_event(Event::Issues {
            request,
            page: 1,
            result: Ok(page(rows, pages)),
        });
        app.on_event(Event::Scans {
            request,
            page: 1,
            result: Ok(page(vec![scan("scan-1", "complete")], 1)),
        });
        choose(&mut app, HomeItem::ReviewIssues);
        (app, request)
    }

    #[test]
    fn fetches_the_next_page_as_the_selection_nears_the_end() {
        let (mut app, request) = many_issues(3);
        assert_eq!(press(&mut app, "j"), vec![]);
        let commands = app.on_key(key(KeyCode::End));
        assert_eq!(
            commands,
            vec![Command::LoadIssues {
                request,
                group: Group::Sast,
                status: "open",
                within: None,
                scan_id: None,
                filters: IssueFilters::default(),
                page: 2
            }]
        );
        // Not asked for twice while it is on its way.
        assert_eq!(press(&mut app, "k"), vec![]);
        assert_eq!(press(&mut app, "j"), vec![]);
    }

    #[test]
    fn a_later_page_that_fails_keeps_the_rows_and_says_so() {
        let (mut app, request) = many_issues(2);
        app.on_key(key(KeyCode::End));
        app.on_event(Event::Issues {
            request,
            page: 2,
            result: Err("Request failed with status: 502".to_string()),
        });
        assert_eq!(app.issues.rows.len(), 30);
        assert_eq!(
            notice(&app),
            "Could not load more issues: Request failed with status: 502"
        );
        // Moving again near the end asks for the page once more.
        assert_eq!(
            press(&mut app, "k"),
            vec![Command::LoadIssues {
                request,
                group: Group::Sast,
                status: "open",
                within: None,
                scan_id: None,
                filters: IssueFilters::default(),
                page: 2
            }]
        );
    }

    #[test]
    fn drops_a_page_that_belongs_to_an_earlier_load() {
        let (mut app, request) = many_issues(2);
        let reload = press(&mut app, "r");
        assert_eq!(
            reload[0],
            Command::LoadIssues {
                request: request + 1,
                group: Group::Sast,
                status: "open",
                within: None,
                scan_id: None,
                filters: IssueFilters::default(),
                page: 1
            }
        );
        app.on_event(Event::Issues {
            request,
            page: 2,
            result: Ok(page(vec![issue("stale", "HI", no_fix())], 2)),
        });
        assert!(app.issues.rows.is_empty() && app.issues.loading);
    }

    #[test]
    fn the_filter_form_narrows_the_listing_on_the_server() {
        let mut app = loaded_app(vec![issue("i1", "HI", no_fix())]);
        choose(&mut app, HomeItem::ReviewIssues);
        press(&mut app, "f");
        press(&mut app, "sql");
        app.on_key(key(KeyCode::Down)); // Critical
        press(&mut app, " ");
        app.on_key(key(KeyCode::Down)); // High
        press(&mut app, " ");
        let commands = app.on_key(key(KeyCode::Enter));

        let filters = IssueFilters {
            search: "sql".to_string(),
            urgencies: vec!["CR".to_string(), "HI".to_string()],
            ..IssueFilters::default()
        };
        assert!(
            matches!(&commands[..], [Command::LoadIssues { filters: sent, page: 1, .. }] if *sent == filters)
        );
        assert_eq!(app.filters, filters);
        assert_eq!(app.modal, None);

        // `c` clears them again.
        let cleared = press(&mut app, "c");
        assert!(
            matches!(&cleared[..], [Command::LoadIssues { filters: sent, .. }] if sent.is_empty())
        );
    }

    #[test]
    fn typing_in_the_search_box_does_not_trigger_shortcuts() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        press(&mut app, "/");
        assert_eq!(press(&mut app, "qrs x"), vec![]);
        let Some(Modal::Filter(form)) = &app.modal else {
            panic!("the filter form closed");
        };
        assert_eq!(form.draft.search, "qrs x");
        assert!(!app.quit);
    }

    #[test]
    fn escape_leaves_the_filters_as_they_were() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        press(&mut app, "fabc");
        assert_eq!(app.on_key(key(KeyCode::Esc)), vec![]);
        assert_eq!(app.filters, IssueFilters::default());
        assert_eq!(app.modal, None);
        assert_eq!(app.screen(), Screen::Issues);
    }

    #[test]
    fn enter_on_a_scan_lists_that_scans_issues() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ScanHistory);
        let commands = app.on_key(key(KeyCode::Enter));
        assert!(matches!(
            &commands[0],
            Command::LoadIssues { scan_id: Some(id), page: 1, .. } if id == "scan-1"
        ));
        // The tabs are counted for that scan too.
        assert!(commands[1..].iter().all(|command| matches!(
            command,
            Command::CountIssues { scan_id: Some(id), .. } if id == "scan-1"
        )));
        assert_eq!(app.screen(), Screen::Issues);
        assert_eq!(
            app.issues_scan,
            Some(ScanRef {
                id: "scan-1".to_string(),
                label: "scan-1 on main".to_string()
            })
        );

        // Review issues, from the menu, is about the latest scan again.
        app.on_key(key(KeyCode::Esc));
        app.on_key(key(KeyCode::Esc));
        let latest = choose(&mut app, HomeItem::ReviewIssues);
        assert!(matches!(
            &latest[0],
            Command::LoadIssues { scan_id: None, .. }
        ));
        assert_eq!(app.issues_scan, None);
    }

    #[test]
    fn applying_a_fix_asks_first_then_sends_the_patch() {
        let mut app = app_with_open_issue(fix_with_patch());
        assert_eq!(press(&mut app, "a"), vec![]);
        assert_eq!(
            app.modal,
            Some(Modal::Ask {
                question: Question::ApplyFix,
                cursor: 0
            })
        );
        let commands = app.on_key(key(KeyCode::Enter));
        let [Command::ApplyFix(request)] = &commands[..] else {
            panic!("expected one ApplyFix, got {commands:?}");
        };
        assert_eq!(request.issue_id, "issue-1");
        assert_eq!(request.file_path, "app/db.py");
        assert_eq!(request.classification, "SQL Injection");
        assert!(request.diff.contains("+new"));
        assert!(request.commit);
        assert!(app.focused_detail().unwrap().applying);
    }

    #[test]
    fn a_fix_can_be_applied_without_committing_it() {
        let mut app = app_with_open_issue(fix_with_patch());
        press(&mut app, "a");
        app.on_key(key(KeyCode::Down));
        let commands = app.on_key(key(KeyCode::Enter));
        assert!(matches!(
            &commands[..],
            [Command::ApplyFix(request)] if !request.commit
        ));
    }

    #[test]
    fn outside_a_git_checkout_there_is_no_commit_to_choose() {
        let mut app = app_with_open_issue(fix_with_patch());
        app.on_event(Event::Checkout(None));
        let labels: Vec<_> = app
            .answers(&Question::ApplyFix)
            .into_iter()
            .map(|(label, _)| label)
            .collect();
        assert_eq!(labels, vec!["Yes, apply the fix", "No, go back"]);
    }

    #[test]
    fn declining_the_question_applies_nothing() {
        for decline in [KeyCode::Esc, KeyCode::Char('n')] {
            let mut app = app_with_open_issue(fix_with_patch());
            press(&mut app, "a");
            assert_eq!(app.on_key(key(decline)), vec![]);
            assert_eq!(app.modal, None);
            assert!(!app.focused_detail().unwrap().applying);
        }
        // So does choosing the last answer.
        let mut app = app_with_open_issue(fix_with_patch());
        press(&mut app, "a");
        app.on_key(key(KeyCode::Up));
        assert_eq!(app.on_key(key(KeyCode::Enter)), vec![]);
    }

    fn applied() -> AppliedFix {
        AppliedFix {
            file: PathBuf::from("app/db.py"),
            commit: CommitOutcome::Committed {
                sha: "abc1234".to_string(),
            },
        }
    }

    #[test]
    fn an_applied_fix_is_remembered_and_not_applied_twice() {
        let mut app = app_with_open_issue(fix_with_patch());
        press(&mut app, "a");
        app.on_key(key(KeyCode::Enter));
        let commands = app.on_event(Event::FixApplied {
            id: "issue-1".to_string(),
            result: Ok(applied()),
        });
        assert_eq!(commands, vec![Command::RefreshCheckout]);
        let detail = app.focused_detail().unwrap();
        assert!(!detail.applying);
        assert_eq!(detail.applied, Some(Ok(applied())));
        // In view, the outcome is with the issue, not in a notice.
        assert_eq!(app.notice, None);

        assert_eq!(press(&mut app, "a"), vec![]);
        assert_eq!(app.modal, None);
        assert_eq!(notice(&app), "This fix is already applied.");
    }

    #[test]
    fn a_fix_applied_after_leaving_the_issue_is_announced() {
        let mut app = app_with_open_issue(fix_with_patch());
        press(&mut app, "a");
        app.on_key(key(KeyCode::Enter));
        app.on_key(key(KeyCode::Esc));
        app.on_event(Event::FixApplied {
            id: "issue-1".to_string(),
            result: Ok(applied()),
        });
        assert_eq!(notice(&app), "Fix applied to app/db.py.");
    }

    #[test]
    fn a_failed_apply_can_be_tried_again() {
        let mut app = app_with_open_issue(fix_with_patch());
        press(&mut app, "a");
        app.on_key(key(KeyCode::Enter));
        app.on_event(Event::FixApplied {
            id: "issue-1".to_string(),
            result: Err("the file changed".to_string()),
        });
        press(&mut app, "a");
        assert!(matches!(app.modal, Some(Modal::Ask { .. })));
    }

    #[test]
    fn an_issue_without_a_fix_cannot_be_applied() {
        let mut app = app_with_open_issue(no_fix());
        assert_eq!(press(&mut app, "a"), vec![]);
        assert_eq!(app.modal, None);
        assert_eq!(notice(&app), "This issue has no fix to apply.");
    }

    #[test]
    fn the_fix_keys_work_on_the_full_screen_issue_too() {
        let mut app = app_with_open_issue(fix_with_patch());
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.screen(), Screen::Issue);
        press(&mut app, "a");
        assert!(matches!(
            &app.on_key(key(KeyCode::Enter))[..],
            [Command::ApplyFix(_)]
        ));
    }

    #[test]
    fn generating_a_fix_polls_until_it_arrives() {
        let mut app = app_with_open_issue(no_fix());
        assert_eq!(
            press(&mut app, "g"),
            vec![Command::LoadIssue {
                id: "issue-1".to_string(),
                generate_fix: true,
                after: Duration::ZERO
            }]
        );
        // Asking twice while it is being made does nothing.
        assert_eq!(press(&mut app, "g"), vec![]);

        let poll = app.on_event(issue_event("issue-1", json!({"status": "generating"})));
        assert_eq!(
            poll,
            vec![Command::LoadIssue {
                id: "issue-1".to_string(),
                generate_fix: false,
                after: FIX_POLL_INTERVAL
            }]
        );

        let done = app.on_event(issue_event("issue-1", fix_with_patch()));
        assert_eq!(done, vec![]);
        let detail = app.focused_detail().unwrap();
        assert!(!detail.generating && detail.diff().is_some() && detail.fix_note.is_none());
    }

    #[test]
    fn polling_for_a_fix_rests_while_its_issue_is_out_of_view() {
        let mut app = app_with_open_issue(no_fix());
        press(&mut app, "g");
        app.on_key(key(KeyCode::Esc));
        let commands = app.on_event(issue_event("issue-1", json!({"status": "generating"})));
        assert_eq!(commands, vec![]);

        // Back on the issue, it is asked about again.
        choose(&mut app, HomeItem::ReviewIssues);
        assert_eq!(rest(&mut app), vec![load_issue("issue-1")]);
    }

    #[test]
    fn an_issue_on_screen_stays_when_it_cannot_be_read_again() {
        let mut app = app_with_open_issue(no_fix());
        press(&mut app, "g");
        app.on_event(issue_event("issue-1", json!({"status": "generating"})));

        // One check on the fix fails.
        let commands = app.on_event(Event::Issue {
            id: "issue-1".to_string(),
            result: Err("Request failed with status: 502 Bad Gateway".to_string()),
        });

        assert_eq!(commands, vec![]);
        let detail = app.focused_detail().unwrap();
        assert!(matches!(detail.issue, Loaded::Ready(_)));
        assert!(detail.generating && !detail.pending);
        assert_eq!(
            notice(&app),
            "Could not read the issue again: Request failed with status: 502 Bad Gateway. Press r to retry."
        );
        // The fix is still being generated, and g says that.
        assert_eq!(press(&mut app, "g"), vec![]);
        assert_eq!(notice(&app), "A fix is already being generated.");
    }

    #[test]
    fn an_issue_that_never_loaded_shows_why() {
        let mut app = app_with_open_issue(no_fix());
        app.details.get_mut("issue-1").unwrap().issue = Loaded::Loading;

        app.on_event(Event::Issue {
            id: "issue-1".to_string(),
            result: Err("timed out".to_string()),
        });

        let detail = app.focused_detail().unwrap();
        assert!(matches!(&detail.issue, Loaded::Failed(why) if why == "timed out"));
    }

    #[test]
    fn says_so_when_asking_for_a_fix_produced_none() {
        let mut app = app_with_open_issue(no_fix());
        press(&mut app, "g");
        app.on_event(issue_event("issue-1", no_fix()));
        let detail = app.focused_detail().unwrap();
        assert!(!detail.generating);
        assert_eq!(
            detail.fix_note.as_deref(),
            Some("Corgea could not generate a fix for this issue.")
        );
    }

    #[test]
    fn does_not_offer_to_generate_a_fix_for_a_false_positive() {
        let mut app = app_with_open_issue(json!({"status": "false_positive"}));
        assert_eq!(press(&mut app, "g"), vec![]);
        assert_eq!(
            notice(&app),
            "Corgea does not generate a fix for this issue."
        );
    }

    #[test]
    fn running_a_scan_asks_first_and_reloads_when_it_ends() {
        let mut app = loaded_app(vec![]);
        assert_eq!(choose(&mut app, HomeItem::RunScan), vec![]);
        assert_eq!(
            app.modal,
            Some(Modal::Ask {
                question: Question::RunScan,
                cursor: 0
            })
        );
        assert_eq!(app.on_key(key(KeyCode::Enter)), vec![Command::StartScan]);
        assert_eq!(app.screen(), Screen::ScanRun);
        assert!(app.scan_is_running());

        // From the menu, the entry now shows the scan under way.
        app.on_key(key(KeyCode::Esc));
        assert_eq!(choose(&mut app, HomeItem::RunScan), vec![]);
        assert_eq!(app.modal, None);
        assert_eq!(app.screen(), Screen::ScanRun);

        app.on_event(Event::ScanOutput("Uploading".to_string()));
        assert_eq!(app.scan_run.lines, vec!["Uploading"]);

        let commands = app.on_event(Event::ScanFinished(Ok(0)));
        assert_eq!(app.scan_run.state, ScanState::Finished(Ok(0)));
        assert!(commands
            .iter()
            .any(|load| matches!(load, Command::LoadScans { page: 1, .. })));
        assert!(commands.contains(&Command::LoadCounts { epoch: 1 }));
    }

    #[test]
    fn a_scan_that_failed_or_was_stopped_leaves_what_is_shown_alone() {
        for result in [Ok(1), Err("Scan stopped.".to_string())] {
            let mut app = app_with_open_issue(no_fix());
            let issues_before = app.issues.rows.len();
            let screen_before = app.screen();

            let commands = app.on_event(Event::ScanFinished(result.clone()));

            assert_eq!(commands, vec![], "{result:?}");
            assert_eq!(app.scan_run.state, ScanState::Finished(result));
            assert_eq!(app.screen(), screen_before);
            assert_eq!(app.issues.rows.len(), issues_before);
            assert!(app.focused_detail().is_some());
        }
    }

    #[test]
    fn the_last_scans_output_can_be_shown_again() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::RunScan);
        app.on_key(key(KeyCode::Enter));
        app.on_event(Event::ScanOutput("Uploading".to_string()));
        app.on_event(Event::ScanFinished(Ok(1)));
        app.on_key(key(KeyCode::Esc));

        choose(&mut app, HomeItem::RunScan);
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.on_key(key(KeyCode::Enter)), vec![]);
        assert_eq!(app.screen(), Screen::ScanRun);
        assert_eq!(app.scan_run.lines, vec!["Uploading"]);
    }

    #[test]
    fn x_stops_a_running_scan() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::RunScan);
        app.on_key(key(KeyCode::Enter));
        assert_eq!(press(&mut app, "x"), vec![Command::StopScan]);
    }

    #[test]
    fn quitting_during_a_scan_asks_first() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::RunScan);
        app.on_key(key(KeyCode::Enter));
        assert_eq!(press(&mut app, "q"), vec![]);
        assert_eq!(
            app.modal,
            Some(Modal::Ask {
                question: Question::Quit,
                cursor: 0
            })
        );
        assert!(!app.quit);
        assert_eq!(app.on_key(key(KeyCode::Enter)), vec![Command::StopScan]);
        assert!(app.quit);
    }

    #[test]
    fn q_the_menu_and_ctrl_c_quit() {
        let mut app = loaded_app(vec![]);
        press(&mut app, "q");
        assert!(app.quit);

        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::Quit);
        assert!(app.quit);

        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        press(&mut app, "f");
        app.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.quit);
    }

    #[test]
    fn scan_output_keeps_only_the_newest_lines() {
        let mut app = loaded_app(vec![]);
        for n in 0..SCAN_OUTPUT_LIMIT + 10 {
            app.on_event(Event::ScanOutput(format!("line {n}")));
        }
        assert_eq!(app.scan_run.lines.len(), SCAN_OUTPUT_LIMIT);
        assert_eq!(app.scan_run.lines[0], "line 10");
    }

    #[test]
    fn logging_out_asks_first_and_leaves_nothing_of_the_account_on_screen() {
        let mut app = loaded_app(vec![issue("i1", "HI", no_fix())]);
        assert_eq!(open_settings(&mut app, SettingsItem::LogOut), vec![]);
        assert_eq!(
            app.modal,
            Some(Modal::Ask {
                question: Question::LogOut,
                cursor: 0
            })
        );
        assert_eq!(app.on_key(key(KeyCode::Enter)), vec![Command::LogOut]);
        app.on_event(Event::LoggedOut(Ok(())));
        assert_eq!(app.connection, Connection::SignedOut(None));
        assert_eq!(app.context.token_hint, None);
        assert_eq!(app.context.project, "");
        assert!(app.issues.rows.is_empty() && app.scans.rows.is_empty());
        assert_eq!(app.screen(), Screen::Settings);

        // A load that was on its way for the account is dropped.
        app.on_event(Event::Counts {
            epoch: 1,
            result: Ok([9, 9, 9, 9]),
        });
        assert!(matches!(app.counts, Counts::Loading));
    }

    #[test]
    fn what_the_environment_decides_is_not_changed_from_settings() {
        let mut context = context();
        context.server_from_env = true;
        context.token_from_env = true;
        let (mut app, _) = App::new(context);
        assert_eq!(open_settings(&mut app, SettingsItem::ChangeServer), vec![]);
        assert_eq!(app.modal, None);
        assert!(notice(&app).contains("CORGEA_URL"));
        app.on_key(key(KeyCode::Esc));
        assert_eq!(open_settings(&mut app, SettingsItem::LogOut), vec![]);
        assert_eq!(app.modal, None);
        assert!(notice(&app).contains("CORGEA_TOKEN"));
    }

    #[test]
    fn logging_out_needs_a_token_to_remove() {
        let mut context = context();
        context.token_hint = None;
        let (mut app, _) = App::new(context);
        open_settings(&mut app, SettingsItem::LogOut);
        assert_eq!(app.modal, None);
        assert_eq!(notice(&app), "You are not signed in.");
    }

    #[test]
    fn changing_the_server_asks_first_and_signs_out() {
        let mut app = loaded_app(vec![]);
        open_settings(&mut app, SettingsItem::ChangeServer);
        press(&mut app, "corgea.acme.test");
        assert_eq!(app.on_key(key(KeyCode::Enter)), vec![]);
        assert!(notice(&app).contains("starts with https://"));
        assert!(
            matches!(app.modal, Some(Modal::Input { .. })),
            "what was typed is kept to correct"
        );
        for _ in 0.."corgea.acme.test".len() {
            app.on_key(key(KeyCode::Backspace));
        }
        press(&mut app, "https://corgea.acme.test/");
        app.on_key(key(KeyCode::Enter));
        assert_eq!(
            app.modal,
            Some(Modal::Ask {
                question: Question::ChangeServer("https://corgea.acme.test".to_string()),
                cursor: 0
            })
        );
        assert_eq!(
            app.on_key(key(KeyCode::Enter)),
            vec![Command::ChangeServer {
                url: "https://corgea.acme.test".to_string(),
                keep_token: false
            }]
        );
        let commands = app.on_event(Event::ServerChanged(Ok(
            "https://corgea.acme.test".to_string()
        )));
        assert_eq!(commands, vec![]);
        assert_eq!(app.context.server, "https://corgea.acme.test");
        assert_eq!(app.connection, Connection::SignedOut(None));
        assert_eq!(app.context.token_hint, None);
    }

    #[test]
    fn a_token_from_the_environment_follows_to_the_new_server() {
        let mut context = context();
        context.token_from_env = true;
        let (mut app, _) = App::new(context);
        open_settings(&mut app, SettingsItem::ChangeServer);
        press(&mut app, "https://corgea.acme.test");
        app.on_key(key(KeyCode::Enter));
        assert_eq!(
            app.on_key(key(KeyCode::Enter)),
            vec![Command::ChangeServer {
                url: "https://corgea.acme.test".to_string(),
                keep_token: true
            }]
        );
        let commands = app.on_event(Event::ServerChanged(Ok(
            "https://corgea.acme.test".to_string()
        )));
        assert_eq!(
            commands,
            vec![Command::Connect { epoch: 2 }, Command::RefreshCheckout]
        );
    }

    #[test]
    fn logging_in_with_a_token_checks_it_and_connects() {
        let (mut app, _) = App::new(context());
        app.on_event(Event::Connected {
            epoch: 1,
            result: Err(Disconnected::SignedOut(None)),
        });
        choose(&mut app, HomeItem::LogInWithToken);
        // Every key is part of the token, the shortcuts among them.
        assert_eq!(press(&mut app, " tok-q?r "), vec![]);
        assert!(!app.quit);
        assert_eq!(
            app.on_key(key(KeyCode::Enter)),
            vec![Command::LogInWithToken(Secret("tok-q?r".to_string()))]
        );
        assert_eq!(app.modal, None);

        let commands = app.on_event(Event::LoggedIn(Ok("q?r".to_string())));
        assert_eq!(
            commands,
            vec![Command::Connect { epoch: 2 }, Command::RefreshCheckout]
        );
        assert_eq!(app.context.token_hint.as_deref(), Some("q?r"));
        assert_eq!(app.connection, Connection::Connecting);
    }

    #[test]
    fn a_token_the_server_refuses_changes_nothing() {
        let mut app = loaded_app(vec![]);
        open_settings(&mut app, SettingsItem::LogInWithToken);
        press(&mut app, "bad");
        app.on_key(key(KeyCode::Enter));
        let commands = app.on_event(Event::LoggedIn(Err("Not accepted.".to_string())));
        assert_eq!(commands, vec![]);
        assert_eq!(app.connection, Connection::Ready);
        assert_eq!(app.context.token_hint.as_deref(), Some("9f3a"));
        assert_eq!(
            app.notice,
            Some(Notice {
                kind: NoticeKind::Error,
                text: "Not accepted.".to_string()
            })
        );
    }

    #[test]
    fn a_token_is_not_shown_when_a_command_is_printed() {
        let command = Command::LogInWithToken(Secret("tok-12345".to_string()));
        assert!(!format!("{command:?}").contains("tok-12345"));
    }

    #[test]
    fn the_browser_login_shows_its_address_and_can_be_cancelled() {
        let (mut app, _) = App::new(context());
        app.on_event(Event::Connected {
            epoch: 1,
            result: Err(Disconnected::SignedOut(None)),
        });
        assert_eq!(
            choose(&mut app, HomeItem::LogInWithBrowser),
            vec![Command::LogInWithBrowser]
        );
        app.on_event(Event::LoginUrl(
            "https://corgea.example/authorize".to_string(),
        ));
        assert_eq!(
            app.modal,
            Some(Modal::BrowserLogin {
                url: Some("https://corgea.example/authorize".to_string())
            })
        );
        // Other keys leave it waiting.
        assert_eq!(press(&mut app, "x"), vec![]);
        assert!(app.modal.is_some());

        assert_eq!(
            app.on_key(key(KeyCode::Esc)),
            vec![Command::CancelBrowserLogin]
        );
        assert_eq!(app.modal, None);
        app.on_event(Event::LoggedIn(Err("The login was cancelled.".to_string())));
        assert_eq!(
            app.notice,
            Some(Notice {
                kind: NoticeKind::Info,
                text: "Login cancelled.".to_string()
            })
        );
    }

    #[test]
    fn a_finished_browser_login_closes_the_wait_and_connects() {
        let (mut app, _) = App::new(context());
        choose(&mut app, HomeItem::Settings);
        app.settings_cursor = 1;
        app.on_key(key(KeyCode::Enter));
        assert!(matches!(app.modal, Some(Modal::BrowserLogin { .. })));
        let commands = app.on_event(Event::LoggedIn(Ok("wxyz".to_string())));
        assert_eq!(app.modal, None);
        assert!(commands.contains(&Command::Connect { epoch: 2 }));
    }

    #[test]
    fn switching_project_shows_the_other_project_and_drops_this_ones_loads() {
        let mut app = loaded_app(vec![issue("i1", "HI", no_fix())]);
        // A search and an applied fix are about this project only.
        app.filters.search = "sql".to_string();
        app.applied.insert("i1".to_string());
        let commands = choose(&mut app, HomeItem::SwitchProject);
        let [Command::LoadProjects {
            request,
            search,
            page: 1,
        }] = &commands[..]
        else {
            panic!("expected one LoadProjects, got {commands:?}");
        };
        assert_eq!(search, "");
        app.on_event(Event::Projects {
            request: *request,
            page: 1,
            result: Ok(page(vec![project("billing"), project("shop")], 1)),
        });

        let commands = app.on_key(key(KeyCode::Enter));
        assert_eq!(commands[0], Command::UseProject("billing".to_string()));
        assert!(commands.contains(&Command::LoadCounts { epoch: 2 }));
        assert_eq!(app.context.project, "billing");
        assert_eq!(app.screen(), Screen::Home);
        assert!(app.issues.rows.is_empty() && app.details.is_empty());
        assert!(app.filters.is_empty() && app.applied.is_empty());

        // Counts that were on their way for the project left are dropped.
        app.on_event(Event::Counts {
            epoch: 1,
            result: Ok([9, 9, 9, 9]),
        });
        assert!(matches!(app.counts, Counts::Loading));
    }

    #[test]
    fn choosing_the_project_already_shown_changes_nothing() {
        let mut app = loaded_app(vec![]);
        let commands = choose(&mut app, HomeItem::SwitchProject);
        let Command::LoadProjects { request, .. } = commands[0] else {
            panic!("expected LoadProjects");
        };
        app.on_event(Event::Projects {
            request,
            page: 1,
            result: Ok(page(vec![project("shop")], 1)),
        });
        assert_eq!(app.on_key(key(KeyCode::Enter)), vec![]);
        assert_eq!(app.screen(), Screen::Home);
        assert_eq!(notice(&app), "Already showing project shop.");
    }

    #[test]
    fn projects_are_searched_on_the_server() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::SwitchProject);
        press(&mut app, "/");
        press(&mut app, " bill ");
        let commands = app.on_key(key(KeyCode::Enter));
        assert!(matches!(
            &commands[..],
            [Command::LoadProjects { search, page: 1, .. }] if search == "bill"
        ));
        assert_eq!(app.project_search, "bill");
    }

    fn counted(commands: &[Command]) -> Vec<(Family, &'static str)> {
        commands
            .iter()
            .filter_map(|command| match command {
                Command::CountIssues { family, status, .. } => Some((*family, *status)),
                _ => None,
            })
            .collect()
    }

    fn finding(id: &str) -> Finding {
        Finding {
            id: id.to_string(),
            severity: "HIGH".to_string(),
            title: "pyyaml 5.3 · CVE-2020-14343".to_string(),
            place: "requirements.txt".to_string(),
            status: Some("open".to_string()),
            facts: vec![("Fixed in", "5.4".to_string())],
            text: vec![("Summary", "Unsafe loading.".to_string())],
        }
    }

    #[test]
    fn the_issue_list_opens_on_open_sast_issues() {
        let (app, loads) = connected();
        assert_eq!(app.group, Group::Sast);
        assert!(loads.iter().any(|load| matches!(
            load,
            Command::LoadIssues {
                group: Group::Sast,
                status: "open",
                page: 1,
                ..
            }
        )));
    }

    #[test]
    fn left_and_right_move_along_the_groups_and_round_the_ends() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        let commands = app.on_key(key(KeyCode::Right));
        assert_eq!(app.group, Group::LogicAuth);
        assert!(matches!(
            &commands[0],
            Command::LoadIssues {
                group: Group::LogicAuth,
                status: "open",
                page: 1,
                ..
            }
        ));
        app.on_key(key(KeyCode::Left));
        app.on_key(key(KeyCode::Left));
        assert_eq!(app.group, Group::Iac);
        assert_eq!(app.screen(), Screen::Issues);
        app.on_key(key(KeyCode::Right));
        assert_eq!(app.group, Group::Sast);
    }

    #[test]
    fn tab_moves_along_the_statuses_and_each_group_keeps_its_own() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        app.on_key(key(KeyCode::Tab));
        let commands = app.on_key(key(KeyCode::Tab));
        assert!(matches!(
            &commands[..],
            [Command::LoadIssues {
                group: Group::Sast,
                status: "false_positive",
                ..
            }]
        ));
        assert_eq!(app.status_index(), 2);

        app.on_key(key(KeyCode::Right));
        assert_eq!(app.status_index(), 0);
        let back = app.on_key(key(KeyCode::BackTab));
        assert!(matches!(
            &back[..],
            [Command::LoadIssues {
                group: Group::LogicAuth,
                status: "duplicate",
                ..
            }]
        ));

        app.on_key(key(KeyCode::Left));
        assert_eq!(app.status_index(), 2);
    }

    #[test]
    fn a_group_without_statuses_has_no_status_to_move_to() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        let commands = app.on_key(key(KeyCode::Left));
        assert!(matches!(
            &commands[0],
            Command::LoadIssues {
                group: Group::Iac,
                status: "",
                ..
            }
        ));
        assert_eq!(app.on_key(key(KeyCode::Tab)), vec![]);
    }

    #[test]
    fn the_tabs_in_view_are_counted_once() {
        let mut app = loaded_app(vec![]);
        let opened = choose(&mut app, HomeItem::ReviewIssues);
        // Every group's first status, then the rest of the open group's.
        assert_eq!(
            counted(&opened),
            vec![
                (Family::Code, "open"),
                (Family::Container, "open"),
                (Family::Dependencies, "open"),
                (Family::CodeQuality, "open"),
                (Family::Iac, ""),
                (Family::Code, "fixed"),
                (Family::Code, "false_positive"),
                (Family::Code, "accepted_risk"),
                (Family::Code, "fix_in_progress"),
                (Family::Code, "duplicate"),
            ]
        );
        // The three security groups are counted together.
        assert_eq!(counted(&app.on_key(key(KeyCode::Right))), vec![]);
        app.on_key(key(KeyCode::Right));
        assert_eq!(
            counted(&app.on_key(key(KeyCode::Right))),
            vec![
                (Family::Container, "fixed"),
                (Family::Container, "false_positive"),
                (Family::Container, "accepted_risk"),
                (Family::Container, "duplicate"),
            ]
        );
        // Coming back asks for nothing again.
        app.on_key(key(KeyCode::Esc));
        assert_eq!(counted(&choose(&mut app, HomeItem::ReviewIssues)), vec![]);
        // Refreshing does.
        assert_eq!(counted(&press(&mut app, "r")).len(), 9);
    }

    #[test]
    fn a_count_is_kept_and_one_for_an_earlier_load_is_dropped() {
        let mut app = loaded_app(vec![]);
        let opened = choose(&mut app, HomeItem::ReviewIssues);
        let Some(Command::CountIssues { request, .. }) = opened.get(1) else {
            panic!("expected the counts to be asked for");
        };
        app.on_event(Event::Counted {
            request: *request,
            counts: vec![
                (Group::Sast, "open", Ok(38)),
                (Group::Secrets, "open", Err("no".to_string())),
            ],
        });
        assert_eq!(app.tab_count(Group::Sast, "open"), Some(&Ok(38)));
        assert_eq!(
            app.tab_count(Group::Secrets, "open"),
            Some(&Err("no".to_string()))
        );
        assert_eq!(app.tab_count(Group::Sast, "fixed"), None);

        press(&mut app, "r");
        assert_eq!(app.tab_count(Group::Sast, "open"), None);
        app.on_event(Event::Counted {
            request: *request,
            counts: vec![(Group::Sast, "open", Ok(38))],
        });
        assert_eq!(app.tab_count(Group::Sast, "open"), None);
    }

    #[test]
    fn a_short_page_of_sast_issues_is_topped_up() {
        let (mut app, loads) = connected();
        let request = loads
            .iter()
            .find_map(|load| match load {
                Command::LoadIssues { request, .. } => Some(*request),
                _ => None,
            })
            .unwrap();
        // Two rows were left of a page once the other groups' were taken out.
        let rows = vec![issue("i1", "HI", no_fix()), issue("i2", "HI", no_fix())];
        let commands = app.on_event(Event::Issues {
            request,
            page: 1,
            result: Ok(page(rows, 3)),
        });
        assert!(matches!(
            &commands[..],
            [Command::LoadIssues {
                group: Group::Sast,
                page: 2,
                ..
            }]
        ));
    }

    fn app_with_dependencies() -> App {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        for _ in 0..3 {
            app.on_key(key(KeyCode::Right));
        }
        let commands = app.on_key(key(KeyCode::Right));
        let Command::LoadIssues {
            request,
            group: Group::Dependencies,
            ..
        } = commands[0]
        else {
            panic!("expected the dependencies to be asked for");
        };
        app.on_event(Event::Findings {
            request,
            page: 1,
            result: Ok(page(vec![finding("d1"), finding("d2")], 1)),
        });
        app
    }

    #[test]
    fn dependency_findings_are_listed_and_opened_without_a_second_read() {
        let mut app = app_with_dependencies();
        assert_eq!(app.findings.rows.len(), 2);
        assert!(app.issues.rows.is_empty());
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.findings.selected().unwrap().id, "d2");
        assert_eq!(rest(&mut app), vec![]);

        assert_eq!(app.on_key(key(KeyCode::Enter)), vec![]);
        assert_eq!(app.screen(), Screen::Issue);
        app.on_key(key(KeyCode::Down));
        assert_eq!(app.finding_scroll, 1);
        app.on_key(key(KeyCode::Left));
        assert_eq!(app.screen(), Screen::Issues);
    }

    #[test]
    fn only_code_issues_have_a_fix_to_apply() {
        let mut app = app_with_dependencies();
        assert_eq!(press(&mut app, "a"), vec![]);
        assert_eq!(app.modal, None);
        assert_eq!(
            notice(&app),
            "Corgea generates and applies fixes for issues in code."
        );
    }

    #[test]
    fn a_page_for_the_group_left_behind_is_dropped() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        let commands = app.on_key(key(KeyCode::Right));
        let Command::LoadIssues { request, .. } = commands[0] else {
            panic!("expected a load");
        };
        app.on_key(key(KeyCode::Right));
        app.on_event(Event::Issues {
            request,
            page: 1,
            result: Ok(page(vec![issue("late", "HI", no_fix())], 1)),
        });
        assert!(app.issues.rows.is_empty());
    }

    fn bucket(key: BucketKey, count: u32) -> Bucket {
        Bucket {
            key,
            name: String::new(),
            count,
            urgencies: [0, count, 0, 0],
        }
    }

    /// The issue list by file, with two files loaded.
    fn app_by_file() -> App {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        press(&mut app, "v");
        let commands = press(&mut app, "v");
        let Command::LoadBuckets {
            request,
            grouping: IssueGrouping::FilePath,
            ..
        } = commands[0]
        else {
            panic!("expected the files to be asked for");
        };
        let files = vec![
            bucket(BucketKey::File("app/db.py".to_string()), 2),
            bucket(BucketKey::File("app/views.py".to_string()), 1),
        ];
        app.on_event(Event::Buckets {
            request,
            page: 1,
            result: Ok(page(files, 1)),
        });
        app
    }

    #[test]
    fn v_goes_round_all_category_and_file() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        let commands = press(&mut app, "v");
        assert_eq!(app.view, View::Category);
        assert!(matches!(
            &commands[..],
            [Command::LoadBuckets {
                group: Group::Sast,
                status: "open",
                grouping: IssueGrouping::Cwe,
                page: 1,
                ..
            }]
        ));
        assert!(app.lists_buckets());
        press(&mut app, "v");
        assert_eq!(app.view, View::File);
        let commands = press(&mut app, "v");
        assert_eq!(app.view, View::All);
        assert!(matches!(
            &commands[..],
            [Command::LoadIssues { within: None, .. }]
        ));
        assert!(!app.lists_buckets());
    }

    #[test]
    fn enter_opens_a_file_and_esc_returns_to_the_files() {
        let mut app = app_by_file();
        app.on_key(key(KeyCode::Down));
        let commands = app.on_key(key(KeyCode::Enter));
        assert!(matches!(
            &commands[..],
            [Command::LoadIssues { within: Some(BucketKey::File(path)), page: 1, .. }]
                if path == "app/views.py"
        ));
        assert!(!app.lists_buckets());
        answer(
            &mut app,
            &commands,
            vec![],
            vec![issue("i1", "HI", serde_json::json!({"status": "no_fix"}))],
        );
        assert_eq!(app.issues.rows.len(), 1);

        // Esc leaves the file, not the screen, and asks for nothing again.
        assert_eq!(app.on_key(key(KeyCode::Esc)), vec![]);
        assert_eq!(app.screen(), Screen::Issues);
        assert!(app.lists_buckets());
        assert!(app.issues.rows.is_empty());
        assert_eq!(
            app.buckets.selected().unwrap().key,
            BucketKey::File("app/views.py".to_string())
        );
        app.on_key(key(KeyCode::Esc));
        assert_eq!(app.screen(), Screen::Home);
    }

    #[test]
    fn another_tab_or_filter_leaves_the_open_file() {
        let mut app = app_by_file();
        app.on_key(key(KeyCode::Enter));
        let commands = app.on_key(key(KeyCode::Tab));
        assert_eq!(app.bucket, None);
        assert!(matches!(
            &commands[..],
            [Command::LoadBuckets {
                status: "fixed",
                ..
            }]
        ));

        app.on_key(key(KeyCode::Enter));
        let commands = app.on_key(key(KeyCode::Right));
        assert_eq!(app.bucket, None);
        assert!(matches!(
            &commands[0],
            Command::LoadBuckets {
                group: Group::LogicAuth,
                ..
            }
        ));
    }

    #[test]
    fn the_view_is_kept_for_code_groups_and_unused_elsewhere() {
        let mut app = app_by_file();
        for _ in 0..3 {
            app.on_key(key(KeyCode::Right));
        }
        // Container findings are listed as they are.
        assert_eq!(app.group, Group::Container);
        assert!(!app.lists_buckets());
        assert_eq!(press(&mut app, "v"), vec![]);
        assert_eq!(
            notice(&app),
            "Only issues in code are listed by category or by file."
        );
        assert_eq!(app.view, View::File);
        app.on_key(key(KeyCode::Right));
        let commands = app.on_key(key(KeyCode::Right));
        assert!(matches!(
            &commands[0],
            Command::LoadBuckets {
                group: Group::CodeQuality,
                grouping: IssueGrouping::FilePath,
                ..
            }
        ));
    }

    #[test]
    fn a_page_of_files_for_an_earlier_view_is_dropped() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        let commands = press(&mut app, "v");
        let Command::LoadBuckets { request, .. } = commands[0] else {
            panic!("expected the categories to be asked for");
        };
        press(&mut app, "v");
        app.on_event(Event::Buckets {
            request,
            page: 1,
            result: Ok(page(
                vec![bucket(BucketKey::Cwe("CWE-89".to_string()), 1)],
                1,
            )),
        });
        assert!(app.buckets.rows.is_empty());
    }

    #[test]
    fn a_short_sast_list_is_topped_up_a_few_pages_then_waits_for_the_user() {
        let (mut app, loads) = connected();
        let mut request_page = loads.iter().find_map(|load| match load {
            Command::LoadIssues { request, page, .. } => Some((*request, *page)),
            _ => None,
        });
        // Every page comes back with all of its rows taken out.
        let mut pages = 0;
        while let Some((request, page_number)) = request_page {
            pages += 1;
            let commands = app.on_event(Event::Issues {
                request,
                page: page_number,
                result: Ok(page(vec![], 100)),
            });
            request_page = commands.iter().find_map(|load| match load {
                Command::LoadIssues { request, page, .. } => Some((*request, *page)),
                _ => None,
            });
        }
        assert_eq!(pages, 1 + usize::from(MOST_FILLS));

        // Moving down the list asks for more.
        choose(&mut app, HomeItem::ReviewIssues);
        let commands = app.on_key(key(KeyCode::Down));
        assert!(matches!(
            &commands[..],
            [Command::LoadIssues { page, .. }] if usize::from(*page) == pages + 1
        ));
    }

    #[test]
    fn waiting_for_a_fix_stops_after_five_minutes_of_asking() {
        let mut app = app_with_open_issue(serde_json::json!({"status": "generating"}));
        let id = app.focus().unwrap();
        let generating = || {
            Ok(Box::new(issue(
                "i1",
                "HI",
                serde_json::json!({"status": "generating"}),
            )))
        };
        let mut polls = 0;
        while !app
            .on_event(Event::Issue {
                id: id.clone(),
                result: generating(),
            })
            .is_empty()
        {
            polls += 1;
            assert!(polls <= 1000, "the window never stops asking");
        }
        assert!(polls <= usize::from(MOST_FIX_POLLS));
        assert_eq!(
            notice(&app),
            "Corgea is still generating this fix. Select the issue again to keep checking."
        );
    }

    #[test]
    fn a_page_that_failed_is_not_asked_for_again_unasked() {
        let (mut app, loads) = connected();
        let request = loads
            .iter()
            .find_map(|load| match load {
                Command::LoadIssues { request, .. } => Some(*request),
                _ => None,
            })
            .unwrap();
        let more = app.on_event(Event::Issues {
            request,
            page: 1,
            result: Ok(page(vec![issue("i1", "HI", no_fix())], 3)),
        });
        assert!(matches!(&more[..], [Command::LoadIssues { page: 2, .. }]));
        let again = app.on_event(Event::Issues {
            request,
            page: 2,
            result: Err("503".to_string()),
        });
        assert_eq!(again, vec![]);
    }

    #[test]
    fn a_question_about_a_fix_goes_when_the_list_is_reloaded() {
        let mut app = app_with_open_issue(fix_with_patch());
        press(&mut app, "a");
        assert!(app.modal.is_some());
        // The scan ends, and the list comes back with another issue on top.
        app.on_event(Event::ScanFinished(Ok(0)));
        assert_eq!(app.modal, None);
    }

    #[test]
    fn refreshing_an_issue_already_on_its_way_asks_nothing_more() {
        let mut app = app_with_open_issue(serde_json::json!({"status": "generating"}));
        app.on_key(key(KeyCode::Enter));
        assert_eq!(app.screen(), Screen::Issue);
        assert_eq!(press(&mut app, "r"), vec![]);
    }

    #[test]
    fn the_home_cursor_stays_on_its_entry_when_the_menu_changes() {
        let mut app = loaded_app(vec![]);
        while app.home_items()[app.home_index()] != HomeItem::Settings {
            app.on_key(key(KeyCode::Down));
        }
        // Logged out, the menu is another one; Settings is still in it.
        app.connection = Connection::SignedOut(None);
        assert_eq!(app.home_items()[app.home_index()], HomeItem::Settings);
    }

    #[test]
    fn a_project_is_not_chosen_while_still_connecting() {
        let mut app = loaded_app(vec![]);
        app.connection = Connection::Connecting;
        assert_eq!(app.use_project("other".to_string()), vec![]);
        assert_eq!(app.context.project, "shop");
    }

    #[test]
    fn help_opens_and_any_key_closes_it() {
        let mut app = loaded_app(vec![]);
        press(&mut app, "?");
        assert_eq!(app.modal, Some(Modal::Help));
        assert_eq!(press(&mut app, "q"), vec![]);
        assert_eq!(app.modal, None);
        assert!(!app.quit);
    }
}
