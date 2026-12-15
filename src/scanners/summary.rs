use crate::utils::api::{get_all_issues, get_all_sca_issues, FalsePositives, Issue, SCAIssue};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub const ALL: [Severity; 4] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
    ];

    /// The code the server has for the urgency of a code issue.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Critical => "CR",
            Self::High => "HI",
            Self::Medium => "ME",
            Self::Low => "LO",
        }
    }

    fn parse(urgency: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.code() == urgency)
    }

    fn parse_dependency(severity: Option<&str>) -> Option<Self> {
        let severity = severity?;
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.key().eq_ignore_ascii_case(severity))
    }

    fn key(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
        }
    }

    fn sgr(self) -> &'static str {
        match self {
            Self::Critical => "38;5;203",
            Self::High => "38;5;208",
            Self::Medium => "38;5;220",
            Self::Low => "38;5;250",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Open,
    FixInProgress,
    Fixed,
    AcceptedRisk,
    FalsePositive,
    Duplicate,
}

struct StatusInfo {
    status: Status,
    wire: &'static str,
    key: &'static str,
    label: &'static str,
    meaning: &'static str,
}

const STATUSES: [StatusInfo; 6] = [
    StatusInfo {
        status: Status::Open,
        wire: "open",
        key: "open",
        label: "Open",
        meaning: "to fix; the scan page count",
    },
    StatusInfo {
        status: Status::FixInProgress,
        wire: "fix_in_progress",
        key: "fix_in_progress",
        label: "Fix in Progress",
        meaning: "a fix is underway",
    },
    StatusInfo {
        status: Status::Fixed,
        wire: "fixed",
        key: "fixed",
        label: "Fixed",
        meaning: "resolved",
    },
    StatusInfo {
        status: Status::AcceptedRisk,
        wire: "accepted_risk",
        key: "accepted_risk",
        label: "Accepted Risk",
        meaning: "risk accepted by your team",
    },
    StatusInfo {
        status: Status::FalsePositive,
        wire: "false_positive",
        key: "false_positive",
        label: "False Positive",
        meaning: "not a real security issue",
    },
    StatusInfo {
        status: Status::Duplicate,
        wire: "duplicate",
        key: "duplicate",
        label: "Duplicate",
        meaning: "same as another finding",
    },
];

impl Status {
    fn index(self) -> usize {
        match self {
            Self::Open => 0,
            Self::FixInProgress => 1,
            Self::Fixed => 2,
            Self::AcceptedRisk => 3,
            Self::FalsePositive => 4,
            Self::Duplicate => 5,
        }
    }

    fn parse(status: &str) -> Option<Self> {
        STATUSES
            .iter()
            .find(|info| info.wire == status)
            .map(|info| info.status)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SeverityCounts([usize; Severity::ALL.len()]);

impl SeverityCounts {
    pub fn get(&self, severity: Severity) -> usize {
        self.0[severity.index()]
    }

    fn add(&mut self, severity: Severity) {
        self.0[severity.index()] += 1;
    }

    pub fn total(&self) -> usize {
        self.0.iter().sum()
    }

    fn json(&self) -> Value {
        let mut map = Map::new();
        for severity in Severity::ALL {
            map.insert(severity.key().into(), self.get(severity).into());
        }
        map.insert("total".into(), self.total().into());
        Value::Object(map)
    }
}

impl std::ops::AddAssign for SeverityCounts {
    fn add_assign(&mut self, other: Self) {
        for (slot, count) in self.0.iter_mut().zip(other.0) {
            *slot += count;
        }
    }
}

/// Counts by severity, plus the findings whose severity is missing or unknown,
/// which count in the total only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    pub rated: SeverityCounts,
    pub unrated: usize,
}

impl Tally {
    pub fn total(&self) -> usize {
        self.rated.total() + self.unrated
    }

    fn add(&mut self, severity: Option<Severity>) {
        match severity {
            Some(severity) => self.rated.add(severity),
            None => self.unrated += 1,
        }
    }

    fn json(&self) -> Value {
        let mut json = self.rated.json();
        json["unrated"] = self.unrated.into();
        json["total"] = self.total().into();
        json
    }
}

impl From<SeverityCounts> for Tally {
    fn from(rated: SeverityCounts) -> Self {
        Tally { rated, unrated: 0 }
    }
}

impl std::ops::Add for Tally {
    type Output = Tally;

    fn add(mut self, other: Self) -> Self {
        self.rated += other.rated;
        self.unrated += other.unrated;
        self
    }
}

/// Dependency findings split into malicious packages and the rest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DependencyKinds {
    pub malicious: Tally,
    pub vulnerable: Tally,
}

impl DependencyKinds {
    fn add(&mut self, issue: &SCAIssue) {
        let tally = if issue.classification.as_deref() == Some("malicious") {
            &mut self.malicious
        } else {
            &mut self.vulnerable
        };
        tally.add(Severity::parse_dependency(issue.severity.as_deref()));
    }

    fn all(&self) -> Tally {
        self.malicious + self.vulnerable
    }

    fn json(&self) -> Value {
        json!({
            "malicious": self.malicious.json(),
            "vulnerable": self.vulnerable.json(),
            "total": self.all().total(),
        })
    }
}

/// The scan's dependency findings by the status the server reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencyStatuses {
    pub open: DependencyKinds,
    pub other: usize,
    /// `status: null`: no triage record. Doghouse's Dependencies page lists
    /// these under no status, so they count in the totals only.
    pub untriaged: DependencyKinds,
    pub unrecognized: Unrecognized,
}

/// The scan's dependency findings in any status, and by status when the
/// server reports one for each finding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencyCounts {
    pub any_status: DependencyKinds,
    /// `None` when a finding comes without a `status` key, as from servers
    /// before doghouse#2913: the open count is then unknown, never guessed.
    pub by_status: Option<DependencyStatuses>,
}

impl DependencyCounts {
    fn count(issues: &[SCAIssue]) -> Self {
        let mut any_status = DependencyKinds::default();
        let mut by_status = (!issues.is_empty()).then(DependencyStatuses::default);
        for issue in issues {
            any_status.add(issue);
            let Some(statuses) = by_status.as_mut() else {
                continue;
            };
            match &issue.status {
                None => by_status = None,
                Some(None) => statuses.untriaged.add(issue),
                Some(Some(wire)) => match Status::parse(wire) {
                    Some(Status::Open) => statuses.open.add(issue),
                    Some(_) => statuses.other += 1,
                    None => {
                        statuses.unrecognized.count += 1;
                        statuses
                            .unrecognized
                            .values
                            .insert(format!("status={wire}"));
                    }
                },
            }
        }
        DependencyCounts {
            any_status,
            by_status,
        }
    }

    /// `by_status`, or all zeros when there are no findings: nothing about
    /// them is unknown, whatever the server version. The human summary keeps
    /// `by_status` so that case prints as it did before statuses existed.
    fn known_statuses(&self) -> Option<DependencyStatuses> {
        match &self.by_status {
            Some(statuses) => Some(statuses.clone()),
            None if self.any_status.all().total() == 0 => Some(DependencyStatuses::default()),
            None => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RecentScanReuse {
    #[default]
    NotRequested,
    NotReused,
    Reused,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanInfo {
    pub id: String,
    pub project: String,
    pub branch: Option<String>,
    pub git_sha: Option<String>,
    pub reused_recent_scan: RecentScanReuse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    NotRequested,
    Passed { condition: String },
    Failed { condition: String, tripped: usize },
}

impl Gate {
    pub fn exit_code(&self) -> i32 {
        match self {
            Gate::Failed { .. } => 1,
            Gate::NotRequested | Gate::Passed { .. } => 0,
        }
    }

    fn result(&self) -> &'static str {
        match self {
            Gate::NotRequested => "none",
            Gate::Passed { .. } => "pass",
            Gate::Failed { .. } => "fail",
        }
    }

    fn condition(&self) -> &str {
        match self {
            Gate::NotRequested => "",
            Gate::Passed { condition } | Gate::Failed { condition, .. } => condition,
        }
    }

    fn tripped(&self) -> usize {
        match self {
            Gate::Failed { tripped, .. } => *tripped,
            Gate::NotRequested | Gate::Passed { .. } => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRow {
    pub id: String,
    pub severity: Severity,
    pub cwe: String,
    pub title: String,
    pub path: String,
    pub line: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unrecognized {
    pub count: usize,
    pub values: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSummary {
    pub scan: ScanInfo,
    pub gate: Gate,
    by_status: [SeverityCounts; STATUSES.len()],
    pub unrecognized: Unrecognized,
    pub dependencies: Result<DependencyCounts, String>,
    pub fix_first: Vec<IssueRow>,
    pub results_url: String,
}

const FIX_FIRST_LIMIT: usize = 5;

const CODE_ROW_LABEL: &str = "SAST, Logic & Auth, Secrets";

fn is_false_positive(issue: &Issue) -> bool {
    issue.status == "false_positive"
        || issue.auto_triage.false_positive_detection.status == "false_positive"
}

fn classify(issue: &Issue) -> Result<(Status, Severity), Vec<String>> {
    let status = if is_false_positive(issue) {
        Some(Status::FalsePositive)
    } else {
        Status::parse(&issue.status)
    };
    let severity = Severity::parse(&issue.urgency);
    match (status, severity) {
        (Some(status), Some(severity)) => Ok((status, severity)),
        _ => {
            let mut unknown = Vec::new();
            if status.is_none() {
                unknown.push(format!("status={}", issue.status));
            }
            if severity.is_none() {
                unknown.push(format!("urgency={}", issue.urgency));
            }
            Err(unknown)
        }
    }
}

pub fn legacy_urgency_counts(issues: &[Issue]) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for issue in issues.iter().filter(|issue| !is_false_positive(issue)) {
        *counts.entry(issue.urgency.clone()).or_insert(0) += 1;
    }
    counts
}

pub struct ScanIssues {
    code: Vec<Issue>,
    dependencies: Result<Vec<SCAIssue>, String>,
}

impl ScanIssues {
    /// A failed dependency read is kept, not raised: the summary reports it
    /// and the code issues still print.
    pub fn fetch(
        url: &str,
        project: &str,
        scan_id: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let code = get_all_issues(url, project, Some(scan_id.into()), FalsePositives::Include)?;
        let dependencies =
            get_all_sca_issues(url, project, Some(scan_id.into())).map_err(|e| e.to_string());
        Ok(Self { code, dependencies })
    }

    #[cfg(test)]
    pub fn including_false_positives(issues: Vec<Issue>) -> Self {
        Self {
            code: issues,
            dependencies: Ok(Vec::new()),
        }
    }

    #[cfg(test)]
    pub fn with_dependencies(self, dependencies: Result<Vec<SCAIssue>, String>) -> Self {
        Self {
            dependencies,
            ..self
        }
    }

    pub fn as_slice(&self) -> &[Issue] {
        &self.code
    }

    pub fn dependencies(&self) -> Result<&[SCAIssue], &str> {
        self.dependencies.as_deref().map_err(String::as_str)
    }
}

impl ScanSummary {
    pub fn build(scan: ScanInfo, gate: Gate, issues: &ScanIssues, results_url: String) -> Self {
        let mut by_status = [SeverityCounts::default(); STATUSES.len()];
        let mut unrecognized = Unrecognized::default();
        let mut open = Vec::new();
        for issue in issues.as_slice() {
            match classify(issue) {
                Ok((status, severity)) => {
                    by_status[status.index()].add(severity);
                    if status == Status::Open {
                        open.push(IssueRow {
                            id: issue.id.clone(),
                            severity,
                            cwe: issue.classification.id.clone(),
                            title: issue.classification.name.clone(),
                            path: issue.location.file.path.clone(),
                            line: issue.location.line_number,
                        });
                    }
                }
                Err(values) => {
                    unrecognized.count += 1;
                    unrecognized.values.extend(values);
                }
            }
        }
        open.sort_by(|a, b| {
            (a.severity, &a.path, a.line, &a.id).cmp(&(b.severity, &b.path, b.line, &b.id))
        });
        open.truncate(FIX_FIRST_LIMIT);
        ScanSummary {
            scan,
            gate,
            by_status,
            unrecognized,
            dependencies: issues
                .dependencies()
                .map(DependencyCounts::count)
                .map_err(str::to_string),
            fix_first: open,
            results_url,
        }
    }

    pub fn counts(&self, status: Status) -> SeverityCounts {
        self.by_status[status.index()]
    }

    /// `None` when the dependency read failed: the total is unknown, and a
    /// count without dependencies would read as clean for a malware-only scan.
    pub fn total_findings(&self) -> Option<usize> {
        let dependencies = self.dependencies.as_ref().ok()?.any_status.all().total();
        Some(self.code_findings() + dependencies)
    }

    fn dependency_statuses(&self) -> Option<&DependencyStatuses> {
        self.dependencies.as_ref().ok()?.by_status.as_ref()
    }

    /// Open code findings, plus open dependency findings when the server
    /// reports their status.
    fn open(&self) -> Tally {
        let code = self.counts(Status::Open).into();
        match self.dependency_statuses() {
            Some(statuses) => code + statuses.open.all(),
            None => code,
        }
    }

    /// `None` when the dependency read failed or a dependency finding's status
    /// is unknown. A scan with no dependency findings has its open count.
    pub fn open_findings(&self) -> Option<usize> {
        self.dependencies.as_ref().ok()?.known_statuses()?;
        Some(self.open().total())
    }

    /// Code and dependency findings with a value this CLI does not recognize.
    fn all_unrecognized(&self) -> Unrecognized {
        let mut all = self.unrecognized.clone();
        if let Some(statuses) = self.dependency_statuses() {
            all.count += statuses.unrecognized.count;
            all.values
                .extend(statuses.unrecognized.values.iter().cloned());
        }
        all
    }

    fn code_findings(&self) -> usize {
        self.by_status
            .iter()
            .map(SeverityCounts::total)
            .sum::<usize>()
            + self.unrecognized.count
    }

    fn all_statuses(&self) -> SeverityCounts {
        let mut all = SeverityCounts::default();
        for counts in &self.by_status {
            all += *counts;
        }
        all
    }
}

const TOTAL_HEADER: &str = "Total";
const LABEL_MIN_WIDTH: usize = 24;
const CELL_GAP: usize = 2;

const PLAIN: &str = "";
const BOLD: &str = "1";
const DIM: &str = "2";
const GREEN: &str = "32";
const RED: &str = "31";
const MALWARE: &str = "1;31";
const LINK: &str = "38;5;75;4";

struct Ledger {
    color: bool,
    label_width: usize,
}

impl Ledger {
    fn paint(&self, text: &str, sgr: &str) -> String {
        if self.color && !sgr.is_empty() {
            format!("\x1b[{sgr}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn width(&self) -> usize {
        self.label_width
            + Severity::ALL
                .iter()
                .map(|severity| severity.label().len() + CELL_GAP)
                .sum::<usize>()
            + TOTAL_HEADER.len()
            + CELL_GAP
    }

    fn label(&self, text: &str, sgr: &str) -> String {
        let pad = self.label_width.saturating_sub(text.len());
        format!("{}{}", self.paint(text, sgr), " ".repeat(pad))
    }

    fn cell(&self, header: &str, text: &str, sgr: &str) -> String {
        let pad = (header.len() + CELL_GAP).saturating_sub(text.len());
        format!("{}{}", " ".repeat(pad), self.paint(text, sgr))
    }

    fn rule(&self) -> String {
        format!("{}\n", self.paint(&"-".repeat(self.width()), DIM))
    }

    fn header(&self, title: &str) -> String {
        let mut out = self.label(title, BOLD);
        for severity in Severity::ALL {
            out.push_str(&self.cell(severity.label(), severity.label(), severity.sgr()));
        }
        out.push_str(&self.cell(TOTAL_HEADER, TOTAL_HEADER, BOLD));
        out.push('\n');
        out
    }

    fn row(&self, label: &str, label_sgr: &str, counts: &Tally) -> String {
        let mut out = self.label(label, label_sgr);
        for severity in Severity::ALL {
            let count = counts.rated.get(severity);
            let sgr = if count == 0 { DIM } else { severity.sgr() };
            out.push_str(&self.cell(severity.label(), &count.to_string(), sgr));
        }
        out.push_str(&self.cell(TOTAL_HEADER, &counts.total().to_string(), BOLD));
        out.push('\n');
        out
    }

    fn table(&self, title: &str, rows: &[(&str, Tally)], total: (&str, Tally)) -> String {
        let mut out = self.header(title);
        out.push_str(&self.rule());
        for (label, counts) in rows {
            out.push_str(&self.row(label, PLAIN, counts));
        }
        out.push_str(&self.rule());
        out.push_str(&self.row(total.0, BOLD, &total.1));
        out
    }
}

pub fn render_human(summary: &ScanSummary, color: bool) -> String {
    const OPEN_TITLE: &str = "Open issues";
    const OPEN_TOTAL: &str = "Total open";
    const DEPENDENCY_TITLE: &str = "Dependencies, any status";
    const DEPENDENCY_TOTAL: &str = "Total dependencies";
    const STATUS_TITLE: &str = "Code findings by status";
    const STATUS_TOTAL: &str = "Total";

    const MALICIOUS_ROW: &str = "Malicious packages";
    const VULNERABLE_ROW: &str = "Vulnerable packages";

    let mut open_rows = vec![(CODE_ROW_LABEL, summary.counts(Status::Open).into())];
    if let Some(statuses) = summary.dependency_statuses() {
        open_rows.push((MALICIOUS_ROW, statuses.open.malicious));
        open_rows.push((VULNERABLE_ROW, statuses.open.vulnerable));
    }
    let dependency_rows: Vec<(&str, Tally)> = match &summary.dependencies {
        Ok(counts) => vec![
            (MALICIOUS_ROW, counts.any_status.malicious),
            (VULNERABLE_ROW, counts.any_status.vulnerable),
        ],
        Err(_) => Vec::new(),
    };
    let status_rows: Vec<(&str, Tally)> = STATUSES
        .iter()
        .map(|info| (info.label, summary.counts(info.status).into()))
        .collect();
    let longest_label = [
        OPEN_TITLE,
        OPEN_TOTAL,
        DEPENDENCY_TITLE,
        DEPENDENCY_TOTAL,
        STATUS_TITLE,
        STATUS_TOTAL,
    ]
    .into_iter()
    .chain(
        open_rows
            .iter()
            .chain(&dependency_rows)
            .chain(&status_rows)
            .map(|(label, _)| *label),
    )
    .map(str::len)
    .max()
    .unwrap_or(0);
    let ledger = Ledger {
        color,
        label_width: (longest_label + 1).max(LABEL_MIN_WIDTH),
    };

    let scan = &summary.scan;
    let open = summary.open().total();
    let code = summary.code_findings();
    let mut title = format!("Scan complete: {}", scan.project);
    if let Some(branch) = &scan.branch {
        title.push_str(&format!(", branch {branch}"));
    }
    title.push_str(&format!(", scan {}", scan.id));
    let mut out = format!("\n{}\n", ledger.paint(&title, BOLD));
    if scan.reused_recent_scan == RecentScanReuse::Reused {
        out.push_str("Reused a recent scan of this commit.\n");
    }
    let unrecognized = summary.all_unrecognized().count;
    let unrecognized_note = if unrecognized > 0 {
        format!(", {unrecognized} unrecognized")
    } else {
        String::new()
    };
    // Without the dependency findings the total is unknown: name the count
    // as code findings so it never reads as the scan's total.
    let code_other = code - summary.counts(Status::Open).total() - summary.unrecognized.count;
    let (total, kind, other, dependency_note) = match &summary.dependencies {
        Ok(counts) => {
            let dependencies = counts.any_status.all().total();
            match &counts.by_status {
                Some(statuses) => {
                    let untriaged = match statuses.untriaged.all().total() {
                        0 => String::new(),
                        untriaged => format!(", {untriaged} with no status"),
                    };
                    (
                        code + dependencies,
                        "",
                        code_other + statuses.other,
                        format!("{untriaged}, {dependencies} of them in dependencies"),
                    )
                }
                None => (
                    code + dependencies,
                    "",
                    code_other,
                    format!(", {dependencies} in dependencies"),
                ),
            }
        }
        Err(_) => (
            code,
            "code ",
            code_other,
            ", dependencies not fetched".to_string(),
        ),
    };
    out.push_str(&format!(
        "{total} {kind}{} in this scan: {}, {other} in other states{unrecognized_note}{dependency_note}.\n",
        if total == 1 { "finding" } else { "findings" },
        ledger.paint(&format!("{open} open"), BOLD),
    ));
    if let Ok(counts) = &summary.dependencies {
        let malicious = counts.any_status.malicious.total();
        if malicious > 0 {
            // Name malware with no status: `0 open` alone would read as clean.
            let open_note = match &counts.by_status {
                Some(statuses) => {
                    let mut note = format!(", {} open", statuses.open.malicious.total());
                    match statuses.untriaged.malicious.total() {
                        0 => {}
                        untriaged => note.push_str(&format!(", {untriaged} with no status")),
                    }
                    note
                }
                None => String::new(),
            };
            out.push_str(&format!(
                "{} {malicious} malicious {} in this scan's dependencies{open_note}.\n",
                ledger.paint("Malware:", MALWARE),
                if malicious == 1 {
                    "package"
                } else {
                    "packages"
                }
            ));
        }
    }
    out.push('\n');

    out.push_str(&ledger.table(OPEN_TITLE, &open_rows, (OPEN_TOTAL, summary.open())));
    out.push('\n');
    match &summary.dependencies {
        Ok(counts) => {
            let all = counts.any_status.all();
            out.push_str(&ledger.table(
                DEPENDENCY_TITLE,
                &dependency_rows,
                (DEPENDENCY_TOTAL, all),
            ));
            match all.unrated {
                0 => {}
                1 => out.push_str(
                    "1 dependency finding has no severity this CLI recognizes. It counts in Total only.\n",
                ),
                unrated => out.push_str(&format!(
                    "{unrated} dependency findings have no severity this CLI recognizes. They count in Total only.\n"
                )),
            }
            match counts
                .by_status
                .as_ref()
                .map_or(0, |statuses| statuses.untriaged.all().total())
            {
                0 => {}
                1 => out.push_str(
                    "1 dependency finding has no status (no triage record). It counts in the totals only.\n",
                ),
                untriaged => out.push_str(&format!(
                    "{untriaged} dependency findings have no status (no triage record). They count in the totals only.\n"
                )),
            }
        }
        Err(error) => out.push_str(&format!(
            "{} {error}\n",
            ledger.paint("Dependency findings could not be fetched:", RED)
        )),
    }
    out.push('\n');
    out.push_str(&ledger.table(
        STATUS_TITLE,
        &status_rows,
        (STATUS_TOTAL, summary.all_statuses().into()),
    ));

    let unrecognized = summary.all_unrecognized();
    if unrecognized.count > 0 {
        out.push_str(&format!(
            "\n{} more finding(s) have a value this CLI does not recognize ({}). They count in the total above only; update the CLI to see them in a row.\n",
            unrecognized.count,
            unrecognized_list(&unrecognized)
        ));
    }

    match &summary.gate {
        Gate::NotRequested => {}
        Gate::Passed { condition } => out.push_str(&format!(
            "\n{} {condition}\n",
            ledger.paint("Gate passed:", GREEN)
        )),
        Gate::Failed { condition, tripped } => out.push_str(&format!(
            "\n{} {condition} matched {tripped} finding(s). Exiting with code {}.\n",
            ledger.paint("Gate failed:", RED),
            summary.gate.exit_code()
        )),
    }

    out.push_str(&format!(
        "\n{}{}{}\n",
        ledger.paint("Go to ", DIM),
        ledger.paint(&summary.results_url, LINK),
        ledger.paint(" to see results.", DIM)
    ));
    out
}

fn unrecognized_list(unrecognized: &Unrecognized) -> String {
    unrecognized
        .values
        .iter()
        .cloned()
        .collect::<Vec<_>>()
        .join(", ")
}

fn tsv_cell(value: &str) -> String {
    value.replace(['\t', '\r', '\n'], " ")
}

pub fn render_agent(summary: &ScanSummary) -> String {
    let gate = &summary.gate;
    let scan = &summary.scan;
    let mut out = String::new();
    out.push_str("record\tresult\texit_code\tcondition\ttripped\n");
    out.push_str(&format!(
        "gate\t{}\t{}\t{}\t{}\n",
        gate.result(),
        gate.exit_code(),
        tsv_cell(gate.condition()),
        gate.tripped()
    ));
    out.push_str("record\tid\tproject\tbranch\tgit_sha\treused_recent_scan\tresults_url\n");
    out.push_str(&format!(
        "scan\t{}\t{}\t{}\t{}\t{}\t{}\n",
        tsv_cell(&scan.id),
        tsv_cell(&scan.project),
        tsv_cell(scan.branch.as_deref().unwrap_or("")),
        tsv_cell(scan.git_sha.as_deref().unwrap_or("")),
        match scan.reused_recent_scan {
            RecentScanReuse::NotRequested => "",
            RecentScanReuse::NotReused => "false",
            RecentScanReuse::Reused => "true",
        },
        tsv_cell(&summary.results_url)
    ));
    let open = summary.open();
    out.push_str("record\tseverity\topen\n");
    for severity in Severity::ALL {
        out.push_str(&format!(
            "severity\t{}\t{}\n",
            severity.key(),
            open.rated.get(severity)
        ));
    }
    // Only open dependency findings can lack a severity; old servers never
    // print this row.
    if open.unrated > 0 {
        out.push_str(&format!("severity\tunrated\t{}\n", open.unrated));
    }
    out.push_str("record\tstatus\tcritical\thigh\tmedium\tlow\ttotal\tmeaning\n");
    for info in &STATUSES {
        let counts = summary.counts(info.status);
        out.push_str(&format!("status\t{}", info.key));
        for severity in Severity::ALL {
            out.push_str(&format!("\t{}", counts.get(severity)));
        }
        out.push_str(&format!("\t{}\t{}\n", counts.total(), info.meaning));
    }
    match &summary.dependencies {
        Ok(counts) => {
            out.push_str("record\tkind\tcritical\thigh\tmedium\tlow\tunrated\ttotal\n");
            let mut kinds = vec![("dependency", counts.any_status)];
            if let Some(statuses) = &counts.by_status {
                kinds.push(("dependency_open", statuses.open));
            }
            for (record, kinds) in kinds {
                for (kind, tally) in [
                    ("malicious", kinds.malicious),
                    ("vulnerable", kinds.vulnerable),
                ] {
                    out.push_str(&format!("{record}\t{kind}"));
                    for severity in Severity::ALL {
                        out.push_str(&format!("\t{}", tally.rated.get(severity)));
                    }
                    out.push_str(&format!("\t{}\t{}\n", tally.unrated, tally.total()));
                }
            }
            let untriaged = counts
                .by_status
                .as_ref()
                .map_or(0, |statuses| statuses.untriaged.all().total());
            if untriaged > 0 {
                out.push_str("record\tcount\n");
                out.push_str(&format!("dependency_no_status\t{untriaged}\n"));
            }
        }
        Err(error) => {
            out.push_str("record\terror\n");
            out.push_str(&format!("dependency_error\t{}\n", tsv_cell(error)));
        }
    }
    let unrecognized = summary.all_unrecognized();
    if unrecognized.count > 0 {
        out.push_str("record\tcount\tvalues\n");
        out.push_str(&format!(
            "unrecognized\t{}\t{}\n",
            unrecognized.count,
            tsv_cell(&unrecognized_list(&unrecognized))
        ));
    }
    if !summary.fix_first.is_empty() {
        out.push_str("record\tid\tseverity\tcwe\ttitle\tlocation\n");
        for row in &summary.fix_first {
            out.push_str(&format!(
                "issue\t{}\t{}\t{}\t{}\t{}:{}\n",
                tsv_cell(&row.id),
                row.severity.key(),
                tsv_cell(&row.cwe),
                tsv_cell(&row.title),
                tsv_cell(&row.path),
                row.line
            ));
        }
    }
    out
}

pub fn agent_hints(summary: &ScanSummary) -> String {
    let issue_id = summary
        .fix_first
        .first()
        .map(|row| row.id.as_str())
        .unwrap_or("<ISSUE_ID>");
    format!(
        "Hint: Run `corgea ls --issues --scan-id {scan} --json` to list every finding in this scan.\n\
         Hint: Run `corgea inspect --issue {issue_id}` to read one finding.\n\
         Hint: Run `corgea inspect --issue --diff {issue_id}` to see its suggested fix.\n",
        scan = summary.scan.id
    )
}

pub fn render_json(summary: &ScanSummary) -> String {
    let scan = &summary.scan;
    let mut scan_json = json!({
        "id": scan.id,
        "project": scan.project,
        "branch": scan.branch,
        "git_sha": scan.git_sha,
    });
    match scan.reused_recent_scan {
        RecentScanReuse::NotRequested => {}
        RecentScanReuse::NotReused => scan_json["reused_recent_scan"] = false.into(),
        RecentScanReuse::Reused => scan_json["reused_recent_scan"] = true.into(),
    }
    let gate = &summary.gate;
    let unrecognized = summary.all_unrecognized();
    let mut by_status = Map::new();
    for info in &STATUSES {
        by_status.insert(info.key.into(), summary.counts(info.status).json());
    }
    let fix_first: Vec<Value> = summary
        .fix_first
        .iter()
        .map(|row| {
            json!({
                "id": row.id,
                "severity": row.severity.key(),
                "cwe": row.cwe,
                "title": row.title,
                "path": row.path,
                "line": row.line,
            })
        })
        .collect();
    let document = json!({
        "schema_version": 2,
        "scan": scan_json,
        "gate": {
            "result": gate.result(),
            "exit_code": gate.exit_code(),
            "condition": match gate {
                Gate::NotRequested => Value::Null,
                _ => gate.condition().into(),
            },
            "tripped": gate.tripped(),
        },
        "total_findings": summary.total_findings(),
        "open_findings": summary.open_findings(),
        "by_status": by_status,
        "dependencies": match &summary.dependencies {
            Ok(counts) => {
                let mut json = counts.any_status.json();
                let statuses = counts.known_statuses();
                json["open"] = statuses
                    .as_ref()
                    .map_or(Value::Null, |statuses| statuses.open.json());
                json["untriaged"] = statuses
                    .map(|statuses| statuses.untriaged.all().total())
                    .into();
                json["error"] = Value::Null;
                json
            }
            Err(error) => json!({
                "malicious": null,
                "vulnerable": null,
                "total": null,
                "open": null,
                "untriaged": null,
                "error": error,
            }),
        },
        "unrecognized": {
            "count": unrecognized.count,
            "values": unrecognized.values,
        },
        "fix_first": fix_first,
        "results_url": summary.results_url,
    });
    format!(
        "{}\n",
        serde_json::to_string_pretty(&document).expect("serialize summary")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::api::{
        AutoTriage, Classification, CorgeaFile, FalsePositiveDetection, Location, Project,
        SCALocation, SCAPackage,
    };

    fn issue(id: &str, status: &str, urgency: &str, path: &str, line: u32) -> Issue {
        Issue {
            id: id.into(),
            scan_id: None,
            status: status.into(),
            urgency: urgency.into(),
            created_at: String::new(),
            classification: Classification {
                id: "CWE-89".into(),
                name: "SQL Injection".into(),
                description: None,
            },
            location: Location {
                file: CorgeaFile {
                    name: String::new(),
                    language: None,
                    path: path.into(),
                },
                line_number: line,
                project: Project {
                    name: String::new(),
                    branch: None,
                    git_sha: None,
                },
            },
            details: None,
            auto_triage: AutoTriage {
                false_positive_detection: FalsePositiveDetection {
                    status: "valid".into(),
                    reasoning: None,
                },
            },
            auto_fix_suggestion: None,
            scanner_metadata: None,
            metadata: None,
            reachability: None,
        }
    }

    fn dependency(name: &str, severity: Option<&str>, classification: Option<&str>) -> SCAIssue {
        SCAIssue {
            id: format!("sca-{name}"),
            created_at: String::new(),
            description: None,
            details: None,
            severity: severity.map(str::to_string),
            classification: classification.map(str::to_string),
            cve: None,
            status: None,
            package: SCAPackage {
                name: Some(name.into()),
                version: Some("1.0.0".into()),
                ecosystem: Some("npm".into()),
                fix_version: None,
            },
            location: SCALocation {
                path: "package-lock.json".into(),
            },
            reachability: None,
        }
    }

    /// The production case: no code issues, lockfiles pinning malware.
    fn malware_dependencies() -> Vec<SCAIssue> {
        vec![
            dependency("flatmap-stream", Some("CRITICAL"), Some("malicious")),
            dependency("rustdecimal", None, Some("malicious")),
            dependency("lodash", Some("high"), None),
        ]
    }

    fn summary_with_dependencies(
        dependencies: Result<Vec<SCAIssue>, String>,
        issues: Vec<Issue>,
    ) -> ScanSummary {
        ScanSummary::build(
            scan_info(),
            Gate::NotRequested,
            &ScanIssues::including_false_positives(issues).with_dependencies(dependencies),
            "https://corgea.test/scan".into(),
        )
    }

    fn held_false_positive(id: &str, urgency: &str) -> Issue {
        let mut issue = issue(id, "open", urgency, "src/held.js", 1);
        issue.auto_triage.false_positive_detection.status = "false_positive".into();
        issue
    }

    fn mixed_issues() -> Vec<Issue> {
        vec![
            issue("o1", "open", "HI", "src/b.js", 9),
            issue("o2", "open", "CR", "src/z.js", 1),
            issue("p1", "fix_in_progress", "HI", "src/a.js", 1),
            issue("f1", "fixed", "CR", "src/a.js", 2),
            issue("a1", "accepted_risk", "ME", "src/a.js", 3),
            issue("d1", "duplicate", "LO", "src/a.js", 4),
            issue("fp1", "false_positive", "HI", "src/a.js", 5),
            held_false_positive("fp2", "ME"),
        ]
    }

    fn scan_info() -> ScanInfo {
        ScanInfo {
            id: "scan-1".into(),
            project: "goof".into(),
            branch: Some("main".into()),
            git_sha: Some("abc123".into()),
            reused_recent_scan: RecentScanReuse::NotRequested,
        }
    }

    fn summary_of(issues: Vec<Issue>, gate: Gate) -> ScanSummary {
        ScanSummary::build(
            scan_info(),
            gate,
            &ScanIssues::including_false_positives(issues),
            "https://corgea.test/scan".into(),
        )
    }

    #[test]
    fn count_slots_follow_the_listed_order() {
        for (slot, severity) in Severity::ALL.iter().enumerate() {
            assert_eq!(severity.index(), slot, "{severity:?}");
        }
        for (slot, info) in STATUSES.iter().enumerate() {
            assert_eq!(info.status.index(), slot, "{:?}", info.status);
        }
    }

    #[test]
    fn open_counts_only_open_findings() {
        let summary = summary_of(mixed_issues(), Gate::NotRequested);
        let open = summary.counts(Status::Open);
        assert_eq!(open.get(Severity::Critical), 1);
        assert_eq!(open.get(Severity::High), 1);
        assert_eq!(open.total(), 2);
        assert_eq!(summary.counts(Status::FalsePositive).total(), 2);
        assert_eq!(summary.counts(Status::AcceptedRisk).total(), 1);
        assert_eq!(summary.total_findings(), Some(8));
    }

    #[test]
    fn legacy_counts_keep_every_status_but_false_positives() {
        let counts = legacy_urgency_counts(&mixed_issues());
        assert_eq!(counts.get("CR"), Some(&2));
        assert_eq!(counts.get("HI"), Some(&2));
        assert_eq!(counts.get("ME"), Some(&1));
        assert_eq!(counts.get("LO"), Some(&1));
    }

    #[test]
    fn unknown_status_or_urgency_is_counted_and_named() {
        let issues = vec![
            issue("o1", "open", "HI", "a", 1),
            issue("x1", "snoozed", "HI", "a", 2),
            issue("x2", "open", "IN", "a", 3),
        ];
        let summary = summary_of(issues, Gate::NotRequested);
        assert_eq!(summary.counts(Status::Open).total(), 1);
        assert_eq!(summary.unrecognized.count, 2);
        assert_eq!(summary.total_findings(), Some(3));
        let human = render_human(&summary, false);
        assert!(human.contains("status=snoozed, urgency=IN"));
        assert!(
            human.contains(
                "3 findings in this scan: 1 open, 0 in other states, 2 unrecognized, 0 in dependencies."
            ),
            "{human}"
        );
        assert!(render_agent(&summary).contains("unrecognized\t2\tstatus=snoozed, urgency=IN\n"));
        let json: Value = serde_json::from_str(&render_json(&summary)).unwrap();
        assert_eq!(json["unrecognized"]["count"], 2);
    }

    #[test]
    fn fix_first_is_critical_first_then_path_then_line_and_capped() {
        let issues = vec![
            issue("h-b", "open", "HI", "src/b.js", 1),
            issue("h-a2", "open", "HI", "src/a.js", 20),
            issue("h-a1", "open", "HI", "src/a.js", 3),
            issue("l", "open", "LO", "src/a.js", 1),
            issue("c", "open", "CR", "src/z.js", 1),
            issue("m", "open", "ME", "src/a.js", 1),
            issue("fixed", "fixed", "CR", "src/a.js", 1),
        ];
        let summary = summary_of(issues, Gate::NotRequested);
        let ids: Vec<&str> = summary.fix_first.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["c", "h-a1", "h-a2", "h-b", "m"]);
    }

    #[test]
    fn human_prints_every_status_row_with_zeros() {
        let issues = vec![issue("o1", "open", "HI", "src/a.js", 1)];
        let out = render_human(&summary_of(issues, Gate::NotRequested), false);
        let expected = "
Scan complete: goof, branch main, scan scan-1
1 finding in this scan: 1 open, 0 in other states, 0 in dependencies.

Open issues                   Critical  High  Medium  Low  Total
----------------------------------------------------------------
SAST, Logic & Auth, Secrets          0     1       0    0      1
----------------------------------------------------------------
Total open                           0     1       0    0      1

Dependencies, any status      Critical  High  Medium  Low  Total
----------------------------------------------------------------
Malicious packages                   0     0       0    0      0
Vulnerable packages                  0     0       0    0      0
----------------------------------------------------------------
Total dependencies                   0     0       0    0      0

Code findings by status       Critical  High  Medium  Low  Total
----------------------------------------------------------------
Open                                 0     1       0    0      1
Fix in Progress                      0     0       0    0      0
Fixed                                0     0       0    0      0
Accepted Risk                        0     0       0    0      0
False Positive                       0     0       0    0      0
Duplicate                            0     0       0    0      0
----------------------------------------------------------------
Total                                0     1       0    0      1

Go to https://corgea.test/scan to see results.
";
        assert_eq!(out, expected);
        assert!(out.is_ascii());
    }

    #[test]
    fn human_colors_cells_by_severity_and_bolds_totals() {
        let summary = summary_of(mixed_issues(), Gate::NotRequested);
        let colored = render_human(&summary, true);
        let code_row = concat!(
            "SAST, Logic & Auth, Secrets ",
            "         \x1b[38;5;203m1\x1b[0m",
            "     \x1b[38;5;208m1\x1b[0m",
            "       \x1b[2m0\x1b[0m",
            "    \x1b[2m0\x1b[0m",
            "      \x1b[1m2\x1b[0m\n",
        );
        assert!(colored.contains(code_row), "{colored}");
        assert!(colored.contains("\x1b[1mTotal open\x1b[0m"), "{colored}");
        let plain = regex::Regex::new("\x1b\\[[0-9;]*m")
            .unwrap()
            .replace_all(&colored, "");
        assert_eq!(plain, render_human(&summary, false));
    }

    #[test]
    fn agent_output_starts_with_the_result_record() {
        let gate = Gate::Failed {
            condition: "--fail-on HI".into(),
            tripped: 3,
        };
        let out = render_agent(&summary_of(mixed_issues(), gate));
        let expected = "record\tresult\texit_code\tcondition\ttripped
gate\tfail\t1\t--fail-on HI\t3
record\tid\tproject\tbranch\tgit_sha\treused_recent_scan\tresults_url
scan\tscan-1\tgoof\tmain\tabc123\t\thttps://corgea.test/scan
record\tseverity\topen
severity\tcritical\t1
severity\thigh\t1
severity\tmedium\t0
severity\tlow\t0
record\tstatus\tcritical\thigh\tmedium\tlow\ttotal\tmeaning
status\topen\t1\t1\t0\t0\t2\tto fix; the scan page count
status\tfix_in_progress\t0\t1\t0\t0\t1\ta fix is underway
status\tfixed\t1\t0\t0\t0\t1\tresolved
status\taccepted_risk\t0\t0\t1\t0\t1\trisk accepted by your team
status\tfalse_positive\t0\t1\t1\t0\t2\tnot a real security issue
status\tduplicate\t0\t0\t0\t1\t1\tsame as another finding
record\tkind\tcritical\thigh\tmedium\tlow\tunrated\ttotal
dependency\tmalicious\t0\t0\t0\t0\t0\t0
dependency\tvulnerable\t0\t0\t0\t0\t0\t0
record\tid\tseverity\tcwe\ttitle\tlocation
issue\to2\tcritical\tCWE-89\tSQL Injection\tsrc/z.js:1
issue\to1\thigh\tCWE-89\tSQL Injection\tsrc/b.js:9
";
        assert_eq!(out, expected);
        assert!(!out.contains('\x1b') && !out.contains('\r'));
    }

    #[test]
    fn json_document_mirrors_the_summary() {
        let mut scan = scan_info();
        scan.reused_recent_scan = RecentScanReuse::Reused;
        let summary = ScanSummary::build(
            scan,
            Gate::Passed {
                condition: "--block-on criticals".into(),
            },
            &ScanIssues::including_false_positives(mixed_issues()),
            "https://corgea.test/scan".into(),
        );
        let json: Value = serde_json::from_str(&render_json(&summary)).unwrap();
        assert_eq!(json["schema_version"], 2);
        assert_eq!(json["scan"]["reused_recent_scan"], true);
        assert_eq!(json["gate"]["result"], "pass");
        assert_eq!(json["gate"]["exit_code"], 0);
        assert_eq!(json["by_status"]["open"]["total"], 2);
        assert_eq!(json["by_status"]["duplicate"]["low"], 1);
        assert_eq!(json["by_status"]["false_positive"]["medium"], 1);
        assert_eq!(json["fix_first"][0]["severity"], "critical");
        assert_eq!(json["total_findings"], 8);
        // No dependency findings: nothing about them is unknown.
        assert_eq!(json["open_findings"], 2);
        assert_eq!(json["dependencies"]["open"]["total"], 0);
        assert_eq!(json["dependencies"]["untriaged"], 0);
    }

    #[test]
    fn human_calls_out_malicious_dependencies() {
        let out = render_human(
            &summary_with_dependencies(Ok(malware_dependencies()), vec![]),
            false,
        );
        let expected = "
Scan complete: goof, branch main, scan scan-1
3 findings in this scan: 0 open, 0 in other states, 3 in dependencies.
Malware: 2 malicious packages in this scan's dependencies.

Open issues                   Critical  High  Medium  Low  Total
----------------------------------------------------------------
SAST, Logic & Auth, Secrets          0     0       0    0      0
----------------------------------------------------------------
Total open                           0     0       0    0      0

Dependencies, any status      Critical  High  Medium  Low  Total
----------------------------------------------------------------
Malicious packages                   1     0       0    0      2
Vulnerable packages                  0     1       0    0      1
----------------------------------------------------------------
Total dependencies                   1     1       0    0      3
1 dependency finding has no severity this CLI recognizes. It counts in Total only.

Code findings by status       Critical  High  Medium  Low  Total
----------------------------------------------------------------
Open                                 0     0       0    0      0
Fix in Progress                      0     0       0    0      0
Fixed                                0     0       0    0      0
Accepted Risk                        0     0       0    0      0
False Positive                       0     0       0    0      0
Duplicate                            0     0       0    0      0
----------------------------------------------------------------
Total                                0     0       0    0      0

Go to https://corgea.test/scan to see results.
";
        assert_eq!(out, expected);
    }

    #[test]
    fn agent_and_json_count_malicious_dependencies() {
        let summary = summary_with_dependencies(Ok(malware_dependencies()), vec![]);
        let agent = render_agent(&summary);
        assert!(
            agent.contains(
                "record\tkind\tcritical\thigh\tmedium\tlow\tunrated\ttotal\n\
                 dependency\tmalicious\t1\t0\t0\t0\t1\t2\n\
                 dependency\tvulnerable\t0\t1\t0\t0\t0\t1\n"
            ),
            "{agent}"
        );
        let json: Value = serde_json::from_str(&render_json(&summary)).unwrap();
        assert_eq!(json["total_findings"], 3);
        assert_eq!(json["dependencies"]["total"], 3);
        assert_eq!(json["dependencies"]["malicious"]["total"], 2);
        assert_eq!(json["dependencies"]["malicious"]["critical"], 1);
        assert_eq!(json["dependencies"]["malicious"]["unrated"], 1);
        assert_eq!(json["dependencies"]["vulnerable"]["high"], 1);
        assert_eq!(json["dependencies"]["error"], Value::Null);
        // No `status` from the server: the open count is unknown, never zero.
        assert_eq!(json.get("open_findings"), Some(&Value::Null));
        assert_eq!(json["dependencies"].get("open"), Some(&Value::Null));
        assert_eq!(json["dependencies"].get("untriaged"), Some(&Value::Null));
    }

    #[test]
    fn a_failed_dependency_read_is_reported_never_counted_as_zero() {
        let error = "Failed to get SCA issues: Request failed with status: 403 Forbidden";
        let summary = summary_with_dependencies(
            Err(error.into()),
            vec![issue("o1", "open", "HI", "src/a.js", 1)],
        );
        assert_eq!(summary.total_findings(), None);

        let human = render_human(&summary, false);
        assert!(
            human.contains(
                "1 code finding in this scan: 1 open, 0 in other states, dependencies not fetched.\n"
            ),
            "{human}"
        );
        assert!(
            human.contains(&format!(
                "Dependency findings could not be fetched: {error}\n"
            )),
            "{human}"
        );
        assert!(!human.contains("Malicious packages"), "{human}");

        let agent = render_agent(&summary);
        assert!(
            agent.contains(&format!("record\terror\ndependency_error\t{error}\n")),
            "{agent}"
        );
        assert!(!agent.contains("dependency\t"), "{agent}");

        let json: Value = serde_json::from_str(&render_json(&summary)).unwrap();
        assert_eq!(json["dependencies"]["error"], error);
        assert_eq!(json["dependencies"]["total"], Value::Null);
        assert_eq!(json["dependencies"]["malicious"], Value::Null);
        assert_eq!(json["total_findings"], Value::Null);
    }

    fn with_status(mut dependency: SCAIssue, status: Option<&str>) -> SCAIssue {
        dependency.status = Some(status.map(str::to_string));
        dependency
    }

    #[test]
    fn open_dependency_findings_count_as_open() {
        let dependencies = vec![
            with_status(
                dependency("evil-pkg", None, Some("malicious")),
                Some("open"),
            ),
            with_status(
                dependency("flatmap-stream", Some("CRITICAL"), Some("malicious")),
                Some("accepted_risk"),
            ),
            with_status(dependency("lodash", Some("high"), None), Some("open")),
            with_status(dependency("minimist", Some("low"), None), Some("fixed")),
        ];
        let summary = summary_with_dependencies(
            Ok(dependencies),
            vec![issue("o1", "open", "HI", "src/a.js", 1)],
        );
        let human = render_human(&summary, false);
        let head = "
Scan complete: goof, branch main, scan scan-1
5 findings in this scan: 3 open, 2 in other states, 4 of them in dependencies.
Malware: 2 malicious packages in this scan's dependencies, 1 open.

Open issues                   Critical  High  Medium  Low  Total
----------------------------------------------------------------
SAST, Logic & Auth, Secrets          0     1       0    0      1
Malicious packages                   0     0       0    0      1
Vulnerable packages                  0     1       0    0      1
----------------------------------------------------------------
Total open                           0     2       0    0      3

Dependencies, any status      Critical  High  Medium  Low  Total
";
        assert!(human.starts_with(head), "{human}");

        let agent = render_agent(&summary);
        assert!(agent.contains("severity\thigh\t2\n"), "{agent}");
        // evil-pkg is open with no severity: an agent summing these rows
        // must still see it.
        assert!(
            agent.contains("severity\tlow\t0\nseverity\tunrated\t1\n"),
            "{agent}"
        );
        assert!(
            agent.contains(
                "dependency_open\tmalicious\t0\t0\t0\t0\t1\t1\n\
                 dependency_open\tvulnerable\t0\t1\t0\t0\t0\t1\n"
            ),
            "{agent}"
        );

        let json: Value = serde_json::from_str(&render_json(&summary)).unwrap();
        assert_eq!(json["open_findings"], 3);
        assert_eq!(json["by_status"]["open"]["total"], 1);
        assert_eq!(json["dependencies"]["open"]["malicious"]["total"], 1);
        assert_eq!(json["dependencies"]["open"]["malicious"]["unrated"], 1);
        assert_eq!(json["dependencies"]["open"]["vulnerable"]["high"], 1);
        assert_eq!(json["dependencies"]["open"]["total"], 2);
        assert_eq!(json["dependencies"]["untriaged"], 0);
        assert_eq!(json["total_findings"], 5);
    }

    #[test]
    fn a_null_dependency_status_is_not_open() {
        // Doghouse's Dependencies page lists a finding with no triage record
        // under no status, Open included.
        let dependencies = vec![
            with_status(
                dependency("evil-pkg", None, Some("malicious")),
                Some("open"),
            ),
            with_status(dependency("no-triage-pkg", Some("HIGH"), None), None),
        ];
        let summary = summary_with_dependencies(Ok(dependencies), vec![]);
        let human = render_human(&summary, false);
        assert!(
            human.contains(
                "2 findings in this scan: 1 open, 0 in other states, 1 with no status, 2 of them in dependencies.\n"
            ),
            "{human}"
        );
        assert!(
            human.contains(
                "1 dependency finding has no status (no triage record). It counts in the totals only.\n"
            ),
            "{human}"
        );
        assert!(
            human.contains("Total open                           0     0       0    0      1\n"),
            "{human}"
        );
        assert!(render_agent(&summary).contains("record\tcount\ndependency_no_status\t1\n"));
        let json: Value = serde_json::from_str(&render_json(&summary)).unwrap();
        assert_eq!(json["open_findings"], 1);
        assert_eq!(json["dependencies"]["untriaged"], 1);
        assert_eq!(json["dependencies"]["open"]["vulnerable"]["total"], 0);
    }

    #[test]
    fn malware_with_no_status_is_named_not_shown_as_clean() {
        let dependencies = vec![with_status(
            dependency("evil-pkg", None, Some("malicious")),
            None,
        )];
        let human = render_human(&summary_with_dependencies(Ok(dependencies), vec![]), false);
        assert!(
            human.contains(
                "Malware: 1 malicious package in this scan's dependencies, 0 open, 1 with no status.\n"
            ),
            "{human}"
        );
    }

    #[test]
    fn an_unknown_dependency_status_is_unrecognized() {
        let dependencies = vec![
            with_status(
                dependency("evil-pkg", None, Some("malicious")),
                Some("open"),
            ),
            with_status(dependency("lodash", Some("high"), None), Some("snoozed")),
        ];
        let summary = summary_with_dependencies(Ok(dependencies), vec![]);
        let human = render_human(&summary, false);
        assert!(
            human.contains(
                "2 findings in this scan: 1 open, 0 in other states, 1 unrecognized, 2 of them in dependencies.\n"
            ),
            "{human}"
        );
        assert!(human.contains("(status=snoozed)"), "{human}");
        assert!(render_agent(&summary).contains("unrecognized\t1\tstatus=snoozed\n"));
        let json: Value = serde_json::from_str(&render_json(&summary)).unwrap();
        assert_eq!(json["open_findings"], 1);
        assert_eq!(json["unrecognized"]["count"], 1);
        assert_eq!(json["unrecognized"]["values"][0], "status=snoozed");
        assert_eq!(json["total_findings"], 2);
    }

    #[test]
    fn dependency_statuses_count_only_when_every_finding_reports_one() {
        let dependencies = vec![
            with_status(
                dependency("evil-pkg", None, Some("malicious")),
                Some("open"),
            ),
            dependency("lodash", Some("high"), None),
        ];
        let summary = summary_with_dependencies(Ok(dependencies), vec![]);
        let human = render_human(&summary, false);
        assert!(
            human.contains(
                "2 findings in this scan: 0 open, 0 in other states, 2 in dependencies.\n"
            ),
            "{human}"
        );
        let json: Value = serde_json::from_str(&render_json(&summary)).unwrap();
        assert_eq!(json.get("open_findings"), Some(&Value::Null));
    }

    #[test]
    fn json_omits_reuse_when_the_flag_was_not_passed() {
        let json: Value =
            serde_json::from_str(&render_json(&summary_of(vec![], Gate::NotRequested))).unwrap();
        assert!(json["scan"].get("reused_recent_scan").is_none());
        assert_eq!(json["gate"]["result"], "none");
        assert_eq!(json["gate"]["condition"], Value::Null);
    }
}
