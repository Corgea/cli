//! Draws the window from the state in `app`. The only state it writes back
//! is what depends on the size of the terminal: how many rows a page is, and
//! a scroll offset held within the text it scrolls.
//!
//! Every screen has the same frame: a line saying where you are, the screen
//! itself, and a line of the keys that work there. A question is a box at
//! the foot of the screen that asked it. Nothing relies on a background
//! colour, so the window reads the same on a light terminal and a dark one.

use super::app::{
    App, Bucket, BucketKey, Connection, Counts, Detail, Field, FilterForm, Finding, Group,
    HomeItem, Loaded, Modal, NoticeKind, Paged, Question, ScanState, Screen, SettingsItem, View,
    URGENCIES,
};
use super::fix::CommitOutcome;
use super::jobs::printable;
use crate::utils::api::{Issue, ScanResponse};
use ratatui::layout::{Alignment, Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Cell, Clear, HighlightSpacing, Padding, Paragraph, Row, Table, Wrap,
};
use ratatui::Frame;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

// The window paints every cell, background included, in colours of its own,
// so it looks the same whatever colours the terminal is set to. They are from
// the 256 colours nearly every terminal has; unlike the first 16, a terminal's
// colour scheme does not change these.
const BACKGROUND: Color = Color::Indexed(234);
const TEXT: Color = Color::Indexed(252);
const BRIGHT: Color = Color::Indexed(255);
const MUTED: Color = Color::Indexed(245);
/// Corgea's orange.
const ACCENT: Color = Color::Indexed(215);
const RED: Color = Color::Indexed(203);
const ORANGE: Color = Color::Indexed(208);
const YELLOW: Color = Color::Indexed(221);
const GREEN: Color = Color::Indexed(114);
const BLUE: Color = Color::Indexed(75);
const CYAN: Color = Color::Indexed(80);
const MIN_WIDTH: u16 = 60;
const MIN_HEIGHT: u16 = 20;
/// The preview of the selected issue is shown from this many rows up.
const PREVIEW_MIN_HEIGHT: u16 = 16;
const LABEL_WIDTH: usize = 12;
const MENU_WIDTH: usize = 28;

const SPINNER: [&str; 8] = ["⣾", "⣽", "⣻", "⢿", "⡿", "⣟", "⣯", "⣷"];

fn spinner() -> &'static str {
    let tenths = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() / 100)
        .unwrap_or(0);
    SPINNER[(tenths % SPINNER.len() as u128) as usize]
}

/// The window's own text on its own background.
fn base() -> Style {
    Style::new().fg(TEXT).bg(BACKGROUND)
}

fn dim() -> Style {
    Style::new().fg(MUTED)
}

fn bold() -> Style {
    Style::new().fg(BRIGHT).add_modifier(Modifier::BOLD)
}

fn accent() -> Style {
    bold().fg(ACCENT)
}

fn green() -> Style {
    Style::new().fg(GREEN)
}

fn urgency_style(urgency: &str) -> Style {
    match urgency {
        "CR" => Style::new().fg(RED).add_modifier(Modifier::BOLD),
        "HI" => Style::new().fg(ORANGE),
        "ME" => Style::new().fg(YELLOW),
        "LO" => Style::new().fg(BLUE),
        _ => Style::new(),
    }
}

fn urgency_name(urgency: &str) -> &str {
    URGENCIES
        .iter()
        .find(|(code, _)| *code == urgency)
        .map_or(urgency, |(_, name)| name)
}

/// The urgency in the four columns a list row gives it.
/// The urgency code of a severity as the dependency, container and IaC
/// listings name it.
fn severity_code(severity: &str) -> &str {
    match severity {
        "CRITICAL" => "CR",
        "HIGH" => "HI",
        "MEDIUM" => "ME",
        "LOW" => "LO",
        other => other,
    }
}

fn urgency_tag(urgency: &str) -> &str {
    match urgency {
        "CR" => "CRIT",
        "HI" => "HIGH",
        "ME" => "MED",
        "LO" => "LOW",
        other => other,
    }
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    frame.buffer_mut().set_style(area, base());
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        frame.render_widget(
            Paragraph::new(format!(
                "Corgea needs a terminal of at least {MIN_WIDTH} by {MIN_HEIGHT}. Press q to quit."
            )),
            area,
        );
        return;
    }
    let area = area.inner(Margin::new(2, 0));
    let notice_lines = notice_lines(app, usize::from(area.width));
    let [header, top_rule, body, notice, bottom_rule, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(notice_lines.len() as u16),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);

    draw_header(frame, app, header);
    draw_rule(frame, top_rule);
    let body = body.inner(Margin::new(0, 1));
    match app.screen() {
        Screen::Home => draw_home(frame, app, body),
        Screen::Issues => draw_issues(frame, app, body),
        Screen::Issue => draw_issue(frame, app, body),
        Screen::Scans => draw_scans(frame, app, body),
        Screen::ScanRun => draw_scan_run(frame, app, body),
        Screen::Settings => draw_settings(frame, app, body),
        Screen::Projects => draw_projects(frame, app, body),
    }
    if let Some(modal) = app.modal.clone() {
        draw_modal(frame, app, &modal, body);
    }
    frame.render_widget(Paragraph::new(notice_lines), notice);
    draw_rule(frame, bottom_rule);
    draw_hints(frame, app, footer);
}

fn draw_rule(frame: &mut Frame, area: Rect) {
    frame.render_widget(
        Paragraph::new("─".repeat(usize::from(area.width))).style(dim()),
        area,
    );
}

fn checkout_text(app: &App) -> String {
    match &app.context.checkout {
        Some(checkout) => {
            let sha: String = checkout
                .sha
                .as_deref()
                .unwrap_or("")
                .chars()
                .take(7)
                .collect();
            match &checkout.branch {
                Some(branch) => format!("{branch} @ {sha}"),
                None => format!("detached @ {sha}"),
            }
        }
        None => "not a git checkout".to_string(),
    }
}

/// The server without its scheme, as it is named in a sentence.
fn host(app: &App) -> &str {
    let server = app.context.server.as_str();
    server
        .strip_prefix("https://")
        .or_else(|| server.strip_prefix("http://"))
        .unwrap_or(server)
}

/// A path with the home directory written as `~`.
fn tilde(path: &str) -> String {
    let home = dirs::home_dir().map(|home| home.display().to_string());
    match home.as_deref().and_then(|home| path.strip_prefix(home)) {
        Some(rest) if rest.is_empty() || rest.starts_with(['/', '\\']) => format!("~{rest}"),
        _ => path.to_string(),
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let crumb = |name: String| vec![Span::styled(" › ", dim()), Span::styled(name, bold())];
    let mut left = vec![Span::styled("◆ Corgea", accent())];
    let mut right = Vec::new();
    match app.screen() {
        Screen::Home => {}
        Screen::Issues => left.extend(crumb("Issues".to_string())),
        Screen::Issue => {
            left.extend([Span::styled(" › ", dim()), Span::raw("Issues")]);
            left.extend([Span::styled(" › ", dim()), Span::raw(app.group.label())]);
            let shown = if app.group.holds_code() {
                app.issues.selected().map(|issue| {
                    (
                        printable(&issue.classification.name),
                        issue.urgency.as_str(),
                    )
                })
            } else {
                app.findings
                    .selected()
                    .map(|finding| (printable(&finding.title), severity_code(&finding.severity)))
            };
            if let Some((name, urgency)) = shown {
                left.extend(crumb(name));
                right.push(Span::styled(
                    urgency_name(urgency).to_uppercase(),
                    urgency_style(urgency).add_modifier(Modifier::BOLD),
                ));
            }
        }
        Screen::Scans => left.extend(crumb("Scan history".to_string())),
        Screen::ScanRun => left.extend(crumb("Run a scan".to_string())),
        Screen::Settings => left.extend(crumb("Settings".to_string())),
        Screen::Projects => left.extend(crumb("Switch project".to_string())),
    }
    if right.is_empty() {
        if app.scan_is_running() && app.screen() != Screen::ScanRun {
            right.push(Span::styled(
                format!("{} scan running  ·  ", spinner()),
                Style::new().fg(ACCENT),
            ));
        }
        let project = printable(&app.context.project);
        let place = if project.is_empty() {
            checkout_text(app)
        } else {
            format!("{project} · {}", checkout_text(app))
        };
        right.push(Span::styled(place, dim()));
    }
    frame.render_widget(
        Paragraph::new(Line::from(right)).alignment(Alignment::Right),
        area,
    );
    let left_width = left.iter().map(Span::width).sum::<usize>() as u16;
    frame.render_widget(
        Paragraph::new(Line::from(left)),
        Rect {
            width: left_width.min(area.width),
            ..area
        },
    );
}

fn field(label: &str, value: impl Into<Vec<Span<'static>>>) -> Line<'static> {
    let mut spans = vec![Span::styled(format!("{label:<LABEL_WIDTH$}"), dim())];
    spans.extend(value.into());
    Line::from(spans)
}

fn plain(text: impl Into<String>) -> Vec<Span<'static>> {
    vec![Span::raw(text.into())]
}

/// One row of a menu: the selected one carries the marker and stands out.
fn menu_line(selected: bool, label: &str, detail: &str) -> Line<'static> {
    let label = format!("{label:<MENU_WIDTH$}");
    if selected {
        Line::from(vec![
            Span::styled("❯ ", accent()),
            Span::styled(label, bold()),
            Span::raw(detail.to_string()),
        ])
    } else {
        Line::from(vec![
            Span::raw("  "),
            Span::raw(label),
            Span::styled(detail.to_string(), dim()),
        ])
    }
}

/// `2026-12-01T10:00:00+00:00` as local `2026-12-01 10:00`; anything else is
/// shown as it came.
fn when(timestamp: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(timestamp)
        .map(|time| {
            time.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|_| printable(timestamp))
}

/// How long before `now` a timestamp was, in words; the date once that is
/// more than a few weeks.
fn ago(timestamp: &str, now: chrono::DateTime<chrono::Utc>) -> String {
    let Ok(time) = chrono::DateTime::parse_from_rfc3339(timestamp) else {
        return printable(timestamp);
    };
    let plural = |count: i64, unit: &str| {
        let s = if count == 1 { "" } else { "s" };
        format!("{count} {unit}{s} ago")
    };
    let minutes = (now - time.with_timezone(&chrono::Utc)).num_minutes();
    if minutes < 1 {
        "just now".to_string()
    } else if minutes < 60 {
        plural(minutes, "minute")
    } else if minutes < 24 * 60 {
        plural(minutes / 60, "hour")
    } else if minutes < 30 * 24 * 60 {
        plural(minutes / (24 * 60), "day")
    } else {
        when(timestamp)
    }
}

fn short(id: &str, length: usize) -> String {
    printable(id).chars().take(length).collect()
}

fn scan_status_style(status: &str) -> Style {
    match status.to_lowercase().as_str() {
        "complete" => green(),
        "failed" => Style::new().fg(RED),
        _ => Style::new().fg(YELLOW),
    }
}

fn scan_place(scan: &ScanResponse) -> String {
    let branch = scan.branch.as_deref().filter(|branch| !branch.is_empty());
    let sha = scan.git_sha.as_deref().filter(|sha| !sha.is_empty());
    match (branch, sha) {
        (Some(branch), Some(sha)) => format!("{} @ {}", printable(branch), short(sha, 7)),
        (Some(branch), None) => printable(branch),
        (None, Some(sha)) => short(sha, 7),
        (None, None) => "—".to_string(),
    }
}

fn counts_spans(counts: &[u32; 4]) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    for (count, (code, name)) in counts.iter().zip(URGENCIES) {
        let style = if *count > 0 {
            urgency_style(code)
        } else {
            dim()
        };
        spans.push(Span::styled("■ ", style));
        spans.push(Span::raw(format!("{count} {}   ", name.to_lowercase())));
    }
    spans
}

/// What the home screen says above its menu.
fn home_status(app: &App, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let signed_in = |state: Span<'static>| {
        field(
            "Server",
            vec![Span::raw(format!("{}   ", host(app))), state],
        )
    };
    match &app.connection {
        Connection::Connecting => lines.push(signed_in(Span::styled(
            format!("{} connecting…", spinner()),
            dim(),
        ))),
        Connection::SignedOut(why) => {
            lines.push(Line::from(vec![
                Span::styled("! ", Style::new().fg(YELLOW).add_modifier(Modifier::BOLD)),
                Span::styled(format!("Not signed in to {}", host(app)), bold()),
            ]));
            let why = why
                .as_deref()
                .unwrap_or("Log in to see this project's scans and issues.");
            wrapped(&mut lines, why, width, dim());
        }
        Connection::Unreachable(error) => {
            lines.push(Line::from(vec![
                Span::styled("✗ ", Style::new().fg(RED).add_modifier(Modifier::BOLD)),
                Span::styled(format!("Could not reach {}", host(app)), bold()),
            ]));
            wrapped(&mut lines, error, width, dim());
            wrapped(
                &mut lines,
                "Check the connection, or the server URL in Settings.",
                width,
                dim(),
            );
        }
        Connection::Unsupported { running, needed } => {
            lines.push(Line::from(vec![
                Span::styled("✗ ", Style::new().fg(RED).add_modifier(Modifier::BOLD)),
                Span::styled(
                    "Your Corgea web version does not support corgea interactive",
                    bold(),
                ),
            ]));
            let versions = format!(
                "{} runs {}; corgea interactive needs {} or later.",
                host(app),
                printable(running),
                needed
            );
            wrapped(&mut lines, &versions, width, dim());
            wrapped(
                &mut lines,
                "The other corgea commands work as before.",
                width,
                dim(),
            );
        }
        Connection::Ready if app.has_no_scans() => {
            lines.push(signed_in(Span::styled("● signed in", green())));
            lines.push(Line::default());
            lines.push(Line::from(vec![
                Span::styled("! ", Style::new().fg(YELLOW).add_modifier(Modifier::BOLD)),
                Span::styled(
                    format!(
                        "No scans yet for project “{}”",
                        printable(&app.context.project)
                    ),
                    bold(),
                ),
            ]));
            wrapped(
                &mut lines,
                &format!(
                    "Corgea has no scans for a project with this name on {}. A project is named after its git repository, or after the folder when there is none.",
                    host(app)
                ),
                width,
                dim(),
            );
        }
        Connection::Ready => {
            lines.push(signed_in(Span::styled("● signed in", green())));
            lines.push(field("Project", plain(printable(&app.context.project))));
            let last_scan = if let Some(scan) = app.scans.rows.first() {
                vec![
                    Span::raw(format!("{} · ", ago(&scan.created_at, chrono::Utc::now()))),
                    Span::styled(
                        crate::utils::generic::get_status(&scan.status).to_lowercase(),
                        scan_status_style(&scan.status),
                    ),
                    Span::raw(format!(" · {}", scan_place(scan))),
                ]
            } else if let Some(error) = &app.scans.error {
                vec![Span::styled(printable(error), Style::new().fg(RED))]
            } else {
                vec![Span::styled(format!("{} loading", spinner()), dim())]
            };
            lines.push(field("Last scan", last_scan));
            let issues = match &app.counts {
                Counts::Loading => vec![Span::styled(format!("{} loading", spinner()), dim())],
                Counts::Failed(error) => vec![Span::styled(printable(error), dim())],
                Counts::Ready(counts) => counts_spans(counts),
            };
            lines.push(field("Issues", issues));
        }
    }
    lines
}

fn home_item_text(app: &App, item: HomeItem) -> (&'static str, String) {
    let first_scan = app.has_no_scans();
    match item {
        HomeItem::ReviewIssues => ("Review issues", "by group and status".to_string()),
        HomeItem::RunScan if app.scan_is_running() => {
            ("Watch the running scan", format!("{} running", spinner()))
        }
        HomeItem::RunScan if first_scan => {
            ("Run the first scan", "scan this directory".to_string())
        }
        HomeItem::RunScan => ("Run a scan", "scan this directory".to_string()),
        HomeItem::ScanHistory => (
            "Scan history",
            format!(
                "{} {}",
                loaded_count(&app.scans, None),
                if app.scans.total_rows == Some(1) {
                    "scan"
                } else {
                    "scans"
                }
            ),
        ),
        HomeItem::SwitchProject if first_scan => (
            "Choose another project",
            "from the projects on this account".to_string(),
        ),
        HomeItem::SwitchProject => ("Switch project", printable(&app.context.project)),
        HomeItem::LogInWithBrowser => (
            "Log in with the browser",
            "opens the Corgea login page".to_string(),
        ),
        HomeItem::LogInWithToken => (
            "Log in with a token",
            "paste one, it is hidden as you type".to_string(),
        ),
        HomeItem::TryAgain => ("Try again", "connect to the server again".to_string()),
        HomeItem::Settings => ("Settings", "server, log in, log out".to_string()),
        HomeItem::Quit => ("Quit", String::new()),
    }
}

fn draw_home(frame: &mut Frame, app: &App, area: Rect) {
    let mut lines = home_status(app, usize::from(area.width));
    lines.push(Line::default());
    lines.push(Line::styled("What do you want to do?", dim()));
    let items = app.home_items();
    let cursor = app.home_index();
    for (index, item) in items.iter().enumerate() {
        let (label, detail) = home_item_text(app, *item);
        lines.push(menu_line(index == cursor, label, &detail));
    }
    // The dog stands in the bottom right corner, when no line of the text
    // on its rows reaches that far.
    let rows_above = usize::from(area.height.saturating_sub(DOG_HEIGHT));
    let widest_beside = lines
        .iter()
        .skip(rows_above)
        .map(Line::width)
        .max()
        .unwrap_or(0);
    let text_and_dog = widest_beside + 2 + usize::from(DOG_WIDTH);
    frame.render_widget(Paragraph::new(lines), area);
    if usize::from(area.width) >= text_and_dog && area.height >= DOG_HEIGHT {
        let dog = Rect {
            x: area.right() - DOG_WIDTH,
            y: area.bottom() - DOG_HEIGHT,
            width: DOG_WIDTH,
            height: DOG_HEIGHT,
        };
        draw_dog(frame, dog);
    }
}

/// The head of the Corgea logo for the home screen: `o` is an orange dot,
/// `w` a white one. Two rows of dots make one row of the terminal, drawn with
/// half blocks.
const DOG: [&str; 20] = [
    "......o.............",
    ".....ooo...o........",
    ".....oooo.ooo.......",
    ".....oooo.ooo.......",
    "....ooooo.ooo.......",
    "....ooo.....oo......",
    "....oooooooooowwww..",
    "....ooooooooowwwwwww",
    "...oooooooo.owwwwwww",
    "...ooooooooowwwwwww.",
    "...ooooooowwwwwwww..",
    "..ooooooowwwwww.....",
    ".oooooooowwwww......",
    ".ooooooowwwwww......",
    "..oooooowwwww.......",
    "...ooooowwwww.......",
    "....oooowwwww.......",
    ".....ooowwwww.......",
    "......oowwwww.......",
    ".........www........",
];
const DOG_WIDTH: u16 = 20;
const DOG_HEIGHT: u16 = 10;

fn draw_dog(frame: &mut Frame, area: Rect) {
    let colour = |dot: u8| match dot {
        b'o' => Some(ORANGE),
        b'w' => Some(BRIGHT),
        _ => None,
    };
    let rows: Vec<Line> = DOG
        .chunks(2)
        .map(|pair| {
            let cells = pair[0].bytes().zip(pair[1].bytes()).map(|(top, bottom)| {
                match (colour(top), colour(bottom)) {
                    (Some(top), Some(bottom)) => Span::styled("▀", Style::new().fg(top).bg(bottom)),
                    (Some(top), None) => Span::styled("▀", Style::new().fg(top)),
                    (None, Some(bottom)) => Span::styled("▄", Style::new().fg(bottom)),
                    (None, None) => Span::raw(" "),
                }
            });
            Line::from(cells.collect::<Vec<_>>())
        })
        .collect();
    frame.render_widget(Paragraph::new(rows), area);
}

fn draw_settings(frame: &mut Frame, app: &App, area: Rect) {
    let context = &app.context;
    let from = |variable: &str| Span::styled(format!("   from {variable}"), dim());
    let mut server = plain(context.server.clone());
    if context.server_from_env {
        server.push(from("CORGEA_URL"));
    }
    let mut login = match &app.connection {
        Connection::Ready => vec![Span::styled("● signed in", green())],
        Connection::Connecting => vec![Span::styled(format!("{} checking", spinner()), dim())],
        Connection::Unreachable(_) => vec![Span::styled(
            "✗ the server could not be reached",
            Style::new().fg(RED),
        )],
        Connection::Unsupported { .. } => vec![Span::styled(
            "✗ the server's version is too old for this window",
            Style::new().fg(RED),
        )],
        Connection::SignedOut(Some(why)) => {
            vec![Span::styled(format!("○ {why}"), Style::new().fg(YELLOW))]
        }
        Connection::SignedOut(None) => vec![Span::raw("○ not signed in")],
    };
    if let Some(hint) = context
        .token_hint
        .as_deref()
        .filter(|hint| !hint.is_empty())
    {
        login.push(Span::raw(format!(" · token ends in {hint}")));
    }
    if context.token_from_env {
        login.push(from("CORGEA_TOKEN"));
    }
    let item = |item: SettingsItem| {
        let (label, detail) = match item {
            SettingsItem::ChangeServer => (
                "Change the server URL",
                "you log in again on the new server",
            ),
            SettingsItem::LogInWithBrowser => {
                ("Log in with the browser", "opens the Corgea login page")
            }
            SettingsItem::LogInWithToken => {
                ("Log in with a token", "paste one, it is hidden as you type")
            }
            SettingsItem::LogOut => ("Log out", "removes the saved token from this machine"),
            SettingsItem::SwitchProject => {
                ("Switch project", "pick from the projects on this account")
            }
        };
        let selected = SettingsItem::ALL.get(app.settings_cursor) == Some(&item);
        menu_line(selected, label, detail)
    };
    let project = printable(&context.project);
    let lines = vec![
        heading("Connection"),
        field("Server", server),
        field("Login", login),
        field("Saved in", plain("~/.corgea/config.toml")),
        Line::default(),
        item(SettingsItem::ChangeServer),
        item(SettingsItem::LogInWithBrowser),
        item(SettingsItem::LogInWithToken),
        item(SettingsItem::LogOut),
        Line::default(),
        heading("Project"),
        field(
            "Project",
            plain(if project.is_empty() {
                "—".to_string()
            } else {
                project
            }),
        ),
        field("Directory", plain(tilde(&context.directory))),
        Line::default(),
        item(SettingsItem::SwitchProject),
    ];
    // In a short terminal, keep the selected entry in view.
    let selected_line = lines
        .iter()
        .position(|line| line.spans.first().is_some_and(|span| span.content == "❯ "))
        .unwrap_or(0);
    let scroll = (selected_line + 2)
        .min(lines.len())
        .saturating_sub(usize::from(area.height));
    frame.render_widget(Paragraph::new(lines).scroll((scroll as u16, 0)), area);
}

/// What to show in place of a list that has no rows.
fn empty_list<T>(list: &Paged<T>, nothing: &str) -> Option<Line<'static>> {
    if !list.rows.is_empty() {
        return None;
    }
    Some(if list.loading {
        Line::styled(format!("{} Loading…", spinner()), dim())
    } else if let Some(error) = &list.error {
        Line::styled(printable(error), Style::new().fg(RED))
    } else {
        Line::styled(nothing.to_string(), dim())
    })
}

/// How many rows are loaded, of how many when that is known: from the
/// listing itself, or else from `counted`.
fn loaded_count<T>(list: &Paged<T>, counted: Option<u32>) -> String {
    let loaded = list.rows.len();
    let busy = if list.loading && loaded > 0 {
        format!(" {}", spinner())
    } else {
        String::new()
    };
    match list.total_rows.or(counted) {
        Some(total) if total as usize > loaded => format!("{loaded} of {total}{busy}"),
        Some(_) => format!("{loaded}{busy}"),
        None if list.next_page.is_some() => format!("{loaded}+{busy}"),
        None => format!("{loaded}{busy}"),
    }
}

/// A list whose selected row carries the marker.
fn list_table<'a>(rows: Vec<Row<'a>>, widths: &[Constraint]) -> Table<'a> {
    Table::new(rows, widths)
        .column_spacing(2)
        .highlight_symbol(Line::styled("❯ ", accent()))
        .highlight_spacing(HighlightSpacing::Always)
        .row_highlight_style(bold())
}

fn draw_scans(frame: &mut Frame, app: &mut App, area: Rect) {
    let [info, list] = Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(area);
    frame.render_widget(
        Paragraph::new(Line::styled(
            format!(
                "{} {} of {}, newest first",
                loaded_count(&app.scans, None),
                if app.scans.total_rows == Some(1) {
                    "scan"
                } else {
                    "scans"
                },
                printable(&app.context.project)
            ),
            dim(),
        )),
        info,
    );
    app.page_rows = usize::from(list.height.saturating_sub(1)).max(1);
    if let Some(message) = empty_list(&app.scans, "No scans yet.") {
        frame.render_widget(Paragraph::new(message).wrap(Wrap { trim: false }), list);
        return;
    }
    let now = chrono::Utc::now();
    let rows = app
        .scans
        .rows
        .iter()
        .map(|scan| {
            Row::new(vec![
                Cell::from(ago(&scan.created_at, now)),
                Cell::from(Span::styled(
                    crate::utils::generic::get_status(&scan.status).to_lowercase(),
                    scan_status_style(&scan.status),
                )),
                Cell::from(scan_place(scan)),
                Cell::from(printable(&scan.engine)),
                Cell::from(Span::styled(short(&scan.id, 8), dim())),
            ])
        })
        .collect();
    let table = list_table(
        rows,
        &[
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Min(16),
            Constraint::Length(10),
            Constraint::Length(8),
        ],
    )
    .header(Row::new(["Started", "Status", "Branch @ commit", "Engine", "Scan"]).style(dim()));
    frame.render_stateful_widget(table, list, &mut app.scans.table);
}

fn draw_projects(frame: &mut Frame, app: &mut App, area: Rect) {
    let [info, list] = Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(area);
    let mut about = vec![Span::styled(
        format!(
            "{} {} on {}",
            loaded_count(&app.projects, None),
            if app.projects.total_rows == Some(1) {
                "project"
            } else {
                "projects"
            },
            host(app)
        ),
        dim(),
    )];
    if !app.project_search.is_empty() {
        about.push(Span::styled("   search: ", dim()));
        about.push(Span::styled(
            format!("“{}”", printable(&app.project_search)),
            Style::new().fg(ACCENT),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(about)), info);
    app.page_rows = usize::from(list.height).max(1);
    let nothing = if app.project_search.is_empty() {
        "This account has no projects yet."
    } else {
        "No project's name contains that."
    };
    if let Some(message) = empty_list(&app.projects, nothing) {
        frame.render_widget(Paragraph::new(message).wrap(Wrap { trim: false }), list);
        return;
    }
    let rows = app
        .projects
        .rows
        .iter()
        .map(|project| {
            let current = project.name == app.context.project;
            Row::new(vec![
                Cell::from(printable(&project.name)),
                Cell::from(Span::styled(
                    printable(project.repo_url.as_deref().unwrap_or("")),
                    dim(),
                )),
                Cell::from(Span::styled(
                    if current { "● current" } else { "" },
                    green(),
                )),
            ])
        })
        .collect();
    let table = list_table(
        rows,
        &[
            Constraint::Percentage(40),
            Constraint::Min(10),
            Constraint::Length(9),
        ],
    );
    frame.render_stateful_widget(table, list, &mut app.projects.table);
}

/// What the Fix column says of an issue. The list only knows whether Corgea
/// would fix it; once the issue has been read, whether the fix is there.
fn fix_text(issue: &Issue, detail: Option<&Detail>, applied: bool) -> (String, Style) {
    if applied {
        return ("applied".to_string(), green());
    }
    if let Some(detail) = detail {
        if detail.diff().is_some() {
            return ("fix ready".to_string(), green());
        }
        if detail.generating {
            return ("generating".to_string(), Style::new().fg(ACCENT));
        }
    }
    let status = issue
        .auto_fix_suggestion
        .as_ref()
        .map_or("", |fix| fix.status.as_str());
    match status {
        // Not held back for any reason: a fix exists or can be generated.
        "fix_available" => ("fixable".to_string(), Style::new()),
        "false_positive" => ("false positive".to_string(), dim()),
        "on_hold" => ("on hold".to_string(), dim()),
        "" => (String::new(), dim()),
        other => (printable(other).replace('_', " "), dim()),
    }
}

fn filter_summary(app: &App) -> Vec<Span<'static>> {
    if app.filters.is_empty() {
        return vec![Span::styled("filter: none", dim())];
    }
    let mut parts = Vec::new();
    if !app.filters.search.is_empty() {
        parts.push(format!("“{}”", app.filters.search));
    }
    let named = |chosen: &[String], names: &[(&str, &str)]| {
        names
            .iter()
            .filter(|(code, _)| chosen.iter().any(|value| value == code))
            .map(|(_, name)| name.to_string())
            .collect::<Vec<_>>()
    };
    let urgencies = named(&app.filters.urgencies, &URGENCIES);
    if !urgencies.is_empty() {
        parts.push(urgencies.join(", "));
    }
    vec![
        Span::styled("filter: ", dim()),
        Span::styled(parts.join(" · "), Style::new().fg(ACCENT)),
    ]
}

fn location(issue: &Issue) -> String {
    format!(
        "{}:{}",
        printable(&issue.location.file.path),
        issue.location.line_number
    )
}

/// The tabs that fit in `width` around the open one: the range of them, and
/// the gap between two. All of them when they fit.
fn tabs_in_view(widths: &[usize], open: usize, width: usize) -> (std::ops::Range<usize>, usize) {
    let all = |gap: usize| widths.iter().sum::<usize>() + gap * widths.len().saturating_sub(1);
    for gap in [3, 2] {
        if all(gap) <= width {
            return (0..widths.len(), gap);
        }
    }
    // Room is kept for a mark at either end saying there are more.
    let room = width.saturating_sub(4);
    let (mut first, mut last, mut used) = (open, open + 1, widths[open]);
    loop {
        let before = first
            .checked_sub(1)
            .filter(|index| used + widths[*index] + 2 <= room);
        let after = Some(last).filter(|index| {
            widths
                .get(*index)
                .is_some_and(|width| used + width + 2 <= room)
        });
        // The side with fewer tabs is grown first.
        let after_first = last - open <= open - first + 1;
        match (before, after) {
            (Some(index), None) | (Some(index), Some(_)) if !after_first || after.is_none() => {
                first = index;
                used += widths[index] + 2;
            }
            (_, Some(index)) => {
                last = index + 1;
                used += widths[index] + 2;
            }
            _ => return (first..last, 2),
        }
    }
}

/// How many findings a tab has, as the tab says it.
fn count_text(count: Option<&Result<u32, String>>) -> String {
    match count {
        Some(Ok(count)) => count.to_string(),
        Some(Err(_)) => "–".to_string(),
        None => "…".to_string(),
    }
}

/// The group tabs, and under them a rule that is heavy below the open one.
fn draw_group_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let width = usize::from(area.width);
    let texts: Vec<(&str, String)> = Group::ALL
        .iter()
        .map(|group| {
            let first_status = group.statuses()[0].0;
            (
                group.label(),
                count_text(app.tab_count(*group, first_status)),
            )
        })
        .collect();
    let widths: Vec<usize> = texts
        .iter()
        .map(|(label, count)| label.width() + 1 + count.width())
        .collect();
    let open = Group::ALL
        .iter()
        .position(|group| *group == app.group)
        .unwrap_or(0);
    let (shown, gap) = tabs_in_view(&widths, open, width);

    let mut spans = Vec::new();
    let mut rule = Vec::new();
    let plain_rule = |cells: usize| Span::styled("─".repeat(cells), dim());
    if shown.start > 0 {
        spans.push(Span::styled("‹ ", dim()));
        rule.push(plain_rule(2));
    }
    for index in shown.clone() {
        let (label, count) = &texts[index];
        if index > shown.start {
            spans.push(Span::raw(" ".repeat(gap)));
            rule.push(plain_rule(gap));
        }
        if index == open {
            spans.push(Span::styled(
                format!("{label} {count}"),
                accent().add_modifier(Modifier::BOLD),
            ));
            rule.push(Span::styled("━".repeat(widths[index]), accent()));
        } else {
            spans.push(Span::raw(label.to_string()));
            spans.push(Span::styled(format!(" {count}"), dim()));
            rule.push(plain_rule(widths[index]));
        }
    }
    if shown.end < texts.len() {
        spans.push(Span::styled(" ›", dim()));
    }
    let used: usize = rule.iter().map(Span::width).sum();
    rule.push(plain_rule(width.saturating_sub(used)));
    frame.render_widget(
        Paragraph::new(vec![Line::from(spans), Line::from(rule)]),
        area,
    );
}

/// The status tabs of the open group: the open one stands out as a filled
/// button.
fn draw_status_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let statuses = app.group.statuses();
    let texts: Vec<String> = statuses
        .iter()
        .map(|(status, name)| format!(" {name} {} ", count_text(app.tab_count(app.group, status))))
        .collect();
    let widths: Vec<usize> = texts.iter().map(|text| text.width()).collect();
    let open = app.status_index();
    let (shown, _) = tabs_in_view(&widths, open, usize::from(area.width));
    let mut spans = Vec::new();
    if shown.start > 0 {
        spans.push(Span::styled("‹ ", dim()));
    }
    for index in shown.clone() {
        if index > shown.start {
            spans.push(Span::raw("  "));
        }
        let style = if index == open {
            Style::new()
                .fg(BACKGROUND)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD)
        } else {
            dim()
        };
        spans.push(Span::styled(texts[index].clone(), style));
    }
    if shown.end < texts.len() {
        spans.push(Span::styled(" ›", dim()));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// What the list says when the open tab has nothing in it.
fn nothing_listed(app: &App) -> String {
    if !app.filters.is_empty() {
        return "Nothing under this tab matches the filter. Press c to clear it.".to_string();
    }
    let group = app.group.label();
    let (status, name) = app.group.statuses()[app.status_index()];
    if status.is_empty() {
        format!("This scan has no {group} findings.")
    } else {
        format!(
            "This scan has no {group} findings that are {}.",
            name.to_lowercase()
        )
    }
}

/// What a category or a file is called: `CWE-89 SQL Injection`, `app/db.py`.
fn bucket_title(bucket: &Bucket) -> String {
    match &bucket.key {
        BucketKey::Cwe(id) if bucket.name.is_empty() => printable(id),
        BucketKey::Cwe(id) => format!("{:<8} {}", printable(id), printable(&bucket.name)),
        BucketKey::File(path) => printable(path),
    }
}

/// How many issues of a bucket have each urgency, the most urgent first.
fn bucket_urgencies(bucket: &Bucket) -> Line<'static> {
    let mut spans = Vec::new();
    for ((code, _), count) in URGENCIES.iter().zip(bucket.urgencies) {
        if count == 0 {
            continue;
        }
        if !spans.is_empty() {
            spans.push(Span::raw("  "));
        }
        spans.push(Span::styled(
            format!("{count} {}", urgency_tag(code)),
            urgency_style(code),
        ));
    }
    Line::from(spans)
}

/// The three ways to list a code group's issues, the one in use standing out;
/// only that one where there is little room.
fn view_switch(app: &App, roomy: bool) -> Vec<Span<'static>> {
    if !app.group.holds_code() {
        return Vec::new();
    }
    if !roomy {
        return vec![Span::styled(
            format!("view: {}   ", app.view.label()),
            dim(),
        )];
    }
    let mut spans = vec![Span::styled("view ", dim())];
    for view in View::ALL {
        let style = if view == app.view { accent() } else { dim() };
        spans.push(Span::styled(view.label(), style));
        spans.push(Span::raw(" "));
    }
    spans.push(Span::raw("  "));
    spans
}

fn draw_buckets(frame: &mut Frame, app: &mut App, area: Rect) {
    let roomy = area.width >= 80;
    let rows = app
        .buckets
        .rows
        .iter()
        .map(|bucket| {
            let mut cells = vec![Cell::from(bucket_title(bucket))];
            if roomy {
                cells.push(Cell::from(bucket_urgencies(bucket)));
            }
            cells.push(Cell::from(
                Line::from(bucket.count.to_string()).alignment(Alignment::Right),
            ));
            Row::new(cells)
        })
        .collect();
    let widths: &[Constraint] = if roomy {
        &[
            Constraint::Fill(1),
            Constraint::Length(34),
            Constraint::Length(6),
        ]
    } else {
        &[Constraint::Fill(1), Constraint::Length(6)]
    };
    frame.render_stateful_widget(list_table(rows, widths), area, &mut app.buckets.table);
}

fn draw_issues(frame: &mut Frame, app: &mut App, area: Rect) {
    let holds_code = app.group.holds_code();
    let lists_buckets = app.lists_buckets();
    let listed = if lists_buckets {
        app.buckets.rows.len()
    } else if holds_code {
        app.issues.rows.len()
    } else {
        app.findings.rows.len()
    } as u16;
    let [groups, statuses, _, info, rest] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(area);
    draw_group_tabs(frame, app, groups);
    draw_status_tabs(frame, app, statuses);

    let with_preview = !lists_buckets && area.height >= PREVIEW_MIN_HEIGHT && listed > 0;
    let list_height = if with_preview {
        listed.clamp(3, rest.height / 3)
    } else {
        rest.height
    };
    let [list, preview] =
        Layout::vertical([Constraint::Length(list_height), Constraint::Min(0)]).areas(rest);

    let scope = match &app.issues_scan {
        Some(scan) => format!("Scan {}", printable(&scan.label)),
        None => "Latest scan".to_string(),
    };
    // A SAST page comes without a total; the tab's count is it, unless the
    // list is narrowed.
    let counted = match app.tab_count(app.group, app.group.statuses()[app.status_index()].0) {
        Some(Ok(count)) if app.filters.is_empty() => Some(*count),
        _ => None,
    };
    let about = if lists_buckets {
        let one = app.buckets.rows.len() == 1 && app.buckets.next_page.is_none();
        let what = match (app.view == View::File, one) {
            (true, true) => "file",
            (true, false) => "files",
            (false, true) => "category",
            (false, false) => "categories",
        };
        format!("{scope} · {} {what}", loaded_count(&app.buckets, None))
    } else if let Some(bucket) = &app.bucket {
        // The category or the file was counted with the filter applied.
        let loaded = loaded_count(&app.issues, Some(bucket.count));
        let title = match &bucket.key {
            BucketKey::Cwe(id) => format!("{} {}", printable(id), printable(&bucket.name)),
            BucketKey::File(path) => printable(path),
        };
        format!("{scope} › {} · {loaded} listed", title.trim_end())
    } else if holds_code {
        format!("{scope} · {} listed", loaded_count(&app.issues, counted))
    } else {
        format!("{scope} · {} listed", loaded_count(&app.findings, counted))
    };
    frame.render_widget(Paragraph::new(Line::styled(about, dim())), info);
    let mut beside = view_switch(app, area.width >= 90);
    beside.extend(filter_summary(app));
    frame.render_widget(
        Paragraph::new(Line::from(beside)).alignment(Alignment::Right),
        info,
    );
    app.page_rows = usize::from(list.height).max(1);

    let nothing = nothing_listed(app);
    let empty = if lists_buckets {
        empty_list(&app.buckets, &nothing)
    } else if holds_code {
        empty_list(&app.issues, &nothing)
    } else {
        empty_list(&app.findings, &nothing)
    };
    if let Some(message) = empty {
        frame.render_widget(Paragraph::new(message).wrap(Wrap { trim: false }), rest);
        return;
    }
    if lists_buckets {
        return draw_buckets(frame, app, list);
    }
    let tag = |urgency: &str| {
        Cell::from(Span::styled(
            urgency_tag(urgency).to_string(),
            urgency_style(urgency),
        ))
    };
    if holds_code {
        let rows = app
            .issues
            .rows
            .iter()
            .map(|issue| {
                let (fix, fix_style) = fix_text(
                    issue,
                    app.details.get(&issue.id),
                    app.applied.contains(&issue.id),
                );
                Row::new(vec![
                    tag(&issue.urgency),
                    Cell::from(printable(&issue.classification.name)),
                    Cell::from(location(issue)),
                    Cell::from(Span::styled(fix, fix_style)),
                ])
            })
            .collect();
        let table = list_table(
            rows,
            &[
                Constraint::Length(4),
                Constraint::Fill(4),
                Constraint::Fill(5),
                Constraint::Length(14),
            ],
        );
        frame.render_stateful_widget(table, list, &mut app.issues.table);
    } else {
        let rows = app
            .findings
            .rows
            .iter()
            .map(|finding| {
                Row::new(vec![
                    tag(severity_code(&finding.severity)),
                    Cell::from(printable(&finding.title)),
                    Cell::from(printable(&finding.place)),
                ])
            })
            .collect();
        let table = list_table(
            rows,
            &[
                Constraint::Length(4),
                Constraint::Fill(5),
                Constraint::Fill(4),
            ],
        );
        frame.render_stateful_widget(table, list, &mut app.findings.table);
    }
    if with_preview {
        draw_preview(frame, app, preview);
    }
}

/// All there is to show of a dependency, container or IaC finding.
fn finding_lines(finding: &Finding, width: usize, brief: bool) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if brief {
        let facts = finding
            .facts
            .iter()
            .filter(|(name, _)| *name != "More")
            .map(|(name, value)| format!("{name} {}", printable(value)))
            .collect::<Vec<_>>()
            .join(" · ");
        lines.extend(
            first_lines(&facts, width, 2)
                .into_iter()
                .map(|line| Line::styled(line, dim())),
        );
        if let Some((_, text)) = finding.text.first() {
            lines.push(Line::default());
            lines.extend(
                first_lines(&plain_code(text), width, 4)
                    .into_iter()
                    .map(Line::raw),
            );
        }
        return lines;
    }
    for (name, value) in &finding.facts {
        lines.push(field(name, plain(printable(value))));
    }
    for (name, text) in &finding.text {
        lines.push(Line::default());
        lines.push(heading(name));
        wrapped(&mut lines, &plain_code(text), width, Style::new());
    }
    lines
}

fn draw_preview(frame: &mut Frame, app: &App, area: Rect) {
    let [title_area, text_area] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(0)]).areas(area);
    let width = usize::from(area.width);
    let (name, place, body) = if app.group.holds_code() {
        let Some(issue) = app.issues.selected() else {
            return;
        };
        let body = match app.focused_detail() {
            Some(detail) => detail_lines(detail, width, true),
            None => vec![Line::styled(format!("{} Loading…", spinner()), dim())],
        };
        (printable(&issue.classification.name), location(issue), body)
    } else {
        let Some(finding) = app.findings.selected() else {
            return;
        };
        (
            printable(&finding.title),
            printable(&finding.place),
            finding_lines(finding, width, true),
        )
    };
    let mut title = vec![
        Span::styled(name, accent()),
        Span::styled(format!("  {place}  "), dim()),
    ];
    let used: usize = title.iter().map(Span::width).sum();
    title.push(Span::styled("─".repeat(width.saturating_sub(used)), dim()));
    frame.render_widget(
        Paragraph::new(vec![Line::default(), Line::from(title)]),
        title_area,
    );

    let height = usize::from(text_area.height);
    let mut lines = body;
    if lines.len() > height && height > 0 {
        lines.truncate(height - 1);
        lines.push(Line::styled("… Enter shows all of it", dim()));
    }
    frame.render_widget(Paragraph::new(lines), text_area);
}

/// A dependency, container or IaC finding alone, to read all of it.
fn draw_finding(frame: &mut Frame, app: &mut App, area: Rect) {
    let Some(finding) = app.findings.selected() else {
        return;
    };
    let mut about = printable(&finding.place);
    if let Some(status) = &finding.status {
        about.push_str(&format!(" · {}", printable(status).replace('_', " ")));
    }
    let [about_area, text_area] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(area);
    frame.render_widget(Paragraph::new(Line::styled(about, dim())), about_area);

    let height = usize::from(text_area.height);
    let lines = finding_lines(finding, usize::from(text_area.width), false);
    app.page_rows = height.max(1);
    app.finding_scroll = app.finding_scroll.min(lines.len().saturating_sub(height));
    let shown: Vec<Line> = lines
        .into_iter()
        .skip(app.finding_scroll)
        .take(height)
        .collect();
    frame.render_widget(Paragraph::new(shown), text_area);
}

fn draw_issue(frame: &mut Frame, app: &mut App, area: Rect) {
    if !app.group.holds_code() {
        return draw_finding(frame, app, area);
    }
    let Some(issue) = app.issues.selected() else {
        return;
    };
    let id = issue.id.clone();
    let (fix, fix_style) = fix_text(issue, app.details.get(&id), app.applied.contains(&id));
    let mut about = vec![Span::styled(
        format!(
            "{} · {} · {}",
            location(issue),
            printable(&issue.classification.id),
            printable(&issue.status).replace('_', " ")
        ),
        dim(),
    )];
    if !fix.is_empty() {
        about.push(Span::styled(" · ", dim()));
        about.push(Span::styled(fix, fix_style));
    }
    let [about_area, text_area] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(area);
    frame.render_widget(Paragraph::new(Line::from(about)), about_area);

    let height = usize::from(text_area.height);
    app.page_rows = height.max(1);
    let Some(detail) = app.details.get_mut(&id) else {
        frame.render_widget(
            Paragraph::new(Line::styled(format!("{} Loading…", spinner()), dim())),
            text_area,
        );
        return;
    };
    let lines = detail_lines(detail, usize::from(text_area.width), false);
    detail.scroll = detail.scroll.min(lines.len().saturating_sub(height));
    let shown: Vec<Line> = lines.into_iter().skip(detail.scroll).take(height).collect();
    frame.render_widget(Paragraph::new(shown), text_area);
}

fn draw_scan_run(frame: &mut Frame, app: &mut App, area: Rect) {
    let [state_area, output] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(area);
    let state = match &app.scan_run.state {
        ScanState::Idle => Line::styled("No scan has been run from this window yet.", dim()),
        ScanState::Running => Line::from(vec![
            Span::styled(format!("{} Scanning ", spinner()), Style::new().fg(ACCENT)),
            Span::raw(tilde(&app.context.directory)),
            Span::styled("   x stops it", dim()),
        ]),
        ScanState::Finished(Ok(0)) => Line::styled("✓ Scan finished", green()),
        ScanState::Finished(Ok(code)) => Line::styled(
            format!("✗ The scan command exited with code {code}"),
            Style::new().fg(RED),
        ),
        ScanState::Finished(Err(error)) => {
            Line::styled(format!("✗ {}", printable(error)), Style::new().fg(RED))
        }
    };
    frame.render_widget(Paragraph::new(state), state_area);
    let height = usize::from(output.height);
    app.page_rows = height.max(1);

    // Wrapped, not clipped: the end of a line is often the part that matters
    // (a path, the address of the results).
    let rows: Vec<String> = app
        .scan_run
        .lines
        .iter()
        .flat_map(|line| hard_wrap(line, usize::from(output.width)))
        .collect();
    let newest = rows.len().saturating_sub(height);
    let top = app.scan_run.top.map_or(newest, |top| top.min(newest));
    app.scan_run.newest_top = newest;
    // Back at the newest output, follow it again.
    if top == newest {
        app.scan_run.top = None;
    }
    let shown: Vec<Line> = rows
        .into_iter()
        .skip(top)
        .take(height)
        .map(Line::raw)
        .collect();
    frame.render_widget(Paragraph::new(shown), output);
}

/// Break text into lines no wider than `width` columns, at spaces where there
/// are any. Line breaks in the text are kept.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let paragraph = printable(paragraph);
        let mut line = String::new();
        for word in paragraph.split(' ') {
            let mut word = word;
            loop {
                let room = width.saturating_sub(line.width() + usize::from(!line.is_empty()));
                if word.width() <= room {
                    if !line.is_empty() {
                        line.push(' ');
                    }
                    line.push_str(word);
                    break;
                }
                if !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                    continue;
                }
                // A word wider than a whole line is cut to fill it.
                let cut = split_at_width(word, width);
                lines.push(word[..cut].to_string());
                word = &word[cut..];
            }
        }
        lines.push(line);
    }
    lines
}

/// The byte index at which `text` has filled `width` columns; at least one
/// character is always taken, so cutting makes progress.
fn split_at_width(text: &str, width: usize) -> usize {
    let mut used = 0;
    for (index, c) in text.char_indices() {
        let wide = c.width().unwrap_or(0);
        if index > 0 && used + wide > width {
            return index;
        }
        used += wide;
    }
    text.len()
}

/// A line of code cut into pieces `width` columns wide, so nothing of a diff
/// is hidden past the edge of the window.
fn hard_wrap(line: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut pieces = Vec::new();
    let mut rest = line;
    while rest.width() > width {
        let cut = split_at_width(rest, width);
        pieces.push(rest[..cut].to_string());
        rest = &rest[cut..];
    }
    pieces.push(rest.to_string());
    pieces
}

fn diff_style(line: &str) -> Style {
    if line.starts_with("@@") {
        Style::new().fg(CYAN)
    } else if line.starts_with('+') {
        green()
    } else if line.starts_with('-') {
        Style::new().fg(RED)
    } else {
        dim()
    }
}

/// The HTML the explanations are written in, as plain text: `<code>name</code>`
/// shown as `name`, a `<br>` or the end of a paragraph as a new line, a list
/// item on a line of its own. Anything else in angle brackets is kept, as it
/// is more likely code than markup.
fn plain_code(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        plain.push_str(&rest[..start]);
        let tag_end = rest[start..].find('>').map(|end| start + end);
        let inside = tag_end.map(|end| &rest[start + 1..end]);
        let name = inside
            .map(|inside| {
                inside
                    .trim_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        let closing = inside.is_some_and(|inside| inside.starts_with('/'));
        let shown = match (name.as_str(), closing) {
            ("code", _) => Some("`"),
            ("br", _) | ("p" | "div" | "li" | "ul" | "ol" | "pre", true) => Some("\n"),
            ("li", false) => Some("• "),
            ("p" | "div" | "ul" | "ol" | "pre", false) => Some(""),
            ("strong" | "b" | "em" | "i" | "span" | "a", _) => Some(""),
            _ => None,
        };
        match (shown, tag_end) {
            (Some(shown), Some(end)) => {
                plain.push_str(shown);
                rest = &rest[end + 1..];
            }
            _ => {
                plain.push('<');
                rest = &rest[start + 1..];
            }
        }
    }
    plain.push_str(rest);
    plain
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn heading(text: &str) -> Line<'static> {
    Line::styled(text.to_string(), accent())
}

fn wrapped(lines: &mut Vec<Line<'static>>, text: &str, width: usize, style: Style) {
    lines.extend(
        wrap(text, width)
            .into_iter()
            .map(|line| Line::styled(line, style)),
    );
}

/// The first `limit` lines of `text` as wrapped to `width`, the last one
/// saying so when there is more.
fn first_lines(text: &str, width: usize, limit: usize) -> Vec<String> {
    let mut lines = wrap(text, width.saturating_sub(2));
    if lines.len() > limit {
        lines.truncate(limit);
        // A paragraph break is no place to end on.
        while lines.len() > 1 && lines.last().is_some_and(|line| line.is_empty()) {
            lines.pop();
        }
        if let Some(last) = lines.last_mut() {
            last.push_str(" …");
        }
    }
    lines
}

/// Why an issue has no fix to show, from the server's fix status.
fn no_fix_reason(detail: &Detail) -> String {
    if detail.generating {
        return format!("{} Corgea is generating a fix…", spinner());
    }
    if let Some(note) = &detail.fix_note {
        return note.clone();
    }
    if detail.can_generate_fix() {
        return "No fix has been generated for this issue yet. Press g to generate one."
            .to_string();
    }
    match detail.fix_status() {
        Some("false_positive") => {
            "Corgea found this issue to be a false positive, so it has no fix.".to_string()
        }
        Some("unsupported") => "Corgea does not generate fixes for this language.".to_string(),
        Some("plan") => "Fixes are not included in this plan.".to_string(),
        Some("on_hold") => "Corgea could not generate a fix for this issue.".to_string(),
        _ => "This issue has no fix.".to_string(),
    }
}

fn outcome_lines(detail: &Detail, width: usize) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if detail.applying {
        lines.push(Line::styled(
            format!("{} Applying the fix…", spinner()),
            Style::new().fg(ACCENT),
        ));
    }
    match &detail.applied {
        Some(Ok(applied)) => {
            wrapped(
                &mut lines,
                &format!("✓ Fix applied to {}", applied.file.display()),
                width,
                green().add_modifier(Modifier::BOLD),
            );
            let warning = Style::new().fg(YELLOW);
            let (text, style) = match &applied.commit {
                CommitOutcome::Committed { sha } => (format!("Committed as {sha}."), green()),
                CommitOutcome::NotAsked => {
                    ("Not committed, as you chose.".to_string(), Style::new())
                }
                CommitOutcome::NotARepository => (
                    "Not committed: the file is not in a git repository.".to_string(),
                    Style::new(),
                ),
                CommitOutcome::Skipped(reason) => (format!("Not committed: {reason}."), warning),
                CommitOutcome::Failed(reason) => (
                    format!("The file is fixed, but git did not commit it: {reason}"),
                    warning,
                ),
            };
            wrapped(&mut lines, &text, width, style);
        }
        Some(Err(error)) => wrapped(
            &mut lines,
            &format!("✗ {error}"),
            width,
            Style::new().fg(RED),
        ),
        None => {}
    }
    if !lines.is_empty() {
        lines.push(Line::default());
    }
    lines
}

/// The patch without the lines that only name its file, which the screen
/// already does.
fn diff_body(diff: &str) -> impl Iterator<Item = &str> {
    diff.trim_end()
        .split('\n')
        .skip_while(|line| !line.starts_with("@@"))
}

/// An issue as lines `width` columns wide: what became of applying its fix,
/// why it matters, and the fix. `brief` is for the preview under the list,
/// where the explanations are cut short to leave room for the diff.
fn detail_lines(detail: &Detail, width: usize, brief: bool) -> Vec<Line<'static>> {
    let mut lines = outcome_lines(detail, width);
    let issue = match &detail.issue {
        Loaded::Loading => {
            lines.push(Line::styled(format!("{} Loading…", spinner()), dim()));
            return lines;
        }
        Loaded::Failed(error) => {
            wrapped(&mut lines, error, width, Style::new().fg(RED));
            lines.push(Line::styled("Press r to try again.", dim()));
            return lines;
        }
        Loaded::Ready(issue) => issue,
    };
    let explanation = issue
        .details
        .as_ref()
        .and_then(|details| details.explanation.as_deref())
        .map(plain_code)
        .filter(|explanation| !explanation.trim().is_empty());
    let patch = issue
        .auto_fix_suggestion
        .as_ref()
        .and_then(|fix| fix.patch.as_ref());
    let fix_heading = Span::styled("The fix", bold().fg(GREEN));

    if brief {
        if let Some(explanation) = &explanation {
            lines.extend(
                first_lines(explanation, width, 2)
                    .into_iter()
                    .map(Line::raw),
            );
            lines.push(Line::default());
        }
        let about = match (detail.diff(), patch) {
            (Some(_), Some(patch)) => first_lines(&plain_code(&patch.explanation), width - 9, 1)
                .into_iter()
                .next()
                .unwrap_or_default(),
            _ => no_fix_reason(detail),
        };
        lines.push(Line::from(vec![
            fix_heading,
            Span::raw(format!("  {about}")),
        ]));
    } else {
        if let Some(explanation) = &explanation {
            lines.push(heading("Why it matters"));
            wrapped(&mut lines, explanation, width, Style::new());
            lines.push(Line::default());
        }
        lines.push(Line::from(fix_heading));
        match (detail.diff(), patch) {
            (Some(_), Some(patch)) => {
                if !patch.explanation.trim().is_empty() {
                    wrapped(
                        &mut lines,
                        &plain_code(&patch.explanation),
                        width,
                        Style::new(),
                    );
                }
                lines.push(Line::default());
            }
            _ => wrapped(&mut lines, &no_fix_reason(detail), width, dim()),
        }
    }
    if let Some(diff) = detail.diff() {
        for line in diff_body(diff) {
            let line = printable(line);
            let style = diff_style(&line);
            lines.extend(
                hard_wrap(&line, width)
                    .into_iter()
                    .map(|piece| Line::styled(piece, style)),
            );
        }
    }
    lines
}

/// What the window has to say about the last thing done, in at most three
/// lines above the keys.
fn notice_lines(app: &App, width: usize) -> Vec<Line<'static>> {
    let Some(notice) = &app.notice else {
        return Vec::new();
    };
    let style = match notice.kind {
        NoticeKind::Info => Style::new().fg(ACCENT),
        NoticeKind::Success => green(),
        NoticeKind::Error => Style::new().fg(RED),
    };
    first_lines(&notice.text, width + 2, 3)
        .into_iter()
        .map(|line| Line::styled(line, style))
        .collect()
}

/// The keys that work where the window is now.
fn hints(app: &App) -> Vec<(&'static str, &'static str)> {
    match &app.modal {
        Some(Modal::Ask { .. }) => {
            return vec![("↑↓", "choose"), ("Enter", "confirm"), ("Esc", "cancel")]
        }
        Some(Modal::Input { .. }) => return vec![("Enter", "confirm"), ("Esc", "cancel")],
        Some(Modal::Filter(_)) => {
            return vec![
                ("↑↓", "move"),
                ("Space", "tick"),
                ("Enter", "apply"),
                ("Esc", "cancel"),
            ]
        }
        Some(Modal::BrowserLogin { .. }) => return vec![("Esc", "cancel")],
        Some(Modal::Help) => return vec![("any key", "closes this")],
        None => {}
    }
    let applied = app
        .issues
        .selected()
        .is_some_and(|issue| app.applied.contains(&issue.id));
    let fix_key = app.focused_detail().and_then(|detail| {
        if applied {
            None
        } else if detail.diff().is_some() {
            Some(("a", "apply fix"))
        } else if detail.can_generate_fix() {
            Some(("g", "generate fix"))
        } else {
            None
        }
    });
    let mut keys = match app.screen() {
        Screen::Home => vec![("↑↓", "move"), ("Enter", "open"), ("r", "refresh")],
        Screen::Issues => {
            let mut keys = vec![("←→", "group")];
            if app.group.statuses().len() > 1 {
                keys.push(("Tab", "status"));
            }
            keys.push(("Enter", "open"));
            keys.extend(fix_key);
            if app.group.holds_code() {
                keys.push(("v", "view"));
            }
            keys.push(("f", "filter"));
            if !app.filters.is_empty() {
                keys.push(("c", "clear"));
            }
            keys.push(("Esc", "back"));
            keys
        }
        Screen::Issue => {
            let mut keys = vec![("↑↓", "scroll")];
            keys.extend(fix_key);
            keys.push(("Esc", "back"));
            keys
        }
        Screen::Scans => vec![("↑↓", "move"), ("Enter", "its issues"), ("Esc", "back")],
        Screen::ScanRun if app.scan_is_running() => {
            vec![("x", "stop"), ("↑↓", "scroll"), ("Esc", "back")]
        }
        Screen::ScanRun => vec![("↑↓", "scroll"), ("Esc", "back")],
        Screen::Settings => vec![("↑↓", "move"), ("Enter", "select"), ("Esc", "back")],
        Screen::Projects => vec![
            ("↑↓", "move"),
            ("Enter", "choose"),
            ("/", "search"),
            ("Esc", "back"),
        ],
    };
    keys.extend([("?", "help"), ("q", "quit")]);
    keys
}

fn draw_hints(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = Vec::new();
    let mut used = 0;
    for (key, action) in hints(app) {
        // A key that does not fit whole is left out, not cut short.
        let width = key.width() + 1 + action.width();
        if used + width > usize::from(area.width) {
            break;
        }
        used += width + 3;
        spans.push(Span::raw(key));
        spans.push(Span::styled(format!(" {action}   "), dim()));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

/// A box across the foot of `area`, as tall as its lines.
fn draw_box(frame: &mut Frame, area: Rect, lines: Vec<Line<'static>>) {
    let height = (lines.len() as u16 + 2).min(area.height);
    let rect = Rect {
        y: area.y + area.height - height,
        height,
        ..area
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(ACCENT))
        .padding(Padding::horizontal(1));
    frame.render_widget(Clear, rect);
    frame.buffer_mut().set_style(rect, base());
    frame.render_widget(Paragraph::new(lines).block(block), rect);
}

/// A question's wording and what to know before answering it.
fn question_text(app: &App, question: &Question) -> (String, String) {
    let context = &app.context;
    match question {
        Question::ApplyFix => {
            let file = app
                .issues
                .selected()
                .map(|issue| printable(&issue.location.file.path))
                .unwrap_or_default();
            let about = if context.checkout.is_some() {
                "The file is changed in place. It is committed on its own only if git tracks it and it has no other uncommitted changes; anything else you have staged or changed is left as it is."
            } else {
                "The file is changed in place. This directory is not a git checkout, so nothing is committed."
            };
            (format!("Apply this fix to {file}?"), about.to_string())
        }
        Question::RunScan => (
            format!("Scan {}?", tilde(&context.directory)),
            format!(
                "This runs corgea scan: the directory is uploaded to {} and scanned there as project {}.",
                host(app),
                printable(&context.project)
            ),
        ),
        Question::Quit => (
            "A scan is still running. Quit and stop waiting for it?".to_string(),
            "A scan that has already been uploaded continues on Corgea.".to_string(),
        ),
        Question::LogOut => (
            format!("Log out of {}?", host(app)),
            "The saved token is removed from ~/.corgea/config.toml. You can log in again from here.".to_string(),
        ),
        Question::ChangeServer(url) => (
            format!("Use {} as the Corgea server?", printable(url)),
            if context.token_from_env {
                "The token from CORGEA_TOKEN is used with it.".to_string()
            } else {
                format!(
                    "The saved token belongs to {}, so it is removed and you log in again on the new server.",
                    host(app)
                )
            },
        ),
    }
}

fn draw_modal(frame: &mut Frame, app: &App, modal: &Modal, area: Rect) {
    let width = usize::from(area.width.saturating_sub(4));
    let mut lines = Vec::new();
    match modal {
        Modal::Filter(form) => lines = filter_lines(form),
        Modal::Ask { question, cursor } => {
            let (asked, about) = question_text(app, question);
            wrapped(&mut lines, &asked, width, bold());
            wrapped(&mut lines, &about, width, dim());
            lines.push(Line::default());
            let answers = app.answers(question);
            for (index, (label, _)) in answers.iter().enumerate() {
                lines.push(menu_line(index == *cursor, label, ""));
            }
        }
        Modal::Input { field, text } => {
            let (label, about, shown) = match field {
                Field::ServerUrl => (
                    "New server URL",
                    "The address of Corgea, such as https://www.corgea.app or your company's own.",
                    printable(text),
                ),
                Field::Token => (
                    "Token",
                    "Paste a token from your Corgea account. It is not shown here.",
                    "•".repeat(text.chars().count().min(width.saturating_sub(12))),
                ),
                Field::ProjectSearch => (
                    "Search projects",
                    "Lists the projects whose name contains this. Leave it empty for all of them.",
                    printable(text),
                ),
            };
            lines.push(Line::styled(label, bold()));
            lines.push(Line::from(vec![
                Span::styled("❯ ", accent()),
                Span::raw(shown),
                Span::styled("▏", Style::new().fg(ACCENT)),
            ]));
            wrapped(&mut lines, about, width, dim());
        }
        Modal::BrowserLogin { url } => {
            lines.push(Line::from(vec![
                Span::styled(format!("{} ", spinner()), Style::new().fg(ACCENT)),
                Span::styled("Waiting for you to log in in the browser…", bold()),
            ]));
            if let Some(url) = url {
                lines.push(Line::styled(
                    "If no browser opened, open this address yourself:",
                    dim(),
                ));
                lines.extend(hard_wrap(&printable(url), width).into_iter().map(Line::raw));
            }
        }
        Modal::Help => {
            for (key, action) in [
                ("↑ ↓  PgUp PgDn", "move the selection, or scroll"),
                ("Enter", "open what is selected"),
                ("Esc", "go back"),
                ("← →", "issues: the group shown"),
                ("Tab  Shift+Tab", "issues: the status shown"),
                ("v", "issues: all, by category, by file"),
                ("f or /   c", "filter or search; clear the filter"),
                ("a", "apply the selected issue's fix"),
                ("g", "generate a fix for the issue"),
                ("x", "stop the running scan"),
                ("r", "refresh"),
                ("q  Ctrl+C", "quit"),
            ] {
                lines.push(Line::from(vec![
                    Span::styled(format!("{key:<18}"), bold()),
                    Span::raw(action),
                ]));
            }
        }
    }
    draw_box(frame, area, lines);
}

fn filter_lines(form: &FilterForm) -> Vec<Line<'static>> {
    let at = |index: usize| {
        if form.cursor == index {
            Span::styled("❯ ", accent())
        } else {
            Span::raw("  ")
        }
    };
    let checkbox = |index: usize, checked: bool, name: &str| {
        Line::from(vec![
            at(index),
            Span::raw(format!("[{}] {name}", if checked { "x" } else { " " })),
        ])
    };
    let mut lines = vec![
        Line::styled("Filter issues", bold()),
        Line::from(vec![
            at(0),
            Span::styled("Search  ", dim()),
            Span::raw(form.draft.search.clone()),
            Span::styled(
                if form.cursor == 0 { "▏" } else { "" },
                Style::new().fg(ACCENT),
            ),
        ]),
        Line::styled("  matches the name of a finding and its file path", dim()),
        Line::styled("  Severity", dim()),
    ];
    for (index, (code, name)) in URGENCIES.iter().enumerate() {
        let checked = form.draft.urgencies.iter().any(|value| value == code);
        lines.push(checkbox(1 + index, checked, name));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interactive::app::test_support::*;
    use crate::interactive::app::{Command, Connection, Disconnected, Event};
    use crate::interactive::fix::AppliedFix;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::KeyCode;
    use ratatui::Terminal;
    use serde_json::json;
    use std::path::PathBuf;

    /// What the window shows, as text: one line per row of a 100x30 terminal.
    fn screen(app: &mut App) -> String {
        screen_sized(app, 100, 30)
    }

    fn screen_sized(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer
            .content()
            .chunks(usize::from(width))
            .map(|row| {
                row.iter()
                    .map(|cell| cell.symbol())
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn assert_shows(screen: &str, expected: &str) {
        assert!(
            screen.contains(expected),
            "missing '{expected}' in:\n{screen}"
        );
    }

    fn assert_hides(screen: &str, unexpected: &str) {
        assert!(
            !screen.contains(unexpected),
            "unexpected '{unexpected}' in:\n{screen}"
        );
    }

    fn disconnected(reason: Disconnected) -> App {
        let (mut app, _) = App::new(context());
        app.on_event(Event::Connected {
            epoch: 1,
            result: Err(reason),
        });
        app
    }

    fn applied_with(commit: CommitOutcome) -> App {
        let mut app = app_with_open_issue(fix_with_patch());
        app.on_event(Event::FixApplied {
            id: "issue-1".to_string(),
            result: Ok(AppliedFix {
                file: PathBuf::from("app/db.py"),
                commit,
            }),
        });
        app
    }

    #[test]
    fn home_shows_the_project_its_counts_and_the_menu() {
        let mut app = loaded_app(vec![]);
        let screen = screen(&mut app);
        assert_shows(&screen, "◆ Corgea");
        assert_shows(&screen, "shop · main @ 1a2b3c4");
        assert_shows(&screen, "Server      corgea.example   ● signed in");
        assert_shows(&screen, "Project     shop");
        assert_shows(&screen, "complete · main @ 1a2b3c4");
        assert_shows(&screen, "■ 1 critical   ■ 2 high   ■ 3 medium   ■ 4 low");
        assert_shows(&screen, "❯ Review issues");
        assert_shows(&screen, "  Run a scan");
        assert_shows(&screen, "  Settings");
        assert_shows(&screen, "↑↓ move   Enter open");
    }

    fn dog_cells(app: &mut App, width: u16, height: u16) -> Vec<(Color, Color)> {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        buffer
            .content()
            .iter()
            .filter(|cell| matches!(cell.symbol(), "▀" | "▄"))
            .map(|cell| (cell.fg, cell.bg))
            .collect()
    }

    #[test]
    fn home_draws_the_logo_dog_in_orange_and_white() {
        let mut app = loaded_app(vec![]);
        let cells = dog_cells(&mut app, 80, 24);
        // Orange on top of the window's background, orange all through, and
        // the white of the muzzle and chest.
        assert!(cells.contains(&(ORANGE, BACKGROUND)), "{cells:?}");
        assert!(cells.contains(&(ORANGE, ORANGE)));
        assert!(cells.contains(&(BRIGHT, BRIGHT)));
        assert!(cells.contains(&(ORANGE, BRIGHT)));
    }

    #[test]
    fn the_dog_has_the_size_it_is_drawn_at() {
        assert_eq!(DOG.len(), usize::from(DOG_HEIGHT) * 2);
        assert!(DOG.iter().all(|row| row.len() == usize::from(DOG_WIDTH)));
    }

    #[test]
    fn home_leaves_the_dog_out_where_it_would_cover_the_menu() {
        let mut app = loaded_app(vec![]);
        assert_eq!(dog_cells(&mut app, MIN_WIDTH, MIN_HEIGHT), vec![]);
        assert_shows(&screen_sized(&mut app, MIN_WIDTH, MIN_HEIGHT), "    Quit");
    }

    #[test]
    fn the_arrow_marks_the_selected_menu_entry() {
        let mut app = loaded_app(vec![]);
        app.on_key(key(KeyCode::Down));
        let screen = screen(&mut app);
        assert_shows(&screen, "  Review issues");
        assert_shows(&screen, "❯ Run a scan");
    }

    #[test]
    fn home_says_while_it_is_connecting() {
        let (mut app, _) = App::new(context());
        assert_eq!(app.connection, Connection::Connecting);
        assert_shows(&screen(&mut app), "connecting…");
    }

    #[test]
    fn home_says_when_the_project_has_no_scans() {
        let (mut app, loads) = connected();
        answer(&mut app, &loads, vec![], vec![]);
        let screen = screen(&mut app);
        assert_shows(&screen, "! No scans yet for project “shop”");
        assert_shows(&screen, "❯ Run the first scan");
        assert_shows(&screen, "  Choose another project");
        assert_hides(&screen, "Review issues");
    }

    #[test]
    fn home_says_when_nobody_is_signed_in() {
        let mut app = disconnected(Disconnected::SignedOut(None));
        let screen = screen(&mut app);
        assert_shows(&screen, "! Not signed in to corgea.example");
        assert_shows(&screen, "❯ Log in with the browser");
        assert_shows(&screen, "  Log in with a token");
    }

    #[test]
    fn home_says_why_a_saved_token_was_refused() {
        let mut app = disconnected(Disconnected::SignedOut(Some(
            "The saved token was not accepted.".to_string(),
        )));
        assert_shows(&screen(&mut app), "The saved token was not accepted.");
    }

    #[test]
    fn home_says_when_the_servers_version_is_too_old_for_the_window() {
        let mut app = disconnected(Disconnected::Unsupported {
            running: "v1.90.0".to_string(),
            needed: "v1.91.0".to_string(),
        });
        let screen = screen(&mut app);
        assert_shows(
            &screen,
            "✗ Your Corgea web version does not support corgea interactive",
        );
        assert_shows(
            &screen,
            "corgea.example runs v1.90.0; corgea interactive needs v1.91.0 or later.",
        );
        assert_hides(&screen, "Review issues");
        assert_shows(&screen, "❯ Try again");
    }

    #[test]
    fn home_says_when_the_server_cannot_be_reached() {
        let mut app = disconnected(Disconnected::Unreachable("connection refused".to_string()));
        let screen = screen(&mut app);
        assert_shows(&screen, "✗ Could not reach corgea.example");
        assert_shows(&screen, "connection refused");
        assert_shows(&screen, "❯ Try again");
    }

    #[test]
    fn settings_show_the_server_the_login_and_where_they_are_saved() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::Settings);
        let screen = screen(&mut app);
        assert_shows(&screen, "◆ Corgea › Settings");
        assert_shows(&screen, "Server      https://corgea.example");
        assert_shows(&screen, "Login       ● signed in · token ends in 9f3a");
        assert_shows(&screen, "Saved in    ~/.corgea/config.toml");
        assert_shows(&screen, "❯ Change the server URL");
        assert_shows(&screen, "  Log in with the browser");
        assert_shows(&screen, "  Log in with a token");
        assert_shows(&screen, "  Log out");
        assert_shows(&screen, "Directory   /work/shop");
        assert_shows(&screen, "  Switch project");
    }

    #[test]
    fn settings_say_what_the_environment_decides() {
        let mut context = context();
        context.server_from_env = true;
        context.token_from_env = true;
        let (mut app, _) = App::new(context);
        choose(&mut app, HomeItem::Settings);
        let screen = screen(&mut app);
        assert_shows(&screen, "from CORGEA_URL");
        assert_shows(&screen, "from CORGEA_TOKEN");
    }

    #[test]
    fn a_token_is_never_drawn_as_it_is_typed() {
        let mut app = disconnected(Disconnected::SignedOut(None));
        choose(&mut app, HomeItem::LogInWithToken);
        press(&mut app, "tok-secret");
        let screen = screen(&mut app);
        assert_hides(&screen, "tok-secret");
        assert_shows(&screen, "❯ ••••••••••▏");
    }

    #[test]
    fn the_browser_login_shows_the_address_to_open_by_hand() {
        let mut app = disconnected(Disconnected::SignedOut(None));
        choose(&mut app, HomeItem::LogInWithBrowser);
        app.on_event(Event::LoginUrl(
            "https://corgea.example/authorize?callback=x".to_string(),
        ));
        let screen = screen(&mut app);
        assert_shows(&screen, "https://corgea.example/authorize?callback=x");
        assert_shows(&screen, "Esc cancel");
    }

    #[test]
    fn the_server_question_says_the_token_is_removed() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::Settings);
        app.on_key(key(KeyCode::Enter));
        press(&mut app, "https://corgea.acme.test");
        app.on_key(key(KeyCode::Enter));
        let screen = screen(&mut app);
        assert_shows(
            &screen,
            "Use https://corgea.acme.test as the Corgea server?",
        );
        assert_shows(&screen, "❯ Yes, change the server");
        assert_shows(&screen, "  No, keep the current one");
    }

    #[test]
    fn projects_are_listed_with_the_current_one_marked() {
        let mut app = loaded_app(vec![]);
        let commands = choose(&mut app, HomeItem::SwitchProject);
        let Command::LoadProjects { request, .. } = commands[0] else {
            panic!("expected LoadProjects");
        };
        app.on_event(Event::Projects {
            request,
            page: 1,
            result: Ok(page(vec![project("billing"), project("shop")], 1)),
        });
        let screen = screen(&mut app);
        assert_shows(&screen, "◆ Corgea › Switch project");
        assert_shows(&screen, "2 projects on corgea.example");
        assert_shows(&screen, "❯ billing");
        assert_shows(&screen, "https://github.com/acme/shop");
        assert_shows(&screen, "● current");
    }

    #[test]
    fn scan_history_lists_each_scan() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ScanHistory);
        let screen = screen(&mut app);
        assert_shows(&screen, "◆ Corgea › Scan history");
        assert_shows(&screen, "1 scan of shop");
        assert_shows(&screen, "complete");
        assert_shows(&screen, "main @ 1a2b3c4");
        assert_shows(&screen, "Enter its issues");
    }

    #[test]
    fn issues_show_the_list_and_the_selected_issue_under_it() {
        let mut app = app_with_open_issue(fix_with_patch());
        let screen = screen(&mut app);
        assert_shows(&screen, "◆ Corgea › Issues");
        assert_shows(&screen, "Latest scan · 1 listed");
        assert_shows(&screen, "filter: none");
        assert_shows(&screen, "❯ HIGH  SQL Injection");
        assert_shows(&screen, "app/db.py:42");
        assert_shows(&screen, "fix ready");
        assert_shows(&screen, "←→ group   Tab status   Enter open");
        // Under the list: why, the fix, and its diff without the file header.
        assert_shows(&screen, "User input reaches `execute` unescaped.");
        assert_shows(&screen, "The fix  Use a parameterised query.");
        assert_shows(&screen, "-old");
        assert_shows(&screen, "+new");
        assert_hides(&screen, "+++ b/app/db.py");
        assert_shows(&screen, "a apply fix");
    }

    #[test]
    fn a_short_terminal_shows_the_list_alone() {
        let mut app = app_with_open_issue(fix_with_patch());
        let screen = screen_sized(&mut app, 100, 20);
        assert_shows(&screen, "❯ HIGH  SQL Injection");
        assert_hides(&screen, "The fix");
    }

    #[test]
    fn the_issue_list_names_the_active_filter() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        press(&mut app, "fsql");
        app.on_key(key(KeyCode::Down));
        press(&mut app, " ");
        let form = screen(&mut app);
        assert_shows(&form, "Search  sql");
        assert_shows(&form, "❯ [x] Critical");
        assert_shows(&form, "  [ ] High");
        app.on_key(key(KeyCode::Enter));
        let screen = screen(&mut app);
        assert_shows(&screen, "filter: “sql” · Critical");
        assert_shows(&screen, "c clear");
    }

    #[test]
    fn a_filter_that_matches_nothing_says_so() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        press(&mut app, "fzzz");
        let commands = app.on_key(key(KeyCode::Enter));
        answer(&mut app, &commands, vec![], vec![]);
        assert_shows(
            &screen(&mut app),
            "Nothing under this tab matches the filter. Press c to clear it.",
        );
    }

    /// The text of the cells filled with the accent: the open status tab.
    fn filled(app: &mut App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .filter(|cell| cell.bg == ACCENT)
            .map(|cell| cell.symbol())
            .collect()
    }

    fn count(app: &mut App, counts: Vec<(Group, &'static str, u32)>) {
        // The counts are asked for under the number the window is on.
        let request = match press(app, "r").get(1) {
            Some(Command::CountIssues { request, .. }) => *request,
            other => panic!("expected the counts to be asked for, got {other:?}"),
        };
        app.on_event(Event::Counted {
            request,
            counts: counts
                .into_iter()
                .map(|(group, status, count)| (group, status, Ok(count)))
                .collect(),
        });
    }

    #[test]
    fn the_group_tabs_show_each_groups_count_and_mark_the_open_one() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        // Until the server answers, a tab says so.
        assert_shows(&screen(&mut app), "SAST …   Logic & Auth …   Secrets …");
        count(
            &mut app,
            vec![
                (Group::Sast, "open", 38),
                (Group::LogicAuth, "open", 2),
                (Group::Secrets, "open", 4),
                (Group::Container, "open", 0),
                (Group::Dependencies, "open", 12),
                (Group::CodeQuality, "open", 7),
                (Group::Iac, "", 3),
                (Group::Sast, "false_positive", 5),
            ],
        );
        let sast = screen(&mut app);
        assert_shows(
            &sast,
            "SAST 38   Logic & Auth 2   Secrets 4   Container 0   Dependencies 12   Code Quality 7   IaC 3",
        );
        assert_shows(&sast, "  ━━━━━━━──");
        assert_shows(&sast, " Open 38    Fixed …    False positive 5 ");
        assert_eq!(filled(&mut app), " Open 38 ");

        app.on_key(key(KeyCode::Right));
        let logic = screen(&mut app);
        assert_shows(&logic, "  ──────────━━━━━━━━━━━━━━──");
        assert_eq!(filled(&mut app), " Open 2 ");
    }

    #[test]
    fn the_open_status_tab_follows_tab() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        app.on_key(key(KeyCode::Tab));
        let commands = app.on_key(key(KeyCode::Tab));
        answer(&mut app, &commands, vec![], vec![]);
        assert_eq!(filled(&mut app), " False positive … ");
        assert_shows(
            &screen(&mut app),
            "This scan has no SAST findings that are false positive.",
        );
    }

    #[test]
    fn a_count_the_server_refused_shows_as_a_dash() {
        let mut app = loaded_app(vec![]);
        let opened = choose(&mut app, HomeItem::ReviewIssues);
        let Some(Command::CountIssues { request, .. }) = opened.get(1) else {
            panic!("expected the counts to be asked for");
        };
        app.on_event(Event::Counted {
            request: *request,
            counts: vec![(Group::Container, "open", Err("404".to_string()))],
        });
        assert_shows(&screen(&mut app), "Container –");
    }

    #[test]
    fn a_narrow_terminal_shows_the_tabs_around_the_open_one() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        let first = screen_sized(&mut app, 60, 24);
        assert_shows(&first, "  SAST …  Logic & Auth …  Secrets …");
        assert_shows(&first, " ›");
        assert_hides(&first, "IaC");
        app.on_key(key(KeyCode::Left));
        let last = screen_sized(&mut app, 60, 24);
        assert_shows(&last, "  ‹ ");
        assert_shows(&last, "Code Quality …  IaC …");
        assert_hides(&last, "SAST");
    }

    #[test]
    fn tabs_in_view_keeps_the_open_tab_and_as_many_beside_it_as_fit() {
        let widths = [6, 14, 9, 11, 14, 14, 5];
        assert_eq!(tabs_in_view(&widths, 0, 96), (0..7, 3));
        assert_eq!(tabs_in_view(&widths, 0, 86), (0..7, 2));
        assert_eq!(tabs_in_view(&widths, 0, 40), (0..3, 2));
        assert_eq!(tabs_in_view(&widths, 6, 40), (5..7, 2));
        assert_eq!(tabs_in_view(&widths, 3, 40), (3..5, 2));
        // A tab that fits on one side is taken when the other side's does not.
        assert_eq!(tabs_in_view(&[30, 4, 4, 4], 1, 22), (1..4, 2));
        // The open tab is shown even when it alone is too wide.
        assert_eq!(tabs_in_view(&widths, 1, 10), (1..2, 2));
    }

    fn dependencies() -> App {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        for _ in 0..3 {
            app.on_key(key(KeyCode::Right));
        }
        let commands = app.on_key(key(KeyCode::Right));
        let Command::LoadIssues { request, .. } = commands[0] else {
            panic!("expected the dependencies to be asked for");
        };
        let finding = Finding {
            id: "d1".to_string(),
            severity: "CRITICAL".to_string(),
            title: "pyyaml 5.3 · CVE-2020-14343".to_string(),
            place: "requirements.txt".to_string(),
            status: Some("accepted_risk".to_string()),
            facts: vec![
                ("Package", "pyyaml 5.3".to_string()),
                ("Fixed in", "5.4".to_string()),
            ],
            text: vec![
                ("Summary", "Loading a document can run code.".to_string()),
                ("Details", "Use <code>safe_load</code>.".to_string()),
            ],
        };
        app.on_event(Event::Findings {
            request,
            page: 1,
            result: Ok(page(vec![finding], 1)),
        });
        app
    }

    #[test]
    fn dependency_findings_show_the_package_and_what_fixes_it() {
        let mut app = dependencies();
        let screen = screen(&mut app);
        assert_shows(&screen, "❯ CRIT  pyyaml 5.3 · CVE-2020-14343");
        assert_shows(&screen, "requirements.txt");
        assert_shows(&screen, "Package pyyaml 5.3 · Fixed in 5.4");
        assert_shows(&screen, "Loading a document can run code.");
        // Five statuses: a dependency is never "fix in progress".
        assert_shows(
            &screen,
            " Open …    Fixed …    False positive …    Accepted risk …    Duplicate …",
        );
        assert_hides(&screen, "Fix in progress");
        assert_hides(&screen, "apply fix");
    }

    #[test]
    fn a_dependency_finding_opens_full_screen() {
        let mut app = dependencies();
        app.on_key(key(KeyCode::Enter));
        let screen = screen(&mut app);
        assert_shows(
            &screen,
            "◆ Corgea › Issues › Dependencies › pyyaml 5.3 · CVE-2020-14343",
        );
        assert_shows(&screen, "CRITICAL");
        assert_shows(&screen, "requirements.txt · accepted risk");
        assert_shows(&screen, "Package     pyyaml 5.3");
        assert_shows(&screen, "Fixed in    5.4");
        assert_shows(&screen, "Details");
        assert_shows(&screen, "Use `safe_load`.");
    }

    fn by_category() -> App {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        let commands = press(&mut app, "v");
        let Command::LoadBuckets { request, .. } = commands[0] else {
            panic!("expected the categories to be asked for");
        };
        let buckets = vec![
            Bucket {
                key: BucketKey::Cwe("CWE-89".to_string()),
                name: "SQL Injection".to_string(),
                count: 12,
                urgencies: [2, 0, 10, 0],
            },
            Bucket {
                key: BucketKey::Cwe("CWE-79".to_string()),
                name: "Cross-site Scripting".to_string(),
                count: 1,
                urgencies: [0, 1, 0, 0],
            },
        ];
        app.on_event(Event::Buckets {
            request,
            page: 1,
            result: Ok(page(buckets, 1)),
        });
        app
    }

    #[test]
    fn the_category_view_lists_each_category_with_its_counts() {
        let mut app = by_category();
        let screen = screen(&mut app);
        assert_shows(&screen, "Latest scan · 2 categories");
        assert_shows(&screen, "view All Category File");
        assert_shows(&screen, "❯ CWE-89   SQL Injection");
        assert_shows(&screen, "2 CRIT  10 MED");
        assert_shows(&screen, "  CWE-79   Cross-site Scripting");
        assert_shows(&screen, "v view");
        assert_hides(&screen, "apply fix");
    }

    #[test]
    fn an_open_category_lists_its_issues_and_names_itself() {
        let mut app = by_category();
        let commands = app.on_key(key(KeyCode::Enter));
        answer(
            &mut app,
            &commands,
            vec![],
            vec![issue("i1", "HI", serde_json::json!({"status": "no_fix"}))],
        );
        let screen = screen(&mut app);
        assert_shows(&screen, "Latest scan › CWE-89 SQL Injection · 1 listed");
        assert_shows(&screen, "❯ HIGH  SQL Injection");
    }

    #[test]
    fn the_file_view_lists_files() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        press(&mut app, "v");
        let commands = press(&mut app, "v");
        let Command::LoadBuckets { request, .. } = commands[0] else {
            panic!("expected the files to be asked for");
        };
        app.on_event(Event::Buckets {
            request,
            page: 1,
            result: Ok(page(
                vec![Bucket {
                    key: BucketKey::File("app/db.py".to_string()),
                    name: String::new(),
                    count: 1,
                    urgencies: [0, 0, 0, 1],
                }],
                1,
            )),
        });
        let narrow = screen_sized(&mut app, 70, 24);
        assert_shows(&narrow, "Latest scan · 1 file ");
        assert_shows(&narrow, "view: File");
        assert_shows(&narrow, "❯ app/db.py");
        // The urgencies are left out where there is little room.
        assert_hides(&narrow, "1 LOW");
        assert_shows(&screen(&mut app), "1 LOW");
    }

    #[test]
    fn the_iac_group_has_one_tab_for_all_of_it() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        let commands = app.on_key(key(KeyCode::Left));
        let Command::LoadIssues { request, .. } = commands[0] else {
            panic!("expected the IaC findings to be asked for");
        };
        app.on_event(Event::Findings {
            request,
            page: 1,
            result: Ok(page(vec![], 1)),
        });
        assert_eq!(filled(&mut app), " All … ");
        let screen = screen(&mut app);
        assert_shows(&screen, "This scan has no IaC findings.");
        assert_hides(&screen, "Tab status");
    }

    #[test]
    fn explanations_lose_their_html_and_keep_code_in_angle_brackets() {
        assert_eq!(
            plain_code("Scripting (XSS).<br><br>• <code>th:utext</code> is raw<br/>next"),
            "Scripting (XSS).\n\n• `th:utext` is raw\nnext"
        );
        assert_eq!(
            plain_code("<p>One <strong>bold</strong></p><ul><li>a</li><li>b</li></ul>"),
            "One bold\n• a\n• b\n\n"
        );
        assert_eq!(
            plain_code("a <a href=\"https://x.example\">link</a> &amp; x &lt; y"),
            "a link & x < y"
        );
        // Not markup: a type, a comparison, a tag left open.
        assert_eq!(
            plain_code("List<String> xs; a < b; <br"),
            "List<String> xs; a < b; <br"
        );
    }

    #[test]
    fn the_window_paints_its_own_text_and_background_on_every_cell() {
        let mut app = app_with_open_issue(fix_with_patch());
        for (width, height) in [(100, 30), (40, 10)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal.draw(|frame| draw(frame, &mut app)).unwrap();
            for cell in terminal.backend().buffer().content() {
                assert_ne!(cell.bg, Color::Reset);
                assert_ne!(cell.fg, Color::Reset);
                assert!(!cell.modifier.intersects(Modifier::DIM | Modifier::REVERSED));
            }
        }
        // A box over the screen is painted too.
        press(&mut app, "?");
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|frame| draw(frame, &mut app)).unwrap();
        assert!(terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .all(|cell| cell.bg != Color::Reset && cell.fg != Color::Reset));
    }

    #[test]
    fn enter_shows_the_issue_full_screen() {
        let mut app = app_with_open_issue(fix_with_patch());
        app.on_key(key(KeyCode::Enter));
        let screen = screen(&mut app);
        assert_shows(&screen, "◆ Corgea › Issues › SAST › SQL Injection");
        assert_shows(&screen, "HIGH");
        assert_shows(&screen, "app/db.py:42 · CWE-89 · open · fix ready");
        assert_shows(&screen, "Why it matters");
        assert_shows(&screen, "The fix");
        assert_shows(&screen, "Use a parameterised query.");
        assert_shows(&screen, "+new");
        assert_shows(&screen, "Esc back");
    }

    #[test]
    fn an_issue_without_a_fix_offers_to_generate_one() {
        let mut app = app_with_open_issue(json!({"status": "no_fix"}));
        let screen = screen(&mut app);
        assert_shows(&screen, "Press g to generate one.");
        assert_shows(&screen, "g generate fix");
        assert_hides(&screen, "a apply fix");
    }

    #[test]
    fn the_apply_question_names_the_file_and_the_choices() {
        let mut app = app_with_open_issue(fix_with_patch());
        press(&mut app, "a");
        let screen = screen(&mut app);
        assert_shows(&screen, "Apply this fix to app/db.py?");
        assert_shows(&screen, "❯ Yes, apply and commit");
        assert_shows(&screen, "  Apply without committing");
        assert_shows(&screen, "  No, go back");
        assert_shows(&screen, "↑↓ choose   Enter confirm   Esc cancel");
    }

    #[test]
    fn an_applied_fix_shows_its_commit() {
        let mut app = applied_with(CommitOutcome::Committed {
            sha: "abc1234".to_string(),
        });
        let screen = screen(&mut app);
        assert_shows(&screen, "✓ Fix applied to app/db.py");
        assert_shows(&screen, "Committed as abc1234.");
        assert_shows(&screen, "applied");
        assert_hides(&screen, "a apply fix");
    }

    #[test]
    fn a_fix_that_was_not_committed_says_why() {
        let mut app = applied_with(CommitOutcome::Skipped(
            "git does not track this file".to_string(),
        ));
        assert_shows(
            &screen(&mut app),
            "Not committed: git does not track this file.",
        );
        let mut app = applied_with(CommitOutcome::NotAsked);
        assert_shows(&screen(&mut app), "Not committed, as you chose.");
    }

    fn running_scan() -> App {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::RunScan);
        app.on_key(key(KeyCode::Enter));
        app
    }

    #[test]
    fn the_scan_question_says_where_the_code_goes() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::RunScan);
        let screen = screen(&mut app);
        assert_shows(&screen, "Scan /work/shop?");
        assert_shows(&screen, "uploaded to corgea.example");
        assert_shows(&screen, "❯ Yes, scan this directory");
    }

    #[test]
    fn scan_output_follows_the_newest_lines() {
        let mut app = running_scan();
        for n in 0..100 {
            app.on_event(Event::ScanOutput(format!("output line {n}")));
        }
        let followed = screen(&mut app);
        assert_shows(&followed, "◆ Corgea › Run a scan");
        assert_shows(&followed, "output line 99");
        assert_hides(&followed, "output line 5\n");
        assert_shows(&followed, "x stop");

        // Scrolling up holds the view while more output arrives.
        app.on_key(key(KeyCode::PageUp));
        assert_hides(&screen(&mut app), "output line 99");
        app.on_event(Event::ScanOutput("output line 100".to_string()));
        assert_hides(&screen(&mut app), "output line 100");

        // End goes back to the newest output.
        app.on_key(key(KeyCode::End));
        assert_shows(&screen(&mut app), "output line 100");
    }

    #[test]
    fn long_scan_output_lines_are_wrapped_not_cut() {
        let mut app = running_scan();
        app.on_event(Event::ScanOutput(format!("{}END", "x".repeat(150))));
        assert_shows(&screen(&mut app), "xEND");
    }

    #[test]
    fn a_running_scan_shows_from_every_screen() {
        let mut app = running_scan();
        app.on_key(key(KeyCode::Esc));
        let screen = screen(&mut app);
        assert_shows(&screen, "scan running");
        assert_shows(&screen, "Watch the running scan");
    }

    #[test]
    fn help_lists_the_keys() {
        let mut app = loaded_app(vec![]);
        press(&mut app, "?");
        let screen = screen(&mut app);
        assert_shows(&screen, "← →               issues: the group shown");
        assert_shows(&screen, "Tab  Shift+Tab    issues: the status shown");
        assert_shows(&screen, "go back");
        assert_shows(&screen, "apply the selected issue's fix");
    }

    #[test]
    fn a_long_notice_is_wrapped_not_cut() {
        let mut app = loaded_app(vec![]);
        choose(&mut app, HomeItem::ReviewIssues);
        let commands = press(&mut app, "r");
        let Command::LoadIssues { request, .. } = commands[0] else {
            panic!("expected LoadIssues");
        };
        app.on_event(Event::Issues {
            request,
            page: 2,
            result: Err(format!("{} the end", "word ".repeat(30))),
        });
        assert_shows(&screen(&mut app), "the end");
    }

    #[test]
    fn a_small_terminal_gets_a_message_instead_of_a_broken_layout() {
        let mut app = loaded_app(vec![]);
        assert_shows(&screen_sized(&mut app, 40, 8), "Corgea needs a terminal");
    }

    #[test]
    fn every_screen_fits_the_smallest_terminal() {
        let mut app = app_with_open_issue(fix_with_patch());
        let list = screen_sized(&mut app, MIN_WIDTH, MIN_HEIGHT);
        assert_shows(&list, "❯ HIGH  SQL");
        app.on_key(key(KeyCode::Enter));
        assert_shows(
            &screen_sized(&mut app, MIN_WIDTH, MIN_HEIGHT),
            "Why it matters",
        );
        press(&mut app, "a");
        assert_shows(
            &screen_sized(&mut app, MIN_WIDTH, MIN_HEIGHT),
            "❯ Yes, apply and commit",
        );
        app.on_key(key(KeyCode::Esc));
        app.on_key(key(KeyCode::Esc));
        app.on_key(key(KeyCode::Esc));
        choose(&mut app, HomeItem::Settings);
        assert_shows(
            &screen_sized(&mut app, MIN_WIDTH, MIN_HEIGHT),
            "❯ Change the server URL",
        );
        app.on_key(key(KeyCode::Up));
        assert_shows(
            &screen_sized(&mut app, MIN_WIDTH, MIN_HEIGHT),
            "❯ Switch project",
        );
        press(&mut app, "?");
        assert_shows(&screen_sized(&mut app, MIN_WIDTH, MIN_HEIGHT), "quit");
    }

    #[test]
    fn escape_sequences_from_the_server_never_reach_the_terminal() {
        let mut hostile = issue("i1", "HI", json!({"status": "fix_available"}));
        hostile.classification.name = "SQL\x1b[2J Injection\x07".to_string();
        hostile.location.file.path = "app/\x1b]0;owned\x07db.py".to_string();
        let mut app = loaded_app(vec![hostile]);
        choose(&mut app, HomeItem::ReviewIssues);
        let screen = screen(&mut app);
        assert!(
            !screen.contains('\x1b') && !screen.contains('\x07'),
            "{screen:?}"
        );
        assert_shows(&screen, "SQL Injection");
    }

    #[test]
    fn times_are_told_as_how_long_ago() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(ago("2026-12-01T11:59:40Z", now), "just now");
        assert_eq!(ago("2026-12-01T11:59:00Z", now), "1 minute ago");
        assert_eq!(ago("2026-12-01T09:00:00Z", now), "3 hours ago");
        assert_eq!(ago("2026-11-29T12:00:00+00:00", now), "2 days ago");
        assert_eq!(ago("not a time", now), "not a time");
    }

    #[test]
    fn first_lines_marks_what_it_left_out() {
        assert_eq!(first_lines("one two", 12, 2), vec!["one two"]);
        assert_eq!(
            first_lines("one two three four", 9, 2),
            vec!["one two", "three …"]
        );
        // It does not end on the blank line between two paragraphs.
        assert_eq!(first_lines("one\n\ntwo", 12, 2), vec!["one …"]);
    }

    #[test]
    fn wrap_breaks_at_spaces_and_cuts_overlong_words() {
        assert_eq!(wrap("one two three", 7), vec!["one two", "three"]);
        assert_eq!(wrap("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
        assert_eq!(wrap("a\n\nb", 10), vec!["a", "", "b"]);
        assert_eq!(
            wrap("日本語のテキスト", 6),
            vec!["日本語", "のテキ", "スト"]
        );
    }

    #[test]
    fn hard_wrap_keeps_every_character_of_a_long_line() {
        assert_eq!(hard_wrap("+0123456789", 4), vec!["+012", "3456", "789"]);
        assert_eq!(hard_wrap("", 4), vec![""]);
    }
}
