//! `corgea interactive`: a full-screen window over a project's scans and
//! issues, from which a scan can be run, a fix applied and committed, and the
//! server and login changed.
//!
//! - `app` holds the state and turns keys and results into state changes.
//! - `jobs` does the work that takes time (API calls, logging in, the scan
//!   process, applying a fix) on other threads.
//! - `ui` draws the state.
//! - `fix` writes a fix to the working tree and commits it; `patch` is the
//!   diff reader it uses.

mod app;
mod fix;
mod jobs;
mod patch;
mod ui;

use crate::config::Config;
use app::{App, Context, Event};
use jobs::{Jobs, Target};
use ratatui::crossterm::event::{self, KeyEventKind};
use ratatui::DefaultTerminal;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

/// How long to wait for a key before redrawing anyway, which is what keeps
/// spinners turning and results appearing.
const REDRAW_INTERVAL: Duration = Duration::from_millis(100);

pub fn run(config: &Config, project_name: Option<String>) {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        eprintln!("corgea interactive needs a terminal. To read results from a script, use 'corgea list' and 'corgea inspect'.");
        std::process::exit(1);
    }
    let named_project = project_name.map(|name| name.trim().trim_matches('/').to_string());
    if named_project.as_deref() == Some("") {
        eprintln!("--project-name must name a project.");
        std::process::exit(1);
    }
    let server = config.get_url();
    let token = config.get_token();
    let directory = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let context = Context {
        project: String::new(),
        server: server.clone(),
        directory: directory.display().to_string(),
        checkout: jobs::checkout(),
        token_hint: (!token.is_empty()).then(|| jobs::token_hint(&token)),
        server_from_env: std::env::var_os("CORGEA_URL").is_some(),
        token_from_env: std::env::var_os("CORGEA_TOKEN").is_some(),
    };
    let (events, results) = mpsc::channel();
    let jobs = Jobs::new(
        Target {
            url: server,
            token,
            project: String::new(),
            given_project: named_project.clone(),
            named_project,
        },
        file_roots(&directory),
        events,
    );

    // From here on the window owns the terminal. A log line written into it
    // by an API call on another thread would stay on screen as garbage.
    ::log::set_max_level(::log::LevelFilter::Off);
    // A server that no longer supports this version ends the process from
    // inside a request; the terminal is given back first, with the reason.
    crate::utils::api::set_before_exit(|| {
        ratatui::restore();
        eprintln!("This Corgea server no longer supports this version of the CLI. Upgrade the CLI to continue.");
    });
    // The window signs in by itself, so that it also opens without a token
    // or with a server that does not answer: Settings is where to fix both.
    let (mut app, first_loads) = App::new(context);
    for command in first_loads {
        jobs.run(command);
    }
    // `init` also restores the terminal if the process panics.
    let mut terminal = ratatui::init();
    let outcome = event_loop(&mut terminal, &mut app, &jobs, &results);
    ratatui::restore();
    if let Err(e) = outcome {
        eprintln!("corgea interactive stopped: {e}");
        std::process::exit(1);
    }
}

/// Where a scanned file's path may start from: the directory a scan is run
/// in, then the root of the repository around it. Corgea records paths
/// relative to the first for a CLI scan and to the second for a scan of the
/// repository itself; from the repository root they are the same place.
fn file_roots(directory: &std::path::Path) -> Vec<PathBuf> {
    let mut roots = vec![directory.to_path_buf()];
    let repository_root = git2::Repository::discover(directory)
        .ok()
        .and_then(|repo| repo.workdir().map(PathBuf::from));
    if let Some(root) = repository_root {
        let same = std::fs::canonicalize(&root).ok() == std::fs::canonicalize(directory).ok();
        if !same {
            roots.push(root);
        }
    }
    roots
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    app: &mut App,
    jobs: &Jobs,
    results: &Receiver<Event>,
) -> io::Result<()> {
    loop {
        terminal.draw(|frame| ui::draw(frame, app))?;

        let mut commands = Vec::new();
        let mut waited = REDRAW_INTERVAL;
        while event::poll(waited)? {
            if let event::Event::Key(key) = event::read()? {
                // Terminals that report key releases would otherwise act on
                // every key twice.
                if key.kind == KeyEventKind::Press {
                    commands.extend(app.on_key(key));
                }
            }
            // Take whatever else is already waiting, without waiting again.
            waited = Duration::ZERO;
        }
        while let Ok(result) = results.try_recv() {
            commands.extend(app.on_event(result));
        }
        commands.extend(app.on_tick(Instant::now()));
        for command in commands {
            jobs.run(command);
        }
        if app.quit {
            return Ok(());
        }
    }
}
