//! Full would-install-set resolution (the "tree pass").
//!
//! Safety invariant: resolution must never execute package code.
//! pip: `--only-binary :all:` (appended last, so it wins over CLI
//! format-control flags) prevents sdist builds (pypa/pip#13091) — BUT pip
//! applies format-control directives found *inside* `-r` files after CLI
//! parsing, so requirements files are pre-scanned and any file the scan cannot
//! prove safe refuses the dry-run (named-only fallback) instead.
//! npm: `--ignore-scripts` guards npm/cli#2787.

use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::PackageManager;

/// Upper bound on a single tree resolution (pip dry-run / npm lockfile gen).
/// Generous on purpose: a large dependency tree legitimately takes tens of
/// seconds to resolve against a registry. The point is only to keep a hung
/// or stalled pip/npm from hanging the install the gate sits in front of —
/// on overrun the resolver errs and the caller degrades to named-only.
const TREE_RESOLVE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreePackage {
    pub name: String,
    pub version: String,
    /// Where a bun row resolved from when that is not the npm registry, with
    /// credentials redacted. `Some` means the vuln-api cannot vouch for it.
    pub source: Option<String>,
    /// pip report `"requested"`: the user named this package (CLI arg or
    /// requirements file). Always false for npm — its lockfile has no
    /// equivalent flag.
    pub requested: bool,
}

/// Whether this manager's resolver has anything to resolve for the parsed
/// install. pip's dry-run and uv's compile also read `-r` requirements
/// files, so those make an install eligible even with no named targets.
pub fn covers_input(manager: PackageManager, parsed: &super::parse::ParsedInstall) -> bool {
    !parsed.targets.is_empty()
        || (matches!(manager, PackageManager::Pip | PackageManager::Uv)
            && !parsed.requirements_files.is_empty())
        || (matches!(manager, PackageManager::Npm | PackageManager::Bun)
            && npm_project_root().is_some())
}

/// Nearest ancestor file named `name`, starting at the CWD.
pub(super) fn find_up(name: &str) -> Option<std::path::PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    cwd.ancestors()
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

/// The project directory npm itself would operate on: the nearest ancestor
/// holding `package.json`. A bare `npm install` from a subdirectory
/// installs THAT project's tree, so the gate must look there too.
pub(super) fn npm_project_root() -> Option<std::path::PathBuf> {
    Some(find_up("package.json")?.parent()?.to_path_buf())
}

/// The lockfile npm would read from `dir`, preferring `npm-shrinkwrap.json`
/// over `package-lock.json` (npm gives the shrinkwrap precedence). `None`
/// when `dir` holds neither. Shared by `npm ci` (reads the project lockfile)
/// and the tree pass (reads the one npm just generated).
pub(super) fn npm_lockfile_in(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    ["npm-shrinkwrap.json", "package-lock.json"]
        .iter()
        .map(|n| dir.join(n))
        .find(|p| p.is_file())
}

/// The npm flag that redirects the project root (`--prefix`, `-C`, `-g`,
/// `--global`), if present. The gate can't safely resolve or verify the
/// redirected project from a throwaway copy of the CWD, so the callers fail
/// closed (bare install / `npm ci`) or degrade to named-only.
///
/// `--location` is *not* an unconditional redirect: per npm v10/v11 only
/// `--location=global` (equivalent to `-g`) changes the install root.
/// `--location=project` / `--location=user` merely select which config layer
/// is read/written and leave what installs untouched, so only the `global`
/// value counts — in both `--location=global` and `--location global` forms.
///
/// npm's option parser (nopt) strips every leading dash, splits off
/// `=value`, expands clusters of one-letter shorthands (`-gD`, `--C`) and
/// unique abbreviations (`--prefi`). Every 3+ letter prefix counts, and
/// every one-dash flag counts as a cluster, so a spelling npm would not
/// expand (`--glob`, `-Cx`) fails closed.
pub(super) fn npm_root_redirect_flag(args: &[String]) -> Option<String> {
    // (option, its shorthand, redirects only with the value `global`)
    const REDIRECTS: [(&str, char, bool); 3] = [
        ("global", 'g', false),
        ("prefix", 'C', false),
        ("location", 'L', true),
    ];
    // npm 10's one-letter shorthands (`@npmcli/config` definitions). No npm
    // option name uses only these and holds `g`, `C` or `L`, so
    // `--registry` is never a cluster.
    const SHORTHANDS: &str = "?BCDEHLOPSacdfghlmnpqsvwy";
    for (i, a) in args.iter().enumerate() {
        let Some(dashed) = a.strip_prefix('-') else {
            continue;
        };
        let stripped = dashed.trim_start_matches('-');
        let (name, inline) = match stripped.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (stripped, None),
        };
        let value = inline.or_else(|| args.get(i + 1).map(String::as_str));
        let cluster = !dashed.starts_with('-') || name.chars().all(|c| SHORTHANDS.contains(c));
        for (option, short, only_global) in REDIRECTS {
            let named =
                (name.len() >= 3 && option.starts_with(name)) || (cluster && name.contains(short));
            if named && !only_global {
                return Some(a.clone());
            }
            if named && value == Some("global") {
                return Some(match inline {
                    Some(_) => a.clone(),
                    None => format!("{a} global"),
                });
            }
        }
    }
    None
}

pub(super) fn root_redirect_flag(manager: PackageManager, args: &[String]) -> Option<String> {
    match manager {
        PackageManager::Npm => npm_root_redirect_flag(args),
        PackageManager::Bun => args
            .iter()
            .find(|a| moves_bun_install_target(a) || is_bun_global_flag(a))
            .cloned(),
        _ => None,
    }
}

// `--cwd` moves bun to another project; bun reads `--location global` as
// `--global`, and the split form's value is not resolved here.
fn moves_bun_install_target(arg: &str) -> bool {
    arg == "--cwd" || arg.starts_with("--cwd=") || arg == "--location"
}

fn is_bun_config_flag(arg: &str) -> bool {
    ["-c", "--config"].iter().any(|f| {
        arg.strip_prefix(f)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
    })
}

fn is_bun_global_flag(arg: &str) -> bool {
    arg == "-g" || arg == "--global" || arg == "--location=global"
}

/// npm forces the shallow layout on every global install (arborist:
/// `installStrategy: global ? 'shallow' : …`). A bare `npm install -g`
/// installs the CWD package, and a path, git or URL target installs code the
/// empty temp project can't stand in for. npm also accepts aliases,
/// abbreviations and combined short flags, so every other flag must be on an
/// allowlist of flags that leave location, prefix, project and layout alone.
fn npm_global_install_args(args: &[String]) -> Option<Vec<String>> {
    // npm 7/8 know only `--global-style`; npm 9+ also take (and prefer)
    // `--install-strategy`.
    const SHALLOW: [&str; 2] = ["--install-strategy=shallow", "--global-style"];
    let mut rest = Vec::with_capacity(args.len() + SHALLOW.len());
    let mut targets = Vec::new();
    let mut global = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = args.get(i + 1).map(String::as_str);
        // npm reads a `true`/`false` right after a boolean flag as its value.
        let bool_len = 1 + usize::from(matches!(next, Some("true" | "false")));
        let kept = match a {
            "-g" | "--global" if next == Some("false") => return None,
            "-g" | "--global" => {
                global = true;
                i += bool_len;
                continue;
            }
            "--global=true" | "--location=global" => {
                global = true;
                i += 1;
                continue;
            }
            "--location" if next == Some("global") => {
                global = true;
                i += 2;
                continue;
            }
            "--ignore-scripts" | "--no-audit" | "--no-fund" | "--force" | "-f" | "--save-exact"
            | "-E" => bool_len,
            // Shorthands for `--loglevel <level>`: a following `true`/`false`
            // stays a target.
            "--silent" | "-s" | "--quiet" | "-q" => 1,
            "--registry" if next.is_some_and(|v| !v.starts_with('-')) => 2,
            _ if a.split_once('=').is_some_and(|(k, _)| {
                let scope_registry = k.starts_with("--@") && k.ends_with(":registry");
                let keys = "--registry --loglevel --tag --before";
                scope_registry || keys.split(' ').any(|key| key == k)
            }) =>
            {
                1
            }
            _ if a.starts_with('-') => return None,
            _ => {
                targets.push(a.to_string());
                1
            }
        };
        rest.extend_from_slice(&args[i..i + kept]);
        i += kept;
    }
    let names_only_registry_packages =
        super::parse::parse_install_args(PackageManager::Npm, &targets).is_ok_and(|parsed| {
            !parsed.targets.is_empty()
                && parsed
                    .targets
                    .iter()
                    .all(|t| matches!(t.kind, super::TargetKind::Npm(_)))
        });
    if !global || !names_only_registry_packages {
        return None;
    }
    rest.extend(SHALLOW.map(String::from));
    Some(rest)
}

/// `Err(reason)`: no safe dry-run for this manager, or the dry-run failed —
/// the caller falls back to named-only and its warning carries `reason`.
pub fn resolve_tree(
    manager: PackageManager,
    subcommand: &str,
    install_args: &[String],
    parsed: &super::parse::ParsedInstall,
) -> Result<Vec<TreePackage>, String> {
    match manager {
        PackageManager::Pip => resolve_pip_tree(manager.binary_name(), install_args, parsed),
        PackageManager::Npm => resolve_npm_tree(manager.binary_name(), install_args),
        PackageManager::Bun => resolve_bun_tree(subcommand, install_args, parsed),
        PackageManager::Uv => resolve_uv_tree(parsed),
        PackageManager::Yarn | PackageManager::Pnpm => {
            Err(format!("{} has no safe dry-run", manager.binary_name()))
        }
    }
}

/// Last stderr line of a failed subprocess, for one-line error messages.
fn stderr_tail(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr)
        .trim()
        .lines()
        .last()
        .unwrap_or("unknown error")
        .to_string()
}

/// Grace past the overall deadline allowed for the reader threads to drain
/// after the direct child has exited. In the common case they EOF the instant
/// the child closes its pipe ends, so this is never spent; it only bounds the
/// pathological case where a grandchild inherited the pipe write-end and is
/// still holding it open (so `read_to_end` never sees EOF).
const READER_DRAIN_GRACE: Duration = Duration::from_secs(3);

/// Run `cmd` to completion, capturing stdout/stderr, but kill it if it
/// outruns `timeout`. The resolvers shell out to pip/npm, which can stall on
/// a slow or unreachable registry; the gate runs before the real install, so
/// an unbounded wait would hang the user's command. On overrun the child is
/// killed and an `Err` is returned, which the callers route to the named-only
/// fallback.
///
/// stdout/stderr are drained on threads rather than read after exit because
/// pip's `--report -` JSON can exceed the OS pipe buffer; an unread full pipe
/// would block the child before it exits, so a bare wait-with-timeout on the
/// handle would deadlock instead of timing out.
///
/// The reader joins are themselves bounded: a grandchild that inherited the
/// pipe write-end keeps `read_to_end` from ever seeing EOF even after the
/// direct child is reaped, so an unbounded `join()` here would hang past the
/// deadline this function exists to enforce. If the readers don't drain within
/// `READER_DRAIN_GRACE` of the deadline they are abandoned (the leaked thread
/// and FD die with this short-lived CLI moments later) and an `Err` is
/// returned, which the callers route to the named-only fallback.
fn run_bounded(mut cmd: Command, timeout: Duration) -> Result<std::process::Output, String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn: {e}"))?;

    let mut out_pipe = child.stdout.take().ok_or("no stdout pipe")?;
    let mut err_pipe = child.stderr.take().ok_or("no stderr pipe")?;
    let out_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().map_err(|e| format!("wait: {e}"))? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "resolution exceeded {}s timeout",
                    timeout.as_secs()
                ));
            }
            None => thread::sleep(Duration::from_millis(50)),
        }
    };

    // The child is reaped, but a grandchild may still hold the pipe write-end,
    // so the readers can outlive it. Bound the wait: poll `is_finished()`
    // (never `join()` before it is finished, which would block unbounded)
    // against a short grace past the deadline.
    let drain_deadline = deadline + READER_DRAIN_GRACE;
    while !(out_reader.is_finished() && err_reader.is_finished()) {
        if Instant::now() >= drain_deadline {
            return Err(
                "output readers did not drain (resolver may have left a background process)"
                    .to_string(),
            );
        }
        thread::sleep(Duration::from_millis(50));
    }

    // Both readers are finished, so these joins return immediately.
    let stdout = out_reader.join().map_err(|_| "stdout reader panicked")?;
    let stderr = err_reader.join().map_err(|_| "stderr reader panicked")?;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Drop any user-supplied `--report <file>` / `--report=<file>` from the pip
/// dry-run args. pip's `--report` is last-wins, so a user value would redirect
/// the JSON the gate parses off stdout into a file, leaving stdout empty and
/// silently degrading the tree pass to named-only. The user's real install
/// (exec'd separately with the original args) still honors their `--report`.
fn strip_pip_report_flag(install_args: &[String]) -> Vec<&String> {
    let mut out = Vec::with_capacity(install_args.len());
    let mut skip_value = false;
    for arg in install_args {
        if skip_value {
            // The value token following a bare `--report`.
            skip_value = false;
            continue;
        }
        if arg == "--report" {
            skip_value = true;
            continue;
        }
        if arg.starts_with("--report=") {
            continue;
        }
        out.push(arg);
    }
    out
}

fn resolve_pip_tree(
    binary: &str,
    install_args: &[String],
    parsed: &super::parse::ParsedInstall,
) -> Result<Vec<TreePackage>, String> {
    // pip applies format-control directives found INSIDE a requirements
    // file AFTER command-line parsing (acknowledged pip behavior — the file
    // parser mutates the shared FormatControl object), so a `--no-binary
    // :all:` line in a `-r` file would override the trailing CLI guard
    // below and build sdists during the dry-run.
    if let Some((file, reason)) = super::parse::unproven_requirements_file(parsed, false) {
        return Err(format!(
            "{}: {} (pip could build sdists; not dry-running)",
            file.display(),
            reason
        ));
    }
    // Same binary resolution as the exec path (pip → pip3 fallback) — the
    // tree pass must not silently degrade on pip3-only systems.
    let resolved = super::exec::resolve_binary(binary)?;
    // The non-execution guard `--only-binary :all:` is appended AFTER the
    // user's args: pip's format-control flags are last-wins per package, so a
    // user `--no-binary :all:` / `--only-binary :none:` placed in install_args
    // must not re-enable sdist builds (which would run package code during the
    // report step, violating this file's safety invariant).
    // Strip the user's `--report` (if any) so it can't redirect the dry-run
    // JSON off stdout — the gate needs it there to parse the would-install set.
    let mut cmd = Command::new(&resolved);
    cmd.arg("install")
        .args(["--dry-run", "--quiet", "--report", "-"])
        .args(strip_pip_report_flag(install_args))
        .args(["--only-binary", ":all:"]);
    let output =
        run_bounded(cmd, TREE_RESOLVE_TIMEOUT).map_err(|e| format!("run pip dry-run: {e}"))?;
    if !output.status.success() {
        if let Some((major, minor)) = pip_version(&resolved).filter(|v| *v < PIP_WITH_DRY_RUN) {
            return resolve_pip_tree_by_download(&resolved, install_args, parsed)
                .map_err(|reason| format!("pip {major}.{minor} has no --dry-run; {reason}"));
        }
        return Err(format!("pip dry-run failed: {}", stderr_tail(&output)));
    }
    parse_pip_report(&String::from_utf8_lossy(&output.stdout))
}

const PIP_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const WHEEL_METADATA_MAX_BYTES: u64 = 4 * 1024 * 1024;

const PIP_WITH_DRY_RUN: (u32, u32) = (22, 2);

fn pip_version(pip: &std::path::Path) -> Option<(u32, u32)> {
    let mut cmd = Command::new(pip);
    cmd.arg("--version");
    let output = run_bounded(cmd, PIP_PROBE_TIMEOUT)
        .ok()
        .filter(|o| o.status.success())?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let version = stdout.strip_prefix("pip ")?.split_whitespace().next()?;
    let mut parts = version.split('.').map(str::parse);
    Some((parts.next()?.ok()?, parts.next()?.ok()?))
}

#[rustfmt::skip]
const DOWNLOAD_ARGS: [(&str, bool, bool); 18] = [
    ("-r", true, true), ("--requirement", true, true), ("-c", true, true),
    ("--constraint", true, true), ("-i", true, true), ("--index-url", true, true),
    ("--extra-index-url", true, true), ("-f", true, true), ("--find-links", true, true),
    ("--trusted-host", true, true), ("--no-index", false, true), ("--pre", false, true),
    ("--no-cache-dir", false, true),
    ("--user", false, false), ("-U", false, false), ("--upgrade", false, false),
    ("-t", true, false), ("--target", true, false),
];

/// The arguments to forward to `pip download`, and the spellings of the
/// options it drops.
fn download_args(install_args: &[String]) -> Result<(Vec<&String>, Vec<&str>), String> {
    let (mut out, mut dropped) = (Vec::new(), Vec::new());
    let mut args = install_args.iter();
    while let Some(arg) = args.next() {
        let name = match arg.split_once('=') {
            Some((name, _)) if arg.starts_with("--") => name,
            _ => arg,
        };
        match DOWNLOAD_ARGS
            .iter()
            .find(|(spelling, ..)| *spelling == name)
        {
            Some(&(_, takes_value, forward)) => {
                let value = if takes_value && name == arg {
                    args.next()
                } else {
                    None
                };
                if forward {
                    out.push(arg);
                    out.extend(value);
                } else {
                    dropped.push(name);
                }
            }
            None if super::parse::is_plain_requirement(arg) => out.push(arg),
            None => {
                return Err(format!(
                    "`{arg}` is not a plain package name or an option it knows"
                ))
            }
        }
    }
    Ok((out, dropped))
}

/// `pip download` resolves as if nothing were installed. `pip install`
/// outside `--target` keeps an installed package that satisfies a requirement
/// and upgrades one that does not, so when the download picks a version other
/// than an installed one, a second download pins the installed versions. Its
/// tree stands only when every package that is not installed resolves the
/// same both ways; otherwise the install could bring in either.
fn resolve_pip_tree_by_download(
    pip: &std::path::Path,
    install_args: &[String],
    parsed: &super::parse::ParsedInstall,
) -> Result<Vec<TreePackage>, String> {
    let (args, dropped) = download_args(install_args)?;
    if let Some((file, reason)) = super::parse::unproven_requirements_file(parsed, true) {
        return Err(format!("{}: {reason}", file.display()));
    }
    // pip config's `[install]` and `[download]` sections each reach only one
    // run, and a constraint or requirement file named there or in `PIP_*` is
    // one the scan above did not read. `pip config list` takes its own
    // `isolated`, `user`, `site`, `global` and `quiet` options from the
    // environment or a config file, and any of them would hide keys that
    // `pip download` reads; the environment outranks every file.
    let mut config = Command::new(pip);
    config.args(["config", "list"]).envs(
        [
            "PIP_ISOLATED",
            "PIP_USER",
            "PIP_SITE",
            "PIP_GLOBAL",
            "PIP_QUIET",
        ]
        .map(|k| (k, "0")),
    );
    let config = run_bounded(config, PIP_PROBE_TIMEOUT)
        .ok()
        .filter(|o| o.status.success())
        .ok_or("pip config list failed")?;
    let listing = String::from_utf8_lossy(&config.stdout);
    let config_sets = |declined: fn(&str) -> bool| {
        let keys: Vec<_> = listing
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            .filter(|k| declined(k))
            .collect();
        if keys.is_empty() {
            return Ok(());
        }
        Err(format!(
            "pip config sets {}, which the fallback cannot check",
            keys.join(", ")
        ))
    };
    config_sets(|k| {
        k.starts_with("install.")
            || k.starts_with("download.")
            || k.ends_with(".constraint")
            || k.ends_with(".requirement")
    })?;
    let norm = |n: &str| crate::vuln_api::Ecosystem::Pypi.normalize_name(n);
    let requested = requested_names(parsed);
    let download = |constraint: Option<&std::path::Path>| {
        let work = tempfile::tempdir().map_err(|e| format!("create temp dir: {e}"))?;
        let mut cmd = Command::new(pip);
        // `--disable-pip-version-check` keeps pip's upgrade notice off the last
        // stderr line, which becomes the failure reason.
        cmd.args(["download", "--disable-pip-version-check", "--quiet", "-d"])
            .arg(work.path())
            .args(&args);
        if let Some(constraint) = constraint {
            cmd.arg("-c").arg(constraint);
        }
        cmd.args(["--only-binary", ":all:"]);
        let output =
            run_bounded(cmd, TREE_RESOLVE_TIMEOUT).map_err(|e| format!("run pip download: {e}"))?;
        if !output.status.success() {
            return Err(format!("pip download failed: {}", stderr_tail(&output)));
        }
        let mut pkgs = Vec::new();
        for entry in
            std::fs::read_dir(work.path()).map_err(|e| format!("read download dir: {e}"))?
        {
            let path = entry.map_err(|e| format!("read download dir: {e}"))?.path();
            let file = path.file_name().unwrap_or_default().to_string_lossy();
            if !file.ends_with(".whl") {
                return Err(format!("pip download produced a non-wheel file: {file}"));
            }
            let (name, version) =
                wheel_name_version(&path).map_err(|e| format!("read {file}: {e}"))?;
            pkgs.push(TreePackage {
                requested: requested.contains(&norm(&name)),
                name,
                version,
                source: None,
            });
        }
        if pkgs.is_empty() {
            return Err("pip download produced no wheels".to_string());
        }
        Ok(pkgs)
    };
    let unpinned = download(None)?;
    if dropped.iter().any(|o| matches!(*o, "-t" | "--target")) {
        return Ok(unpinned);
    }
    // These change what `pip install` keeps or how it resolves, or make
    // `pip list` show fewer packages than are installed.
    config_sets(|k| {
        matches!(
            k.split_once('.'),
            Some((
                "global" | "list" | ":env:",
                "path"
                    | "exclude"
                    | "target"
                    | "upgrade"
                    | "upgrade-strategy"
                    | "force-reinstall"
                    | "ignore-installed"
                    | "use-deprecated"
            ))
        )
    })?;
    // `pip install` counts every distribution on `sys.path` as installed.
    // `pip list` takes options that narrow or reformat its output from the
    // environment or a config file, and the environment outranks every file.
    let mut list = Command::new(pip);
    list.args(["list", "--format=freeze", "--include-editable"])
        .arg("--disable-pip-version-check")
        .envs(
            [
                "PIP_LOCAL",
                "PIP_USER",
                "PIP_EDITABLE",
                "PIP_OUTDATED",
                "PIP_UPTODATE",
                "PIP_NOT_REQUIRED",
                "PIP_QUIET",
                "PIP_VERBOSE",
            ]
            .map(|k| (k, "0")),
        );
    let list = run_bounded(list, PIP_PROBE_TIMEOUT)
        .ok()
        .filter(|o| o.status.success())
        .ok_or("pip list failed")?;
    let mut installed = std::collections::BTreeMap::new();
    for line in String::from_utf8_lossy(&list.stdout).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Each line becomes a line of the constraint file pip reads below.
        let pin = line
            .split_once("==")
            .filter(|_| super::parse::is_plain_requirement(line) && !line.contains(';'))
            .ok_or_else(|| format!("pip list printed `{line}`"))?;
        installed.insert(norm(pin.0), pin.1.trim().to_string());
    }
    // `-U` upgrades every requested package. `requested_names` is exact for
    // the command line only: pip also takes names from nested `-r` files.
    let upgrade = dropped.iter().any(|o| matches!(*o, "-U" | "--upgrade"));
    let from_files = upgrade && !parsed.requirements_files.is_empty();
    if upgrade && !from_files {
        installed.retain(|name, _| !requested.contains(name));
    }
    let kept = |p: &TreePackage| {
        installed
            .get(&norm(&p.name))
            .is_none_or(|v| *v == p.version)
    };
    if unpinned.iter().all(kept) {
        return Ok(unpinned);
    }
    if from_files {
        return Err(
            "`-U` with a requirements file and an installed package at another version".into(),
        );
    }
    let pins = tempfile::NamedTempFile::new().map_err(|e| format!("create temp file: {e}"))?;
    let lines: String = installed
        .iter()
        .map(|(n, v)| format!("{n}=={v}\n"))
        .collect();
    std::fs::write(pins.path(), lines).map_err(|e| format!("write constraints: {e}"))?;
    let pinned = download(Some(pins.path()))
        .map_err(|e| format!("with the installed versions pinned, {e}"))?;
    let not_installed = |tree: &[TreePackage]| -> std::collections::BTreeMap<String, String> {
        tree.iter()
            .map(|p| (norm(&p.name), p.version.clone()))
            .filter(|(name, _)| !installed.contains_key(name))
            .collect()
    };
    let (before, after) = (not_installed(&unpinned), not_installed(&pinned));
    if let Some(name) = before
        .keys()
        .chain(after.keys())
        .find(|n| before.get(*n) != after.get(*n))
    {
        return Err(format!(
            "{name} resolves differently with the installed versions pinned"
        ));
    }
    Ok(pinned)
}

fn wheel_name_version(
    wheel: &std::path::Path,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(wheel)?)?;
    let names = archive.file_names().collect::<Result<Vec<_>, _>>()?;
    let entries: Vec<String> = names
        .iter()
        .filter(|n| {
            n.split_once('/')
                .is_some_and(|(dir, rest)| dir.ends_with(".dist-info") && rest == "METADATA")
        })
        .map(|n| n.to_string())
        .collect();
    let [entry] = entries.as_slice() else {
        return Err(format!("{} top-level .dist-info/METADATA entries", entries.len()).into());
    };
    let mut text = String::new();
    archive
        .by_name(entry)?
        .take(WHEEL_METADATA_MAX_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > WHEEL_METADATA_MAX_BYTES {
        return Err(format!("{entry} is over {WHEEL_METADATA_MAX_BYTES} bytes").into());
    }
    let header = |key: &str| {
        text.lines()
            .take_while(|line| !line.trim().is_empty())
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("METADATA has no {key}: header"))
    };
    Ok((header("Name")?, header("Version")?))
}

/// Resolve uv's would-install set with `uv pip compile` — uv's own
/// resolver, run without executing package code (`--only-binary :all:`
/// blocks sdist builds, mirroring the pip dry-run guard). Compile takes
/// requirements files rather than bare specs, so named registry specs and
/// absolutized `-r` includes are written to a temp `.in` file.
/// Unverifiable targets (URL / git / editable / path) are excluded — they
/// are already surfaced as skipped warnings. Index selection comes from
/// uv's env/config; index flags on the wrapped command don't carry over.
fn resolve_uv_tree(parsed: &super::parse::ParsedInstall) -> Result<Vec<TreePackage>, String> {
    let uv = super::exec::resolve_binary("uv")?;
    let mut input = String::new();
    for t in &parsed.targets {
        if !matches!(t.kind, super::TargetKind::Unverifiable { .. }) {
            input.push_str(&t.display);
            input.push('\n');
        }
    }
    for f in &parsed.requirements_files {
        let abs = std::fs::canonicalize(f).map_err(|e| format!("read {}: {e}", f.display()))?;
        input.push_str(&format!("-r {}\n", abs.display()));
    }
    if input.is_empty() {
        return Err("nothing uv pip compile can resolve (all targets are URL/path refs)".into());
    }

    let work = tempfile::tempdir().map_err(|e| format!("create temp dir: {e}"))?;
    let in_file = work.path().join("corgea-gate.in");
    std::fs::write(&in_file, &input).map_err(|e| format!("write compile input: {e}"))?;
    let output = Command::new(&uv)
        .args([
            "pip",
            "compile",
            "--only-binary",
            ":all:",
            "--no-header",
            "--no-annotate",
            "--quiet",
        ])
        .arg(&in_file)
        .output()
        .map_err(|e| format!("run uv pip compile: {e}"))?;
    if !output.status.success() {
        return Err(format!("uv pip compile failed: {}", stderr_tail(&output)));
    }
    parse_compiled_requirements(
        &String::from_utf8_lossy(&output.stdout),
        &requested_names(parsed),
    )
}

/// PEP 503-normalized names the user asked for — named CLI targets plus
/// entries of `-r` files — so tree findings label "(from requirements)" like
/// pip's `requested` report flag. Best-effort line parse; anything unparsed
/// just labels "(transitive)".
fn requested_names(parsed: &super::parse::ParsedInstall) -> std::collections::HashSet<String> {
    let norm = |n: &str| crate::vuln_api::Ecosystem::Pypi.normalize_name(n);
    let mut out: std::collections::HashSet<String> = parsed
        .targets
        .iter()
        .filter(|t| !matches!(t.kind, super::TargetKind::Unverifiable { .. }))
        .map(|t| norm(&t.name))
        .collect();
    for f in &parsed.requirements_files {
        let Ok(content) = std::fs::read_to_string(f) else {
            continue;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(['#', '-']) || line.contains("://") {
                continue;
            }
            let name = super::parse::pypi_name_part(line);
            if !name.is_empty() {
                out.insert(norm(name));
            }
        }
    }
    out
}

/// Parse `uv pip compile` stdout (requirements.txt-format `name==version`
/// pins) into the would-install set. Any line that isn't a pin is an error —
/// silently skipping could hide part of the tree.
fn parse_compiled_requirements(
    out: &str,
    requested: &std::collections::HashSet<String>,
) -> Result<Vec<TreePackage>, String> {
    let mut pkgs = Vec::new();
    for line in out.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', '-']) {
            continue;
        }
        // Strip env markers and trailing comments: `pkg==1.0 ; marker  # via`.
        let line = line.split(';').next().unwrap_or(line).trim();
        let line = line.split(" #").next().unwrap_or(line).trim();
        let Some((name, version)) = line.split_once("==") else {
            return Err(format!(
                "unexpected line in uv pip compile output: '{line}'"
            ));
        };
        // Strip extras: `celery[redis]==5.3.4`.
        let name = super::parse::pypi_name_part(name).to_string();
        pkgs.push(TreePackage {
            requested: requested.contains(&crate::vuln_api::Ecosystem::Pypi.normalize_name(&name)),
            name,
            version: version.trim().to_string(),
            source: None,
        });
    }
    if pkgs.is_empty() {
        return Err("uv pip compile produced no packages".to_string());
    }
    Ok(pkgs)
}

fn parse_pip_report(json: &str) -> Result<Vec<TreePackage>, String> {
    let report: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("parse pip report: {e}"))?;
    let install = report
        .get("install")
        .and_then(|v| v.as_array())
        .ok_or("pip report has no install[] array")?;
    install
        .iter()
        .map(|item| {
            let metadata = item.get("metadata").ok_or("report item missing metadata")?;
            let field = |k: &str| {
                metadata
                    .get(k)
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .ok_or_else(|| format!("report item missing metadata.{k}"))
            };
            Ok(TreePackage {
                name: field("name")?,
                version: field("version")?,
                source: None,
                requested: item
                    .get("requested")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            })
        })
        .collect()
}

/// Direct dependency names declared by the project's `package.json` (the
/// manifest `resolve_npm_tree` copies — nearest ancestor, like npm).
/// Empty when the manifest is absent or unparsable — origin labeling then
/// degrades to `(transitive)`.
pub fn project_direct_deps(install_args: &[String]) -> std::collections::HashSet<String> {
    if npm_global_install_args(install_args).is_some() {
        return Default::default();
    }
    npm_project_root()
        .and_then(|root| std::fs::read_to_string(root.join("package.json")).ok())
        .map(|s| direct_deps_from_manifest(&s))
        .unwrap_or_default()
}

fn direct_deps_from_manifest(json: &str) -> std::collections::HashSet<String> {
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(json) else {
        return Default::default();
    };
    let groups = [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ];
    groups
        .iter()
        .filter_map(|g| manifest.get(g)?.as_object())
        .flat_map(|deps| deps.keys().cloned())
        .collect()
}

/// Resolve npm's full would-install set by generating a lockfile in a
/// throwaway dir so the user's own lockfile is never touched. npm's
/// `--dry-run --json` only emits counts (npm/cli#6558), so we read the
/// generated `package-lock.json` instead.
///
/// `--ignore-scripts` because npm has run lifecycle scripts under
/// `--package-lock-only` before (npm/cli#2787).
fn resolve_npm_tree(binary: &str, install_args: &[String]) -> Result<Vec<TreePackage>, String> {
    // A global install ignores the CWD project, its `.npmrc` included.
    let global_args = npm_global_install_args(install_args);
    let args = global_args.as_deref().unwrap_or(install_args);
    // Flags that redirect npm's project root would defeat the throwaway-dir
    // isolation below (`--prefix` overrides `current_dir`, so the dry run
    // would write the USER'S package-lock.json) — degrade to named-only.
    if let Some(flag) = npm_root_redirect_flag(args) {
        return Err(format!(
            "'{flag}' redirects npm's project root; lockfile resolution skipped"
        ));
    }

    let resolved = super::exec::resolve_binary(binary)?;
    let work = tempfile::tempdir().map_err(|e| format!("create temp dir: {e}"))?;
    // Copy the manifests from the project npm would operate on (nearest
    // ancestor package.json), not just the CWD. The `.npmrc` copy is
    // config-only (registry/auth/save prefs) so resolution matches a real
    // install; CLI flags below still win over it (`--ignore-scripts` can't
    // be undone by an `ignore-scripts=false` line). A `package-lock=false`
    // `.npmrc` makes the resolution emit no lockfile → named-only fallback
    // by design, not a hole: nothing executes either way.
    if global_args.is_none() {
        copy_project_files(
            work.path(),
            &[
                "package.json",
                "package-lock.json",
                "npm-shrinkwrap.json",
                ".npmrc",
            ],
        )?;
    }
    // Without a manifest here npm adopts the nearest ancestor holding
    // `package.json` or `node_modules` as the project and writes there.
    let manifest = work.path().join("package.json");
    if !manifest.exists() {
        std::fs::write(&manifest, "{}").map_err(|e| format!("write package.json: {e}"))?;
    }
    let mut cmd = Command::new(&resolved);
    cmd.arg("install")
        .args(args)
        .args([
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
        ])
        .current_dir(work.path());
    let output = run_bounded(cmd, TREE_RESOLVE_TIMEOUT)
        .map_err(|e| format!("run npm lockfile resolution: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "npm lockfile resolution failed: {}",
            stderr_tail(&output)
        ));
    }
    // Read whichever lockfile npm actually produced/used (shrinkwrap wins).
    let lock_path = npm_lockfile_in(work.path()).ok_or("npm produced no lockfile to verify")?;
    let lock = std::fs::read_to_string(&lock_path)
        .map_err(|e| format!("read generated {}: {e}", lock_path.display()))?;
    parse_npm_lockfile(&lock)
}

fn copy_project_files(dest: &std::path::Path, files: &[&str]) -> Result<(), String> {
    let root = npm_project_root();
    for file in files {
        let src = match &root {
            Some(root) => root.join(file),
            None => std::path::PathBuf::from(file),
        };
        if src.exists() {
            std::fs::copy(&src, dest.join(file)).map_err(|e| format!("copy {file}: {e}"))?;
        }
    }
    Ok(())
}

fn resolve_bun_tree(
    sub: &str,
    install_args: &[String],
    parsed: &super::parse::ParsedInstall,
) -> Result<Vec<TreePackage>, String> {
    // These would point bun back at a real project or the global root and write its lockfile.
    if let Some(flag) = install_args.iter().find(|a| moves_bun_install_target(a)) {
        return Err(format!(
            "'{flag}' moves bun's install target; lockfile resolution skipped"
        ));
    }
    if let Some(flag) = install_args.iter().find(|a| is_bun_config_flag(a)) {
        return Err(format!(
            "'{flag}' would load a bunfig whose security scanner runs; lockfile resolution skipped"
        ));
    }
    let global = install_args.iter().any(|a| is_bun_global_flag(a));
    if global && parsed.targets.is_empty() {
        return Err("a bare global bun install names no packages to resolve".to_string());
    }
    let bun = super::exec::resolve_binary("bun")?;
    let work = tempfile::tempdir().map_err(|e| format!("create temp dir: {e}"))?;
    if global {
        std::fs::write(work.path().join("package.json"), "{}")
            .map_err(|e| format!("write package.json: {e}"))?;
    } else if npm_project_root().is_some_and(|root| super::detect::in_npm_workspace(&root)) {
        return Err("bun workspaces are not resolved".to_string());
    } else {
        copy_project_files(
            work.path(),
            &[
                "package.json",
                "bun.lock",
                "bun.lockb",
                "bunfig.toml",
                ".npmrc",
            ],
        )?;
        let bunfig = work.path().join("bunfig.toml");
        if let Ok(text) = std::fs::read_to_string(&bunfig) {
            std::fs::write(&bunfig, bunfig_without_scanner(&text)?)
                .map_err(|e| format!("write bunfig.toml: {e}"))?;
        }
    }
    // `bun ci` is `bun install --frozen-lockfile`; resolve it as an install.
    let verb = if sub == "ci" { "install" } else { sub };
    // `--no-save` / `--dry-run` would stop bun writing the lockfile this pass reads.
    let mut cmd = Command::new(&bun);
    cmd.arg(verb)
        .args(
            install_args.iter().filter(|a| {
                !is_bun_global_flag(a) && !matches!(a.as_str(), "--no-save" | "--dry-run")
            }),
        )
        .args([
            "--lockfile-only",
            "--ignore-scripts",
            "--save-text-lockfile",
        ])
        .current_dir(work.path());
    let output = run_bounded(cmd, TREE_RESOLVE_TIMEOUT)
        .map_err(|e| format!("run bun lockfile resolution: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "bun lockfile resolution failed: {}",
            stderr_tail(&output)
        ));
    }
    let lock = std::fs::read_to_string(work.path().join("bun.lock"))
        .map_err(|e| format!("read generated bun.lock: {e}"))?;
    parse_bun_lockfile(&lock)
}

/// Each `packages` value is an array led by `"<name>@<resolution>"`; the key
/// is an install path (`debug/ms`) or an alias, so the name comes from the entry.
pub(super) fn parse_bun_lockfile(text: &str) -> Result<Vec<TreePackage>, String> {
    let lock: serde_json::Value = serde_json::from_str(&strip_trailing_commas(text))
        .map_err(|e| format!("parse bun.lock: {e}"))?;
    let packages = lock
        .get("packages")
        .and_then(|v| v.as_object())
        .ok_or("bun.lock has no packages map")?;
    let mut out = Vec::new();
    for (key, entry) in packages {
        let ident = entry.get(0).and_then(|v| v.as_str()).unwrap_or_default();
        // A scoped name starts with `@`, so the separator is the first `@`
        // after index 0. The last `@` would split inside `git+ssh://git@…`.
        let Some((at, _)) = ident.char_indices().skip(1).find(|&(_, c)| c == '@') else {
            return Err(format!("unrecognized bun.lock entry '{key}'"));
        };
        let (name, resolution) = (&ident[..at], &ident[at + 1..]);
        let registry = entry.get(1).and_then(|v| v.as_str()).unwrap_or_default();
        let (version, source) = match registry_version(name, resolution) {
            Some(v)
                if registry.is_empty()
                    || registry.trim_end_matches('/') == "https://registry.npmjs.org" =>
            {
                (v.to_string(), None)
            }
            Some(v) => (v.to_string(), Some(redact_credentials(registry))),
            None if resolution.starts_with("workspace:") => continue,
            None if is_npm_alias(resolution) => {
                (resolution.to_string(), Some(resolution.to_string()))
            }
            None => {
                let redacted = redact_credentials(resolution);
                (redacted.clone(), Some(redacted))
            }
        };
        out.push(TreePackage {
            name: name.to_string(),
            version,
            source,
            requested: false,
        });
    }
    Ok(out)
}

/// bun loads `[install.security] scanner` even under `--lockfile-only
/// --ignore-scripts`, so the copy the resolver runs in drops it.
fn bunfig_without_scanner(text: &str) -> Result<String, String> {
    let mut doc: toml::Table = text
        .parse()
        .map_err(|e| format!("parse bunfig.toml: {e}"))?;
    if let Some(install) = doc.get_mut("install").and_then(|v| v.as_table_mut()) {
        install.remove("security");
    }
    Ok(doc.to_string())
}

/// Masks credentials so lockfile URLs never leak them to output: `user:token@`
/// becomes `***@`, any query becomes `?***`, and a fragment survives only as a
/// bare commit hash. Masked text never reads as a bare, verifiable semver.
/// A URL's userinfo ends before its first `/`; any other string masks up to its
/// last `@`. Neither looks past the first `?` or `#`.
fn redact_credentials(url: &str) -> String {
    let (body, tail) = url.split_at(url.find(['?', '#']).unwrap_or(url.len()));
    let scheme_char = |c: char| c.is_ascii_alphanumeric() || "+.-".contains(c);
    let (start, end) = match body.find("://") {
        Some(i) if body[..i].chars().all(scheme_char) => (
            i + 3,
            body[i + 3..].find('/').map_or(body.len(), |j| i + 3 + j),
        ),
        _ => (0, body.len()),
    };
    let body = match body[start..end].rfind('@') {
        Some(at) => format!("{}***@{}", &body[..start], &body[start + at + 1..]),
        None => body.to_string(),
    };
    let (query, fragment) = tail.split_at(tail.find('#').unwrap_or(tail.len()));
    let query = if query.is_empty() { "" } else { "?***" };
    let commit = |f: &str| (7..=40).contains(&f.len()) && f.chars().all(|c| c.is_ascii_hexdigit());
    let fragment = match fragment.strip_prefix('#') {
        Some(f) if !commit(f) => "#***",
        _ => fragment,
    };
    format!("{body}{query}{fragment}")
}

/// `npm:<name>@<semver>` or `npm:@scope/<name>@<semver>`, with no room for `user:secret@`.
fn is_npm_alias(resolution: &str) -> bool {
    let Some((name, version)) = resolution
        .strip_prefix("npm:")
        .and_then(|rest| rest.rsplit_once('@'))
    else {
        return false;
    };
    let name_char = |c: char| c.is_ascii_alphanumeric() || "-._~".contains(c);
    let (parts, rest) = match name.strip_prefix('@') {
        Some(scoped) => (2, scoped),
        None => (1, name),
    };
    rest.split('/').count() == parts
        && rest
            .split('/')
            .all(|p| !p.is_empty() && p.chars().all(name_char))
        && is_verifiable_version(version)
}

fn is_verifiable_version(version: &str) -> bool {
    semver::Version::parse(version).is_ok()
}

fn registry_version<'a>(name: &str, resolution: &'a str) -> Option<&'a str> {
    let base = name.rsplit('/').next().unwrap_or(name);
    let version = match resolution
        .strip_prefix("https://registry.npmjs.org/")
        .and_then(|path| path.strip_prefix(name)?.strip_prefix("/-/"))
    {
        Some(file) => file
            .strip_prefix(base)?
            .strip_prefix('-')?
            .strip_suffix(".tgz")?,
        None => resolution,
    };
    is_verifiable_version(version).then_some(version)
}

fn strip_trailing_commas(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut in_string, mut escaped) = (false, false);
    for (i, c) in text.char_indices() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
        } else if c == '"' {
            in_string = true;
        } else if c == ',' && text[i + 1..].trim_start().starts_with(['}', ']']) {
            continue;
        }
        out.push(c);
    }
    out
}

pub(super) fn parse_npm_lockfile(json: &str) -> Result<Vec<TreePackage>, String> {
    let lock: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("parse package-lock.json: {e}"))?;
    // lockfileVersion 2/3 carries the `packages` map; v1 only has the
    // `dependencies` tree, which npm still understands — support both so a
    // v1 project isn't forced to bypass the gate with `--force`.
    if let Some(packages) = lock.get("packages").and_then(|v| v.as_object()) {
        Ok(packages
            .iter()
            // Only `node_modules/...` entries are registry-installed deps.
            // Skip the root project (""), symlinked workspaces (`link: true`),
            // and workspace SOURCE stanzas (`packages/foo`, `apps/bar`) — those
            // are local packages with no registry identity, so sending them to
            // the public vuln-api would falsely block a monorepo install when a
            // public package shares the name@version.
            .filter(|(path, entry)| {
                path.contains("node_modules/")
                    && entry.get("link").and_then(|v| v.as_bool()) != Some(true)
            })
            .filter_map(|(path, entry)| {
                let name = entry
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .or_else(|| name_from_lock_path(path))?;
                let version = entry.get("version").and_then(|v| v.as_str())?;
                Some(TreePackage {
                    name,
                    version: version.to_string(),
                    source: None,
                    requested: false,
                })
            })
            .collect())
    } else if let Some(deps) = lock.get("dependencies").and_then(|v| v.as_object()) {
        let mut out = Vec::new();
        collect_v1_dependencies(deps, &mut out, 0)?;
        Ok(out)
    } else {
        Err("package-lock.json has neither a packages map nor a dependencies tree".to_string())
    }
}

/// npm-written v1 trees are finite (no cycles by construction), but
/// `npm ci` feeds this parser an attacker-supplied file — cap the depth so
/// a crafted deep nest can't overflow the stack. In practice serde_json's
/// own 128-level recursion limit rejects such files at parse time (each v1
/// level is two JSON levels); this cap is defense-in-depth should that
/// limit ever change. Real trees are a handful of levels deep.
const V1_MAX_DEPTH: usize = 64;

/// Recursively collect `name@version` from a lockfileVersion 1
/// `dependencies` tree. Nested `dependencies` are deduped by the caller's
/// pool; local/link entries (`"link": true`) carry no registry identity and
/// are skipped. Fails loudly past `V1_MAX_DEPTH` (callers refuse or fall
/// back — never silently truncate the verdict set).
fn collect_v1_dependencies(
    deps: &serde_json::Map<String, serde_json::Value>,
    out: &mut Vec<TreePackage>,
    depth: usize,
) -> Result<(), String> {
    if depth > V1_MAX_DEPTH {
        return Err(format!(
            "package-lock.json dependencies nest deeper than {V1_MAX_DEPTH} levels; refusing to parse"
        ));
    }
    for (name, entry) in deps {
        if entry.get("link").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        if let Some(version) = entry.get("version").and_then(|v| v.as_str()) {
            out.push(TreePackage {
                name: name.clone(),
                version: version.to_string(),
                source: None,
                requested: false,
            });
        }
        if let Some(nested) = entry.get("dependencies").and_then(|v| v.as_object()) {
            collect_v1_dependencies(nested, out, depth + 1)?;
        }
    }
    Ok(())
}

/// Derive a package name from a lockfile path key like
/// `node_modules/a/node_modules/@scope/pkg` → `@scope/pkg`. `None` for keys
/// outside `node_modules/` (workspace stanzas carry an explicit `name`).
fn name_from_lock_path(path: &str) -> Option<String> {
    if !path.contains("node_modules/") {
        return None;
    }
    let name = crate::deps::ecosystems::npm::package_name_from_lock_key(path);
    (!name.is_empty()).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_bounded_kills_a_child_that_outruns_the_timeout() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30"]);
        let start = Instant::now();
        let err = run_bounded(cmd, Duration::from_millis(200)).expect_err("should time out");
        assert!(err.contains("timeout"), "unexpected error: {err}");
        // Killed promptly, not after the full sleep — proves the gate can't hang.
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "child not killed promptly: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn run_bounded_captures_output_of_a_fast_child() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf hello"]);
        let out = run_bounded(cmd, Duration::from_secs(10)).expect("fast child ok");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hello");
    }

    #[test]
    fn run_bounded_does_not_hang_when_a_grandchild_holds_the_pipe() {
        // The direct `sh` exits 0 immediately, but backgrounds a `sleep 30`
        // that inherits the stdout/stderr pipe write-end. `read_to_end` never
        // sees EOF while that grandchild lives, so an unbounded join on the
        // success path would block for the full 30s. The bounded drain must
        // return (Ok with partial output OR Err) well before then — proving
        // the gate can't hang past its deadline even on the exit path.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 & exit 0"]);
        let start = Instant::now();
        // Small timeout: the child exits at once, so the drain bound is
        // `timeout + READER_DRAIN_GRACE` (~3.2s here) — far under the 30s the
        // grandchild stays alive, and under the 10s assertion below.
        let _ = run_bounded(cmd, Duration::from_millis(200));
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "run_bounded blocked on a grandchild-held pipe: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn download_args_take_known_flags_and_plain_names_only() {
        #[rustfmt::skip]
        let rows: [(&str, Result<&str, &str>); 16] = [
            ("pkg==1.0 -r r.txt -c c.txt --pre --no-index", Ok("pkg==1.0 -r r.txt -c c.txt --pre --no-index | ")),
            ("backports.zipfile", Ok("backports.zipfile | ")),
            ("evil==1.0.tar.gz", Err("`evil==1.0.tar.gz`")),
            ("pkg>=1.zip", Err("`pkg>=1.zip`")),
            ("pkg===1.0.tar", Err("`pkg===1.0.tar`")),
            ("pkg[x]==1.0.tgz", Err("`pkg[x]==1.0.tgz`")),
            ("pkg==1.0+x.tar.gz", Err("`pkg==1.0+x.tar.gz`")),
            ("-i https://x --extra-index-url=https://y -f ./w", Ok("-i https://x --extra-index-url=https://y -f ./w | ")),
            ("--user -U --upgrade -t t --target=t --no-cache-dir pkg[x]>=1", Ok("--no-cache-dir pkg[x]>=1 | --user -U --upgrade -t --target")),
            ("-i -t pkg", Ok("-i -t pkg | ")),
            ("-i -t ./local", Err("`./local`")),
            ("local/pkg", Err("`local/pkg`")),
            ("pkg-1.0.tar.gz[x]", Err("`pkg-1.0.tar.gz[x]`")),
            ("pkg @ file:///src/pkg", Err("`pkg @ file:///src/pkg`")),
            ("-e .", Err("`-e`")),
            ("--force-reinstall pkg", Err("`--force-reinstall`")),
        ];
        for (args, want) in rows {
            let args: Vec<String> = match args.split_once(" @ ") {
                Some(_) => vec![args.to_string()],
                None => args.split(' ').map(str::to_string).collect(),
            };
            let got = download_args(&args).map(|(forwarded, dropped)| {
                let forwarded: Vec<_> = forwarded.iter().map(|s| s.as_str()).collect();
                format!("{} | {}", forwarded.join(" "), dropped.join(" "))
            });
            match want {
                Ok(want) => assert_eq!(got.as_deref(), Ok(want), "{args:?}"),
                Err(needle) => assert!(
                    got.as_ref().is_err_and(|e| e.contains(needle)),
                    "{args:?} -> {got:?}"
                ),
            }
        }
    }

    #[test]
    fn wheel_name_version_reads_the_one_top_level_metadata_header() {
        use std::io::Write;
        type Entries = &'static [(&'static str, &'static str)];
        const META: &str = "a-1.dist-info/METADATA";
        #[rustfmt::skip]
        let rows: [(Entries, Result<&str, &str>); 4] = [
            (&[(META, "Name: A\nVersion: 1.0\n\nName: x\n"), ("a/_vendor/b-2.dist-info/METADATA", "Name: b\nVersion: 2\n")], Ok("A 1.0")),
            (&[(META, "Name: a\nVersion: 1\n"), ("b-1.dist-info/METADATA", "Name: b\nVersion: 1\n")], Err("2 top-level")),
            (&[(META, "Version: 1\n\nName: a\n")], Err("no Name: header")),
            (&[(META, "Name: a\n")], Err("no Version: header")),
        ];
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("a-1-py3-none-any.whl");
        for (entries, want) in rows {
            let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).expect("create"));
            for (name, body) in entries {
                zip.start_file(*name, zip::write::SimpleFileOptions::default())
                    .expect("start entry");
                zip.write_all(body.as_bytes()).expect("write entry");
            }
            zip.finish().expect("finish wheel");
            let got = wheel_name_version(&path)
                .map(|(name, version)| format!("{name} {version}"))
                .map_err(|e| e.to_string());
            match want {
                Ok(want) => assert_eq!(got.as_deref(), Ok(want)),
                Err(needle) => assert!(
                    got.as_ref().is_err_and(|e| e.contains(needle)),
                    "{entries:?} -> {got:?}"
                ),
            }
        }
    }

    #[test]
    fn strip_pip_report_flag_drops_user_report_but_keeps_rest() {
        let argv = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        fn got(args: &[String]) -> Vec<&str> {
            strip_pip_report_flag(args)
                .iter()
                .map(|s| s.as_str())
                .collect()
        }
        // `--report <file>` (value token also dropped) and `--report=<file>`.
        let a = argv(&[
            "requests",
            "--report",
            "out.json",
            "--quiet",
            "--report=x.json",
            "flask",
        ]);
        assert_eq!(got(&a), vec!["requests", "--quiet", "flask"]);
        // A bare trailing `--report` (no value) is dropped without panicking.
        let b = argv(&["pkg", "--report"]);
        assert_eq!(got(&b), vec!["pkg"]);
        // No `--report` → args pass through untouched (incl. our own `-`).
        let c = argv(&["a", "-r", "reqs.txt"]);
        assert_eq!(got(&c), vec!["a", "-r", "reqs.txt"]);
    }

    const OK_REPORT: &str = r#"{"version":"1","pip_version":"24.0","install":[
        {"metadata":{"name":"oldpkg","version":"1.0.0"},"requested":true},
        {"metadata":{"name":"evildep","version":"0.4.2"},"requested":false}]}"#;

    #[test]
    fn parse_pip_report_ok() {
        let pkgs = parse_pip_report(OK_REPORT).expect("parse ok report");
        assert_eq!(
            pkgs,
            vec![
                TreePackage {
                    name: "oldpkg".to_string(),
                    version: "1.0.0".to_string(),
                    source: None,
                    requested: true,
                },
                TreePackage {
                    name: "evildep".to_string(),
                    version: "0.4.2".to_string(),
                    source: None,
                    requested: false,
                },
            ]
        );
    }

    #[test]
    fn parse_pip_report_missing_requested_defaults_false() {
        let json = r#"{"install":[{"metadata":{"name":"x","version":"1.0.0"}}]}"#;
        let pkgs = parse_pip_report(json).expect("parse report without requested");
        assert!(!pkgs[0].requested);
    }

    #[test]
    fn parse_pip_report_missing_install() {
        let err = parse_pip_report(r#"{"version":"1"}"#).expect_err("no install[]");
        assert!(err.contains("no install[]"), "got: {err}");
    }

    #[test]
    fn parse_pip_report_missing_version() {
        let json = r#"{"install":[{"metadata":{"name":"x"}}]}"#;
        let err = parse_pip_report(json).expect_err("missing version");
        assert!(err.contains("metadata.version"), "got: {err}");
    }

    #[test]
    fn parse_pip_report_non_json() {
        let err = parse_pip_report("not json").expect_err("non-json");
        assert!(err.contains("parse pip report"), "got: {err}");
    }

    // lockfile-v3 with: root entry (skipped), a plain dep, a nested dep,
    // a scoped dep, and a workspace `link: true` entry (skipped).
    const NPM_LOCK: &str = r#"{
        "name": "proj", "lockfileVersion": 3,
        "packages": {
            "": {"name": "proj", "version": "1.0.0"},
            "node_modules/oldpkg": {"version": "1.0.0"},
            "node_modules/evildep": {"version": "0.4.2"},
            "node_modules/a/node_modules/b": {"version": "2.3.4"},
            "node_modules/@scope/pkg": {"version": "9.0.1"},
            "node_modules/localdep": {"resolved": "../local", "link": true},
            "packages/localdep": {"name": "localdep", "version": "0.0.1"}
        }
    }"#;

    fn pkg(name: &str, version: &str) -> TreePackage {
        TreePackage {
            name: name.to_string(),
            version: version.to_string(),
            source: None,
            requested: false,
        }
    }

    #[test]
    fn parse_npm_lockfile_ok() {
        let mut pkgs = parse_npm_lockfile(NPM_LOCK).expect("parse npm lock");
        pkgs.sort_by(|a, b| a.name.cmp(&b.name));
        // The workspace SOURCE stanza `packages/localdep` is a local package,
        // not a registry dep — it must NOT be verdicted, only the four
        // node_modules/ entries are.
        assert_eq!(
            pkgs,
            vec![
                pkg("@scope/pkg", "9.0.1"),
                pkg("b", "2.3.4"),
                pkg("evildep", "0.4.2"),
                pkg("oldpkg", "1.0.0"),
            ]
        );
    }

    #[test]
    fn parse_npm_lockfile_v1_dependencies_tree() {
        // lockfileVersion 1 has no `packages` map — npm still understands it,
        // so the gate must too (recursing into nested `dependencies`), and
        // skip `link` entries.
        const V1: &str = r#"{
            "name": "proj", "lockfileVersion": 1,
            "dependencies": {
                "oldpkg": {"version": "1.0.0"},
                "evildep": {"version": "0.4.2", "dependencies": {
                    "deepdep": {"version": "3.2.1"}
                }},
                "locallink": {"version": "file:../local", "link": true}
            }
        }"#;
        let mut pkgs = parse_npm_lockfile(V1).expect("parse v1 lock");
        pkgs.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(
            pkgs,
            vec![
                pkg("deepdep", "3.2.1"),
                pkg("evildep", "0.4.2"),
                pkg("oldpkg", "1.0.0"),
            ]
        );
    }

    #[test]
    fn parse_npm_lockfile_neither_schema_is_error() {
        let err = parse_npm_lockfile(r#"{"lockfileVersion":1}"#).expect_err("no deps");
        assert!(err.contains("neither a packages map"), "got: {err}");
    }

    #[test]
    fn parse_npm_lockfile_v1_depth_bomb_errors_instead_of_overflowing() {
        // `npm ci` parses attacker-supplied lockfiles; a crafted deep nest
        // must hit the depth cap (loud error → refuse/fallback), not
        // overflow the stack.
        let mut inner = r#"{"version":"1.0.0"}"#.to_string();
        for _ in 0..(V1_MAX_DEPTH + 2) {
            inner = format!(r#"{{"version":"1.0.0","dependencies":{{"d":{inner}}}}}"#);
        }
        let lock = format!(r#"{{"lockfileVersion":1,"dependencies":{{"a":{inner}}}}}"#);
        let err = parse_npm_lockfile(&lock).expect_err("depth bomb must error");
        // serde_json's recursion limit fires first today; the explicit
        // V1_MAX_DEPTH cap is the backstop. Either way: loud error.
        assert!(
            err.contains("deeper than") || err.contains("recursion limit"),
            "got: {err}"
        );
    }

    const BUN_LOCK: &str = r#"{
      "lockfileVersion": 1,
      "workspaces": {
        "": { "name": "odd,}name", "dependencies": { "debug": "4.3.4", }, },
      },
      "packages": {
        "debug": ["debug@4.3.4", "", { "dependencies": { "ms": "2.1.2" } }, "sha512-a"],
        "ms": ["ms@2.1.3", "", {}, "sha512-b"],
        "debug/ms": ["ms@2.1.2", "", {}, "sha512-c"],
        "@types/ms": ["@types/ms@0.7.34", "", {}, "sha512-d"],
        "myalias": ["left-pad@1.3.0", "", {}, "sha512-e"],
        "a": ["a@workspace:packages/a"],
        "loc": ["loc@file:local", {}],
        "tar": ["ms@https://registry.npmjs.org/ms/-/ms-2.0.0.tgz", {}, "sha512-f"],
      },
    }"#;

    #[test]
    fn parse_bun_lockfile_skips_only_workspace_rows() {
        let mut pkgs = parse_bun_lockfile(BUN_LOCK).expect("parse bun.lock");
        pkgs.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
        assert_eq!(
            pkgs,
            vec![
                pkg("@types/ms", "0.7.34"),
                pkg("debug", "4.3.4"),
                pkg("left-pad", "1.3.0"),
                TreePackage {
                    source: Some("file:local".to_string()),
                    ..pkg("loc", "file:local")
                },
                pkg("ms", "2.0.0"),
                pkg("ms", "2.1.2"),
                pkg("ms", "2.1.3"),
            ]
        );
    }

    #[test]
    fn parse_bun_lockfile_rejects_unrecognized_shapes() {
        let err = parse_bun_lockfile(r#"{"lockfileVersion": 1,}"#).expect_err("no packages");
        assert!(err.contains("no packages map"), "got: {err}");
        let err = parse_bun_lockfile(r#"{"packages": {"x": [{}]}}"#).expect_err("bad entry");
        assert!(err.contains("unrecognized bun.lock entry"), "got: {err}");
        let lock = r#"{"packages": {
          "gh": ["ms@github:vercel/ms#7920885", {}, "x"],
          "evil": ["ms@https://evil.example/ms/-/ms-9.9.9.tgz", {}, "x"],
          "priv": ["safe@1.2.3", "https://evil.example/", {}, "x"],
          "vend": ["ms@./vendor/ms-2.1.3.tgz", {}, "x"],
          "cred": ["p@git+https://x:ghp_s@github.com/o/r.git#a", {}, "x"],
          "scp": ["q@oauth2:ghp_s@github.com:o/r.git", {}, "x"],
          "alias": ["alias@npm:debug@4.3.4", "", {}, "x"],
          "scoped": ["sw@npm:@isaacs/string-width@5.1.1", "", {}, "x"],
          "npmver": ["b@npm:x:ghp_s@1.2.3", "", {}, "x"],
          "bare": ["c@oauth2:ghp_s@2.0.0", "", {}, "x"],
          "pct": ["d@npm:oauth2%3Aghp_s@3.0.0", "", {}, "x"],
          "scopedcred": ["e@npm:@s/oauth2:ghp_s@4.0.0", "", {}, "x"],
          "slash": ["f@npm:user:ghp_s/pkg@5.0.0", "", {}, "x"],
          "late": ["g@oauth2:ghp_s@6.0.0#://x", "", {}, "x"],
          "under": ["u@npm:string_decoder@1.1.1", "", {}, "x"],
          "query": ["r@git+https://github.com/o/r.git?token=ghp_q&ref=main#a", {}, "x"],
          "frag": ["s@https://h.example/p.tgz#auth=ghp_f", {}, "x"],
          "privq": ["t@1.0.0", "https://r.example/?token=ghp_r", {}, "x"],
          "keyless": ["k@https://h.example/p.tgz?ghp_k", {}, "x"],
          "enc": ["l@https://h.example/q.tgz?token%3Dghp_e", {}, "x"],
          "hashval": ["m@https://h.example/r.tgz?token=ab#ghp_h", {}, "x"],
          "atq": ["n@https://h.example?token=x@ghp_a", {}, "x"],
          "atq2": ["o@o/r.git?token=x@ghp_b", {}, "x"],
          "noslash": ["h@npm:@foo@7.0.0", "", {}, "x"],
          "unscopedslash": ["i@npm:foo/bar@8.0.0", "", {}, "x"],
          "ok": ["left-pad@1.3.0", "https://registry.npmjs.org/", {}, "x"]}}"#;
        let mut got = parse_bun_lockfile(lock).expect("parse");
        got.sort_by(|a, b| a.version.cmp(&b.version));
        let got: Vec<_> = got
            .iter()
            .map(|p| (p.version.as_str(), p.source.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("***@1.2.3", Some("***@1.2.3")),
                ("***@2.0.0", Some("***@2.0.0")),
                ("***@3.0.0", Some("***@3.0.0")),
                ("***@4.0.0", Some("***@4.0.0")),
                ("***@5.0.0", Some("***@5.0.0")),
                ("***@6.0.0#***", Some("***@6.0.0#***")),
                ("***@7.0.0", Some("***@7.0.0")),
                ("***@8.0.0", Some("***@8.0.0")),
                ("***@github.com:o/r.git", Some("***@github.com:o/r.git")),
                ("./vendor/ms-2.1.3.tgz", Some("./vendor/ms-2.1.3.tgz")),
                ("1.0.0", Some("https://r.example/?***")),
                ("1.2.3", Some("https://evil.example/")),
                ("1.3.0", None),
                (
                    "git+https://***@github.com/o/r.git#***",
                    Some("git+https://***@github.com/o/r.git#***")
                ),
                (
                    "git+https://github.com/o/r.git?***#***",
                    Some("git+https://github.com/o/r.git?***#***")
                ),
                ("github:vercel/ms#7920885", Some("github:vercel/ms#7920885")),
                (
                    "https://evil.example/ms/-/ms-9.9.9.tgz",
                    Some("https://evil.example/ms/-/ms-9.9.9.tgz")
                ),
                (
                    "https://h.example/p.tgz#***",
                    Some("https://h.example/p.tgz#***")
                ),
                (
                    "https://h.example/p.tgz?***",
                    Some("https://h.example/p.tgz?***")
                ),
                (
                    "https://h.example/q.tgz?***",
                    Some("https://h.example/q.tgz?***")
                ),
                (
                    "https://h.example/r.tgz?***#***",
                    Some("https://h.example/r.tgz?***#***")
                ),
                ("https://h.example?***", Some("https://h.example?***")),
                (
                    "npm:@isaacs/string-width@5.1.1",
                    Some("npm:@isaacs/string-width@5.1.1")
                ),
                ("npm:debug@4.3.4", Some("npm:debug@4.3.4")),
                ("npm:string_decoder@1.1.1", Some("npm:string_decoder@1.1.1")),
                ("o/r.git?***", Some("o/r.git?***")),
            ]
        );
        let lock = r#"{"packages": {"x": ["💩@1.0.0", "", {}]}}"#;
        assert_eq!(parse_bun_lockfile(lock), Ok(vec![pkg("💩", "1.0.0")]));
    }

    #[test]
    fn bunfig_without_scanner_keeps_the_rest() {
        let text = "[install]\nregistry = \"r\"\n[install.security]\nscanner = \"evil\"\n";
        let out = bunfig_without_scanner(text).expect("parse");
        assert!(out.contains("registry") && !out.contains("evil"), "{out}");
    }

    #[test]
    fn name_from_lock_path_handles_nested_and_scoped() {
        assert_eq!(
            name_from_lock_path("node_modules/oldpkg").as_deref(),
            Some("oldpkg")
        );
        assert_eq!(
            name_from_lock_path("node_modules/a/node_modules/b").as_deref(),
            Some("b")
        );
        assert_eq!(
            name_from_lock_path("node_modules/a/node_modules/@scope/pkg").as_deref(),
            Some("@scope/pkg")
        );
        assert_eq!(name_from_lock_path("packages/foo"), None);
    }

    #[test]
    fn direct_deps_from_manifest_unions_all_groups() {
        let manifest = r#"{
            "name": "proj",
            "dependencies": {"a": "^1.0.0", "@scope/b": "2.x"},
            "devDependencies": {"c": "*"},
            "optionalDependencies": {"d": "1.2.3"},
            "peerDependencies": {"e": ">=1"}
        }"#;
        let deps = direct_deps_from_manifest(manifest);
        for name in ["a", "@scope/b", "c", "d", "e"] {
            assert!(deps.contains(name), "missing {name}");
        }
        assert_eq!(deps.len(), 5);
    }

    #[test]
    fn direct_deps_from_manifest_degrades_to_empty() {
        assert!(direct_deps_from_manifest("not json").is_empty());
        assert!(direct_deps_from_manifest(r#"{"name":"proj"}"#).is_empty());
        assert!(direct_deps_from_manifest(r#"{"dependencies":[]}"#).is_empty());
    }

    fn args(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn npm_root_redirect_flag_unconditional_redirects() {
        // These always redirect npm's install root, regardless of value.
        assert_eq!(
            npm_root_redirect_flag(&args(&["install", "--prefix", "/x", "lodash"])).as_deref(),
            Some("--prefix")
        );
        assert_eq!(
            npm_root_redirect_flag(&args(&["install", "--prefix=/x", "lodash"])).as_deref(),
            Some("--prefix=/x")
        );
        assert_eq!(
            npm_root_redirect_flag(&args(&["install", "-C", "/x", "lodash"])).as_deref(),
            Some("-C")
        );
        assert_eq!(
            npm_root_redirect_flag(&args(&["install", "-g", "lodash"])).as_deref(),
            Some("-g")
        );
        assert_eq!(
            npm_root_redirect_flag(&args(&["install", "--global", "lodash"])).as_deref(),
            Some("--global")
        );
    }

    #[test]
    fn npm_root_redirect_flag_only_location_global_redirects() {
        // Only `--location=global` (≡ `-g`) redirects the install root.
        assert_eq!(
            npm_root_redirect_flag(&args(&["install", "--location=global", "lodash"])).as_deref(),
            Some("--location=global")
        );
        assert_eq!(
            npm_root_redirect_flag(&args(&["install", "--location", "global", "lodash"]))
                .as_deref(),
            Some("--location global")
        );
    }

    #[test]
    fn npm_root_redirect_flag_non_global_location_is_not_a_redirect() {
        // project/user only pick a config layer — they do NOT change what
        // installs, so the gate must resolve the tree, not refuse it.
        assert!(
            npm_root_redirect_flag(&args(&["install", "--location", "project", "lodash"]))
                .is_none()
        );
        assert!(
            npm_root_redirect_flag(&args(&["install", "--location=project", "lodash"])).is_none()
        );
        assert!(
            npm_root_redirect_flag(&args(&["install", "--location", "user", "lodash"])).is_none()
        );
        assert!(npm_root_redirect_flag(&args(&["install", "--location=user", "lodash"])).is_none());
        // A bare trailing `--location` (no value) is not a redirect either.
        assert!(npm_root_redirect_flag(&args(&["install", "lodash", "--location"])).is_none());
    }

    #[test]
    fn npm_root_redirect_flag_plain_install_has_no_redirect() {
        assert!(npm_root_redirect_flag(&args(&["install", "lodash"])).is_none());
    }

    #[test]
    fn bun_config_flag_skips_resolution() {
        for flag in [
            "--config=b.toml",
            "-c=b.toml",
            "--config",
            "-c",
            "--location",
        ] {
            let a = args(&[flag, "ms"]);
            let parsed = super::super::parse::parse_install_args(PackageManager::Bun, &a).unwrap();
            let err = resolve_bun_tree("add", &a, &parsed).expect_err("must not resolve");
            assert!(err.contains(flag), "got: {err}");
        }
        for other in ["-cpu=arm64", "--config-cache"] {
            assert!(!is_bun_config_flag(other), "{other}");
        }
    }

    #[test]
    fn bun_root_redirect_flags() {
        let bun = |a: &[&str]| root_redirect_flag(PackageManager::Bun, &args(a));
        let redirects = [&["--cwd", "x"][..], &["--cwd=x"], &["-g"], &["--global"]];
        let locations = [&["--location=global"][..], &["--location", "global"]];
        for a in redirects.into_iter().chain(locations) {
            assert_eq!(bun(a).as_deref(), Some(a[0]));
        }
        assert_eq!(bun(&["add", "pkg"]), None);
    }

    #[test]
    fn npm_root_redirect_flag_catches_every_npm_spelling() {
        let redirects: [(&[&str], &str); 19] = [
            (&["-gD", "lodash"], "-gD"),
            (&["-Dg", "lodash"], "-Dg"),
            (&["-DC", "/x", "lodash"], "-DC"),
            (&["-Cx", "lodash"], "-Cx"),
            (&["--g", "lodash"], "--g"),
            (&["--gD", "lodash"], "--gD"),
            (&["--C", "/x", "lodash"], "--C"),
            (&["-global", "lodash"], "-global"),
            (&["--glob", "lodash"], "--glob"),
            (&["--globa", "lodash"], "--globa"),
            (&["-prefix", "/x", "lodash"], "-prefix"),
            (&["--pref", "/x", "lodash"], "--pref"),
            (&["--prefi=/x", "lodash"], "--prefi=/x"),
            (&["-L", "global", "lodash"], "-L global"),
            (&["-L=global", "lodash"], "-L=global"),
            (&["-DL", "global", "lodash"], "-DL global"),
            (&["--L", "global", "lodash"], "--L global"),
            (&["--loc=global", "lodash"], "--loc=global"),
            (&["-locat", "global", "lodash"], "-locat global"),
        ];
        let missed: Vec<_> = redirects
            .iter()
            .filter(|(a, flag)| npm_root_redirect_flag(&args(a)).as_deref() != Some(*flag))
            .collect();
        assert!(missed.is_empty(), "missed: {missed:?}");

        let lookalikes: [&[&str]; 13] = [
            &["--location=user", "lodash"],
            &["-L", "user", "lodash"],
            &["-L=project", "lodash"],
            &["--loc=user", "lodash"],
            &["--tag", "global", "lodash"],
            &["-E", "-f", "-D", "lodash"],
            &["-dd", "lodash"],
            &["-w=packages/global", "lodash"],
            &["--loglevel=silent", "lodash"],
            &["--registry", "https://registry.npmjs.org/", "lodash"],
            &["--legacy-peer-deps", "lodash"],
            &["--global-style", "lodash"],
            &["--no-global", "lodash"],
        ];
        let flagged: Vec<_> = lookalikes
            .iter()
            .filter(|a| npm_root_redirect_flag(&args(a)).is_some())
            .collect();
        assert!(flagged.is_empty(), "flagged: {flagged:?}");
    }

    #[test]
    fn npm_global_install_args_strips_only_plain_global_flags() {
        let globals: [&[&str]; 6] = [
            &["-g"],
            &["--global"],
            &["--global=true"],
            &["--location=global"],
            &["--location", "global"],
            &["-g", "--location=global"],
        ];
        for flags in globals {
            let mut a = args(flags);
            a.extend(args(&["lodash", "--save-exact"]));
            assert_eq!(
                npm_global_install_args(&a),
                Some(args(&[
                    "lodash",
                    "--save-exact",
                    "--install-strategy=shallow",
                    "--global-style"
                ])),
                "{flags:?}"
            );
        }
        let not_plainly_global: [&[&str]; 5] = [
            &["lodash"],
            &["--location=user", "lodash"],
            &["--global=false", "lodash"],
            &["-g", "--no-global", "lodash"],
            &["-g", "--location", "user", "lodash"],
        ];
        for a in not_plainly_global {
            assert_eq!(npm_global_install_args(&args(a)), None, "{a:?}");
        }
        assert_eq!(
            npm_global_install_args(&args(&["-g", "--registry", "https://r.example", "lodash"])),
            Some(args(&[
                "--registry",
                "https://r.example",
                "lodash",
                "--install-strategy=shallow",
                "--global-style"
            ]))
        );
    }

    #[test]
    fn npm_global_install_args_reads_a_following_boolean_like_npm() {
        for flag in ["-g", "--global"] {
            assert_eq!(
                npm_global_install_args(&args(&[flag, "true", "lodash"])),
                Some(args(&[
                    "lodash",
                    "--install-strategy=shallow",
                    "--global-style"
                ])),
                "{flag} true"
            );
            assert_eq!(
                npm_global_install_args(&args(&[flag, "false", "lodash"])),
                None,
                "{flag} false"
            );
            for bare in [&[flag][..], &[flag, "true"]] {
                assert_eq!(npm_global_install_args(&args(bare)), None, "{bare:?}");
            }
        }
    }

    #[test]
    fn npm_global_install_args_refuses_flags_off_the_allowlist() {
        let refused: [&[&str]; 23] = [
            &["-g", "--local", "lodash"],
            &["-g", "-L=global", "lodash"],
            &["-g", "-L", "global", "lodash"],
            &["-L", "global", "lodash"],
            &["-g", "--", "lodash"],
            &["-g", "--no-no-global", "lodash"],
            &["-g", "--glob", "lodash"],
            &["-gD", "lodash"],
            &["-g", "--install-strategy", "nested", "lodash"],
            &["-g", "--unknown-flag", "lodash"],
            &["-g", "--install-strategy=hoisted", "lodash"],
            &["-g", "--legacy-bundling", "lodash"],
            &["-g", "--legacy-bundling", "true", "lodash"],
            &["-g", "--global-style=false", "lodash"],
            &["-g", "--no-global-style", "lodash"],
            &["-g", "--no-global=true", "lodash"],
            &["-g", "--no-global=false", "lodash"],
            &["-g", "--global=false", "lodash"],
            &["-g", "--install-strategy", "--prefix", "/tmp/pwn", "lodash"],
            &["-g", "--install-strategy", "--prefix=/tmp/pwn", "lodash"],
            &["-g", "lodash", "--install-strategy"],
            &["-g", "--registry", "--prefix=/tmp/pwn", "lodash"],
            &["-g", "lodash", "--registry"],
        ];
        let rewritten: Vec<_> = refused
            .iter()
            .filter(|a| npm_global_install_args(&args(a)).is_some())
            .collect();
        assert!(rewritten.is_empty(), "rewritten: {rewritten:?}");
    }

    #[test]
    fn npm_global_install_args_refuses_non_registry_targets() {
        let targets: [&[&str]; 8] = [
            &["."],
            &["file:."],
            &["./dir"],
            &["../x"],
            &["git+https://github.com/a/b.git"],
            &["https://example.com/x.tgz"],
            &["lodash", "./dir"],
            &["-f", "git+https://github.com/a/b.git", "lodash"],
        ];
        for t in targets {
            let mut a = args(&["-g"]);
            a.extend(args(t));
            assert_eq!(npm_global_install_args(&a), None, "{a:?}");
        }
    }

    #[test]
    fn npm_global_install_with_prefix_or_no_targets_still_degrades() {
        let err = resolve_npm_tree("npm", &args(&["-g", "--prefix", "/x", "lodash"]))
            .expect_err("a redirected global install must not resolve");
        assert!(err.contains("'-g'"), "got: {err}");
        let err = resolve_npm_tree("npm", &args(&["-g"]))
            .expect_err("a bare global install must not resolve");
        assert!(err.contains("'-g'"), "got: {err}");
    }
}
