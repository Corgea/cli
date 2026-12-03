//! Parse install-command argument lists into structured `InstallTarget`s.
//!
//! The goal is to be liberal with valid inputs (real install commands
//! mix flags, package specs, and pass-through args freely) and clear
//! about anything we can't verify (URLs / git / filesystem refs).

use std::path::{Path, PathBuf};

use crate::verify_deps::registry::{NpmSpec, PypiSpec};

use super::{InstallTarget, PackageManager, TargetKind};

#[derive(Debug, Default)]
pub struct ParsedInstall {
    pub targets: Vec<InstallTarget>,
    /// `pip install -r foo.txt` — requirements files are only noted
    /// (not verified) by the baseline gate.
    pub requirements_files: Vec<PathBuf>,
    /// `pip install --pre` — allow prerelease versions when resolving the
    /// version that would install, so the gate verdicts what pip installs
    /// rather than the latest stable.
    pub allow_prerelease: bool,
}

/// `pip install` / `uv pip install` argument list (everything after the
/// verb); `manager` is `Pip` or `Uv`. Carries the `--pre` flag through so
/// prerelease resolution applies to both pip and uv pip install.
pub fn parse_pip_install_args(
    manager: PackageManager,
    args: &[String],
) -> Result<ParsedInstall, String> {
    let mut parsed = build_parsed_install(extract_pip_positionals(manager, args)?, parse_pypi_spec);
    parsed.allow_prerelease = pip_allows_prerelease(args);
    Ok(parsed)
}

/// `uv add` argument list (everything after `add`).
pub fn parse_pypi_positionals_args(args: &[String]) -> ParsedInstall {
    build_parsed_install(
        extract_node_positionals(PackageManager::Uv, args),
        parse_pypi_spec,
    )
}

fn build_parsed_install(
    positionals: PositionalSplit,
    parse_spec: impl Fn(&str) -> InstallTarget,
) -> ParsedInstall {
    ParsedInstall {
        targets: positionals
            .specs
            .iter()
            .map(|raw| parse_spec(raw))
            .collect(),
        requirements_files: positionals.requirements_files,
        allow_prerelease: false,
    }
}

/// The default npm dist-tag from `--tag <value>` / `--tag=value`, which
/// changes what a *bare* spec (`pkg`, no `@version`) installs. Stops at `--`
/// (everything after is positional). The gate must resolve that tag rather
/// than `latest`, or a fresh/vulnerable `beta`/`canary` release bypasses
/// both blocks whenever `latest` is old/clean.
fn npm_default_tag(args: &[String]) -> Option<String> {
    // npm config is last-wins: `--tag beta --tag canary` installs canary.
    // Returning the first match would gate the wrong dist-tag.
    let mut tag = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            break;
        }
        if a == "--tag" {
            tag = args.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--tag=") {
            tag = Some(v.to_string());
        }
        i += 1;
    }
    tag
}

/// Whether the forwarded pip args request prereleases (`--pre`). Stops at
/// `--` (positional thereafter).
fn pip_allows_prerelease(args: &[String]) -> bool {
    args.iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--pre")
}

pub fn parse_install_args(
    manager: PackageManager,
    args: &[String],
) -> Result<ParsedInstall, String> {
    match manager {
        PackageManager::Pip => parse_pip_install_args(manager, args),
        PackageManager::Npm | PackageManager::Bun | PackageManager::Yarn | PackageManager::Pnpm => {
            let default_tag = npm_default_tag(args);
            Ok(build_parsed_install(
                extract_node_positionals(manager, args),
                |raw| parse_npm_spec(raw, default_tag.as_deref()),
            ))
        }
        PackageManager::Uv => unreachable!("uv uses classify_uv_command"),
    }
}

/// Install-shaped `uv` invocations we know how to verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UvCommand<'a> {
    Passthrough,
    PipInstall {
        install_args: &'a [String],
    },
    /// `uv pip sync reqs.txt` — installs exactly the given requirements
    /// set; gated like `uv pip install -r reqs.txt`.
    PipSync {
        sync_args: &'a [String],
    },
    Add {
        add_args: &'a [String],
    },
    /// `uv sync` — installs the locked project environment; gated from
    /// `uv.lock`. (`uv lock` stays passthrough: it installs nothing.)
    Sync,
}

/// Skip leading uv global flags (and their values) to where the uv
/// subcommand starts, so install-shaped commands behind global flags
/// (`uv --project ./app sync`, `uv --quiet add x`) classify as the
/// subcommand instead of falling through to `Passthrough` ungated.
pub fn uv_subcommand(cmd: &[String]) -> &[String] {
    let mut i = 0;
    while i < cmd.len() {
        let a = &cmd[i];
        if a == "--" {
            return &cmd[(i + 1).min(cmd.len())..];
        }
        if !a.starts_with('-') {
            return &cmd[i..];
        }
        i += if !a.contains('=') && takes_value(PackageManager::Uv, a) {
            2
        } else {
            1
        };
    }
    &[]
}

pub fn classify_uv_command(cmd: &[String]) -> UvCommand<'_> {
    match cmd.first().map(String::as_str) {
        Some("pip") => {
            // uv accepts flags between `pip` and its verb
            // (`uv pip --quiet install x` is valid) — skip them like
            // `uv_subcommand` does, or the verb lands in Passthrough
            // ungated.
            let rest = uv_subcommand(&cmd[1..]);
            match rest.first().map(String::as_str) {
                Some("install" | "i") => UvCommand::PipInstall {
                    install_args: &rest[1..],
                },
                Some("sync") => UvCommand::PipSync {
                    sync_args: &rest[1..],
                },
                _ => UvCommand::Passthrough,
            }
        }
        Some("add") => UvCommand::Add {
            add_args: &cmd[1..],
        },
        Some("sync") => UvCommand::Sync,
        _ => UvCommand::Passthrough,
    }
}

/// `uv pip sync` argument list: positionals are requirements files, not
/// package specs.
pub fn parse_pip_sync_args(args: &[String]) -> ParsedInstall {
    let split = extract_node_positionals(PackageManager::Uv, args);
    let mut requirements_files = split.requirements_files;
    requirements_files.extend(split.specs.iter().map(PathBuf::from));
    ParsedInstall {
        targets: Vec::new(),
        requirements_files,
        allow_prerelease: false,
    }
}

/// Best-effort extraction of registry-installable entries from pip
/// requirements files. This is a fallback for when pip's full dry-run cannot
/// resolve the tree. It deliberately skips file-level options and constraints,
/// while preserving URL/VCS/editable entries as unverifiable targets.
pub(super) fn parse_requirement_file_targets(path: &Path) -> Result<Vec<InstallTarget>, String> {
    let mut seen = std::collections::HashSet::new();
    parse_requirement_file_targets_inner(path, &mut seen)
}

fn parse_requirement_file_targets_inner(
    path: &Path,
    seen: &mut std::collections::HashSet<PathBuf>,
) -> Result<Vec<InstallTarget>, String> {
    let path_for_io = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("read {}: {e}", path.display()))?
            .join(path)
    };
    let seen_key = std::fs::canonicalize(&path_for_io).unwrap_or_else(|_| path_for_io.clone());
    if !seen.insert(seen_key) {
        return Ok(Vec::new());
    }

    let content = std::fs::read_to_string(&path_for_io)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let base = path_for_io.parent().unwrap_or_else(|| Path::new("."));
    let mut targets = Vec::new();

    for line in requirement_logical_lines(&content) {
        match requirement_line_entry(&line) {
            Some(RequirementLineEntry::Target(spec)) => targets.push(parse_pypi_spec(&spec)),
            Some(RequirementLineEntry::Include(include)) => {
                targets.extend(parse_requirement_file_targets_inner(
                    &base.join(include),
                    seen,
                )?);
            }
            None => {}
        }
    }

    Ok(targets)
}

/// First format-control directive (`--no-binary` / `--only-binary`) found in
/// any of `files`, following nested `-r`/`--requirement` AND `-c`/`--constraint`
/// includes. pip applies file-level format-control AFTER command-line options
/// (the file parser mutates the shared FormatControl object post-CLI-parse), so
/// a `--no-binary :all:` line inside a requirements file overrides the tree
/// pass's trailing `--only-binary :all:` guard and would build sdists —
/// executing package code — during the dry-run. pip reads and applies
/// format-control from nested constraint (`-c`) files too, not just requirement
/// (`-r`) includes, so both kinds of include must be followed. The tree pass
/// must refuse to dry-run such files. Returns `(file, directive)` of the first
/// hit.
pub(super) fn requirements_format_control_directive(
    files: &[PathBuf],
) -> Option<(PathBuf, String)> {
    let mut seen = std::collections::HashSet::new();
    files
        .iter()
        .find_map(|file| format_control_scan(file, &mut seen))
}

fn format_control_scan(
    path: &Path,
    seen: &mut std::collections::HashSet<PathBuf>,
) -> Option<(PathBuf, String)> {
    let path_for_io = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let seen_key = std::fs::canonicalize(&path_for_io).unwrap_or_else(|_| path_for_io.clone());
    if !seen.insert(seen_key) {
        return None;
    }

    // Best-effort: an unreadable/missing file can't carry a directive we'd
    // miss — pip runs as the same uid, so it can't read it either and the
    // dry-run fails loudly on its own.
    let content = std::fs::read_to_string(&path_for_io).ok()?;
    let base = path_for_io.parent().unwrap_or_else(|| Path::new("."));

    for line in requirement_logical_lines(&content) {
        let line = strip_requirement_comment(&line);
        let first = line.split_whitespace().next().unwrap_or_default();
        if first == "--no-binary"
            || first == "--only-binary"
            || first.starts_with("--no-binary=")
            || first.starts_with("--only-binary=")
        {
            return Some((path.to_path_buf(), first.to_string()));
        }
        // pip applies file-level format-control from both `-r` requirement
        // includes and `-c` constraint includes, so follow both.
        for (short, long) in [("-r", "--requirement"), ("-c", "--constraint")] {
            if let Some(include) = requirement_flag_value(line, short, long) {
                if let Some(hit) = format_control_scan(&base.join(include), seen) {
                    return Some(hit);
                }
            }
        }
    }
    None
}

enum RequirementLineEntry {
    Target(String),
    Include(PathBuf),
}

fn requirement_logical_lines(content: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();

    for raw in content.lines() {
        let trimmed = raw.trim_end();
        let (part, continued) = match trimmed.strip_suffix('\\') {
            Some(part) => (part.trim_end(), true),
            None => (trimmed, false),
        };
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(part.trim());
        if !continued {
            lines.push(std::mem::take(&mut current));
        }
    }

    if !current.trim().is_empty() {
        lines.push(current);
    }
    lines
}

fn requirement_line_entry(line: &str) -> Option<RequirementLineEntry> {
    let line = strip_requirement_comment(line);
    if line.is_empty() {
        return None;
    }

    if let Some(path) = requirement_flag_value(line, "-r", "--requirement") {
        return Some(RequirementLineEntry::Include(PathBuf::from(path)));
    }
    if requirement_flag_value(line, "-c", "--constraint").is_some() {
        return None;
    }
    if let Some(path) = requirement_flag_value(line, "-e", "--editable") {
        return Some(RequirementLineEntry::Target(format!("-e {path}")));
    }

    if line.starts_with('-') {
        return None;
    }

    let spec = strip_inline_requirement_options(line);
    (!spec.is_empty()).then(|| RequirementLineEntry::Target(spec.to_string()))
}

fn strip_requirement_comment(line: &str) -> &str {
    let trimmed = line.trim();
    if trimmed.starts_with('#') {
        return "";
    }
    [" #", "\t#"]
        .iter()
        .filter_map(|marker| trimmed.find(marker))
        .min()
        .map_or(trimmed, |idx| trimmed[..idx].trim())
}

fn requirement_flag_value<'a>(line: &'a str, short: &str, long: &str) -> Option<&'a str> {
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    if first == short || first == long {
        return parts.next();
    }
    if let Some(value) = first.strip_prefix(&format!("{long}=")) {
        return Some(value);
    }
    first
        .strip_prefix(short)
        .filter(|value| !value.is_empty() && !value.starts_with('-'))
}

fn strip_inline_requirement_options(line: &str) -> &str {
    [
        " --hash",
        " --config-setting",
        " --global-option",
        " --install-option",
    ]
    .iter()
    .filter_map(|marker| line.find(marker))
    .min()
    .map_or(line.trim(), |idx| line[..idx].trim())
}

#[derive(Debug, Default)]
struct PositionalSplit {
    specs: Vec<String>,
    requirements_files: Vec<PathBuf>,
}

/// Known install flags that take a separate value argument, per manager.
/// Any other flag is treated as boolean, so its value parses — and gets
/// verified or blocked — as a package spec. That errs toward checking: an
/// unknown flag must never hide the target after it. A wrongly kept URL or
/// path value shows as skipped and blocks only under fail-closed; a bare
/// word is looked up as a package. `--flag=value` avoids both. The
/// same letter can differ by manager: npm's `-w <name>` takes a value,
/// while pnpm's `-w` (workspace-root) and yarn's `-W` are boolean.
pub(super) fn takes_value(manager: PackageManager, flag: &str) -> bool {
    match manager {
        PackageManager::Npm => matches!(
            flag,
            "-w" | "--workspace"
                | "--prefix"
                | "-C"
                | "--registry"
                | "--tag"
                | "--omit"
                | "--include"
                | "--loglevel"
                | "--install-strategy"
                | "--before"
                | "--cpu"
                | "--os"
                | "--libc"
                | "--otp"
                | "--location"
                | "--cache"
                | "--script-shell"
                | "--userconfig"
                | "--globalconfig"
                | "--depth"
                | "--proxy"
                | "--https-proxy"
                | "--noproxy"
                | "--cafile"
                | "--ca"
                | "--cert"
                | "--key"
                | "--save-prefix"
        ),
        // From `bun add --help`. `-c`/`--config` and `--catalog` take only an
        // attached value: bun reads the next token as a package spec. bun 1.3
        // also installs the token after `--filter`, `--libc`, `--env-file` and
        // `--minimum-release-age-excludes`, so it is checked as a spec.
        PackageManager::Bun => matches!(
            flag,
            "--cwd"
                | "-F"
                | "--registry"
                | "--omit"
                | "--cpu"
                | "--os"
                | "--backend"
                | "--linker"
                | "--cache-dir"
                | "--ca"
                | "--cafile"
                | "--network-concurrency"
                | "--concurrent-scripts"
                | "--minimum-release-age"
        ),
        PackageManager::Pnpm => matches!(
            flag,
            "-C" | "--dir"
                | "--filter"
                | "--registry"
                | "--reporter"
                | "--loglevel"
                | "--store-dir"
                | "--virtual-store-dir"
                | "--modules-dir"
                | "--lockfile-dir"
                | "-F"
                | "--filter-prod"
                | "--global-dir"
                | "--cache-dir"
                | "--state-dir"
                | "--proxy"
                | "--https-proxy"
                | "--http-proxy"
                | "--env-file"
                | "--save-prefix"
        ),
        PackageManager::Yarn => matches!(
            flag,
            "--registry"
                | "--modules-folder"
                | "--cache-folder"
                | "--mutex"
                | "--network-timeout"
                | "--network-concurrency"
                | "--global-folder"
                | "--link-folder"
                | "--preferred-cache-folder"
                | "--proxy"
                | "--https-proxy"
                | "--use-yarnrc"
                // yarn-classic's monorepo dir redirect: missing it makes
                // `yarn --cwd packages/app add x` classify the VALUE as the
                // verb → ungated passthrough.
                | "--cwd"
        ),
        PackageManager::Uv => matches!(
            flag,
            "--group"
                | "--extra"
                | "--index"
                | "--default-index"
                | "--index-url"
                | "--extra-index-url"
                | "-f"
                | "--find-links"
                | "--index-strategy"
                | "--keyring-provider"
                | "--tag"
                | "--branch"
                | "--rev"
                | "--package"
                | "-c"
                | "--constraints"
                | "--constraint"
                | "--overrides"
                | "-p"
                | "--python"
                | "--resolution"
                | "--prerelease"
                | "--exclude-newer"
                | "--directory"
                | "--project"
                | "--config-setting"
                | "--link-mode"
                // uv global options: a valued flag missing here makes its
                // VALUE classify as the subcommand → ungated passthrough
                // (`uv --color always add x` must still gate the add).
                | "--color"
                | "--config-file"
                | "--cache-dir"
                | "--allow-insecure-host"
                // `uv add` value flags whose bare-word values would
                // otherwise parse as package specs.
                | "--optional"
                | "--bounds"
                | "--script"
                | "-t"
                | "--target"
                | "--prefix"
                | "-b"
                | "--build-constraints"
                | "--python-platform"
                | "--python-version"
        ),
        PackageManager::Pip => matches!(
            flag,
            "-i" | "--index-url"
                | "--extra-index-url"
                | "-f"
                | "--find-links"
                | "--platform"
                | "--python-version"
                | "--implementation"
                | "--abi"
                | "-t"
                | "--target"
                | "--prefix"
                | "--root"
                | "--src"
                | "--upgrade-strategy"
                | "--no-binary"
                | "--only-binary"
                | "--progress-bar"
                | "--proxy"
                | "--retries"
                | "--timeout"
                | "--exists-action"
                | "--trusted-host"
                | "--cert"
                | "--client-cert"
                | "--cache-dir"
                | "--log"
                | "--python"
                | "--keyring-provider"
                | "--report"
                | "--use-feature"
                | "--use-deprecated"
                | "--config-settings"
                | "-C"
                | "--global-option"
                | "--hash"
                | "--log-file"
                | "--local-log"
                | "--build-constraint"
                | "--root-user-action"
        ),
    }
}

/// Strip flags from a npm/yarn/pnpm (or `uv add`) install argument list,
/// returning only the positional package specs.
///
/// We treat anything starting with `-` as a flag. Boolean flags (`-D`,
/// `--save-dev`, `--no-save`, ...) are dropped on their own. Flags
/// that take a value can be written as either `--flag=value` or
/// `--flag value`; known value-taking flags ([`takes_value`]) skip the
/// next token, and any other flag is boolean: the next token stays a spec.
fn extract_node_positionals(manager: PackageManager, args: &[String]) -> PositionalSplit {
    let mut out = PositionalSplit::default();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            // After `--`, everything is positional.
            for rest in &args[i + 1..] {
                out.specs.push(rest.clone());
            }
            break;
        }
        if a.starts_with('-') {
            // `uv add -r reqs.txt` adds the file's entries as dependencies —
            // track the file like pip's `-r` so the gate covers its contents.
            if manager == PackageManager::Uv {
                if matches!(a.as_str(), "-r" | "--requirements" | "--requirement") {
                    if let Some(path) = args.get(i + 1) {
                        out.requirements_files.push(PathBuf::from(path));
                    }
                    i += 2;
                    continue;
                }
                if let Some(rest) = a
                    .strip_prefix("--requirements=")
                    .or_else(|| a.strip_prefix("--requirement="))
                {
                    out.requirements_files.push(PathBuf::from(rest));
                    i += 1;
                    continue;
                }
            }
            if !a.contains('=') && takes_value(manager, a) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        out.specs.push(a.clone());
        i += 1;
    }
    out
}

/// pip's argument grammar is more structured than npm's: there are
/// known flags that take a value (`-r FILE`, `-c FILE`, `-e PATH`,
/// `--index-url URL`, `--target DIR`, ...). We special-case `-r/-c/-e`
/// because they affect behaviour; other flags follow [`takes_value`] as
/// for npm. `uv pip install` (`manager == Uv`) also takes uv's valued flags.
fn extract_pip_positionals(
    manager: PackageManager,
    args: &[String],
) -> Result<PositionalSplit, String> {
    let mut out = PositionalSplit::default();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            for rest in &args[i + 1..] {
                out.specs.push(rest.clone());
            }
            break;
        }
        match a.as_str() {
            "-r" | "--requirement" => {
                let path = args
                    .get(i + 1)
                    .ok_or_else(|| "`-r` / `--requirement` requires a file path".to_string())?;
                out.requirements_files.push(PathBuf::from(path));
                i += 2;
                continue;
            }
            "-c" | "--constraint" => {
                // Constraints don't add packages, but skip the path.
                i += 2;
                continue;
            }
            "-e" | "--editable" => {
                // Editable installs are explicit unverifiable targets.
                let path = args.get(i + 1).cloned().unwrap_or_default();
                out.specs.push(format!("-e {}", path));
                i += if args.get(i + 1).is_some() { 2 } else { 1 };
                continue;
            }
            _ => {}
        }
        // Attached short-option forms (pip's optparse): `-rreqs.txt`,
        // `-cfile`, `-e./path`. Missing these would silently skip the
        // whole gate (`-rreqs.txt` would read as a boolean flag and the
        // install would look bare).
        if let Some(path) = attached_short_value(a, "-r") {
            out.requirements_files.push(PathBuf::from(path));
            i += 1;
            continue;
        }
        if attached_short_value(a, "-c").is_some() {
            i += 1;
            continue;
        }
        if let Some(path) = attached_short_value(a, "-e") {
            out.specs.push(format!("-e {}", path));
            i += 1;
            continue;
        }
        // Long-form `--requirement=foo.txt`.
        if let Some(rest) = a.strip_prefix("--requirement=") {
            out.requirements_files.push(PathBuf::from(rest));
            i += 1;
            continue;
        }
        if a.strip_prefix("--constraint=").is_some() {
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("--editable=") {
            out.specs.push(format!("-e {}", rest));
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            let valued = takes_value(PackageManager::Pip, a)
                || (manager == PackageManager::Uv && takes_value(PackageManager::Uv, a));
            if !a.contains('=') && valued {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        out.specs.push(a.clone());
        i += 1;
    }
    Ok(out)
}

/// `-rreqs.txt` → `reqs.txt`: the value attached directly to a short
/// option. `None` for the bare flag itself (handled by the exact-match
/// arms) and for long `--` forms.
fn attached_short_value<'a>(arg: &'a str, flag: &str) -> Option<&'a str> {
    arg.strip_prefix(flag).filter(|rest| !rest.is_empty())
}

/// Parse a single npm-style positional, e.g. `axios`, `axios@1.0.0`,
/// `axios@^1.0.0`, `axios@latest`, `@types/node@20.10.5`,
/// `git+https://...`, `file:./local`, `./local`, `npm:other@1.0.0`.
///
/// `default_tag` is the `--tag <value>` from the command, applied only to a
/// *bare* spec (no `@version`): `npm install --tag beta pkg` installs the
/// `beta` dist-tag, so the gate must resolve that, not `latest`. An explicit
/// `pkg@latest` / `pkg@1.0.0` overrides the default tag.
fn parse_npm_spec(raw: &str, default_tag: Option<&str>) -> InstallTarget {
    let display = raw.to_string();
    let trimmed = raw.trim();

    let unverifiable_prefixes = [
        "git+",
        "git:",
        "git@",
        "github:",
        "gist:",
        "bitbucket:",
        "gitlab:",
        "ssh://",
        "http://",
        "https://",
        "file:",
        "./",
        "../",
        "/",
        "~/",
        "npm:",
        "workspace:",
    ];
    if let Some(p) = unverifiable_prefixes
        .iter()
        .find(|p| trimmed.starts_with(*p))
    {
        let reason = match *p {
            "npm:" => "npm: aliased dependency — registry verification skipped",
            "workspace:" => "workspace: dependency — registry verification skipped",
            _ => "spec is a URL/git/filesystem reference — registry verification skipped",
        };
        return InstallTarget {
            name: trimmed.to_string(),
            display,
            kind: TargetKind::Unverifiable {
                reason: reason.to_string(),
            },
        };
    }

    // Bare `.` / `..` install the current/parent directory; `user/repo`
    // (one `/`, not an `@scope/` name) is npm's GitHub shorthand. Neither
    // is a registry package — resolving them would 404 and block a command
    // plain npm accepts.
    if trimmed == "." || trimmed == ".." {
        return InstallTarget {
            name: trimmed.to_string(),
            display,
            kind: TargetKind::Unverifiable {
                reason: "spec is a filesystem path — registry verification skipped".to_string(),
            },
        };
    }
    if !trimmed.starts_with('@') && trimmed.contains('/') {
        return InstallTarget {
            name: trimmed.to_string(),
            display,
            kind: TargetKind::Unverifiable {
                reason: "spec is a GitHub shorthand or path — registry verification skipped"
                    .to_string(),
            },
        };
    }

    // Find the version separator. Scoped names start with `@` and the
    // version separator is the *next* `@` (if any). Unscoped names
    // use the first `@`.
    let (name_part, spec_part): (&str, &str) = if let Some(rest) = trimmed.strip_prefix('@') {
        match rest.find('@') {
            Some(at_in_rest) => {
                let split = 1 + at_in_rest;
                (&trimmed[..split], &trimmed[split + 1..])
            }
            None => (trimmed, ""),
        }
    } else {
        match trimmed.find('@') {
            Some(at) => (&trimmed[..at], &trimmed[at + 1..]),
            None => (trimmed, ""),
        }
    };

    let name = name_part.trim().to_string();
    let spec_str = spec_part.trim();

    let kind = if spec_str.is_empty() {
        // A bare spec picks up the command's `--tag`, if any; otherwise latest.
        match default_tag {
            Some(tag) => TargetKind::Npm(NpmSpec::Tag(tag.to_string())),
            None => TargetKind::Npm(NpmSpec::Latest),
        }
    } else if spec_str.eq_ignore_ascii_case("latest") {
        TargetKind::Npm(NpmSpec::Latest)
    } else if semver::Version::parse(spec_str).is_ok() {
        TargetKind::Npm(NpmSpec::Exact(spec_str.to_string()))
    } else if let Some(rest) = spec_str
        .strip_prefix('v')
        .filter(|rest| semver::Version::parse(rest).is_ok())
    {
        // npm coerces a leading `v` (`pkg@v1.2.3` installs 1.2.3); without
        // this it would read as a dist-tag and error.
        TargetKind::Npm(NpmSpec::Exact(rest.to_string()))
    } else if looks_like_npm_range(spec_str) {
        TargetKind::Npm(NpmSpec::Range(spec_str.to_string()))
    } else if is_npm_dist_tag(spec_str) {
        TargetKind::Npm(NpmSpec::Tag(spec_str.to_string()))
    } else {
        TargetKind::Unverifiable {
            reason: format!(
                "could not classify version spec '{}' (not a valid semver, range, or dist-tag)",
                spec_str
            ),
        }
    };

    InstallTarget {
        name,
        display,
        kind,
    }
}

/// Loose check: does this spec look like an npm version range?
/// We accept anything that *starts* with a range metacharacter
/// (`^`, `~`, `>`, `<`, `=`, `*`) or with a digit (so `1.x`, `1.2.x`,
/// and bare ranges still resolve). Validation against the registry's
/// version list happens later inside the resolver.
fn looks_like_npm_range(s: &str) -> bool {
    matches!(
        s.chars().next(),
        Some('^') | Some('~') | Some('>') | Some('<') | Some('=') | Some('*')
    ) || s
        .chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false)
}

/// A dist-tag is a non-empty alphanumeric string (e.g. `latest`,
/// `next`, `beta`, `alpha-1`). We reject anything that contains
/// version-spec metacharacters.
fn is_npm_dist_tag(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && s.chars()
            .next()
            .map(|c| c.is_ascii_alphabetic())
            .unwrap_or(false)
}

/// Parse a single pip-style positional, e.g. `requests`, `requests==2.31.0`,
/// `requests>=2.0`, `requests[security]`, `git+https://...`, `./local`.
fn parse_pypi_spec(raw: &str) -> InstallTarget {
    let display = raw.to_string();
    let trimmed = raw.trim();

    let unverifiable_prefixes = [
        "git+", "hg+", "svn+", "bzr+", "http://", "https://", "file:", "./", "../", "/", "~/",
        "-e ", "-e=",
    ];
    if unverifiable_prefixes.iter().any(|p| trimmed.starts_with(p)) {
        return InstallTarget {
            name: trimmed.to_string(),
            display,
            kind: TargetKind::Unverifiable {
                reason: "spec is a VCS / URL / editable / filesystem reference — registry verification skipped".to_string(),
            },
        };
    }

    // Strip the PEP 508 environment marker first — its comparison operators
    // (`; python_version >= "3.7"`) must not be mistaken for version
    // operators, which would split the name inside the marker.
    let req_part = trimmed.split(';').next().unwrap_or(trimmed).trim();

    // PEP 508 direct reference: `name @ https://…` — unverifiable like a
    // bare URL (never a registry lookup, never a block).
    if let Some((_, after_at)) = req_part.split_once('@') {
        if after_at.contains("://") {
            return InstallTarget {
                name: trimmed.to_string(),
                display,
                kind: TargetKind::Unverifiable {
                    reason: "spec is a PEP 508 direct reference (name @ url) — registry verification skipped".to_string(),
                },
            };
        }
    }

    // Bare `.` / `..` and anything with a path separator install from the
    // filesystem (`pip install .`), not the registry.
    if req_part == "." || req_part == ".." || req_part.contains('/') || req_part.contains('\\') {
        return InstallTarget {
            name: trimmed.to_string(),
            display,
            kind: TargetKind::Unverifiable {
                reason: "spec is a filesystem path — registry verification skipped".to_string(),
            },
        };
    }

    // Split at the leftmost specifier operator (`==`, `>=`, `<=`, `!=`,
    // `~=`, `>`, `<`; PEP 440 also allows `===`). Only the index matters —
    // the operator itself stays with the spec part.
    let separators = ["===", "==", ">=", "<=", "!=", "~=", ">", "<"];
    let split_at = separators.iter().filter_map(|sep| req_part.find(sep)).min();

    let (name_part, spec_part): (&str, &str) = match split_at {
        Some(idx) => (&req_part[..idx], &req_part[idx..]),
        None => (req_part, ""),
    };

    // Strip extras: `requests[security]` -> `requests`.
    let name_no_extras = name_part
        .split_once('[')
        .map_or(name_part, |(n, _)| n)
        .trim();

    let spec_str = spec_part.trim();

    let kind = if spec_str.is_empty() {
        TargetKind::Pypi(PypiSpec::Latest)
    } else if let Some(rest) = spec_str.strip_prefix("===") {
        TargetKind::Pypi(PypiSpec::Exact(rest.trim().to_string()))
    } else if let Some(rest) = spec_str.strip_prefix("==") {
        let v = rest.trim();
        if v.is_empty() {
            TargetKind::Unverifiable {
                reason: "empty `==` specifier".to_string(),
            }
        } else if v.contains('*') {
            // Wildcard pin (`==1.4.*`) — a range, not a literal version;
            // the resolver desugars it.
            TargetKind::Pypi(PypiSpec::Specifier(spec_str.to_string()))
        } else {
            TargetKind::Pypi(PypiSpec::Exact(v.to_string()))
        }
    } else {
        TargetKind::Pypi(PypiSpec::Specifier(spec_str.to_string()))
    };

    InstallTarget {
        name: name_no_extras.to_string(),
        display,
        kind,
    }
}

/// Bare PyPI name from a requirement line: stop at extras, operators,
/// markers, or whitespace. Callers normalize when they need a comparison key.
pub(super) fn pypi_name_part(spec: &str) -> &str {
    let stop = |c: char| matches!(c, '[' | '<' | '>' | '=' | '!' | '~' | ';' | ' ');
    let cut = spec.find(stop).unwrap_or(spec.len());
    spec[..cut].trim()
}

#[derive(Debug, Default, PartialEq)]
pub struct ExecTargets {
    /// `--package` specs. With any, npm fetches them and the command is a bin.
    pub packages: Vec<String>,
    /// The command, which npm fetches as a package when no `--package` names one.
    pub command: Option<String>,
    /// Tokens npm may read as the command or as a flag's value. Each is checked:
    /// an extra check is safe, a missed command is not.
    pub maybe: Vec<String>,
}

/// nopt ends options at any run of two or more dashes, not only `--`.
pub(super) fn is_dashdash(arg: &str) -> bool {
    arg.len() >= 2 && arg.bytes().all(|b| b == b'-')
}

/// `--key=value` → `("key", Some("value"))`; `None` for a non-flag.
pub(super) fn flag_parts(arg: &str) -> Option<(&str, Option<&str>)> {
    let flag = arg.strip_prefix('-')?.trim_start_matches('-');
    Some(match flag.split_once('=') {
        Some((key, value)) => (key, Some(value)),
        None => (flag, None),
    })
}

/// npm boolean flags common on `npm exec` / `npx`, which never take the next
/// token. Here `-p` is npm's `--parseable`; npx's `-p` is rewritten first.
fn is_exec_switch(key: &str) -> bool {
    key.starts_with("no-")
        || matches!(
            key,
            "yes"
                | "y"
                | "quiet"
                | "q"
                | "silent"
                | "s"
                | "verbose"
                | "version"
                | "v"
                | "help"
                | "h"
                | "prefer-offline"
                | "prefer-online"
                | "offline"
                | "ignore-scripts"
                | "legacy-peer-deps"
                | "force"
                | "f"
                | "foreground-scripts"
                | "workspaces"
                | "ws"
                | "include-workspace-root"
                | "json"
                | "parseable"
                | "p"
                | "global"
                | "g"
                | "dry-run"
                | "d"
                | "dd"
                | "ddd"
        )
}

pub fn parse_exec_args(args: &[String]) -> ExecTargets {
    let mut out = ExecTargets::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = args.get(i + 1);
        i += 1;
        if is_dashdash(a) {
            if out.command.is_none() {
                out.command = next.cloned();
            }
            break;
        }
        let Some((key, value)) = flag_parts(a) else {
            out.command.get_or_insert_with(|| a.to_string());
            continue;
        };
        // nopt gives a string flag no value when the next token is a flag.
        let next_value = next.filter(|n| !n.starts_with('-'));
        let bool_word = |v: &str| matches!(v, "true" | "false");
        let positional = out.command.is_none();
        match key {
            "package" => {
                out.packages
                    .extend(value.map(str::to_string).or(next_value.cloned()));
                i += usize::from(value.is_none() && next_value.is_some());
            }
            // nopt reads `true`/`false` after a switch as its value, and leaves
            // any other `--switch=value` value as a positional.
            _ if is_exec_switch(key) => match value {
                Some(v) if positional && !bool_word(v) => out.maybe.push(v.to_string()),
                None if next_value.is_some_and(|n| bool_word(n.as_str())) => i += 1,
                _ => {}
            },
            _ if value.is_some() => {}
            _ if key == "c" || key == "call" || takes_value(PackageManager::Npm, a) => {
                i += usize::from(next_value.is_some());
            }
            _ => {
                if let Some(next) = next_value {
                    if positional {
                        out.maybe.push(next.clone());
                    }
                    i += 1;
                }
            }
        }
    }
    out
}

/// `npx` argv as the `npm exec` argv it runs. npx's `bin/npx-cli.js` maps
/// `-p` to `--package` and `--shell` to `--script-shell`, and puts `--`
/// before the first positional so every later token goes to the command.
/// Like npx, a flag that is not a known switch takes the next token unless it
/// starts with `-`.
pub fn npx_as_npm_exec(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len() + 1);
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        let a = &args[i];
        let Some((key, value)) = flag_parts(a) else {
            out.push("--".to_string());
            break;
        };
        let renamed = match key {
            "p" => Some("--package"),
            "shell" => Some("--script-shell"),
            _ => None,
        };
        out.push(match (renamed, value) {
            (Some(long), Some(value)) => format!("{long}={value}"),
            (Some(long), None) => long.to_string(),
            (None, _) => a.clone(),
        });
        i += 1;
        let takes_next = renamed.is_some() || matches!(key, "package" | "call" | "c");
        let next_is_value = args.get(i).is_some_and(|n| !n.starts_with('-'));
        if value.is_none() && (takes_next || (!is_exec_switch(key) && next_is_value)) {
            out.extend(args.get(i).cloned());
            i += 1;
        }
    }
    out.extend_from_slice(&args[i..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn npx_argv_becomes_the_npm_exec_argv_npx_runs() {
        for (npx, exec) in [
            (
                &["-y", "cowsay@1", "-p", "x"][..],
                &["-y", "--", "cowsay@1", "-p", "x"][..],
            ),
            (
                &["-p", "a", "-p=b", "bin"],
                &["--package", "a", "--package=b", "--", "bin"],
            ),
            (
                &["--shell", "sh", "-c", "run"],
                &["--script-shell", "sh", "-c", "run"],
            ),
            (
                &["--registry", "r", "tool"],
                &["--registry", "r", "--", "tool"],
            ),
            (&["--", "tool", "-y"], &["--", "tool", "-y"]),
            (&[], &[]),
        ] {
            assert_eq!(npx_as_npm_exec(&strings(npx)), strings(exec), "{npx:?}");
        }
    }

    #[test]
    fn exec_targets_name_what_npm_would_fetch() {
        let fetched = |args: &[&str]| {
            let t = parse_exec_args(&strings(args));
            (
                t.packages,
                t.command.into_iter().chain(t.maybe).collect::<Vec<_>>(),
            )
        };
        let none = Vec::<String>::new();
        for (args, packages, commands) in [
            (
                &["--yes", "--", "cow@1", "--package=x"][..],
                &[][..],
                &["cow@1"][..],
            ),
            (
                &["bin", "--package", "a", "--package=b", "arg"],
                &["a", "b"],
                &["bin"],
            ),
            (&["-p", "--registry", "r", "tool", "arg"], &[], &["tool"]),
            (&["-c", "eslint ."], &[], &[]),
            (&["--call", "", "evil"], &[], &["evil"]),
            (&["-c", "--yes", "evil"], &[], &["evil"]),
            (&["--yes", "true", "evil"], &[], &["evil"]),
            (&["--yes=evil", "--", "ok"], &[], &["ok", "evil"]),
            (&["--tag", "--package=evil", "x"], &["evil"], &["x"]),
            (&["---", "evil", "--package=ok"], &[], &["evil"]),
            (&["--audit", "evil", "--package=ok"], &["ok"], &["evil"]),
        ] {
            let (p, c) = fetched(args);
            assert_eq!((p, c), (strings(packages), strings(commands)), "{args:?}");
        }
        assert_eq!(fetched(&[]), (none.clone(), none));
    }

    #[test]
    fn extracts_npm_positionals_skipping_flags() {
        let args = vec![
            "axios".to_string(),
            "--save-dev".to_string(),
            "@types/node@latest".to_string(),
            "-D".to_string(),
            "--registry".to_string(),
            "https://example.com/registry".to_string(),
            "lodash@^4.0.0".to_string(),
        ];
        let p = extract_node_positionals(PackageManager::Npm, &args);
        assert_eq!(
            p.specs,
            vec![
                "axios".to_string(),
                "@types/node@latest".to_string(),
                "lodash@^4.0.0".to_string(),
            ]
        );
    }

    #[test]
    fn npm_workspace_flag_value_is_not_a_spec() {
        // npm's `-w <name>` / `--workspace <name>` take a bare-word value;
        // it must never be verified (or blocked) as a package spec.
        for flag in ["-w", "--workspace"] {
            let args = vec![
                flag.to_string(),
                "my-workspace".to_string(),
                "lodash".to_string(),
            ];
            let p = extract_node_positionals(PackageManager::Npm, &args);
            assert_eq!(p.specs, vec!["lodash".to_string()], "flag {flag}");
        }
        // `--workspace=name` is self-contained.
        let args = vec!["--workspace=my-workspace".to_string(), "lodash".to_string()];
        let p = extract_node_positionals(PackageManager::Npm, &args);
        assert_eq!(p.specs, vec!["lodash".to_string()]);
    }

    #[test]
    fn unknown_flag_never_hides_the_next_target() {
        // An unknown flag is treated as boolean: whatever follows it stays
        // visible to the gate. A URL/path target that an unknown flag
        // swallowed would install unchecked even in fail-closed mode.
        for target in [
            "https://x.test/evil.tgz",
            "/abs/pkg",
            "./pkg",
            "~/pkg",
            "lodash",
        ] {
            let args = vec!["--some-unknown-flag".to_string(), target.to_string()];
            for manager in [
                PackageManager::Npm,
                PackageManager::Pnpm,
                PackageManager::Yarn,
            ] {
                let p = extract_node_positionals(manager, &args);
                assert_eq!(p.specs, vec![target.to_string()], "{manager:?} {target}");
            }
            let p = extract_pip_positionals(PackageManager::Pip, &args).unwrap();
            assert_eq!(p.specs, vec![target.to_string()], "pip {target}");
        }
        // npm 8-10 have no `node-gyp` config key (npm 11 does): npm 10
        // installs the token after `--node-gyp`, so it must stay a spec.
        let args = vec!["--node-gyp".to_string(), "left-pad".to_string()];
        let p = extract_node_positionals(PackageManager::Npm, &args);
        assert_eq!(p.specs, vec!["left-pad".to_string()]);
    }

    #[test]
    fn known_valued_flags_skip_their_path_or_url_value() {
        // Unknown flags are boolean, so a valued flag missing from
        // `takes_value` turns its URL/path value into a target that blocks
        // under fail-closed (and, for a bare `npm install -C <dir>`, hides
        // the root redirect the gate refuses).
        use PackageManager::*;
        for (manager, flag, value) in [
            (Npm, "--registry", "https://registry.example.com/"),
            (Npm, "--prefix", "/opt/node"),
            (Npm, "-C", "../other-project"),
            (Npm, "--cache", "~/.npm-cache"),
            (Npm, "--userconfig", "./.npmrc"),
            (Npm, "--proxy", "http://proxy.local:3128"),
            (Npm, "--https-proxy", "http://proxy.local:3128"),
            (Npm, "--cafile", "/etc/ssl/ca.pem"),
            (Npm, "--save-prefix", "~"),
            (Pnpm, "-F", "./apps/web"),
            (Pnpm, "--https-proxy", "http://proxy.local:3128"),
            (Pnpm, "--global-dir", "~/.pnpm-global"),
            (Yarn, "--proxy", "http://proxy.local:3128"),
            (Yarn, "--use-yarnrc", "./.yarnrc"),
            (Uv, "--target", "./vendor"),
            (Uv, "-b", "./build-constraints.txt"),
        ] {
            let args = vec![flag.to_string(), value.to_string(), "lodash".to_string()];
            let p = extract_node_positionals(manager, &args);
            assert_eq!(p.specs, vec!["lodash".to_string()], "{manager:?} {flag}");
        }
        for (flag, value) in [
            ("--log-file", "/tmp/pip.log"),
            ("--build-constraint", "./bc.txt"),
        ] {
            let args = vec![flag.to_string(), value.to_string(), "flask".to_string()];
            let p = extract_pip_positionals(PackageManager::Pip, &args).unwrap();
            assert_eq!(p.specs, vec!["flask".to_string()], "pip {flag}");
        }
    }

    #[test]
    fn uv_pip_install_skips_uv_valued_flags() {
        // `uv pip install` takes uv's valued flags on top of pip's. (`uv add`
        // and `uv pip sync` parse through `extract_node_positionals`, covered
        // by `known_valued_flags_skip_their_path_or_url_value`.)
        for (flag, value) in [
            ("--default-index", "https://idx.example/simple"),
            ("--index", "https://idx.example/simple"),
            ("-p", "/usr/bin/python3"),
            ("--constraints", "./constraints.txt"),
            ("-b", "./build-constraints.txt"),
            ("--build-constraints", "./build-constraints.txt"),
            ("--config-file", "./uv.toml"),
            ("--target", "./vendor"),
            ("--prefix", "./venv"),
            ("--python-platform", "/x86_64-manylinux_2_28"),
        ] {
            let args = vec![flag.to_string(), value.to_string(), "flask".to_string()];
            let p = parse_pip_install_args(PackageManager::Uv, &args).unwrap();
            let names: Vec<_> = p.targets.iter().map(|t| t.display.clone()).collect();
            assert_eq!(names, vec!["flask".to_string()], "uv pip {flag}");
        }
    }

    #[test]
    fn pnpm_and_yarn_boolean_workspace_flags_keep_the_spec() {
        // pnpm's `-w` (--workspace-root) and yarn's `-W` are boolean —
        // the next token is the package being installed.
        let args = vec!["-w".to_string(), "lodash".to_string()];
        let p = extract_node_positionals(PackageManager::Pnpm, &args);
        assert_eq!(p.specs, vec!["lodash".to_string()]);

        let args = vec!["-W".to_string(), "lodash".to_string()];
        let p = extract_node_positionals(PackageManager::Yarn, &args);
        assert_eq!(p.specs, vec!["lodash".to_string()]);

        // pnpm's `--filter <selector>` does take a value.
        let args = vec![
            "--filter".to_string(),
            "my-app".to_string(),
            "lodash".to_string(),
        ];
        let p = extract_node_positionals(PackageManager::Pnpm, &args);
        assert_eq!(p.specs, vec!["lodash".to_string()]);
    }

    #[test]
    fn bun_install_args_parse_as_npm_specs() {
        let targets = |xs: &[&str]| {
            let args: Vec<String> = xs.iter().map(|s| s.to_string()).collect();
            parse_install_args(PackageManager::Bun, &args)
                .expect("parse")
                .targets
        };
        let t = targets(&["lodash@4.17.20", "-d"]);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].name, "lodash");
        assert!(matches!(&t[0].kind, TargetKind::Npm(NpmSpec::Exact(v)) if v == "4.17.20"));

        let t = targets(&["-D", "@scope/pkg@^1"]);
        assert_eq!(t[0].name, "@scope/pkg");
        assert!(matches!(&t[0].kind, TargetKind::Npm(NpmSpec::Range(r)) if r == "^1"));

        let t = targets(&["-g", "pkg"]);
        assert_eq!(t[0].name, "pkg");
        assert!(matches!(t[0].kind, TargetKind::Npm(NpmSpec::Latest)));

        let t = targets(&["alias@npm:debug@4.3.4"]);
        assert!(matches!(t[0].kind, TargetKind::Unverifiable { .. }));

        for flag in ["--cwd", "-F", "--registry", "--omit"] {
            let t = targets(&[flag, "value", "pkg"]);
            let names: Vec<&str> = t.iter().map(|t| t.name.as_str()).collect();
            assert_eq!(names, ["pkg"], "flag {flag}");
        }
        for flag in [
            "--filter",
            "--libc",
            "--env-file",
            "--minimum-release-age-excludes",
        ] {
            let t = targets(&[flag, "value", "pkg"]);
            let names: Vec<&str> = t.iter().map(|t| t.name.as_str()).collect();
            assert_eq!(names, ["value", "pkg"], "flag {flag}");
        }
    }

    #[test]
    fn uv_add_group_flag_value_is_not_a_spec() {
        let args = vec![
            "--group".to_string(),
            "dev".to_string(),
            "requests".to_string(),
        ];
        let p = extract_node_positionals(PackageManager::Uv, &args);
        assert_eq!(p.specs, vec!["requests".to_string()]);
    }

    #[test]
    fn classify_uv_command_recognizes_install_shapes() {
        assert!(matches!(
            classify_uv_command(&[
                "pip".to_string(),
                "install".to_string(),
                "requests".to_string(),
            ]),
            UvCommand::PipInstall { .. }
        ));
        assert!(matches!(
            classify_uv_command(&["pip".to_string(), "i".to_string()]),
            UvCommand::PipInstall { .. }
        ));
        assert!(matches!(
            classify_uv_command(&["add".to_string(), "django".to_string()]),
            UvCommand::Add { .. }
        ));
        assert_eq!(
            classify_uv_command(&["sync".to_string(), "--extra".to_string(), "dev".to_string()]),
            UvCommand::Sync
        );
        assert_eq!(
            classify_uv_command(&["run".to_string(), "pytest".to_string()]),
            UvCommand::Passthrough
        );
        assert_eq!(
            classify_uv_command(&["lock".to_string()]),
            UvCommand::Passthrough
        );
    }

    #[test]
    fn uv_valued_global_flags_do_not_swallow_the_subcommand() {
        // SECURITY: a valued global flag missing from `takes_value` makes
        // its VALUE classify as the subcommand → silent ungated
        // passthrough. `uv --color always add x` must still gate the add.
        for (flag, value) in [
            ("--color", "always"),
            ("--config-file", "uv.toml"),
            ("--cache-dir", "/tmp/cache"),
            ("--allow-insecure-host", "example.com"),
        ] {
            let cmd = vec![
                flag.to_string(),
                value.to_string(),
                "add".to_string(),
                "requests".to_string(),
            ];
            let sub = uv_subcommand(&cmd);
            assert_eq!(
                sub.first().map(String::as_str),
                Some("add"),
                "{flag} must skip its value, not surface it as the verb"
            );
        }
    }

    #[test]
    fn uv_pip_flags_between_pip_and_verb_still_classify() {
        // `uv pip --quiet install x` is a valid uv invocation; the flag
        // between `pip` and the verb must not push it to Passthrough.
        assert!(matches!(
            classify_uv_command(&[
                "pip".to_string(),
                "--quiet".to_string(),
                "install".to_string(),
                "requests".to_string(),
            ]),
            UvCommand::PipInstall { .. }
        ));
        assert!(matches!(
            classify_uv_command(&[
                "pip".to_string(),
                "--python".to_string(),
                "3.12".to_string(),
                "sync".to_string(),
                "reqs.txt".to_string(),
            ]),
            UvCommand::PipSync { .. }
        ));
    }

    #[test]
    fn uv_add_value_flags_do_not_parse_as_specs() {
        // `uv add --optional cli rich` adds `rich` to the `cli` extra —
        // `cli` is a flag value, not a package (it's a real PyPI name, so
        // misparsing it would false-block or noise the report).
        let p = extract_node_positionals(
            PackageManager::Uv,
            &[
                "--optional".to_string(),
                "cli".to_string(),
                "rich".to_string(),
            ],
        );
        assert_eq!(p.specs, vec!["rich".to_string()]);
    }

    #[test]
    fn yarn_cwd_value_does_not_swallow_the_verb() {
        // SECURITY: yarn-classic's `--cwd <dir>` takes a value; without it
        // in `takes_value` the DIRECTORY becomes the verb and
        // `yarn --cwd packages/app add lodash` execs ungated.
        assert!(takes_value(PackageManager::Yarn, "--cwd"));
    }

    #[test]
    fn uv_add_positionals_parse_as_pypi_specs() {
        let parsed = parse_pypi_positionals_args(&["requests==2.31.0".into()]);
        assert_eq!(parsed.targets.len(), 1);
        assert!(
            matches!(
                &parsed.targets[0].kind,
                TargetKind::Pypi(PypiSpec::Exact(v)) if v == "2.31.0"
            ),
            "uv add targets must parse as PyPI specs, got {:?}",
            parsed.targets[0].kind
        );
    }

    #[test]
    fn uv_add_requirements_flag_tracks_the_file() {
        for args in [
            vec!["-r".to_string(), "reqs.txt".to_string()],
            vec!["--requirements".to_string(), "reqs.txt".to_string()],
            vec!["--requirements=reqs.txt".to_string()],
        ] {
            let p = extract_node_positionals(PackageManager::Uv, &args);
            assert_eq!(
                p.requirements_files,
                vec![PathBuf::from("reqs.txt")],
                "args {args:?}"
            );
            assert!(p.specs.is_empty(), "args {args:?}");
        }
        // `-c constraints.txt` doesn't add packages — value skipped.
        let p = extract_node_positionals(
            PackageManager::Uv,
            &[
                "-c".to_string(),
                "cons.txt".to_string(),
                "flask".to_string(),
            ],
        );
        assert_eq!(p.specs, vec!["flask".to_string()]);
        assert!(p.requirements_files.is_empty());
    }

    #[test]
    fn pypi_name_part_strips_extras_markers_and_operators() {
        assert_eq!(pypi_name_part("requests"), "requests");
        assert_eq!(pypi_name_part("requests[security]==2.31.0"), "requests");
        assert_eq!(pypi_name_part("Flask_Cors>=4.0"), "Flask_Cors");
        assert_eq!(pypi_name_part("pkg; python_version >= \"3.7\""), "pkg");
        assert_eq!(pypi_name_part("pkg ==1.0"), "pkg");
        assert_eq!(pypi_name_part(""), "");
    }

    #[test]
    fn extracts_npm_positionals_after_double_dash() {
        let args = vec![
            "--save-dev".to_string(),
            "--".to_string(),
            "axios".to_string(),
            "--this-is-positional-now".to_string(),
        ];
        let p = extract_node_positionals(PackageManager::Npm, &args);
        assert_eq!(
            p.specs,
            vec!["axios".to_string(), "--this-is-positional-now".to_string()]
        );
    }

    #[test]
    fn npm_tag_flag_changes_bare_spec_resolution() {
        // `--tag beta` (before or after the verb's rest) makes a bare spec
        // resolve the beta dist-tag, not latest. An explicit version wins.
        for args in [
            vec!["--tag".to_string(), "beta".to_string(), "pkg".to_string()],
            vec!["pkg".to_string(), "--tag=beta".to_string()],
        ] {
            let p = parse_install_args(PackageManager::Npm, &args).unwrap();
            assert_eq!(p.targets.len(), 1, "args {args:?}");
            assert!(
                matches!(&p.targets[0].kind, TargetKind::Npm(NpmSpec::Tag(t)) if t == "beta"),
                "bare spec must pick up --tag: {:?}",
                p.targets[0].kind
            );
        }

        // Explicit pin ignores --tag.
        let args = vec![
            "--tag".to_string(),
            "beta".to_string(),
            "pkg@1.0.0".to_string(),
        ];
        let p = parse_install_args(PackageManager::Npm, &args).unwrap();
        assert!(
            matches!(&p.targets[0].kind, TargetKind::Npm(NpmSpec::Exact(v)) if v == "1.0.0"),
            "explicit version must override --tag: {:?}",
            p.targets[0].kind
        );

        // No --tag → bare spec stays latest.
        let args = vec!["pkg".to_string()];
        let p = parse_install_args(PackageManager::Npm, &args).unwrap();
        assert!(matches!(
            &p.targets[0].kind,
            TargetKind::Npm(NpmSpec::Latest)
        ));
    }

    #[test]
    fn npm_tag_flag_is_last_wins_like_npm_config() {
        // npm's config parser is last-wins: `--tag beta --tag canary`
        // installs canary. Gating beta would verdict the wrong release.
        let args = vec![
            "--tag".to_string(),
            "beta".to_string(),
            "pkg".to_string(),
            "--tag=canary".to_string(),
        ];
        let p = parse_install_args(PackageManager::Npm, &args).unwrap();
        assert!(
            matches!(&p.targets[0].kind, TargetKind::Npm(NpmSpec::Tag(t)) if t == "canary"),
            "last --tag must win: {:?}",
            p.targets[0].kind
        );
    }

    #[test]
    fn pip_pre_flag_sets_allow_prerelease() {
        let with = parse_install_args(
            PackageManager::Pip,
            &["--pre".to_string(), "flask".to_string()],
        )
        .unwrap();
        assert!(with.allow_prerelease, "--pre must set allow_prerelease");

        let without = parse_install_args(PackageManager::Pip, &["flask".to_string()]).unwrap();
        assert!(!without.allow_prerelease);
    }

    #[test]
    fn parse_npm_spec_classifies() {
        let cases = vec![
            ("axios", NpmSpec::Latest),
            ("axios@", NpmSpec::Latest),
            ("axios@latest", NpmSpec::Latest),
            ("axios@1.0.0", NpmSpec::Exact("1.0.0".to_string())),
            ("axios@^1.0.0", NpmSpec::Range("^1.0.0".to_string())),
            ("axios@~1.0.0", NpmSpec::Range("~1.0.0".to_string())),
            (
                "axios@>=1.0.0 <2.0.0",
                NpmSpec::Range(">=1.0.0 <2.0.0".to_string()),
            ),
            ("axios@next", NpmSpec::Tag("next".to_string())),
            ("axios@beta", NpmSpec::Tag("beta".to_string())),
            ("@types/node", NpmSpec::Latest),
            ("@types/node@20.10.5", NpmSpec::Exact("20.10.5".to_string())),
            ("@types/node@^20.0.0", NpmSpec::Range("^20.0.0".to_string())),
            ("@types/node@latest", NpmSpec::Latest),
        ];
        for (input, expected) in cases {
            let target = parse_npm_spec(input, None);
            match (&target.kind, &expected) {
                (TargetKind::Npm(actual), expected) => {
                    assert_eq!(actual, expected, "for input '{}'", input);
                }
                _ => panic!("unexpected kind for '{}'", input),
            }
        }
    }

    #[test]
    fn parse_npm_spec_extracts_scoped_names() {
        assert_eq!(parse_npm_spec("@types/node", None).name, "@types/node");
        assert_eq!(
            parse_npm_spec("@types/node@20.10.5", None).name,
            "@types/node"
        );
        assert_eq!(parse_npm_spec("axios@1.2.3", None).name, "axios");
        assert_eq!(parse_npm_spec("axios", None).name, "axios");
    }

    #[test]
    fn parse_npm_spec_skips_unverifiable() {
        let unverifiable = vec![
            "git+https://github.com/x/y.git",
            "git@github.com:x/y.git",
            "github:expressjs/express",
            "https://example.com/pkg.tgz",
            "file:./local-pkg",
            "./local-pkg",
            "../sibling",
            "/abs/path",
            "npm:alias-of-other@1.0.0",
            "workspace:*",
            // GitHub shorthand and bare paths — registry lookups would 404.
            "expressjs/express",
            "user/repo#semver:^1.0.0",
            ".",
            "..",
        ];
        for u in unverifiable {
            let t = parse_npm_spec(u, None);
            assert!(
                matches!(t.kind, TargetKind::Unverifiable { .. }),
                "for '{}'",
                u
            );
        }
        // Scoped names keep their one `/` and stay verifiable.
        assert!(matches!(
            parse_npm_spec("@types/node", None).kind,
            TargetKind::Npm(NpmSpec::Latest)
        ));
    }

    #[test]
    fn parse_npm_spec_coerces_leading_v() {
        // npm installs `pkg@v1.2.3` as 1.2.3; a dist-tag reading would error.
        let t = parse_npm_spec("axios@v1.2.3", None);
        assert!(
            matches!(t.kind, TargetKind::Npm(NpmSpec::Exact(ref v)) if v == "1.2.3"),
            "got {:?}",
            t.kind
        );
        // …but a real tag that merely starts with `v` stays a tag.
        let t = parse_npm_spec("node@v8-canary", None);
        assert!(
            matches!(t.kind, TargetKind::Npm(NpmSpec::Tag(ref s)) if s == "v8-canary"),
            "got {:?}",
            t.kind
        );
    }

    #[test]
    fn parse_pypi_spec_classifies() {
        let cases = vec![
            ("requests", PypiSpec::Latest),
            ("requests==2.31.0", PypiSpec::Exact("2.31.0".to_string())),
            ("requests>=2.0", PypiSpec::Specifier(">=2.0".to_string())),
            ("requests~=2.0", PypiSpec::Specifier("~=2.0".to_string())),
            ("requests<3,>=2", PypiSpec::Specifier("<3,>=2".to_string())),
            ("requests[security]", PypiSpec::Latest),
            (
                "requests[security]==2.31.0",
                PypiSpec::Exact("2.31.0".to_string()),
            ),
        ];
        for (input, expected) in cases {
            let t = parse_pypi_spec(input);
            match (&t.kind, &expected) {
                (TargetKind::Pypi(actual), expected) => {
                    assert_eq!(actual, expected, "for '{}'", input);
                }
                _ => panic!("unexpected kind for '{}'", input),
            }
        }
    }

    #[test]
    fn parse_pypi_spec_strips_extras_and_markers() {
        assert_eq!(
            parse_pypi_spec("requests[security]==2.31.0").name,
            "requests"
        );
        let t = parse_pypi_spec("requests==2.31.0; python_version >= \"3.7\"");
        assert_eq!(t.name, "requests");
        assert!(
            matches!(t.kind, TargetKind::Pypi(PypiSpec::Exact(ref v)) if v == "2.31.0"),
            "env marker must not leak into the spec: {:?}",
            t.kind
        );

        // A marker-only spec must not split inside the marker: the name is
        // `pkg` and the (versionless) spec resolves latest.
        let marker_only = parse_pypi_spec("pkg; python_version >= \"3.7\"");
        assert_eq!(marker_only.name, "pkg");
        assert!(
            matches!(marker_only.kind, TargetKind::Pypi(PypiSpec::Latest)),
            "got {:?}",
            marker_only.kind
        );
    }

    #[test]
    fn parse_pypi_spec_wildcard_pin_is_a_specifier() {
        // `==1.4.*` is a range; matching it as a literal release key would
        // always miss and block.
        let t = parse_pypi_spec("django==4.2.*");
        assert_eq!(t.name, "django");
        assert!(
            matches!(t.kind, TargetKind::Pypi(PypiSpec::Specifier(ref s)) if s == "==4.2.*"),
            "got {:?}",
            t.kind
        );
    }

    #[test]
    fn parse_pypi_spec_direct_reference_and_paths_are_unverifiable() {
        // PEP 508 direct reference, bare dot, and separator-bearing paths
        // must never be looked up (and thus never blocked) as registry names.
        for spec in [
            "requests @ https://files.pythonhosted.org/requests-2.31.0.whl",
            "pkg @ https://example.com/x.whl ; python_version >= \"3.7\"",
            ".",
            "..",
            "sub/dir",
        ] {
            let t = parse_pypi_spec(spec);
            assert!(
                matches!(t.kind, TargetKind::Unverifiable { .. }),
                "for '{}': {:?}",
                spec,
                t.kind
            );
        }
    }

    #[test]
    fn parse_pypi_spec_skips_unverifiable() {
        let unverifiable = vec![
            "git+https://github.com/x/y.git",
            "https://example.com/pkg.tar.gz",
            "./local-pkg",
            "/abs/path",
            "-e ./local",
        ];
        for u in unverifiable {
            let t = parse_pypi_spec(u);
            assert!(
                matches!(t.kind, TargetKind::Unverifiable { .. }),
                "for '{}'",
                u
            );
        }
    }

    #[test]
    fn pip_args_extract_requirements_files() {
        let args = vec![
            "-r".to_string(),
            "reqs.txt".to_string(),
            "requests==2.31.0".to_string(),
            "--requirement=other.txt".to_string(),
            "--constraint".to_string(),
            "constraints.txt".to_string(),
            "--constraint=other-constraints.txt".to_string(),
            "-e".to_string(),
            "./local".to_string(),
        ];
        let p = extract_pip_positionals(PackageManager::Pip, &args).unwrap();
        assert_eq!(
            p.requirements_files,
            vec![PathBuf::from("reqs.txt"), PathBuf::from("other.txt")]
        );
        assert!(p.specs.contains(&"requests==2.31.0".to_string()));
        assert!(p.specs.iter().any(|s| s.starts_with("-e ")));
        assert!(!p.specs.contains(&"constraints.txt".to_string()));
        assert!(!p.specs.contains(&"other-constraints.txt".to_string()));
        assert!(!p
            .requirements_files
            .contains(&PathBuf::from("constraints.txt")));
        assert!(!p
            .requirements_files
            .contains(&PathBuf::from("other-constraints.txt")));
    }

    #[test]
    fn pip_attached_short_options_are_recognized() {
        // pip accepts `-rreqs.txt` (value attached); reading it as a boolean
        // flag would make the install look bare and skip the gate entirely.
        let args = vec![
            "-rreqs.txt".to_string(),
            "-cconstraints.txt".to_string(),
            "-e./local".to_string(),
        ];
        let p = extract_pip_positionals(PackageManager::Pip, &args).unwrap();
        assert_eq!(p.requirements_files, vec![PathBuf::from("reqs.txt")]);
        assert!(p.specs.contains(&"-e ./local".to_string()));
        assert!(!p.specs.contains(&"-cconstraints.txt".to_string()));
    }

    #[test]
    fn pip_value_flag_values_are_not_specs() {
        // A bare-word value of a known value-taking flag must not be
        // verified (or blocked) as a package.
        let args = vec![
            "--platform".to_string(),
            "win_amd64".to_string(),
            "--no-binary".to_string(),
            ":all:".to_string(),
            "--target".to_string(),
            "build".to_string(),
            "requests".to_string(),
        ];
        let p = extract_pip_positionals(PackageManager::Pip, &args).unwrap();
        assert_eq!(p.specs, vec!["requests".to_string()]);
    }

    #[test]
    fn requirements_format_control_scan_follows_includes() {
        // SECURITY: pip applies file-level format-control AFTER CLI flags,
        // so a --no-binary line (even in a nested -r include) defeats the
        // tree pass's trailing --only-binary :all: guard. The scan must
        // find it transitively; option lines that don't touch
        // format-control must not trip it.
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("inner.txt"),
            "# comment\n--no-binary :all:\n",
        )
        .expect("write inner");
        std::fs::write(dir.path().join("outer.txt"), "flask==1.0\n-r inner.txt\n")
            .expect("write outer");
        let (file, directive) =
            requirements_format_control_directive(&[dir.path().join("outer.txt")])
                .expect("directive must be found through the include");
        assert!(file.ends_with("outer.txt") || file.ends_with("inner.txt"));
        assert_eq!(directive, "--no-binary");

        // SECURITY: pip reads nested `-c` constraint includes and applies
        // their format-control too, so a --no-binary hidden behind a `-c`
        // include must also be found transitively.
        std::fs::write(
            dir.path().join("constraint_inner.txt"),
            "# comment\n--no-binary :all:\n",
        )
        .expect("write constraint inner");
        std::fs::write(
            dir.path().join("constraint_outer.txt"),
            "flask==1.0\n-c constraint_inner.txt\n",
        )
        .expect("write constraint outer");
        let (c_file, c_directive) =
            requirements_format_control_directive(&[dir.path().join("constraint_outer.txt")])
                .expect("directive must be found through the -c constraint include");
        assert!(
            c_file.ends_with("constraint_outer.txt") || c_file.ends_with("constraint_inner.txt")
        );
        assert_eq!(c_directive, "--no-binary");

        // Attached `=` form counts too.
        std::fs::write(dir.path().join("eq.txt"), "--only-binary=:none:\n").expect("write eq");
        assert!(requirements_format_control_directive(&[dir.path().join("eq.txt")]).is_some());

        // Non-format-control options don't trip the scan.
        std::fs::write(
            dir.path().join("clean.txt"),
            "flask==1.0\n--prefer-binary\n--hash=sha256:abc\n",
        )
        .expect("write clean");
        assert!(requirements_format_control_directive(&[dir.path().join("clean.txt")]).is_none());

        // A missing file is pip's error to report, not the scan's — it
        // can't hide a directive pip could read (same uid).
        assert!(requirements_format_control_directive(&[dir.path().join("absent.txt")]).is_none());
    }
}
