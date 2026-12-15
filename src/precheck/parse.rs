//! Parse install-command argument lists into structured `InstallTarget`s.
//!
//! The goal is to be liberal with valid inputs (real install commands
//! mix flags, package specs, and pass-through args freely) and clear
//! about anything we can't verify (URLs / git / filesystem refs).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::verify_deps::registry::{NpmSpec, PypiSpec};

use super::{InstallTarget, PackageManager, TargetKind};

#[derive(Debug, Default)]
pub struct ParsedInstall {
    pub targets: Vec<InstallTarget>,
    /// `pip install -r foo.txt` — requirements files are only noted
    /// (not verified) by the baseline gate.
    pub requirements_files: Vec<PathBuf>,
    /// `pip install -c constraints.txt` — never targets, but pip reads their
    /// options, so the tree pass scans them with the requirements files.
    pub constraint_files: Vec<PathBuf>,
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
        constraint_files: positionals.constraint_files,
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
    /// The flag at this index may take the next word and hide `pip`'s verb.
    Ambiguous {
        flag: usize,
    },
}

/// Skip leading uv global flags (and their values) to where the uv
/// subcommand starts, so install-shaped commands behind global flags
/// (`uv --project ./app sync`, `uv --quiet add x`) classify as the
/// subcommand instead of falling through to `Passthrough` ungated.
/// `cmd` from uv's subcommand on, past any leading global flags, routed like
/// every other manager (`super::find_subcommand`). `Err` holds the index of a
/// leading flag that may take the next word and hide a gated verb.
pub(super) fn uv_subcommand(cmd: &[String]) -> Result<&[String], usize> {
    match super::find_subcommand(PackageManager::Uv, cmd) {
        super::Route::FlagsOnly => Ok(&[]),
        super::Route::Verb(i) => Ok(&cmd[i..]),
        super::Route::Ambiguous(flag) => Err(flag),
    }
}

pub fn classify_uv_command(cmd: &[String]) -> UvCommand<'_> {
    match cmd.first().map(String::as_str) {
        Some("pip") => {
            // uv accepts flags between `pip` and its verb
            // (`uv pip --quiet install x` is valid) — skip them like
            // `uv_subcommand` does, or the verb lands in Passthrough
            // ungated.
            let rest = match uv_subcommand(&cmd[1..]) {
                Ok(rest) => rest,
                Err(flag) => return UvCommand::Ambiguous { flag: flag + 1 },
            };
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
        constraint_files: Vec::new(),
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

/// The first of `parsed`'s requirements and constraint files, or of the files
/// they include with `-r`/`-c`, that could turn the tree pass's trailing
/// `--only-binary :all:` off, as `(file, reason)`. pip applies these files'
/// options after the command line and accepts any unique abbreviation, so the
/// scan accepts only `SAFE_FILE_OPTIONS` spellings and refuses whatever else it
/// would have to emulate pip 21.2.4 or 26.0.1 to read. With `plain_names` it
/// also refuses `-e` and a requirement [`is_plain_requirement`] rejects, which
/// `pip download` builds to read its metadata.
pub(super) fn unproven_requirements_file(
    parsed: &ParsedInstall,
    plain_names: bool,
) -> Option<(PathBuf, String)> {
    let files = [&parsed.requirements_files[..], &parsed.constraint_files].concat();
    unproven_requirements_file_with(&files, &|name: &str| std::env::var_os(name), plain_names)
}

/// The process environment pip reads `${NAME}` values from.
type Env = dyn Fn(&str) -> Option<OsString>;

/// [`unproven_requirements_file`] over `files`, reading `${NAME}` from `env`.
fn unproven_requirements_file_with(
    files: &[PathBuf],
    env: &Env,
    plain_names: bool,
) -> Option<(PathBuf, String)> {
    let mut seen = std::collections::HashSet::new();
    files
        .iter()
        .try_for_each(|file| {
            scan_requirements_file(file, &abspath(file), env, plain_names, &mut seen)
        })
        .err()
}

/// `Err((file, reason))` for the first file the scan cannot prove safe. pip 21
/// opens `path`; pip 26 joins includes to `text_path`, `path` normalised as text.
fn scan_requirements_file(
    path: &Path,
    text_path: &Path,
    env: &Env,
    plain_names: bool,
    seen: &mut std::collections::HashSet<(Option<PathBuf>, PathBuf)>,
) -> Result<(), (PathBuf, String)> {
    let refuse = |reason: String| (path.to_path_buf(), reason);
    if is_remote(&path.to_string_lossy()) {
        return Err(refuse("a remote file".to_string()));
    }
    let path_for_io = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let base = path_for_io.parent().unwrap_or_else(|| Path::new("."));
    // pip reads the file's includes relative to the directory it named it in.
    if !seen.insert((std::fs::canonicalize(base).ok(), text_path.to_path_buf())) {
        return Ok(());
    }
    let bytes = std::fs::read(&path_for_io).map_err(|e| refuse(format!("cannot read: {e}")))?;
    // Every charset pip may decode with reads these bytes as ASCII.
    bytes
        .split(|b| matches!(b, b'\r' | b'\n'))
        .try_for_each(printable)
        .map_err(refuse)?;
    let text = String::from_utf8_lossy(&bytes);
    // pip honours a PEP 263 coding line among the first two.
    if text
        .split('\n')
        .take(2)
        .any(|line| line.starts_with('#') && (line.contains("coding:") || line.contains("coding=")))
    {
        return Err(refuse("a coding declaration".to_string()));
    }
    for line in pip_logical_lines(&text, env).map_err(refuse)? {
        for include in option_line_includes(&line, plain_names).map_err(refuse)? {
            let nested = if is_remote(include) {
                PathBuf::from(include)
            } else {
                base.join(include)
            };
            let text_nested = abspath(&text_path.with_file_name(include));
            if std::fs::canonicalize(&nested).ok() != std::fs::canonicalize(&text_nested).ok() {
                return Err(refuse(format!("`{include}` climbs out of a symlink")));
            }
            scan_requirements_file(&nested, &text_nested, env, plain_names, seen)?;
        }
    }
    Ok(())
}

/// pip 26's `os.path.abspath`: absolute, with `.` and `..` resolved as text.
fn abspath(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut out = PathBuf::new();
    for part in absolute.components() {
        match part {
            std::path::Component::ParentDir => _ = out.pop(),
            part => out.push(part),
        }
    }
    out
}

/// Refuses any byte of `text` but printable ASCII and tab.
fn printable(text: &[u8]) -> Result<(), String> {
    let bad = text.iter().find(|b| !matches!(b, b' '..=b'~' | b'\t'));
    bad.map_or(Ok(()), |b| {
        Err(format!("byte 0x{b:02x} is not printable ASCII"))
    })
}

/// pip fetches an `http:`, `https:` or `file:` path itself.
fn is_remote(path: &str) -> bool {
    let scheme = path.split_once(':').map_or("", |(scheme, _)| scheme);
    ["http", "https", "file"]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
}

/// The lines pip's `preprocess` yields from ASCII text: split at LF, CRLF and
/// CR, `\` continuations joined, comments stripped, `${NAME}` expanded.
fn pip_logical_lines(text: &str, env: &Env) -> Result<Vec<String>, String> {
    let mut joined = Vec::new();
    let mut continued: Option<String> = None;
    for line in text.replace("\r\n", "\n").split(['\n', '\r']) {
        // A comment line never continues: it ends a join behind a space.
        let comment = line.trim_start_matches([' ', '\t']).starts_with('#');
        if line.ends_with('\\') && !comment {
            continued
                .get_or_insert_with(String::new)
                .push_str(line.trim_matches('\\'));
            continue;
        }
        let mut full = continued.take().unwrap_or_default();
        if comment {
            full.push(' ');
        }
        full.push_str(line);
        joined.push(full);
    }
    joined.extend(continued);
    joined
        .iter()
        .map(|line| line[..comment_start(line).unwrap_or(line.len())].trim())
        .filter(|line| !line.is_empty())
        .map(|line| expand_pip_env_vars(line, env))
        .collect()
}

/// Where pip's `COMMENT_RE` (`(^|\s+)#.*$`) cuts: the first `#` that starts
/// the line or follows whitespace.
fn comment_start(line: &str) -> Option<usize> {
    line.match_indices('#')
        .map(|(i, _)| i)
        .find(|&i| i == 0 || line[..i].ends_with([' ', '\t']))
}

/// pip's `expand_env_variables`: each `${NAME}` (NAME of `A-Z`, `0-9`, `_`)
/// replaced by its set, non-empty value; the result must pass the byte rule.
fn expand_pip_env_vars(line: &str, env: &Env) -> Result<String, String> {
    static VAR: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\$\{([A-Z0-9_]+)\}").expect("valid env var regex")
    });
    let mut expanded = line.to_string();
    for var in VAR.captures_iter(line) {
        if let Some(value) = env(&var[1]).filter(|value| !value.is_empty()) {
            let value = value
                .into_string()
                .map_err(|_| format!("`{}` is not UTF-8", &var[0]))?;
            expanded = expanded.replace(&var[0], &value);
        }
    }
    printable(expanded.as_bytes())?;
    Ok(expanded)
}

/// Requirements-file options that cannot turn binaries back on, spelled as
/// pip 21.2.4 and 26.0.1 both accept them: (short form, long form, takes a
/// value).
const SAFE_FILE_OPTIONS: &[(&str, &str, bool)] = &[
    ("-i", "--index-url", true),
    ("", "--extra-index-url", true),
    ("-f", "--find-links", true),
    ("", "--trusted-host", true),
    ("-r", "--requirement", true),
    ("-c", "--constraint", true),
    ("-e", "--editable", true),
    ("", "--hash", true),
    ("", "--no-index", false),
    ("", "--pre", false),
    ("", "--prefer-binary", false),
    ("", "--require-hashes", false),
];

/// Whether pip reads `requirement` as a package name with optional extras,
/// version specifiers and `;` markers, found on an index, rather than a path,
/// URL or archive file it would build: pip 21.2.4 splits markers at the first
/// `;`, then reads the rest as a path when it has a `/`, `\`, a leading `.`
/// or, once one trailing `[extras]` is stripped, an archive extension: on the
/// whole rest, version included (`evil==1.0.tar.gz`), as in `_strip_extras`
/// and `is_archive_file`. The name alone is held to the same test.
pub(super) fn is_plain_requirement(requirement: &str) -> bool {
    static PLAIN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let spec = r"(===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9.*+!_-]+\s*";
        let name =
            r"(?<name>[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[A-Za-z0-9._,\s-]*\]\s*)?";
        regex::Regex::new(&format!(r"^{name}({spec}(,\s*{spec})*)?$")).expect("valid regex")
    });
    let spec = requirement.split(';').next().unwrap_or(requirement).trim();
    let path = spec
        .strip_suffix(']')
        .and_then(|s| s.rsplit_once('['))
        .filter(|(head, extras)| !head.is_empty() && !extras.is_empty() && !extras.contains(']'))
        .map_or(spec, |(head, _)| head);
    let archive = |s: &str| {
        let s = s.to_ascii_lowercase();
        let archives =
            ".zip .whl .tar.gz .tgz .tar .tar.bz2 .tbz .tar.xz .txz .tlz .tar.lz .tar.lzma";
        archives.split(' ').any(|ext| s.ends_with(ext))
    };
    PLAIN
        .captures(spec)
        .is_some_and(|caps| !archive(&caps["name"]) && !archive(path))
}

/// The `-r`/`-c` files one logical line includes, or why the gate cannot prove
/// its options safe. As in pip's `break_args_options`, the options start at
/// the first space-separated token that starts with `-`. pip shlex-splits
/// them; the gate refuses any quote or backslash instead.
fn option_line_includes(line: &str, plain_names: bool) -> Result<Vec<&str>, String> {
    let (requirement, options) = if line.starts_with('-') {
        ("", line)
    } else if let Some(i) = line.find(" -") {
        line.split_at(i + 1)
    } else {
        (line, "")
    };
    if plain_names && !requirement.is_empty() && !is_plain_requirement(requirement) {
        let requirement = requirement.trim();
        return Err(format!("`{requirement}` is not a plain package name"));
    }
    if options.contains(['\'', '"', '\\']) {
        return Err("quoting or backslash in an option line".to_string());
    }
    let mut tokens = options.split([' ', '\t']).filter(|t| !t.is_empty());
    let mut includes = Vec::new();
    while let Some(token) = tokens.next() {
        if !token.starts_with('-') {
            continue; // a positional, which pip ignores
        }
        let long_form = token.starts_with("--");
        let (name, inline) = match token.split_once('=') {
            Some((name, value)) if long_form => (name, Some(value)),
            _ if !long_form && token.len() > 2 => (&token[..2], Some(&token[2..])),
            _ => (token, None),
        };
        let Some(&(_, long, takes_value)) = SAFE_FILE_OPTIONS
            .iter()
            .find(|(short, long, _)| name == *long || name == *short)
        else {
            return Err(format!("`{token}`: not an option the gate allows"));
        };
        if plain_names && long == "--editable" {
            return Err(format!("`{token}`: pip download would build it"));
        }
        if !takes_value {
            if inline.is_some() {
                return Err(format!("`{token}`: a flag given a value"));
            }
            continue;
        }
        // optparse would take a next token that starts with `-` as the value.
        let Some(value) = inline.or_else(|| tokens.next().filter(|v| !v.starts_with('-'))) else {
            return Err(format!("`{token}`: an option with no value"));
        };
        if matches!(long, "--requirement" | "--constraint") {
            includes.push(value);
        }
    }
    Ok(includes)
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
    constraint_files: Vec<PathBuf>,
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
                out.constraint_files
                    .extend(args.get(i + 1).map(PathBuf::from));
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
        if let Some(path) = attached_short_value(a, "-c") {
            out.constraint_files.push(PathBuf::from(path));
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
        if let Some(rest) = a.strip_prefix("--constraint=") {
            out.constraint_files.push(PathBuf::from(rest));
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

/// What `npm exec` fetches for an argv `parse_exec_args` accepts.
#[derive(Debug, Default, PartialEq)]
pub struct ExecTargets {
    /// The `--package` specs, or else the command.
    pub specs: Vec<String>,
    /// `--key=value` for each flag that picks the registry or the version.
    pub registry_flags: Vec<String>,
    /// The argv as `npm exec` reads it: npx's `-p` is `--package`, and `--`
    /// precedes its command.
    pub argv: Vec<String>,
}

/// npm switches that never take the next token as a value, unless it is
/// `true`, `false` or `null`.
const EXEC_SWITCHES: &str = "-y --yes -q --quiet -s --silent --verbose -d -dd -ddd -v --version -h --help -g --global --ws --workspaces --include-workspace-root --prefer-online --ignore-scripts --foreground-scripts --json --parseable --dry-run --no-install";
/// Value flags that pick the registry or the version npm resolves.
const EXEC_REGISTRY_FLAGS: &str = "--registry --tag --before";
const EXEC_VALUE_FLAGS: &str = "-c --call --loglevel";

fn listed(list: &str, flag: &str) -> bool {
    list.split(' ').any(|k| k == flag)
}

/// Reads an argv that npm and npx read only one way, or names the first token
/// outside it. Before the command: switches, `--`, and value flags whose value
/// is neither empty nor dash-led, as `--k=v` or `--k v` (a scope registry only
/// as `--@scope:registry=v`). npm exec reads flags after the command too.
pub fn parse_exec_args(args: &[String], npx: bool) -> Result<ExecTargets, String> {
    let mut out = ExecTargets::default();
    let mut command = None;
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" || !a.starts_with('-') {
            let at = i + usize::from(a == "--");
            if let (None, Some(c)) = (&command, args.get(at)) {
                if c.is_empty() || c.starts_with('-') || c.contains(char::is_whitespace) {
                    return Err(c.clone());
                }
                command = Some(c.clone());
            }
            if npx || a == "--" {
                break;
            }
            i += 1;
            continue;
        }
        i += 1;
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v)),
            _ => (a.as_str(), None),
        };
        if inline.is_none() && listed(EXEC_SWITCHES, flag) {
            match args.get(i).map(String::as_str) {
                Some("true" | "false" | "null") => return Err(a.clone()),
                _ => continue,
            }
        }
        let package = flag == "--package" || (npx && flag == "-p");
        let scope_registry = flag.starts_with("--@") && flag.ends_with(":registry");
        let registry = (scope_registry && inline.is_some()) || listed(EXEC_REGISTRY_FLAGS, flag);
        if !package && !registry && !listed(EXEC_VALUE_FLAGS, flag) {
            return Err(a.clone());
        }
        let value = inline.unwrap_or_else(|| args.get(i).map_or("", String::as_str));
        i += usize::from(inline.is_none());
        let spaced = (package || value.trim() != value) && value.contains(char::is_whitespace);
        if value.is_empty() || value.starts_with('-') || spaced {
            return Err(a.clone());
        }
        if package {
            out.specs.push(value.to_string());
        }
        if registry {
            out.registry_flags.push(format!("{flag}={value}"));
        }
    }
    if out.specs.is_empty() {
        out.specs.extend(command);
    }
    out.argv = args.to_vec();
    if npx {
        for a in out.argv[..i].iter_mut().filter(|a| *a == "-p") {
            *a = "--package".to_string();
        }
        if args.get(i).is_some_and(|a| a != "--") {
            out.argv.insert(i, "--".to_string());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn exec_grammar_reads_ordinary_usage_as_npm_does() {
        for (npx, args, specs) in [
            (true, &["pkg"][..], &["pkg"][..]),
            (true, &["pkg@1.2.3", "arg", "--flag"], &["pkg@1.2.3"]),
            (true, &["-y", "pkg"], &["pkg"]),
            (true, &["-p", "a", "-p", "b", "cmd"], &["a", "b"]),
            (true, &["--package=a", "cmd"], &["a"]),
            (true, &["-c", "eslint ."], &[]),
            (true, &["--registry=https://r", "pkg"], &["pkg"]),
            (true, &["cmd", "--package=a"], &["cmd"]),
            (false, &["--", "pkg"], &["pkg"]),
            (false, &["--package=a", "--", "cmd"], &["a"]),
            (false, &["cmd", "--package", "a", "arg"], &["a"]),
            (
                false,
                &["--tag", "beta", "--yes", "pkg", "--", "--package=x"],
                &["pkg"],
            ),
        ] {
            let specs = Ok(strings(specs));
            assert_eq!(
                parse_exec_args(&strings(args), npx).map(|t| t.specs),
                specs,
                "{args:?}"
            );
        }
    }

    #[test]
    fn exec_grammar_rejects_any_argv_npm_could_read_another_way() {
        for (npx, args) in [
            (true, &["--tag", "-", "lodash@4.17.20"][..]),
            (
                false,
                &["--no-browser", "--package=semver@1.0.0", "lodash@4.17.20"],
            ),
            (false, &["--yes", "null", "semver@5.7.1", "1.2.3"]),
            (true, &["-y", "true", "pkg"]),
            (true, &["--reg", "https://r", "pkg"]),
            (true, &["--package=", "pkg"]),
            (true, &["-", "pkg"]),
            (true, &["---", "pkg"]),
            (true, &["--yes=pkg"]),
            (true, &["-c", "", "pkg"]),
            (true, &["--@a:registry", "https://r", "pkg"]),
            (true, &["--package"]),
            (true, &[""]),
            (false, &[" pkg"]),
            (true, &["-p", "a\t", "cmd"]),
            (false, &["--", "-y"]),
            (false, &["-p", "pkg"]),
            (false, &["cmd", "--fix"]),
            (true, &["--prefix", "/tmp/evil", "pkg"]),
            (true, &["--offline", "--cache=c", "pkg"]),
            (false, &["--prefer-offline", "pkg"]),
            (true, &["--userconfig", "rc", "pkg"]),
            (false, &["--globalconfig=rc", "pkg"]),
            (true, &["--legacy-peer-deps", "pkg"]),
            (false, &["-f", "pkg"]),
            (true, &["--force", "pkg"]),
            (true, &["-p", "safe evil", "cmd"]),
            (false, &["safe evil"]),
        ] {
            assert!(parse_exec_args(&strings(args), npx).is_err(), "{args:?}");
        }
    }

    #[test]
    fn exec_grammar_gives_the_npm_exec_argv_and_registry_flags() {
        let npx = strings(&["-y", "-p", "a", "--tag", "t", "cmd", "-p"]);
        let exec = strings(&["-y", "--package", "a", "--tag", "t", "--", "cmd", "-p"]);
        assert_eq!(parse_exec_args(&npx, true).unwrap().argv, exec);
        let args = strings(&["--", "cmd", "-y"]);
        assert_eq!(parse_exec_args(&args, true).unwrap().argv, args);
        let args = strings(&[
            "--@a:registry=https://r",
            "--loglevel",
            "warn",
            "--before",
            "b",
            "x",
        ]);
        assert_eq!(
            parse_exec_args(&args, false).unwrap().registry_flags,
            strings(&["--@a:registry=https://r", "--before=b"])
        );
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
            let sub = uv_subcommand(&cmd).unwrap();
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
        let constraints = ["constraints.txt", "other-constraints.txt"].map(PathBuf::from);
        assert_eq!(p.constraint_files, constraints);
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

    /// Scans `body` as `r.txt` beside `ok.txt` (plain), `evil.txt` (`--no-binary`),
    /// `nest.txt` (`-r ok.txt`), `c.txt` (a direct reference), `link` (to `other/deep`)
    /// and `other/` holding a plain `evil.txt`, an evil `ok.txt`, `up.txt`
    /// (`-r ../ok.txt`) and a link to `../nest.txt`.
    fn scan(body: &[u8]) -> Option<String> {
        scan_with(body, false)
    }

    fn scan_with(body: &[u8], plain_names: bool) -> Option<String> {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("other/deep")).expect("mkdir");
        let files: [(&str, &[u8]); 8] = [
            ("r.txt", body),
            ("ok.txt", b"pkg\n"),
            ("evil.txt", b"--no-binary=:all:\n"),
            ("nest.txt", b"-r ok.txt\n"),
            ("c.txt", b"pkg @ file:///src/pkg\n"),
            ("other/evil.txt", b"pkg\n"),
            ("other/ok.txt", b"--no-binary=:all:\n"),
            ("other/up.txt", b"-r ../ok.txt\n"),
        ];
        for (name, body) in files {
            std::fs::write(dir.path().join(name), body).expect("write requirements file");
        }
        #[cfg(unix)]
        for (link, target) in [("link", "other/deep"), ("other/nest.txt", "../nest.txt")] {
            std::os::unix::fs::symlink(target, dir.path().join(link)).expect("symlink");
        }
        let env = |name: &str| match name {
            "OPT" => Some("--no-binary=pkg".into()),
            "NL" => Some("x\n--no-binary=:all:".into()),
            "TOKEN" => Some("s3cret".into()),
            #[cfg(unix)]
            "BAD" => Some(std::os::unix::ffi::OsStringExt::from_vec(vec![0xff])),
            _ => None,
        };
        let files = [dir.path().join("r.txt")];
        unproven_requirements_file_with(&files, &env, plain_names).map(|(_, r)| r)
    }

    #[test]
    fn requirements_file_scan_refuses_only_what_it_cannot_prove_safe() {
        // SECURITY: pip applies a requirements or constraint file's
        // `--no-binary`/`--only-binary`, or on pip <= 23.0 a requirement
        // line's build option, after the command line, so it beats the tree
        // pass's trailing `--only-binary :all:` and builds sdists.
        let rows: &[(&[u8], &str)] = &[
            (b"--no-binary=:all:\n", "`--no-binary=:all:`"),
            (b"--only-binary :none:\n", "`--only-binary`"),
            (b"--no-bin=pkg\n", "`--no-bin=pkg`"),
            (b"pkg --global-option=--quiet\n", "`--global-option"),
            (b"pkg --install-opt=x\n", "`--install-opt=x`"),
            (b"-i 'https://x' --no-binary=x\n", "quoting"),
            (b"-i https://x\\y\n", "backslash"),
            (b"--index=https://x\n", "`--index=https://x`"),
            (b"--pre=x\n", "`--pre=x`"),
            (b"-r --no-binary=:all:\n", "no value"),
            (b"pkg \\\n--no-binary=:all:\n", "`--no-binary"),
            (b"  \\\n--no-binary=:all:\n", "`--no-binary"),
            (b"pkg\r--no-binary=:all:\n", "`--no-binary"),
            (b"pkg\x0b--no-binary=:all:\n", "byte 0x0b"),
            ("# \u{2028}--no-binary=:all:\n".as_bytes(), "byte 0xe2"),
            (b"\xef\xbb\xbf--no-bin=x\n", "byte 0xef"),
            (b"\xff\xfe-\x00\n\x00", "byte 0xff"),
            (b"# -*- coding: latin-1 -*-\npkg\n", "coding declaration"),
            (b"${OPT}\n", "`--no-binary=pkg`"),
            (b"-i ${NL}\n", "byte 0x0a"),
            (b"-i ${BAD}\n", "not UTF-8"),
            (b"-r https://example.com/r.txt\n", "remote"),
            (b"-r absent.txt\n", "cannot read"),
            (b"--req=ok.txt\n", "`--req=ok.txt`"),
            (b"pkg\n-c nest.txt\n-c evil.txt\n", "`--no-binary"),
            (b"-r link/../evil.txt\n", "symlink"),
            (b"-r nest.txt\n-r other/nest.txt\n", "`--no-binary"),
            // An empty needle: the scan must accept the file.
            (b"# pinned\nflask==1.0  # web\nrequests>=2,<3\n", ""),
            (b"pkg ; python_version < \"3.8\" --hash=sha256:aa\n", ""),
            // pip-compile output
            (b"#\n# autogenerated by pip-compile\ndjango==4.2.1 \\\n    --hash=sha256:aa \\\n    \
              --hash=sha256:bb\n    # via -r requirements.in\n", ""),
            (b"flask==1.0\r\n-e ./local\r\n-e .\r\n", ""),
            (b"--index-url https://${TOKEN}@example.com/simple\n-i https://x\n--no-index\n\
              --extra-index-url https://x\n--trusted-host x\n-f ./w\n--find-links=./w\n--pre\n\
              --prefer-binary\n--require-hashes\n", ""),
            (b"-r nest.txt\n-c ok.txt\n-rok.txt\n--constraint=ok.txt\n--requirement ok.txt\n", ""),
            (b"-r r.txt\npkg\n", ""),
            (b"-r other/up.txt\n", ""),
            (b"pkg # note \\\n--no-binary=:all:\n", ""),
        ];
        let misses: Vec<String> = rows
            .iter()
            .filter_map(|(body, needle)| {
                let reason = scan(body);
                let expected = match &reason {
                    None => needle.is_empty(),
                    Some(r) => !needle.is_empty() && r.contains(needle),
                };
                (!expected).then(|| format!("{:?} -> {reason:?}", String::from_utf8_lossy(body)))
            })
            .collect();
        assert!(misses.is_empty(), "{}", misses.join("\n"));
    }

    #[test]
    fn download_scan_takes_only_plain_package_names() {
        // pip download builds a path, URL, archive or `-e` requirement to read
        // its metadata; the dry-run scan leaves those to the dry-run.
        let built: [&[u8]; 13] = [
            b"./local/pkg\n",
            b"local/pkg\n",
            b"pkg-1.0.tar.gz\n",
            b"Pkg-1.0.TAR.GZ[extra] ; python_version >= \"3\"\n",
            // pip reads the whole line, version included, as a file name.
            b"evil==1.0.tar.gz\n",
            b"pkg>=1.zip\n",
            b"pkg===1.0.tar\n",
            b"pkg[x]==1.0.tgz\n",
            b"pkg==1.0+x.tar.gz ; python_version >= \"3\"\n",
            b"-e ./local\n",
            b"pkg @ https://example.com/pkg-1.0.zip\n",
            b"git+https://example.com/pkg.git#egg=pkg\n",
            b"pkg\n-c c.txt\n",
        ];
        for body in built {
            let text = String::from_utf8_lossy(body);
            assert!(scan_with(body, true).is_some(), "{text:?} must be refused");
            assert_eq!(scan(body), None, "{text:?} passes the dry-run scan");
        }
        let plain = b"pkg\npkg==1.0\nPkg_2.x[a, b] >=1.0, <2 ; python_version >= \"3\"\n\
            pkg3 --hash=sha256:aa\nbackports.zipfile\n-r ok.txt\n-c nest.txt\n";
        assert_eq!(scan_with(plain, true), None);
    }
}
