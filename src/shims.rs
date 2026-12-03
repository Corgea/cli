use corgea::precheck::PackageManager;
use std::io::Write;
use std::path::{Path, PathBuf};

const START: &str = "# >>> corgea shims >>>";
const END: &str = "# <<< corgea shims <<<";

const HEADER: &str = "\
# Package managers below run through the Corgea install gate; `command npm` skips it.
# Written by `corgea shims install`; remove with `corgea shims uninstall`.
";

const WARN: &str =
    r"corgea not found at %s or on PATH; running %s ungated, rerun `corgea shims install`\n";

const POSIX_HELPER: &str = r#"function __corgea_shim {
  local c="$1" s="$2" exe={exe}; shift 2
  [ -x "$exe" ] || exe=$(command -v corgea) || :
  if [ -x "$exe" ]; then CORGEA_SHIM="$c" "$exe" "$s" -- "$@"; return; fi
  printf '{warn}' {exe} "$c" >&2
  command "$c" "$@"
}
"#;

const FISH_HELPER: &str = r#"function __corgea_shim --argument-names c s
    set -e argv[1..2]
    set -l exe {exe}
    test -x $exe; or set exe (command -v corgea)
    if test -x "$exe"
        CORGEA_SHIM=$c $exe $s -- $argv
        return $status
    end
    printf '{warn}' {exe} $c >&2
    command $c $argv
end
"#;

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    Zsh,
    Bash,
    Fish,
}

/// (command typed, corgea subcommand, manager it wraps)
fn shims() -> impl Iterator<Item = (&'static str, &'static str, PackageManager)> {
    PackageManager::ALL
        .iter()
        .map(|&m| (m.binary_name(), m.binary_name(), m))
        .chain([
            ("pip3", "pip", PackageManager::Pip),
            ("npx", "npx", PackageManager::Npm),
        ])
}

pub fn is_shim_for(command: &str, manager: PackageManager) -> bool {
    shims().any(|(typed, _, m)| typed == command && m == manager)
}

pub fn install(shell: Option<Shell>) -> Result<String, String> {
    let shell = resolve_shell(shell)?;
    let file = shim_file(shell)?;
    let exe =
        std::env::current_exe().map_err(|e| format!("cannot locate the corgea binary: {e}"))?;
    let exe = exe
        .to_str()
        .ok_or("the corgea binary's path is not valid UTF-8")?;
    let functions = functions(shell, exe);
    let content = match shell {
        Shell::Fish => format!("if status is-interactive\n{functions}end\n"),
        Shell::Zsh | Shell::Bash => {
            with_block(&read(&file)?, &format!("{START}\n{functions}{END}"))?
        }
    };
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    write(&file, &content)?;
    let names = shims()
        .map(|(command, _, _)| command)
        .collect::<Vec<_>>()
        .join(", ");
    let mut message = format!("Added corgea shims for {names} to {}.", file.display());
    message += "\nOpen a new shell to use them. `command npm` skips the gate.";
    if shell == Shell::Bash {
        message += "\nLogin shells read ~/.bash_profile; make sure it sources ~/.bashrc.";
    }
    Ok(message)
}

pub fn uninstall(shell: Option<Shell>) -> Result<String, String> {
    let shell = resolve_shell(shell)?;
    let file = shim_file(shell)?;
    let removed = match shell {
        Shell::Fish => match std::fs::remove_file(&file) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(format!("cannot remove {}: {e}", file.display())),
        },
        Shell::Zsh | Shell::Bash => match without_block(&read(&file)?)? {
            Some(content) => write(&file, &content).map(|()| true)?,
            None => false,
        },
    };
    let file = file.display();
    Ok(if removed {
        format!("Removed corgea shims from {file}. Open a new shell to drop them.")
    } else {
        format!("No corgea shims in {file}; nothing to remove.")
    })
}

fn resolve_shell(shell: Option<Shell>) -> Result<Shell, String> {
    if cfg!(windows) {
        return Err("`corgea shims` supports zsh, bash and fish; Windows is not supported.".into());
    }
    if let Some(shell) = shell {
        return Ok(shell);
    }
    let login = std::env::var("SHELL").unwrap_or_default();
    let name = Path::new(&login)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    <Shell as clap::ValueEnum>::from_str(name, false).map_err(|_| {
        format!("cannot tell your shell from $SHELL ({login:?}); pass --shell zsh, bash or fish")
    })
}

fn shim_file(shell: Shell) -> Result<PathBuf, String> {
    let home = dirs::home_dir().ok_or("cannot find your home directory; set $HOME")?;
    let env_dir = |var| std::env::var_os(var).filter(|v| !v.is_empty());
    Ok(match shell {
        Shell::Zsh => env_dir("ZDOTDIR")
            .map_or(home, PathBuf::from)
            .join(".zshrc"),
        Shell::Bash => home.join(".bashrc"),
        Shell::Fish => env_dir("XDG_CONFIG_HOME")
            .map_or_else(|| home.join(".config"), PathBuf::from)
            .join("fish/conf.d/corgea-shims.fish"),
    })
}

fn read(file: &Path) -> Result<String, String> {
    match std::fs::read_to_string(file) {
        Ok(content) => Ok(content),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("cannot read {}: {e}", file.display())),
    }
}

fn write(file: &Path, content: &str) -> Result<(), String> {
    let target = file.canonicalize().unwrap_or_else(|_| file.to_path_buf());
    let dir = target.parent().unwrap_or(Path::new("."));
    // Random name, O_EXCL, mode 0600, removed on drop if any step fails.
    let written = (|| {
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        if let Ok(meta) = std::fs::metadata(&target) {
            tmp.as_file().set_permissions(meta.permissions())?;
        }
        tmp.write_all(content.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&target).map(drop).map_err(|e| e.error)
    })();
    written.map_err(|e: std::io::Error| format!("cannot write {}: {e}", file.display()))
}

fn functions(shell: Shell, exe: &str) -> String {
    let (helper, exe, line): (_, _, fn(&str, &str) -> String) = match shell {
        Shell::Zsh | Shell::Bash => (
            POSIX_HELPER,
            format!("'{}'", exe.replace('\'', r"'\''")),
            |c, s| format!("function {c} {{ __corgea_shim {c} {s} \"$@\"; }}\n"),
        ),
        Shell::Fish => (
            FISH_HELPER,
            format!("'{}'", exe.replace('\\', r"\\").replace('\'', r"\'")),
            |c, s| format!("function {c}; __corgea_shim {c} {s} $argv; end\n"),
        ),
    };
    let mut text = HEADER.to_string() + &helper.replace("{warn}", WARN).replace("{exe}", &exe);
    text.extend(shims().map(|(typed, subcommand, _)| line(typed, subcommand)));
    text
}

fn block_span(content: &str) -> Result<Option<std::ops::Range<usize>>, String> {
    let mut start = None;
    let mut offset = 0;
    for line in content.split_inclusive('\n') {
        let text = line.strip_suffix('\n').unwrap_or(line);
        match (start, text) {
            (None, START) => start = Some(offset),
            (Some(s), END) => return Ok(Some(s..offset + text.len())),
            _ => {}
        }
        offset += line.len();
    }
    match start {
        Some(_) => Err(format!("`{START}` has no `{END}`; fix the file by hand")),
        None => Ok(None),
    }
}

fn with_block(content: &str, block: &str) -> Result<String, String> {
    Ok(match block_span(content)? {
        Some(span) => format!("{}{block}{}", &content[..span.start], &content[span.end..]),
        None if content.is_empty() || content.ends_with('\n') => format!("{content}{block}\n"),
        None => format!("{content}\n{block}"),
    })
}

fn without_block(content: &str) -> Result<Option<String>, String> {
    let Some(span) = block_span(content)? else {
        return Ok(None);
    };
    let (head, tail) = (&content[..span.start], &content[span.end..]);
    Ok(Some(match tail.strip_prefix('\n') {
        Some(tail) => format!("{head}{tail}"),
        None => head.strip_suffix('\n').unwrap_or(head).to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_round_trips_and_replaces_in_place() {
        let block = format!("{START}\nnew\n{END}");
        let removed = |content: &str| without_block(content).unwrap();
        for original in ["", "a", "a\n", "a\n\n"] {
            let installed = with_block(original, &block).unwrap();
            assert_eq!(removed(&installed).as_deref(), Some(original));
        }
        let middle = format!("a\n{START}\nold\n{END}\nb\n");
        let replaced = with_block(&middle, &block).unwrap();
        assert_eq!(replaced, format!("a\n{block}\nb\n"));
        assert_eq!(removed(&middle).as_deref(), Some("a\nb\n"));
        assert!(without_block(&format!("a\n{START}\nold\n")).is_err());
    }

    #[test]
    fn fish_quotes_a_path_with_spaces_and_quotes_as_one_word() {
        let text = functions(Shell::Fish, r#"/a b/it's "q" \x/corgea"#);
        let want = r#"set -l exe '/a b/it\'s "q" \\x/corgea'"#;
        assert!(text.contains(want), "{text}");
    }
}
