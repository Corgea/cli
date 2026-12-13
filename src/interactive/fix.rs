//! Puts a Corgea fix into the working tree and, when the file is under git,
//! commits that one file.
//!
//! The patch comes from the server, so nothing here trusts it further than
//! its own project: the file it names must lie inside one of the given roots,
//! and the patch must fit the file as it is on disk. git itself is run for the
//! commit, not libgit2, so the user's hooks, identity and signing all apply.

use super::patch;
use crate::utils::generic::GIT_LOCAL_ENV_VARS;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixRequest {
    pub issue_id: String,
    /// Where the scan recorded the file, relative to the scanned directory.
    pub file_path: String,
    pub diff: String,
    pub classification: String,
    /// Commit the fixed file when git allows it; false leaves it uncommitted.
    pub commit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    Committed {
        sha: String,
    },
    NotARepository,
    /// The file was fixed and the request was to leave it uncommitted.
    NotAsked,
    /// The file was fixed and no commit was attempted, for this reason.
    Skipped(String),
    /// The file was fixed and `git commit` failed with this output.
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedFix {
    /// The fixed file, relative to the first root when it is under it.
    pub file: PathBuf,
    pub commit: CommitOutcome,
}

/// Apply `request` to its file under the first of `roots` where the file
/// exists and the patch fits, then commit it. `Err` means no file was changed.
pub fn apply_fix(roots: &[PathBuf], request: &FixRequest) -> Result<AppliedFix, String> {
    let relative = project_relative(&request.file_path)?;
    // The window shows a diff without its control characters, so a diff
    // that has any would write something other than what was shown.
    let mut after_carriage_return = false;
    for character in request.diff.chars() {
        let hidden = (character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
            || (after_carriage_return && character != '\n');
        if hidden {
            return Err(
                "Refusing to apply this fix: its diff has control characters in it.".to_string(),
            );
        }
        after_carriage_return = character == '\r';
    }
    let patch = patch::parse(&request.diff).map_err(|e| e.to_string())?;

    let mut first_conflict = None;
    for root in roots {
        let Some(file) = file_inside(root, &relative)? else {
            continue;
        };
        let original = fs::read_to_string(&file)
            .map_err(|e| format!("Could not read {}: {}", file.display(), e))?;
        match patch::apply(&original, &patch) {
            Ok(fixed) => {
                let commit = write_and_commit(&file, &fixed, request)?;
                let shown = if roots.first() == Some(root) {
                    relative
                } else {
                    root.join(&relative)
                };
                return Ok(AppliedFix {
                    file: shown,
                    commit,
                });
            }
            Err(e) => first_conflict = first_conflict.or(Some((root.join(&relative), e))),
        }
    }

    match first_conflict {
        Some((file, error)) => Err(format!(
            "{} was not changed: {}. It differs from the code that was scanned; run a new scan to get a fix for the current code.",
            file.display(),
            error
        )),
        None => Err(format!(
            "{} was not found here. Run corgea interactive from the directory the scan was run in.",
            request.file_path
        )),
    }
}

/// The scan's path for a file, as a path that cannot leave the directory it
/// is joined to.
fn project_relative(path: &str) -> Result<PathBuf, String> {
    let relative = Path::new(path);
    let stays_inside = relative
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
    if path.trim().is_empty() || !stays_inside {
        return Err(format!(
            "Refusing to change '{path}': it is not a path inside the project."
        ));
    }
    // Git runs what its own files tell it to; no fix belongs in them.
    let in_git_directory = relative
        .components()
        .any(|part| part.as_os_str().eq_ignore_ascii_case(".git"));
    if in_git_directory {
        return Err(format!(
            "Refusing to change '{path}': it is inside the .git directory."
        ));
    }
    Ok(relative.to_path_buf())
}

/// The file `relative` names under `root`, or None when there is none. A path
/// that resolves outside `root` through a symlink is an error, not a miss.
fn file_inside(root: &Path, relative: &Path) -> Result<Option<PathBuf>, String> {
    let candidate = root.join(relative);
    if !candidate.is_file() {
        return Ok(None);
    }
    let resolved = fs::canonicalize(&candidate)
        .map_err(|e| format!("Could not resolve {}: {}", candidate.display(), e))?;
    let resolved_root = fs::canonicalize(root)
        .map_err(|e| format!("Could not resolve {}: {}", root.display(), e))?;
    if !resolved.starts_with(&resolved_root) {
        return Err(format!(
            "Refusing to change {}: it links to a file outside the project.",
            candidate.display()
        ));
    }
    Ok(Some(resolved))
}

fn write_and_commit(
    file: &Path,
    fixed: &str,
    request: &FixRequest,
) -> Result<CommitOutcome, String> {
    if !request.commit {
        fs::write(file, fixed).map_err(|e| format!("Could not write {}: {}", file.display(), e))?;
        return Ok(CommitOutcome::NotAsked);
    }
    // Asked before the write: afterwards every file looks changed.
    let state = git_state(file);
    fs::write(file, fixed).map_err(|e| format!("Could not write {}: {}", file.display(), e))?;
    let commit = match state {
        GitState::Clean => commit_file(file, request),
        GitState::NotARepository => CommitOutcome::NotARepository,
        GitState::Untracked => CommitOutcome::Skipped("git does not track this file".to_string()),
        GitState::Changed => CommitOutcome::Skipped(
            "the file already had uncommitted changes, which a commit of it would have included"
                .to_string(),
        ),
        GitState::Unknown(reason) => CommitOutcome::Skipped(reason),
    };
    Ok(commit)
}

enum GitState {
    NotARepository,
    Untracked,
    /// Modified or staged: committing the file would commit that work too.
    Changed,
    Clean,
    Unknown(String),
}

/// git run in the file's directory with the file's name as its only path, so
/// no working directory or repository root has to be worked out. Paths are
/// taken literally: a file name is not a glob.
fn git(file: &Path, args: &[&str]) -> std::io::Result<Output> {
    let mut command = Command::new("git");
    for var in GIT_LOCAL_ENV_VARS {
        command.env_remove(var);
    }
    command
        .arg("--literal-pathspecs")
        .args(args)
        .current_dir(file.parent().unwrap_or(Path::new(".")))
        .stdin(Stdio::null())
        .output()
}

fn file_name(file: &Path) -> &str {
    file.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
}

fn git_state(file: &Path) -> GitState {
    let name = file_name(file);
    let inside = match git(file, &["rev-parse", "--is-inside-work-tree"]) {
        Ok(output) => output.status.success() && output.stdout.starts_with(b"true"),
        Err(e) => return GitState::Unknown(format!("git could not be run ({e})")),
    };
    if !inside {
        return GitState::NotARepository;
    }
    let tracked = git(file, &["ls-files", "--error-unmatch", "--", name])
        .is_ok_and(|output| output.status.success());
    if !tracked {
        return GitState::Untracked;
    }
    match git(file, &["status", "--porcelain", "--", name]) {
        Ok(output) if output.status.success() => {
            if output.stdout.iter().all(u8::is_ascii_whitespace) {
                GitState::Clean
            } else {
                GitState::Changed
            }
        }
        Ok(output) => GitState::Unknown(format!(
            "git status failed: {}",
            brief(&String::from_utf8_lossy(&output.stderr))
        )),
        Err(e) => GitState::Unknown(format!("git could not be run ({e})")),
    }
}

/// Commit the file and nothing else: naming the path makes git leave whatever
/// else is staged out of the commit and still staged after it.
fn commit_file(file: &Path, request: &FixRequest) -> CommitOutcome {
    let subject = format!("Fix {} in {}", request.classification, request.file_path);
    let body = format!(
        "Applied the fix Corgea generated for issue {}.",
        request.issue_id
    );
    let committed = git(
        file,
        &[
            "commit",
            "--quiet",
            "-m",
            &subject,
            "-m",
            &body,
            "--",
            file_name(file),
        ],
    );
    match committed {
        Ok(output) if output.status.success() => {
            let sha = git(file, &["rev-parse", "--short", "HEAD"])
                .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
                .unwrap_or_default();
            CommitOutcome::Committed { sha }
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let said = if stderr.trim().is_empty() {
                stdout
            } else {
                stderr
            };
            CommitOutcome::Failed(brief(&said))
        }
        Err(e) => CommitOutcome::Failed(format!("git could not be run ({e})")),
    }
}

/// What a failed command printed, short enough for a status line.
fn brief(output: &str) -> String {
    const LIMIT: usize = 400;
    let text = output.trim();
    match text.char_indices().nth(LIMIT) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "def find(conn, name):\n    return conn.execute(\"select * from t where n = '%s'\" % name)\n";
    const FIXED: &str =
        "def find(conn, name):\n    return conn.execute(\"select * from t where n = ?\", (name,))\n";
    const DIFF: &str = "diff --git a/app/db.py b/app/db.py\n--- a/app/db.py\n+++ b/app/db.py\n@@ -1,2 +1,2 @@\n def find(conn, name):\n-    return conn.execute(\"select * from t where n = '%s'\" % name)\n+    return conn.execute(\"select * from t where n = ?\", (name,))\n";

    fn request(path: &str) -> FixRequest {
        FixRequest {
            issue_id: "issue-1".to_string(),
            file_path: path.to_string(),
            diff: DIFF.to_string(),
            classification: "SQL Injection".to_string(),
            commit: true,
        }
    }

    fn run_git(root: &Path, args: &[&str]) -> String {
        let mut command = Command::new("git");
        for (name, _) in std::env::vars() {
            if name.starts_with("GIT_") {
                command.env_remove(name);
            }
        }
        let output = command.args(args).current_dir(root).output().unwrap();
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).to_string()
    }

    /// A project with `app/db.py`, committed when `with_git`.
    fn project(with_git: bool) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("app")).unwrap();
        fs::write(dir.path().join("app/db.py"), FILE).unwrap();
        fs::write(dir.path().join("notes.txt"), "one\n").unwrap();
        if with_git {
            run_git(dir.path(), &["init", "--quiet"]);
            run_git(dir.path(), &["config", "user.name", "Test"]);
            run_git(dir.path(), &["config", "user.email", "test@example.com"]);
            run_git(dir.path(), &["config", "commit.gpgsign", "false"]);
            run_git(dir.path(), &["config", "core.hooksPath", ".git/hooks"]);
            run_git(dir.path(), &["add", "."]);
            run_git(dir.path(), &["commit", "--quiet", "-m", "initial"]);
        }
        dir
    }

    fn roots(dir: &tempfile::TempDir) -> Vec<PathBuf> {
        vec![dir.path().to_path_buf()]
    }

    #[test]
    fn commits_the_fixed_file_and_only_it() {
        let dir = project(true);
        // Work the user staged before applying the fix.
        fs::write(dir.path().join("notes.txt"), "one\ntwo\n").unwrap();
        run_git(dir.path(), &["add", "notes.txt"]);

        let applied = apply_fix(&roots(&dir), &request("app/db.py")).unwrap();

        assert_eq!(
            fs::read_to_string(dir.path().join("app/db.py")).unwrap(),
            FIXED
        );
        assert_eq!(applied.file, PathBuf::from("app/db.py"));
        let CommitOutcome::Committed { sha } = &applied.commit else {
            panic!("expected a commit, got {:?}", applied.commit);
        };
        assert!(!sha.is_empty());
        assert_eq!(
            run_git(dir.path(), &["log", "-1", "--format=%s%n%b"]).trim(),
            "Fix SQL Injection in app/db.py\nApplied the fix Corgea generated for issue issue-1."
        );
        assert_eq!(
            run_git(dir.path(), &["show", "--name-only", "--format=", "HEAD"]).trim(),
            "app/db.py"
        );
        assert_eq!(
            run_git(dir.path(), &["status", "--porcelain"]),
            "M  notes.txt\n"
        );
    }

    #[test]
    fn leaves_the_fix_uncommitted_when_asked_to() {
        let dir = project(true);
        let before = run_git(dir.path(), &["rev-parse", "HEAD"]);
        let request = FixRequest {
            commit: false,
            ..request("app/db.py")
        };

        let applied = apply_fix(&roots(&dir), &request).unwrap();

        assert_eq!(applied.commit, CommitOutcome::NotAsked);
        assert_eq!(
            fs::read_to_string(dir.path().join("app/db.py")).unwrap(),
            FIXED
        );
        assert_eq!(run_git(dir.path(), &["rev-parse", "HEAD"]), before);
        assert_eq!(
            run_git(dir.path(), &["status", "--porcelain"]),
            " M app/db.py\n"
        );
    }

    #[test]
    fn fixes_without_committing_a_file_that_had_uncommitted_changes() {
        let dir = project(true);
        fs::write(
            dir.path().join("app/db.py"),
            format!("{FILE}\n# work in progress\n"),
        )
        .unwrap();

        let applied = apply_fix(&roots(&dir), &request("app/db.py")).unwrap();

        assert!(matches!(applied.commit, CommitOutcome::Skipped(_)));
        assert_eq!(
            fs::read_to_string(dir.path().join("app/db.py")).unwrap(),
            format!("{FIXED}\n# work in progress\n")
        );
        assert_eq!(
            run_git(dir.path(), &["log", "--format=%s"]).trim(),
            "initial"
        );
    }

    #[test]
    fn fixes_without_committing_a_file_git_does_not_track() {
        let dir = project(true);
        fs::write(dir.path().join("app/new.py"), FILE).unwrap();

        let applied = apply_fix(&roots(&dir), &request("app/new.py")).unwrap();

        assert_eq!(
            applied.commit,
            CommitOutcome::Skipped("git does not track this file".to_string())
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("app/new.py")).unwrap(),
            FIXED
        );
    }

    #[test]
    fn fixes_a_file_outside_any_repository() {
        let dir = project(false);

        let applied = apply_fix(&roots(&dir), &request("app/db.py")).unwrap();

        assert_eq!(applied.commit, CommitOutcome::NotARepository);
        assert_eq!(
            fs::read_to_string(dir.path().join("app/db.py")).unwrap(),
            FIXED
        );
    }

    #[cfg(unix)]
    #[test]
    fn reports_a_commit_the_repository_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = project(true);
        let hook = dir.path().join(".git/hooks/pre-commit");
        fs::write(&hook, "#!/bin/sh\necho 'lint failed' >&2\nexit 1\n").unwrap();
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();

        let applied = apply_fix(&roots(&dir), &request("app/db.py")).unwrap();

        assert_eq!(
            applied.commit,
            CommitOutcome::Failed("lint failed".to_string())
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("app/db.py")).unwrap(),
            FIXED
        );
    }

    #[test]
    fn leaves_a_file_that_no_longer_matches_untouched() {
        let dir = project(true);
        let edited = FILE.replace("'%s'\" % name", "'{}'\".format(name)");
        fs::write(dir.path().join("app/db.py"), &edited).unwrap();

        let error = apply_fix(&roots(&dir), &request("app/db.py")).unwrap_err();

        assert!(error.contains("was not changed"), "{error}");
        assert!(error.contains("run a new scan"), "{error}");
        assert_eq!(
            fs::read_to_string(dir.path().join("app/db.py")).unwrap(),
            edited
        );
    }

    #[test]
    fn finds_the_file_under_a_later_root() {
        let dir = project(false);
        let nested = dir.path().join("app");
        let mut fix = request("db.py");
        fix.diff = DIFF.replace("app/db.py", "db.py");

        let applied = apply_fix(&[dir.path().to_path_buf(), nested], &fix).unwrap();

        assert_eq!(applied.file, dir.path().join("app").join("db.py"));
        assert_eq!(
            fs::read_to_string(dir.path().join("app/db.py")).unwrap(),
            FIXED
        );
    }

    #[test]
    fn says_when_the_file_is_not_here() {
        let dir = project(false);
        let error = apply_fix(&roots(&dir), &request("lib/missing.py")).unwrap_err();
        assert!(
            error.contains("lib/missing.py was not found here"),
            "{error}"
        );
    }

    #[test]
    fn refuses_paths_that_leave_the_project() {
        let dir = project(false);
        let outside = dir.path().parent().unwrap().join("outside.py");
        for path in ["../outside.py", "app/../../outside.py", "/etc/hosts", ""] {
            let error = apply_fix(&roots(&dir), &request(path)).unwrap_err();
            assert!(
                error.contains("not a path inside the project"),
                "{path}: {error}"
            );
        }
        assert!(!outside.exists());
    }

    #[test]
    fn refuses_a_file_inside_the_git_directory() {
        let dir = project(true);
        for path in [
            ".git/config",
            ".GIT/hooks/pre-commit",
            "vendor/lib/.git/config",
        ] {
            let error = apply_fix(&roots(&dir), &request(path)).unwrap_err();
            assert!(
                error.contains("inside the .git directory"),
                "{path}: {error}"
            );
        }
    }

    #[test]
    fn refuses_a_diff_that_would_not_show_as_it_is() {
        let dir = project(false);
        for hidden in ["+evil()\r+ fine()\n", "+a\x1b[2Kb\n", "+a\x08b\n"] {
            let mut request = request("app/db.py");
            request.diff.push_str(hidden);
            let error = apply_fix(&roots(&dir), &request).unwrap_err();
            assert!(error.contains("control characters"), "{hidden:?}: {error}");
        }
        // Windows line endings and tabs are ordinary.
        let mut request = request("app/db.py");
        request.diff = request.diff.replace('\n', "\r\n");
        if let Err(error) = apply_fix(&roots(&dir), &request) {
            assert!(!error.contains("control characters"), "{error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symlink_that_leaves_the_project() {
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("db.py"), FILE).unwrap();
        let dir = project(false);
        std::os::unix::fs::symlink(outside.path().join("db.py"), dir.path().join("app/link.py"))
            .unwrap();

        let error = apply_fix(&roots(&dir), &request("app/link.py")).unwrap_err();

        assert!(error.contains("outside the project"), "{error}");
        assert_eq!(
            fs::read_to_string(outside.path().join("db.py")).unwrap(),
            FILE
        );
    }
}
