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
use std::io::Write;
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
/// exists, then commit it. `Err` means no file was changed.
pub fn apply_fix(roots: &[PathBuf], request: &FixRequest) -> Result<AppliedFix, String> {
    let relative = project_relative(&request.file_path)?;
    // The window shows a diff without its control characters, and a terminal
    // draws nothing for a zero-width character and reorders text around a
    // direction mark, so a line added with any of these would write something
    // other than what was shown. The lines a fix keeps or removes are the
    // file's own, and may have them.
    let mut in_hunk = false;
    for (index, line) in request.diff.split('\n').enumerate() {
        in_hunk |= line.starts_with("@@");
        if !in_hunk || !line.starts_with('+') {
            continue;
        }
        let added = line.strip_suffix('\r').unwrap_or(line);
        let unseen = added.chars().find(|character| {
            let invisible = matches!(
                character,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E007F}'
            );
            invisible || (character.is_control() && *character != '\t')
        });
        if let Some(character) = unseen {
            return Err(format!(
                "Refusing to apply this fix: line {} of its diff adds the character U+{:04X}, which does not show on screen.",
                index + 1,
                u32::from(character)
            ));
        }
    }
    let patch = patch::parse(&request.diff).map_err(|e| e.to_string())?;

    for root in roots {
        let Some(file) = file_inside(root, &relative)? else {
            continue;
        };
        let original = fs::read_to_string(&file)
            .map_err(|e| format!("Could not read {}: {}", file.display(), e))?;
        // The first file of that name is the one the fix is for. When the
        // patch does not fit it, a file of the same name under a later root
        // is a different file, and is left alone.
        let fixed = patch::apply(&original, &patch).map_err(|error| {
            format!(
                "{} was not changed: {}. It differs from the code that was scanned; run a new scan to get a fix for the current code.",
                root.join(&relative).display(),
                error
            )
        })?;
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
    Err(format!(
        "{} was not found here. Run corgea interactive from the directory the scan was run in.",
        request.file_path
    ))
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
/// that goes through a symbolic link is an error, not a miss.
fn file_inside(root: &Path, relative: &Path) -> Result<Option<PathBuf>, String> {
    let candidate = root.join(relative);
    if !candidate.is_file() {
        return Ok(None);
    }
    // A link can lead anywhere, git's own hooks included, and the window
    // shows only the path the fix names, not where a link takes it.
    let mut walked = root.to_path_buf();
    for part in relative.components() {
        walked.push(part);
        let is_link =
            fs::symlink_metadata(&walked).is_ok_and(|found| found.file_type().is_symlink());
        if is_link {
            return Err(format!(
                "Refusing to change {}: {} is a symbolic link.",
                candidate.display(),
                walked.display()
            ));
        }
    }
    Ok(Some(candidate))
}

fn write_and_commit(
    file: &Path,
    fixed: &str,
    request: &FixRequest,
) -> Result<CommitOutcome, String> {
    if !request.commit {
        replace_content(file, fixed)?;
        return Ok(CommitOutcome::NotAsked);
    }
    // Asked before the write: afterwards every file looks changed.
    let state = git_state(file);
    replace_content(file, fixed)?;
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

/// Give the file new content in one step: it is written beside the file and
/// moved over it, so a write that fails leaves the file as it was.
fn replace_content(file: &Path, content: &str) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("Could not write {}: {}", file.display(), e);
    let directory = file.parent().unwrap_or(Path::new("."));
    let mut beside = tempfile::NamedTempFile::new_in(directory).map_err(failed)?;
    beside.write_all(content.as_bytes()).map_err(failed)?;
    let permissions = fs::metadata(file).map_err(failed)?.permissions();
    fs::set_permissions(beside.path(), permissions).map_err(failed)?;
    beside.persist(file).map_err(|e| failed(e.error))?;
    Ok(())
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
        let lines = DIFF.lines().count();
        // Added lines that write over themselves, hide in an escape sequence,
        // reorder what is drawn, or draw nothing.
        for (hidden, named) in [
            ("+evil()\r+ fine()\n", "U+000D"),
            ("+a\x1b[2Kb\n", "U+001B"),
            ("+a\x08b\n", "U+0008"),
            ("+a\u{202E}b\n", "U+202E"),
            ("+a\u{200B}b\n", "U+200B"),
            ("+\u{FEFF}a\n", "U+FEFF"),
            ("+a\u{2066}b\n", "U+2066"),
        ] {
            let mut request = request("app/db.py");
            request.diff.push_str(hidden);
            let error = apply_fix(&roots(&dir), &request).unwrap_err();
            // It says which line of the diff, and which character.
            let expected = format!("line {} of its diff adds the character {named}", lines + 1);
            assert!(error.contains(&expected), "{hidden:?}: {error}");
        }
        assert_eq!(
            fs::read_to_string(dir.path().join("app/db.py")).unwrap(),
            FILE
        );
        // Windows line endings and tabs are ordinary.
        let mut request = request("app/db.py");
        request.commit = false;
        request.diff = request.diff.replace('\n', "\r\n").replace("    ", "\t");
        fs::write(dir.path().join("app/db.py"), FILE.replace("    ", "\t")).unwrap();
        apply_fix(&roots(&dir), &request).unwrap();
    }

    #[test]
    fn a_file_with_unseen_characters_of_its_own_can_take_a_fix() {
        // A byte order mark and a form feed in a line the fix keeps, and a
        // zero-width non-joiner in the one it removes.
        let dir = project(false);
        let file = dir.path().join("app/db.py");
        let with_marks = |text: &str| {
            text.replacen("def find", "\u{FEFF}\u{0C}def find", 1)
                .replacen("% name", "%\u{200C} name", 1)
        };
        fs::write(&file, with_marks(FILE)).unwrap();
        let mut request = request("app/db.py");
        request.commit = false;
        request.diff = with_marks(DIFF);
        assert_ne!(request.diff, DIFF);

        apply_fix(&roots(&dir), &request).unwrap();

        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            FIXED.replacen("def find", "\u{FEFF}\u{0C}def find", 1)
        );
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

        assert!(error.contains("is a symbolic link"), "{error}");
        assert_eq!(
            fs::read_to_string(outside.path().join("db.py")).unwrap(),
            FILE
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symlink_into_the_git_directory() {
        let dir = project(true);
        let hook = dir.path().join(".git/hooks/pre-commit");
        fs::write(&hook, FILE).unwrap();
        fs::create_dir(dir.path().join("hooks")).unwrap();
        std::os::unix::fs::symlink(&hook, dir.path().join("hooks/pre-commit")).unwrap();
        // A linked directory on the way to the file is no different.
        std::os::unix::fs::symlink(dir.path().join(".git/hooks"), dir.path().join("linked"))
            .unwrap();

        for path in ["hooks/pre-commit", "linked/pre-commit"] {
            let error = apply_fix(&roots(&dir), &request(path)).unwrap_err();
            assert!(error.contains("is a symbolic link"), "{path}: {error}");
        }
        assert_eq!(fs::read_to_string(&hook).unwrap(), FILE);
    }

    #[test]
    fn a_file_the_patch_does_not_fit_is_not_passed_over_for_one_further_up() {
        // The window was opened in a directory of the repository, and both
        // have a file of this name.
        let dir = project(false);
        let nearer = dir.path().join("crate");
        fs::create_dir_all(nearer.join("app")).unwrap();
        fs::write(nearer.join("app/db.py"), "something else\n").unwrap();
        let roots = vec![nearer.clone(), dir.path().to_path_buf()];

        let error = apply_fix(&roots, &request("app/db.py")).unwrap_err();

        assert!(error.contains("was not changed"), "{error}");
        assert!(error.contains("crate"), "{error}");
        assert_eq!(
            fs::read_to_string(dir.path().join("app/db.py")).unwrap(),
            FILE
        );
        assert_eq!(
            fs::read_to_string(nearer.join("app/db.py")).unwrap(),
            "something else\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_fixed_file_keeps_its_permissions_and_nothing_is_left_beside_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = project(false);
        let file = dir.path().join("app/db.py");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o750)).unwrap();

        apply_fix(&roots(&dir), &request("app/db.py")).unwrap();

        assert_eq!(fs::read_to_string(&file).unwrap(), FIXED);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o750
        );
        let beside: Vec<_> = fs::read_dir(dir.path().join("app"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(beside, ["db.py"]);
    }
}
