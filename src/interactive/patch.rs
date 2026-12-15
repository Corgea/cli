//! Reads the unified diff Corgea stores for a fix and applies it to the text
//! of the file it was made for.
//!
//! The server produces these with `git diff --no-index` over one file, so the
//! reader accepts exactly that: optional `diff --git`/`index`/`---`/`+++`
//! headers followed by `@@` hunks for a single file. A hunk is placed where
//! its context and removed lines match the file exactly, at the line it names
//! or at the one other place they occur, and nowhere when they occur in none
//! or in several.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HunkLine {
    Context(String),
    Remove(String),
    Add(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hunk {
    /// Line of the old file the hunk starts at, 1-based. 0 when the old side
    /// is empty.
    pub old_start: usize,
    pub lines: Vec<HunkLine>,
}

impl Hunk {
    fn old_lines(&self) -> Vec<&str> {
        self.lines
            .iter()
            .filter_map(|line| match line {
                HunkLine::Context(text) | HunkLine::Remove(text) => Some(text.as_str()),
                HunkLine::Add(_) => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Patch {
    pub hunks: Vec<Hunk>,
    /// `\ No newline at end of file` followed a removed line.
    old_lacks_final_newline: bool,
    /// The same marker followed an added or context line.
    new_lacks_final_newline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchError {
    /// The text is not a single-file unified diff.
    Malformed(String),
    /// A hunk's context or removed lines are not in the file.
    Conflict { hunk: usize, old_start: usize },
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => {
                write!(f, "the fix is not a patch this CLI can read: {reason}")
            }
            Self::Conflict { hunk, old_start } => write!(
                f,
                "change {hunk} of the fix (near line {old_start}) does not match the file"
            ),
        }
    }
}

fn malformed(reason: impl Into<String>) -> PatchError {
    PatchError::Malformed(reason.into())
}

/// `@@ -12,7 +12,9 @@ fn name()` as (old start, old count, new count). A count
/// left out of the header is 1.
fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize)> {
    let ranges = line.strip_prefix("@@ -")?;
    let (ranges, _) = ranges.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    let range = |text: &str| -> Option<(usize, usize)> {
        match text.split_once(',') {
            Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
            None => Some((text.parse().ok()?, 1)),
        }
    };
    let (old_start, old_count) = range(old)?;
    let (_, new_count) = range(new)?;
    Some((old_start, old_count, new_count))
}

/// The content of a diff line: the text after its one-character prefix.
fn line_text(line: &str) -> String {
    line.get(1..).unwrap_or("").to_string()
}

pub fn parse(diff: &str) -> Result<Patch, PatchError> {
    let mut hunks = Vec::new();
    let mut old_lacks_final_newline = false;
    let mut new_lacks_final_newline = false;
    let mut lines = diff.split('\n').peekable();
    let mut file_headers = 0;

    while let Some(line) = lines.next() {
        if line.starts_with("diff --git ") {
            file_headers += 1;
            if file_headers > 1 {
                return Err(malformed("it changes more than one file"));
            }
            continue;
        }
        if !line.starts_with("@@") {
            // Headers come before the first hunk. After a hunk only blank
            // lines may follow: anything else is a line its counts did not
            // cover, or the start of another file's diff, and applying the
            // rest would write something other than the diff that was shown.
            if !hunks.is_empty() && !line.trim().is_empty() {
                return Err(malformed(format!("unexpected line after a hunk: '{line}'")));
            }
            continue;
        }
        let (old_start, mut old_left, mut new_left) = parse_hunk_header(line)
            .ok_or_else(|| malformed(format!("unreadable hunk header '{line}'")))?;
        let mut hunk_lines = Vec::new();
        // The counts in the header, not the prefixes, say where the hunk
        // ends: a removed line of `-- x` reads `--- x`, like a file header.
        while old_left > 0 || new_left > 0 {
            let Some(body) = lines.next() else {
                return Err(malformed("a hunk ends before its line counts are met"));
            };
            // The diff of a CRLF file carries the carriage returns; lines are
            // compared without them.
            let body = body.strip_suffix('\r').unwrap_or(body);
            match body.chars().next() {
                Some('-') if old_left > 0 => {
                    old_left -= 1;
                    hunk_lines.push(HunkLine::Remove(line_text(body)));
                }
                Some('+') if new_left > 0 => {
                    new_left -= 1;
                    hunk_lines.push(HunkLine::Add(line_text(body)));
                }
                // A blank context line whose single space was trimmed away
                // arrives as an empty line.
                Some(' ') | None if old_left > 0 && new_left > 0 => {
                    old_left -= 1;
                    new_left -= 1;
                    hunk_lines.push(HunkLine::Context(line_text(body)));
                }
                Some('\\') => note_missing_newline(
                    hunk_lines.last(),
                    &mut old_lacks_final_newline,
                    &mut new_lacks_final_newline,
                ),
                _ => return Err(malformed(format!("unexpected line in a hunk: '{body}'"))),
            }
        }
        if lines.peek().is_some_and(|next| next.starts_with('\\')) {
            lines.next();
            note_missing_newline(
                hunk_lines.last(),
                &mut old_lacks_final_newline,
                &mut new_lacks_final_newline,
            );
        }
        hunks.push(Hunk {
            old_start,
            lines: hunk_lines,
        });
    }

    if hunks.is_empty() {
        return Err(malformed("it has no changes"));
    }
    Ok(Patch {
        hunks,
        old_lacks_final_newline,
        new_lacks_final_newline,
    })
}

/// `\ No newline at end of file` describes the line right before it.
fn note_missing_newline(previous: Option<&HunkLine>, old: &mut bool, new: &mut bool) {
    match previous {
        Some(HunkLine::Remove(_)) => *old = true,
        Some(HunkLine::Add(_)) => *new = true,
        Some(HunkLine::Context(_)) => {
            *old = true;
            *new = true;
        }
        None => {}
    }
}

/// One line of a file and the line ending it had, so a file's own endings
/// survive the edit.
struct FileLine<'a> {
    text: &'a str,
    ending: &'a str,
}

fn split_lines(content: &str) -> Vec<FileLine<'_>> {
    content
        .split_inclusive('\n')
        .map(|piece| {
            if let Some(text) = piece.strip_suffix("\r\n") {
                FileLine {
                    text,
                    ending: "\r\n",
                }
            } else if let Some(text) = piece.strip_suffix('\n') {
                FileLine { text, ending: "\n" }
            } else {
                FileLine {
                    text: piece,
                    ending: "",
                }
            }
        })
        .collect()
}

/// Where `wanted` occurs in `lines` at or after `from`: at `target` when it is
/// there, and otherwise at the one other place it occurs. None when it occurs
/// nowhere, and when it occurs in several places away from `target`, where
/// nothing says which of them was meant.
fn locate(lines: &[FileLine], wanted: &[&str], from: usize, target: usize) -> Option<usize> {
    let last_start = lines.len().checked_sub(wanted.len())?;
    let matches_at = |start: usize| {
        wanted
            .iter()
            .zip(&lines[start..])
            .all(|(want, have)| *want == have.text)
    };
    if (from..=last_start).contains(&target) && matches_at(target) {
        return Some(target);
    }
    let mut elsewhere = (from..=last_start).filter(|start| matches_at(*start));
    let only = elsewhere.next()?;
    elsewhere.next().is_none().then_some(only)
}

/// The file's content with the patch applied, or the first hunk that does not
/// fit. Lines the patch leaves alone keep their bytes, line endings included;
/// added lines take the ending the file's first line has.
pub fn apply(original: &str, patch: &Patch) -> Result<String, PatchError> {
    let lines = split_lines(original);
    let file_ending = match lines.first() {
        Some(line) if !line.ending.is_empty() => line.ending,
        _ => "\n",
    };
    let had_final_newline = lines.last().is_none_or(|line| !line.ending.is_empty());

    let mut result: Vec<(&str, &str)> = Vec::with_capacity(lines.len());
    let mut consumed = 0;
    // How far the previous hunk landed from the line it named: the next one
    // has most likely moved by the same amount.
    let mut drift: isize = 0;

    for (index, hunk) in patch.hunks.iter().enumerate() {
        let wanted = hunk.old_lines();
        // A hunk with an old side starts at the line it names; one without
        // (an insertion with no context) goes after it.
        let named = if wanted.is_empty() {
            hunk.old_start
        } else {
            hunk.old_start.saturating_sub(1)
        };
        let target = named.saturating_add_signed(drift);
        let start = locate(&lines, &wanted, consumed, target).ok_or(PatchError::Conflict {
            hunk: index + 1,
            old_start: hunk.old_start,
        })?;
        drift = start as isize - named as isize;

        result.extend(lines[consumed..start].iter().map(|l| (l.text, l.ending)));
        let mut at = start;
        for line in &hunk.lines {
            match line {
                HunkLine::Context(_) => {
                    result.push((lines[at].text, lines[at].ending));
                    at += 1;
                }
                HunkLine::Remove(_) => at += 1,
                HunkLine::Add(text) => result.push((text.as_str(), file_ending)),
            }
        }
        consumed = at;
    }
    result.extend(lines[consumed..].iter().map(|l| (l.text, l.ending)));

    let ends_with_newline = if patch.new_lacks_final_newline {
        false
    } else if patch.old_lacks_final_newline {
        true
    } else {
        had_final_newline
    };
    let last = result.len().saturating_sub(1);
    let mut patched = String::with_capacity(original.len());
    for (index, (text, ending)) in result.into_iter().enumerate() {
        patched.push_str(text);
        if index < last {
            // A line that used to be the unterminated last one may now have
            // lines after it.
            patched.push_str(if ending.is_empty() {
                file_ending
            } else {
                ending
            });
        } else if ends_with_newline {
            patched.push_str(if ending.is_empty() {
                file_ending
            } else {
                ending
            });
        }
    }
    Ok(patched)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIFF: &str = "diff --git a/app/db.py b/app/db.py
index 1c2d3e4..5f6a7b8 100644
--- a/app/db.py
+++ b/app/db.py
@@ -2,5 +2,5 @@ import sqlite3

 def find_user(conn, name):
     cursor = conn.cursor()
-    cursor.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)
+    cursor.execute(\"SELECT * FROM users WHERE name = ?\", (name,))
     return cursor.fetchone()
";

    const FILE: &str = "import sqlite3

def find_user(conn, name):
    cursor = conn.cursor()
    cursor.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)
    return cursor.fetchone()
";

    const FIXED: &str = "import sqlite3

def find_user(conn, name):
    cursor = conn.cursor()
    cursor.execute(\"SELECT * FROM users WHERE name = ?\", (name,))
    return cursor.fetchone()
";

    fn apply_diff(file: &str, diff: &str) -> Result<String, PatchError> {
        apply(file, &parse(diff).unwrap())
    }

    #[test]
    fn applies_a_git_diff_where_it_names() {
        assert_eq!(apply_diff(FILE, DIFF).unwrap(), FIXED);
    }

    #[test]
    fn follows_the_code_when_lines_were_added_above_it() {
        let moved = format!("# a comment\n# another\n{FILE}");
        assert_eq!(
            apply_diff(&moved, DIFF).unwrap(),
            format!("# a comment\n# another\n{FIXED}")
        );
    }

    #[test]
    fn refuses_a_diff_with_lines_its_hunks_do_not_account_for() {
        // One added line more than the hunk's counts say.
        let miscounted = "@@ -1,2 +1,2 @@\n safe();\n-vuln();\n+fixed();\n+extra();\n";
        assert!(matches!(parse(miscounted), Err(PatchError::Malformed(_))));
        // A second file's diff, without a `diff --git` line to announce it.
        let two_files = "--- a/one.py\n+++ b/one.py\n@@ -1 +1 @@\n-a\n+b\n--- a/two.py\n+++ b/two.py\n@@ -1 +1 @@\n-c\n+d\n";
        assert!(matches!(parse(two_files), Err(PatchError::Malformed(_))));
        // Blank lines after the last hunk, and Windows line endings, are fine.
        assert!(parse("@@ -1 +1 @@\n-a\n+b\n\n\n").is_ok());
        assert!(parse("@@ -1 +1 @@\r\n-a\r\n+b\r\n\r\n").is_ok());
        assert!(parse("@@ -1 +1 @@\n-a\n+b\n\\ No newline at end of file\n").is_ok());
    }

    #[test]
    fn does_not_choose_between_two_places_the_code_could_have_moved_to() {
        let diff = "@@ -1,2 +1,2 @@\n safe();\n-vuln();\n+fixed();\n";
        // The lines the hunk names were edited, and what it looks for is
        // further down, once.
        let once = "safe();\nalready_fixed();\nsafe();\nvuln();\n";
        assert_eq!(
            apply_diff(once, diff).unwrap(),
            "safe();\nalready_fixed();\nsafe();\nfixed();\n"
        );
        // Twice: nothing says which of the two the fix was made for.
        let twice = format!("{once}safe();\nvuln();\n");
        assert!(matches!(
            apply_diff(&twice, diff),
            Err(PatchError::Conflict { hunk: 1, .. })
        ));
        // At the line it names, a second copy further down changes nothing.
        let named = "safe();\nvuln();\nsafe();\nvuln();\n";
        assert_eq!(
            apply_diff(named, diff).unwrap(),
            "safe();\nfixed();\nsafe();\nvuln();\n"
        );
    }

    #[test]
    fn follows_the_code_when_lines_were_removed_above_it() {
        let diff = DIFF.replace("@@ -2,5 +2,5 @@", "@@ -40,5 +40,5 @@");
        assert_eq!(apply_diff(FILE, &diff).unwrap(), FIXED);
    }

    #[test]
    fn refuses_a_file_whose_flagged_line_changed() {
        let edited = FILE.replace("'%s'\" % name", "'{}'\".format(name)");
        assert_eq!(
            apply_diff(&edited, DIFF),
            Err(PatchError::Conflict {
                hunk: 1,
                old_start: 2
            })
        );
    }

    #[test]
    fn refuses_a_fix_that_is_already_applied() {
        assert!(matches!(
            apply_diff(FIXED, DIFF),
            Err(PatchError::Conflict { .. })
        ));
    }

    #[test]
    fn keeps_crlf_line_endings() {
        let crlf_file = FILE.replace('\n', "\r\n");
        assert_eq!(
            apply_diff(&crlf_file, DIFF).unwrap(),
            FIXED.replace('\n', "\r\n")
        );
        // The diff of a CRLF file carries the carriage returns too.
        let crlf_diff = DIFF.replace('\n', "\r\n");
        assert_eq!(
            apply_diff(&crlf_file, &crlf_diff).unwrap(),
            FIXED.replace('\n', "\r\n")
        );
    }

    #[test]
    fn applies_several_hunks_in_order() {
        let file = "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl\n";
        let diff = "--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n@@ -10,3 +10,4 @@\n j\n k\n+K2\n l\n";
        assert_eq!(
            apply_diff(file, diff).unwrap(),
            "a\nB\nc\nd\ne\nf\ng\nh\ni\nj\nk\nK2\nl\n"
        );
    }

    #[test]
    fn a_second_hunk_never_lands_before_the_first() {
        // Both hunks' old lines occur at the top; the second must not reuse them.
        let file = "x\ny\nx\ny\n";
        let diff = "@@ -1,2 +1,2 @@\n x\n-y\n+Y\n@@ -3,2 +3,2 @@\n x\n-y\n+Z\n";
        assert_eq!(apply_diff(file, diff).unwrap(), "x\nY\nx\nZ\n");
    }

    #[test]
    fn adds_the_final_newline_the_old_file_lacked() {
        let diff = "@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n";
        assert_eq!(apply_diff("a\nb", diff).unwrap(), "a\nc\n");
    }

    #[test]
    fn drops_the_final_newline_the_new_file_lacks() {
        let diff = "@@ -1,2 +1,2 @@\n a\n-b\n+c\n\\ No newline at end of file\n";
        assert_eq!(apply_diff("a\nb\n", diff).unwrap(), "a\nc");
    }

    #[test]
    fn leaves_a_missing_final_newline_alone_when_the_end_is_untouched() {
        let diff = "@@ -1,2 +1,2 @@\n-a\n+A\n b\n";
        assert_eq!(apply_diff("a\nb\nc", diff).unwrap(), "A\nb\nc");
    }

    #[test]
    fn appends_after_an_unterminated_last_line() {
        let diff =
            "@@ -1,2 +1,3 @@\n a\n-b\n\\ No newline at end of file\n+b\n+c\n\\ No newline at end of file\n";
        assert_eq!(apply_diff("a\nb", diff).unwrap(), "a\nb\nc");
    }

    #[test]
    fn fills_an_empty_file() {
        let diff = "--- a/x\n+++ b/x\n@@ -0,0 +1,2 @@\n+one\n+two\n";
        assert_eq!(apply_diff("", diff).unwrap(), "one\ntwo\n");
    }

    #[test]
    fn reads_a_removed_line_that_looks_like_a_file_header() {
        let diff = "--- a/q.sql\n+++ b/q.sql\n@@ -1,2 +1,2 @@\n--- old comment\n+-- new comment\n select 1;\n";
        assert_eq!(
            apply_diff("-- old comment\nselect 1;\n", diff).unwrap(),
            "-- new comment\nselect 1;\n"
        );
    }

    #[test]
    fn reads_a_blank_context_line_without_its_space() {
        let diff = "@@ -1,3 +1,3 @@\n a\n\n-b\n+c\n";
        assert_eq!(apply_diff("a\n\nb\n", diff).unwrap(), "a\n\nc\n");
    }

    #[test]
    fn rejects_text_that_is_not_a_patch() {
        assert!(matches!(parse(""), Err(PatchError::Malformed(_))));
        assert!(matches!(
            parse("just some words\n"),
            Err(PatchError::Malformed(_))
        ));
        assert!(matches!(
            parse("@@ nonsense @@\n a\n"),
            Err(PatchError::Malformed(_))
        ));
        assert!(matches!(
            parse("@@ -1,3 +1,3 @@\n a\n"),
            Err(PatchError::Malformed(_))
        ));
    }

    #[test]
    fn rejects_a_patch_for_two_files() {
        let two = format!("{DIFF}{DIFF}");
        assert_eq!(
            parse(&two),
            Err(PatchError::Malformed(
                "it changes more than one file".to_string()
            ))
        );
    }
}
