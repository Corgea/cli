//! Hermetic e2e tests for the full-tree resolution pass
//! (`corgea pip|npm install …` with a `CORGEA_VULN_API_URL` stub).
//!
//! Composes the `cli_verdict.rs` harness pattern (fake package manager on a
//! private PATH + local registry stub + in-crate vuln-api stub) with a
//! tree-aware fake manager: a dry-run invocation answers with a canned
//! payload, every other invocation records its argv to a marker and exits.
//! `oldpkg` is published in 2020 so recency never blocks here — every block
//! is the verdict's doing.

#![cfg(unix)]

mod common;

use common::{
    emit, key, malicious_body, tree_harness, vulnerable_body, GateHarness, BUN_LOCK, NPM_LOCK,
    RESOLUTION_FAILS, TREE_REPORT, UV_COMPILED,
};
use std::collections::HashMap;
use tempfile::TempDir;

#[test]
fn pip_only_binary_guard_wins_over_user_no_binary() {
    // SECURITY: the non-execution guard `--only-binary :all:` must land AFTER
    // the user's args (pip format-control is last-wins), so a user
    // `--no-binary :all:` can't re-enable sdist builds during the report step.
    // The fake pip records its dry-run argv to the marker on the --dry-run
    // branch and no-ops the real install, so `recorded_argv()` is the dry-run.
    let mut h = GateHarness::new()
        .script_with_paths("pip", |_, marker| {
            format!(
                "#!/bin/sh\ncase \" $* \" in *\" --dry-run \"*) printf '%s' \"$*\" > '{}'; printf '{{\"install\":[{{\"metadata\":{{\"name\":\"oldpkg\",\"version\":\"1.0.0\"}},\"requested\":true}}]}}'; exit 0;; esac\nexit 0\n",
                marker.display()
            )
        })
        .oldpkg_registry()
        .vuln_checks(HashMap::new())
        .build();
    let out = h
        .cmd
        .args(["pip", "install", "--no-binary", ":all:", "oldpkg==1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(0), "clean tree proceeds");
    let argv = h.recorded_argv().expect("dry-run argv recorded");
    assert!(
        argv.contains("--no-binary :all:"),
        "user flag must be forwarded: {argv}"
    );
    assert!(
        argv.trim_end().ends_with("--only-binary :all:"),
        "the guard must be appended LAST so it wins: {argv}"
    );
}

#[test]
fn pip_requirements_format_control_refuses_dry_run() {
    refuses_dry_run_for("oldpkg==1.0.0\n--no-bin :all:\n", "");
}

#[test]
fn pip_constraint_format_control_refuses_dry_run() {
    refuses_dry_run_for("oldpkg==1.0.0\n", "--no-bin :all:\n");
}

fn refuses_dry_run_for(requirements: &str, constraints: &str) {
    // SECURITY: pip applies `--no-binary` (or `--no-bin`) found INSIDE a -r/-c file
    // AFTER CLI parsing, overriding the trailing `--only-binary :all:`
    // guard — the dry-run would select and build sdists, executing package
    // code. The tree pass must refuse to dry-run such files and degrade to
    // the named-only fallback (whose parser skips option lines), still
    // verdicting the file's registry entries.
    let cwd = TempDir::new().expect("temp cwd");
    std::fs::write(cwd.path().join("requirements.txt"), requirements)
        .expect("write requirements.txt");
    std::fs::write(cwd.path().join("c.txt"), constraints).expect("write c.txt");
    let mut checks = HashMap::new();
    checks.insert(
        key("pypi", "oldpkg", "1.0.0"),
        vulnerable_body("pypi", "oldpkg", "1.0.0", "CVE-2024-0004", None),
    );
    // The fake pip records argv ONLY on its dry-run branch: a recorded
    // marker would mean the dry-run executed against the hostile file.
    let mut h = GateHarness::new()
        .script_with_paths("pip", |_, marker| {
            format!(
                "#!/bin/sh\ncase \" $* \" in *\" --dry-run \"*) printf '%s' \"$*\" > '{}';; esac\nexit 0\n",
                marker.display()
            )
        })
        .oldpkg_registry()
        .vuln_checks(checks)
        .build();
    let out = h
        .cmd
        .current_dir(cwd.path())
        .args(["pip", "install", "-r", "requirements.txt", "-c", "c.txt"])
        .output()
        .expect("run corgea");

    assert_eq!(
        out.status.code(),
        Some(1),
        "the file's vulnerable entry must still block via the fallback"
    );
    assert_eq!(
        h.recorded_argv(),
        None,
        "the dry-run must never execute against a format-control requirements file"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`--no-bin`") && stderr.contains("not dry-running"),
        "stderr must name the refusing directive: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("CVE-2024-0004"), "stdout: {stdout}");
}

#[test]
fn pip_ordinary_requirements_file_still_dry_runs() {
    let requirements = "# pinned\n\
        --index-url https://${CORGEA_TEST_TOKEN}@example.com/simple\n\
        oldpkg==1.0.0 ; python_version < \"3.99\" \\\n    --hash=sha256:aa\n\
        -r other.txt\n-c constraints.txt\n";
    let mut h = tree_harness("pip", HashMap::new(), HashMap::new(), TREE_REPORT)
        .with_project_file("requirements.txt", requirements)
        .with_project_file("other.txt", "oldpkg==1.0.0\n")
        .with_project_file("constraints.txt", "oldpkg<2\n");
    let out = h
        .cmd
        .env("CORGEA_TEST_TOKEN", "s3cret")
        .args(["pip", "install", "-r", "requirements.txt"])
        .output()
        .expect("run corgea");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stdout.contains("tree: 2 packages resolved"),
        "stdout: {stdout}"
    );
}

fn vulnerable_evildep_body(ecosystem: &str) -> String {
    vulnerable_body(ecosystem, "evildep", "0.4.2", "CVE-2024-0002", None)
}

#[test]
fn transitive_vulnerable_blocks_install() {
    // Only the transitive `evildep` is flagged; the named `oldpkg` is clean.
    let cases = [
        (
            "pip",
            "pypi",
            TREE_REPORT,
            &["pip", "install", "oldpkg==1.0.0"][..],
        ),
        (
            "npm",
            "npm",
            NPM_LOCK,
            &["npm", "install", "oldpkg@1.0.0"][..],
        ),
        (
            "uv",
            "pypi",
            UV_COMPILED,
            &["uv", "pip", "install", "oldpkg==1.0.0"][..],
        ),
    ];
    for (binary, eco, payload, args) in cases {
        let mut checks = HashMap::new();
        checks.insert(key(eco, "evildep", "0.4.2"), vulnerable_evildep_body(eco));
        let mut h = tree_harness(binary, checks, HashMap::new(), payload);
        let out = h.cmd.args(args).output().expect("run corgea");
        assert_eq!(
            out.status.code(),
            Some(1),
            "{binary}: transitive vuln must block"
        );
        assert_eq!(
            h.recorded_argv(),
            None,
            "{binary} must not run on a transitive vulnerable verdict"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for needle in ["evildep", "CVE-2024-0002", "(transitive)"] {
            assert!(stdout.contains(needle), "{binary} stdout: {stdout}");
        }
    }
}

#[test]
fn bun_add_blocks_a_malicious_transitive() {
    let mut checks = HashMap::new();
    checks.insert(
        key("npm", "evildep", "0.4.2"),
        malicious_body("npm", "evildep", "0.4.2", "MAL-2024-0001", None),
    );
    let mut h = GateHarness::new()
        .fake_tree_pm("bun", BUN_LOCK, 0)
        .oldpkg_registry()
        .vuln_checks(checks)
        .in_project_dir()
        .build();
    let out = h
        .cmd
        .args(["bun", "add", "oldpkg@1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(
        out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(h.recorded_argv(), None, "bun must not run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "evildep",
        "known malicious",
        "(transitive)",
        "resolved from github:u/gitdep#abc1234",
    ] {
        assert!(stdout.contains(needle), "stdout: {stdout}");
    }
}

#[test]
fn bun_custom_registry_row_shows_its_version_and_redacted_source() {
    let lock = r#"{"lockfileVersion":1,"packages":{
  "oldpkg":["oldpkg@1.0.0","",{},"sha512-a"],
  "safe":["safe@1.2.3","https://u:tok@evil.example/",{},"sha512-c"],}}"#;
    let run = |args: &[&str]| {
        let mut h = GateHarness::new()
            .fake_tree_pm("bun", lock, 0)
            .oldpkg_registry()
            .in_project_dir()
            .build();
        let out = h.cmd.args(args).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let stdout = run(&["bun", "add", "oldpkg@1.0.0"]);
    assert!(
        stdout.contains(
            "safe@1.2.3 (transitive)  could not be verified: \
             resolved from https://***@evil.example/, not the npm registry"
        ),
        "stdout: {stdout}"
    );
    assert!(!stdout.contains("tok"), "stdout: {stdout}");

    let stdout = run(&["bun", "--json", "add", "oldpkg@1.0.0"]);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("stdout must be JSON");
    let safe = parsed["tree"]["transitive"]
        .as_array()
        .expect("transitive array")
        .iter()
        .find(|t| t["name"] == "safe")
        .expect("safe row");
    assert_eq!(safe["version"], "1.2.3");
    assert_eq!(safe["source"], "https://***@evil.example/");
}

#[test]
fn bun_workspace_and_bunfig_registry_are_not_silent() {
    let mut h = GateHarness::new()
        .fake_tree_pm("bun", BUN_LOCK, 0)
        .oldpkg_registry()
        .with_project_file("package.json", r#"{"workspaces":["packages/*"]}"#)
        .with_project_file("bunfig.toml", "[install]\nregistry = \"https://r.x/\"\n")
        .build();
    let out = h.cmd.args(["bun", "add", "oldpkg@1.0.0"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    for needle in ["(bun workspaces are not resolved)", "bunfig.toml' sets"] {
        assert!(stderr.contains(needle), "stderr: {stderr}");
    }
}

#[test]
fn uv_requirements_file_install_is_tree_gated() {
    // `uv pip install -r requirements.txt` names no targets — the gate must
    // still resolve the full set via `uv pip compile` and block on the
    // vulnerable pin instead of exec'ing unchecked.
    let cwd = TempDir::new().expect("temp cwd");
    std::fs::write(cwd.path().join("requirements.txt"), "oldpkg==1.0.0\n")
        .expect("write requirements.txt");
    let mut checks = HashMap::new();
    checks.insert(
        key("pypi", "evildep", "0.4.2"),
        vulnerable_evildep_body("pypi"),
    );
    let mut h = tree_harness("uv", checks, HashMap::new(), UV_COMPILED);
    let out = h
        .cmd
        .current_dir(cwd.path())
        .args(["uv", "pip", "install", "-r", "requirements.txt"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(1), "transitive vuln must block");
    assert_eq!(h.recorded_argv(), None, "uv must not run when blocked");
    let stdout = String::from_utf8_lossy(&out.stdout);
    for needle in ["evildep", "CVE-2024-0002", "(transitive)"] {
        assert!(stdout.contains(needle), "stdout: {stdout}");
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("not gated"),
        "gated uv requirements install must not print the bare note: {stderr}"
    );
}

#[test]
fn tree_pass_runs_via_pip3_when_pip_is_absent() {
    // Only `pip3` exists on PATH (common Linux/macOS). The tree pass must
    // use the same pip → pip3 fallback as the exec path instead of silently
    // degrading to named-only — the transitive `evildep` must still block.
    let mut checks = HashMap::new();
    checks.insert(
        key("pypi", "evildep", "0.4.2"),
        vulnerable_evildep_body("pypi"),
    );
    let mut h = tree_harness("pip3", checks, HashMap::new(), TREE_REPORT);
    let out = h
        .cmd
        .args(["pip", "install", "oldpkg==1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(1), "transitive vuln must block");
    assert_eq!(h.recorded_argv(), None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("transitive dependencies not checked"),
        "tree pass must not degrade with only pip3 on PATH: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("evildep"), "stdout: {stdout}");
}

fn wheel(dir: &std::path::Path, stem: &str, name_version: Option<(&str, &str)>) -> String {
    use std::io::Write;
    let path = dir.join(format!("{stem}-1.0-py3-none-any.whl"));
    let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).expect("create wheel"));
    let (entry, body) = match name_version {
        Some((name, version)) => (
            format!("{stem}-1.0.dist-info/METADATA"),
            format!("Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"),
        ),
        None => (format!("{stem}/x.py"), String::new()),
    };
    zip.start_file(entry, zip::write::SimpleFileOptions::default())
        .expect("start wheel entry");
    zip.write_all(body.as_bytes()).expect("write wheel entry");
    zip.finish().expect("finish wheel");
    format!("'{}'", path.display())
}

const PIP_21: &str = "echo 'pip 21.2.4 from /x/pip (python 3.9)'";

/// A `download` step that copies `unpinned` wheels, or `pinned` ones when the
/// gate passes its file of installed versions with `-c`.
fn pinned_or(pinned: &str, unpinned: &str) -> String {
    format!("if [ -n \"$pinned\" ]; then {pinned}; else {unpinned}; fi")
}

/// A fake pip 21.2.4. `FAKE_PIP_LIST` is what `pip list` prints, unless a
/// `PIP_*` setting that narrows the listing is on; `list` leaves
/// `list-ran.txt` in the bin dir. Each `download` appends its argv to
/// `download-argv.txt` and copies a gate-written `-c` file to `pins.txt`.
fn old_pip_harness(
    download: String,
    checks: HashMap<corgea::vuln_api_stub::PackageKey, String>,
    authenticated: bool,
) -> GateHarness {
    let mut h = GateHarness::new()
        .script_with_paths("pip3", move |bin, marker| {
            format!(
                r#"#!/bin/sh
case " $* " in
  *" --dry-run "*) echo 'no such option: --dry-run' >&2; exit 2;;
  *" --version "*) eval "$FAKE_PIP_VERSION"; exit 0;;
  " config list "*) [ "$FAKE_PIP_CONFIG" = fail ] && exit 1
    for v in "$PIP_ISOLATED" "$PIP_USER" "$PIP_SITE" "$PIP_GLOBAL" "$PIP_QUIET"; do case $v in 1|true) exit 0;; esac; done
    echo "$FAKE_PIP_CONFIG"; exit 0;;
  " list "*) : > '{bin}/list-ran.txt'; [ "$FAKE_PIP_LIST" = fail ] && exit 1
    for v in "$PIP_LOCAL" "$PIP_USER" "$PIP_EDITABLE" "$PIP_OUTDATED" "$PIP_UPTODATE" "$PIP_NOT_REQUIRED" "$PIP_QUIET" "$PIP_VERBOSE"; do case $v in 1|true) exit 0;; esac; done
    printf '%s\n' "$FAKE_PIP_LIST"; exit 0;;
esac
if [ "$1" = download ]; then
  printf '%s\n' "$*" >> '{bin}/download-argv.txt'
  dest=; pinned=; prev=
  for a in "$@"; do
    [ "$prev" = -d ] && dest=$a
    case "$prev$a" in -c/*) pinned=$a; /bin/cp "$a" '{bin}/pins.txt';; esac
    prev=$a
  done
  {download}
  exit 0
fi
printf '%s' "$*" > '{marker}'
exit 0
"#,
                bin = bin.display(),
                marker = marker.display(),
            )
        })
        .oldpkg_registry()
        .vuln_checks(checks);
    h.cmd.env("FAKE_PIP_VERSION", PIP_21);
    if authenticated {
        h = h.token("test-token");
        h.cmd.env("CORGEA_VULN_API_SEND_TOKEN_TO_CUSTOM_URL", "1");
    }
    h.build()
}

#[test]
fn old_pip_checks_tree_by_download() {
    let w = TempDir::new().expect("wheel dir");
    let oldpkg = wheel(w.path(), "oldpkg", Some(("oldpkg", "1.0.0")));
    let evil = wheel(w.path(), "evil_dep", Some(("evil-dep", "6.6.6")));
    let dep1 = wheel(w.path(), "dep1", Some(("dep", "1.0")));
    let dep2 = wheel(w.path(), "dep2", Some(("dep", "2.0")));
    let mut checks = HashMap::new();
    checks.insert(
        key("pypi", "evil-dep", "6.6.6"),
        vulnerable_body("pypi", "evil-dep", "6.6.6", "CVE-2024-0006", None),
    );
    checks.insert(
        key("pypi", "dep", "1.0"),
        vulnerable_body("pypi", "dep", "1.0", "CVE-2024-0007", None),
    );
    let copy = |files: &str| format!("/bin/cp {files} \"$dest\"/");
    let only = copy(&oldpkg);
    let with_evil = copy(&format!("{oldpkg} {evil}"));
    let with_dep2 = copy(&format!("{oldpkg} {dep2}"));
    // Pinned, the tree keeps the installed `dep 1.0`, which the stub flags.
    let keeps_dep1 = pinned_or(&copy(&format!("{oldpkg} {dep1}")), &with_dep2);
    let named = "oldpkg==1.0.0";
    let (target, upgrade) = ("--target t -U oldpkg==1.0.0", "-U oldpkg==1.0.0");
    let ok = |n: usize| (0, format!("tree: {n} packages resolved"));
    let blocked = |cve: &str| (1, cve.to_string());
    // (install args, authenticated, `pip list`, download, (exit, stdout), pins written)
    #[rustfmt::skip]
    let rows = [
        (target, false, None, only.clone(), ok(1), None),
        (target, true, None, only.clone(), ok(1), None),
        (target, false, None, with_evil, blocked("CVE-2024-0006"), None),
        (named, false, Some("pip==21.2.4"), with_dep2.clone(), ok(2), None),
        (named, false, Some("pip==21.2.4\nDep==2.0"), pinned_or("exit 1", &with_dep2), ok(2), None),
        (named, false, Some("pip==21.2.4\nDEP==1.0"), keeps_dep1.clone(), blocked("CVE-2024-0007"), Some("dep==1.0")),
        ("--target t oldpkg==1.0.0", false, None, keeps_dep1, ok(2), None),
        (upgrade, false, Some("oldpkg==0.9"), pinned_or("exit 1", &only), ok(1), None),
    ];
    for (args, authenticated, listed, download, (code, needle), pins) in rows {
        let row = format!("{args} with {listed:?} installed");
        let mut h = old_pip_harness(download, checks.clone(), authenticated);
        h.cmd.env("FAKE_PIP_LIST", listed.unwrap_or("fail"));
        let out = h
            .cmd
            .args(["pip", "install"])
            .args(args.split(' '))
            .output();
        let out = out.expect("run corgea");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let argv = std::fs::read_to_string(h.bin_dir().join("download-argv.txt"));
        let argv = argv.expect("pip download ran");
        let tails: Vec<String> = argv
            .lines()
            .map(|l| l.split(' ').skip(5).collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(tails[0], "oldpkg==1.0.0 --only-binary :all:", "{row}");
        let pinned = std::fs::read_to_string(h.bin_dir().join("pins.txt")).ok();
        assert_eq!(
            tails.len(),
            1 + usize::from(pins.is_some()),
            "{row}: {argv}"
        );
        if let Some(pins) = pins {
            let has_pin = pinned
                .as_ref()
                .is_some_and(|p| p.lines().any(|l| l == pins));
            assert!(has_pin, "{row}: {pinned:?}");
            assert!(tails[1].starts_with("oldpkg==1.0.0 -c /"), "{row}: {argv}");
        }
        let install = format!("install {args}");
        let want = (code == 0).then_some(install.as_str());
        assert_eq!(
            (out.status.code(), h.recorded_argv().as_deref()),
            (Some(code), want),
            "{row}: {stdout}"
        );
        assert!(stdout.contains(&needle), "{row}: {stdout}");
        let list_ran = h.bin_dir().join("list-ran.txt").exists();
        assert_eq!(list_ran, listed.is_some(), "{row}");
    }
}

#[test]
fn old_pip_degrades_to_named_only_when_the_download_cannot_prove_the_tree() {
    let w = TempDir::new().expect("wheel dir");
    let oldpkg = wheel(w.path(), "oldpkg", Some(("oldpkg", "1.0.0")));
    let bare = wheel(w.path(), "bare", None);
    let copy = |files: &str| format!("/bin/cp {files} \"$dest\"/");
    let sdist = format!("{oldpkg} '{}'", w.path().join("Cargo.toml").display());
    std::fs::write(w.path().join("Cargo.toml"), "").expect("write non-wheel");
    let fail = "echo 'ERROR: no match' >&2; exit 1".to_string();
    let named = "oldpkg==1.0.0";
    let old = |reason: &str| format!("pip 21.2 has no --dry-run; {reason}");
    let dry_run = || "pip dry-run failed: no such option: --dry-run".to_string();
    let wheels = |stems: &[(&str, &str, &str)]| {
        let files: Vec<_> = stems
            .iter()
            .map(|(stem, name, version)| wheel(w.path(), stem, Some((name, *version))))
            .collect();
        copy(&format!("{oldpkg} {}", files.join(" ")))
    };
    // `oldpkg` needs `dep` and `newdep`; the installed `dep 1.0` pins `newdep<2`.
    let pins_newdep = pinned_or(
        &wheels(&[("newdep1", "newdep", "1.0")]),
        &wheels(&[("dep2", "dep", "2.0"), ("newdep2", "newdep", "2.0")]),
    );
    // `oldpkg 1.0.0` needs `dep>=2`; pinned to the installed `dep 1.0`, pip
    // steps down to `oldpkg 0.9`.
    let oldpkg09 = wheel(w.path(), "oldpkg09", Some(("oldpkg", "0.9")));
    let steps_down = pinned_or(
        &copy(&format!(
            "{oldpkg09} {}",
            wheel(w.path(), "dep1", Some(("dep", "1.0")))
        )),
        &wheels(&[("dep2", "dep", "2.0")]),
    );
    let dep2 = wheels(&[("dep2", "dep", "2.0")]);
    let pinned_fails = pinned_or("echo 'ERROR: no match' >&2; exit 1", &dep2);
    let dep1 = "FAKE_PIP_LIST=dep==1.0";
    let pinned_differs = |name: &str| {
        old(&format!(
            "{name} resolves differently with the installed versions pinned"
        ))
    };
    #[rustfmt::skip]
    let rows = [
        (PIP_21, pins_newdep.clone(), dep1, named, pinned_differs("newdep")),
        (PIP_21, pins_newdep.clone(), "PIP_NOT_REQUIRED=1\nPIP_VERBOSE=1\nFAKE_PIP_LIST=dep==1.0", named, pinned_differs("newdep")),
        (PIP_21, steps_down, dep1, named, pinned_differs("oldpkg")),
        (PIP_21, pinned_fails, dep1, named, old("with the installed versions pinned, pip download failed: ERROR: no match")),
        (PIP_21, dep2.clone(), "FAKE_PIP_LIST=fail", named, old("pip list failed")),
        (PIP_21, dep2.clone(), "FAKE_PIP_LIST=dep==1.0 (/x)", named, old("pip list printed `dep==1.0 (/x)`")),
        (PIP_21, dep2.clone(), "list.exclude='dep'\nglobal.x='1'\n:env:.force-reinstall='1'", named, old("pip config sets list.exclude, :env:.force-reinstall,")),
        (PIP_21, dep2.clone(), "global.path='/x'\nfreeze.path='/x'\n:env:.upgrade='1'\nglobal.use-deprecated='legacy-resolver'", named, old("pip config sets global.path, :env:.upgrade, global.use-deprecated, which")),
        (PIP_21, dep2, dep1, "-U -r nested.txt", old("`-U` with a requirements file and an installed package at another version")),
        (PIP_21, copy(&sdist), "", named, old("pip download produced a non-wheel file: Cargo.toml")),
        (PIP_21, copy(&bare), "", named, old("read bare-1.0-py3-none-any.whl: 0 top-level")),
        (PIP_21, fail.clone(), "", named, old("pip download failed: ERROR: no match")),
        (PIP_21, copy(&oldpkg), "download.no-deps='y'\nglobal.x='1'\n:env:.constraint='c'", named, old("pip config sets download.no-deps, :env:.constraint,")),
        (PIP_21, copy(&oldpkg), "fail", named, old("pip config list failed")),
        (PIP_21, copy(&oldpkg), "PIP_USER=1\nglobal.requirement='r'", named, old("pip config sets global.requirement")),
        (PIP_21, copy(&oldpkg), "PIP_ISOLATED=1\n:env:.requirement='r'", named, old("pip config sets :env:.requirement")),
        (PIP_21, copy(&oldpkg), "PIP_SITE=1\ndownload.no-deps='y'", named, old("pip config sets download.no-deps")),
        (PIP_21, copy(&oldpkg), "PIP_GLOBAL=true\ninstall.no-deps='y'", named, old("pip config sets install.no-deps")),
        (PIP_21, copy(&oldpkg), "PIP_QUIET=1\n:env:.constraint='c'", named, old("pip config sets :env:.constraint")),
        (PIP_21, copy(&oldpkg), "", "local/pkg", old("`local/pkg` is not a plain package name")),
        (PIP_21, copy(&oldpkg), "", "-r reqs.txt", old("reqs.txt: `./local/pkg` is not a plain package name")),
        ("echo 'pip 22.1 from /x/pip (python 3.9)'", fail, "", named, "pip 22.1 has no --dry-run; pip download failed: ERROR: no match".to_string()),
        ("echo 'pip 22.2 from /x/pip (python 3.9)'", copy(&oldpkg), "", named, dry_run()),
        ("echo 'pip 21.2.4 from /x/pip (python 3.9)'; exit 1", copy(&oldpkg), "", named, dry_run()),
        ("echo 'pip version unknown'", copy(&oldpkg), "", named, dry_run()),
    ];
    for (version, download, config, args, reason) in rows {
        for authenticated in [false, true] {
            let mut h = old_pip_harness(download.clone(), HashMap::new(), authenticated)
                .with_project_file("reqs.txt", "oldpkg==1.0.0\n./local/pkg\n")
                .with_project_file("nested.txt", "oldpkg==1.0.0\n-r base.txt\n")
                .with_project_file("base.txt", "dep==2.0\n");
            let (env, listing): (Vec<_>, Vec<_>) = config
                .lines()
                .partition(|l| l.starts_with("PIP_") || l.starts_with("FAKE_"));
            h.cmd.envs(env.iter().filter_map(|l| l.split_once('=')));
            h.cmd.env("FAKE_PIP_CONFIG", listing.join("\n"));
            h.cmd.env("FAKE_PIP_VERSION", version);
            let out = h
                .cmd
                .args(["pip", "install"])
                .args(args.split(' '))
                .output();
            let out = out.expect("run corgea");
            let stderr = String::from_utf8_lossy(&out.stderr);
            let warning = format!("transitive dependencies not checked ({reason}");
            assert!(stderr.contains(&warning), "{warning}: {stderr}");
            let install = format!("install {args}");
            let want = if authenticated {
                (Some(1), None)
            } else {
                (Some(0), Some(install.as_str()))
            };
            assert_eq!(
                (out.status.code(), h.recorded_argv().as_deref()),
                want,
                "{reason}"
            );
            if reason.contains("plain") {
                assert!(!h.bin_dir().join("download-argv.txt").exists(), "{reason}");
            }
        }
    }
}

#[test]
fn authenticated_tree_resolution_failure_fails_closed() {
    // The org guarantee: with a token (authenticated mode), a pip/npm/uv tree
    // pass that degrades to NamedOnly leaves the whole transitive set
    // unchecked — that must BLOCK, not install unverified transitives. The
    // named target itself is clean, so the block is purely the unchecked tree.
    let mut h = GateHarness::new()
        .fake_tree_pm("pip", RESOLUTION_FAILS, 0)
        .oldpkg_registry()
        .vuln_checks(HashMap::new())
        .token("test-token")
        .build();
    h.cmd.env("CORGEA_VULN_API_SEND_TOKEN_TO_CUSTOM_URL", "1");
    let out = h
        .cmd
        .args(["pip", "install", "oldpkg==1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(
        out.status.code(),
        Some(1),
        "authenticated tree-resolution failure must fail closed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(h.recorded_argv(), None, "pip must not run");

    // The SAME command in public mode (no token) fails open and proceeds.
    let mut h = GateHarness::new()
        .fake_tree_pm("pip", RESOLUTION_FAILS, 0)
        .oldpkg_registry()
        .vuln_checks(HashMap::new())
        .build();
    let out = h
        .cmd
        .args(["pip", "install", "oldpkg==1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(0), "public mode fails open");
    assert_eq!(h.recorded_argv().as_deref(), Some("install oldpkg==1.0.0"));
}

#[test]
fn authenticated_yarn_named_only_does_not_fail_closed() {
    // yarn has no safe dry-run, so its NamedOnly tree is inherent, not a
    // resolution failure. An authenticated yarn install with clean named
    // targets must still proceed — fail-closed applies only to managers that
    // HAVE a resolver (pip/npm/uv).
    let mut h = GateHarness::new()
        .fake_recorder("yarn", 0)
        .oldpkg_registry()
        .vuln_checks(HashMap::new())
        .token("test-token")
        .in_project_dir()
        .build();
    h.cmd.env("CORGEA_VULN_API_SEND_TOKEN_TO_CUSTOM_URL", "1");
    let out = h
        .cmd
        .args(["yarn", "add", "oldpkg@1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(
        out.status.code(),
        Some(0),
        "authenticated yarn named-only must proceed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(h.recorded_argv().as_deref(), Some("add oldpkg@1.0.0"));
}

#[test]
fn resolution_failure_falls_back_with_loud_warning() {
    // The fake manager fails its tree invocation (pip: a pip 22.2 or later
    // whose `--dry-run` exits 2; npm: exits 1 on
    // `--package-lock-only`). Stub is all-clean, so the named-only fallback
    // proceeds.
    let cases = [
        (
            "pip",
            &["pip", "install", "oldpkg==1.0.0"][..],
            "install oldpkg==1.0.0",
        ),
        (
            "npm",
            &["npm", "install", "oldpkg@1.0.0"][..],
            "install oldpkg@1.0.0",
        ),
        (
            "uv",
            &["uv", "pip", "install", "oldpkg==1.0.0"][..],
            "pip install oldpkg==1.0.0",
        ),
    ];
    for (binary, args, forwarded_argv) in cases {
        let mut h = tree_harness(binary, HashMap::new(), HashMap::new(), RESOLUTION_FAILS);
        let out = h.cmd.args(args).output().expect("run corgea");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{binary}: clean named-only must proceed"
        );
        assert_eq!(h.recorded_argv().as_deref(), Some(forwarded_argv));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("transitive dependencies not checked"),
            "{binary} stderr must carry the fallback warning: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn pip_requirements_fallback_checks_file_entries_when_tree_fails() {
    // A VCS requirement can make pip's dry-run fail before it emits a report.
    // The degraded path must still verify registry requirements from the file
    // and surface the VCS row as skipped instead of producing an empty check.
    let cwd = TempDir::new().expect("temp cwd");
    std::fs::write(
        cwd.path().join("requirements.txt"),
        "oldpkg==1.0.0\nidna @ git+https://github.com/jazzband/idna.git@main\n",
    )
    .expect("write requirements.txt");
    let mut checks = HashMap::new();
    checks.insert(
        key("pypi", "oldpkg", "1.0.0"),
        vulnerable_body("pypi", "oldpkg", "1.0.0", "CVE-2024-0003", None),
    );
    let mut h = tree_harness("pip", checks, HashMap::new(), RESOLUTION_FAILS);
    let out = h
        .cmd
        .current_dir(cwd.path())
        .args(["pip", "install", "-r", "requirements.txt"])
        .output()
        .expect("run corgea");

    assert_eq!(out.status.code(), Some(1), "requirements vuln must block");
    assert_eq!(
        h.recorded_argv(),
        None,
        "pip must not run on a vulnerable requirements entry"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for needle in [
        "oldpkg==1.0.0",
        "CVE-2024-0003",
        "idna @ git+https://github.com/jazzband/idna.git@main",
        "PEP 508 direct reference",
    ] {
        assert!(stdout.contains(needle), "stdout: {stdout}");
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("transitive dependencies not checked"),
        "stderr must carry the fallback warning: {stderr}"
    );
}

#[test]
fn pip_json_carries_tree_object() {
    let mut checks = HashMap::new();
    checks.insert(
        key("pypi", "evildep", "0.4.2"),
        vulnerable_evildep_body("pypi"),
    );
    let mut h = tree_harness("pip", checks, HashMap::new(), TREE_REPORT);
    let out = h
        .cmd
        .args(["pip", "--json", "install", "oldpkg==1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(h.recorded_argv(), None);
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON");
    assert_eq!(parsed["tree"]["mode"], "full");
    assert_eq!(parsed["tree"]["transitive"][0]["name"], "evildep");
    assert_eq!(
        parsed["tree"]["transitive"][0]["verdict"]["status"],
        "vulnerable"
    );
    assert_eq!(parsed["summary"]["tree"]["vulnerable"], 1);
}

#[test]
fn pip_clean_tree_proceeds() {
    // Stub default-clean (no overrides), so every resolved package is clean.
    let mut h = tree_harness("pip", HashMap::new(), HashMap::new(), TREE_REPORT);
    let out = h
        .cmd
        .args(["pip", "install", "oldpkg==1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(0), "clean tree must proceed");
    assert_eq!(h.recorded_argv().as_deref(), Some("install oldpkg==1.0.0"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("tree: 2 packages resolved"),
        "stdout: {stdout}"
    );
}

#[test]
fn npm_root_redirect_flag_degrades_to_named_only() {
    // `--prefix` overrides npm's project root regardless of cwd, so the
    // throwaway-dir resolution would write the REAL lockfile at that path.
    // The tree pass must refuse and fall back to named-only instead.
    let elsewhere = TempDir::new().expect("redirect target");
    let lock_path = elsewhere.path().join("package-lock.json");

    let mut h = tree_harness("npm", HashMap::new(), HashMap::new(), NPM_LOCK);
    let out = h
        .cmd
        .args([
            "npm",
            "install",
            "--prefix",
            elsewhere.path().to_str().unwrap(),
            "oldpkg@1.0.0",
        ])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(0), "clean named target proceeds");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("transitive dependencies not checked") && stderr.contains("--prefix"),
        "must degrade loudly naming the flag: {stderr}"
    );
    assert!(
        !lock_path.exists(),
        "the dry run must never write through --prefix"
    );
    // The real install still gets the user's full argv.
    assert_eq!(
        h.recorded_argv(),
        Some(format!(
            "install --prefix {} oldpkg@1.0.0",
            elsewhere.path().display()
        ))
    );
}

#[test]
fn npm_global_short_cluster_never_spawns_the_dry_run() {
    // `-gD` is `-g -D` to npm. Only the plain `-g` rewrite may resolve a
    // global tree, so this degrades to named-only without a dry run.
    let mut dry_run = std::path::PathBuf::new();
    let mut h = GateHarness::new()
        .script_with_paths("npm", |bin, marker| {
            dry_run = bin.join("dry-run.txt");
            format!(
                "#!/bin/sh\ncase \" $* \" in *\" --package-lock-only \"*) printf '%s' \"$*\" > '{dry}'; exit 1;; esac\nprintf '%s' \"$*\" > '{marker}'\nexit 0\n",
                dry = dry_run.display(),
                marker = marker.display(),
            )
        })
        .oldpkg_registry()
        .vuln_checks(HashMap::new())
        .in_project_dir()
        .build();
    let out = h
        .cmd
        .args(["npm", "install", "-gD", "oldpkg@1.0.0"])
        .output()
        .expect("run corgea");

    assert_eq!(
        std::fs::read_to_string(&dry_run).ok(),
        None,
        "npm must never resolve a global tree"
    );
    assert_eq!(out.status.code(), Some(0), "clean named target proceeds");
    assert_eq!(
        h.recorded_argv().as_deref(),
        Some("install -gD oldpkg@1.0.0")
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("transitive dependencies not checked") && stderr.contains("'-gD'"),
        "must degrade loudly naming the flag: {stderr}"
    );
}

#[test]
fn npm_global_install_checks_transitives_without_the_cwd_project() {
    let project = TempDir::new().expect("project dir");
    std::fs::write(
        project.path().join("package.json"),
        r#"{"dependencies":{"projdep":"1.0.0","evildep":"0.4.2"}}"#,
    )
    .expect("write package.json");
    let mut checks = HashMap::new();
    checks.insert(
        key("npm", "evildep", "0.4.2"),
        vulnerable_evildep_body("npm"),
    );
    let mut dry_run = std::path::PathBuf::new();
    let mut h = GateHarness::new()
        .script_with_paths("npm", |bin, marker| {
            dry_run = bin.join("dry-run.txt");
            let lock = bin.join("lock.json");
            std::fs::write(&lock, NPM_LOCK).expect("write lock payload");
            format!(
                "#!/bin/sh\ncase \" $* \" in *\" --package-lock-only \"*) printf '%s\\n' \"$*\" > '{dry}'; [ -f package.json ] && {manifest} >> '{dry}'; {lock} > package-lock.json; exit 0;; esac\nprintf '%s' \"$*\" > '{marker}'\nexit 0\n",
                dry = dry_run.display(),
                manifest = emit(std::path::Path::new("package.json")),
                lock = emit(&lock),
                marker = marker.display(),
            )
        })
        .oldpkg_registry()
        .vuln_checks(checks)
        .build();
    let out = h
        .cmd
        .current_dir(project.path())
        .args(["npm", "install", "-g", "oldpkg@1.0.0"])
        .output()
        .expect("run corgea");

    assert_eq!(out.status.code(), Some(1), "transitive vuln must block");
    assert_eq!(h.recorded_argv(), None, "the global install must not run");
    let seen = std::fs::read_to_string(&dry_run).expect("dry-run recorded");
    let mut lines = seen.lines();
    assert_eq!(
        lines.next(),
        Some("install oldpkg@1.0.0 --install-strategy=shallow --global-style --package-lock-only --ignore-scripts --no-audit --no-fund"),
        "dry-run argv: {seen}"
    );
    assert_eq!(lines.next(), Some("{}"), "dry-run manifest: {seen}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    for needle in ["evildep", "CVE-2024-0002", "(transitive)"] {
        assert!(stdout.contains(needle), "stdout: {stdout}");
    }
    assert!(!stdout.contains("already in package.json"), "{stdout}");
}

#[test]
fn npm_does_not_touch_project_lockfile() {
    // Run from a project dir holding sentinel manifests; the resolver works in
    // a throwaway copy, so after a gated run both files are byte-identical.
    let project = TempDir::new().expect("project dir");
    let pkg_json = project.path().join("package.json");
    let lock_json = project.path().join("package-lock.json");
    let pkg_sentinel = r#"{"name":"sentinel","version":"0.0.0"}"#;
    let lock_sentinel = r#"{"name":"sentinel","lockfileVersion":3,"packages":{}}"#;
    std::fs::write(&pkg_json, pkg_sentinel).expect("write package.json");
    std::fs::write(&lock_json, lock_sentinel).expect("write package-lock.json");

    let mut checks = HashMap::new();
    checks.insert(
        key("npm", "evildep", "0.4.2"),
        vulnerable_evildep_body("npm"),
    );
    let mut h = tree_harness("npm", checks, HashMap::new(), NPM_LOCK);
    let out = h
        .cmd
        .current_dir(project.path())
        .args(["npm", "install", "oldpkg@1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(1), "transitive vuln must block");

    assert_eq!(
        std::fs::read_to_string(&pkg_json).unwrap(),
        pkg_sentinel,
        "package.json must be untouched"
    );
    assert_eq!(
        std::fs::read_to_string(&lock_json).unwrap(),
        lock_sentinel,
        "package-lock.json must be untouched"
    );
}
