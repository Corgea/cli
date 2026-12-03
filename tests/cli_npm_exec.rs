#![cfg(unix)]

mod common;

use common::{emit, key, vulnerable_body, GateHarness, NPM_LOCK};
use corgea::vuln_api_stub::PackageKey;
use std::collections::HashMap;
use std::path::PathBuf;

const NPX_EXIT: i32 = 7;

fn harness(checks: HashMap<PackageKey, String>) -> (GateHarness, PathBuf) {
    let mut dry_run = PathBuf::new();
    let h = GateHarness::new()
        .script_with_paths("npm", |bin, marker| {
            dry_run = bin.join("dry-run.txt");
            let lock = bin.join("lock.json");
            std::fs::write(&lock, NPM_LOCK).expect("write lock payload");
            format!(
                "#!/bin/sh\ncase \" $* \" in *\" --package-lock-only \"*) printf '%s\\n' \"$*\" > '{dry}'; {lock} > package-lock.json; exit 0;; esac\nprintf '%s' \"$*\" > '{marker}'\nexit {NPX_EXIT}\n",
                dry = dry_run.display(),
                lock = emit(&lock),
                marker = marker.display(),
            )
        })
        .fake_recorder("npx", NPX_EXIT)
        .oldpkg_registry()
        .vuln_checks(checks)
        .in_project_dir();
    (h, dry_run)
}

fn transitive_vuln() -> HashMap<PackageKey, String> {
    let mut checks = HashMap::new();
    checks.insert(
        key("npm", "evildep", "0.4.2"),
        vulnerable_body("npm", "evildep", "0.4.2", "CVE-2024-0002", None),
    );
    checks
}

#[test]
fn exec_and_npx_block_a_vulnerable_transitive_before_anything_runs() {
    for args in [
        &["npm", "exec", "oldpkg@1.0.0", "--", "--help"][..],
        &[
            "npm",
            "x",
            "--yes",
            "--package=oldpkg@1.0.0",
            "--",
            "oldbin",
        ],
        &["npx", "oldpkg@1.0.0", "--help"],
        &["npx", "-y", "-p", "oldpkg@1.0.0", "oldbin"],
    ] {
        let (h, dry_run) = harness(transitive_vuln());
        let mut h = h.build();
        let out = h.cmd.args(args).output().expect("run corgea");
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        assert_eq!(h.recorded_argv(), None, "{args:?}: nothing may run");
        let seen = std::fs::read_to_string(&dry_run).expect("tree pass ran");
        assert!(
            seen.starts_with("install oldpkg@1.0.0 --install-strategy=shallow"),
            "{args:?}: the tree pass resolves a global install: {seen}"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for needle in ["evildep", "CVE-2024-0002", "(transitive)"] {
            assert!(stdout.contains(needle), "{args:?}: {stdout}");
        }
    }
}

#[test]
fn clean_npx_runs_with_its_arguments_untouched_and_its_exit_code() {
    let (h, _) = harness(HashMap::new());
    let mut h = h.build();
    let out = h
        .cmd
        .args([
            "npx",
            "--yes",
            "oldpkg@1.0.0",
            "--force",
            "-p",
            "x",
            "--",
            "y",
        ])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(NPX_EXIT), "{out:?}");
    assert_eq!(
        h.recorded_argv().as_deref(),
        Some("--yes oldpkg@1.0.0 --force -p x -- y")
    );
}

#[test]
fn git_npx_spec_is_unverifiable_and_blocks_fail_closed() {
    let (h, _) = harness(HashMap::new());
    let mut h = h.build();
    let out = h
        .cmd
        .env("CORGEA_INSTALL_GATE_FAIL_CLOSED", "1")
        .args(["npx", "git+https://example.com/evil.git"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(h.recorded_argv(), None, "npx must not run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("? git+https://example.com/evil.git"),
        "{stdout}"
    );
}

#[test]
fn an_argv_npm_could_read_another_way_is_never_checked() {
    for args in [
        &["npx", "--tag", "-", "oldpkg@1.0.0"][..],
        &["npx", "-c", "", "oldpkg@1.0.0"],
        &["npm", "exec", "--yes", "true", "oldpkg@1.0.0"],
    ] {
        for (fail_closed, ran) in [("1", None), ("0", Some(args[1..].join(" ")))] {
            let (h, dry_run) = harness(HashMap::new());
            let mut h = h.build();
            h.cmd.env("CORGEA_INSTALL_GATE_FAIL_CLOSED", fail_closed);
            let out = h.cmd.args(args).output().expect("run corgea");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let hint = "command was NOT checked. Write it as npx --package=<pkg> -- <cmd>";
            assert!(stdout.contains(hint), "{args:?}: {stdout}");
            assert!(!stdout.contains('✓'), "{args:?}: {stdout}");
            assert!(!dry_run.exists(), "{args:?}: nothing is resolved");
            assert_eq!(h.recorded_argv(), ran, "{args:?} {fail_closed}");
        }
    }
}

#[test]
fn a_call_without_package_fetches_nothing_and_runs_unchecked() {
    let (h, dry_run) = harness(transitive_vuln());
    let mut h = h.build();
    let out = h
        .cmd
        .env("CORGEA_INSTALL_GATE_FAIL_CLOSED", "1")
        .args(["npm", "exec", "-c", "oldpkg"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(NPX_EXIT), "{out:?}");
    assert_eq!(h.recorded_argv().as_deref(), Some("exec -c oldpkg"));
    assert!(!dry_run.exists(), "nothing to fetch, no tree pass");
}

#[test]
fn flags_that_pick_the_registry_reach_the_tree_pass() {
    let (h, dry_run) = harness(HashMap::new());
    let mut h = h.build();
    let scoped = "--@acme:registry=https://r.example";
    let out = h
        .cmd
        .args(["npx", scoped, "oldpkg@1.0.0"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(NPX_EXIT), "{out:?}");
    let seen = std::fs::read_to_string(&dry_run).expect("tree pass ran");
    assert!(seen.contains(&format!("{scoped} oldpkg@1.0.0")), "{seen}");

    let (h, _) = harness(HashMap::new());
    let mut h = h.build();
    let args = ["npx", "--userconfig", "rc", "oldpkg@1.0.0"];
    let out = h.cmd.args(args).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("transitive dependencies not checked"),
        "{stderr}"
    );
}
