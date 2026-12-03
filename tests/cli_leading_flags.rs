//! Hermetic e2e tests for flags typed before the npm verb. npm reads `true` or
//! `false` after any bare flag as that flag's value, and a flag the gate does
//! not know may take the word after it (`--package x`). Neither may route an
//! install or `exec` past the gate.
//!
//! Harness mirrors `cli_npm_ci.rs`: fake npm argv recorder on a private PATH,
//! local registry stub, in-crate vuln-api stub.

#![cfg(unix)]

mod common;

use common::{key, vulnerable_body, GateHarness, NPM_LOCK};
use std::collections::HashMap;
use std::process::Output;

const FAIL_CLOSED_ENV: &str = "CORGEA_INSTALL_GATE_FAIL_CLOSED";

/// Run `corgea npm <args>` against a fake npm and the oldpkg registry,
/// failing closed when `fail_closed`. Returns the output and npm's argv.
fn run_npm(args: &[&str], fail_closed: bool) -> (Output, Option<String>) {
    let mut h = GateHarness::new()
        .fake_recorder("npm", 0)
        .oldpkg_registry()
        .in_project_dir()
        .build();
    if fail_closed {
        h.cmd.env(FAIL_CLOSED_ENV, "1");
    }
    let out = h.cmd.arg("npm").args(args).output().expect("run corgea");
    (out, h.recorded_argv())
}

/// npm reads `true`/`false` after any bare flag, and `null` after a flag typed
/// `[null, Boolean]` (`--yes`, `--workspaces`), as that flag's value.
#[test]
fn a_true_after_a_leading_flag_is_its_value_so_the_install_is_checked() {
    for value in ["true", "null"] {
        let mut checks = HashMap::new();
        checks.insert(
            key("npm", "oldpkg", "1.0.0"),
            vulnerable_body("npm", "oldpkg", "1.0.0", "CVE-2024-0001", None),
        );
        let mut h = GateHarness::new()
            .fake_tree_pm("npm", NPM_LOCK, 0)
            .oldpkg_registry()
            .vuln_checks(checks)
            .in_project_dir()
            .build();
        h.cmd.env(FAIL_CLOSED_ENV, "1");
        let args = ["npm", "--yes", value, "install", "oldpkg@1.0.0"];
        let out = h.cmd.args(args).output().expect("run corgea");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: stderr: {stderr}");
        assert_eq!(h.recorded_argv(), None, "{args:?}: npm must not run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("CVE-2024-0001"),
            "{args:?}: stdout: {stdout}"
        );
    }
}

#[test]
fn a_leading_flag_that_may_take_the_next_word_blocks_fail_closed() {
    // npm gives `--package` the next token even when it looks like a flag.
    for value in ["x", "--registry"] {
        for verb in ["install", "exec"] {
            let args = ["--package", value, verb, "oldpkg"];
            let (out, argv) = run_npm(&args, true);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{args:?}: stderr: {stderr}");
            assert_eq!(argv, None, "{args:?}: npm must not run");
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains(&format!("--package {value}")) && stdout.contains("NOT checked"),
                "{args:?}: stdout: {stdout}"
            );
            assert!(
                stderr.contains(&format!("corgea npm --force {}", args.join(" "))),
                "{args:?}: the bypass hint must keep the typed order: {stderr}"
            );
        }
    }
}

#[test]
fn a_leading_flag_that_may_take_the_next_word_runs_unchanged_under_force() {
    let (out, argv) = run_npm(&["--force", "--package", "x", "install", "oldpkg"], true);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert_eq!(argv.as_deref(), Some("--package x install oldpkg"));
    assert!(
        stderr.contains("continuing under --force"),
        "stderr: {stderr}"
    );
}

#[test]
fn a_leading_flag_that_may_take_the_next_word_warns_in_one_json_document_fail_open() {
    let (out, argv) = run_npm(&["--json", "--package", "x", "install", "oldpkg"], false);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(argv.as_deref(), Some("--package x install oldpkg"));
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be exactly one JSON document");
    assert_eq!(report["results"][0]["status"], "skipped", "{report}");
}

/// uv rejects unknown flags, but a uv value flag the gate does not know
/// (`--python-preference`) hides `add` or `pip install` the same way.
#[test]
fn a_uv_flag_that_may_take_the_next_word_blocks_fail_closed() {
    for args in [
        &["--python-preference", "only-system", "add", "oldpkg==1.0.0"][..],
        &[
            "--python-preference",
            "only-system",
            "pip",
            "install",
            "oldpkg==1.0.0",
        ],
        &[
            "pip",
            "--python-preference",
            "only-system",
            "install",
            "oldpkg==1.0.0",
        ],
    ] {
        let mut h = GateHarness::new()
            .fake_recorder("uv", 0)
            .oldpkg_registry()
            .in_project_dir()
            .build();
        h.cmd.env(FAIL_CLOSED_ENV, "1");
        let out = h.cmd.arg("uv").args(args).output().expect("run corgea");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{args:?}: stdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(h.recorded_argv(), None, "{args:?}: uv must not run");
        assert!(
            stdout.contains("--python-preference only-system") && stdout.contains("NOT checked"),
            "{args:?}: stdout: {stdout}"
        );
    }
}
