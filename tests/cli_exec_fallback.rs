//! Hermetic e2e tests for package-manager binary resolution: the pip→pip3
//! fallback and the missing-binary error (exit 127).
//!
//! Same harness shape as `cli_install.rs`: the real `corgea` binary, a local
//! TcpListener stub standing in for PyPI, and a controlled `PATH` dir that
//! either holds a fake `pip3` (recording its argv to a marker file) or
//! nothing at all. Unix-only — the fake manager is a shell script.

#![cfg(unix)]

mod common;

use common::GateHarness;

#[test]
fn pip_install_falls_back_to_pip3_when_pip_missing() {
    let mut h = GateHarness::new()
        .fake_recorder("pip3", 0)
        .oldpkg_registry()
        .build();
    let out = h
        .cmd
        .args(["pip", "install", "oldpkg==1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        h.recorded_argv().as_deref(),
        Some("install oldpkg==1.0.0"),
        "the install must run via pip3 with forwarded args"
    );
}

#[test]
fn pip_passthrough_falls_back_to_pip3() {
    let mut h = GateHarness::new()
        .fake_recorder("pip3", 0)
        .oldpkg_registry()
        .build();
    let out = h.cmd.args(["pip", "list"]).output().expect("run corgea");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(h.recorded_argv().as_deref(), Some("list"));
}

#[test]
fn pip_missing_both_pip_and_pip3_exits_127_with_message() {
    let mut h = GateHarness::new().oldpkg_registry().build();
    let out = h
        .cmd
        .args(["pip", "install", "oldpkg==1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(127));
    assert_eq!(h.recorded_argv(), None, "nothing must have run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: 'pip' not found on PATH (also tried 'pip3')"),
        "stderr: {stderr}"
    );
}

#[test]
fn pip3_top_level_command_prints_pip_wrapper_suggestion() {
    let mut h = GateHarness::new()
        .fake_recorder("pip3", 0)
        .oldpkg_registry()
        .build();
    let out = h
        .cmd
        .args(["pip3", "install", "oldpkg==1.0.0"])
        .output()
        .expect("run corgea");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(h.recorded_argv(), None, "pip3 must not run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: unknown package manager `pip3`."),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("Did you mean `corgea pip install oldpkg==1.0.0`?"),
        "stderr: {stderr}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).is_empty(),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn npm_missing_binary_error_names_binary_without_fallback() {
    let mut h = GateHarness::new().oldpkg_registry().build();
    let out = h.cmd.args(["npm", "list"]).output().expect("run corgea");
    assert_eq!(out.status.code(), Some(127));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("error: 'npm' not found on PATH"),
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("also tried"),
        "npm has no fallback alias; stderr: {stderr}"
    );
}

#[test]
fn ctrl_c_returns_only_after_the_package_manager_exits() {
    use std::os::unix::process::CommandExt;
    use std::time::{Duration, Instant};
    let scratch = tempfile::TempDir::new().unwrap();
    let ready = scratch.path().join("ready");
    let mut h = GateHarness::new()
        .script_with_paths("npm", |_, marker| {
            format!(
                "#!/bin/sh\ntrap '/bin/sleep 1; : > {m}; exit 130' INT\n: > {r}\nwhile :; do /bin/sleep 0.05; done\n",
                m = marker.display(),
                r = ready.display(),
            )
        })
        .build();
    let mut child = h
        .cmd
        .args(["npm", "run", "dev"])
        .process_group(0)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready.exists() {
        assert!(Instant::now() < deadline, "npm never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    let group = format!("-{}", child.id());
    assert!(std::process::Command::new("/bin/kill")
        .args(["-INT", "--", &group])
        .status()
        .unwrap()
        .success());
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = std::process::Command::new("/bin/kill")
                .args(["-KILL", "--", &group])
                .status();
            panic!("npm ignored SIGINT for 30s");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        h.recorded_argv().is_some(),
        "corgea exited before npm finished"
    );
    assert_eq!(status.code(), Some(130), "{status:?}");
}
