#![cfg(unix)]

mod common;

use common::{corgea_isolated, key, vulnerable_body, GateHarness, RESOLUTION_FAILS};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const REAL_PM_EXIT: i32 = 7;
const OTHER_PIP_EXIT: i32 = 9;

fn shims(home: &Path, shell: &str, args: &[&str]) -> String {
    let (mut cmd, _unused_home) = corgea_isolated();
    let out = cmd
        .env("HOME", home)
        .env("ZDOTDIR", home.join("zdot"))
        .env("XDG_CONFIG_HOME", home.join("xdg"))
        .env("SHELL", format!("/bin/{shell}"))
        .arg("shims")
        .args(args)
        .output()
        .expect("run corgea shims");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn with_env_of(program: &Path, like: &Command) -> Command {
    let mut cmd = Command::new(program);
    for (k, v) in like.get_envs() {
        match v {
            Some(v) => cmd.env(k, v),
            None => cmd.env_remove(k),
        };
    }
    if let Some(dir) = like.get_current_dir() {
        cmd.current_dir(dir);
    }
    cmd
}

fn install_shims(corgea: &Path, like: &Command, shell: &str) {
    let mut cmd = with_env_of(corgea, like);
    let out = cmd.args(["shims", "install", "--shell", shell]).output();
    assert!(out.as_ref().is_ok_and(|o| o.status.success()), "{out:?}");
}

fn run_in_shell(like: &Command, shell: &Path, rc: &Path, line: &str) -> Output {
    let mut cmd = with_env_of(shell, like);
    if shell.ends_with("zsh") {
        cmd.arg("-f");
    }
    let mut child = cmd
        .arg("-c")
        .arg(format!(". '{}'\n{line}", rc.display()))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shell");
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().expect("poll shell").is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("`{line}` never finished: the shim may be calling itself");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().expect("collect shell output")
}

#[test]
fn zsh_install_is_idempotent_and_uninstall_restores_the_rc_file() {
    let home = TempDir::new().unwrap();
    let rc = home.path().join("zdot/.zshrc");
    std::fs::create_dir_all(rc.parent().unwrap()).unwrap();
    let no_trailing_newline = "export FOO=1\nalias ll='ls -l'";
    std::fs::write(&rc, no_trailing_newline).unwrap();
    let read = || std::fs::read_to_string(&rc).unwrap();

    shims(home.path(), "zsh", &["install"]);
    let installed = read();
    assert!(installed.starts_with(no_trailing_newline), "{installed}");
    assert_eq!(installed.matches("# >>> corgea shims >>>").count(), 1);
    shims(home.path(), "zsh", &["install"]);
    assert_eq!(read(), installed);
    shims(home.path(), "zsh", &["uninstall"]);
    assert_eq!(read(), no_trailing_newline);
    assert!(shims(home.path(), "zsh", &["uninstall"]).contains("nothing to remove"));
    assert_eq!(read(), no_trailing_newline);
}

#[test]
fn symlinked_rc_file_stays_a_symlink_through_install_and_uninstall() {
    let home = TempDir::new().unwrap();
    let target = home.path().join("dotfiles-bashrc");
    let rc = home.path().join(".bashrc");
    std::fs::write(&target, "export FOO=1\n").unwrap();
    std::os::unix::fs::symlink(&target, &rc).unwrap();
    let planted = home.path().join("planted");
    std::fs::write(&planted, "keep\n").unwrap();
    let planted_link = target.with_extension("corgea-tmp");
    std::os::unix::fs::symlink(&planted, &planted_link).unwrap();
    let read = || std::fs::read_to_string(&target).unwrap();
    let is_symlink = || rc.symlink_metadata().unwrap().file_type().is_symlink();
    shims(home.path(), "bash", &["install"]);
    assert!(is_symlink() && read().contains("corgea shims"));
    shims(home.path(), "bash", &["uninstall"]);
    assert!(is_symlink());
    assert_eq!(read(), "export FOO=1\n");
    assert_eq!(std::fs::read_to_string(&planted).unwrap(), "keep\n");
    assert!(planted_link.symlink_metadata().is_ok());
}

#[test]
fn a_failed_install_leaves_the_rc_file_untouched() {
    let home = TempDir::new().unwrap();
    let dotfiles = home.path().join("dotfiles");
    std::fs::create_dir(&dotfiles).unwrap();
    std::fs::write(dotfiles.join("bashrc"), "export FOO=1\n").unwrap();
    std::os::unix::fs::symlink(dotfiles.join("bashrc"), home.path().join(".bashrc")).unwrap();
    let chmod =
        |mode| std::fs::set_permissions(&dotfiles, PermissionsExt::from_mode(mode)).unwrap();
    chmod(0o555);
    let (mut cmd, _unused_home) = corgea_isolated();
    let out = cmd
        .env("HOME", home.path())
        .args(["shims", "install", "--shell", "bash"])
        .output()
        .unwrap();
    chmod(0o755);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot write"),
        "{out:?}"
    );
    let rc = std::fs::read_to_string(dotfiles.join("bashrc")).unwrap();
    assert_eq!(rc, "export FOO=1\n");
}

#[test]
fn fish_install_writes_its_own_file_and_uninstall_deletes_it() {
    let home = TempDir::new().unwrap();
    let file = home.path().join("xdg/fish/conf.d/corgea-shims.fish");
    shims(home.path(), "fish", &["install"]);
    let text = std::fs::read_to_string(&file).expect("fish file written");
    assert!(text.starts_with("if status is-interactive\n"), "{text}");
    assert!(text.contains("function npm;"), "{text}");
    shims(home.path(), "fish", &["uninstall"]);
    assert!(!file.exists());
    assert!(shims(home.path(), "fish", &["uninstall"]).contains("nothing to remove"));
}

fn assert_shims_gate(shell: &str) {
    let Ok(shell_bin) = which::which(shell) else {
        eprintln!("skipping: {shell} is not installed");
        return;
    };
    let mut checks = HashMap::new();
    for eco in ["npm", "pypi"] {
        checks.insert(
            key(eco, "oldpkg", "1.0.0"),
            vulnerable_body(eco, "oldpkg", "1.0.0", "CVE-2024-0007", None),
        );
    }
    let mut h = GateHarness::new()
        .fake_tree_pm("npm", RESOLUTION_FAILS, REAL_PM_EXIT)
        .fake_tree_pm("bun", RESOLUTION_FAILS, REAL_PM_EXIT)
        .fake_tree_pm("pip3", RESOLUTION_FAILS, REAL_PM_EXIT)
        .fake_recorder("pip", OTHER_PIP_EXIT)
        .fake_recorder("npx", REAL_PM_EXIT)
        .oldpkg_registry()
        .vuln_checks(checks)
        .in_project_dir()
        .build();
    let home = TempDir::new().unwrap();
    h.cmd.env("HOME", home.path()).env("ZDOTDIR", home.path());
    install_shims(Path::new(env!("CARGO_BIN_EXE_corgea")), &h.cmd, shell);
    let rc = home.path().join(format!(".{shell}rc"));
    let run = |line: &str| run_in_shell(&h.cmd, &shell_bin, &rc, line);

    let out = run("npm --force install oldpkg@1.0.0");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(h.recorded_argv(), None, "a blocked install never runs npm");

    let out = run("npx oldpkg@1.0.0");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(h.recorded_argv(), None, "a blocked npx never runs");

    let out = run("bun add oldpkg@1.0.0");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(format!("{out:?}").contains("CVE-2024-0007"), "{out:?}");
    assert_eq!(h.recorded_argv(), None, "a blocked install never runs bun");

    let out = run("pip3 install oldpkg==1.0.0");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(h.recorded_argv(), None, "a blocked install never runs pip3");

    let out = run("pip3 --version");
    assert_eq!(out.status.code(), Some(REAL_PM_EXIT), "{out:?}");

    let out = run("command npm install oldpkg@1.0.0");
    assert_eq!(out.status.code(), Some(REAL_PM_EXIT), "{out:?}");
    assert_eq!(h.recorded_argv().as_deref(), Some("install oldpkg@1.0.0"));

    let out = run("npm --version");
    assert_eq!(out.status.code(), Some(REAL_PM_EXIT), "{out:?}");
    assert_eq!(h.recorded_argv().as_deref(), Some("--version"));

    let out = run("bun outdated");
    assert_eq!(out.status.code(), Some(REAL_PM_EXIT), "{out:?}");
    assert_eq!(h.recorded_argv().as_deref(), Some("outdated"));
}

#[test]
fn shims_gate_plain_npm_and_pip3_in_bash_and_zsh() {
    assert_shims_gate("bash");
    assert_shims_gate("zsh");
}

#[test]
fn shim_runs_a_quoted_corgea_path_and_warns_once_it_is_gone() {
    let bash = which::which("bash").expect("bash");
    let mut h = GateHarness::new()
        .fake_recorder("npm", REAL_PM_EXIT)
        .build();
    let home = TempDir::new().unwrap();
    h.cmd.env("HOME", home.path());
    let dir = home.path().join("it's a \"dir\"");
    std::fs::create_dir(&dir).unwrap();
    let exe = dir.join("corgea");
    std::fs::copy(env!("CARGO_BIN_EXE_corgea"), &exe).unwrap();
    install_shims(&exe, &h.cmd, "bash");
    let rc = home.path().join(".bashrc");
    let out = run_in_shell(&h.cmd, &bash, &rc, "npm --version");
    assert_eq!(out.status.code(), Some(REAL_PM_EXIT), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("ungated"), "{stderr}");

    std::fs::remove_file(&exe).unwrap();
    let out = run_in_shell(&h.cmd, &bash, &rc, "set -e; npm --version");
    assert_eq!(out.status.code(), Some(REAL_PM_EXIT), "{out:?}");
    assert_eq!(h.recorded_argv().as_deref(), Some("--version"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("running npm ungated"), "{stderr}");
}

#[test]
fn a_broken_config_under_a_shim_falls_back_to_default_settings() {
    let mut checks = HashMap::new();
    checks.insert(
        key("npm", "oldpkg", "1.0.0"),
        vulnerable_body("npm", "oldpkg", "1.0.0", "CVE-2024-0007", None),
    );
    let mut h = GateHarness::new()
        .script_with_paths("npm", |_, marker| {
            format!(
                "#!/bin/sh\ncase \" $* \" in *\" --package-lock-only \"*) exit 1;; esac\nprintf '%s shim=%s' \"$*\" \"$CORGEA_SHIM\" > '{}'\n",
                marker.display()
            )
        })
        .oldpkg_registry()
        .vuln_checks(checks)
        .in_project_dir()
        .build();
    let home = TempDir::new().unwrap();
    std::fs::create_dir_all(home.path().join(".corgea")).unwrap();
    std::fs::write(
        home.path().join(".corgea/config.toml"),
        "not = valid = toml\n",
    )
    .unwrap();
    h.cmd.env("HOME", home.path());
    let run = |shim: Option<&str>, args: &[&str]| {
        let mut cmd = with_env_of(Path::new(env!("CARGO_BIN_EXE_corgea")), &h.cmd);
        if let Some(shim) = shim {
            cmd.env("CORGEA_SHIM", shim);
        }
        cmd.args(["npm", "--"]).args(args).output().unwrap()
    };

    for shim in [None, Some(""), Some("yarn")] {
        let out = run(shim, &["run", "dev"]);
        assert_eq!(out.status.code(), Some(1), "CORGEA_SHIM={shim:?}: {out:?}");
    }
    let out = run(Some("npm"), &["install", "oldpkg@1.0.0"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Refusing to run install"),
        "the gate still checks: {stderr}"
    );
    assert_eq!(h.recorded_argv(), None, "a flagged install never runs npm");

    let out = run(Some("npm"), &["run", "dev"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        h.recorded_argv().as_deref(),
        Some("run dev shim="),
        "npm runs, and its children do not inherit CORGEA_SHIM"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.matches("config.toml").count(), 1, "{stderr}");
    assert!(stderr.contains("default settings"), "{stderr}");
}
