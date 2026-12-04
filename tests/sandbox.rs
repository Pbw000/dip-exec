//! End-to-end tests for the `dip-exec` binary.
//!
//! Linux-only: they exercise the real Landlock path. Each test is skipped (with
//! a note on stderr) when the kernel cannot provide Landlock.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_dip-exec");

fn landlock_abi() -> Option<i32> {
    let output = Command::new(BIN).arg("--policy").output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("landlock-abi: "))
        .and_then(|value| value.trim().parse().ok())
}

fn sandbox_root(tag: &str) -> Option<PathBuf> {
    if landlock_abi().is_none() {
        eprintln!("skipping {tag}: Landlock unavailable on this kernel");
        return None;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("dip-exec-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(root.join("student")).unwrap();
    Some(root)
}

fn run(cwd: &Path, argv: &[&str]) -> Output {
    Command::new(BIN)
        .arg("--cwd")
        .arg(cwd)
        .arg("--")
        .args(argv)
        .output()
        .expect("spawn dip-exec")
}

fn describe(output: &Output) -> String {
    format!(
        "status={:?} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn writes_inside_cwd_are_allowed() {
    let Some(root) = sandbox_root("inside") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/bin/sh", "-c", "printf hi > inside.txt"]);
    assert!(output.status.success(), "{}", describe(&output));
    assert_eq!(
        fs::read_to_string(student.join("inside.txt")).unwrap(),
        "hi"
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn writes_outside_cwd_are_denied() {
    let Some(root) = sandbox_root("outside") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/bin/sh", "-c", "printf hi > ../outside.txt"]);
    assert!(!output.status.success(), "{}", describe(&output));
    assert!(!root.join("outside.txt").exists());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn shared_read_only_paths_are_readable() {
    let Some(root) = sandbox_root("read") else {
        return;
    };
    let student = root.join("student");
    // READ_DIR on /etc, READ_FILE on a listed entry, WRITE_FILE on /dev/null.
    let output = run(
        &student,
        &[
            "/bin/sh",
            "-c",
            "ls /etc >/dev/null && head -c 1 /etc/passwd >/dev/null && printf ok >/dev/null",
        ],
    );
    assert!(output.status.success(), "{}", describe(&output));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn arguments_are_passed_verbatim() {
    let Some(root) = sandbox_root("argv") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/bin/echo", "a b", "$HOME;echo injected"]);
    assert!(output.status.success(), "{}", describe(&output));
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "a b $HOME;echo injected\n"
    );
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn home_and_tmpdir_point_into_cwd() {
    let Some(root) = sandbox_root("env") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/bin/sh", "-c", "printf '%s' \"$HOME\""]);
    assert!(output.status.success(), "{}", describe(&output));
    let expected = fs::canonicalize(&student).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        expected.to_str().unwrap()
    );
    let output = run(&student, &["/bin/sh", "-c", "printf '%s' \"$TMPDIR\""]);
    assert!(output.status.success(), "{}", describe(&output));
    assert!(String::from_utf8_lossy(&output.stdout).ends_with("/.tmp"));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn missing_program_exits_127() {
    let Some(root) = sandbox_root("exec") else {
        return;
    };
    let student = root.join("student");
    let output = run(&student, &["/definitely/not/a/program"]);
    assert_eq!(output.status.code(), Some(127), "{}", describe(&output));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn usage_errors_exit_2() {
    for argv in [
        vec!["--cwd", "relative", "--", "true"],
        vec!["--cwd", "/", "--", "true"],
        vec!["--", "true"],
    ] {
        let output = Command::new(BIN).args(&argv).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "{argv:?}: {}",
            describe(&output)
        );
    }
}
