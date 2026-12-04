//! Build script: bakes `config/sandbox.conf` into compile-time constants.
//!
//! Grammar (line-oriented):
//!
//! ```text
//! ro <ABSOLUTE_PATH>   read_file + read_dir
//! rx <ABSOLUTE_PATH>   ro + execute
//! x  <ABSOLUTE_PATH>   execute only (directory traversal / exec)
//! rw <ABSOLUTE_PATH>   full filesystem rights (all ABI-supported bits)
//! net deny             deny all TCP bind/connect via the Landlock network scope
//! user <NAME>          drop privileges to this account before exec (root only)
//! rlimit <RES> <SOFT> <HARD>
//!                      apply setrlimit before exec; RES in
//!                      cpu/fsize/nofile/nproc/as/memlock/core, SOFT/HARD in
//!                      `inf` or a non-negative integer
//! # comment
//! ```
//!
//! The generated `$OUT_DIR/sandbox_policy.rs` also carries an FNV-1a digest of
//! the raw config bytes, so a deployed binary's policy can be verified with
//! `dip-exec --policy`.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

const CLASSES: [&str; 4] = ["ro", "rx", "rw", "x"];

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let config_path = manifest_dir.join("config").join("sandbox.conf");
    println!("cargo:rerun-if-changed={}", config_path.display());
    println!("cargo:rerun-if-changed=build.rs");

    let raw = fs::read(&config_path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", config_path.display()));
    let text = std::str::from_utf8(&raw)
        .unwrap_or_else(|error| panic!("{} must be UTF-8: {error}", config_path.display()));

    let mut lists: [Vec<&str>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    let mut deny_network: Option<bool> = None;
    let mut student_user: Option<&str> = None;
    let mut rlimits: Vec<(RlimitResource, u64, u64)> = Vec::new();

    for (index, line) in text.lines().enumerate() {
        let lineno = index + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (keyword, rest) = line
            .split_once(char::is_whitespace)
            .unwrap_or_else(|| panic!("line {lineno}: expected a directive"));
        let rest = rest.trim();
        match keyword {
            "net" => {
                if deny_network.is_some() {
                    panic!("line {lineno}: duplicate `net` directive");
                }
                if rest != "deny" {
                    panic!("line {lineno}: `net` only accepts `deny` (got `{rest}`)");
                }
                deny_network = Some(true);
                continue;
            }
            "user" => {
                if student_user.is_some() {
                    panic!("line {lineno}: duplicate `user` directive");
                }
                validate_account_name(lineno, rest);
                student_user = Some(rest);
                continue;
            }
            "rlimit" => {
                let mut parts = rest.split_whitespace();
                let resource = parts.next().unwrap_or_else(|| {
                    panic!("line {lineno}: rlimit needs `<resource> <soft> <hard>`")
                });
                let soft = parts.next().unwrap_or_else(|| {
                    panic!("line {lineno}: rlimit needs `<resource> <soft> <hard>`")
                });
                let hard = parts.next().unwrap_or_else(|| {
                    panic!("line {lineno}: rlimit needs `<resource> <soft> <hard>`")
                });
                if parts.next().is_some() {
                    panic!("line {lineno}: rlimit takes exactly three arguments");
                }
                let resource = RlimitResource::parse(resource)
                    .unwrap_or_else(|| panic!("line {lineno}: unknown rlimit `{resource}`"));
                let (soft, hard) = (parse_limit(lineno, soft), parse_limit(lineno, hard));
                assert!(
                    soft <= hard,
                    "line {lineno}: rlimit {resource:?} soft limit exceeds the hard limit"
                );
                rlimits.push((resource, soft, hard));
                continue;
            }
            _ => {}
        }
        let path = rest;
        let Some(class_index) = CLASSES.iter().position(|known| *known == keyword) else {
            panic!("line {lineno}: unknown directive `{keyword}`");
        };
        validate_path(lineno, path);
        assert!(
            !(keyword == "rw" && path == "/"),
            "line {lineno}: `rw /` would defeat the sandbox"
        );
        if lists.iter().any(|list| list.contains(&path)) {
            panic!("line {lineno}: duplicate path `{path}`");
        }
        lists[class_index].push(path);
    }

    // FNV-1a 64 over the raw config bytes.
    let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in &raw {
        digest ^= u64::from(*byte);
        digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
    }

    let mut out = String::new();
    out.push_str("// @generated by build.rs from config/sandbox.conf -- do not edit.\n");
    let _ = writeln!(out, "pub const CONFIG_DIGEST: u64 = 0x{digest:016x};");
    let _ = writeln!(
        out,
        "pub const DENY_NETWORK: bool = {};",
        deny_network.unwrap_or(false)
    );
    let _ = writeln!(
        out,
        "pub const STUDENT_USER: &str = {:?};",
        student_user.unwrap_or("")
    );
    let _ = writeln!(
        out,
        "pub static RLIMITS: &[(RlimitResource, u64, u64)] = &["
    );
    for (resource, soft, hard) in &rlimits {
        let _ = writeln!(out, "    (RlimitResource::{resource:?}, {soft}, {hard}),");
    }
    out.push_str("];\n");
    for (class, list) in CLASSES.iter().zip(&lists) {
        let name = format!("{}_PATHS", class.to_ascii_uppercase());
        let _ = writeln!(out, "pub static {name}: &[&str] = &[");
        for path in list {
            let _ = writeln!(out, "    {path:?},");
        }
        out.push_str("];\n");
    }

    let out_path = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("sandbox_policy.rs");
    fs::write(&out_path, out)
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", out_path.display()));
}

/// Linux `RLIMIT_*` constants (mips/alpha/sparc differ; unsupported here).
#[derive(Debug, Clone, Copy)]
enum RlimitResource {
    Cpu,
    Fsize,
    Core,
    Nproc,
    NoFile,
    MemLock,
    As,
}

impl RlimitResource {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "cpu" => Self::Cpu,
            "fsize" => Self::Fsize,
            "core" => Self::Core,
            "nproc" => Self::Nproc,
            "nofile" => Self::NoFile,
            "memlock" => Self::MemLock,
            "as" => Self::As,
            _ => return None,
        })
    }
}

fn parse_limit(lineno: usize, text: &str) -> u64 {
    if text == "inf" {
        return u64::MAX; // RLIM_INFINITY
    }
    text.parse::<u64>()
        .unwrap_or_else(|_| panic!("line {lineno}: limit `{text}` is neither a number nor `inf`"))
}

fn validate_account_name(lineno: usize, name: &str) {
    let mut bytes = name.bytes();
    let valid = match bytes.next() {
        Some(first) if first.is_ascii_lowercase() || first == b'_' => bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        }),
        _ => false,
    };
    assert!(
        valid,
        "line {lineno}: `user` expects a lowercase POSIX account name (got `{name}`)"
    );
}

fn validate_path(lineno: usize, path: &str) {
    assert!(!path.is_empty(), "line {lineno}: empty path");
    assert!(
        path.starts_with('/'),
        "line {lineno}: path must be absolute: `{path}`"
    );
    assert!(
        !path.contains("//") && !path.contains("/./") && !path.contains("/../"),
        "line {lineno}: path must be normalized: `{path}`"
    );
    assert!(
        path == "/" || !path.ends_with('/'),
        "line {lineno}: strip the trailing `/`: `{path}`"
    );
}
