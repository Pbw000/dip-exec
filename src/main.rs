//! `dip-exec` -- a fail-closed Landlock sandbox wrapper.
//!
//! Spawned once per student execution by the dip server. It applies a
//! compile-time-baked Landlock policy (plus the mandatory writable `--cwd`
//! root) to itself, then `execvp`s the target program. The command is taken as
//! an explicit argv vector; no shell is ever involved, so shell
//! metacharacters in arguments are inert.
//!
//! ```text
//! dip-exec --cwd <DIR> [--env KEY=VALUE]... [--kill-after SECS] -- <PROGRAM> [ARGS...]
//! dip-exec --policy
//! dip-exec --help
//! ```
//!
//! Exit codes: 2 usage, 125 Landlock unavailable, 126 sandbox setup failed,
//! 127 exec failed; otherwise the target program's own status.
//!
//! In addition to the Landlock filesystem policy the wrapper, when the baked
//! policy asks for it, denies all TCP bind/connect through the Landlock
//! network scope, installs a deny-by-default seccomp filter over the kernel
//! attack surface (namespace creation, ptrace, BPF, mounts, the socket
//! families outside AF_UNIX, the *setuid family, ...), applies the configured
//! rlimits, and drops to the configured unprivileged account before exec'ing
//! the target program. With `--kill-after` the wrapper forks a root watchdog
//! that SIGKILLs the student process group when the deadline expires, so the
//! server can enforce timeouts without holding root itself.

use std::process::ExitCode;

include!(concat!(env!("OUT_DIR"), "/sandbox_policy.rs"));

/// Resource tag for the baked `rlimit` directives. The numeric mapping to
/// `RLIMIT_*` lives in the Linux sandbox module; this enum exists on every
/// target because the generated policy file references it unconditionally.
#[derive(Debug, Clone, Copy)]
pub enum RlimitResource {
    /// `RLIMIT_CPU`, seconds.
    Cpu,
    /// `RLIMIT_FSIZE`, bytes.
    Fsize,
    /// `RLIMIT_CORE`, bytes.
    Core,
    /// `RLIMIT_NPROC`, processes.
    Nproc,
    /// `RLIMIT_NOFILE`, descriptors.
    NoFile,
    /// `RLIMIT_MEMLOCK`, bytes.
    MemLock,
    /// `RLIMIT_AS`, bytes of virtual address space.
    As,
}

/// Usage error.
const EXIT_USAGE: u8 = 2;
/// The running kernel cannot provide Landlock (fail-closed).
const EXIT_UNAVAILABLE: u8 = 125;
/// The sandbox policy could not be applied (fail-closed).
#[cfg(target_os = "linux")]
const EXIT_SANDBOX: u8 = 126;
/// `execvp` of the target program failed.
#[cfg(target_os = "linux")]
const EXIT_EXEC: u8 = 127;
/// Default `PATH` inside the sandbox. The shared read-only Python environment
/// (`/opt/dip/py`, granted `rx` by the policy) precedes the system directories
/// so that `python3` resolves to the warmed venv; see `vm_setup_python.sh` in
/// the deployment scripts.
#[cfg(target_os = "linux")]
const DEFAULT_PATH: &str = "/opt/dip/py/bin:/usr/local/bin:/usr/bin:/bin";

fn main() -> ExitCode {
    let mut argv = std::env::args_os();
    let _argv0 = argv.next();
    match args::parse(argv) {
        Ok(args::Action::Help) => {
            print_help();
            ExitCode::SUCCESS
        }
        Ok(args::Action::Policy) => {
            print_policy();
            ExitCode::SUCCESS
        }
        Ok(args::Action::Run(invocation)) => sandbox::run(invocation),
        Err(error) => {
            eprintln!("dip-exec: {error}");
            eprintln!("dip-exec: run `dip-exec --help` for usage");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn print_help() {
    println!(
        "\
dip-exec -- fail-closed Landlock sandbox wrapper

USAGE:
  dip-exec --cwd <DIR> [--env KEY=VALUE]... -- <PROGRAM> [ARGS...]
  dip-exec --policy
  dip-exec --help

ARGS:
  --cwd <DIR>       Mandatory. Absolute path of the only writable root.
                    Canonicalized once; must exist and must not be `/`.
  --env KEY=VALUE   Repeatable. Applied after the wrapper defaults; KEY must be
                    a POSIX environment name. The inherited environment is
                    cleared first (no server secrets leak into student code).
  --kill-after SECS Optional. Fork a root watchdog that SIGKILLs the student
                    process group after SECS seconds, regardless of what the
                    student code does. Without it no watchdog runs.
  --                Mandatory separator. Everything after it is the exact
                    argv of the target program; no shell is involved.
  --policy          Print the baked policy (digest, ABI, rule paths) and exit.

EXIT CODES:
  2    usage error
  125  Landlock unavailable on this kernel (fail-closed)
  126  sandbox setup failed (fail-closed)
  127  exec of the target program failed"
    );
}

fn print_policy() {
    println!("dip-exec policy");
    println!("  config-digest: 0x{CONFIG_DIGEST:016x}");
    #[cfg(target_os = "linux")]
    match sandbox::abi_version() {
        Some(abi) => println!("  landlock-abi: {abi}"),
        None => println!("  landlock-abi: unsupported"),
    }
    #[cfg(not(target_os = "linux"))]
    println!("  landlock-abi: unsupported (non-linux build)");
    for (class, paths) in [
        ("rw", RW_PATHS),
        ("rx", RX_PATHS),
        ("ro", RO_PATHS),
        ("x", X_PATHS),
    ] {
        for path in paths {
            println!("  {class}: {path}");
        }
    }
    println!(
        "  network: {}",
        if DENY_NETWORK {
            "deny (landlock tcp bind/connect + seccomp socket families)"
        } else {
            "unrestricted"
        }
    );
    println!(
        "  student-user: {}",
        if STUDENT_USER.is_empty() {
            "none (inherit the caller)"
        } else {
            STUDENT_USER
        }
    );
    for (resource, soft, hard) in RLIMITS {
        println!("  rlimit {resource:?}: {soft}/{hard}");
    }
    println!("  seccomp: deny-by-default kernel attack surface filter");
}

// ---------------------------------------------------------------------------
// Argument parsing (platform-neutral, unit-tested)
// ---------------------------------------------------------------------------

mod args {
    use std::ffi::OsString;
    use std::fmt;
    use std::path::{Path, PathBuf};

    #[derive(Debug)]
    pub enum Action {
        Run(Invocation),
        Policy,
        Help,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub struct Invocation {
        /// Canonical absolute path of the only writable root.
        pub cwd: PathBuf,
        /// Extra environment variables, applied after the wrapper defaults.
        pub env: Vec<(OsString, OsString)>,
        /// Watchdog deadline in seconds (`--kill-after`); `None` disables it.
        pub kill_after: Option<u64>,
        /// Target program (`argv[0]` of the child).
        pub program: OsString,
        /// Remaining arguments, passed verbatim.
        pub argv: Vec<OsString>,
    }

    #[derive(Debug)]
    pub enum UsageError {
        MissingOptionValue(&'static str),
        DuplicateOption(&'static str),
        UnknownOption(OsString),
        UnexpectedArgument(OsString),
        MalformedEnv(OsString),
        MissingCwd,
        MissingProgram,
        MalformedKillAfter(OsString),
        CwdNotAbsolute(PathBuf),
        CwdUnresolvable {
            path: PathBuf,
            source: std::io::Error,
        },
        CwdNotDirectory(PathBuf),
        CwdIsFilesystemRoot,
    }

    impl fmt::Display for UsageError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::MissingOptionValue(option) => write!(f, "option {option} requires a value"),
                Self::DuplicateOption(option) => write!(f, "option {option} given more than once"),
                Self::UnknownOption(argument) => write!(f, "unknown option {argument:?}"),
                Self::UnexpectedArgument(argument) => {
                    write!(f, "unexpected argument {argument:?} (options end at `--`)")
                }
                Self::MalformedEnv(argument) => write!(
                    f,
                    "malformed --env value {argument:?} (expected KEY=VALUE with a POSIX name)"
                ),
                Self::MissingCwd => write!(f, "missing mandatory option --cwd"),
                Self::MissingProgram => {
                    write!(f, "missing program (expected `-- <PROGRAM> [ARGS...]`)")
                }
                Self::MalformedKillAfter(argument) => write!(
                    f,
                    "malformed --kill-after value {argument:?} (expected a positive integer)"
                ),
                Self::CwdNotAbsolute(path) => write!(f, "--cwd must be absolute: {path:?}"),
                Self::CwdUnresolvable { path, source } => {
                    write!(f, "--cwd {path:?} cannot be resolved: {source}")
                }
                Self::CwdNotDirectory(path) => write!(f, "--cwd is not a directory: {path:?}"),
                Self::CwdIsFilesystemRoot => {
                    write!(f, "refusing the filesystem root as the writable --cwd")
                }
            }
        }
    }

    impl std::error::Error for UsageError {}

    pub fn parse(mut arguments: impl Iterator<Item = OsString>) -> Result<Action, UsageError> {
        let mut cwd: Option<PathBuf> = None;
        let mut env: Vec<(OsString, OsString)> = Vec::new();
        let mut kill_after: Option<u64> = None;

        loop {
            let Some(argument) = arguments.next() else {
                return Err(if cwd.is_none() {
                    UsageError::MissingCwd
                } else {
                    UsageError::MissingProgram
                });
            };

            match argument.to_str() {
                Some("--help" | "-h") => return Ok(Action::Help),
                Some("--policy") => return Ok(Action::Policy),
                Some("--cwd") => {
                    if cwd.is_some() {
                        return Err(UsageError::DuplicateOption("--cwd"));
                    }
                    let value = arguments
                        .next()
                        .ok_or(UsageError::MissingOptionValue("--cwd"))?;
                    if value.is_empty() {
                        return Err(UsageError::MissingOptionValue("--cwd"));
                    }
                    cwd = Some(PathBuf::from(value));
                }
                Some("--env") => {
                    let value = arguments
                        .next()
                        .ok_or(UsageError::MissingOptionValue("--env"))?;
                    env.push(parse_env(value)?);
                }
                Some(flag) if flag.starts_with("--env=") => {
                    env.push(parse_env(OsString::from(&flag["--env=".len()..]))?);
                }
                Some("--kill-after") => {
                    if kill_after.is_some() {
                        return Err(UsageError::DuplicateOption("--kill-after"));
                    }
                    let value = arguments
                        .next()
                        .ok_or(UsageError::MissingOptionValue("--kill-after"))?;
                    kill_after = Some(parse_kill_after(value)?);
                }
                Some(flag) if flag.starts_with("--kill-after=") => {
                    let text = flag["--kill-after=".len()..].to_string();
                    match text.parse::<u64>() {
                        Ok(secs) if secs >= 1 => kill_after = Some(secs),
                        _ => {
                            return Err(UsageError::MalformedKillAfter(OsString::from(text)));
                        }
                    }
                }
                Some("--") => {
                    let program = arguments.next().ok_or(UsageError::MissingProgram)?;
                    let argv: Vec<OsString> = arguments.collect();
                    let cwd = cwd.ok_or(UsageError::MissingCwd)?;
                    return Ok(Action::Run(Invocation {
                        cwd: validate_cwd(cwd)?,
                        env,
                        kill_after,
                        program,
                        argv,
                    }));
                }
                Some(flag) if flag.starts_with("--") => {
                    return Err(UsageError::UnknownOption(argument));
                }
                Some(_) | None => return Err(UsageError::UnexpectedArgument(argument)),
            }
        }
    }

    fn parse_env(value: OsString) -> Result<(OsString, OsString), UsageError> {
        let malformed = || UsageError::MalformedEnv(value.clone());
        let text = value.to_str().ok_or_else(malformed)?;
        let (key, val) = text.split_once('=').ok_or_else(malformed)?;
        let mut bytes = key.bytes();
        let valid = match bytes.next() {
            Some(first) if first.is_ascii_alphabetic() || first == b'_' => {
                bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            }
            _ => false,
        };
        if !valid {
            return Err(malformed());
        }
        Ok((OsString::from(key), OsString::from(val)))
    }

    fn parse_kill_after(value: OsString) -> Result<u64, UsageError> {
        let malformed = || UsageError::MalformedKillAfter(value.clone());
        let text = value.to_str().ok_or_else(malformed)?;
        text.parse::<u64>()
            .ok()
            .filter(|secs| *secs >= 1)
            .ok_or_else(malformed)
    }

    fn validate_cwd(path: PathBuf) -> Result<PathBuf, UsageError> {
        if !path.is_absolute() {
            return Err(UsageError::CwdNotAbsolute(path));
        }
        let canonical =
            std::fs::canonicalize(&path).map_err(|source| UsageError::CwdUnresolvable {
                path: path.clone(),
                source,
            })?;
        if canonical == Path::new("/") {
            return Err(UsageError::CwdIsFilesystemRoot);
        }
        if !canonical.is_dir() {
            return Err(UsageError::CwdNotDirectory(canonical));
        }
        Ok(canonical)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::ffi::OsStr;

        fn parse_args(items: &[&str]) -> Result<Action, UsageError> {
            parse(items.iter().map(OsString::from))
        }

        fn existing_dir() -> String {
            std::env::temp_dir()
                .to_str()
                .expect("temp dir is UTF-8")
                .to_owned()
        }

        fn run_of(action: Action) -> Invocation {
            match action {
                Action::Run(invocation) => invocation,
                Action::Policy | Action::Help => panic!("expected Run"),
            }
        }

        #[test]
        fn parses_minimal_invocation() {
            let dir = existing_dir();
            let invocation =
                run_of(parse_args(&["--cwd", &dir, "--", "bash", "-c", "echo hi"]).unwrap());
            assert!(invocation.cwd.is_absolute());
            assert_eq!(invocation.program, OsStr::new("bash"));
            assert_eq!(
                invocation.argv,
                vec![OsString::from("-c"), OsString::from("echo hi")]
            );
            assert!(invocation.env.is_empty());
        }

        #[test]
        fn requires_mandatory_separator() {
            let dir = existing_dir();
            let error = parse_args(&["--cwd", &dir, "bash"]).unwrap_err();
            assert!(
                matches!(error, UsageError::UnexpectedArgument(_)),
                "{error}"
            );
        }

        #[test]
        fn rejects_unknown_option() {
            let error = parse_args(&["--nope", "x"]).unwrap_err();
            assert!(matches!(error, UsageError::UnknownOption(_)), "{error}");
        }

        #[test]
        fn rejects_duplicate_cwd() {
            let dir = existing_dir();
            let error = parse_args(&["--cwd", &dir, "--cwd", &dir, "--", "true"]).unwrap_err();
            assert!(
                matches!(error, UsageError::DuplicateOption("--cwd")),
                "{error}"
            );
        }

        #[test]
        fn rejects_missing_program() {
            let dir = existing_dir();
            let error = parse_args(&["--cwd", &dir, "--"]).unwrap_err();
            assert!(matches!(error, UsageError::MissingProgram), "{error}");
        }

        #[test]
        fn requires_cwd() {
            let error = parse_args(&["--", "true"]).unwrap_err();
            assert!(matches!(error, UsageError::MissingCwd), "{error}");
        }

        #[test]
        fn parses_env_pairs() {
            let dir = existing_dir();
            let invocation = run_of(
                parse_args(&[
                    "--env",
                    "FOO=1",
                    "--env=BAR=two=2",
                    "--cwd",
                    &dir,
                    "--",
                    "true",
                ])
                .unwrap(),
            );
            assert_eq!(
                invocation.env,
                vec![
                    (OsString::from("FOO"), OsString::from("1")),
                    (OsString::from("BAR"), OsString::from("two=2")),
                ]
            );
        }

        #[test]
        fn rejects_malformed_env() {
            let dir = existing_dir();
            for bad in ["NOEQUALS", "1BAD=x", "=x", "BAD-NAME=x"] {
                let error = parse_args(&["--env", bad, "--cwd", &dir, "--", "true"]).unwrap_err();
                assert!(
                    matches!(error, UsageError::MalformedEnv(_)),
                    "{bad}: {error}"
                );
            }
        }

        #[test]
        fn rejects_relative_cwd() {
            let error = parse_args(&["--cwd", "relative/dir", "--", "true"]).unwrap_err();
            assert!(matches!(error, UsageError::CwdNotAbsolute(_)), "{error}");
        }

        #[test]
        fn rejects_unresolvable_cwd() {
            let missing = std::env::temp_dir()
                .join("dip-exec-definitely-not-here")
                .to_str()
                .expect("temp dir is UTF-8")
                .to_owned();
            let error = parse_args(&["--cwd", &missing, "--", "true"]).unwrap_err();
            assert!(
                matches!(error, UsageError::CwdUnresolvable { .. }),
                "{error}"
            );
        }

        #[cfg(unix)]
        #[test]
        fn rejects_filesystem_root_cwd() {
            let error = parse_args(&["--cwd", "/", "--", "true"]).unwrap_err();
            assert!(matches!(error, UsageError::CwdIsFilesystemRoot), "{error}");
        }

        #[test]
        fn parses_help_and_policy() {
            assert!(matches!(parse_args(&["--help"]).unwrap(), Action::Help));
            assert!(matches!(parse_args(&["--policy"]).unwrap(), Action::Policy));
        }

        #[test]
        fn parses_kill_after() {
            let dir = existing_dir();
            let invocation =
                run_of(parse_args(&["--kill-after", "30", "--cwd", &dir, "--", "true"]).unwrap());
            assert_eq!(invocation.kill_after, Some(30));
            let invocation =
                run_of(parse_args(&["--kill-after=600", "--cwd", &dir, "--", "true"]).unwrap());
            assert_eq!(invocation.kill_after, Some(600));
        }

        #[test]
        fn rejects_malformed_kill_after() {
            let dir = existing_dir();
            for bad in ["0", "-1", "abc", ""] {
                let error =
                    parse_args(&["--kill-after", bad, "--cwd", &dir, "--", "true"]).unwrap_err();
                assert!(
                    matches!(error, UsageError::MalformedKillAfter(_)),
                    "{bad}: {error}"
                );
            }
            let error = parse_args(&[
                "--kill-after",
                "1",
                "--kill-after",
                "2",
                "--cwd",
                &dir,
                "--",
                "true",
            ])
            .unwrap_err();
            assert!(matches!(error, UsageError::DuplicateOption("--kill-after")));
        }

        #[test]
        fn kill_after_is_none_by_default() {
            let dir = existing_dir();
            let invocation = run_of(parse_args(&["--cwd", &dir, "--", "true"]).unwrap());
            assert_eq!(invocation.kill_after, None);
        }
    }
}

// ---------------------------------------------------------------------------
// Linux sandbox implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod sandbox {
    use std::ffi::{CString, OsStr, OsString};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    use crate::args::Invocation;
    use crate::{
        DEFAULT_PATH, DENY_NETWORK, EXIT_EXEC, EXIT_SANDBOX, EXIT_UNAVAILABLE, RLIMITS, RO_PATHS,
        RW_PATHS, RX_PATHS, RlimitResource, STUDENT_USER, X_PATHS,
    };

    // Landlock filesystem access rights (uapi/linux/landlock.h).
    const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    // ABI 2 (Linux 5.19): cross-directory renames/links.
    const ACCESS_FS_REFER: u64 = 1 << 13;
    // ABI 3 (Linux 6.2): truncate(2) and O_TRUNC.
    const ACCESS_FS_TRUNCATE: u64 = 1 << 14;
    // ABI 5 (Linux 6.10) adds ioctl(2) on character/block devices.
    const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

    // Landlock network access rights (uapi/linux/landlock.h, ABI 4 / 6.7).
    const ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    const CREATE_RULESET_VERSION: usize = 1;
    const RULE_PATH_BENEATH: libc::c_long = 1;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        // ABI 4 (Linux 6.7): TCP bind/connect scoping. Older kernels accept
        // the extended size as long as the tail is zero, but to stay strict
        // the wrapper passes the size that matches the probed ABI.
        handled_access_net: u64,
    }

    #[repr(C)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    pub fn abi_version() -> Option<i32> {
        // SAFETY: version probe uses a null attribute with zero size, the
        // documented Landlock query form; no user memory is touched.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                CREATE_RULESET_VERSION,
            )
        };
        (ret >= 1).then_some(ret as i32)
    }

    pub fn run(invocation: Invocation) -> ExitCode {
        // Read the debug flag before the environment is replaced.
        let debug = std::env::var_os("DIP_EXEC_DEBUG").is_some();

        // Resolve the student account before anything else: getpwnam walks
        // /etc/passwd (possibly through NSS), which is cheapest while the
        // process still runs as root and outside the Landlock scope.
        let account = match resolve_student_account(STUDENT_USER) {
            Ok(account) => account,
            Err(error) => {
                eprintln!("dip-exec: cannot resolve student account {STUDENT_USER:?}: {error}");
                return ExitCode::from(EXIT_SANDBOX);
            }
        };
        if account.is_some() && current_euid() != 0 {
            eprintln!(
                "dip-exec: policy requires a privilege drop to {STUDENT_USER:?} but the \
                 wrapper did not start as root (fail-closed)"
            );
            return ExitCode::from(EXIT_SANDBOX);
        }

        // Probe the ABI before forking so failures are reported directly.
        let Some(abi) = abi_version() else {
            eprintln!("dip-exec: Landlock is unavailable on this kernel (fail-closed)");
            return ExitCode::from(EXIT_UNAVAILABLE);
        };
        if DENY_NETWORK && abi < 4 {
            eprintln!(
                "dip-exec: `net deny` needs the Landlock network scope (kernel ABI 4, \
                 Linux 6.7+); this kernel reports ABI {abi} (fail-closed)"
            );
            return ExitCode::from(EXIT_UNAVAILABLE);
        }

        // Watchdog: fork once. The parent stays root and waits on the child;
        // SIGKILLing an unprivileged student tree needs privileges the student
        // itself must not hold, so the killer remains root while the killed
        // side continues into the sandbox below.
        if let Some(secs) = invocation.kill_after {
            // SAFETY: the process is single-threaded here; fork's async-signal
            // hazards only apply with concurrent threads.
            match unsafe { libc::fork() } {
                0 => {
                    // Move into our own process group so one kill(-pgid) can
                    // reap the whole tree later. The parent performs the same
                    // call to close the race window.
                    // SAFETY: setpgid on self, no pointers involved.
                    unsafe { libc::setpgid(0, 0) };
                }
                pid if pid > 0 => {
                    // SAFETY: setpgid on the freshly forked child; both sides
                    // calling is the standard idempotent dance.
                    unsafe { libc::setpgid(pid, pid) };
                    return watch_child(pid, secs);
                }
                _ => {
                    eprintln!(
                        "dip-exec: cannot fork the watchdog: {}",
                        io::Error::last_os_error()
                    );
                    return ExitCode::from(EXIT_SANDBOX);
                }
            }
        }

        if let Err(error) = install_environment(&invocation) {
            eprintln!("dip-exec: cannot prepare environment: {error}");
            return ExitCode::from(EXIT_SANDBOX);
        }
        if let Err(error) = prepare_student_tree(&invocation.cwd, account, debug) {
            eprintln!("dip-exec: cannot prepare the student directory: {error}");
            return ExitCode::from(EXIT_SANDBOX);
        }
        if let Err(error) = apply_rlimits() {
            eprintln!("dip-exec: cannot apply rlimits: {error}");
            return ExitCode::from(EXIT_SANDBOX);
        }

        let handled = handled_access(abi);
        let handled_net = if DENY_NETWORK {
            ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
        } else {
            0
        };
        let ruleset = match create_ruleset(handled, handled_net, ruleset_attr_size(abi)) {
            Ok(fd) => fd,
            Err(error) => {
                eprintln!("dip-exec: landlock_create_ruleset failed: {error}");
                return ExitCode::from(EXIT_SANDBOX);
            }
        };
        if let Err(error) = install_rules(ruleset, &invocation.cwd, handled, debug) {
            eprintln!("dip-exec: cannot install sandbox rules: {error}");
            return ExitCode::from(EXIT_SANDBOX);
        }
        if let Err(error) = chdir(&invocation.cwd) {
            eprintln!("dip-exec: cannot chdir into {:?}: {error}", invocation.cwd);
            return ExitCode::from(EXIT_SANDBOX);
        }
        if let Err(error) = restrict_self(ruleset) {
            eprintln!("dip-exec: landlock_restrict_self failed: {error}");
            return ExitCode::from(EXIT_SANDBOX);
        }
        // Drop privileges after Landlock: setuid(2) is not Landlock-gated, and
        // the read rules above already took effect, so the DAC checks below
        // apply as the student account.
        if let Some(account) = account {
            if let Err(error) = drop_privs(account) {
                eprintln!("dip-exec: cannot drop privileges: {error}");
                return ExitCode::from(EXIT_SANDBOX);
            }
        }
        // Install seccomp last: the filter denies the *setuid family, so the
        // privilege transition above must already have happened. Filters are
        // inherited across execve and cannot be removed.
        if let Err(error) = crate::seccomp::install() {
            eprintln!("dip-exec: cannot install the seccomp filter: {error}");
            return ExitCode::from(EXIT_SANDBOX);
        }

        match exec(&invocation.program, &invocation.argv) {
            Ok(never) => match never {},
            Err(error) => {
                eprintln!("dip-exec: cannot exec {:?}: {error}", invocation.program);
                ExitCode::from(EXIT_EXEC)
            }
        }
    }

    fn handled_access(abi: i32) -> u64 {
        let mut access = ACCESS_FS_EXECUTE
            | ACCESS_FS_WRITE_FILE
            | ACCESS_FS_READ_FILE
            | ACCESS_FS_READ_DIR
            | ACCESS_FS_REMOVE_DIR
            | ACCESS_FS_REMOVE_FILE
            | ACCESS_FS_MAKE_CHAR
            | ACCESS_FS_MAKE_DIR
            | ACCESS_FS_MAKE_REG
            | ACCESS_FS_MAKE_SOCK
            | ACCESS_FS_MAKE_FIFO
            | ACCESS_FS_MAKE_BLOCK
            | ACCESS_FS_MAKE_SYM;
        if abi >= 2 {
            access |= ACCESS_FS_REFER;
        }
        if abi >= 3 {
            access |= ACCESS_FS_TRUNCATE;
        }
        if abi >= 5 {
            access |= ACCESS_FS_IOCTL_DEV;
        }
        access
    }

    /// `sizeof(landlock_ruleset_attr)` as the kernel expects it for `abi`:
    /// filesystem-only through ABI 3, plus the network word from ABI 4.
    fn ruleset_attr_size(abi: i32) -> usize {
        if abi >= 4 {
            std::mem::size_of::<RulesetAttr>()
        } else {
            std::mem::size_of::<u64>()
        }
    }

    fn create_ruleset(handled_fs: u64, handled_net: u64, size: usize) -> io::Result<i32> {
        let attr = RulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };
        // SAFETY: `attr` outlives the call and `size` matches the probed ABI
        // layout (the network word is zero when not denied).
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                size,
                0usize,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as i32)
        }
    }

    fn install_rules(
        ruleset: i32,
        writable_root: &Path,
        handled: u64,
        debug: bool,
    ) -> io::Result<()> {
        add_path(ruleset, writable_root, handled)?;

        let read_only = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
        let read_exec = read_only | ACCESS_FS_EXECUTE;
        let groups: [(&[&str], u64); 4] = [
            (RW_PATHS, handled),
            (RX_PATHS, read_exec),
            (RO_PATHS, read_only),
            (X_PATHS, ACCESS_FS_EXECUTE),
        ];
        for (paths, access) in groups {
            for path in paths {
                match add_path(ruleset, Path::new(path), access & handled) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        if debug {
                            eprintln!("dip-exec: skipping missing rule path {path:?}");
                        }
                    }
                    Err(error) => {
                        return Err(io::Error::new(
                            error.kind(),
                            format!("rule path {path:?}: {error}"),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn add_path(ruleset: i32, path: &Path, access: u64) -> io::Result<()> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: `c_path` is a valid NUL-terminated string.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // Non-directory rules accept only rights applicable to that file type;
        // a rule with e.g. MAKE_REG on a character device is rejected with
        // EINVAL. Filter before handing the access mask to the kernel.
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fstat on the valid fd above; `libc::stat` is POD.
        let ret = unsafe { libc::fstat(fd, stat.as_mut_ptr()) };
        if ret != 0 {
            let error = io::Error::last_os_error();
            // SAFETY: `fd` was opened above and is owned by this function.
            unsafe { libc::close(fd) };
            return Err(error);
        }
        // SAFETY: fstat succeeded, so the struct is fully initialized.
        let mode = unsafe { stat.assume_init() }.st_mode;
        let access = applicable_access(mode, access);
        if access == 0 {
            // Nothing meaningful to grant for this file type.
            // SAFETY: `fd` was opened above and is owned by this function.
            unsafe { libc::close(fd) };
            return Ok(());
        }
        let attr = PathBeneathAttr {
            allowed_access: access,
            parent_fd: fd,
        };
        // SAFETY: the attribute layout matches struct landlock_path_beneath_attr
        // (u64 + i32); the fd is valid and `attr` outlives the call.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset as libc::c_long,
                RULE_PATH_BENEATH,
                &attr as *const PathBeneathAttr,
                0usize,
            )
        };
        let error = io::Error::last_os_error();
        // SAFETY: `fd` was opened above and is owned by this function.
        unsafe { libc::close(fd) };
        if ret < 0 { Err(error) } else { Ok(()) }
    }

    /// Rights the kernel accepts for a rule on a file of `mode`'s type.
    fn applicable_access(mode: libc::mode_t, access: u64) -> u64 {
        match mode & libc::S_IFMT {
            // Directory rules may carry every right (entries are covered
            // through the parent directory rule).
            libc::S_IFDIR => access,
            libc::S_IFREG => {
                access
                    & (ACCESS_FS_READ_FILE
                        | ACCESS_FS_WRITE_FILE
                        | ACCESS_FS_EXECUTE
                        | ACCESS_FS_TRUNCATE)
            }
            libc::S_IFCHR | libc::S_IFBLK => {
                access & (ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE | ACCESS_FS_IOCTL_DEV)
            }
            libc::S_IFIFO | libc::S_IFSOCK => access & (ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE),
            _ => 0,
        }
    }

    fn restrict_self(ruleset: i32) -> io::Result<()> {
        // SAFETY: prctl with literal arguments; no pointers involved.
        let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `ruleset` is a live fd from landlock_create_ruleset.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                ruleset as libc::c_long,
                0usize,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Root-side watchdog: reap the child; SIGKILL its whole process group
    /// when the deadline expires. The student tree cannot revoke the killer's
    /// privileges and cannot escape the kill via `setpgid` forking, because
    /// every process it creates is in the same group (unless the student
    /// explicitly calls setpgid itself -- see README residual risks).
    fn watch_child(child: libc::pid_t, kill_after_secs: u64) -> ExitCode {
        // Close the inherited stdio pipes first: the server's readers must see
        // EOF exactly when the student tree dies, not when the watchdog does.
        // SAFETY: close on the descriptors inherited from the server spawn.
        for fd in 0..=2 {
            unsafe { libc::close(fd) };
        }
        let deadline = Instant::now() + Duration::from_secs(kill_after_secs);
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: waitpid with WNOHANG on a direct child.
            let ret = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
            if ret == child {
                return wait_status_to_exit_code(status);
            }
            if ret < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                eprintln!("dip-exec: watchdog waitpid failed: {error}");
                return ExitCode::from(EXIT_SANDBOX);
            }
            if Instant::now() >= deadline {
                // SAFETY: negative pid targets the child's process group
                // (established right after fork); SIGKILL cannot be caught.
                unsafe { libc::kill(-child, libc::SIGKILL) };
                loop {
                    // SAFETY: blocking waitpid on a direct child.
                    let ret = unsafe { libc::waitpid(child, &mut status, 0) };
                    if ret == child {
                        return wait_status_to_exit_code(status);
                    }
                    if ret < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        eprintln!("dip-exec: watchdog reaping failed: {error}");
                        return ExitCode::from(EXIT_SANDBOX);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Decode a `waitpid` status into the wrapper's exit-code convention
    /// (`code` for normal exits, `128+signal` for signals).
    fn wait_status_to_exit_code(status: libc::c_int) -> ExitCode {
        if libc::WIFEXITED(status) {
            let code = libc::WEXITSTATUS(status);
            ExitCode::from(u8::try_from(code).unwrap_or(EXIT_SANDBOX))
        } else if libc::WIFSIGNALED(status) {
            let signal = libc::WTERMSIG(status);
            ExitCode::from(u8::try_from(128 + i32::from(signal)).unwrap_or(EXIT_SANDBOX))
        } else {
            ExitCode::from(EXIT_SANDBOX)
        }
    }

    /// The account student code runs as after the privilege drop.
    #[derive(Clone, Copy)]
    struct Account {
        uid: libc::uid_t,
        gid: libc::gid_t,
    }

    fn current_euid() -> libc::uid_t {
        // SAFETY: pure read of the caller's effective uid. The wrapper is
        // installed setuid-root (`4750 root:dip`), so this is 0 while the
        // real uid stays the invoking account (dip).
        unsafe { libc::geteuid() }
    }

    /// Resolve the configured student account by name. Runs before the
    /// sandbox is applied, while /etc/passwd (and any NSS backend) is still
    /// reachable without restriction.
    fn resolve_student_account(name: &str) -> io::Result<Option<Account>> {
        if name.is_empty() {
            return Ok(None);
        }
        let c_name =
            CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // A 1 KiB scratch buffer exceeds the NSS advisory minimum by a wide
        // margin (the entries resolved here are a handful of short strings).
        let mut buf = [0u8; 1024];
        let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `pwd`/`buf` outlive the call; `result` is checked before use.
        let ret = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if ret != 0 {
            return Err(io::Error::from_raw_os_error(ret));
        }
        if result.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no such account: {name}"),
            ));
        }
        // SAFETY: getpwnam_r succeeded, so `pwd` is initialized and `result`
        // points at it.
        let pwd = unsafe { pwd.assume_init() };
        Ok(Some(Account {
            uid: pwd.pw_uid,
            gid: pwd.pw_gid,
        }))
    }

    fn apply_rlimits() -> io::Result<()> {
        for &(resource, soft, hard) in RLIMITS {
            let libc_resource = match resource {
                RlimitResource::Cpu => libc::RLIMIT_CPU,
                RlimitResource::Fsize => libc::RLIMIT_FSIZE,
                RlimitResource::Core => libc::RLIMIT_CORE,
                RlimitResource::Nproc => libc::RLIMIT_NPROC,
                RlimitResource::NoFile => libc::RLIMIT_NOFILE,
                RlimitResource::MemLock => libc::RLIMIT_MEMLOCK,
                RlimitResource::As => libc::RLIMIT_AS,
            };
            // SAFETY: `limit` is plain integers matching struct rlimit; the
            // kernel copies it. RLIM_INFINITY is u64::MAX, set by `inf`.
            let limit = libc::rlimit {
                rlim_cur: soft,
                rlim_max: hard,
            };
            // SAFETY: `limit` outlives the call.
            let ret = unsafe { libc::setrlimit(libc_resource, &limit) };
            if ret != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Root -> student transition. Order matters: supplementary groups first,
    /// then the group, then the user (dropping root last keeps the earlier
    /// steps privileged).
    fn drop_privs(account: Account) -> io::Result<()> {
        // SAFETY: a null gid list clears supplementary groups; CAP_SETGID held.
        let ret = unsafe { libc::setgroups(0, std::ptr::null()) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: plain integer credentials; CAP_SETGID held.
        let ret = unsafe { libc::setgid(account.gid) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: plain integer credentials; CAP_SETUID held.
        let ret = unsafe { libc::setuid(account.uid) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn chdir(path: &Path) -> io::Result<()> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: `c_path` is a valid NUL-terminated string.
        let ret = unsafe { libc::chdir(c_path.as_ptr()) };
        if ret != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Infallible by signature: exec never returns on success.
    fn exec(program: &OsStr, argv: &[OsString]) -> Result<std::convert::Infallible, io::Error> {
        let c_program = CString::new(program.as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut c_args = Vec::with_capacity(argv.len() + 2);
        c_args.push(c_program.clone());
        for argument in argv {
            c_args.push(
                CString::new(argument.as_bytes())
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
            );
        }
        let mut pointers: Vec<*const libc::c_char> =
            c_args.iter().map(|arg| arg.as_ptr()).collect();
        pointers.push(std::ptr::null());
        // SAFETY: `pointers` is a NULL-terminated array of valid pointers that
        // outlive the call.
        unsafe { libc::execvp(c_program.as_ptr(), pointers.as_ptr()) };
        Err(io::Error::last_os_error())
    }

    fn install_environment(invocation: &Invocation) -> io::Result<()> {
        // Start from an empty environment: the server's secrets must never leak
        // into student code. Everything the child needs is passed explicitly.
        // SAFETY: the process is single-threaded here; no other thread can be
        // touching the environment concurrently.
        unsafe { libc::clearenv() };

        let cwd = invocation.cwd.as_os_str();
        // The shared read-only Python environment comes first: `python3` inside
        // the sandbox must resolve to the warmed venv (numpy/pandas/matplotlib/
        // python-pptx/reportlab...), not to the bare system interpreter. A
        // missing directory is simply skipped by PATH lookup, so images without
        // that environment degrade to the system python.
        setenv("PATH", OsStr::new(DEFAULT_PATH))?;
        setenv("HOME", cwd)?;
        for (name, subdir) in [
            ("TMPDIR", ".tmp"),
            ("XDG_CACHE_HOME", ".cache"),
            ("XDG_CONFIG_HOME", ".config"),
            ("PYTHONPYCACHEPREFIX", ".pycache"),
        ] {
            setenv(name, invocation.cwd.join(subdir).as_os_str())?;
        }
        // joblib probes /dev/shm, which the sandbox deliberately does not grant
        // (it is a multi-tenant shared page cache). Without this the first
        // scikit-learn import prints a PermissionError warning; serial mode is
        // the intended behaviour for student-sized workloads.
        setenv("JOBLIB_MULTIPROCESSING", OsStr::new("0"))?;
        for (key, value) in &invocation.env {
            setenv(key, value)?;
        }
        Ok(())
    }

    fn setenv(key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> io::Result<()> {
        let c_key = CString::new(key.as_ref().as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let c_value = CString::new(value.as_ref().as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: both strings are valid NUL-terminated; setenv copies them.
        let ret = unsafe { libc::setenv(c_key.as_ptr(), c_value.as_ptr(), 1) };
        if ret != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Create the scratch subdirectories and, when a student account is
    /// configured, hand the writable tree to that account so student code can
    /// write into it after the privilege drop. Only the top-level directories
    /// are transferred here; long-lived student files are migrated once by
    /// the deploy step (`chown -R`), while anything a run creates afterwards
    /// is owned by the student naturally.
    fn prepare_student_tree(cwd: &Path, account: Option<Account>, debug: bool) -> io::Result<()> {
        const SCRATCH_DIRS: [&str; 4] = [".tmp", ".cache", ".config", ".pycache"];
        for name in SCRATCH_DIRS {
            let path = cwd.join(name);
            if let Err(error) = std::fs::create_dir_all(&path) {
                if debug {
                    eprintln!("dip-exec: cannot create scratch dir {path:?}: {error}");
                }
            }
        }
        if let Some(account) = account {
            transfer_ownership(cwd, &account)?;
            for name in SCRATCH_DIRS {
                transfer_ownership(&cwd.join(name), &account)?;
            }
        }
        Ok(())
    }

    fn transfer_ownership(path: &Path, account: &Account) -> io::Result<()> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: `c_path` is a valid NUL-terminated string.
        let ret = unsafe { libc::chown(c_path.as_ptr(), account.uid, account.gid) };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// seccomp deny-by-default filter over the kernel attack surface. Landlock
/// has no read-deny, so the remaining holes are closed here: socket families
/// outside AF_UNIX (UDP/ICMP/raw stay available even with the TCP scope),
/// namespace creation via unshare/setns or the clone namespace bits (userns
/// is the classic pre-escape primitive), ptrace/inspection syscalls, the
/// mount family, module/BPF/kexec loaders, and the *setuid family so a
/// compromised student process cannot re-escalate.
#[cfg(target_os = "linux")]
mod seccomp {
    use std::io;

    const SECCOMP_MODE_FILTER: libc::c_int = 2;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const ENOSYS: u32 = 38;
    const EPERM: u32 = 1;
    // linux/audit.h: 64-bit little-endian x86_64 (0xC0000000 | 62).
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

    // linux/filter.h helpers.
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JEQ_K: u16 = 0x15;
    const BPF_JSET_K: u16 = 0x45;
    const BPF_JA: u16 = 0x05;
    const BPF_RET_K: u16 = 0x06;
    const BPF_ALU_AND_K: u16 = 0x54;

    // x86_64 syscall numbers (asm/unistd_64.h).
    const NR_SOCKET: u32 = 41;
    const NR_CLONE: u32 = 56;
    const NR_CLONE3: u32 = 435;
    const NR_PTRACE: u32 = 101;
    const NR_SYSLOG: u32 = 103;
    const NR_SETUID: u32 = 105;
    const NR_SETGID: u32 = 106;
    const NR_SETREUID: u32 = 113;
    const NR_SETREGID: u32 = 114;
    const NR_SETRESUID: u32 = 117;
    const NR_SETRESGID: u32 = 119;
    const NR_CAPSET: u32 = 126;
    const NR_MKNOD: u32 = 133;
    const NR_SETFSUID: u32 = 138;
    const NR_SETFSGID: u32 = 139;
    const NR_PIVOT_ROOT: u32 = 155;
    const NR_SWAPON: u32 = 167;
    const NR_UMOUNT2: u32 = 166;
    const NR_MOUNT: u32 = 165;
    const NR_SWAPOFF: u32 = 168;
    const NR_REBOOT: u32 = 169;
    const NR_IOPL: u32 = 172;
    const NR_IOPERM: u32 = 173;
    const NR_INIT_MODULE: u32 = 175;
    const NR_DELETE_MODULE: u32 = 176;
    const NR_QUOTACTL: u32 = 179;
    const NR_KEXEC_LOAD: u32 = 246;
    const NR_ADD_KEY: u32 = 248;
    const NR_REQUEST_KEY: u32 = 249;
    const NR_KEYCTL: u32 = 250;
    const NR_MKNODAT: u32 = 259;
    const NR_UNSHARE: u32 = 272;
    const NR_PERF_EVENT_OPEN: u32 = 298;
    const NR_FANOTIFY_INIT: u32 = 300;
    const NR_NAME_TO_HANDLE_AT: u32 = 303;
    const NR_OPEN_BY_HANDLE_AT: u32 = 304;
    const NR_PROCESS_VM_READV: u32 = 310;
    const NR_PROCESS_VM_WRITEV: u32 = 311;
    const NR_FINIT_MODULE: u32 = 313;
    const NR_SETNS: u32 = 308;
    const NR_BPF: u32 = 321;
    const NR_KEXEC_FILE_LOAD: u32 = 320;
    const NR_USERFAULTFD: u32 = 323;
    const NR_OPEN_TREE: u32 = 428;
    const NR_MOVE_MOUNT: u32 = 429;
    const NR_FSOPEN: u32 = 430;
    const NR_FSCONFIG: u32 = 431;
    const NR_FSMOUNT: u32 = 432;
    const NR_FSPICK: u32 = 433;
    const NR_MOUNT_SETATTR: u32 = 442;

    /// clone(2) namespace flags (linux/sched.h). Contains NEWNS, NEWUTS,
    /// NEWIPC, NEWUSER, NEWPID, NEWNET; excludes VM/VFORK/THREAD so fork,
    /// vfork and posix_spawn keep working.
    const NAMESPACE_CLONE_MASK: u64 = 0x7c02_0000;

    /// Socket domains that reach the network. AF_UNIX (1) stays available for
    /// multiprocessing socketpairs; AF_NETLINK (16) and AF_PACKET (17) are
    /// privilege gates for unprivileged callers and are denied outright.
    const BLOCKED_SOCKET_DOMAINS: [u64; 4] = [2, 10, 16, 17];

    /// Flat deny list (no flag inspection needed).
    const BLOCKED_SYSCALLS: [u32; 47] = [
        NR_PTRACE,
        NR_SYSLOG,
        NR_SETUID,
        NR_SETGID,
        NR_SETREUID,
        NR_SETREGID,
        NR_SETRESUID,
        NR_SETRESGID,
        NR_SETFSUID,
        NR_SETFSGID,
        NR_CAPSET,
        NR_MKNOD,
        NR_MKNODAT,
        NR_MOUNT,
        NR_UMOUNT2,
        NR_PIVOT_ROOT,
        NR_SWAPON,
        NR_SWAPOFF,
        NR_REBOOT,
        NR_IOPL,
        NR_IOPERM,
        NR_INIT_MODULE,
        NR_FINIT_MODULE,
        NR_DELETE_MODULE,
        NR_QUOTACTL,
        NR_KEXEC_LOAD,
        NR_KEXEC_FILE_LOAD,
        NR_ADD_KEY,
        NR_REQUEST_KEY,
        NR_KEYCTL,
        NR_UNSHARE,
        NR_SETNS,
        NR_PERF_EVENT_OPEN,
        NR_FANOTIFY_INIT,
        NR_NAME_TO_HANDLE_AT,
        NR_OPEN_BY_HANDLE_AT,
        NR_PROCESS_VM_READV,
        NR_PROCESS_VM_WRITEV,
        NR_BPF,
        NR_USERFAULTFD,
        NR_OPEN_TREE,
        NR_MOVE_MOUNT,
        NR_FSOPEN,
        NR_FSCONFIG,
        NR_FSMOUNT,
        NR_FSPICK,
        NR_MOUNT_SETATTR,
    ];

    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    /// Install the filter. Requires PR_SET_NO_NEW_PRIVS, which the wrapper
    /// sets before this point; the filter survives execve and cannot be
    /// removed by any means short of a kernel exploit.
    pub fn install() -> io::Result<()> {
        let program = build_program();
        let fprog = SockFprog {
            len: program.len() as u16,
            filter: program.as_ptr(),
        };
        // SAFETY: `fprog`/`program` outlive the prctl call; the kernel copies
        // the program before returning. PR_SET_SECCOMP with MODE_FILTER needs
        // no_new_privs, set by the caller.
        let ret = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &fprog as *const SockFprog,
                0usize,
                0usize,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    fn jump(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    /// Assemble the BPF program: arch gate, flat deny list, flag-inspecting
    /// blocks for clone/socket, ENOSYS for clone3 (glibc falls back), allow.
    fn build_program() -> Vec<SockFilter> {
        let mut program = Vec::with_capacity(160);
        let mut eperm_fixups = Vec::new();
        let mut enosys_fixups = Vec::new();

        // Gate on the architecture: syscall numbers are per-arch, so a 32-bit
        // execve could otherwise bypass the table below. On a match jump over
        // the ENOSYS epilogue into the chain (which begins with the nr load);
        // anything else falls into the epilogue. The nr load MUST sit on the
        // match path: the chain below compares against A, so a stale arch
        // value would silently allow every syscall (observed on 6.8).
        program.push(stmt(BPF_LD_W_ABS, 4)); // seccomp_data.arch
        program.push(jump(BPF_JEQ_K, 1, 0, AUDIT_ARCH_X86_64));
        program.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | ENOSYS));
        program.push(stmt(BPF_LD_W_ABS, 0)); // seccomp_data.nr, on the match path

        for &nr in &BLOCKED_SYSCALLS {
            program.push(jump(BPF_JEQ_K, 0, 1, nr));
            eperm_fixups.push(program.len());
            program.push(stmt(BPF_JA, 0));
        }

        // clone(2): deny only when a namespace flag is present.
        program.push(jump(BPF_JEQ_K, 0, 5, NR_CLONE));
        program.push(stmt(BPF_LD_W_ABS, 16)); // seccomp_data.args[0] = flags
        program.push(stmt(BPF_ALU_AND_K, NAMESPACE_CLONE_MASK as u32));
        program.push(jump(BPF_JSET_K, 0, 1, NAMESPACE_CLONE_MASK as u32));
        eperm_fixups.push(program.len());
        program.push(stmt(BPF_JA, 0));
        program.push(stmt(BPF_LD_W_ABS, 0)); // reload nr

        // socket(2): deny network families, keep AF_UNIX.
        program.push(jump(BPF_JEQ_K, 0, 9, NR_SOCKET));
        program.push(stmt(BPF_LD_W_ABS, 16)); // args[0] = domain
        for &domain in &BLOCKED_SOCKET_DOMAINS {
            program.push(jump(BPF_JEQ_K, 0, 1, domain as u32));
            eperm_fixups.push(program.len());
            program.push(stmt(BPF_JA, 0));
        }
        program.push(stmt(BPF_LD_W_ABS, 0)); // reload nr

        // clone3(2): flags hide behind a pointer BPF cannot dereference;
        // ENOSYS makes glibc fall back to plain clone (which IS inspected).
        program.push(jump(BPF_JEQ_K, 0, 1, NR_CLONE3));
        enosys_fixups.push(program.len());
        program.push(stmt(BPF_JA, 0));

        program.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));

        let allow_index = program.len() - 1;
        program.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | EPERM));
        program.push(stmt(BPF_RET_K, SECCOMP_RET_ERRNO | ENOSYS));
        let eperm_index = allow_index + 1;
        let enosys_index = allow_index + 2;
        for index in eperm_fixups {
            program[index].k = (eperm_index - index - 1) as u32;
        }
        for index in enosys_fixups {
            program[index].k = (enosys_index - index - 1) as u32;
        }
        program
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        #[ignore] // debug helper: cargo test dump_program -- --ignored --nocapture
        fn dump_program() {
            for (index, instruction) in build_program().iter().enumerate() {
                eprintln!(
                    "[{index:3}] code=0x{code:04x} jt={} jf={} k=0x{k:016x}",
                    instruction.jt,
                    instruction.jf,
                    code = instruction.code,
                    k = instruction.k,
                );
            }
        }

        #[test]
        fn program_shape_is_sane() {
            let program = build_program();
            assert_eq!(program.last().unwrap().k, SECCOMP_RET_ERRNO | ENOSYS);
            // The instruction before the ENOSYS return is the EPERM return.
            assert_eq!(program[program.len() - 2].k, SECCOMP_RET_ERRNO | EPERM);
            // Every JA fixup must land within the program.
            for (index, instruction) in program.iter().enumerate() {
                if instruction.code == BPF_JA && index > 3 {
                    let target = index as u32 + 1 + instruction.k;
                    assert!(
                        target < program.len() as u32,
                        "JA at {index} lands at {target}"
                    );
                }
            }
        }

        #[test]
        fn arch_gate_routes_matches_through_the_nr_load() {
            // Regression (two bugs, one lesson):
            // 1. jt/jf swapped once -> every syscall took the ENOSYS branch.
            // 2. nr was loaded on the non-match path only -> on a match the
            //    chain compared against the stale arch value and allowed
            //    everything. The nr load MUST lie on the match path.
            let program = build_program();
            assert_eq!(program[1].code, BPF_JEQ_K);
            assert_eq!(program[1].k, AUDIT_ARCH_X86_64);
            assert_eq!(program[1].jt, 1, "arch match must skip the ENOSYS epilogue");
            assert_eq!(
                program[1].jf, 0,
                "non-x86_64 must fall into the ENOSYS epilogue"
            );
            assert_eq!(program[2].k, SECCOMP_RET_ERRNO | ENOSYS);
            assert_eq!(program[3].code, BPF_LD_W_ABS);
            assert_eq!(program[3].k, 0, "nr load must sit on the match path");
        }

        #[test]
        fn clone_mask_excludes_fork_primitives() {
            // VM|VFORK|THREAD|PARENT_SETTID... must not be covered.
            const CLONE_VM: u64 = 0x100;
            const CLONE_VFORK: u64 = 0x4000;
            const CLONE_THREAD: u64 = 0x0001_0000;
            assert_eq!(
                NAMESPACE_CLONE_MASK & (CLONE_VM | CLONE_VFORK | CLONE_THREAD),
                0
            );
            // NEWUSER/NEWNET/NEWNS must be covered.
            const CLONE_NEWNS: u64 = 0x0002_0000;
            const CLONE_NEWUSER: u64 = 0x1000_0000;
            const CLONE_NEWNET: u64 = 0x4000_0000;
            assert_eq!(
                NAMESPACE_CLONE_MASK & (CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWNET),
                CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWNET
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod sandbox {
    use crate::EXIT_UNAVAILABLE;
    use crate::args::Invocation;
    use std::process::ExitCode;

    pub fn run(_invocation: Invocation) -> ExitCode {
        eprintln!("dip-exec: only supported on Linux (fail-closed)");
        ExitCode::from(EXIT_UNAVAILABLE)
    }
}
