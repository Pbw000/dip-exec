//! `dip-exec` -- a fail-closed Landlock sandbox wrapper.
//!
//! Spawned once per student execution by the dip server. It applies a
//! compile-time-baked Landlock policy (plus the mandatory writable `--cwd`
//! root) to itself, then `execvp`s the target program. The command is taken as
//! an explicit argv vector; no shell is ever involved, so shell
//! metacharacters in arguments are inert.
//!
//! ```text
//! dip-exec --cwd <DIR> [--env KEY=VALUE]... -- <PROGRAM> [ARGS...]
//! dip-exec --policy
//! dip-exec --help
//! ```
//!
//! Exit codes: 2 usage, 125 Landlock unavailable, 126 sandbox setup failed,
//! 127 exec failed; otherwise the target program's own status.

use std::process::ExitCode;

include!(concat!(env!("OUT_DIR"), "/sandbox_policy.rs"));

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
                Some("--") => {
                    let program = arguments.next().ok_or(UsageError::MissingProgram)?;
                    let argv: Vec<OsString> = arguments.collect();
                    let cwd = cwd.ok_or(UsageError::MissingCwd)?;
                    return Ok(Action::Run(Invocation {
                        cwd: validate_cwd(cwd)?,
                        env,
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

    use crate::args::Invocation;
    use crate::{
        DEFAULT_PATH, EXIT_EXEC, EXIT_SANDBOX, EXIT_UNAVAILABLE, RO_PATHS, RW_PATHS, RX_PATHS,
        X_PATHS,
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
    // ABI 4 (Linux 6.7) adds network rights (unused here); ABI 5 (Linux 6.10)
    // adds ioctl(2) on character/block devices.
    const ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

    const CREATE_RULESET_VERSION: usize = 1;
    const RULE_PATH_BENEATH: libc::c_long = 1;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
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

        if let Err(error) = install_environment(&invocation) {
            eprintln!("dip-exec: cannot prepare environment: {error}");
            return ExitCode::from(EXIT_SANDBOX);
        }
        prepare_scratch(&invocation.cwd, debug);

        let Some(abi) = abi_version() else {
            eprintln!("dip-exec: Landlock is unavailable on this kernel (fail-closed)");
            return ExitCode::from(EXIT_UNAVAILABLE);
        };
        let handled = handled_access(abi);
        let ruleset = match create_ruleset(handled) {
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

    fn create_ruleset(handled: u64) -> io::Result<i32> {
        let attr = RulesetAttr {
            handled_access_fs: handled,
        };
        // SAFETY: `attr` outlives the call and the size matches the C layout.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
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

    fn prepare_scratch(cwd: &Path, debug: bool) {
        for name in [".tmp", ".cache", ".config", ".pycache"] {
            let path = cwd.join(name);
            if let Err(error) = std::fs::create_dir_all(&path) {
                if debug {
                    eprintln!("dip-exec: cannot create scratch dir {path:?}: {error}");
                }
            }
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
