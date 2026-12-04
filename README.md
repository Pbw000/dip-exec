# dip-exec

Fail-closed **Landlock** sandbox wrapper for per-execution student code in the
dip agent. One process per execution, spawned by the server, sandboxed by the
kernel before the student command ever runs.

- **Compile-time policy.** `config/sandbox.conf` is parsed by `build.rs` and
  baked into the binary as `&'static` path lists plus a config digest. Changing
  the policy requires a rebuild; `dip-exec --policy` prints what is baked in.
- **Runtime writable root.** The only writable location is the mandatory
  `--cwd <DIR>` argument (the student's own directory).
- **No shell.** The target command is handed over as an explicit argv vector;
  shell metacharacters in arguments are inert by construction.
- **Fail-closed.** If Landlock is unavailable or any rule cannot be applied,
  the wrapper refuses to execute (exit 125/126) instead of degrading.

## Usage

```text
dip-exec --cwd <DIR> [--env KEY=VALUE]... -- <PROGRAM> [ARGS...]
dip-exec --policy
dip-exec --help
```

| Exit code | Meaning |
|---|---|
| target's own | execution finished |
| 2 | usage error |
| 125 | Landlock unavailable on this kernel |
| 126 | sandbox setup failed |
| 127 | exec of the target program failed |

Typical server-side invocation:

```rust
let child = Command::new("/opt/dip_agent/dip-exec")
    .arg("--cwd").arg(student_dir)
    .arg("--")
    .arg("bash").arg("-c").arg(script)
    .stdout(Stdio::piped())
    .spawn()?;
```

`--cwd` is canonicalized once and must be an absolute, existing directory other
than `/`.

## Environment

The inherited environment is **cleared** before exec (server secrets never reach
student code). The wrapper then sets:

| Variable | Value |
|---|---|
| `PATH` | `/opt/dip/py/bin:/usr/local/bin:/usr/bin:/bin` — the shared read-only Python venv first, so `python3` is the warmed scientific/office stack (override with `--env`) |
| `HOME` | `<cwd>` |
| `TMPDIR` | `<cwd>/.tmp` |
| `XDG_CACHE_HOME` / `XDG_CONFIG_HOME` | `<cwd>/.cache` / `<cwd>/.config` |
| `PYTHONPYCACHEPREFIX` | `<cwd>/.pycache` (keeps shared site-packages read-only) |
| `JOBLIB_MULTIPROCESSING` | `0` (no `/dev/shm` grant: joblib/sklearn stay serial) |

Scratch directories are created (best effort) before the rules are applied.
Anything else the student process needs must be passed with `--env KEY=VALUE`.

## Policy file

`config/sandbox.conf`, line-oriented:

```text
ro <ABSOLUTE_PATH>   read_file + read_dir
rx <ABSOLUTE_PATH>   ro + execute
x  <ABSOLUTE_PATH>   execute only (directory traversal / exec)
rw <ABSOLUTE_PATH>   full filesystem rights
```

Landlock only reaches a path if every ancestor directory carries the EXECUTE
right, which is why the shipped config grants `x /` (traverse + exec anywhere,
reads still restricted to the rules below).

The student's writable directory is **not** configured here: it is the runtime
`--cwd`. Missing rule paths on the deployed host are skipped (they cannot leak
anything); add `DIP_EXEC_DEBUG=1` to see them.

Landlock rights are negotiated against the detected ABI (v1 core, `REFER` at
v2 / Linux 5.19, `TRUNCATE` at v3 / 6.2, network at v4 / 6.7 — not mediated
here, `IOCTL_DEV` at v5 / 6.10).

## Building

```bash
cargo build --release
cargo test            # unit tests everywhere; integration tests on Linux only
```

Deploy: copy `target/release/dip-exec` next to the dip server binary
(`/opt/dip_agent/`); the directory must be writable by the install user before
the binary is made immutable.

## Security model / residual risks

- Kernel-enforced path boundary; the application-level PathGuard remains the
  first layer (per-student routing, fail-closed on its own).
- Landlock does **not** mediate: network access, CPU/memory/IO quotas (use
  cgroup v2), or ptrace (rely on `kernel.yama.ptrace_scope`).
- Landlock restrictions are irreversible and per-process; the server process is
  never restricted — only the spawned wrapper is.
- The wrapper never forks: the server spawns it via `posix_spawn`, so no
  multi-threaded fork/exec hazard exists.

## License

AGPL-3.0-or-later — see [LICENSE](LICENSE).
