> **Archived (2026-12-05).** This wrapper has been superseded by
> [`exec-sandbox`](https://github.com/Pbw000/exec-sandbox), a rewrite on
> memory-safe high-level crates (`landlock`, `nix`, `seccompiler`) with an
> identical CLI, exit-code contract and policy semantics. The dip agent now
> deploys `exec-sandbox` as its student execution backend. This repository is
> kept read-only for history.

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

## Usage

```text
dip-exec --cwd <DIR> [--env KEY=VALUE]... [--kill-after SECS] -- <PROGRAM> [ARGS...]
dip-exec --policy
dip-exec --help
```

With `--kill-after` the wrapper forks a root **watchdog**: the child continues
into the sandbox, the parent stays root and SIGKILLs the child's whole process
group when the deadline expires. The server — unprivileged once student code
drops to the student account — cannot signal that tree itself, so the timeout
enforcement lives in the wrapper. The parent also closes its stdio copies so
the server's output readers see EOF exactly when the student tree dies.

## Policy file

`config/sandbox.conf`, line-oriented:

```text
ro <ABSOLUTE_PATH>    read_file + read_dir
rx <ABSOLUTE_PATH>    ro + execute
x  <ABSOLUTE_PATH>    execute only (directory traversal / exec)
rw <ABSOLUTE_PATH>    full filesystem rights
net deny              reject every TCP bind/connect (Landlock network scope)
user <NAME>           drop privileges to this account before exec (root only)
rlimit <RES> <S> <H>  setrlimit before exec: cpu/fsize/nofile/nproc/as/memlock/core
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
- **Privilege drop.** When the policy declares `user`, the wrapper must start
  as root (install as `4750 root:dip`: setuid root, executable only by the
  server's group) and execs the target under the student account. Landlock has
  no read-deny, so without the drop every world-readable file on the host —
  `/etc/shadow` among them, if the policy grants `ro /etc` as a whole — is
  readable from inside the sandbox. The shipped config instead whitelists
  individual `/etc` entries.
- **Network deny.** `net deny` scopes out TCP bind/connect through the
  Landlock network scope (ABI 4 / Linux 6.7+; older kernels fail closed with
  exit 125). A built-in seccomp filter (deny-by-default over the kernel attack
  surface) cuts the remaining families: `socket()` outside AF_UNIX, the
  clone(2) namespace bits, `clone3` (ENOSYS so glibc falls back to an
  inspected clone), ptrace/process_vm_*, the mount family, BPF, modules,
  kexec, keyrings, userfaultfd, mknod, and the *setuid family.
- **Resource limits.** `rlimit` directives bound per-process CPU, address
  space, process count, file size, and descriptors. RLIMIT_CORE is pinned to
  0: core dumps are memory disclosures. A hard cgroup-v2 tree limit (memory,
  pids) remains the recommended second layer.
- Landlock restrictions are irreversible and per-process; the server process is
  never restricted — only the spawned wrapper (and its child) is.
- With `--kill-after` the wrapper forks: the watchdog parent is a plain
  waitpid/kill loop with no student-controlled input, single-threaded before
  the fork, and closes stdio immediately.
- Residual, accepted: a student process that calls `setpgid` itself can escape
  the watchdog's process-group kill (CPU/AS/FSIZE limits and the 600 s tool
  timeout still bound it); `/dev/shm` stays world-readable (world-writable
  access is denied by the missing write grant); process-group-crossing cgroup
  isolation is future work.

## License

AGPL-3.0-or-later — see [LICENSE](LICENSE).
