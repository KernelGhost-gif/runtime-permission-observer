# Runtime Permission Observer (RPO)

RPO is a local, observation-only Linux runtime activity and permission intelligence tool. It builds a process inventory from `/proc`, records process lifecycle and credential/capability-set changes, correlates visible TCP/connected-UDP sockets, stores normalized events in SQLite, compares observed behavior with user-declared permissions, and generates review-only Seccomp/Landlock suggestions. An optional BCC/eBPF collector traces a deliberately selected syscall set when the host supports it.

> **Coverage is explicit.** Procfs polling can miss short-lived processes, credential transitions between scans, transient/failed connections and resources hidden by namespaces or access controls. Procfs does not provide file-open auditing. File and syscall attempt/result events are emitted only when the optional BCC collector actually loads. RPO is not a complete audit subsystem, does not enforce policies, and does not send telemetry.

## Install

Requires Linux and Python 3.10+. The core package uses only the Python standard library.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
rpo status
```

Optional eBPF collection requires the distribution's BCC runtime and Python bindings (package names commonly include `bpfcc-tools` and `python3-bpfcc`). Kernel headers, tracepoints, BPF verifier support and permission to load BPF programs are also required. Depending on kernel/distribution, this may require root or narrowly scoped capabilities such as `CAP_BPF` and `CAP_PERFMON`; older systems may require `CAP_SYS_ADMIN`. Do not grant capabilities blindly. RPO attempts to load the collector when monitoring starts and reports a failure reason; procfs monitoring continues without it.

## Quick start

```sh
rpo status
rpo verify --json
rpo backup ./rpo-backup.zip
rpo doctor --json
rpo processes
rpo tree
rpo tree <PID> --max-depth 32
rpo inspect <PID>
rpo monitor                         # BCC/eBPF is attempted; procfs fallback remains available
rpo monitor --no-ebpf --duration 30
rpo monitor --interval 1 --network-interval 5 --max-db-mb 128 --retention-days 30
rpo timeline <PID>
rpo report --since 24h
rpo policy generate <PID> --output ./review-policy.json
rpo manifest <PID> --output ./app-permissions.json
rpo report --manifest ./app-permissions.json
rpo export --format jsonl --since 24h --output ./events.jsonl
```

Monitoring may run unprivileged. It sees only processes and resources the invoking user can inspect. Do not run as root unless broader visibility is required and authorized. RPO never invokes `sudo` or changes system permissions.

## Collection and provenance

| Signal | Collector | Semantics |
|---|---|---|
| Process first seen / absent / state changes, parent PID, executable path/hash | `/proc` polling | Medium confidence; scan-time observation, not an exact kernel event. Short-lived processes may be missed. |
| Real/effective UID/GID and effective capability-set changes | `/proc` polling | Changes between snapshots. `CapEff` is a bitmask. This detects observed effective-set changes, not each capability check. |
| PID and network namespace identity | `/proc` | Snapshot metadata. Unreadable/racing processes are skipped. |
| Established TCP and connected UDP peers | `/proc/PID/net` + `/proc/PID/fd` | Best-effort socket inode correlation, medium confidence. Transient/failed connect attempts may be missed. |
| Direct and `*at` opens, execution, connects, chmod/chown, unlink/rename/mkdir/link/symlink/truncate/mknod/xattr, mount/namespace operations, UID/GID changes, `prctl`, Seccomp, Landlock, ptrace, BPF and module syscalls | BCC/eBPF raw syscall tracepoints | High confidence when loaded; selected syscall list, not a complete syscall/filesystem/network/capability audit. Failed syscall returns are retained. |
| Individual capability authorization checks | Not currently collected | Only `/proc` effective capability snapshots and `capset` syscall attempts are observed. |
| File contents, read/write byte counts, command lines, environment variables, DNS names, packet payloads | Not collected | Explicitly out of scope. |

The eBPF collector captures syscall entry arguments and exit return values for a bounded allowlist. The kernel monotonic timestamp is converted to wall time at delivery. `openat2` path events are observed, but its `open_how` flags are not decoded, so RPO does not infer read/write mode for those events. If the collector cannot import BCC, compile, pass verifier checks or attach the tracepoints, RPO surfaces that error and continues procfs-only. Perf-buffer and userspace queue loss counters are included in the monitor summary.

## Storage, privacy and retention

The default database is `$XDG_STATE_HOME/rpo/events.sqlite3` or `~/.local/state/rpo/events.sqlite3`. Newly created state directories use mode `0700`; the SQLite database is set to `0600`. `rpo status` reports the actual database and directory modes. Database paths that are symlinks or non-regular files are rejected. SQLite storage rotates to timestamped archives when the UTC day changes or the active database reaches the configured size limit. History queries, reports, timelines, exports and event counts include retained archives as well as the active database. Retention pruning removes expired archives and their sidecars. Run `rpo verify` to execute SQLite `quick_check` against the active database and retained archives. The backup manifest follows [docs/backup.schema.json](docs/backup.schema.json). `rpo backup PATH` creates an atomic owner-only ZIP containing consistent snapshots of the active database and retained archives, with per-snapshot event counts and SHA-256 checksums in its manifest. Each database can be extracted and checked independently with SQLite `quick_check`. `rpo doctor` checks procfs visibility, tracepoint readability, BCC importability and the effective `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_ADMIN` bits; it does not load a BPF program or prove the kernel will accept one.

The database is local: RPO has no network client, uploader, daemon listener, remote-control endpoint or persistence mechanism. Home-directory file paths are redacted by default to `~/[redacted]`; ambiguous relative file paths are redacted because their working directory cannot be safely resolved. `--no-redact` disables resource-path redaction for a monitoring session. Process command lines and file contents are not collected. Exports and generated policy files are created with owner-only permissions.

Protect databases, backups and exports. Filesystem mode bits do not protect against a compromised process running as the same UID or root.

## Permission intelligence and policy output

The manifest contract is published as [docs/manifest.schema.json](docs/manifest.schema.json); the example at [docs/manifest.example.json](docs/manifest.example.json) uses that schema.

`rpo report` groups events by executable hash when available and summarizes operations and network destinations. `rpo report` also lists evidence-linked security signals for successful kernel-module, BPF, ptrace, mount, namespace, UID/GID, Seccomp, Landlock, capability-gain and selected metadata operations. Severity is a triage label, not an automated maliciousness verdict; interpret it with the process, workload and observation-window context.
A user-maintained manifest can declare file read/write/metadata patterns, network destination patterns, mount targets, capabilities and syscalls. Successful filesystem mutation events are checked against write patterns, including both captured paths for rename and link operations. `rpo report --manifest FILE` reports observed deviations. The comparison is bounded by the observation window and collector coverage; missing events do not prove that an application never performs an operation.

`rpo policy generate PID` writes or prints:

- A conservative Seccomp suggestion containing only syscalls that returned success during the observation window; failed attempts remain visible in the manifest evidence but are not allowlisted.
- A Landlock-style list of exact unredacted paths and access modes inferred from successful `openat` observations.
- A structured permission-manifest template and observed-permission summary.

Generated policies are **review material only**. The suggested Seccomp default action is `SCMP_ACT_ERRNO`; applied unchanged, it would deny every syscall not explicitly allowlisted. Workloads commonly need syscalls that were not observed during a limited session. RPO marks profiles incomplete, never loads or applies these policies, and warns against deployment without representative workload testing and administrator review. Redacted paths are omitted from Landlock suggestions.

## CLI reference

```text
rpo status [--json] [--db PATH]
rpo verify [--json] [--db PATH]
rpo backup OUTPUT [--db PATH]
rpo doctor [--json]
rpo monitor [--interval SEC] [--network-interval SEC] [--duration SEC]
            [--no-network] [--no-ebpf] [--no-redact] [--db PATH]
            [--max-db-mb N] [--retention-days N]
rpo processes [--json] [--hash] [--no-redact]
rpo tree [PID] [--max-depth N] [--json] [--no-redact]
rpo inspect PID [--json] [--no-redact] [--db PATH]
rpo timeline PID [--limit N] [--json] [--db PATH]
rpo report [--since DURATION] [--manifest PATH] [--limit N] [--json] [--db PATH]
rpo policy generate PID [--output PATH] [--db PATH]
rpo manifest PID --output PATH [--db PATH]
rpo export [--format json|jsonl] [--pid PID] [--operation NAME]
           [--since DURATION] [--output PATH] [--db PATH]
```

Time filters accept durations such as `30m`, `6h`, `7d`, or ISO-8601 timestamps. Events contain nanosecond timestamps, process identity where available, operation, resource, result, collector provenance and confidence.

## Development and tests

```sh
python -m unittest discover -s tests -v
python -m compileall -q rpo tests
python benchmarks/bench_event_store.py
```

CI runs unit tests on Ubuntu 22.04/24.04 and Python 3.10–3.13. Tests use synthetic procfs fixtures and temporary SQLite databases. Real eBPF attachment is host-dependent and cannot be validated by generic CI. It must be tested on a Linux host with compatible BCC, tracepoints, verifier support and the intended permission model.

## Security model

RPO is a local observability tool, not an EDR or tamper-proof audit system. It has no enforcement, stealth, persistence, remote telemetry, privilege escalation or credential collection behavior. Review [docs/SECURITY.md](docs/SECURITY.md) before using it on production hosts.
