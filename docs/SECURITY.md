# Security notes

## Privilege model

- Procfs collection uses only the invoking user's access. `hidepid`, PID namespaces, ptrace restrictions, container boundaries and LSM policy can reduce visibility.
- Optional BCC/eBPF collection requires compatible Python bindings, kernel tracepoints, verifier acceptance and permission to load BPF programs. Depending on kernel and distribution, this may require root or narrowly scoped capabilities such as `CAP_BPF` and `CAP_PERFMON`; older systems may use `CAP_SYS_ADMIN`. Do not grant capabilities without understanding the host policy.
- RPO never invokes sudo, elevates privileges, changes ownership, installs services, attaches enforcement programs or applies generated policies.

## Data handling

Events may include executable paths, numeric IDs, IP addresses and process relationships. Home paths and ambiguous relative file paths are redacted by default. Process command lines, environment variables, file contents, DNS names and packet payloads are not collected. Exports are explicit user actions and are written owner-only.

SQLite databases are created with owner-only file permissions; symlink database paths are rejected. Export and policy output files must be regular, singly linked files owned by the current user before replacement. Use `rpo verify` to run SQLite quick checks on the active database and retained archives. `rpo backup` creates a ZIP of consistent database snapshots, with per-snapshot event counts and SHA-256 checksums, and writes it with mode 0600; the backup contains sensitive telemetry and needs the same protection as the source DB. `rpo doctor` only inspects prerequisites and does not attach eBPF programs. Protect backups and exports. Same-UID processes and root can still inspect or alter local telemetry.

## Coverage limits

Procfs polling can miss short-lived processes, credential transitions between scans, transient or failed connection attempts, and sockets hidden by namespace or access controls. Process-state transitions are sampled. When a PID directory exists but its metadata is unreadable, RPO retains the last known identity rather than inferring an exit. It does not provide file-open auditing. The optional eBPF collector traces a selected syscall set covering file access and mutation, selected mount and namespace operations, UID/GID transitions, `prctl`, Seccomp and Landlock setup, ptrace, BPF and kernel-module calls where the target architecture headers expose them. It is not a complete syscall, filesystem, network or capability audit. Path capture is bounded to two 256-byte fields; strings may be truncated, and file-descriptor-only operations cannot be resolved to paths. Capability snapshots from `/proc` show effective capability-set changes, not every capability check. Unsupported collectors are marked unavailable; missing events are never evidence of absence.

## Security signals

Report signals label observed high-impact operations for review; they are not a threat verdict. A legitimate workload may use BPF, ptrace, namespace, mount or module interfaces. Failed syscall attempts are retained as events but are not presented as successful-operation signals. Severity should be interpreted with collector confidence, process identity, workload expectations and the observation window.

## Generated policies

Seccomp and Landlock outputs are review suggestions only. The seccomp suggestion uses `SCMP_ACT_ERRNO` as a default, which would deny unlisted syscalls. Workloads routinely use syscalls that were not observed in limited sessions. Do not deploy without representative workload coverage, full dependency review, testing, rollback access and administrator approval. RPO does not load or enforce these policies.
