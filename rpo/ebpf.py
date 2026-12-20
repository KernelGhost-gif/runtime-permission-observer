"""Optional BCC tracepoint collector for a deliberately bounded syscall set.

This module is imported only when eBPF is requested. A failed BCC import, compile,
verifier load, or perf-buffer setup is surfaced to the caller; procfs remains usable.
"""
from __future__ import annotations
import ctypes
import os
import platform
import threading
import time
from .model import Event

BPF_SOURCE = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/unistd.h>
#include <asm/unistd.h>
struct entry_t { u64 ts; u64 pid_tgid; u32 uid; s64 ret; u64 id; u64 arg0; u64 arg1; u64 arg2; char path[256]; char path2[256]; };
BPF_LRU_HASH(inflight, u64, struct entry_t, 8192);
/* Map-backed scratch record keeps the expanded event off the 512-byte BPF stack. */
BPF_PERCPU_ARRAY(scratch, struct entry_t, 1);
BPF_PERF_OUTPUT(events);
static __always_inline int tracked(long id) {
#ifdef __NR_openat
 if (id == __NR_openat) return 1;
#endif
#ifdef __NR_openat2
 if (id == __NR_openat2) return 1;
#endif
#ifdef __NR_execve
 if (id == __NR_execve) return 1;
#endif
#ifdef __NR_execveat
 if (id == __NR_execveat) return 1;
#endif
#ifdef __NR_connect
 if (id == __NR_connect) return 1;
#endif
#ifdef __NR_chmod
 if (id == __NR_chmod) return 1;
#endif
#ifdef __NR_fchmod
 if (id == __NR_fchmod) return 1;
#endif
#ifdef __NR_fchmodat
 if (id == __NR_fchmodat) return 1;
#endif
#ifdef __NR_fchmodat2
 if (id == __NR_fchmodat2) return 1;
#endif
#ifdef __NR_chown
 if (id == __NR_chown) return 1;
#endif
#ifdef __NR_fchown
 if (id == __NR_fchown) return 1;
#endif
#ifdef __NR_fchownat
 if (id == __NR_fchownat) return 1;
#endif
#ifdef __NR_capset
 if (id == __NR_capset) return 1;
#endif
#ifdef __NR_open
 if (id == __NR_open) return 1;
#endif
#ifdef __NR_creat
 if (id == __NR_creat) return 1;
#endif
#ifdef __NR_setuid
 if (id == __NR_setuid) return 1;
#endif
#ifdef __NR_setgid
 if (id == __NR_setgid) return 1;
#endif
#ifdef __NR_setreuid
 if (id == __NR_setreuid) return 1;
#endif
#ifdef __NR_setregid
 if (id == __NR_setregid) return 1;
#endif
#ifdef __NR_setresuid
 if (id == __NR_setresuid) return 1;
#endif
#ifdef __NR_setresgid
 if (id == __NR_setresgid) return 1;
#endif
#ifdef __NR_setfsuid
 if (id == __NR_setfsuid) return 1;
#endif
#ifdef __NR_setfsgid
 if (id == __NR_setfsgid) return 1;
#endif
#ifdef __NR_setgroups
 if (id == __NR_setgroups) return 1;
#endif
#ifdef __NR_prctl
 if (id == __NR_prctl) return 1;
#endif
#ifdef __NR_seccomp
 if (id == __NR_seccomp) return 1;
#endif
#ifdef __NR_landlock_create_ruleset
 if (id == __NR_landlock_create_ruleset) return 1;
#endif
#ifdef __NR_landlock_add_rule
 if (id == __NR_landlock_add_rule) return 1;
#endif
#ifdef __NR_landlock_restrict_self
 if (id == __NR_landlock_restrict_self) return 1;
#endif
#ifdef __NR_chdir
 if (id == __NR_chdir) return 1;
#endif
#ifdef __NR_fchdir
 if (id == __NR_fchdir) return 1;
#endif
#ifdef __NR_chroot
 if (id == __NR_chroot) return 1;
#endif
#ifdef __NR_unlink
 if (id == __NR_unlink) return 1;
#endif
#ifdef __NR_unlinkat
 if (id == __NR_unlinkat) return 1;
#endif
#ifdef __NR_rename
 if (id == __NR_rename) return 1;
#endif
#ifdef __NR_renameat
 if (id == __NR_renameat) return 1;
#endif
#ifdef __NR_renameat2
 if (id == __NR_renameat2) return 1;
#endif
#ifdef __NR_mkdir
 if (id == __NR_mkdir) return 1;
#endif
#ifdef __NR_mkdirat
 if (id == __NR_mkdirat) return 1;
#endif
#ifdef __NR_rmdir
 if (id == __NR_rmdir) return 1;
#endif
#ifdef __NR_link
 if (id == __NR_link) return 1;
#endif
#ifdef __NR_linkat
 if (id == __NR_linkat) return 1;
#endif
#ifdef __NR_symlink
 if (id == __NR_symlink) return 1;
#endif
#ifdef __NR_symlinkat
 if (id == __NR_symlinkat) return 1;
#endif
#ifdef __NR_truncate
 if (id == __NR_truncate) return 1;
#endif
#ifdef __NR_ftruncate
 if (id == __NR_ftruncate) return 1;
#endif
#ifdef __NR_mknod
 if (id == __NR_mknod) return 1;
#endif
#ifdef __NR_mknodat
 if (id == __NR_mknodat) return 1;
#endif
#ifdef __NR_setxattr
 if (id == __NR_setxattr) return 1;
#endif
#ifdef __NR_lsetxattr
 if (id == __NR_lsetxattr) return 1;
#endif
#ifdef __NR_fsetxattr
 if (id == __NR_fsetxattr) return 1;
#endif
#ifdef __NR_removexattr
 if (id == __NR_removexattr) return 1;
#endif
#ifdef __NR_lremovexattr
 if (id == __NR_lremovexattr) return 1;
#endif
#ifdef __NR_fremovexattr
 if (id == __NR_fremovexattr) return 1;
#endif
#ifdef __NR_mount
 if (id == __NR_mount) return 1;
#endif
#ifdef __NR_umount2
 if (id == __NR_umount2) return 1;
#endif
#ifdef __NR_pivot_root
 if (id == __NR_pivot_root) return 1;
#endif
#ifdef __NR_setns
 if (id == __NR_setns) return 1;
#endif
#ifdef __NR_unshare
 if (id == __NR_unshare) return 1;
#endif
#ifdef __NR_ptrace
 if (id == __NR_ptrace) return 1;
#endif
#ifdef __NR_bpf
 if (id == __NR_bpf) return 1;
#endif
#ifdef __NR_init_module
 if (id == __NR_init_module) return 1;
#endif
#ifdef __NR_finit_module
 if (id == __NR_finit_module) return 1;
#endif
#ifdef __NR_delete_module
 if (id == __NR_delete_module) return 1;
#endif
 return 0;
}
TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
 u64 id = args->id; if (!tracked(id)) return 0;
 u32 zero = 0; struct entry_t *e = scratch.lookup(&zero);
 if (!e) return 0;
 __builtin_memset(e, 0, sizeof(*e));
 u64 key = bpf_get_current_pid_tgid();
 e->ts = bpf_ktime_get_ns(); e->pid_tgid = key; e->uid = (u32)bpf_get_current_uid_gid(); e->id = id;
 e->arg0 = args->args[0]; e->arg1 = args->args[1]; e->arg2 = args->args[2];
#ifdef __NR_open
 if (id == __NR_open) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_creat
 if (id == __NR_creat) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_chdir
 if (id == __NR_chdir) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_chroot
 if (id == __NR_chroot) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_openat
 if (id == __NR_openat) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_openat2
 if (id == __NR_openat2) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_execve
 if (id == __NR_execve) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_execveat
 if (id == __NR_execveat) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_chmod
 if (id == __NR_chmod) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_fchmodat
 if (id == __NR_fchmodat) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_fchmodat2
 if (id == __NR_fchmodat2) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_chown
 if (id == __NR_chown) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_fchownat
 if (id == __NR_fchownat) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_unlink
 if (id == __NR_unlink) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_unlinkat
 if (id == __NR_unlinkat) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_rename
 if (id == __NR_rename) { bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]); bpf_probe_read_user_str(&e->path2, sizeof(e->path2), (void *)args->args[1]); }
#endif
#ifdef __NR_renameat
 if (id == __NR_renameat) { bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]); bpf_probe_read_user_str(&e->path2, sizeof(e->path2), (void *)args->args[3]); }
#endif
#ifdef __NR_renameat2
 if (id == __NR_renameat2) { bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]); bpf_probe_read_user_str(&e->path2, sizeof(e->path2), (void *)args->args[3]); }
#endif
#ifdef __NR_mkdir
 if (id == __NR_mkdir) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_mkdirat
 if (id == __NR_mkdirat) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_rmdir
 if (id == __NR_rmdir) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_link
 if (id == __NR_link) { bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]); bpf_probe_read_user_str(&e->path2, sizeof(e->path2), (void *)args->args[1]); }
#endif
#ifdef __NR_linkat
 if (id == __NR_linkat) { bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]); bpf_probe_read_user_str(&e->path2, sizeof(e->path2), (void *)args->args[3]); }
#endif
#ifdef __NR_symlink
 if (id == __NR_symlink) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_symlinkat
 if (id == __NR_symlinkat) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[2]);
#endif
#ifdef __NR_truncate
 if (id == __NR_truncate) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_mknod
 if (id == __NR_mknod) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_mknodat
 if (id == __NR_mknodat) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[1]);
#endif
#ifdef __NR_setxattr
 if (id == __NR_setxattr) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_lsetxattr
 if (id == __NR_lsetxattr) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_removexattr
 if (id == __NR_removexattr) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_lremovexattr
 if (id == __NR_lremovexattr) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_mount
 if (id == __NR_mount) { bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]); bpf_probe_read_user_str(&e->path2, sizeof(e->path2), (void *)args->args[1]); }
#endif
#ifdef __NR_umount2
 if (id == __NR_umount2) bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]);
#endif
#ifdef __NR_pivot_root
 if (id == __NR_pivot_root) { bpf_probe_read_user_str(&e->path, sizeof(e->path), (void *)args->args[0]); bpf_probe_read_user_str(&e->path2, sizeof(e->path2), (void *)args->args[1]); }
#endif
 inflight.update(&key, e); return 0;
}
TRACEPOINT_PROBE(raw_syscalls, sys_exit) {
 u64 key = bpf_get_current_pid_tgid(); struct entry_t *found = inflight.lookup(&key);
 if (!found) return 0; found->ret = args->ret; events.perf_submit(args, found, sizeof(*found)); inflight.delete(&key); return 0;
}
"""

SYSCALLS = {
 "x86_64": {
  2:"open", 85:"creat", 257:"openat", 437:"openat2", 59:"execve", 322:"execveat", 42:"connect",
  90:"chmod", 91:"fchmod", 268:"fchmodat", 452:"fchmodat2",
  92:"chown", 93:"fchown", 260:"fchownat", 126:"capset",
  87:"unlink", 263:"unlinkat", 82:"rename", 264:"renameat", 316:"renameat2",
  83:"mkdir", 258:"mkdirat", 84:"rmdir", 86:"link", 265:"linkat",
  88:"symlink", 266:"symlinkat", 76:"truncate", 77:"ftruncate",
  133:"mknod", 259:"mknodat", 188:"setxattr", 189:"lsetxattr", 190:"fsetxattr",
  197:"removexattr", 198:"lremovexattr", 199:"fremovexattr",
  165:"mount", 166:"umount2", 155:"pivot_root", 308:"setns", 272:"unshare",
  101:"ptrace", 321:"bpf", 175:"init_module", 313:"finit_module", 176:"delete_module",
  105:"setuid", 106:"setgid", 113:"setreuid", 114:"setregid", 117:"setresuid",
  119:"setresgid", 122:"setfsuid", 123:"setfsgid", 116:"setgroups",
  157:"prctl", 317:"seccomp", 444:"landlock_create_ruleset", 445:"landlock_add_rule",
  446:"landlock_restrict_self", 80:"chdir", 81:"fchdir", 161:"chroot"
 },
 "aarch64": {
  56:"openat", 437:"openat2", 221:"execve", 281:"execveat", 203:"connect",
  53:"fchmodat", 452:"fchmodat2", 52:"fchmod", 55:"fchown", 54:"fchownat", 91:"capset",
  35:"unlinkat", 38:"renameat", 276:"renameat2", 34:"mkdirat", 37:"linkat", 36:"symlinkat",
  45:"truncate", 46:"ftruncate", 33:"mknodat",
  5:"setxattr", 6:"lsetxattr", 7:"fsetxattr", 14:"removexattr", 15:"lremovexattr", 16:"fremovexattr",
  40:"mount", 39:"umount2", 41:"pivot_root", 268:"setns", 97:"unshare",
  117:"ptrace", 280:"bpf", 105:"init_module", 273:"finit_module", 106:"delete_module",
  146:"setuid", 144:"setgid", 145:"setreuid", 143:"setregid", 147:"setresuid",
  149:"setresgid", 151:"setfsuid", 152:"setfsgid", 159:"setgroups",
  167:"prctl", 277:"seccomp", 444:"landlock_create_ruleset", 445:"landlock_add_rule",
  446:"landlock_restrict_self", 49:"chdir", 50:"fchdir", 51:"chroot"
 },
}

class _Data(ctypes.Structure):
    _fields_ = [("ts", ctypes.c_ulonglong), ("pid_tgid", ctypes.c_ulonglong), ("uid", ctypes.c_uint),
                ("ret", ctypes.c_longlong), ("id", ctypes.c_ulonglong), ("arg0", ctypes.c_ulonglong),
                ("arg1", ctypes.c_ulonglong), ("arg2", ctypes.c_ulonglong), ("path", ctypes.c_char * 256), ("path2", ctypes.c_char * 256)]

class BCCCollector:
    def __init__(self, callback):
        if platform.system() != "Linux": raise RuntimeError("eBPF collector is Linux-only")
        self.machine = platform.machine().lower()
        if self.machine not in SYSCALLS: raise RuntimeError(f"unsupported eBPF syscall map for {self.machine}")
        try:
            from bcc import BPF
        except ImportError as exc:
            raise RuntimeError("BCC Python bindings are not installed") from exc
        self.BPF = BPF
        self.callback = callback
        self.stopped = threading.Event()
        self.lost = 0
        self.bpf = None
        try:
            self.bpf = BPF(text=BPF_SOURCE)
            self.bpf["events"].open_perf_buffer(self._on_event, lost_cb=self._on_lost, page_cnt=64)
        except Exception:
            self.close()
            raise
        self.names = SYSCALLS[self.machine]

    def _on_lost(self, cpu, count):
        self.lost += count

    def _on_event(self, cpu, data, size):
        if size != ctypes.sizeof(_Data): return
        item = ctypes.cast(data, ctypes.POINTER(_Data)).contents
        name = self.names.get(int(item.id), f"syscall_{item.id}")
        operation = {
            "openat":"file.open", "openat2":"file.open", "execve":"process.exec",
            "execveat":"process.exec", "connect":"network.connect_attempt",
            "chmod":"file.chmod", "fchmod":"file.chmod", "fchmodat":"file.chmod", "fchmodat2":"file.chmod",
            "chown":"file.chown", "fchown":"file.chown", "fchownat":"file.chown",
            "capset":"capability.set",
            "unlink":"file.unlink", "unlinkat":"file.unlink", "rmdir":"file.rmdir",
            "rename":"file.rename", "renameat":"file.rename", "renameat2":"file.rename",
            "mkdir":"file.mkdir", "mkdirat":"file.mkdir",
            "link":"file.link", "linkat":"file.link", "symlink":"file.symlink", "symlinkat":"file.symlink",
            "truncate":"file.truncate", "ftruncate":"file.truncate",
            "mknod":"file.mknod", "mknodat":"file.mknod",
            "setxattr":"file.xattr", "lsetxattr":"file.xattr", "fsetxattr":"file.xattr",
            "removexattr":"file.xattr", "lremovexattr":"file.xattr", "fremovexattr":"file.xattr",
            "mount":"mount.change", "umount2":"mount.change", "pivot_root":"mount.change",
            "setns":"namespace.change", "unshare":"namespace.change",
            "ptrace":"process.ptracing", "bpf":"kernel.bpf",
            "init_module":"kernel.module", "finit_module":"kernel.module", "delete_module":"kernel.module",
            "open":"file.open", "creat":"file.open",
            "setuid":"identity.set", "setgid":"identity.set", "setreuid":"identity.set",
            "setregid":"identity.set", "setresuid":"identity.set", "setresgid":"identity.set",
            "setfsuid":"identity.set", "setfsgid":"identity.set", "setgroups":"identity.set",
            "prctl":"process.prctl", "seccomp":"security.seccomp",
            "landlock_create_ruleset":"security.landlock", "landlock_add_rule":"security.landlock",
            "landlock_restrict_self":"security.landlock",
            "chdir":"process.cwd.change", "fchdir":"process.cwd.change", "chroot":"process.root.change",
        }.get(name, "syscall")
        path = bytes(item.path).split(b"\0", 1)[0].decode("utf-8", "replace")
        path2 = bytes(item.path2).split(b"\0", 1)[0].decode("utf-8", "replace")
        resource = path or path2 or (f"fd:{item.arg0}" if name.startswith("f") else ("connect" if name == "connect" else name))
        if name in {"mount", "pivot_root"} and path2:
            resource = path2
        now_wall, now_mono = time.time_ns(), time.monotonic_ns()
        timestamp = now_wall - max(0, now_mono - int(item.ts))
        event = Event(timestamp_ns=max(1, timestamp), pid=int(item.pid_tgid >> 32),
            uid=int(item.uid), operation=operation, resource=resource,
            result="success" if item.ret >= 0 else f"error:{item.ret}", collector="bcc-ebpf",
            confidence="high", details={"syscall":name, "syscall_id":int(item.id),
            "return_value":int(item.ret), "argument0":int(item.arg0), "argument1":int(item.arg1),
            "argument2":int(item.arg2),
            "flags":(int(item.arg2) if name == "openat" else
                     int(item.arg1) if name == "open" else
                     (os.O_WRONLY | os.O_CREAT | os.O_TRUNC) if name == "creat" else
                     None if name == "openat2" else 0),
            "kernel_monotonic_ns":int(item.ts), "secondary_path":path2 or None,
            "source_path":path if name in {"mount", "pivot_root"} else None})
        self.callback([event])

    def run(self):
        while not self.stopped.is_set():
            try: self.bpf.perf_buffer_poll(timeout=250)
            except Exception:
                if not self.stopped.is_set(): raise

    def stop(self):
        self.stopped.set()

    def close(self):
        """Release BCC maps and perf resources after the polling thread has stopped."""
        self.stop()
        cleanup = getattr(self.bpf, "cleanup", None)
        if callable(cleanup):
            cleanup()
        self.bpf = None
