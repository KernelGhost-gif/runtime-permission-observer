"""Optional BCC tracepoint collector for a deliberately bounded syscall set.

This module is imported only when eBPF is requested. A failed BCC import, compile,
verifier load, or perf-buffer setup is surfaced to the caller; procfs remains usable.
"""
from __future__ import annotations
import ctypes
import platform
import threading
import time
from .model import Event

BPF_SOURCE = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/unistd.h>
#include <asm/unistd.h>
struct entry_t { u64 ts; u64 pid_tgid; u32 uid; s64 ret; u64 id; u64 arg0; u64 arg1; u64 arg2; char path[256]; };
BPF_LRU_HASH(inflight, u64, struct entry_t, 8192);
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
 return 0;
}
TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
 u64 id = args->id; if (!tracked(id)) return 0;
 u64 key = bpf_get_current_pid_tgid(); struct entry_t e = {};
 e.ts = bpf_ktime_get_ns(); e.pid_tgid = key; e.uid = (u32)bpf_get_current_uid_gid(); e.id = id;
 e.arg0 = args->args[0]; e.arg1 = args->args[1]; e.arg2 = args->args[2];
#ifdef __NR_openat
 if (id == __NR_openat) bpf_probe_read_user_str(&e.path, sizeof(e.path), (void *)args->args[1]);
#endif
#ifdef __NR_openat2
 if (id == __NR_openat2) bpf_probe_read_user_str(&e.path, sizeof(e.path), (void *)args->args[1]);
#endif
#ifdef __NR_execve
 if (id == __NR_execve) bpf_probe_read_user_str(&e.path, sizeof(e.path), (void *)args->args[0]);
#endif
#ifdef __NR_execveat
 if (id == __NR_execveat) bpf_probe_read_user_str(&e.path, sizeof(e.path), (void *)args->args[1]);
#endif
#ifdef __NR_chmod
 if (id == __NR_chmod) bpf_probe_read_user_str(&e.path, sizeof(e.path), (void *)args->args[0]);
#endif
#ifdef __NR_fchmodat
 if (id == __NR_fchmodat) bpf_probe_read_user_str(&e.path, sizeof(e.path), (void *)args->args[1]);
#endif
#ifdef __NR_fchmodat2
 if (id == __NR_fchmodat2) bpf_probe_read_user_str(&e.path, sizeof(e.path), (void *)args->args[1]);
#endif
#ifdef __NR_chown
 if (id == __NR_chown) bpf_probe_read_user_str(&e.path, sizeof(e.path), (void *)args->args[0]);
#endif
#ifdef __NR_fchownat
 if (id == __NR_fchownat) bpf_probe_read_user_str(&e.path, sizeof(e.path), (void *)args->args[1]);
#endif
 inflight.update(&key, &e); return 0;
}
TRACEPOINT_PROBE(raw_syscalls, sys_exit) {
 u64 key = bpf_get_current_pid_tgid(); struct entry_t *found = inflight.lookup(&key);
 if (!found) return 0; found->ret = args->ret; events.perf_submit(args, found, sizeof(*found)); inflight.delete(&key); return 0;
}
"""

SYSCALLS = {
 "x86_64": {257:"openat", 437:"openat2", 59:"execve", 322:"execveat", 42:"connect", 90:"chmod", 91:"fchmod", 268:"fchmodat", 452:"fchmodat2", 92:"chown", 93:"fchown", 260:"fchownat", 126:"capset"},
 "aarch64": {56:"openat", 437:"openat2", 221:"execve", 281:"execveat", 203:"connect", 53:"fchmodat", 452:"fchmodat2", 52:"fchmod", 55:"fchown", 54:"fchownat", 91:"capset"},
}

class _Data(ctypes.Structure):
    _fields_ = [("ts", ctypes.c_ulonglong), ("pid_tgid", ctypes.c_ulonglong), ("uid", ctypes.c_uint),
                ("ret", ctypes.c_longlong), ("id", ctypes.c_ulonglong), ("arg0", ctypes.c_ulonglong),
                ("arg1", ctypes.c_ulonglong), ("arg2", ctypes.c_ulonglong), ("path", ctypes.c_char * 256)]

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
        }.get(name, "syscall")
        path = bytes(item.path).split(b"\0", 1)[0].decode("utf-8", "replace")
        resource = path or (f"fd:{item.arg0}" if name.startswith("f") else ("connect" if name == "connect" else name))
        now_wall, now_mono = time.time_ns(), time.monotonic_ns()
        timestamp = now_wall - max(0, now_mono - int(item.ts))
        event = Event(timestamp_ns=max(1, timestamp), pid=int(item.pid_tgid >> 32),
            uid=int(item.uid), operation=operation, resource=resource,
            result="success" if item.ret >= 0 else f"error:{item.ret}", collector="bcc-ebpf",
            confidence="high", details={"syscall":name, "syscall_id":int(item.id),
            "return_value":int(item.ret), "argument0":int(item.arg0), "argument1":int(item.arg1),
            "argument2":int(item.arg2),
            "flags":int(item.arg2) if name == "openat" else (None if name == "openat2" else 0),
            "kernel_monotonic_ns":int(item.ts)})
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
