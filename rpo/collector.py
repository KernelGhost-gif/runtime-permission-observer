"""Orchestrates procfs observation and bounded, asynchronous eBPF ingestion."""
from __future__ import annotations
import math
import queue
import threading

from .procfs import ProcessObserver, NetworkObserver


class Monitor:
    def __init__(self, store, *, interval=1.0, network_interval=5.0, use_ebpf=True,
                 redact=True, use_network=True, ebpf_queue_size=8192):
        if (isinstance(interval, bool) or not isinstance(interval, (int, float))
                or isinstance(network_interval, bool) or not isinstance(network_interval, (int, float))
                or not math.isfinite(interval) or not math.isfinite(network_interval)
                or interval < 0.1 or network_interval < interval):
            raise ValueError("intervals must be finite numbers; interval must be >=0.1s and network_interval >= interval")
        if isinstance(ebpf_queue_size, bool) or not isinstance(ebpf_queue_size, int) or ebpf_queue_size < 1:
            raise ValueError("ebpf_queue_size must be a positive integer")
        self.store, self.interval, self.network_interval = store, interval, network_interval
        self.processes = ProcessObserver()
        self.network = NetworkObserver()
        self.ebpf = None
        self.ebpf_error = "not requested"
        self.redact = redact
        self.use_network = use_network
        self.stop_event = threading.Event()
        self._ebpf_thread = None
        self._ebpf_runtime_failed = False
        self._ebpf_queue = queue.Queue(maxsize=ebpf_queue_size)
        self._ebpf_dropped = 0
        self._index_lock = threading.Lock()
        self._process_index = {}
        if use_ebpf:
            try:
                from .ebpf import BCCCollector
                self.ebpf = BCCCollector(self._queue_ebpf)
                self._ebpf_thread = threading.Thread(
                    target=self._run_ebpf, name="rpo-ebpf", daemon=True)
                self._ebpf_thread.start()
                self.ebpf_error = "loaded"
            except Exception as exc:
                self.ebpf_error = f"unavailable: {type(exc).__name__}: {exc}"

    def _queue_ebpf(self, events):
        for event in events:
            try:
                self._ebpf_queue.put_nowait(event)
            except queue.Full:
                self._ebpf_dropped += 1

    def _run_ebpf(self):
        try:
            self.ebpf.run()
        except Exception as exc:
            self.ebpf_error = f"runtime failure: {type(exc).__name__}: {exc}"
            self._ebpf_runtime_failed = True
            if self.ebpf is not None:
                self.ebpf.stop()

    def _enrich(self, event):
        if event.executable:
            return
        with self._index_lock:
            info = self._process_index.get(event.pid)
        if info is None:
            return
        event.ppid = info.ppid
        event.start_time_ticks = info.start_time_ticks
        event.gid = info.egid
        event.executable = info.executable
        event.executable_sha256 = info.executable_sha256
        event.pid_namespace = info.pid_namespace

    def _write_events(self, events):
        batch = []
        for event in events:
            self._enrich(event)
            if self.redact:
                from .model import redact_resource
                resource_is_path = (event.operation.startswith(("file.", "process.", "mount.")) or
                                    event.operation in {"identity.change", "capability.change"})
                event.resource = redact_resource(
                    event.resource, path_hint=resource_is_path and not event.resource.startswith("fd:"))
                event.executable = redact_resource(event.executable, path_hint=True)
                for key in ("secondary_path", "source_path", "target_path"):
                    value = event.details.get(key)
                    if isinstance(value, str) and value:
                        event.details[key] = redact_resource(value, path_hint=True)
            batch.append(event)
        if batch:
            self.store.add_many(batch)

    def _drain_ebpf(self, *, all_events=False):
        batch = []
        max_batch = self._ebpf_queue.qsize() if all_events else 2048
        for _ in range(max_batch):
            try:
                batch.append(self._ebpf_queue.get_nowait())
            except queue.Empty:
                break
        self._write_events(batch)

    def run(self, *, duration=None):
        import time
        if duration is not None and (
                isinstance(duration, bool) or not isinstance(duration, (int, float))
                or not math.isfinite(duration) or duration <= 0):
            raise ValueError("duration must be a finite positive number")
        start = time.monotonic()
        next_net = 0.0
        try:
            while not self.stop_event.is_set():
                if duration is not None and time.monotonic() - start >= duration:
                    break
                events, processes = self.processes.poll()
                with self._index_lock:
                    self._process_index = {p.pid: p for p in processes}
                self._write_events(events)
                now = time.monotonic()
                if self.use_network and now >= next_net:
                    self._write_events(self.network.poll(processes))
                    next_net = now + self.network_interval
                self._drain_ebpf()
                self.stop_event.wait(self.interval)
        finally:
            self.stop_event.set()
            if self.ebpf:
                self.ebpf.stop()
                if self._ebpf_thread:
                    self._ebpf_thread.join(timeout=3)
                self._drain_ebpf(all_events=True)
                if self._ebpf_thread is None or not self._ebpf_thread.is_alive():
                    close = getattr(self.ebpf, "close", None)
                    if callable(close):
                        close()
        if self.ebpf and self.ebpf_error == "loaded":
            self.ebpf_error = (
                f"loaded; perf_buffer_lost={self.ebpf.lost}; "
                f"queue_dropped={self._ebpf_dropped}")
        return {
            "collector": "bcc-ebpf+procfs" if self.ebpf and not self._ebpf_runtime_failed else "procfs-only",
            "ebpf_status": self.ebpf_error,
            "ebpf_queue_dropped": self._ebpf_dropped,
            "ebpf_thread_stopped": None if self._ebpf_thread is None else not self._ebpf_thread.is_alive(),
            "limitations": [
                "procfs polling can miss short-lived processes and transient sockets",
                "syscall and file events are absent when eBPF is unavailable",
                "the eBPF syscall allowlist is intentionally selected, not a complete audit",
            ],
        }

    def stop(self):
        self.stop_event.set()
