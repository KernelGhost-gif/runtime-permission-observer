"""Private local SQLite store with size/UTC-day rotation and retention."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .model import Event


def default_db_path():
    configured = os.environ.get("XDG_STATE_HOME")
    root = Path(configured).expanduser() if configured else Path.home() / ".local" / "state"
    # The XDG base directory must be absolute; ignore an invalid relative override.
    if not root.is_absolute():
        root = Path.home() / ".local" / "state"
    return root / "rpo" / "events.sqlite3"


class EventStore:
    def __init__(self, path=None, *, max_db_mb=128, retention_days=30):
        for name, value in (("max_db_mb", max_db_mb), ("retention_days", retention_days)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        self.path = Path(path).expanduser() if path else default_db_path()
        self.max_bytes = int(max_db_mb) * 1024 * 1024
        self.retention_days = int(retention_days)
        parent = self.path.parent
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if parent.is_symlink() or not parent.is_dir():
            raise ValueError("database parent must be a real directory")
        if self.path.is_symlink():
            raise ValueError("refusing symlink database path")
        if self.path.exists():
            info = self.path.stat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1):
                raise PermissionError("database must be a singly linked regular file owned by current user")
        self._opened_day = datetime.now(timezone.utc).date()
        self.conn = self._connect()
        self._schema()
        self.prune_retention()
        self.prune_archives()

    def _connect(self):
        if not self.path.exists():
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
            os.close(fd)
        conn = sqlite3.connect(self.path, timeout=20)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("PRAGMA busy_timeout=20000")
        os.chmod(self.path, 0o600)
        return conn

    def _schema(self):
        self.conn.execute("""CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp_ns INTEGER NOT NULL,
          pid INTEGER NOT NULL, ppid INTEGER NOT NULL, start_time_ticks INTEGER NOT NULL,
          uid INTEGER NOT NULL, gid INTEGER NOT NULL, executable TEXT NOT NULL,
          executable_sha256 TEXT NOT NULL, pid_namespace TEXT NOT NULL,
          operation TEXT NOT NULL, resource TEXT NOT NULL, result TEXT NOT NULL,
          collector TEXT NOT NULL, confidence TEXT NOT NULL, details_json TEXT NOT NULL)""")
        self.conn.execute("CREATE INDEX IF NOT EXISTS events_pid_time ON events(pid,timestamp_ns)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS events_operation_time ON events(operation,timestamp_ns)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS events_hash_time ON events(executable_sha256,timestamp_ns)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS events_time ON events(timestamp_ns)")
        self.conn.commit()

    def _rotate_if_needed(self):
        wal = Path(str(self.path) + "-wal")
        size = self.path.stat().st_size + (wal.stat().st_size if wal.exists() else 0)
        today = datetime.now(timezone.utc).date()
        if size < self.max_bytes and today == self._opened_day:
            return
        self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.conn.close()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        archive = self.path.with_name(f"events-{stamp}.sqlite3")
        suffix = 1
        while archive.exists():
            archive = self.path.with_name(f"events-{stamp}-{suffix}.sqlite3")
            suffix += 1
        os.replace(self.path, archive)
        for ext in ("-wal", "-shm"):
            sidecar = Path(str(self.path) + ext)
            if sidecar.exists():
                try:
                    os.replace(sidecar, Path(str(archive) + ext))
                except OSError:
                    pass
        self._opened_day = today
        self.conn = self._connect()
        self._schema()
        self.prune_archives()

    def _ensure_open(self):
        if self.conn is None:
            raise RuntimeError("event store is closed")

    def add_many(self, events):
        self._ensure_open()
        rows = []
        fields = ("timestamp_ns","pid","ppid","start_time_ticks","uid","gid","executable",
                  "executable_sha256","pid_namespace","operation","resource","result","collector",
                  "confidence","details_json")
        for event in events:
            if not isinstance(event, Event):
                raise TypeError("event batches must contain Event objects")
            record = event.to_record()
            rows.append(tuple(record[k] for k in fields))
        if not rows:
            return 0
        self._rotate_if_needed()
        with self.conn:
            self.conn.executemany("""INSERT INTO events
              (timestamp_ns,pid,ppid,start_time_ticks,uid,gid,executable,executable_sha256,
               pid_namespace,operation,resource,result,collector,confidence,details_json)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
        self._rotate_if_needed()
        return len(rows)

    def _archive_paths(self):
        """Return retained, owner-controlled rotation archives in stable order."""
        current = self.path.resolve()
        archives = []
        for candidate in self.path.parent.glob("events-*.sqlite3"):
            try:
                if candidate.is_symlink() or candidate.resolve() == current:
                    continue
                info = candidate.stat()
                if stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid():
                    archives.append(candidate)
            except OSError:
                continue
        return sorted(archives)

    @staticmethod
    def _event_from_row(row):
        return Event(timestamp_ns=row["timestamp_ns"], pid=row["pid"], ppid=row["ppid"],
            start_time_ticks=row["start_time_ticks"], uid=row["uid"], gid=row["gid"],
            executable=row["executable"], executable_sha256=row["executable_sha256"],
            pid_namespace=row["pid_namespace"], operation=row["operation"], resource=row["resource"],
            result=row["result"], collector=row["collector"], confidence=row["confidence"],
            details=json.loads(row["details_json"]))

    def _read_sources(self, sql, params):
        """Read the active database and archives without mutating closed archives."""
        records = []
        sources = [(self.conn, None)]
        sources.extend((None, path) for path in self._archive_paths())
        for source_index, (connection, archive) in enumerate(sources):
            owned = connection is None
            if owned:
                uri = archive.resolve().as_uri() + "?mode=ro"
                connection = sqlite3.connect(uri, uri=True, timeout=20)
                connection.row_factory = sqlite3.Row
            try:
                for row in connection.execute(sql, params):
                    records.append((int(row["timestamp_ns"]), int(row["id"]), source_index,
                                    self._event_from_row(row)))
            finally:
                if owned:
                    connection.close()
        records.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
        return records

    def query(self, *, pid=None, operation=None, since_ns=None, limit=1000):
        self._ensure_open()
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1_000_000:
            raise ValueError("limit must be an integer between 1 and 1000000")
        clauses, params = [], []
        if pid is not None:
            if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
                raise ValueError("pid must be a non-negative integer")
            clauses.append("pid=?"); params.append(pid)
        if operation is not None:
            if not isinstance(operation, str) or not operation or len(operation) > 128:
                raise ValueError("operation filter must be a non-empty string up to 128 characters")
            clauses.append("operation=?"); params.append(operation)
        if since_ns is not None:
            if isinstance(since_ns, bool) or not isinstance(since_ns, int) or since_ns < 0:
                raise ValueError("since_ns must be a non-negative integer")
            clauses.append("timestamp_ns>=?"); params.append(since_ns)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sql = f"SELECT * FROM events{where} ORDER BY timestamp_ns DESC,id DESC LIMIT ?"
        records = self._read_sources(sql, (*params, limit))
        return [item[3] for item in records[:limit]]

    def count(self):
        self._ensure_open()
        total = int(self.conn.execute("SELECT count(*) FROM events").fetchone()[0])
        for archive in self._archive_paths():
            total += self._count_archive(archive)
        return total

    @staticmethod
    def _count_archive(path):
        uri = path.resolve().as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=20)
        try:
            return int(connection.execute("SELECT count(*) FROM events").fetchone()[0])
        finally:
            connection.close()

    def verify(self):
        """Run SQLite quick_check against the active database and retained archives."""
        self._ensure_open()
        results = []
        sources = [(self.path, self.conn, False)]
        sources.extend((path, None, True) for path in self._archive_paths())
        for path, existing, readonly in sources:
            connection = existing
            try:
                if connection is None:
                    uri = path.resolve().as_uri() + ("?mode=ro" if readonly else "")
                    connection = sqlite3.connect(uri, uri=readonly, timeout=20)
                details = [str(row[0]) for row in connection.execute("PRAGMA quick_check")]
                ok = bool(details) and details == ["ok"]
                results.append({"path": str(path), "ok": ok, "details": details})
            except (OSError, sqlite3.DatabaseError) as exc:
                results.append({"path": str(path), "ok": False,
                                "details": [f"{type(exc).__name__}: {exc}"]})
            finally:
                if existing is None and connection is not None:
                    connection.close()
        return {"ok": all(item["ok"] for item in results), "databases": results}

    def status(self):
        self._ensure_open()
        mode = oct(stat.S_IMODE(self.path.stat().st_mode))
        archives = self._archive_paths()
        archive_bytes = sum(path.stat().st_size for path in archives)
        return {"database":str(self.path),"events":self.count(),"database_mode":mode,
                "directory_mode":oct(stat.S_IMODE(self.path.parent.stat().st_mode)),
                "archive_count":len(archives),"archive_bytes":archive_bytes,
                "rotation_max_bytes":self.max_bytes,"retention_days":self.retention_days}

    def prune_retention(self):
        self._ensure_open()
        cutoff = time.time_ns() - self.retention_days * 86400 * 1_000_000_000
        cur = self.conn.execute("DELETE FROM events WHERE timestamp_ns < ?", (cutoff,))
        self.conn.commit()
        return cur.rowcount

    def prune_archives(self):
        cutoff = time.time() - self.retention_days * 86400
        removed = 0
        for archive in self._archive_paths():
            try:
                if archive.stat().st_mtime < cutoff:
                    archive.unlink()
                    for suffix in ("-wal", "-shm"):
                        try:
                            Path(str(archive) + suffix).unlink()
                        except FileNotFoundError:
                            pass
                    removed += 1
            except OSError:
                pass
        return removed

    def backup(self, destination):
        """Create an atomic ZIP backup with a SQLite-consistent snapshot of every database."""
        self._ensure_open()
        target = Path(destination).expanduser()
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if target.is_symlink():
            raise ValueError("refusing symlink backup destination")
        if target.exists():
            info = target.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise PermissionError("backup destination must be a singly linked regular file owned by current user")
        archive_paths = self._archive_paths()
        protected = {self.path.resolve(), *(path.resolve() for path in archive_paths)}
        if target.resolve() in protected:
            raise ValueError("backup destination must not overwrite the event database")
        sources = [(self.path, self.conn, "active.sqlite3")]
        sources.extend((path, None, f"archives/{path.name}") for path in archive_paths)
        with tempfile.TemporaryDirectory(prefix=".rpo-backup-", dir=target.parent) as temp_name:
            work = Path(temp_name)
            manifest = {"format": "rpo-sqlite-backup", "version": 1,
                        "created_utc": datetime.now(timezone.utc).isoformat(),
                        "source_database": self.path.name, "event_count": 0, "files": []}
            zip_path = work / "backup.zip"
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as bundle:
                for index, (source_path, existing, archive_name) in enumerate(sources):
                    snapshot = work / f"snapshot-{index}.sqlite3"
                    destination_conn = sqlite3.connect(snapshot)
                    source_conn = existing
                    owned = source_conn is None
                    try:
                        if owned:
                            uri = source_path.resolve().as_uri() + "?mode=ro"
                            source_conn = sqlite3.connect(uri, uri=True, timeout=20)
                        source_conn.backup(destination_conn, pages=256, sleep=0.01)
                        snapshot_event_count = int(destination_conn.execute(
                            "SELECT count(*) FROM events").fetchone()[0])
                    finally:
                        destination_conn.close()
                        if owned and source_conn is not None:
                            source_conn.close()
                    digest = hashlib.sha256()
                    with snapshot.open("rb") as stream:
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(chunk)
                    bundle.write(snapshot, archive_name)
                    manifest["event_count"] += snapshot_event_count
                    manifest["files"].append({"path": archive_name, "size": snapshot.stat().st_size,
                                              "event_count": snapshot_event_count,
                                              "sha256": digest.hexdigest()})
                bundle.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True))
            os.chmod(zip_path, 0o600)
            with zip_path.open("rb") as stream:
                os.fsync(stream.fileno())
            os.replace(zip_path, target)
            os.chmod(target, 0o600)
            directory_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        return {"path": str(target), "event_count": manifest["event_count"],
                "database_count": len(manifest["files"]), "size_bytes": target.stat().st_size}

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn = None

    def __enter__(self):
        if self.conn is None:
            raise RuntimeError("event store is already closed")
        return self

    def __exit__(self, *exc):
        self.close()
