"""Resumable, bounded top-level ZIP scanning in the existing offline Ubuntu VM."""
import argparse
from collections import Counter
from contextlib import closing
import getpass
import hashlib
from importlib.metadata import version
import json
import os
import signal
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
from threading import Event
import time
import zipfile

from vm.zip64_pilot import (
    MAX_MEMBER, MIB, archive_unchanged, bounded_scanner, inspect_archive,
    password_line, retryable_row, scan_sample, verify_archive,
)


class Checkpoint:
    """Commit each result and its history together. Hold a single-writer lock."""
    def __init__(self, path, identity, *, resume=False):
        flags = os.O_RDWR if resume else os.O_RDWR | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        os.close(fd)
        self.connection = sqlite3.connect(path, timeout=0)
        try:
            self.connection.execute("PRAGMA locking_mode=EXCLUSIVE")
            self.connection.execute("PRAGMA synchronous=FULL")
            self.connection.execute("BEGIN EXCLUSIVE")
            if not resume:
                self.connection.execute("CREATE TABLE metadata (identity TEXT, invalid INTEGER)")
                self.connection.execute("CREATE TABLE results (member_index INTEGER PRIMARY KEY, "
                                        "digest TEXT, retry INTEGER, status TEXT, row_json TEXT)")
                self.connection.execute("CREATE INDEX reusable ON results(digest, retry, status)")
                self.connection.execute("CREATE TABLE attempts (member_index INTEGER, row_json TEXT)")
                self.connection.execute("CREATE INDEX attempts_by_member ON attempts(member_index)")
                self.connection.execute("INSERT INTO metadata VALUES (?, 0)", (identity,))
            stored = self.connection.execute("SELECT identity, invalid FROM metadata").fetchone()
            if stored != (identity, 0):
                raise ValueError("Checkpoint archive, source or engine configuration differs or was invalidated")
            self.connection.commit()
        except BaseException:
            self.close()
            raise

    def close(self):
        self.connection.close()

    def invalidate(self):
        with self.connection:
            self.connection.execute("UPDATE metadata SET invalid=1")

    def pending(self, indices, retry_failures, max_attempts):
        for index in indices:
            previous = self.connection.execute(
                "SELECT retry FROM results WHERE member_index=?", (index,)).fetchone()
            if previous is None:
                yield index
            elif previous[0] and retry_failures:
                attempts = self.connection.execute(
                    "SELECT count(*) FROM attempts WHERE member_index=?", (index,)).fetchone()[0]
                if attempts < max_attempts:
                    yield index

    def successful_index(self, digest):
        result = self.connection.execute(
            "SELECT member_index FROM results WHERE digest=? AND retry=0 AND status='completed' "
            "ORDER BY member_index LIMIT 1", (digest,)).fetchone()
        return result[0] if result else None

    def record(self, row):
        raw = json.dumps(row, allow_nan=False)
        with self.connection:
            self.connection.execute("INSERT INTO attempts VALUES (?, ?)", (row["index"], raw))
            self.connection.execute("INSERT OR REPLACE INTO results VALUES (?, ?, ?, ?, ?)",
                                    (row["index"], row.get("sha256"), int(retryable_row(row)), row["status"], raw))

    def rows(self):
        return (json.loads(raw) for (raw,) in self.connection.execute(
            "SELECT row_json FROM results ORDER BY member_index"))

    def summary(self, total):
        statuses = Counter()
        engines = {}
        reasons = Counter()
        incomplete = 0
        for row in self.rows():
            statuses[row["status"]] += 1
            incomplete += retryable_row(row)
            if "reason" in row:
                reasons[row["reason"]] += 1
            for name, engine in row.get("report", {}).get("engines", {}).items():
                engines.setdefault(name, Counter())[engine["status"]] += 1
        processed = sum(statuses.values())
        return {"files": total, "recorded": processed, "remaining": total - processed,
                "coverage_gaps": incomplete, "status_counts": statuses,
                "failure_reasons": reasons, "engine_statuses": engines,
                "traversal_complete": processed == total,
                "coverage_complete": processed == total and incomplete == 0}


def scan_pending(package, password, checkpoint, indices, scan, *, deadline, cancel,
                 workers=1, reader=None, retry_failures=False, max_attempts=2, stable=lambda: True,
                 progress=None):
    """Use 16-member chunks under the existing 256 MiB read budget per chunk."""
    pending = iter(checkpoint.pending(indices, retry_failures, max_attempts))
    while time.monotonic() < deadline and not cancel.is_set():
        batch = []
        for _ in range(16):
            index = next(pending, None)
            if index is None:
                break
            batch.append(index)
        if not batch:
            break
        with closing(scan_sample(package, password, batch, scan, include_other=True,
                                 include_pdf=True, workers=workers, cancel=cancel, reader=reader,
                                 lookup=checkpoint.successful_index)) as rows:
            for row in rows:
                if not stable():
                    checkpoint.invalidate()
                    raise ValueError("Archive or engine changed while scanning")
                if row["status"] == "duplicate":
                    row["duplicate_of"] = checkpoint.successful_index(row["sha256"])
                    if row["duplicate_of"] is None:
                        raise ValueError("Duplicate has no committed successful report")
                checkpoint.record(row)
                if progress is not None:
                    progress(row)
                if time.monotonic() >= deadline or cancel.is_set():
                    return


def require_readonly_media(path):
    """Continuous jobs require an immutable optical archive, not a writable guest file."""
    mount = json.loads(subprocess.check_output(
        ['findmnt', '-J', '-T', str(path.resolve()), '-o', 'FSTYPE,OPTIONS'], text=True))
    entry, = mount['filesystems']
    options = set(entry['options'].split(','))
    if entry['fstype'] not in ('udf', 'iso9660') or not {'ro', 'nodev', 'nosuid', 'noexec'} <= options:
        raise ValueError('Continuous scanning requires read-only isolated optical media')


class Progress:
    """Constant-cost per-row counters, rebuilt from committed rows after restart."""
    def __init__(self, path, checkpoint, total, archive_digest):
        self.path, self.total, self.digest = path, total, archive_digest
        self.rows = {}; self.statuses = Counter(); self.gaps = 0
        self.started = time.monotonic(); self.last = 0
        for row in checkpoint.rows():
            self.add(row)
        self.initial = len(self.rows)
        self.write('scanning')

    def add(self, row):
        previous = self.rows.get(row['index'])
        if previous:
            self.statuses[previous[0]] -= 1
            self.gaps -= previous[1]
        gap = int(retryable_row(row))
        self.rows[row['index']] = (row['status'], gap)
        self.statuses[row['status']] += 1; self.gaps += gap

    def __call__(self, row):
        self.add(row)
        if time.monotonic() - self.last >= 15:
            self.write('scanning')

    def write(self, state):
        self.last = time.monotonic()
        elapsed = self.last - self.started
        result = {'state': state, 'archive_sha256': self.digest, 'files': self.total,
                  'recorded': len(self.rows), 'remaining': self.total-len(self.rows),
                  'coverage_gaps': self.gaps, 'status_counts': self.statuses,
                  'elapsed_seconds': elapsed,
                  'new_files_per_minute': (len(self.rows)-getattr(self, 'initial', len(self.rows)))*60/max(elapsed,1),
                  'sample_execution': False}
        temporary = self.path.with_suffix(self.path.suffix + '.pending')
        temporary.write_text(json.dumps(result, allow_nan=False)+'\n', encoding='utf-8')
        temporary.replace(self.path)


def clamav_identity():
    from aegisav.clamav_engine import ClamAVEngine
    engine = ClamAVEngine()
    return engine.probe(), engine.engine_version, engine.artifact_version


def same_detector(expected, current):
    # A temporarily unreachable daemon is an engine failure, not a database update.
    return (expected["source_and_config"] == current["source_and_config"]
            and expected.get("ml_ready") == current.get("ml_ready")
            and expected["artifacts"][:2] + expected["artifacts"][3:] ==
            current["artifacts"][:2] + current["artifacts"][3:]
            and (not current["clamav"][0] or expected["clamav"] == current["clamav"]))


def detector_identity(root):
    """Hash trusted detector inputs, including configured model and native assets."""
    from aegisav.runtime import build_scanner
    scanner = build_scanner()
    clamav_ready = scanner.clamav_engine.probe()
    digest = hashlib.sha256()
    paths = set((root / "backend/aegisav").glob("*.py"))
    paths.update(p for p in (root / "rules").rglob("*") if p.is_file())
    paths.update((root / "vm").glob("*.py"))
    model = Path(os.environ.get("AEGISAV_MODEL_DIR", root / "models/ember2024"))
    if model.is_dir():
        paths.update(p for p in model.iterdir() if p.is_file())
    if os.environ.get("AEGISAV_SSDEEP_BACKEND") == "native":
        paths.update(p for p in (root / "native").iterdir() if p.is_file())
    if bundle := os.environ.get("AEGISAV_YARA_BUNDLE"):
        paths.add(Path(bundle))
    for path in sorted(paths, key=str):
        digest.update(str(path.resolve()).encode() + b"\0")
        with path.open("rb") as source:
            digest.update(hashlib.file_digest(source, "sha256").digest())
    configuration = {key: value for key, value in os.environ.items() if key.startswith("AEGISAV_")}
    configuration.update(python=sys.version, dependencies={name: version(name) for name in
                         ("yara-x", "pefile", "tlsh-python", "ppdeep")})
    digest.update(json.dumps(configuration, sort_keys=True).encode())
    return {"source_and_config": digest.hexdigest(), "artifacts": scanner._artifacts(),
            "ml_ready": scanner.ml_engine.probe() if scanner.ml_engine is not None else False,
            "clamav": (clamav_ready, scanner.clamav_engine.engine_version,
                       scanner.clamav_engine.artifact_version)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--require-ml-ready", action="store_true",
                        help="Require a verified PE model runtime before verifying or scanning an archive")
    parser.add_argument("--retry-failures", action="store_true")
    parser.add_argument("--max-attempts", type=int, choices=range(2, 6), default=2)
    parser.add_argument("--workers", type=int, choices=(1, 2), default=1)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument('--continuous', action='store_true',
                        help='One uninterrupted optical-media job; full verification on every restart')
    parser.add_argument('--progress', type=Path)
    parser.add_argument("--password-file", type=Path)
    parser.add_argument("--zip-reader-sha256", help="Enable the existing digest-pinned native ZIP reader")
    parser.add_argument("--export", type=Path, help="Export latest rows to a fresh JSONL file")
    args = parser.parse_args()
    if not 1 <= args.seconds <= 600:
        parser.error("--seconds must be between 1 and 600")
    from aegisav.limits import file_limit
    if sys.platform != "linux" or os.getuid() == 0 or file_limit() != MAX_MEMBER:
        parser.error("Requires the isolated VM operator and the default 16 MiB limit")
    isolation = subprocess.check_output(["/usr/local/bin/aegisav-isolation-check"], text=True).strip()
    if not isolation.startswith("AEGISAV_ISOLATION PASS "):
        raise ValueError("Guest isolation check did not pass")
    if args.continuous:
        require_readonly_media(args.archive)
    os.umask(0o077)
    root = Path(__file__).resolve().parents[1]
    detector = detector_identity(root)
    if args.require_ml_ready and not detector['ml_ready']:
        raise ValueError('PE model runtime is unavailable; check model registry and ML interpreter')
    reader = None
    if args.zip_reader_sha256 is not None:
        from vm.zip_reader import load_reader
        reader = load_reader(args.zip_reader_sha256)
    if args.password_file:
        fd = os.open(args.password_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as secret:
            meta = os.fstat(secret.fileno())
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.getuid()
                    or meta.st_mode & 0o077 or not 0 < meta.st_size <= 1024):
                raise ValueError("Password file must be private, owned and bounded")
            password = password_line(secret.read(1025))
    else:
        password = None
    with args.archive.open("rb") as source:
        original = os.fstat(source.fileno())
        if not stat.S_ISREG(original.st_mode) or original.st_size > 48 * 1024 * MIB:
            raise ValueError("Expected a regular archive up to 48 GiB")
        inspect_archive(source)
        archive_digest, _ = verify_archive(source, None)
        with zipfile.ZipFile(source) as package:
            indices = [i for i, member in enumerate(package.infolist()) if not member.is_dir()]
            if password is None and any(package.infolist()[i].flag_bits & 1 for i in indices):
                if not sys.stdin.isatty():
                    raise ValueError("Encrypted ZIP requires a private password file or a console")
                password = getpass.getpass("ZIP password: ").encode()
                if not password:
                    raise ValueError("Empty password")
            identity = json.dumps({"schema": 1, "archive": archive_digest, "detector": detector,
                                   "include_other": True, "scan_invalid_pe": True,
                                   "zip_reader_sha256": args.zip_reader_sha256}, sort_keys=True)
            if not archive_unchanged(source, original):
                raise ValueError("Archive changed during verification")
            with closing(Checkpoint(args.checkpoint, identity, resume=args.resume)) as checkpoint:
                started = time.monotonic()
                deadline = float('inf') if args.continuous else started + args.seconds
                cancel = Event()
                if args.continuous:
                    for sig in (signal.SIGTERM, signal.SIGINT):
                        signal.signal(sig, lambda *_: cancel.set())
                progress = Progress(args.progress, checkpoint, len(indices), archive_digest) if args.progress else None
                command = [sys.executable, "-B", "-c", "from aegisav.scan_worker import main; "
                           "main(include_other=True, scan_invalid_pe=True)"]
                scan = bounded_scanner(command, args.workers, deadline, cancel, True)
                def stable():
                    current = clamav_identity()
                    return (archive_unchanged(source, original) and
                            (not current[0] or current == detector["clamav"]))
                scan_pending(package, password, checkpoint, indices, scan, deadline=deadline,
                             cancel=cancel, workers=args.workers, retry_failures=args.retry_failures,
                             max_attempts=args.max_attempts, stable=stable, reader=reader, progress=progress)
                if not stable() or not same_detector(detector, detector_identity(root)):
                    checkpoint.invalidate()
                    raise ValueError("Archive or detector inputs changed; checkpoint invalidated")
                summary = checkpoint.summary(len(indices))
                if progress:
                    progress.write('stopped' if cancel.is_set() else 'finished' if summary['coverage_complete']
                                   else 'needs_review' if summary['traversal_complete'] else 'paused')
                if args.export:
                    with args.export.open("x", encoding="utf-8") as output:
                        output.write(json.dumps({"schema": 1, "archive_sha256": archive_digest,
                                                 "scope": "top_level_members", "files": len(indices),
                                                 "detector": detector, "role": "development"}) + "\n")
                        for row in checkpoint.rows():
                            output.write(json.dumps(row, allow_nan=False) + "\n")
                        output.write(json.dumps({"export_complete": True, **summary}) + "\n")
                print(json.dumps(summary))


if __name__ == "__main__":
    main()
