import hashlib
import json
import os
import sqlite3
import sys
from threading import Event
import time
from types import SimpleNamespace
import zipfile

import pytest

from vm.archive_scan import Checkpoint, scan_pending


@pytest.mark.parametrize("ending", [b"", b"\n", b"\r\n"])
def test_password_file_accepts_line_endings_without_stripping_password_spaces(ending):
    from vm.zip64_pilot import password_line
    assert password_line(b" example password " + ending) == b" example password "
    for invalid in (b"", b"\n", b"\r\n", b"first\nsecond", b"first\n\n"):
        with pytest.raises(ValueError, match="one nonempty line"):
            password_line(invalid)


def report(status="no_match"):
    return {"verdict": "undetermined", "engines": {"clamav": {"status": status}}}


def run(package, checkpoint, scan, **kwargs):
    scan_pending(package, None, checkpoint, range(len(package.infolist())), scan,
                 deadline=time.monotonic() + 10, cancel=Event(), **kwargs)


def test_resume_across_chunks_commits_results_and_deduplicates_successes(tmp_path):
    path = tmp_path / "benign.zip"
    with zipfile.ZipFile(path, "w") as output:
        for i in range(40):
            output.writestr(str(i), str(i % 19).encode())
    checkpoint_path = tmp_path / "scan.sqlite3"
    calls = []

    def interrupted(data, digest):
        calls.append(data)
        if len(calls) == 18:
            raise RuntimeError("interrupted")
        return report()

    with zipfile.ZipFile(path) as package:
        with pytest.raises(RuntimeError, match="interrupted"):
            with_closing = Checkpoint(checkpoint_path, "frozen")
            try:
                run(package, with_closing, interrupted)
            finally:
                with_closing.close()
        calls.clear()
        checkpoint = Checkpoint(checkpoint_path, "frozen", resume=True)
        try:
            run(package, checkpoint, lambda data, digest: calls.append(data) or report(), workers=2)
            assert len(calls) == 2
            rows = list(checkpoint.rows())
            assert len(rows) == 40
            assert sum(row["status"] == "duplicate" for row in rows) == 21
            for row in rows:
                if row["status"] == "duplicate":
                    assert rows[row["duplicate_of"]]["status"] == "completed"
            assert checkpoint.summary(40)["coverage_complete"] is True
        finally:
            checkpoint.close()


def test_engine_timeout_is_not_reused_and_retry_is_bounded(tmp_path):
    path = tmp_path / "timeout.zip"
    with zipfile.ZipFile(path, "w") as output:
        output.writestr("one", b"same")
        output.writestr("two", b"same")
    checkpoint = Checkpoint(tmp_path / "scan.sqlite3", "frozen")
    calls = []
    try:
        with zipfile.ZipFile(path) as package:
            run(package, checkpoint, lambda data, digest: calls.append(digest) or report("timeout"))
            assert len(calls) == 2
            summary = checkpoint.summary(2)
            assert summary["traversal_complete"] is True
            assert summary["coverage_complete"] is False
            assert summary["coverage_gaps"] == 2
            run(package, checkpoint, lambda *_: pytest.fail("Completed index unexpectedly repeated"))
            run(package, checkpoint, lambda *_: report("timeout"), retry_failures=True)
            run(package, checkpoint, lambda *_: pytest.fail("Retry cap exceeded"), retry_failures=True)
            assert checkpoint.connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 4
            run(package, checkpoint, lambda *_: report(), retry_failures=True, max_attempts=3)
            rows = list(checkpoint.rows())
            assert [r["status"] for r in rows] == ["completed", "duplicate"]
            assert checkpoint.summary(2)["coverage_complete"] is True
            assert checkpoint.connection.execute(
                "SELECT row_json FROM attempts LIMIT 1").fetchone()[0].find("timeout") >= 0
    finally:
        checkpoint.close()


def test_identity_mismatch_invalidated_database_and_concurrent_writer_are_rejected(tmp_path):
    path = tmp_path / "scan.sqlite3"
    checkpoint = Checkpoint(path, "archive-and-detector")
    try:
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            Checkpoint(path, "archive-and-detector", resume=True)
    finally:
        checkpoint.close()
    with pytest.raises(ValueError, match="differs"):
        Checkpoint(path, "different-detector", resume=True)
    checkpoint = Checkpoint(path, "archive-and-detector", resume=True)
    checkpoint.invalidate()
    checkpoint.close()
    with pytest.raises(ValueError, match="invalidated"):
        Checkpoint(path, "archive-and-detector", resume=True)
    with pytest.raises(FileExistsError):
        Checkpoint(path, "archive-and-detector")


def test_crc_error_diagnosis_survives_retry_and_raw_content_is_not_saved(tmp_path):
    path = tmp_path / "crc.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as output:
        output.writestr("private-name", b"SECRET-INERT-CONTENT")
        output.writestr("valid-name", b"harmless")
    path.write_bytes(path.read_bytes().replace(b"SECRET-INERT-CONTENT", b"secret-INERT-CONTENT"))
    ledger = tmp_path / "scan.sqlite3"
    checkpoint = Checkpoint(ledger, "frozen")
    try:
        with zipfile.ZipFile(path) as package:
            run(package, checkpoint, lambda *_: report())
        rows = list(checkpoint.rows())
        assert rows[0]["reason"] == "crc_mismatch"
        assert rows[1]["sha256"] == hashlib.sha256(b"harmless").hexdigest()
        assert checkpoint.summary(2)["failure_reasons"] == {"crc_mismatch": 1}
    finally:
        checkpoint.close()
    assert b"private-name" not in ledger.read_bytes()
    assert b"harmless" not in ledger.read_bytes()


def test_archive_change_invalidates_checkpoint_before_recording(tmp_path):
    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as output:
        output.writestr("one", b"inert")
    checkpoint = Checkpoint(tmp_path / "scan.sqlite3", "frozen")
    try:
        with zipfile.ZipFile(path) as package, pytest.raises(ValueError, match="changed"):
            run(package, checkpoint, lambda *_: report(), stable=lambda: False)
        assert list(checkpoint.rows()) == []
    finally:
        checkpoint.close()


def test_expired_session_keeps_all_work_pending(tmp_path):
    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as output:
        output.writestr("one", b"inert")
    checkpoint = Checkpoint(tmp_path / "scan.sqlite3", "frozen")
    try:
        with zipfile.ZipFile(path) as package:
            scan_pending(package, None, checkpoint, [0], lambda *_: pytest.fail("Deadline ignored"),
                         deadline=time.monotonic() - 1, cancel=Event())
        assert checkpoint.summary(1)["remaining"] == 1
    finally:
        checkpoint.close()


def test_cancellation_stops_without_recording_the_rest_of_a_chunk(tmp_path):
    path = tmp_path / 'input.zip'
    with zipfile.ZipFile(path, 'w') as package:
        for i in range(20):
            package.writestr(str(i), str(i))
    checkpoint = Checkpoint(tmp_path / 'scan.sqlite3', 'frozen')
    cancel = Event()
    try:
        def stopped(*_):
            cancel.set()
            return {'status': 'cancelled', 'reason': 'cancelled'}
        with zipfile.ZipFile(path) as package:
            scan_pending(package, None, checkpoint, range(20), stopped,
                         deadline=float('inf'), cancel=cancel)
        assert checkpoint.summary(20)['recorded'] == 1
        assert checkpoint.summary(20)['remaining'] == 19
        with zipfile.ZipFile(path) as package:
            scan_pending(package, None, checkpoint, range(20), lambda *_: pytest.fail('Cancelled job continued'),
                         deadline=float('inf'), cancel=cancel)
    finally:
        checkpoint.close()


def test_progress_retries_replace_counters_and_rebuild_after_restart(tmp_path):
    from vm.archive_scan import Progress
    checkpoint = Checkpoint(tmp_path / 'scan.sqlite3', 'frozen')
    try:
        failed = {'index': 0, 'status': 'timed_out', 'reason': 'worker_deadline_exceeded'}
        checkpoint.record(failed)
        output = tmp_path / 'progress.json'
        progress = Progress(output, checkpoint, 2, 'archive-digest')
        assert json.loads(output.read_text())['coverage_gaps'] == 1
        success = {'index': 0, 'status': 'completed', 'report': report()}
        checkpoint.record(success); progress(success); progress.write('paused')
        saved = json.loads(output.read_text())
        assert saved['recorded'] == 1 and saved['coverage_gaps'] == 0
        assert saved['status_counts']['timed_out'] == 0
        restored = Progress(output, checkpoint, 2, 'archive-digest')
        assert restored.gaps == 0 and len(restored.rows) == 1
    finally:
        checkpoint.close()


@pytest.mark.parametrize('fstype,options,accepted', [
    ('udf', 'ro,nodev,nosuid,noexec', True), ('iso9660', 'ro,nodev,nosuid,noexec', True),
    ('ext4', 'ro,nodev,nosuid,noexec', False), ('udf', 'rw,nodev,nosuid,noexec', False),
    ('udf', 'ro,nosuid,noexec', False)])
def test_continuous_requires_isolated_readonly_optical_media(tmp_path, monkeypatch, fstype, options, accepted):
    from vm import archive_scan
    monkeypatch.setattr(archive_scan.subprocess, 'check_output', lambda *a, **kw:
                        json.dumps({'filesystems': [{'fstype': fstype, 'options': options}]}))
    if accepted:
        archive_scan.require_readonly_media(tmp_path)
    else:
        with pytest.raises(ValueError, match='read-only'):
            archive_scan.require_readonly_media(tmp_path)


@pytest.mark.parametrize("uid", [1000, 1001])
def test_cli_scans_beyond_pilot_limit_and_resumes_with_export(tmp_path, monkeypatch, capsys, uid):
    from vm import archive_scan
    path = tmp_path / "input.zip"
    with zipfile.ZipFile(path, "w") as output:
        for i in range(140):
            output.writestr(str(i), str(i % 21))
    ledger = tmp_path / "scan.sqlite3"
    exported = tmp_path / "report.jsonl"
    calls = []
    identity = {"source_and_config": "frozen", "artifacts": ("hash", "yara", "db", "ml", None),
                "clamav": (True, "test-engine", "test-database")}
    monkeypatch.setattr(archive_scan, "detector_identity", lambda _: identity)
    monkeypatch.setattr(archive_scan, "clamav_identity", lambda: identity["clamav"])
    monkeypatch.setattr(archive_scan, "sys", SimpleNamespace(platform="linux", executable=sys.executable))
    monkeypatch.setattr(archive_scan.os, "getuid", lambda: uid, raising=False)
    monkeypatch.setattr(archive_scan.subprocess, "check_output", lambda *a, **kw: "AEGISAV_ISOLATION PASS test")
    monkeypatch.setattr(archive_scan, "bounded_scanner", lambda *a:
                        lambda data, digest: calls.append(digest) or report())
    monkeypatch.setattr(sys, "argv", ["archive_scan", str(path), str(ledger), "--export", str(exported)])
    archive_scan.main()
    assert json.loads(capsys.readouterr().out)["coverage_complete"] is True
    assert len(calls) == 21
    lines = [json.loads(line) for line in exported.read_text().splitlines()]
    assert lines[-1]["recorded"] == 140
    assert lines[-1]["export_complete"] is True
    assert len(lines) == 142
    calls.clear()
    monkeypatch.setattr(sys, "argv", ["archive_scan", str(path), str(ledger), "--resume"])
    archive_scan.main()
    assert calls == []
    assert json.loads(capsys.readouterr().out)["remaining"] == 0


def test_cli_rejects_root_before_loading_assets(tmp_path, monkeypatch):
    from vm import archive_scan
    monkeypatch.setattr(archive_scan, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(archive_scan.os, "getuid", lambda: 0, raising=False)
    monkeypatch.setattr(archive_scan, "detector_identity", lambda _: pytest.fail("Root loaded assets"))
    monkeypatch.setattr(sys, "argv", ["archive_scan", str(tmp_path / "input.zip"), str(tmp_path / "scan.sqlite3")])
    with pytest.raises(SystemExit) as error:
        archive_scan.main()
    assert error.value.code == 2


def test_required_model_check_precedes_archive_reads(tmp_path, monkeypatch):
    from vm import archive_scan
    monkeypatch.setattr(archive_scan, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(archive_scan.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(archive_scan.subprocess, "check_output", lambda *a, **kw: "AEGISAV_ISOLATION PASS test")
    monkeypatch.setattr(archive_scan, "detector_identity", lambda _: {"ml_ready": False})
    monkeypatch.setattr(sys, "argv", ["archive_scan", str(tmp_path / "missing.zip"),
                                      str(tmp_path / "scan.sqlite3"), "--require-ml-ready"])
    with pytest.raises(ValueError, match="model runtime is unavailable"):
        archive_scan.main()
    assert not (tmp_path / "scan.sqlite3").exists()


def test_worker_failure_reason_is_kept_in_checkpoint_summary(tmp_path):
    path = tmp_path / 'input.zip'
    with zipfile.ZipFile(path, 'w') as package:
        package.writestr('inert', b'benign')
    checkpoint = Checkpoint(tmp_path / 'scan.sqlite3', 'frozen')
    try:
        with zipfile.ZipFile(path) as package:
            run(package, checkpoint, lambda *_: {'status': 'timed_out', 'reason': 'session_deadline_exceeded'})
        assert checkpoint.summary(1)['failure_reasons'] == {'session_deadline_exceeded': 1}
    finally:
        checkpoint.close()


def test_detector_changes_reject_reuse_but_unreachable_clamav_can_be_retried():
    from vm.archive_scan import same_detector
    identity = {"source_and_config": "frozen", "artifacts": ("hash", "yara", "db", "ml", None),
                "clamav": (True, "test-engine", "db")}
    unreachable = {**identity, "artifacts": ("hash", "yara", "unknown", "ml", None),
                   "clamav": (False, "unknown", "unknown")}
    assert same_detector(identity, unreachable)
    assert not same_detector(identity, {**identity, "source_and_config": "new-source"})
    assert not same_detector(identity, {**identity, "clamav": (True, "test-engine", "new-db")})
    assert not same_detector(identity, {**identity, "artifacts": ("hash", "new-yara", "db", "ml", None)})


def test_retry_of_earlier_index_does_not_create_duplicate_reference_chains(tmp_path):
    checkpoint = Checkpoint(tmp_path / "scan.sqlite3", "frozen")
    try:
        checkpoint.record({"index": 1, "sha256": "same", "status": "completed", "report": report()})
        checkpoint.record({"index": 0, "sha256": "same", "status": "duplicate", "duplicate_of": 1})
        assert checkpoint.successful_index("same") == 1
    finally:
        checkpoint.close()


@pytest.mark.skipif(sys.platform != "linux" or getattr(os, "geteuid", lambda: 0)() == 0,
                    reason="Requires non-root Linux disposable workers")
def test_archive_batches_call_real_disposable_workers(tmp_path, monkeypatch):
    from vm.zip64_pilot import bounded_scanner
    monkeypatch.setenv("AEGISAV_SSDEEP_BACKEND", "python")
    monkeypatch.setenv("AEGISAV_RULE_PROFILE", "public")
    for name in ("AEGISAV_YARA_BUNDLE", "AEGISAV_YARA_BUNDLE_SHA256"):
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / "inert.zip"
    with zipfile.ZipFile(path, "w") as output:
        output.writestr("notes", b"benign notes")
        output.writestr("same", b"benign notes")
        output.writestr("document", b"%PDF-1.7\n% inert test document\n%%EOF\n")
    cancel = Event()
    command = [sys.executable, "-B", "-c", "from aegisav.scan_worker import main; "
               "main(include_other=True, scan_invalid_pe=True)"]
    deadline = time.monotonic() + 60
    scan = bounded_scanner(command, 1, deadline, cancel, True)
    checkpoint = Checkpoint(tmp_path / "scan.sqlite3", "real-worker-control")
    try:
        with zipfile.ZipFile(path) as package:
            scan_pending(package, None, checkpoint, range(len(package.infolist())), scan,
                         deadline=deadline, cancel=cancel)
        rows = list(checkpoint.rows())
        assert len(rows) == 3
        completed = [row for row in rows if row['status'] == 'completed']
        for row in completed:
            assert set(row["report"]["engines"]) == {"sha256", "fuzzy", "yara_x", "clamav", "lightgbm"}
            assert row["report"]["engines"]["lightgbm"]["status"] == "not_applicable"
            assert row["report"]["engines"]["yara_x"]["status"] == "no_match"
        clamav = {row['report']['engines']['clamav']['status'] for row in completed}
        if clamav == {'no_match'}:
            assert [row['status'] for row in rows] == ['completed', 'duplicate', 'completed']
            assert checkpoint.summary(3)['coverage_gaps'] == 0
        else:
            assert clamav == {'unavailable'}
            assert all(row['status'] == 'completed' for row in rows)
            assert checkpoint.summary(3)['coverage_gaps'] == 3
    finally:
        checkpoint.close()
