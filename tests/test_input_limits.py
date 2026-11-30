"""SentinelKit tests — hostile and edge-case input handling.

Covers the pentest Low finding on `_read_text_file`
(src/sentinelkit/cli.py): a file or stdin is read with no size cap.
These tests pin the safe behaviour for hostile input so any future
input-size cap cannot silently change CLI behaviour without a test
failing first. They run in-process, like tests/test_cli.py.
"""

from __future__ import annotations

import io
import json
import sys
import time

from sentinelkit.cli import main


def _run_cli(monkeypatch, capsys, *args: str) -> dict[str, object]:
    monkeypatch.setattr(sys, "argv", ["sentinelkit", *args])
    main()
    return json.loads(capsys.readouterr().out)


def test_ioc_empty_file_returns_empty_indicators(monkeypatch, capsys, tmp_path):
    sample = tmp_path / "empty.log"
    sample.write_bytes(b"")
    result = _run_cli(monkeypatch, capsys, "ioc", str(sample))
    assert result["email"] == []
    assert result["ipv4"] == []
    assert result["url"] == []
    assert result["domain"] == []


def test_ioc_invalid_utf8_bytes_do_not_crash(monkeypatch, capsys, tmp_path):
    sample = tmp_path / "weird.log"
    sample.write_bytes(b"\xff\xfe\x00\x01 admin@example.com \x80\x81")
    result = _run_cli(monkeypatch, capsys, "ioc", str(sample))
    assert result["email"] == ["admin@example.com"]


def test_ioc_nul_bytes_and_control_chars(monkeypatch, capsys, tmp_path):
    sample = tmp_path / "nul.log"
    sample.write_bytes(b"login from 203.0.113.7\x00\x01\x02 noise")
    result = _run_cli(monkeypatch, capsys, "ioc", str(sample))
    assert result["ipv4"] == ["203.0.113.7"]


def test_ioc_redos_shaped_input_completes_quickly(monkeypatch, capsys, tmp_path):
    sample = tmp_path / "noisy.log"
    sample.write_text(("a" * 20000 + " ") * 5 + "admin@example.com", encoding="utf-8")
    started = time.monotonic()
    result = _run_cli(monkeypatch, capsys, "ioc", str(sample))
    assert time.monotonic() - started < 10
    assert result["email"] == ["admin@example.com"]


def test_ioc_reads_from_stdin_with_dash(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("see 192.0.2.55 now\n"))
    result = _run_cli(monkeypatch, capsys, "ioc", "-")
    assert result["ipv4"] == ["192.0.2.55"]


def test_logs_empty_file_counts_zero(monkeypatch, capsys, tmp_path):
    sample = tmp_path / "empty.log"
    sample.write_bytes(b"")
    result = _run_cli(monkeypatch, capsys, "logs", str(sample))
    assert result["failed_attempts"] == 0
    assert result["successful_logins"] == 0


def test_logs_malformed_lines_do_not_crash(monkeypatch, capsys, tmp_path):
    sample = tmp_path / "garbage.log"
    sample.write_bytes(b"\xff\x00 not a log line\n{{{\nrandom words 12345\n")
    result = _run_cli(monkeypatch, capsys, "logs", str(sample))
    assert result["failed_attempts"] == 0
    assert result["successful_logins"] == 0
