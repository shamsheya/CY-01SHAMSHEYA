from datetime import datetime
from pathlib import Path

import pandas as pd
import pytest

import ingest_and_detect
from ingest_and_detect import detect_incident_type, generate_sample_logs, is_private_ip, run_detection

ROOT = Path(__file__).resolve().parent.parent
ROW = {"timestamp": "2025-01-01 10:00:00", "user": "alice", "source_ip": "10.0.0.1",
       "event": "login_failed", "details": "x"}


def detect(tmp_path, rows, **kw):
    log = tmp_path / "logs.csv"
    pd.DataFrame(rows).to_csv(log, index=False)
    return run_detection(str(log), str(tmp_path / "out.csv"), str(tmp_path / "kb"), **kw)


def test_matches_original_output(tmp_path, monkeypatch):
    """The committed detected_incidents.csv was produced by the original implementation.

    Severity gets +1 for events under an hour old, so the clock is set to the original run's time.
    """
    class OriginalRun(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2025, 11, 9, 17, 20)

    monkeypatch.setattr(ingest_and_detect, "datetime", OriginalRun)
    got = run_detection(str(ROOT / "sample_logs.csv"), str(tmp_path / "out.csv"), str(tmp_path / "kb"))
    want = pd.read_csv(ROOT / "detected_incidents.csv", parse_dates=["timestamp"])
    cols = ["incident_id", "timestamp", "type", "user", "source_ip", "evidence", "severity_score", "is_external"]
    a = got[cols].sort_values("incident_id").reset_index(drop=True)
    b = want[cols].sort_values("incident_id").reset_index(drop=True)
    pd.testing.assert_frame_equal(a, b, check_dtype=False)
    assert len(list((tmp_path / "kb").glob("*.md"))) == len(want)


@pytest.mark.parametrize("event,expected", [
    ("login_failed", ("Authentication Failure", 5)),
    ("brute_force", ("Brute Force / Authentication Attack", 7)),
    ("email_sent", ("Phishing / Email Abuse", 6)),
    ("external_transfer", ("Data Exfiltration", 9)),
    ("usb_insert", ("Insider / Removable Media", 8)),
    ("privilege_escalation", ("Privilege Escalation", 10)),
    ("port_scan", ("Network Intrusion / Reconnaissance", 8)),
    ("deleted backup", ("Potential Sabotage / Data Deletion", 9)),
    ("file_download", ("Suspicious File Activity", 7)),
    ("config_change", ("Unauthorized Configuration Change", 8)),
    ("ransomware", ("Malware Infection", 9)),
    ("login_success", (None, None)),
])
def test_classification(event, expected):
    assert detect_incident_type(event) == expected


@pytest.mark.parametrize("ip,private", [
    ("10.1.2.3", True), ("172.16.0.1", True), ("172.31.255.1", True), ("192.168.1.1", True),
    ("172.217.0.1", False), ("203.0.113.55", False), ("bad", False), (None, False),
])
def test_private_ip(ip, private):
    assert is_private_ip(ip) is private


def test_brute_force_heuristic_and_external_bump(tmp_path):
    rows = [{**ROW, "timestamp": f"2025-01-01 10:{m:02d}:00", "source_ip": "203.0.113.9"} for m in range(0, 30, 6)]
    # five failures inside 30 minutes raise 5 -> 7, external adds 2
    assert detect(tmp_path, rows)["severity_score"].max() == 9


def test_dedupe_window(tmp_path):
    rows = [{**ROW, "timestamp": f"2025-01-01 {t}"} for t in ("10:00:00", "10:05:00", "10:05:01")]
    assert len(detect(tmp_path, rows)) == 2


def test_missing_details_is_optional(tmp_path):
    assert len(detect(tmp_path, [{k: v for k, v in ROW.items() if k != "details"}])) == 1


def test_missing_required_column(tmp_path):
    with pytest.raises(ValueError, match="source_ip"):
        detect(tmp_path, [{k: v for k, v in ROW.items() if k != "source_ip"}])


def test_malformed_rows(tmp_path):
    out = detect(tmp_path, [
        ROW,
        {**ROW, "timestamp": "garbage"},
        {**ROW, "timestamp": "2025-01-01T12:00:00Z"},
        {**ROW, "timestamp": "2025-01-01 14:00:00", "user": None, "source_ip": None},
        {**ROW, "timestamp": "2025-01-01 15:00:00", "event": None, "details": None},
    ])
    assert len(out) == 3
    assert out.attrs["skipped_rows"] == 1


@pytest.mark.parametrize("rows", [
    [{**ROW, "event": "login_success"}],
    [{**ROW, "timestamp": "garbage"}],
])
def test_no_incidents(tmp_path, rows):
    out = detect(tmp_path, rows)
    assert out.empty and "severity_score" in out.columns


def test_unicode_kb_article(tmp_path):
    out = detect(tmp_path, [{**ROW, "user": "日本ł"}])
    assert "日本ł" in Path(out.iloc[0]["kb_path"]).read_text(encoding="utf-8")


def test_generated_samples_feed_detection(tmp_path):
    log = tmp_path / "gen.csv"
    assert len(generate_sample_logs(n=300, out_csv=str(log))) == 300
    assert not run_detection(str(log), str(tmp_path / "o.csv"), str(tmp_path / "kb")).empty
