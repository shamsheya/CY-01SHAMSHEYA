"""Drives the real Streamlit app in a temporary working directory, so tracked samples are not modified."""
import shutil
from pathlib import Path

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def app(tmp_path, monkeypatch):
    for name in ("sample_logs.csv", "detected_incidents.csv"):
        shutil.copy(ROOT / name, tmp_path)
    monkeypatch.chdir(tmp_path)
    at = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=60).run()
    assert not at.exception
    return at


def button(at, label):
    return next(b for b in at.button if b.label == label)


def metric(at, label):
    return next(m.value for m in at.metric if m.label == label)


def open_analysis(at):
    button(at, "Start Detection").click().run()
    assert not at.exception
    return at


def test_navigation_needs_one_click(app):
    for page, title in [("About", "About LogIntel"), ("Run Analysis", "LogIntel — Smart Threat Detection Dashboard"),
                        ("Home", " LogIntel — Smart Threat Detection Dashboard"), ("About", "About LogIntel")]:
        app.sidebar.radio[0].set_value(page).run()
        assert not app.exception
        assert app.title[0].value.strip() == title.strip()


def test_sample_run_and_filters(app, tmp_path):
    open_analysis(app)
    button(app, "Run Detection").click().run()
    assert not app.exception
    assert metric(app, "Total Incidents") == "694"
    assert len(list((tmp_path / "knowledge_articles").glob("*.md"))) == 694

    severity = next(s for s in app.slider if s.label == "Severity Range")
    severity.set_value((9, 10)).run()
    assert not app.exception
    assert app.dataframe[0].value["severity_score"].min() >= 9

    next(m for m in app.multiselect if m.label == "Users").set_value(["admin"]).run()
    assert set(app.dataframe[0].value["user"]) == {"admin"}

    next(m for m in app.multiselect if m.label == "Incident Types").set_value([]).run()
    assert not app.exception
    assert app.dataframe[0].value.empty


def test_regenerate_only_on_run(app, tmp_path):
    original = (tmp_path / "sample_logs.csv").read_bytes()
    open_analysis(app)
    app.sidebar.checkbox[0].check().run()
    assert (tmp_path / "sample_logs.csv").read_bytes() == original
    button(app, "Run Detection").click().run()
    assert not app.exception
    assert (tmp_path / "sample_logs.csv").read_bytes() != original


def test_no_previous_results(app, tmp_path):
    (tmp_path / "detected_incidents.csv").unlink()
    open_analysis(app)
    assert any("No detection run found" in i.value for i in app.info)


def test_empty_results(app, tmp_path):
    pd.DataFrame([{"timestamp": "2025-01-01 10:00:00", "user": "a", "source_ip": "10.0.0.1",
                   "event": "login_success", "details": ""}]).to_csv(tmp_path / "sample_logs.csv", index=False)
    open_analysis(app)
    button(app, "Run Detection").click().run()
    assert not app.exception
    assert metric(app, "Total Incidents") == "0"


def upload(at, name, data, mime):
    open_analysis(at)
    next(r for r in at.sidebar.radio if r.label == "Mode").set_value("Upload Logs").run()
    at.file_uploader[0].upload(name, data, mime).run()
    button(at, "Run Detection").click().run()
    assert not at.exception
    return at


LOGS = pd.DataFrame([
    {"timestamp": "2025-01-01 10:00:00", "user": "eve", "source_ip": "203.0.113.9", "event": "port_scan"},
    {"timestamp": "2025-01-01 11:00:00", "user": "mallory", "source_ip": "10.0.0.8", "event": "usb_insert"},
])


@pytest.mark.parametrize("name,data,mime", [
    ("logs.csv", LOGS.to_csv(index=False).encode(), "text/csv"),
    ("logs.json", LOGS.to_json(orient="records").encode(), "application/json"),
])
def test_upload_results_survive_filtering(app, name, data, mime):
    upload(app, name, data, mime)
    assert metric(app, "Total Incidents") == "2"
    next(m for m in app.multiselect if m.label == "Users").set_value(["eve"]).run()
    assert metric(app, "Total Incidents") == "2"
    assert app.dataframe[0].value["user"].tolist() == ["eve"]


@pytest.mark.parametrize("name,data,mime", [
    ("bad.csv", b"foo,bar\n1,2\n", "text/csv"),
    ("bad.json", b"{not json", "application/json"),
    ("empty.csv", b"", "text/csv"),
])
def test_bad_upload_shows_error(app, name, data, mime):
    upload(app, name, data, mime)
    assert app.error
    assert not app.metric
