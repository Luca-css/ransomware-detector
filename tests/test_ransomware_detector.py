import json
import subprocess
from types import SimpleNamespace

import pytest

import ransomware_detector as rd


class FakeClock:
    def __init__(self, start: float = 1_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def fs_event(src: str, dest: str | None = None, is_directory: bool = False):
    return SimpleNamespace(src_path=src, dest_path=dest, is_directory=is_directory)


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def manager(clock):
    return rd.AlertManager(clock=clock)


@pytest.fixture
def handler(manager, clock):
    return rd.RansomwareEventHandler(manager, clock=clock)


def alert_types(manager):
    return [a["type"] for a in manager.get_alerts()]


# ─── pure helpers ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (r"C:\Users\ana\Documents\relatorio.pdf.locked", True),
        (r"C:\Users\ana\Documents\foto.WNCRY", True),  # case-insensitive
        ("/tmp/data.LockBit", True),
        (r"C:\Users\ana\Documents\relatorio.pdf", False),
        (r"C:\Users\ana\Documents\sem_extensao", False),
    ],
)
def test_is_ransomware_extension(path, expected):
    assert rd.is_ransomware_extension(path) is expected


def test_extension_list_is_lowercase():
    assert all(ext == ext.lower() and ext.startswith(".") for ext in rd.RANSOMWARE_EXTENSIONS)
    assert ".wncry" in rd.RANSOMWARE_EXTENSIONS


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (r"C:\Users\ana\Desktop\HOW_TO_DECRYPT.txt", True),
        (r"C:\Users\ana\Desktop\!README!.html", True),
        (r"C:\Users\ana\Desktop\notas_reuniao.txt", False),
    ],
)
def test_is_ransom_note(path, expected):
    assert rd.is_ransom_note(path) is expected


@pytest.mark.parametrize(
    ("cmdline", "expected"),
    [
        ("cmd /c vssadmin Delete Shadows /all /quiet", "vssadmin delete shadows"),
        ("WMIC shadowcopy delete", "wmic shadowcopy delete"),
        ("bcdedit /set {default} recoveryenabled No", "bcdedit /set {default} recoveryenabled no"),
        ("vssadmin list shadows", None),
        (None, None),
    ],
)
def test_match_shadow_copy_command(cmdline, expected):
    assert rd.match_shadow_copy_command(cmdline) == expected


def test_parse_json_list():
    assert rd.parse_json_list("") == []
    assert rd.parse_json_list("not json") == []
    assert rd.parse_json_list('{"Name": "a"}') == [{"Name": "a"}]
    assert rd.parse_json_list('[{"Name": "a"}]') == [{"Name": "a"}]


# ─── alert manager / rate tracker ───────────────────────────────────────────


def test_alert_manager_cooldown(manager, clock):
    assert manager.fire("Test", "High", "same detail") is True
    assert manager.fire("Test", "High", "same detail") is False
    clock.advance(rd.ALERT_COOLDOWN_SECONDS)
    assert manager.fire("Test", "High", "same detail") is True
    assert manager.fire("Test", "High", "other detail") is True
    assert len(manager.get_alerts()) == 3


def test_alert_manager_extra_fields_and_callback_errors(clock):
    received = []

    def callback(alert):
        received.append(alert)
        raise RuntimeError("callback failure must not propagate")

    manager = rd.AlertManager(alert_callback=callback, clock=clock)
    manager.fire("Test", "Critical", "detail", extra={"file": "x.locked"})
    alert = manager.get_alerts()[0]
    assert alert["file"] == "x.locked" and alert["severity"] == "Critical"
    assert received == [alert]


def test_file_rate_tracker_sliding_window(clock):
    tracker = rd.FileRateTracker(window_seconds=60, clock=clock)
    for _ in range(10):
        tracker.record(r"C:\data\a.LOCKED")
    assert tracker.get_rate() == 10
    assert tracker.get_extension_count(".locked") == 10
    assert tracker.get_extension_count(".LOCKED") == 10
    clock.advance(61)
    assert tracker.get_rate() == 0
    assert tracker.get_extension_count(".locked") == 0


def test_file_rate_tracker_normalizes_to_per_minute(clock):
    tracker = rd.FileRateTracker(window_seconds=30, clock=clock)
    for _ in range(5):
        rate = tracker.record("a.txt")
    assert rate == 10


# ─── filesystem handler ─────────────────────────────────────────────────────


def test_created_file_with_ransomware_extension_and_note(handler, manager):
    handler.on_created(fs_event(r"C:\Users\ana\Documents\relatorio.pdf.locked"))
    handler.on_created(fs_event(r"C:\Users\ana\Documents\HOW_TO_DECRYPT.txt"))
    assert alert_types(manager) == ["Ransomware Extension Detected", "Ransom Note Created"]
    first = manager.get_alerts()[0]
    assert first["extension"] == ".locked"
    assert first["count_in_window"] == 1


def test_directories_are_ignored(handler, manager):
    for method in (handler.on_created, handler.on_modified, handler.on_deleted):
        method(fs_event(r"C:\x\folder.locked", is_directory=True))
    handler.on_moved(fs_event(r"C:\x\a", r"C:\x\a.locked", is_directory=True))
    assert manager.get_alerts() == []
    assert handler.rate_tracker.get_rate() == 0


def test_high_modification_rate_alert(handler, manager):
    for i in range(rd.FILE_MOD_RATE_THRESHOLD - 1):
        handler.on_modified(fs_event(rf"C:\data\file{i}.docx"))
    assert manager.get_alerts() == []
    handler.on_modified(fs_event(r"C:\data\last.docx"))
    alerts = manager.get_alerts()
    assert [a["type"] for a in alerts] == ["High File Modification Rate"]
    assert alerts[0]["rate_per_min"] == rd.FILE_MOD_RATE_THRESHOLD


def test_rename_to_ransomware_extension(handler, manager):
    handler.on_moved(fs_event(r"C:\data\budget.xlsx", r"C:\data\budget.xlsx.ryuk"))
    alert = manager.get_alerts()[0]
    assert alert["type"] == "File Renamed to Ransomware Extension"
    assert alert["src"] == r"C:\data\budget.xlsx"


def test_mass_rename_threshold_and_window(handler, manager, clock):
    for i in range(rd.MASS_RENAME_THRESHOLD):
        handler.on_moved(fs_event(rf"C:\data\f{i}.txt", rf"C:\data\f{i}.bak"))
    assert manager.get_alerts() == []

    clock.advance(rd.MASS_RENAME_WINDOW_SECONDS)  # older renames expire
    handler.on_moved(fs_event(r"C:\data\x.txt", r"C:\data\x.bak"))
    assert manager.get_alerts() == []

    for i in range(rd.MASS_RENAME_THRESHOLD):
        handler.on_moved(fs_event(rf"C:\data\g{i}.txt", rf"C:\data\g{i}.bak"))
    alert = manager.get_alerts()[0]
    assert alert["type"] == "Mass File Renaming"
    assert alert["rename_count"] == rd.MASS_RENAME_THRESHOLD + 1


# ─── shadow copy monitor (PowerShell mocked) ────────────────────────────────


def test_shadow_copy_monitor_detects_deletion(manager, monkeypatch):
    procs = [
        {"Name": "cmd.exe", "Id": 5872, "CommandLine": "vssadmin delete shadows /all /quiet"},
        {"Name": "explorer.exe", "Id": 100, "CommandLine": None},
    ]

    def fake_run(cmd, **kwargs):
        assert cmd[0] == "powershell.exe"
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(procs), stderr="")

    monkeypatch.setattr(rd.subprocess, "run", fake_run)
    rd.ShadowCopyMonitor(manager)._check_processes()
    alert = manager.get_alerts()[0]
    assert alert["type"] == "Shadow Copy Deletion Attempt"
    assert alert["pid"] == 5872


def test_shadow_copy_monitor_tolerates_missing_powershell(manager, monkeypatch):
    def fake_run(cmd, **kwargs):
        raise FileNotFoundError("powershell.exe")

    monkeypatch.setattr(rd.subprocess, "run", fake_run)
    monitor = rd.ShadowCopyMonitor(manager)
    monitor._check_processes()
    monitor._check_vssadmin_events()
    assert manager.get_alerts() == []


def test_vss_event_check(manager, monkeypatch):
    outputs = iter(["null", '{"TimeCreated": "x", "Message": "VSS error"}'])

    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout=next(outputs), stderr="")

    monkeypatch.setattr(rd.subprocess, "run", fake_run)
    monitor = rd.ShadowCopyMonitor(manager)
    monitor._check_vssadmin_events()
    assert manager.get_alerts() == []
    monitor._check_vssadmin_events()
    assert alert_types(manager) == ["VSS Service Error / Manipulation"]


# ─── reports ────────────────────────────────────────────────────────────────


def test_render_html_report_escapes_and_counts():
    alerts = [
        {
            "timestamp": "2026-04-24T10:31:44.123456",
            "type": "Ransom Note Created",
            "severity": "Critical",
            "detail": "Ransom note pattern detected in filename: <script>.txt",
        },
        {"timestamp": "2026-04-24T10:32:00", "type": "Mass File Renaming", "severity": "High"},
    ]
    page = rd.render_html_report(alerts, "WS01", "2026-04-24 10:40:00")
    assert "<script>.txt" not in page and "&lt;script&gt;.txt" in page
    assert "2026-04-24 10:31:44" in page
    assert '<div class="val" style="color:#ff8800">1</div>' in page


def test_render_html_report_empty():
    page = rd.render_html_report([], "WS01", "2026-04-24 10:40:00")
    assert "No ransomware activity detected." in page


def test_save_json_report(tmp_path, monkeypatch):
    monkeypatch.setattr(rd.socket, "gethostname", lambda: "WS01")
    path = rd.save_json_report([{"type": "t", "severity": "High"}], str(tmp_path))
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    assert data["hostname"] == "WS01" and data["total_alerts"] == 1
