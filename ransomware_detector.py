"""
ransomware_detector.py
Ransomware Behavioral Monitor — Real-Time Detection for Windows
Author: Lucas Santos | TrustIT
Version: 1.0.0

Requires: pip install watchdog
"""

from __future__ import annotations

import datetime
import html
import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from pathlib import Path, PureWindowsPath

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:  # handled in main(); keeps the module importable for tests
    Observer = None
    FileSystemEventHandler = object


# ─── CONFIGURATION ────────────────────────────────────────────────────────────

_HOME = os.path.expanduser("~")
MONITOR_PATHS = [
    os.path.join(_HOME, "Documents"),
    os.path.join(_HOME, "Desktop"),
    os.path.join(_HOME, "Downloads"),
    r"C:\Users\Public\Documents",
]

# Stored lowercase: file suffixes are lowercased before lookup.
RANSOMWARE_EXTENSIONS = {
    ext.lower()
    for ext in (
        ".locked", ".encrypted", ".crypt", ".crypz", ".enc", ".encrypt",
        ".vault", ".0x0", ".bleep", ".1999", ".cryptolocker", ".cryptowall",
        ".locky", ".cerber", ".zepto", ".osiris", ".thor", ".aesir",
        ".zzz", ".xyz", ".abc", ".pky", ".ecc", ".ezz", ".exx",
        ".WNCRY", ".wncryt", ".wcry", ".wncrypt", ".petya", ".ryuk",
        ".conti", ".hive", ".lockbit", ".sodinokibi", ".revil", ".maze",
        ".netwalker", ".babuk", ".blackmatter", ".avaddon", ".darkside",
    )
}  # fmt: skip

RANSOM_NOTE_PATTERNS = [
    "!readme!", "readme!", "how_to_decrypt", "how_to_recover", "recover_files",
    "your_files", "decrypt_instruction", "ransom", "bitcoin", "payment",
    "restore_files", "files_encrypted", "help_restore", "!decrypt",
    "recovery_key", "decrypt_my_files", "attention!!!", "all_files_encrypted",
]  # fmt: skip

FILE_MOD_RATE_THRESHOLD = 50  # files/minute to trigger alert
FILE_MOD_WINDOW_SECONDS = 60  # sliding window in seconds
ALERT_COOLDOWN_SECONDS = 30  # seconds between repeated alerts of same type
MASS_RENAME_THRESHOLD = 30  # renames in the same directory...
MASS_RENAME_WINDOW_SECONDS = 60  # ...within this many seconds

SHADOW_COPY_COMMANDS = [
    "vssadmin delete shadows",
    "wmic shadowcopy delete",
    "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
    "bcdedit /set {default} recoveryenabled no",
    "wbadmin delete catalog",
    "wbadmin delete systemstatebackup",
    "diskshadow /s",
    "shadowcopy delete",
]


# ─── LOGGING ──────────────────────────────────────────────────────────────────

log = logging.getLogger("RansomwareDetector")


def configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )


# ─── DETECTION HELPERS (pure) ─────────────────────────────────────────────────


def file_suffix(path: str) -> str:
    """Lowercased extension of a Windows or POSIX path."""
    return PureWindowsPath(path).suffix.lower()


def is_ransomware_extension(path: str) -> bool:
    return file_suffix(path) in RANSOMWARE_EXTENSIONS


def is_ransom_note(path: str) -> bool:
    fname = PureWindowsPath(path).stem.lower()
    return any(pattern in fname for pattern in RANSOM_NOTE_PATTERNS)


def match_shadow_copy_command(cmdline: str) -> str | None:
    """Return the shadow-copy/backup tampering pattern found in cmdline, if any."""
    lowered = str(cmdline or "").lower()
    return next((p for p in SHADOW_COPY_COMMANDS if p.lower() in lowered), None)


def parse_json_list(raw: str) -> list[dict]:
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        return [data]
    return data if isinstance(data, list) else []


# ─── ALERT MANAGER ────────────────────────────────────────────────────────────


class AlertManager:
    """Thread-safe alert collector with cooldown and logging."""

    def __init__(
        self,
        alert_callback: Callable | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self._lock = threading.Lock()
        self.alerts: list[dict] = []
        self._last_alert: dict[str, float] = {}
        self.alert_callback = alert_callback
        self._clock = clock

    def fire(self, alert_type: str, severity: str, detail: str, extra: dict | None = None) -> bool:
        """Fire an alert with cooldown check."""
        now = self._clock()
        cooldown_key = f"{alert_type}:{detail[:40]}"

        with self._lock:
            last = self._last_alert.get(cooldown_key)
            if last is not None and now - last < ALERT_COOLDOWN_SECONDS:
                return False
            self._last_alert[cooldown_key] = now

            alert = {
                "timestamp": datetime.datetime.now().isoformat(),
                "type": alert_type,
                "severity": severity,
                "detail": detail,
                **(extra or {}),
            }
            self.alerts.append(alert)

        color = {"Critical": "\033[91m", "High": "\033[93m", "Medium": "\033[33m"}.get(
            severity, "\033[0m"
        )
        reset = "\033[0m"
        log.warning(f"{color}[{severity}] {alert_type}: {detail}{reset}")

        if self.alert_callback:
            try:
                self.alert_callback(alert)
            except Exception:
                pass

        return True

    def get_alerts(self) -> list[dict]:
        with self._lock:
            return list(self.alerts)


# ─── FILE RATE TRACKER ────────────────────────────────────────────────────────


class FileRateTracker:
    """Track file modification rate using a sliding time window."""

    def __init__(
        self,
        window_seconds: int = FILE_MOD_WINDOW_SECONDS,
        clock: Callable[[], float] = time.time,
    ):
        self._lock = threading.Lock()
        self.window = window_seconds
        self._clock = clock
        self._events: deque = deque()
        self._by_extension: dict[str, deque] = defaultdict(deque)

    def record(self, path: str) -> int:
        """Record a file event and return current rate (events/min)."""
        now = self._clock()
        ext = file_suffix(path)
        cutoff = now - self.window

        with self._lock:
            self._events.append(now)
            self._by_extension[ext].append(now)

            # Prune old events
            while self._events and self._events[0] < cutoff:
                self._events.popleft()
            while self._by_extension[ext] and self._by_extension[ext][0] < cutoff:
                self._by_extension[ext].popleft()

            return int(len(self._events) * (60 / self.window))

    def get_rate(self) -> int:
        cutoff = self._clock() - self.window
        with self._lock:
            while self._events and self._events[0] < cutoff:
                self._events.popleft()
            return int(len(self._events) * (60 / self.window))

    def get_extension_count(self, ext: str) -> int:
        cutoff = self._clock() - self.window
        with self._lock:
            q = self._by_extension.get(ext.lower(), deque())
            while q and q[0] < cutoff:
                q.popleft()
            return len(q)


# ─── FILESYSTEM EVENT HANDLER ─────────────────────────────────────────────────


class RansomwareEventHandler(FileSystemEventHandler):
    """Watchdog handler that monitors file events for ransomware behavior."""

    def __init__(self, alert_manager: AlertManager, clock: Callable[[], float] = time.time):
        super().__init__()
        self.alert_manager = alert_manager
        self.rate_tracker = FileRateTracker(clock=clock)
        self._clock = clock
        self._rename_tracker: dict[str, list] = defaultdict(list)
        self._lock = threading.Lock()

    def _check_file_rate(self, path: str) -> None:
        rate = self.rate_tracker.record(path)
        if rate >= FILE_MOD_RATE_THRESHOLD:
            self.alert_manager.fire(
                alert_type="High File Modification Rate",
                severity="Critical",
                detail=(
                    f"File modification rate {rate}/min exceeds threshold "
                    f"({FILE_MOD_RATE_THRESHOLD}/min). Possible mass encryption."
                ),
                extra={"rate_per_min": rate, "path": path},
            )

    def on_created(self, event):
        if event.is_directory:
            return
        path = event.src_path
        self._check_file_rate(path)

        if is_ransomware_extension(path):
            ext = PureWindowsPath(path).suffix
            count = self.rate_tracker.get_extension_count(ext)
            self.alert_manager.fire(
                alert_type="Ransomware Extension Detected",
                severity="Critical",
                detail=(
                    f"File created with ransomware extension '{ext}': {path} "
                    f"({count} similar in window)"
                ),
                extra={"file": path, "extension": ext, "count_in_window": count},
            )

        if is_ransom_note(path):
            p = PureWindowsPath(path)
            self.alert_manager.fire(
                alert_type="Ransom Note Created",
                severity="Critical",
                detail=f"Ransom note pattern detected in filename: {p.name} at {p.parent}",
                extra={"file": path},
            )

    def on_modified(self, event):
        if event.is_directory:
            return
        self._check_file_rate(event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        # Rename to ransomware extension (e.g. document.docx -> document.docx.locked)
        dest = event.dest_path
        if is_ransomware_extension(dest):
            ext = PureWindowsPath(dest).suffix
            self.alert_manager.fire(
                alert_type="File Renamed to Ransomware Extension",
                severity="Critical",
                detail=f"File renamed to ransomware extension '{ext}': {event.src_path} -> {dest}",
                extra={"src": event.src_path, "dest": dest, "extension": ext},
            )

        parent = PureWindowsPath(dest).parent
        key = parent.as_posix()
        now = self._clock()
        with self._lock:
            self._rename_tracker[key].append(now)
            recent = [t for t in self._rename_tracker[key] if now - t < MASS_RENAME_WINDOW_SECONDS]
            self._rename_tracker[key] = recent
            if len(recent) > MASS_RENAME_THRESHOLD:
                self.alert_manager.fire(
                    alert_type="Mass File Renaming",
                    severity="High",
                    detail=(
                        f"{len(recent)} files renamed in 60s in {parent} "
                        "— possible encryption sweep"
                    ),
                    extra={"directory": str(parent), "rename_count": len(recent)},
                )

    def on_deleted(self, event):
        if event.is_directory:
            return
        # Check for original files being deleted en masse (ransom post-encryption cleanup)
        self._check_file_rate(event.src_path)


# ─── SHADOW COPY MONITOR ──────────────────────────────────────────────────────

# Get-Process exposes CommandLine only on PowerShell 7+; Win32_Process works on 5.1.
PROCESS_LIST_PS = (
    "Get-CimInstance Win32_Process "
    "| Select-Object Name,@{N='Id';E={$_.ProcessId}},CommandLine "
    "| ConvertTo-Json -Depth 2"
)

VSS_EVENTS_PS = (
    "Get-WinEvent -FilterHashtable @{LogName='Application';Id=@(8193,8194,513)} "
    "-MaxEvents 5 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Message "
    "| ConvertTo-Json -Depth 2"
)


def run_powershell(command: str, timeout: int = 15) -> str:
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return result.stdout.strip()


class ShadowCopyMonitor(threading.Thread):
    """Poll for shadow copy deletion commands via process monitoring."""

    def __init__(self, alert_manager: AlertManager, interval: int = 10):
        super().__init__(daemon=True, name="ShadowCopyMonitor")
        self.alert_manager = alert_manager
        self.interval = interval
        self._stop_event = threading.Event()

    def analyze_processes(self, procs: list[dict]) -> None:
        for proc in procs:
            cmdline = str(proc.get("CommandLine") or "").lower()
            if match_shadow_copy_command(cmdline):
                self.alert_manager.fire(
                    alert_type="Shadow Copy Deletion Attempt",
                    severity="Critical",
                    detail=(
                        f"Shadow copy deletion detected! Process '{proc.get('Name')}' "
                        f"(PID {proc.get('Id')}): {cmdline[:120]}"
                    ),
                    extra={
                        "process": proc.get("Name"),
                        "pid": proc.get("Id"),
                        "cmdline": cmdline[:200],
                    },
                )

    def _check_processes(self) -> None:
        try:
            self.analyze_processes(parse_json_list(run_powershell(PROCESS_LIST_PS)))
        except (subprocess.TimeoutExpired, PermissionError, FileNotFoundError):
            pass

    def _check_vssadmin_events(self) -> None:
        """Check recent Windows Event Log for VSS errors (Event ID 8193, 8194, 513)."""
        try:
            output = run_powershell(VSS_EVENTS_PS)
            if output and output != "null":
                self.alert_manager.fire(
                    alert_type="VSS Service Error / Manipulation",
                    severity="High",
                    detail=(
                        "VSS-related error events found in Application log "
                        "— possible shadow copy tampering"
                    ),
                    extra={},
                )
        except Exception:
            pass

    def run(self) -> None:
        log.info("[ShadowCopyMonitor] Started")
        while not self._stop_event.is_set():
            self._check_processes()
            self._check_vssadmin_events()
            self._stop_event.wait(self.interval)

    def stop(self) -> None:
        self._stop_event.set()


# ─── REPORT GENERATION ────────────────────────────────────────────────────────


def build_json_report(alerts: list[dict], hostname: str, generated: str) -> dict:
    return {
        "generated": generated,
        "hostname": hostname,
        "total_alerts": len(alerts),
        "alerts": alerts,
    }


def save_json_report(alerts: list[dict], output_dir: str) -> str:
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(output_dir, f"ransomware_alerts_{ts}.json")
    report = build_json_report(alerts, socket.gethostname(), datetime.datetime.now().isoformat())
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    log.info(f"[+] JSON report: {path}")
    return path


REPORT_CSS = """
  * {box-sizing:border-box;margin:0;padding:0}
  body {background:#020c1b;color:#ccd6f6;font-family:'Segoe UI',monospace;padding:30px}
  h1 {color:#00d4ff;font-size:26px;letter-spacing:2px;margin-bottom:4px}
  .sub {color:#8892b0;font-size:13px;margin-bottom:24px}
  .cards {display:flex;gap:20px;flex-wrap:wrap;margin-bottom:28px}
  .card {background:#0a192f;border:1px solid #1e3a5f;border-radius:8px;padding:14px 22px}
  .card .lbl {color:#8892b0;font-size:11px;text-transform:uppercase;letter-spacing:1px}
  .card .val {font-size:22px;font-weight:bold;margin-top:4px}
  table {width:100%;border-collapse:collapse}
  th {background:#0a192f;color:#00d4ff;padding:10px;font-size:11px;text-transform:uppercase;
      letter-spacing:1px;border-bottom:2px solid #1e3a5f;text-align:left}
  td {padding:9px 10px;border-bottom:1px solid #0d2137;vertical-align:top}
  tr:hover td {background:#0d2137}
  .badge {color:#000;padding:2px 8px;border-radius:4px;font-weight:bold;font-size:11px}
  .empty {color:#00ff88;text-align:center;padding:30px}
  footer {margin-top:36px;color:#4a5568;font-size:12px;text-align:center;
          border-top:1px solid #1e3a5f;padding-top:14px}
"""


def render_html_report(alerts: list[dict], hostname: str, ts_display: str) -> str:
    """Render the alert table as a standalone HTML page (all values HTML-escaped)."""
    esc = html.escape
    rows = ""
    for a in alerts:
        sev = a.get("severity", "Info")
        sc = {"Critical": "#ff4444", "High": "#ff8800", "Medium": "#ffdd00"}.get(sev, "#aaa")
        t = a.get("timestamp", "")[:19].replace("T", " ")
        rows += f"""<tr>
          <td style="color:#8892b0;font-size:12px">{esc(t)}</td>
          <td><span class="badge" style="background:{sc}">{esc(sev)}</span></td>
          <td style="color:#00d4ff">{esc(a.get("type", ""))}</td>
          <td style="color:#e0e0e0;font-size:12px">{esc(a.get("detail", ""))}</td>
        </tr>"""
    if not rows:
        rows = '<tr><td colspan="4" class="empty">No ransomware activity detected.</td></tr>'

    critical = sum(1 for a in alerts if a.get("severity") == "Critical")
    high = sum(1 for a in alerts if a.get("severity") == "High")
    host = esc(hostname)
    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="UTF-8"><title>Ransomware Detection Report</title>
<style>{REPORT_CSS}</style></head>
<body>
<h1>RANSOMWARE DETECTOR</h1>
<div class="sub">Behavioral Detection Report — {host} — {ts_display}</div>
<div class="cards">
  <div class="card"><div class="lbl">Total Alerts</div>
    <div class="val" style="color:#ff4444">{len(alerts)}</div></div>
  <div class="card"><div class="lbl">Critical</div>
    <div class="val" style="color:#ff4444">{critical}</div></div>
  <div class="card"><div class="lbl">High</div>
    <div class="val" style="color:#ff8800">{high}</div></div>
</div>
<table><thead><tr><th>Timestamp</th><th>Severity</th><th>Alert Type</th><th>Detail</th></tr></thead>
<tbody>{rows}</tbody>
</table>
<footer>TrustIT — Ransomware Detector v1.0 | {ts_display}</footer>
</body></html>"""


def save_html_report(alerts: list[dict], output_dir: str) -> str:
    now = datetime.datetime.now()
    path = os.path.join(output_dir, f"ransomware_alerts_{now.strftime('%Y%m%d_%H%M%S')}.html")
    content = render_html_report(alerts, socket.gethostname(), now.strftime("%Y-%m-%d %H:%M:%S"))
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    log.info(f"[+] HTML report: {path}")
    return path


# ─── MAIN ─────────────────────────────────────────────────────────────────────


def main() -> int:
    if Observer is None:
        print("[ERROR] watchdog not installed. Run: pip install watchdog")
        return 1

    configure_logging()

    print("=" * 60)
    print("  RANSOMWARE BEHAVIORAL DETECTOR v1.0 — TrustIT")
    print(f"  Host: {socket.gethostname()}")
    print(f"  Monitoring {len(MONITOR_PATHS)} path(s)")
    print("  Press Ctrl+C to stop and generate report")
    print("=" * 60)

    alert_manager = AlertManager()
    output_dir = str(Path(__file__).parent)

    # Start shadow copy monitor
    shadow_monitor = ShadowCopyMonitor(alert_manager, interval=15)
    shadow_monitor.start()

    # Set up watchdog observers for each path
    observers = []
    handler = RansomwareEventHandler(alert_manager)

    for watch_path in MONITOR_PATHS:
        if not os.path.isdir(watch_path):
            log.warning(f"[!] Path not found, skipping: {watch_path}")
            continue
        observer = Observer()
        observer.schedule(handler, watch_path, recursive=True)
        observer.start()
        observers.append(observer)
        log.info(f"[*] Monitoring: {watch_path}")

    if not observers:
        log.error("[!] No valid paths to monitor. Exiting.")
        return 1

    log.info(
        f"[+] Monitoring active. Thresholds: {FILE_MOD_RATE_THRESHOLD} files/min | "
        f"Extensions: {len(RANSOMWARE_EXTENSIONS)} tracked"
    )

    try:
        while True:
            time.sleep(5)
            rate = handler.rate_tracker.get_rate()
            alerts_count = len(alert_manager.get_alerts())
            if rate > 0 or alerts_count > 0:
                log.info(f"[STATUS] Rate: {rate}/min | Alerts: {alerts_count}")
    except KeyboardInterrupt:
        log.info("\n[!] Stopping monitors...")

    # Stop all observers
    for obs in observers:
        obs.stop()
        obs.join(timeout=5)
    shadow_monitor.stop()

    # Save reports
    all_alerts = alert_manager.get_alerts()
    log.info(f"\n[SUMMARY] {len(all_alerts)} total alerts generated")
    save_json_report(all_alerts, output_dir)
    save_html_report(all_alerts, output_dir)

    return 0 if not all_alerts else 1


if __name__ == "__main__":
    sys.exit(main())
