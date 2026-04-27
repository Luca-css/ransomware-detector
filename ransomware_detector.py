"""
ransomware_detector.py
Ransomware Behavioral Monitor — Real-Time Detection for Windows
Author: Lucas Santos | TrustIT
Version: 1.0.0

Requires: pip install watchdog
"""

import os
import sys
import time
import json
import datetime
import threading
import subprocess
import logging
import socket
from pathlib import Path
from collections import deque, defaultdict
from typing import Callable

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler, FileCreatedEvent, FileModifiedEvent, FileDeletedEvent, FileMovedEvent
except ImportError:
    print("[ERROR] watchdog not installed. Run: pip install watchdog")
    sys.exit(1)


# ─── CONFIGURATION ────────────────────────────────────────────────────────────

MONITOR_PATHS = [
    os.path.expanduser("~\\Documents"),
    os.path.expanduser("~\\Desktop"),
    os.path.expanduser("~\\Downloads"),
    r"C:\Users\Public\Documents",
]

RANSOMWARE_EXTENSIONS = {
    ".locked", ".encrypted", ".crypt", ".crypz", ".enc", ".encrypt",
    ".vault", ".0x0", ".bleep", ".1999", ".cryptolocker", ".cryptowall",
    ".locky", ".cerber", ".zepto", ".osiris", ".thor", ".aesir",
    ".zzz", ".xyz", ".abc", ".pky", ".ecc", ".ezz", ".exx",
    ".WNCRY", ".wncryt", ".wcry", ".wncrypt", ".petya", ".ryuk",
    ".conti", ".hive", ".lockbit", ".sodinokibi", ".revil", ".maze",
    ".netwalker", ".babuk", ".blackmatter", ".avaddon", ".darkside",
}

RANSOM_NOTE_PATTERNS = [
    "!readme!", "readme!", "how_to_decrypt", "how_to_recover", "recover_files",
    "your_files", "decrypt_instruction", "ransom", "bitcoin", "payment",
    "restore_files", "files_encrypted", "help_restore", "!decrypt",
    "recovery_key", "decrypt_my_files", "attention!!!", "all_files_encrypted",
]

FILE_MOD_RATE_THRESHOLD = 50    # files/minute to trigger alert
FILE_MOD_WINDOW_SECONDS = 60    # sliding window in seconds
PROCESS_CREATE_THRESHOLD = 20   # files created by single process in window
ALERT_COOLDOWN_SECONDS = 30     # seconds between repeated alerts of same type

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

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
    ]
)
log = logging.getLogger("RansomwareDetector")


# ─── ALERT MANAGER ────────────────────────────────────────────────────────────

class AlertManager:
    """Thread-safe alert collector with cooldown and logging."""

    def __init__(self, alert_callback: Callable | None = None):
        self._lock = threading.Lock()
        self.alerts: list[dict] = []
        self._last_alert: dict[str, float] = {}
        self.alert_callback = alert_callback

    def fire(self, alert_type: str, severity: str, detail: str, extra: dict | None = None) -> bool:
        """Fire an alert with cooldown check."""
        now = time.time()
        cooldown_key = f"{alert_type}:{detail[:40]}"

        with self._lock:
            last = self._last_alert.get(cooldown_key, 0)
            if now - last < ALERT_COOLDOWN_SECONDS:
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

        color = {"Critical": "\033[91m", "High": "\033[93m", "Medium": "\033[33m"}.get(severity, "\033[0m")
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

    def __init__(self, window_seconds: int = FILE_MOD_WINDOW_SECONDS):
        self._lock = threading.Lock()
        self.window = window_seconds
        self._events: deque = deque()
        self._by_extension: dict[str, deque] = defaultdict(deque)
        self._by_path: dict[str, deque] = defaultdict(deque)

    def record(self, path: str) -> int:
        """Record a file event and return current rate (events/min)."""
        now = time.time()
        ext = Path(path).suffix.lower()
        cutoff = now - self.window

        with self._lock:
            self._events.append(now)
            self._by_extension[ext].append(now)
            self._by_path[path].append(now)

            # Prune old events
            while self._events and self._events[0] < cutoff:
                self._events.popleft()
            while self._by_extension[ext] and self._by_extension[ext][0] < cutoff:
                self._by_extension[ext].popleft()

            rate_per_min = len(self._events) * (60 / self.window)
            return int(rate_per_min)

    def get_rate(self) -> int:
        now = time.time()
        cutoff = now - self.window
        with self._lock:
            while self._events and self._events[0] < cutoff:
                self._events.popleft()
            return int(len(self._events) * (60 / self.window))

    def get_extension_count(self, ext: str) -> int:
        now = time.time()
        cutoff = now - self.window
        with self._lock:
            q = self._by_extension.get(ext, deque())
            while q and q[0] < cutoff:
                q.popleft()
            return len(q)


# ─── FILESYSTEM EVENT HANDLER ─────────────────────────────────────────────────

class RansomwareEventHandler(FileSystemEventHandler):
    """Watchdog handler that monitors file events for ransomware behavior."""

    def __init__(self, alert_manager: AlertManager):
        super().__init__()
        self.alert_manager = alert_manager
        self.rate_tracker = FileRateTracker()
        self._rename_tracker: dict[str, list] = defaultdict(list)
        self._lock = threading.Lock()

    def _check_ransomware_extension(self, path: str) -> bool:
        ext = Path(path).suffix.lower()
        return ext in RANSOMWARE_EXTENSIONS

    def _check_ransom_note(self, path: str) -> bool:
        fname = Path(path).stem.lower()
        return any(pattern in fname for pattern in RANSOM_NOTE_PATTERNS)

    def _check_file_rate(self, path: str) -> None:
        rate = self.rate_tracker.record(path)
        if rate >= FILE_MOD_RATE_THRESHOLD:
            self.alert_manager.fire(
                alert_type="High File Modification Rate",
                severity="Critical",
                detail=f"File modification rate {rate}/min exceeds threshold ({FILE_MOD_RATE_THRESHOLD}/min). Possible mass encryption.",
                extra={"rate_per_min": rate, "path": path},
            )

    def on_created(self, event):
        if event.is_directory:
            return
        path = event.src_path
        self._check_file_rate(path)

        if self._check_ransomware_extension(path):
            ext = Path(path).suffix
            count = self.rate_tracker.get_extension_count(ext)
            self.alert_manager.fire(
                alert_type="Ransomware Extension Detected",
                severity="Critical",
                detail=f"File created with ransomware extension '{ext}': {path} ({count} similar in window)",
                extra={"file": path, "extension": ext, "count_in_window": count},
            )

        if self._check_ransom_note(path):
            self.alert_manager.fire(
                alert_type="Ransom Note Created",
                severity="Critical",
                detail=f"Ransom note pattern detected in filename: {Path(path).name} at {Path(path).parent}",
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
        if self._check_ransomware_extension(dest):
            ext = Path(dest).suffix
            self.alert_manager.fire(
                alert_type="File Renamed to Ransomware Extension",
                severity="Critical",
                detail=f"File renamed to ransomware extension '{ext}': {event.src_path} -> {dest}",
                extra={"src": event.src_path, "dest": dest, "extension": ext},
            )

        with self._lock:
            self._rename_tracker[Path(dest).parent.as_posix()].append(time.time())
            recent = [t for t in self._rename_tracker[Path(dest).parent.as_posix()] if time.time() - t < 60]
            self._rename_tracker[Path(dest).parent.as_posix()] = recent
            if len(recent) > 30:
                self.alert_manager.fire(
                    alert_type="Mass File Renaming",
                    severity="High",
                    detail=f"{len(recent)} files renamed in 60s in {Path(dest).parent} — possible encryption sweep",
                    extra={"directory": str(Path(dest).parent), "rename_count": len(recent)},
                )

    def on_deleted(self, event):
        if event.is_directory:
            return
        # Check for original files being deleted en masse (ransom post-encryption cleanup)
        self._check_file_rate(event.src_path)


# ─── SHADOW COPY MONITOR ──────────────────────────────────────────────────────

class ShadowCopyMonitor(threading.Thread):
    """Poll for shadow copy deletion commands via process monitoring."""

    def __init__(self, alert_manager: AlertManager, interval: int = 10):
        super().__init__(daemon=True, name="ShadowCopyMonitor")
        self.alert_manager = alert_manager
        self.interval = interval
        self._stop_event = threading.Event()

    def _check_processes(self) -> None:
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                 "Get-Process | Select-Object Name,Id,CommandLine | ConvertTo-Json -Depth 2"],
                capture_output=True, text=True, timeout=15
            )
            if not result.stdout.strip():
                return
            try:
                procs = json.loads(result.stdout.strip())
                if isinstance(procs, dict):
                    procs = [procs]
            except json.JSONDecodeError:
                return

            for proc in procs:
                cmdline = str(proc.get("CommandLine") or "").lower()
                for pattern in SHADOW_COPY_COMMANDS:
                    if pattern.lower() in cmdline:
                        self.alert_manager.fire(
                            alert_type="Shadow Copy Deletion Attempt",
                            severity="Critical",
                            detail=f"Shadow copy deletion detected! Process '{proc.get('Name')}' (PID {proc.get('Id')}): {cmdline[:120]}",
                            extra={"process": proc.get("Name"), "pid": proc.get("Id"), "cmdline": cmdline[:200]},
                        )
        except (subprocess.TimeoutExpired, PermissionError):
            pass

    def _check_vssadmin_events(self) -> None:
        """Check recent Windows Event Log for VSS deletion (Event ID 8193, 8194)."""
        try:
            ps_cmd = (
                "Get-WinEvent -FilterHashtable @{LogName='Application';Id=@(8193,8194,513)} "
                "-MaxEvents 5 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Message "
                "| ConvertTo-Json -Depth 2"
            )
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True, text=True, timeout=15
            )
            if result.stdout.strip() and result.stdout.strip() != "null":
                self.alert_manager.fire(
                    alert_type="VSS Service Error / Manipulation",
                    severity="High",
                    detail="VSS-related error events found in Application log — possible shadow copy tampering",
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

def save_json_report(alerts: list[dict], output_dir: str) -> str:
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(output_dir, f"ransomware_alerts_{ts}.json")
    report = {
        "generated": datetime.datetime.now().isoformat(),
        "hostname": socket.gethostname(),
        "total_alerts": len(alerts),
        "alerts": alerts,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    log.info(f"[+] JSON report: {path}")
    return path


def save_html_report(alerts: list[dict], output_dir: str) -> str:
    ts_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(output_dir, f"ransomware_alerts_{ts_str}.html")
    ts_display = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hostname = socket.gethostname()

    rows = ""
    for i, a in enumerate(alerts, 1):
        sev = a.get("severity", "Info")
        sc = {"Critical": "#ff4444", "High": "#ff8800", "Medium": "#ffdd00"}.get(sev, "#aaa")
        t = a.get("timestamp", "")[:19].replace("T", " ")
        rows += f"""<tr>
          <td style="color:#8892b0;font-size:12px">{t}</td>
          <td><span style="background:{sc};color:#000;padding:2px 8px;border-radius:4px;font-weight:bold;font-size:11px">{sev}</span></td>
          <td style="color:#00d4ff">{a.get('type','')}</td>
          <td style="color:#e0e0e0;font-size:12px">{a.get('detail','')}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head><meta charset="UTF-8"><title>Ransomware Detection Report</title>
<style>
  * {{box-sizing:border-box;margin:0;padding:0}}
  body {{background:#020c1b;color:#ccd6f6;font-family:'Segoe UI',monospace;padding:30px}}
  h1 {{color:#00d4ff;font-size:26px;letter-spacing:2px;margin-bottom:4px}}
  .sub {{color:#8892b0;font-size:13px;margin-bottom:24px}}
  .cards {{display:flex;gap:20px;flex-wrap:wrap;margin-bottom:28px}}
  .card {{background:#0a192f;border:1px solid #1e3a5f;border-radius:8px;padding:14px 22px}}
  .card .lbl {{color:#8892b0;font-size:11px;text-transform:uppercase;letter-spacing:1px}}
  .card .val {{font-size:22px;font-weight:bold;margin-top:4px}}
  table {{width:100%;border-collapse:collapse}}
  th {{background:#0a192f;color:#00d4ff;padding:10px;font-size:11px;text-transform:uppercase;letter-spacing:1px;border-bottom:2px solid #1e3a5f;text-align:left}}
  td {{padding:9px 10px;border-bottom:1px solid #0d2137;vertical-align:top}}
  tr:hover td {{background:#0d2137}}
  footer {{margin-top:36px;color:#4a5568;font-size:12px;text-align:center;border-top:1px solid #1e3a5f;padding-top:14px}}
</style></head>
<body>
<h1>RANSOMWARE DETECTOR</h1>
<div class="sub">Behavioral Detection Report — {hostname} — {ts_display}</div>
<div class="cards">
  <div class="card"><div class="lbl">Total Alerts</div><div class="val" style="color:#ff4444">{len(alerts)}</div></div>
  <div class="card"><div class="lbl">Critical</div><div class="val" style="color:#ff4444">{sum(1 for a in alerts if a.get('severity')=='Critical')}</div></div>
  <div class="card"><div class="lbl">High</div><div class="val" style="color:#ff8800">{sum(1 for a in alerts if a.get('severity')=='High')}</div></div>
</div>
<table><thead><tr><th>Timestamp</th><th>Severity</th><th>Alert Type</th><th>Detail</th></tr></thead>
<tbody>{rows if rows else '<tr><td colspan="4" style="color:#00ff88;text-align:center;padding:30px">No ransomware activity detected.</td></tr>'}</tbody>
</table>
<footer>TrustIT — Ransomware Detector v1.0 | {ts_display}</footer>
</body></html>"""

    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    log.info(f"[+] HTML report: {path}")
    return path


# ─── MAIN ─────────────────────────────────────────────────────────────────────

def main():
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

    log.info(f"[+] Monitoring active. Thresholds: {FILE_MOD_RATE_THRESHOLD} files/min | Extensions: {len(RANSOMWARE_EXTENSIONS)} tracked")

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
