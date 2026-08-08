#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CCTV & IP-Camera Security Auditor v2.0
------------------------------------------------------------------
A local-network CCTV / IP-Camera diagnostic and security-auditing
dashboard, built with PyQt5.

Developed by: Jawad Abbasi

SCOPE / INTENT
------------------------------------------------------------------
This tool is intended for use ONLY on networks and devices you own
or are explicitly authorized to test. It provides:

  1. Network Discovery   - multithreaded subnet/port scanner +
                            passive ONVIF WS-Discovery (multicast
                            probe/response, no aggressive scanning)
  2. RTSP / ONVIF Audit  - checks common RTSP stream paths for
                            availability, a protocol-level plaintext
                            vs. TLS(RTSPS) check, and a live preview
                            of verified streams
  3. Auth Tester         - a MANUAL, single-credential-at-a-time
                            login check (HTTP Basic / RTSP DESCRIBE),
                            plus a read-only reference table of
                            commonly-known default manufacturer
                            credentials for the auditor to consult
                            and load into the form with one click
  4. Incident Response   - SOC-style defensive isolation: generates
     (SOC Mode)            host-firewall rules (iptables / ufw /
                            Windows netsh) to block a suspicious IP,
                            with an optional local-execute action and
                            a one-click revert. Does NOT perform
                            ARP-spoofing-based isolation (see note
                            in that tab - ARP poisoning is an attack
                            technique, not a defensive one).
  5. Settings             - port range, concurrency, timeouts, matrix
                            background toggle
  6. Export               - JSON / PDF diagnostic reports

DESIGN NOTE ON AUTHENTICATION TESTING: This tool deliberately does
NOT include an automated credential dictionary/brute-force engine.
Automated mass credential testing against login endpoints is a
brute-force attack technique regardless of intent framing, so
authentication checks here are manual and one-at-a-time, producing
an auditable record of exactly what was tested, when, and by whom.

DESIGN NOTE ON "PASSIVE" RTSP INSPECTION: Rather than capturing raw
network packets (which would indiscriminately intercept traffic from
any device on the LAN, not just the camera being audited), the
encryption check here is a protocol-level probe: it attempts a
plain RTSP connection and a TLS/RTSPS handshake against the target
and reports what it observes. This achieves the diagnostic goal
("is this stream encrypted?") without building general packet-
sniffing capability.

DESIGN NOTE ON "ISOLATION": Host isolation is implemented via
standard local firewall rule generation (iptables/ufw/netsh) that
you review and optionally apply on the machine running this tool.
ARP-cache-poisoning-based host isolation was intentionally left out
because it is mechanically identical to an ARP-spoofing attack
(the same technique used for man-in-the-middle interception) -
recommend router/managed-switch port isolation for true network-
level isolation of another host.

Author: Jawad Abbasi
------------------------------------------------------------------
"""

import sys
import os
import json
import socket
import ssl
import struct
import ipaddress
import threading
import time
import uuid
import re
import random
import string
import platform
import subprocess
import math
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from PyQt5.QtCore import (
    Qt, QThread, pyqtSignal, QTimer, QSize, QObject, QRectF, QPointF
)
from PyQt5.QtGui import (
    QColor, QFont, QIcon, QImage, QPixmap, QPalette, QTextCursor,
    QPainter, QBrush, QPolygonF
)
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QTabWidget, QVBoxLayout,
    QHBoxLayout, QGridLayout, QLabel, QPushButton, QLineEdit,
    QTableWidget, QTableWidgetItem, QHeaderView, QTextEdit,
    QSpinBox, QComboBox, QGroupBox, QProgressBar, QFileDialog,
    QMessageBox, QSplitter, QFrame, QCheckBox, QAbstractItemView,
    QStatusBar, QSizePolicy, QToolButton, QPlainTextEdit, QSlider
)

# Optional dependencies - guarded so the app degrades gracefully
try:
    import cv2
    CV2_AVAILABLE = True
except ImportError:
    CV2_AVAILABLE = False

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.platypus import (
        SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    )
    from reportlab.lib.styles import getSampleStyleSheet
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


APP_TITLE = "CCTV & IP-Camera Security Auditor v2.0"
APP_CREDIT = "Developed by: Jawad Abbasi"
APP_FOOTER = f"Authorized Educational & Audit Tool  |  {APP_CREDIT}"

# --- Logo integration hook -------------------------------------------------
# Drop a logo file next to this script and point LOGO_PATH at it (PNG/SVG
# recommended, ~32-40px tall). If the file isn't found, the header falls
# back to a text badge so the app still runs with no missing-asset errors.
LOGO_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")

DEFAULT_PORTS = [80, 554, 8000, 8080, 8899]

COMMON_RTSP_PATHS = [
    "/",
    "/stream1",
    "/live/ch0",
    "/live/ch00_0",
    "/cam/realmonitor?channel=1&subtype=0",
    "/h264/ch1/main/av_stream",
    "/videoMain",
    "/media/video1",
    "/onvif1",
    "/11",
]

# Reference-only list of publicly documented common default credentials.
# Displayed for manual auditor use - NOT used automatically by this app.
KNOWN_DEFAULT_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "12345"),
    ("admin", "123456"),
    ("admin", ""),
    ("root", "pass"),
    ("root", "root"),
    ("admin", "password"),
    ("user", "user"),
    ("admin", "888888"),
    ("admin", "9999"),
]

ONVIF_MULTICAST_ADDR = "239.255.255.250"
ONVIF_MULTICAST_PORT = 3702

RTSPS_PORT = 322  # conventional RTSP-over-TLS port


# ====================================================================
#  DARK / CYBERPUNK THEME STYLESHEET
# ====================================================================
DARK_QSS = """
QWidget {
    background-color: rgba(13, 17, 23, 235);
    color: #c9d1d9;
    font-family: 'Segoe UI', 'Cantarell', sans-serif;
    font-size: 10.5pt;
}
QMainWindow {
    background-color: #0a0e14;
}
QTabWidget::pane {
    border: 1px solid #21262d;
    background-color: rgba(13, 17, 23, 210);
    top: -1px;
}
QTabBar::tab {
    background-color: #161b22;
    color: #8b949e;
    padding: 10px 22px;
    border: 1px solid #21262d;
    border-bottom: none;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    margin-right: 3px;
    font-weight: 600;
}
QTabBar::tab:selected {
    background-color: rgba(13, 17, 23, 235);
    color: #39d353;
    border-bottom: 2px solid #39d353;
}
QTabBar::tab:hover {
    color: #58a6ff;
}
QGroupBox {
    border: 1px solid #21262d;
    border-radius: 8px;
    margin-top: 14px;
    padding-top: 12px;
    font-weight: 600;
    color: #58a6ff;
    background-color: rgba(13, 17, 23, 225);
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 6px;
}
QPushButton {
    background-color: #21262d;
    color: #c9d1d9;
    border: 1px solid #30363d;
    border-radius: 7px;
    padding: 7px 16px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #30363d;
    border: 1px solid #58a6ff;
    color: #58a6ff;
}
QPushButton:pressed {
    background-color: #161b22;
}
QPushButton:disabled {
    color: #484f58;
    border: 1px solid #21262d;
}
QPushButton#primary {
    background-color: #238636;
    border: 1px solid #2ea043;
    color: #ffffff;
}
QPushButton#primary:hover {
    background-color: #2ea043;
}
QPushButton#danger {
    background-color: #6e1f24;
    border: 1px solid #da3633;
    color: #ffffff;
}
QPushButton#danger:hover {
    background-color: #da3633;
}
QPushButton#warnBtn {
    background-color: #7d4e00;
    border: 1px solid #d29922;
    color: #ffffff;
}
QPushButton#warnBtn:hover {
    background-color: #9e6300;
}
QLineEdit, QSpinBox, QComboBox, QPlainTextEdit {
    background-color: rgba(22, 27, 34, 235);
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 6px;
    color: #c9d1d9;
}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus {
    border: 1px solid #58a6ff;
}
QTableWidget {
    background-color: rgba(13, 17, 23, 235);
    alternate-background-color: rgba(17, 22, 28, 235);
    gridline-color: #21262d;
    border: 1px solid #21262d;
    border-radius: 6px;
    selection-background-color: #1f6feb;
    selection-color: #ffffff;
}
QHeaderView::section {
    background-color: #161b22;
    color: #58a6ff;
    padding: 6px;
    border: 1px solid #21262d;
    font-weight: 600;
}
QTextEdit, QPlainTextEdit {
    background-color: #010409;
    color: #39d353;
    border: 1px solid #21262d;
    border-radius: 4px;
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 9.5pt;
}
QProgressBar {
    background-color: #161b22;
    border: 1px solid #30363d;
    border-radius: 4px;
    text-align: center;
    color: #c9d1d9;
}
QProgressBar::chunk {
    background-color: #39d353;
    border-radius: 3px;
}
QStatusBar {
    background-color: #161b22;
    color: #8b949e;
    border-top: 1px solid #21262d;
}
QLabel#footer {
    color: #484f58;
    font-size: 8.5pt;
    padding: 4px;
    background-color: transparent;
}
QLabel#headerTitle {
    color: #39d353;
    font-size: 16pt;
    font-weight: 800;
    background-color: transparent;
}
QLabel#headerSubtitle {
    color: #8b949e;
    font-size: 9pt;
    background-color: transparent;
}
QCheckBox {
    spacing: 8px;
    background-color: transparent;
}
QScrollBar:vertical {
    background: #0d1117;
    width: 10px;
}
QScrollBar::handle:vertical {
    background: #30363d;
    border-radius: 5px;
}
"""


# ====================================================================
#  LOGGER  (thread-safe UI logging via Qt signals)
# ====================================================================
class Logger(QObject):
    message = pyqtSignal(str, str)  # text, level

    def log(self, text, level="INFO"):
        self.message.emit(text, level)


LOGGER = Logger()


class StatusBus(QObject):
    """Broadcasts high-level activity state changes (e.g. 'SCANNING',
    'READY') and live throughput samples (events/sec) so the header
    status pill and the real-time graph can react no matter which tab
    triggered the activity."""
    state_changed = pyqtSignal(str, str)   # label, color hex
    throughput_sample = pyqtSignal(float)  # events-per-second sample


STATUS_BUS = StatusBus()


# ====================================================================
#  MATRIX RAIN BACKGROUND WIDGET
# ====================================================================
class MatrixRainWidget(QWidget):
    """Lightweight animated 'digital rain' background painted behind
    all dashboard content. Child widgets (tables, group boxes, etc.)
    have their own opaque backgrounds via QSS, so the rain is visible
    in the margins/gaps between panels rather than fighting with
    readability of the actual data - keeping the UI both cyberpunk
    and legible."""

    CHARSET = (
        "01" + string.ascii_uppercase +
        "ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉ" +
        "$#%&@*+-/<>[]{}"
    )

    def __init__(self, parent=None):
        super().__init__(parent)
        self.font_size = 15
        self.col_width = self.font_size
        self.columns = []          # y-position (in rows) of the head of each stream
        self.speeds = []           # rows-per-tick for each column
        self.trails = []           # per-column trail length
        self._enabled = True
        # Subtlety factor in [0.0-1.0]: scales down every alpha value so the
        # animation reads as a faint background texture, never competing
        # with foreground text/widgets. 0.35 is a deliberately low default.
        self._subtlety = 0.35
        self._font = QFont("Consolas", self.font_size)
        self._font.setBold(False)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(80)  # ~12.5 fps - deliberately modest for low CPU use

    def set_enabled(self, enabled: bool):
        self._enabled = enabled
        if enabled:
            self.timer.start(80)
        else:
            self.timer.stop()
        self.update()

    def set_subtlety(self, value: float):
        """0.0 = invisible, 1.0 = full-strength rain. Default keeps it faint."""
        self._subtlety = max(0.0, min(1.0, value))
        self.update()

    def resizeEvent(self, event):
        n_cols = max(1, self.width() // self.col_width)
        if len(self.columns) != n_cols:
            self.columns = [random.randint(-30, 0) for _ in range(n_cols)]
            self.speeds = [random.randint(1, 2) for _ in range(n_cols)]
            self.trails = [random.randint(8, 22) for _ in range(n_cols)]
        super().resizeEvent(event)

    def _tick(self):
        if not self._enabled or not self.isVisible():
            return
        for i in range(len(self.columns)):
            self.columns[i] += self.speeds[i]
            max_rows = (self.height() // self.font_size) + self.trails[i] + 5
            if self.columns[i] - self.trails[i] > max_rows:
                self.columns[i] = random.randint(-30, 0)
                self.speeds[i] = random.randint(1, 2)
                self.trails[i] = random.randint(8, 22)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.TextAntialiasing, False)
        # Base background
        painter.fillRect(self.rect(), QColor("#0a0e14"))

        if not self._enabled:
            painter.end()
            return

        painter.setFont(self._font)
        rows_visible = (self.height() // self.font_size) + 2

        s = self._subtlety
        for col_idx, head_row in enumerate(self.columns):
            trail = self.trails[col_idx]
            x = col_idx * self.col_width
            for t in range(trail):
                row = head_row - t
                if row < 0 or row > rows_visible:
                    continue
                y = row * self.font_size
                if t == 0:
                    # Leading character stays brightest, but still scaled by
                    # the subtlety factor so it never overpowers foreground UI.
                    color = QColor(160, 255, 170)
                    color.setAlpha(max(15, int(200 * s)))
                else:
                    fade = max(0, 255 - int((t / trail) * 255))
                    color = QColor(0, min(255, 90 + fade // 2), 0)
                    base_alpha = max(10, 200 - int((t / trail) * 190))
                    color.setAlpha(max(6, int(base_alpha * s)))
                painter.setPen(color)
                ch = random.choice(self.CHARSET)
                painter.drawText(x, y + self.font_size, ch)
        painter.end()


# ====================================================================
#  REAL-TIME THROUGHPUT GRAPH
# ====================================================================
class ThroughputGraphWidget(QWidget):
    """Lightweight rolling line-graph showing live scan/check throughput
    (events per second), fed by STATUS_BUS.throughput_sample. Falls back
    to a slow idle heartbeat baseline when nothing is running, so the
    panel never looks broken/empty."""

    MAX_POINTS = 60

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(120)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.values = [0.0] * self.MAX_POINTS
        self.peak = 1.0
        self._idle_phase = 0.0
        self.active = False
        STATUS_BUS.throughput_sample.connect(self.push_sample)
        STATUS_BUS.state_changed.connect(self._on_state_changed)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._idle_tick)
        self.timer.start(400)

    def _on_state_changed(self, label, color):
        self.active = label.upper() not in ("READY", "IDLE")

    def _idle_tick(self):
        if not self.active:
            self._idle_phase += 0.35
            self.push_sample(max(0.0, 0.6 + 0.5 * math.sin(self._idle_phase)))

    def push_sample(self, value):
        value = max(0.0, float(value))
        self.values.append(value)
        self.values = self.values[-self.MAX_POINTS:]
        self.peak = max(1.0, max(self.values) * 1.15)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)
        w, h = self.width(), self.height()
        painter.fillRect(self.rect(), QColor(1, 4, 9, 235))

        # grid lines
        pen_grid = QColor(33, 38, 45)
        painter.setPen(pen_grid)
        for i in range(1, 4):
            y = int(h * i / 4)
            painter.drawLine(0, y, w, y)

        if len(self.values) >= 2:
            step = w / (self.MAX_POINTS - 1)
            points = []
            for i, v in enumerate(self.values):
                x = i * step
                y = h - (v / self.peak) * (h - 12) - 4
                points.append((x, y))

            line_color = QColor("#39d353") if self.active else QColor("#2f6d42")
            painter.setPen(line_color)
            for i in range(len(points) - 1):
                x1, y1 = points[i]
                x2, y2 = points[i + 1]
                painter.drawLine(int(x1), int(y1), int(x2), int(y2))

            fill_color = QColor(line_color)
            fill_color.setAlpha(45)
            painter.setBrush(QBrush(fill_color))
            painter.setPen(Qt.NoPen)
            poly = QPolygonF([QPointF(x, y) for x, y in points])
            poly.append(QPointF(points[-1][0], h))
            poly.append(QPointF(points[0][0], h))
            painter.drawPolygon(poly)

        label = f"{self.values[-1]:.1f} ev/s" if self.active else "idle"
        painter.setPen(QColor("#8b949e"))
        painter.drawText(8, 16, f"THROUGHPUT — {label}")
        painter.end()


# ====================================================================
#  NETWORK HELPERS
# ====================================================================
def get_local_ip():
    """Best-effort discovery of the machine's local IP address."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except Exception:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


def get_default_subnet():
    """Return a /24 ipaddress.IPv4Network guess based on local IP."""
    local_ip = get_local_ip()
    try:
        network = ipaddress.ip_network(local_ip + "/24", strict=False)
        return str(network)
    except Exception:
        return "192.168.1.0/24"


def check_port(ip, port, timeout=0.6):
    """Return True if TCP port is open on ip."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            return result == 0
    except Exception:
        return False


def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "N/A"


def guess_service(port):
    return {
        80: "HTTP",
        8080: "HTTP-Alt",
        8000: "HTTP/RTSP-Alt",
        554: "RTSP",
        8899: "Device-Mgmt",
    }.get(port, "Unknown")


def is_valid_ipv4(ip):
    try:
        ipaddress.IPv4Address(ip)
        return True
    except Exception:
        return False


# ====================================================================
#  WORKER THREADS - DISCOVERY / RTSP / AUTH  (unchanged behavior,
#  ONVIF + encryption-check workers added below)
# ====================================================================
class ScannerWorker(QThread):
    """Multithreaded subnet scanner. Emits results as they are found."""
    host_found = pyqtSignal(dict)
    progress = pyqtSignal(int, int)     # done, total
    finished_scan = pyqtSignal(int)     # total hosts found
    log_signal = pyqtSignal(str, str)

    def __init__(self, subnet_cidr, ports, timeout=0.6, max_threads=100, parent=None):
        super().__init__(parent)
        self.subnet_cidr = subnet_cidr
        self.ports = ports
        self.timeout = timeout
        self.max_threads = max(1, min(max_threads, 500))
        self._stop_flag = threading.Event()
        self._found_count = 0

    def stop(self):
        self._stop_flag.set()

    def _scan_host(self, ip_str):
        if self._stop_flag.is_set():
            return
        open_ports = []
        for port in self.ports:
            if self._stop_flag.is_set():
                return
            if check_port(ip_str, port, self.timeout):
                open_ports.append(port)
        if open_ports:
            hostname = resolve_hostname(ip_str)
            services = ", ".join(f"{p}/{guess_service(p)}" for p in open_ports)
            result = {
                "ip": ip_str,
                "hostname": hostname,
                "ports": open_ports,
                "services": services,
                "timestamp": datetime.now().strftime("%H:%M:%S"),
            }
            self._found_count += 1
            self.host_found.emit(result)

    def run(self):
        try:
            network = ipaddress.ip_network(self.subnet_cidr, strict=False)
        except Exception as e:
            self.log_signal.emit(f"Invalid subnet: {e}", "ERROR")
            self.finished_scan.emit(0)
            return

        hosts = list(network.hosts())
        total = len(hosts)
        self.log_signal.emit(
            f"Starting scan of {self.subnet_cidr} ({total} hosts, "
            f"ports={self.ports}, threads={self.max_threads})", "INFO"
        )
        STATUS_BUS.state_changed.emit("SCANNING", "#d29922")

        done = 0
        window_start = time.time()
        window_done = 0
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            futures = []
            for host in hosts:
                if self._stop_flag.is_set():
                    break
                futures.append(executor.submit(self._scan_host, str(host)))

            for f in futures:
                if self._stop_flag.is_set():
                    break
                try:
                    f.result(timeout=self.timeout + 2)
                except Exception:
                    pass
                done += 1
                window_done += 1
                self.progress.emit(done, total)

                elapsed = time.time() - window_start
                if elapsed >= 0.3:
                    STATUS_BUS.throughput_sample.emit(window_done / elapsed)
                    window_start = time.time()
                    window_done = 0

        if self._stop_flag.is_set():
            self.log_signal.emit("Scan stopped by user.", "WARN")
        else:
            self.log_signal.emit(
                f"Scan complete. {self._found_count} responsive host(s) found.", "SUCCESS"
            )
        STATUS_BUS.state_changed.emit("READY", "#39d353")
        self.finished_scan.emit(self._found_count)


class ONVIFDiscoveryWorker(QThread):
    """Passive ONVIF WS-Discovery: sends a single multicast Probe message
    (per WS-Discovery / ONVIF Core spec) and listens for ProbeMatch
    responses. This is a one-shot broadcast + listen, not a per-host
    scan, so it is inherently lightweight and non-intrusive."""

    device_found = pyqtSignal(dict)
    finished_discovery = pyqtSignal(int)
    log_signal = pyqtSignal(str, str)

    XADDRS_RE = re.compile(r"<[^:>]*:?XAddrs>(.*?)</[^:>]*:?XAddrs>", re.IGNORECASE | re.DOTALL)
    SCOPES_RE = re.compile(r"<[^:>]*:?Scopes[^>]*>(.*?)</[^:>]*:?Scopes>", re.IGNORECASE | re.DOTALL)

    def __init__(self, timeout=4.0, parent=None):
        super().__init__(parent)
        self.timeout = timeout
        self._stop_flag = threading.Event()

    def stop(self):
        self._stop_flag.set()

    def _build_probe(self):
        msg_id = f"uuid:{uuid.uuid4()}"
        return f"""<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
 xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
 <e:Header>
  <w:MessageID>{msg_id}</w:MessageID>
  <w:To e:mustUnderstand="1">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
  <w:Action e:mustUnderstand="1">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
 </e:Header>
 <e:Body>
  <d:Probe>
   <d:Types>dn:NetworkVideoTransmitter</d:Types>
  </d:Probe>
 </e:Body>
</e:Envelope>"""

    def _parse_hint(self, scopes_text):
        """Extract a human-readable manufacturer/model hint from ONVIF
        scope URIs like onvif://www.onvif.org/hardware/IPC-1234 or
        .../name/SomeModel - best-effort only."""
        hints = []
        for token in scopes_text.split():
            if "hardware/" in token:
                hints.append("HW:" + token.split("hardware/")[-1])
            elif "/name/" in token:
                hints.append("Name:" + token.split("/name/")[-1])
            elif "manufacturer" in token.lower():
                hints.append(token.split("/")[-1])
        return ", ".join(hints) if hints else "(no hint in scopes)"

    def run(self):
        STATUS_BUS.state_changed.emit("ONVIF PROBE", "#58a6ff")
        self.log_signal.emit(
            "Sending ONVIF WS-Discovery multicast probe (passive, one-shot)...", "INFO"
        )
        found = 0
        seen_addrs = set()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(0.5)
            ttl = struct.pack('b', 4)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)

            probe = self._build_probe().encode("utf-8")
            sock.sendto(probe, (ONVIF_MULTICAST_ADDR, ONVIF_MULTICAST_PORT))

            start = time.time()
            while time.time() - start < self.timeout and not self._stop_flag.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except Exception:
                    continue

                if addr[0] in seen_addrs:
                    continue

                text = data.decode("utf-8", errors="ignore")
                xaddrs_match = self.XADDRS_RE.search(text)
                scopes_match = self.SCOPES_RE.search(text)
                xaddrs = xaddrs_match.group(1).strip() if xaddrs_match else "(unknown)"
                scopes = scopes_match.group(1).strip() if scopes_match else ""
                hint = self._parse_hint(scopes) if scopes else "(no scopes)"

                seen_addrs.add(addr[0])
                found += 1
                self.device_found.emit({
                    "ip": addr[0],
                    "xaddrs": xaddrs,
                    "hint": hint,
                    "timestamp": datetime.now().strftime("%H:%M:%S"),
                })

        except PermissionError:
            self.log_signal.emit(
                "Multicast socket permission denied by OS/network settings.", "ERROR"
            )
        except Exception as e:
            self.log_signal.emit(f"ONVIF discovery error: {e}", "ERROR")
        finally:
            if sock:
                sock.close()

        if self._stop_flag.is_set():
            self.log_signal.emit("ONVIF discovery stopped by user.", "WARN")
        else:
            self.log_signal.emit(
                f"ONVIF discovery complete. {found} device(s) responded.", "SUCCESS"
            )
        STATUS_BUS.state_changed.emit("READY", "#39d353")
        self.finished_discovery.emit(found)


class RTSPCheckWorker(QThread):
    """Checks a set of common RTSP paths against a target IP, and
    optionally performs a protocol-level plaintext-vs-TLS check."""
    path_result = pyqtSignal(dict)
    encryption_result = pyqtSignal(dict)
    finished_check = pyqtSignal()
    log_signal = pyqtSignal(str, str)

    def __init__(self, ip, port, paths, timeout=2.0, check_encryption=False, parent=None):
        super().__init__(parent)
        self.ip = ip
        self.port = port
        self.paths = paths
        self.timeout = timeout
        self.check_encryption = check_encryption
        self._stop_flag = threading.Event()

    def stop(self):
        self._stop_flag.set()

    def _rtsp_describe(self, path):
        """Send a raw RTSP DESCRIBE request and inspect the response code.
        This only checks reachability/response of the path - no auth used."""
        url = f"rtsp://{self.ip}:{self.port}{path}"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect((self.ip, self.port))
                request = (
                    f"DESCRIBE {url} RTSP/1.0\r\n"
                    f"CSeq: 1\r\n"
                    f"Accept: application/sdp\r\n"
                    f"User-Agent: JawadAbbasiSecurityAuditor/2.0\r\n"
                    f"\r\n"
                )
                sock.sendall(request.encode("utf-8"))
                response = sock.recv(2048).decode("utf-8", errors="ignore")
                first_line = response.split("\r\n", 1)[0] if response else ""
                return url, first_line, response
        except Exception as e:
            return url, f"ERROR: {e}", ""

    def _check_plaintext_rtsp(self):
        """Protocol-level check: does the standard RTSP port respond to
        plain (unencrypted) TCP requests?"""
        return check_port(self.ip, self.port, self.timeout)

    def _check_rtsps_tls(self):
        """Protocol-level check: does a TLS handshake succeed on the
        conventional RTSPS port (322)? A successful handshake indicates
        an encrypted transport option is offered by the device."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw_sock:
                raw_sock.settimeout(self.timeout)
                raw_sock.connect((self.ip, RTSPS_PORT))
                with ctx.wrap_socket(raw_sock, server_hostname=self.ip) as tls_sock:
                    cipher = tls_sock.cipher()
                    return True, (cipher[0] if cipher else "TLS handshake succeeded")
        except Exception as e:
            return False, str(e)

    def _run_encryption_check(self):
        plaintext_open = self._check_plaintext_rtsp()
        tls_ok, tls_detail = self._check_rtsps_tls()

        if tls_ok and not plaintext_open:
            verdict = "ENCRYPTED ONLY (RTSPS)"
        elif tls_ok and plaintext_open:
            verdict = "BOTH AVAILABLE (plaintext + TLS)"
        elif plaintext_open and not tls_ok:
            verdict = "PLAINTEXT ONLY (no TLS offered)"
        else:
            verdict = "NO RTSP/RTSPS SERVICE DETECTED"

        self.encryption_result.emit({
            "ip": self.ip,
            "plaintext_port": self.port,
            "plaintext_open": plaintext_open,
            "rtsps_port": RTSPS_PORT,
            "tls_available": tls_ok,
            "tls_detail": tls_detail,
            "verdict": verdict,
        })

    def run(self):
        STATUS_BUS.state_changed.emit("RTSP AUDIT", "#58a6ff")
        if self.check_encryption:
            self.log_signal.emit(
                f"Running protocol-level encryption check on {self.ip} "
                f"(RTSP:{self.port} / RTSPS:{RTSPS_PORT})...", "INFO"
            )
            self._run_encryption_check()

        if not check_port(self.ip, self.port, self.timeout):
            self.log_signal.emit(
                f"RTSP port {self.port} closed/unreachable on {self.ip}", "WARN"
            )
            STATUS_BUS.state_changed.emit("READY", "#39d353")
            self.finished_check.emit()
            return

        for path in self.paths:
            if self._stop_flag.is_set():
                break
            url, status_line, raw = self._rtsp_describe(path)
            status = "UNKNOWN"
            if "200" in status_line:
                status = "AVAILABLE"
            elif "401" in status_line:
                status = "AUTH REQUIRED"
            elif "404" in status_line:
                status = "NOT FOUND"
            elif "ERROR" in status_line:
                status = "UNREACHABLE"

            result = {
                "url": url,
                "path": path,
                "status": status,
                "detail": status_line.strip() or "No response",
            }
            self.path_result.emit(result)

        STATUS_BUS.state_changed.emit("READY", "#39d353")
        self.finished_check.emit()


class StreamPreviewWorker(QThread):
    """Grabs frames from an RTSP/HTTP stream using OpenCV for live preview."""
    frame_ready = pyqtSignal(QImage)
    error = pyqtSignal(str)
    stopped = pyqtSignal()

    def __init__(self, stream_url, parent=None):
        super().__init__(parent)
        self.stream_url = stream_url
        self._stop_flag = threading.Event()

    def stop(self):
        self._stop_flag.set()

    def run(self):
        if not CV2_AVAILABLE:
            self.error.emit("OpenCV (cv2) is not installed - preview unavailable.")
            self.stopped.emit()
            return

        cap = cv2.VideoCapture(self.stream_url)
        if not cap.isOpened():
            self.error.emit("Unable to open stream. Check URL/credentials.")
            self.stopped.emit()
            return

        while not self._stop_flag.is_set():
            ret, frame = cap.read()
            if not ret:
                self.error.emit("Stream read failed or ended.")
                break
            try:
                rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
                h, w, ch = rgb.shape
                bytes_per_line = ch * w
                qimg = QImage(rgb.data, w, h, bytes_per_line, QImage.Format_RGB888)
                self.frame_ready.emit(qimg.copy())
            except Exception as e:
                self.error.emit(f"Frame conversion error: {e}")
                break
            time.sleep(0.03)

        cap.release()
        self.stopped.emit()


class SingleAuthTestWorker(QThread):
    """Performs ONE manual credential test against ONE target/service.
    This is intentionally single-shot (no loops over credential lists)
    to keep authentication testing a deliberate, auditable, manual action."""
    result_ready = pyqtSignal(dict)
    log_signal = pyqtSignal(str, str)

    def __init__(self, ip, port, service, username, password, timeout=3.0, parent=None):
        super().__init__(parent)
        self.ip = ip
        self.port = port
        self.service = service  # "HTTP" or "RTSP"
        self.username = username
        self.password = password
        self.timeout = timeout

    def run(self):
        STATUS_BUS.state_changed.emit("AUTH TEST", "#d29922")
        outcome = {
            "ip": self.ip,
            "port": self.port,
            "service": self.service,
            "username": self.username,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "result": "UNKNOWN",
            "detail": "",
        }
        try:
            if self.service.upper() == "HTTP":
                outcome.update(self._test_http())
            elif self.service.upper() == "RTSP":
                outcome.update(self._test_rtsp())
            else:
                outcome["detail"] = "Unsupported service type"
        except Exception as e:
            outcome["result"] = "ERROR"
            outcome["detail"] = str(e)

        STATUS_BUS.state_changed.emit("READY", "#39d353")
        self.result_ready.emit(outcome)

    def _test_http(self):
        import base64
        import urllib.request
        import urllib.error

        url = f"http://{self.ip}:{self.port}/"
        creds = base64.b64encode(
            f"{self.username}:{self.password}".encode("utf-8")
        ).decode("utf-8")
        req = urllib.request.Request(url)
        req.add_header("Authorization", f"Basic {creds}")
        req.add_header("User-Agent", "JawadAbbasiSecurityAuditor/2.0")
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)
            code = resp.getcode()
            if code == 200:
                return {"result": "SUCCESS", "detail": f"HTTP {code} - credentials accepted"}
            return {"result": "FAILED", "detail": f"HTTP {code}"}
        except urllib.error.HTTPError as e:
            if e.code == 401:
                return {"result": "FAILED", "detail": "HTTP 401 Unauthorized"}
            return {"result": "FAILED", "detail": f"HTTP {e.code}"}
        except Exception as e:
            return {"result": "ERROR", "detail": str(e)}

    def _test_rtsp(self):
        import base64
        url = f"rtsp://{self.ip}:{self.port}/"
        creds = base64.b64encode(
            f"{self.username}:{self.password}".encode("utf-8")
        ).decode("utf-8")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect((self.ip, self.port))
                request = (
                    f"DESCRIBE {url} RTSP/1.0\r\n"
                    f"CSeq: 1\r\n"
                    f"Authorization: Basic {creds}\r\n"
                    f"Accept: application/sdp\r\n"
                    f"User-Agent: JawadAbbasiSecurityAuditor/2.0\r\n"
                    f"\r\n"
                )
                sock.sendall(request.encode("utf-8"))
                response = sock.recv(2048).decode("utf-8", errors="ignore")
                first_line = response.split("\r\n", 1)[0] if response else "No response"
                if "200" in first_line:
                    return {"result": "SUCCESS", "detail": first_line.strip()}
                elif "401" in first_line:
                    return {"result": "FAILED", "detail": "RTSP 401 Unauthorized"}
                else:
                    return {"result": "FAILED", "detail": first_line.strip()}
        except Exception as e:
            return {"result": "ERROR", "detail": str(e)}


class FirewallExecuteWorker(QThread):
    """Executes a locally-generated firewall command (host-based
    isolation) via subprocess, off the GUI thread. Only ever runs the
    exact command string the user has reviewed in the Incident
    Response tab - never constructs or hides commands."""
    finished_exec = pyqtSignal(dict)
    log_signal = pyqtSignal(str, str)

    def __init__(self, command_args, parent=None):
        super().__init__(parent)
        self.command_args = command_args  # list, e.g. ["sudo","iptables",...]

    def run(self):
        STATUS_BUS.state_changed.emit("ISOLATING", "#f85149")
        outcome = {
            "command": " ".join(self.command_args),
            "success": False,
            "output": "",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        try:
            proc = subprocess.run(
                self.command_args,
                capture_output=True,
                text=True,
                timeout=10,
            )
            outcome["success"] = (proc.returncode == 0)
            outcome["output"] = (proc.stdout or "") + (proc.stderr or "")
        except FileNotFoundError:
            outcome["output"] = "Command/tool not found on this system."
        except subprocess.TimeoutExpired:
            outcome["output"] = "Command timed out."
        except Exception as e:
            outcome["output"] = str(e)

        STATUS_BUS.state_changed.emit("READY", "#39d353")
        self.finished_exec.emit(outcome)


# ====================================================================
#  UI: NETWORK DISCOVERY TAB  (subnet scan + ONVIF WS-Discovery)
# ====================================================================
class NetworkDiscoveryTab(QWidget):
    hosts_updated = pyqtSignal(list)

    def __init__(self, settings_ref, parent=None):
        super().__init__(parent)
        self.settings_ref = settings_ref
        self.scanner = None
        self.onvif_worker = None
        self.discovered_hosts = []
        self.onvif_devices = []
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        # --- Subnet scan controls ---
        controls = QGroupBox("Subnet Port Scan Configuration")
        grid = QGridLayout()
        grid.setSpacing(8)

        grid.addWidget(QLabel("Subnet (CIDR):"), 0, 0)
        self.subnet_input = QLineEdit(get_default_subnet())
        grid.addWidget(self.subnet_input, 0, 1)

        self.auto_detect_btn = QToolButton()
        self.auto_detect_btn.setText("Auto-Detect")
        self.auto_detect_btn.clicked.connect(self._auto_detect_subnet)
        grid.addWidget(self.auto_detect_btn, 0, 2)

        grid.addWidget(QLabel("Ports:"), 1, 0)
        self.ports_input = QLineEdit(", ".join(str(p) for p in DEFAULT_PORTS))
        grid.addWidget(self.ports_input, 1, 1, 1, 2)

        controls.setLayout(grid)
        layout.addWidget(controls)

        action_row = QHBoxLayout()
        self.start_btn = QPushButton("▶  Start Scan")
        self.start_btn.setObjectName("primary")
        self.start_btn.clicked.connect(self.start_scan)
        self.stop_btn = QPushButton("■  Stop")
        self.stop_btn.setObjectName("danger")
        self.stop_btn.clicked.connect(self.stop_scan)
        self.stop_btn.setEnabled(False)

        action_row.addWidget(self.start_btn)
        action_row.addWidget(self.stop_btn)
        action_row.addStretch()
        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedWidth(240)
        action_row.addWidget(self.progress_bar)
        layout.addLayout(action_row)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["IP Address", "Hostname", "Open Ports", "Services", "Found At"]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        layout.addWidget(self.table, stretch=1)

        summary_row = QHBoxLayout()
        self.summary_label = QLabel("Hosts found: 0")
        summary_row.addWidget(self.summary_label)
        summary_row.addStretch()
        layout.addLayout(summary_row)

        # --- ONVIF WS-Discovery controls ---
        onvif_group = QGroupBox("ONVIF WS-Discovery (passive multicast probe)")
        onvif_layout = QVBoxLayout()

        onvif_note = QLabel(
            "Sends a single WS-Discovery multicast Probe and listens for camera "
            "responses (manufacturer/model hints + media service address). "
            "This is a one-shot broadcast, not a per-host scan."
        )
        onvif_note.setWordWrap(True)
        onvif_note.setStyleSheet("color:#8b949e; font-size:9pt;")
        onvif_layout.addWidget(onvif_note)

        onvif_btn_row = QHBoxLayout()
        self.onvif_btn = QPushButton("📡  Run ONVIF Discovery")
        self.onvif_btn.setObjectName("primary")
        self.onvif_btn.clicked.connect(self.start_onvif_discovery)
        self.onvif_stop_btn = QPushButton("■  Stop")
        self.onvif_stop_btn.setObjectName("danger")
        self.onvif_stop_btn.clicked.connect(self.stop_onvif_discovery)
        self.onvif_stop_btn.setEnabled(False)
        onvif_btn_row.addWidget(self.onvif_btn)
        onvif_btn_row.addWidget(self.onvif_stop_btn)
        onvif_btn_row.addStretch()
        onvif_layout.addLayout(onvif_btn_row)

        self.onvif_table = QTableWidget(0, 4)
        self.onvif_table.setHorizontalHeaderLabels(
            ["Device IP", "Service Address (XAddrs)", "Manufacturer/Model Hint", "Found At"]
        )
        self.onvif_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.onvif_table.setAlternatingRowColors(True)
        self.onvif_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.onvif_table.setMaximumHeight(180)
        onvif_layout.addWidget(self.onvif_table)

        onvif_group.setLayout(onvif_layout)
        layout.addWidget(onvif_group)

    def _auto_detect_subnet(self):
        self.subnet_input.setText(get_default_subnet())
        LOGGER.log(f"Local subnet auto-detected: {self.subnet_input.text()}", "INFO")

    def _parse_ports(self):
        try:
            parts = [p.strip() for p in self.ports_input.text().split(",") if p.strip()]
            ports = [int(p) for p in parts]
            return ports if ports else DEFAULT_PORTS
        except ValueError:
            LOGGER.log("Invalid port list - using defaults.", "WARN")
            return DEFAULT_PORTS

    def start_scan(self):
        subnet = self.subnet_input.text().strip()
        try:
            ipaddress.ip_network(subnet, strict=False)
        except Exception:
            QMessageBox.warning(self, "Invalid Subnet", "Please enter a valid CIDR, e.g. 192.168.1.0/24")
            return

        ports = self._parse_ports()
        timeout = self.settings_ref.get_timeout()
        threads = self.settings_ref.get_thread_count()

        self.table.setRowCount(0)
        self.discovered_hosts = []
        self.progress_bar.setValue(0)

        self.scanner = ScannerWorker(subnet, ports, timeout=timeout, max_threads=threads)
        self.scanner.host_found.connect(self._on_host_found)
        self.scanner.progress.connect(self._on_progress)
        self.scanner.finished_scan.connect(self._on_finished)
        self.scanner.log_signal.connect(lambda t, l: LOGGER.log(t, l))
        self.scanner.start()

        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)

    def stop_scan(self):
        if self.scanner and self.scanner.isRunning():
            self.scanner.stop()
            LOGGER.log("Stop requested - finishing in-flight checks...", "WARN")
        self.stop_btn.setEnabled(False)

    def _on_progress(self, done, total):
        pct = int((done / total) * 100) if total else 0
        self.progress_bar.setValue(pct)

    def _on_host_found(self, result):
        self.discovered_hosts.append(result)
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(result["ip"]))
        self.table.setItem(row, 1, QTableWidgetItem(result["hostname"]))
        self.table.setItem(row, 2, QTableWidgetItem(", ".join(str(p) for p in result["ports"])))
        self.table.setItem(row, 3, QTableWidgetItem(result["services"]))
        self.table.setItem(row, 4, QTableWidgetItem(result["timestamp"]))
        self.summary_label.setText(f"Hosts found: {len(self.discovered_hosts)}")
        self.hosts_updated.emit(self.discovered_hosts)

    def _on_finished(self, count):
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.progress_bar.setValue(100)

    # --- ONVIF ---
    def start_onvif_discovery(self):
        self.onvif_table.setRowCount(0)
        self.onvif_devices = []
        self.onvif_worker = ONVIFDiscoveryWorker(timeout=4.0)
        self.onvif_worker.device_found.connect(self._on_onvif_device)
        self.onvif_worker.finished_discovery.connect(self._on_onvif_finished)
        self.onvif_worker.log_signal.connect(lambda t, l: LOGGER.log(t, l))
        self.onvif_worker.start()
        self.onvif_btn.setEnabled(False)
        self.onvif_stop_btn.setEnabled(True)

    def stop_onvif_discovery(self):
        if self.onvif_worker and self.onvif_worker.isRunning():
            self.onvif_worker.stop()
        self.onvif_stop_btn.setEnabled(False)

    def _on_onvif_device(self, device):
        self.onvif_devices.append(device)
        row = self.onvif_table.rowCount()
        self.onvif_table.insertRow(row)
        self.onvif_table.setItem(row, 0, QTableWidgetItem(device["ip"]))
        self.onvif_table.setItem(row, 1, QTableWidgetItem(device["xaddrs"]))
        self.onvif_table.setItem(row, 2, QTableWidgetItem(device["hint"]))
        self.onvif_table.setItem(row, 3, QTableWidgetItem(device["timestamp"]))

    def _on_onvif_finished(self, count):
        self.onvif_btn.setEnabled(True)
        self.onvif_stop_btn.setEnabled(False)


# ====================================================================
#  UI: RTSP / ONVIF AUDIT TAB
# ====================================================================
class RTSPAuditTab(QWidget):
    def __init__(self, settings_ref, parent=None):
        super().__init__(parent)
        self.settings_ref = settings_ref
        self.checker = None
        self.preview_worker = None
        self.path_results = []
        self.encryption_results = []
        self._build_ui()

    def _build_ui(self):
        main_layout = QHBoxLayout(self)
        main_layout.setContentsMargins(14, 14, 14, 14)
        main_layout.setSpacing(12)

        left = QVBoxLayout()

        controls = QGroupBox("RTSP Path Verification")
        grid = QGridLayout()
        grid.addWidget(QLabel("Target IP:"), 0, 0)
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("192.168.1.50")
        grid.addWidget(self.ip_input, 0, 1)

        grid.addWidget(QLabel("RTSP Port:"), 1, 0)
        self.port_input = QSpinBox()
        self.port_input.setRange(1, 65535)
        self.port_input.setValue(554)
        grid.addWidget(self.port_input, 1, 1)

        self.encryption_toggle = QCheckBox("Passive encryption check (plaintext vs. TLS/RTSPS)")
        self.encryption_toggle.setChecked(True)
        grid.addWidget(self.encryption_toggle, 2, 0, 1, 2)

        controls.setLayout(grid)
        left.addWidget(controls)

        btn_row = QHBoxLayout()
        self.check_btn = QPushButton("🔍  Verify Paths")
        self.check_btn.setObjectName("primary")
        self.check_btn.clicked.connect(self.start_check)
        self.stop_check_btn = QPushButton("■  Stop")
        self.stop_check_btn.setObjectName("danger")
        self.stop_check_btn.clicked.connect(self.stop_check)
        self.stop_check_btn.setEnabled(False)
        btn_row.addWidget(self.check_btn)
        btn_row.addWidget(self.stop_check_btn)
        left.addLayout(btn_row)

        self.encryption_label = QLabel("Encryption check: (not run yet)")
        self.encryption_label.setWordWrap(True)
        self.encryption_label.setStyleSheet("color:#d29922; font-weight:600;")
        left.addWidget(self.encryption_label)

        self.path_table = QTableWidget(0, 3)
        self.path_table.setHorizontalHeaderLabels(["Path", "Status", "Detail"])
        self.path_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.path_table.setAlternatingRowColors(True)
        self.path_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.path_table.itemSelectionChanged.connect(self._on_path_selected)
        left.addWidget(self.path_table, stretch=1)

        main_layout.addLayout(left, stretch=1)

        # Right: preview panel
        right = QVBoxLayout()
        preview_group = QGroupBox("Stream Preview (credentials required)")
        pv_layout = QVBoxLayout()

        cred_row = QHBoxLayout()
        self.preview_user = QLineEdit()
        self.preview_user.setPlaceholderText("username")
        self.preview_pass = QLineEdit()
        self.preview_pass.setPlaceholderText("password")
        self.preview_pass.setEchoMode(QLineEdit.Password)
        cred_row.addWidget(self.preview_user)
        cred_row.addWidget(self.preview_pass)
        pv_layout.addLayout(cred_row)

        self.selected_url_label = QLabel("Selected stream: (none - choose a row on the left)")
        self.selected_url_label.setWordWrap(True)
        pv_layout.addWidget(self.selected_url_label)

        preview_btn_row = QHBoxLayout()
        self.preview_btn = QPushButton("▶  Start Preview")
        self.preview_btn.setObjectName("primary")
        self.preview_btn.clicked.connect(self.start_preview)
        self.preview_stop_btn = QPushButton("■  Stop Preview")
        self.preview_stop_btn.setObjectName("danger")
        self.preview_stop_btn.clicked.connect(self.stop_preview)
        self.preview_stop_btn.setEnabled(False)
        preview_btn_row.addWidget(self.preview_btn)
        preview_btn_row.addWidget(self.preview_stop_btn)
        pv_layout.addLayout(preview_btn_row)

        self.video_label = QLabel("No stream active")
        self.video_label.setAlignment(Qt.AlignCenter)
        self.video_label.setMinimumSize(420, 300)
        self.video_label.setStyleSheet(
            "background-color:#010409; border:1px solid #21262d; color:#484f58;"
        )
        pv_layout.addWidget(self.video_label, stretch=1)

        if not CV2_AVAILABLE:
            note = QLabel("⚠ OpenCV not installed - live preview disabled.\nInstall with: pip install opencv-python-headless")
            note.setStyleSheet("color:#d29922;")
            pv_layout.addWidget(note)

        preview_group.setLayout(pv_layout)
        right.addWidget(preview_group)

        main_layout.addLayout(right, stretch=1)

    def start_check(self):
        ip = self.ip_input.text().strip()
        if not ip:
            QMessageBox.warning(self, "Missing IP", "Please enter a target IP address.")
            return
        port = self.port_input.value()
        timeout = self.settings_ref.get_timeout()

        self.path_table.setRowCount(0)
        self.path_results = []
        self.encryption_label.setText("Encryption check: running...")

        self.checker = RTSPCheckWorker(
            ip, port, COMMON_RTSP_PATHS, timeout=timeout,
            check_encryption=self.encryption_toggle.isChecked()
        )
        self.checker.path_result.connect(self._on_path_result)
        self.checker.encryption_result.connect(self._on_encryption_result)
        self.checker.finished_check.connect(self._on_check_finished)
        self.checker.log_signal.connect(lambda t, l: LOGGER.log(t, l))
        self.checker.start()

        self.check_btn.setEnabled(False)
        self.stop_check_btn.setEnabled(True)
        LOGGER.log(f"Verifying RTSP paths on {ip}:{port} ...", "INFO")

    def stop_check(self):
        if self.checker and self.checker.isRunning():
            self.checker.stop()
        self.stop_check_btn.setEnabled(False)

    def _on_path_result(self, result):
        self.path_results.append(result)
        row = self.path_table.rowCount()
        self.path_table.insertRow(row)
        self.path_table.setItem(row, 0, QTableWidgetItem(result["path"]))
        status_item = QTableWidgetItem(result["status"])
        if result["status"] == "AVAILABLE":
            status_item.setForeground(QColor("#39d353"))
        elif result["status"] == "AUTH REQUIRED":
            status_item.setForeground(QColor("#d29922"))
        elif result["status"] in ("NOT FOUND", "UNREACHABLE"):
            status_item.setForeground(QColor("#f85149"))
        self.path_table.setItem(row, 1, status_item)
        self.path_table.setItem(row, 2, QTableWidgetItem(result["detail"]))

    def _on_encryption_result(self, result):
        self.encryption_results.append(result)
        verdict = result["verdict"]
        color = "#39d353" if "ENCRYPTED ONLY" in verdict else (
            "#d29922" if "BOTH" in verdict else "#f85149"
        )
        self.encryption_label.setText(
            f"Encryption check: {verdict}  "
            f"(RTSP:{result['plaintext_port']} open={result['plaintext_open']}, "
            f"RTSPS:{result['rtsps_port']} TLS={result['tls_available']})"
        )
        self.encryption_label.setStyleSheet(f"color:{color}; font-weight:600;")
        LOGGER.log(f"Encryption check for {result['ip']}: {verdict}", "INFO")

    def _on_check_finished(self):
        self.check_btn.setEnabled(True)
        self.stop_check_btn.setEnabled(False)
        LOGGER.log("RTSP path verification complete.", "SUCCESS")

    def _on_path_selected(self):
        selected = self.path_table.selectedItems()
        if not selected:
            return
        row = selected[0].row()
        if row < len(self.path_results):
            url = self.path_results[row]["url"]
            self.selected_url_label.setText(f"Selected stream: {url}")

    def _build_authenticated_url(self):
        base_text = self.selected_url_label.text().replace("Selected stream: ", "")
        if base_text.startswith("(none"):
            return None
        user = self.preview_user.text().strip()
        pw = self.preview_pass.text().strip()
        if user or pw:
            scheme, rest = base_text.split("://", 1)
            return f"{scheme}://{user}:{pw}@{rest}"
        return base_text

    def start_preview(self):
        url = self._build_authenticated_url()
        if not url:
            QMessageBox.information(self, "No Stream Selected", "Select a verified path from the table first.")
            return
        if not CV2_AVAILABLE:
            QMessageBox.warning(self, "OpenCV Missing", "Install opencv-python-headless to enable live preview.")
            return

        self.preview_worker = StreamPreviewWorker(url)
        self.preview_worker.frame_ready.connect(self._on_frame)
        self.preview_worker.error.connect(self._on_preview_error)
        self.preview_worker.stopped.connect(self._on_preview_stopped)
        self.preview_worker.start()

        self.preview_btn.setEnabled(False)
        self.preview_stop_btn.setEnabled(True)
        LOGGER.log("Starting stream preview...", "INFO")

    def stop_preview(self):
        if self.preview_worker and self.preview_worker.isRunning():
            self.preview_worker.stop()
        self.preview_stop_btn.setEnabled(False)

    def _on_frame(self, qimg):
        pix = QPixmap.fromImage(qimg).scaled(
            self.video_label.width(), self.video_label.height(),
            Qt.KeepAspectRatio, Qt.SmoothTransformation
        )
        self.video_label.setPixmap(pix)

    def _on_preview_error(self, msg):
        LOGGER.log(f"Preview error: {msg}", "ERROR")

    def _on_preview_stopped(self):
        self.preview_btn.setEnabled(True)
        self.preview_stop_btn.setEnabled(False)
        self.video_label.setText("No stream active")
        self.video_label.setPixmap(QPixmap())


# ====================================================================
#  UI: AUTH TESTER TAB  (manual, single-credential diagnostic)
# ====================================================================
class AuthTesterTab(QWidget):
    def __init__(self, settings_ref, parent=None):
        super().__init__(parent)
        self.settings_ref = settings_ref
        self.worker = None
        self.test_log = []
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        note = QLabel(
            "This panel tests ONE credential pair at a time against a device you specify, "
            "producing an auditable record. It does not run automated credential lists."
        )
        note.setWordWrap(True)
        note.setStyleSheet("color:#8b949e; font-style: italic;")
        layout.addWidget(note)

        form = QGroupBox("Manual Credential Test")
        grid = QGridLayout()
        grid.setSpacing(8)

        grid.addWidget(QLabel("Target IP:"), 0, 0)
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("192.168.1.50")
        grid.addWidget(self.ip_input, 0, 1)

        grid.addWidget(QLabel("Port:"), 0, 2)
        self.port_input = QSpinBox()
        self.port_input.setRange(1, 65535)
        self.port_input.setValue(80)
        grid.addWidget(self.port_input, 0, 3)

        grid.addWidget(QLabel("Service:"), 1, 0)
        self.service_combo = QComboBox()
        self.service_combo.addItems(["HTTP", "RTSP"])
        grid.addWidget(self.service_combo, 1, 1)

        grid.addWidget(QLabel("Username:"), 2, 0)
        self.user_input = QLineEdit()
        grid.addWidget(self.user_input, 2, 1)

        grid.addWidget(QLabel("Password:"), 2, 2)
        self.pass_input = QLineEdit()
        self.pass_input.setEchoMode(QLineEdit.Password)
        grid.addWidget(self.pass_input, 2, 3)

        self.show_pass_chk = QCheckBox("Show password")
        self.show_pass_chk.stateChanged.connect(self._toggle_pass_visibility)
        grid.addWidget(self.show_pass_chk, 3, 0)

        form.setLayout(grid)
        layout.addWidget(form)

        btn_row = QHBoxLayout()
        self.test_btn = QPushButton("🔐  Run Single Test")
        self.test_btn.setObjectName("primary")
        self.test_btn.clicked.connect(self.run_test)
        btn_row.addWidget(self.test_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        # Results log table
        self.results_table = QTableWidget(0, 6)
        self.results_table.setHorizontalHeaderLabels(
            ["Time", "IP", "Service", "Username", "Result", "Detail"]
        )
        self.results_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        layout.addWidget(self.results_table, stretch=1)

        # Reference-only known default credentials table with one-click load
        ref_group = QGroupBox("Default Credentials Reference Panel (manual load-to-form only)")
        ref_layout = QVBoxLayout()
        ref_note = QLabel(
            "Commonly documented manufacturer default logins, for your reference during an "
            "authorized audit. Double-click a row (or use the button) to load it into the form "
            "above - each test still requires you to click 'Run Single Test' yourself."
        )
        ref_note.setWordWrap(True)
        ref_note.setStyleSheet("color:#8b949e; font-size:9pt;")
        ref_layout.addWidget(ref_note)

        self.ref_table = QTableWidget(len(KNOWN_DEFAULT_CREDENTIALS), 3)
        self.ref_table.setHorizontalHeaderLabels(["Username", "Password", "Action"])
        self.ref_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.ref_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.ref_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.ref_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.ref_table.setMaximumHeight(210)
        for row, (u, p) in enumerate(KNOWN_DEFAULT_CREDENTIALS):
            self.ref_table.setItem(row, 0, QTableWidgetItem(u))
            self.ref_table.setItem(row, 1, QTableWidgetItem(p if p else "(blank)"))
            load_btn = QPushButton("Load into form")
            load_btn.clicked.connect(lambda _, r=row: self._load_ref_row(r))
            self.ref_table.setCellWidget(row, 2, load_btn)
        self.ref_table.itemDoubleClicked.connect(lambda item: self._load_ref_row(item.row()))
        ref_layout.addWidget(self.ref_table)

        ref_group.setLayout(ref_layout)
        layout.addWidget(ref_group)

    def _toggle_pass_visibility(self, state):
        self.pass_input.setEchoMode(
            QLineEdit.Normal if state == Qt.Checked else QLineEdit.Password
        )

    def _load_ref_row(self, row):
        user_item = self.ref_table.item(row, 0)
        pass_item = self.ref_table.item(row, 1)
        if user_item:
            self.user_input.setText(user_item.text())
        if pass_item:
            pw = pass_item.text()
            self.pass_input.setText("" if pw == "(blank)" else pw)
        LOGGER.log(f"Loaded reference credential '{user_item.text()}' into Auth Tester form.", "INFO")

    def run_test(self):
        ip = self.ip_input.text().strip()
        if not ip:
            QMessageBox.warning(self, "Missing IP", "Please enter a target IP address.")
            return
        confirm = QMessageBox.question(
            self, "Confirm Authorized Test",
            f"You are about to test one credential pair against {ip}.\n"
            "Proceed only if you are authorized to test this device.\n\nContinue?",
            QMessageBox.Yes | QMessageBox.No
        )
        if confirm != QMessageBox.Yes:
            return

        port = self.port_input.value()
        service = self.service_combo.currentText()
        username = self.user_input.text()
        password = self.pass_input.text()
        timeout = self.settings_ref.get_timeout()

        self.test_btn.setEnabled(False)
        self.worker = SingleAuthTestWorker(ip, port, service, username, password, timeout=timeout)
        self.worker.result_ready.connect(self._on_result)
        self.worker.start()
        LOGGER.log(f"Running manual auth test on {ip}:{port} ({service}) as '{username}'", "INFO")

    def _on_result(self, outcome):
        self.test_btn.setEnabled(True)
        self.test_log.append(outcome)
        row = self.results_table.rowCount()
        self.results_table.insertRow(row)
        self.results_table.setItem(row, 0, QTableWidgetItem(outcome["timestamp"]))
        self.results_table.setItem(row, 1, QTableWidgetItem(outcome["ip"]))
        self.results_table.setItem(row, 2, QTableWidgetItem(outcome["service"]))
        self.results_table.setItem(row, 3, QTableWidgetItem(outcome["username"]))
        result_item = QTableWidgetItem(outcome["result"])
        if outcome["result"] == "SUCCESS":
            result_item.setForeground(QColor("#39d353"))
            LOGGER.log(
                f"AUTH SUCCESS on {outcome['ip']} with '{outcome['username']}' - "
                f"credential should be changed immediately.", "SUCCESS"
            )
        elif outcome["result"] == "FAILED":
            result_item.setForeground(QColor("#f85149"))
        else:
            result_item.setForeground(QColor("#d29922"))
        self.results_table.setItem(row, 4, result_item)
        self.results_table.setItem(row, 5, QTableWidgetItem(outcome["detail"]))


# ====================================================================
#  UI: INCIDENT RESPONSE / THREAT MITIGATION TAB  (SOC Mode)
# ====================================================================
class IncidentResponseTab(QWidget):
    """Generates (and optionally applies) local host-firewall rules to
    block a suspicious IP address. This is standard blue-team host
    isolation. ARP-spoofing-based isolation is intentionally NOT
    implemented - see the notice in this tab for why."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.exec_worker = None
        self.action_log = []
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        warn = QLabel(
            "⚠ SOC MODE: This generates HOST-BASED firewall rules to block a suspicious IP on "
            "*this* machine. Review every command before executing. Only use against IPs you "
            "have confirmed are unauthorized/malicious on a network you administer."
        )
        warn.setWordWrap(True)
        warn.setStyleSheet("color:#d29922; font-weight:600;")
        layout.addWidget(warn)

        arp_note = QLabel(
            "Note: ARP-cache-poisoning-based isolation is not implemented here. Forging ARP "
            "replies to cut a host off from the network is mechanically the same technique "
            "used in man-in-the-middle attacks, so this tool sticks to standard firewall "
            "rules. For real network-level isolation of another host, use your router's or "
            "managed switch's port-isolation / VLAN / ACL features instead."
        )
        arp_note.setWordWrap(True)
        arp_note.setStyleSheet("color:#8b949e; font-size:9pt; font-style:italic;")
        layout.addWidget(arp_note)

        form = QGroupBox("Isolation Rule Generator")
        grid = QGridLayout()
        grid.setSpacing(8)

        grid.addWidget(QLabel("Suspicious IP Address:"), 0, 0)
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("192.168.1.66")
        grid.addWidget(self.ip_input, 0, 1)

        grid.addWidget(QLabel("Firewall Backend:"), 1, 0)
        self.backend_combo = QComboBox()
        self.backend_combo.addItems([
            "Linux - iptables",
            "Linux - ufw",
            "Windows - netsh advfirewall",
        ])
        grid.addWidget(self.backend_combo, 1, 1)

        form.setLayout(grid)
        layout.addWidget(form)

        btn_row = QHBoxLayout()
        self.generate_block_btn = QPushButton("🚫  Generate BLOCK Rule")
        self.generate_block_btn.setObjectName("warnBtn")
        self.generate_block_btn.clicked.connect(lambda: self.generate_rule(unblock=False))

        self.generate_unblock_btn = QPushButton("✔  Generate REVERT (unblock) Rule")
        self.generate_unblock_btn.clicked.connect(lambda: self.generate_rule(unblock=True))

        btn_row.addWidget(self.generate_block_btn)
        btn_row.addWidget(self.generate_unblock_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.rule_output = QPlainTextEdit()
        self.rule_output.setReadOnly(True)
        self.rule_output.setPlaceholderText("Generated firewall command will appear here for review...")
        self.rule_output.setMaximumHeight(90)
        layout.addWidget(self.rule_output)

        exec_row = QHBoxLayout()
        self.copy_btn = QPushButton("Copy Command")
        self.copy_btn.clicked.connect(self._copy_command)
        self.execute_btn = QPushButton("⚡  Execute Locally (requires privileges)")
        self.execute_btn.setObjectName("danger")
        self.execute_btn.clicked.connect(self._execute_command)
        self.execute_btn.setEnabled(False)
        exec_row.addWidget(self.copy_btn)
        exec_row.addWidget(self.execute_btn)
        exec_row.addStretch()
        layout.addLayout(exec_row)

        # Isolation action log
        log_group = QGroupBox("Isolation Action Log")
        log_layout = QVBoxLayout()
        self.action_table = QTableWidget(0, 5)
        self.action_table.setHorizontalHeaderLabels(
            ["Time", "Target IP", "Action", "Command", "Result"]
        )
        self.action_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.action_table.setAlternatingRowColors(True)
        self.action_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        log_layout.addWidget(self.action_table)
        log_group.setLayout(log_layout)
        layout.addWidget(log_group, stretch=1)

        self._current_command_args = None
        self._current_action_desc = None

    def _validate_ip(self):
        ip = self.ip_input.text().strip()
        if not is_valid_ipv4(ip):
            QMessageBox.warning(self, "Invalid IP", "Please enter a valid IPv4 address.")
            return None
        return ip

    def generate_rule(self, unblock=False):
        ip = self._validate_ip()
        if not ip:
            return
        backend = self.backend_combo.currentText()
        action_word = "REVERT/UNBLOCK" if unblock else "BLOCK"

        if backend.startswith("Linux - iptables"):
            if unblock:
                args = ["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
            else:
                args = ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
        elif backend.startswith("Linux - ufw"):
            if unblock:
                args = ["sudo", "ufw", "delete", "deny", "from", ip]
            else:
                args = ["sudo", "ufw", "deny", "from", ip]
        else:  # Windows netsh
            rule_name = f"JawadAuditor_Block_{ip.replace('.', '_')}"
            if unblock:
                args = ["netsh", "advfirewall", "firewall", "delete", "rule",
                        f"name={rule_name}"]
            else:
                args = ["netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={rule_name}", "dir=in", "action=block",
                        f"remoteip={ip}"]

        self._current_command_args = args
        self._current_action_desc = action_word
        command_str = " ".join(args)
        self.rule_output.setPlainText(command_str)
        self.execute_btn.setEnabled(True)
        LOGGER.log(f"Generated {action_word} rule for {ip} ({backend}): {command_str}", "INFO")

    def _copy_command(self):
        if not self.rule_output.toPlainText():
            return
        QApplication.clipboard().setText(self.rule_output.toPlainText())
        LOGGER.log("Firewall command copied to clipboard.", "INFO")

    def _execute_command(self):
        if not self._current_command_args:
            return
        ip = self.ip_input.text().strip()
        command_str = " ".join(self._current_command_args)

        confirm = QMessageBox.question(
            self, "Confirm Execution",
            f"This will run the following command on THIS machine:\n\n{command_str}\n\n"
            "This changes local firewall state and may require administrator/root "
            "privileges (the command may fail silently without them). Continue?",
            QMessageBox.Yes | QMessageBox.No
        )
        if confirm != QMessageBox.Yes:
            return

        self.execute_btn.setEnabled(False)
        self.exec_worker = FirewallExecuteWorker(self._current_command_args)
        self.exec_worker.finished_exec.connect(
            lambda outcome: self._on_exec_finished(outcome, ip, self._current_action_desc)
        )
        self.exec_worker.start()
        LOGGER.log(f"Executing isolation command: {command_str}", "WARN")

    def _on_exec_finished(self, outcome, ip, action_desc):
        self.execute_btn.setEnabled(True)
        result_text = "SUCCESS" if outcome["success"] else "FAILED"

        row = self.action_table.rowCount()
        self.action_table.insertRow(row)
        self.action_table.setItem(row, 0, QTableWidgetItem(outcome["timestamp"]))
        self.action_table.setItem(row, 1, QTableWidgetItem(ip))
        self.action_table.setItem(row, 2, QTableWidgetItem(action_desc))
        self.action_table.setItem(row, 3, QTableWidgetItem(outcome["command"]))
        result_item = QTableWidgetItem(result_text + (f" - {outcome['output'].strip()[:120]}" if outcome["output"] else ""))
        result_item.setForeground(QColor("#39d353") if outcome["success"] else QColor("#f85149"))
        self.action_table.setItem(row, 4, result_item)

        self.action_log.append({
            "timestamp": outcome["timestamp"],
            "ip": ip,
            "action": action_desc,
            "command": outcome["command"],
            "success": outcome["success"],
            "output": outcome["output"],
        })

        level = "SUCCESS" if outcome["success"] else "ERROR"
        LOGGER.log(f"Isolation command result for {ip}: {result_text}", level)


# ====================================================================
#  UI: SETTINGS TAB
# ====================================================================
class SettingsTab(QWidget):
    matrix_toggled = pyqtSignal(bool)
    matrix_intensity_changed = pyqtSignal(float)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(12)

        group = QGroupBox("Scan & Connection Settings")
        grid = QGridLayout()
        grid.setSpacing(10)

        grid.addWidget(QLabel("Connection Timeout (seconds):"), 0, 0)
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(1, 30)
        self.timeout_spin.setValue(2)
        grid.addWidget(self.timeout_spin, 0, 1)

        grid.addWidget(QLabel("Concurrent Threads:"), 1, 0)
        self.thread_spin = QSpinBox()
        self.thread_spin.setRange(1, 500)
        self.thread_spin.setValue(150)
        grid.addWidget(self.thread_spin, 1, 1)

        turbo_hint = QLabel("Tip: 150-300 threads is fast on most LANs; push higher only on wired gigabit networks.")
        turbo_hint.setStyleSheet("color:#8b949e; font-size:8.5pt;")
        grid.addWidget(turbo_hint, 1, 2)

        grid.addWidget(QLabel("Port Range Start:"), 2, 0)
        self.port_start = QSpinBox()
        self.port_start.setRange(1, 65535)
        self.port_start.setValue(1)
        grid.addWidget(self.port_start, 2, 1)

        grid.addWidget(QLabel("Port Range End:"), 3, 0)
        self.port_end = QSpinBox()
        self.port_end.setRange(1, 65535)
        self.port_end.setValue(1024)
        grid.addWidget(self.port_end, 3, 1)

        group.setLayout(grid)
        layout.addWidget(group)

        visual_group = QGroupBox("Visual Theme")
        visual_layout = QVBoxLayout()
        self.matrix_checkbox = QCheckBox("Enable Matrix digital-rain background animation")
        self.matrix_checkbox.setChecked(True)
        self.matrix_checkbox.stateChanged.connect(
            lambda state: self.matrix_toggled.emit(state == Qt.Checked)
        )
        visual_layout.addWidget(self.matrix_checkbox)

        intensity_row = QHBoxLayout()
        intensity_row.addWidget(QLabel("Rain opacity (subtle ← → strong):"))
        self.matrix_intensity_slider = QSlider(Qt.Horizontal)
        self.matrix_intensity_slider.setRange(0, 100)
        self.matrix_intensity_slider.setValue(35)  # matches faint default
        self.matrix_intensity_slider.valueChanged.connect(
            lambda v: self.matrix_intensity_changed.emit(v / 100.0)
        )
        intensity_row.addWidget(self.matrix_intensity_slider)
        visual_layout.addLayout(intensity_row)

        perf_note = QLabel(
            "Kept low-opacity by default so it reads as a background texture, "
            "not a distraction. Disable entirely on lower-end machines to reduce CPU/GPU usage."
        )
        perf_note.setWordWrap(True)
        perf_note.setStyleSheet("color:#8b949e; font-size:9pt;")
        visual_layout.addWidget(perf_note)
        visual_group.setLayout(visual_layout)
        layout.addWidget(visual_group)

        info_group = QGroupBox("Application Info")
        info_layout = QVBoxLayout()
        info_layout.addWidget(QLabel(f"<b>{APP_TITLE}</b>"))
        info_layout.addWidget(QLabel(APP_CREDIT))
        info_layout.addWidget(QLabel(f"Platform: {platform.system()} {platform.release()}"))
        info_layout.addWidget(QLabel(f"OpenCV available: {'Yes' if CV2_AVAILABLE else 'No'}"))
        info_layout.addWidget(QLabel(f"ReportLab (PDF export) available: {'Yes' if REPORTLAB_AVAILABLE else 'No'}"))
        disclaimer = QLabel(
            "This tool must only be used on networks and devices you own or are\n"
            "explicitly authorized in writing to test. Unauthorized scanning, access,\n"
            "or blocking of computer systems is illegal in most jurisdictions."
        )
        disclaimer.setStyleSheet("color:#d29922;")
        info_layout.addWidget(disclaimer)
        info_group.setLayout(info_layout)
        layout.addWidget(info_group)

        layout.addStretch()

    def get_timeout(self):
        return float(self.timeout_spin.value())

    def get_thread_count(self):
        return self.thread_spin.value()

    def get_port_range(self):
        return self.port_start.value(), self.port_end.value()


# ====================================================================
#  MAIN WINDOW
# ====================================================================
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_TITLE)
        # Fully resizable/maximizable/minimizable window (QMainWindow's
        # default flags already allow this - no restrictive window flags
        # are set anywhere in this app). A sane minimum size keeps the
        # multi-panel layout usable if the user shrinks the window, while
        # resize()/showMaximized() below just set the *starting* size.
        self.setMinimumSize(1080, 700)
        self.resize(1360, 900)
        self.all_export_data = {
            "discovery": [],
            "onvif_devices": [],
            "rtsp_checks": [],
            "encryption_checks": [],
            "auth_tests": [],
            "isolation_actions": [],
        }
        self._build_ui()
        LOGGER.message.connect(self._append_log)
        LOGGER.log("Application initialized.", "INFO")
        LOGGER.log(f"OpenCV available: {CV2_AVAILABLE} | ReportLab available: {REPORTLAB_AVAILABLE}", "INFO")

    def _build_ui(self):
        # Matrix rain widget becomes the central widget; all real content
        # is laid out on top of it via a QVBoxLayout, so opaque panels
        # (tables/group boxes) sit above the animation while gaps/margins
        # show the rain effect through.
        self.matrix_bg = MatrixRainWidget()
        self.setCentralWidget(self.matrix_bg)
        root_layout = QVBoxLayout(self.matrix_bg)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Header
        header = QFrame()
        header.setStyleSheet("background-color:#161b22; border-bottom: 1px solid #21262d;")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(18, 12, 18, 12)

        # --- Logo slot -----------------------------------------------
        # Drop a PNG/SVG named "logo.png" next to this script (see
        # LOGO_PATH near the top of the file) to brand the header with
        # a custom logo. If no logo file is present, a clean text/badge
        # fallback is shown instead so the app never errors on a missing
        # asset.
        self.logo_label = QLabel()
        self.logo_label.setFixedSize(44, 44)
        self.logo_label.setAlignment(Qt.AlignCenter)
        logo_pixmap = QPixmap(LOGO_PATH) if os.path.isfile(LOGO_PATH) else QPixmap()
        if not logo_pixmap.isNull():
            self.logo_label.setPixmap(
                logo_pixmap.scaled(44, 44, Qt.KeepAspectRatio, Qt.SmoothTransformation)
            )
            self.logo_label.setStyleSheet("background-color:transparent;")
        else:
            self.logo_label.setText("🛡")
            self.logo_label.setStyleSheet(
                "background-color:#0d1117; border:1px solid #30363d; border-radius:8px; "
                "font-size:20pt; color:#39d353;"
            )
        header_layout.addWidget(self.logo_label)

        title_box = QVBoxLayout()
        title_label = QLabel(APP_TITLE)
        title_label.setObjectName("headerTitle")
        subtitle_label = QLabel("Local Network CCTV / IP-Camera Security Auditing Dashboard")
        subtitle_label.setObjectName("headerSubtitle")
        title_box.addWidget(title_label)
        title_box.addWidget(subtitle_label)
        header_layout.addLayout(title_box)
        header_layout.addStretch()

        # Dynamic status pill - reacts to STATUS_BUS.state_changed emitted
        # by any worker thread (scan running, RTSP audit, auth test,
        # isolation action) so the header always reflects real activity.
        self.status_indicator = QLabel("●  READY")
        self.status_indicator.setStyleSheet(
            "color:#39d353; font-weight:700; font-size:11pt; background-color:transparent;"
        )
        header_layout.addWidget(self.status_indicator)
        STATUS_BUS.state_changed.connect(self._on_status_changed)

        root_layout.addWidget(header)

        # Splitter: tabs on top, log panel below
        splitter = QSplitter(Qt.Vertical)

        self.settings_tab = SettingsTab()
        self.discovery_tab = NetworkDiscoveryTab(self.settings_tab)
        self.rtsp_tab = RTSPAuditTab(self.settings_tab)
        self.auth_tab = AuthTesterTab(self.settings_tab)
        self.incident_tab = IncidentResponseTab()

        self.discovery_tab.hosts_updated.connect(self._on_hosts_updated)
        self.settings_tab.matrix_toggled.connect(self.matrix_bg.set_enabled)

        self.tabs = QTabWidget()
        self.tabs.addTab(self.discovery_tab, "🌐  Network Discovery")
        self.tabs.addTab(self.rtsp_tab, "🎥  RTSP / ONVIF Audit")
        self.tabs.addTab(self.auth_tab, "🔐  Auth Tester")
        self.tabs.addTab(self.incident_tab, "🛡  Incident Response")
        self.tabs.addTab(self.settings_tab, "⚙  Settings")

        splitter.addWidget(self.tabs)

        # Bottom panel: log + traffic graph placeholder + export controls
        bottom_widget = QWidget()
        bottom_widget.setStyleSheet("background-color: transparent;")
        bottom_layout = QHBoxLayout(bottom_widget)
        bottom_layout.setContentsMargins(10, 6, 10, 6)

        log_group = QGroupBox("Diagnostic Log")
        log_layout = QVBoxLayout()

        log_toolbar = QHBoxLayout()
        log_toolbar.addWidget(QLabel("Live event stream"))
        log_toolbar.addStretch()
        self.clear_log_btn = QToolButton()
        self.clear_log_btn.setText("Clear")
        self.clear_log_btn.clicked.connect(self._clear_log)
        self.save_log_btn = QToolButton()
        self.save_log_btn.setText("Save…")
        self.save_log_btn.clicked.connect(self._save_log)
        log_toolbar.addWidget(self.clear_log_btn)
        log_toolbar.addWidget(self.save_log_btn)
        log_layout.addLayout(log_toolbar)

        self.log_panel = QTextEdit()
        self.log_panel.setReadOnly(True)
        self.log_panel.setMinimumHeight(140)
        self.log_panel.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        log_layout.addWidget(self.log_panel)
        log_group.setLayout(log_layout)
        bottom_layout.addWidget(log_group, stretch=3)

        side_group = QGroupBox("Network Traffic")
        side_layout = QVBoxLayout()
        self.throughput_graph = ThroughputGraphWidget()
        side_layout.addWidget(self.throughput_graph)

        export_row = QHBoxLayout()
        self.export_json_btn = QPushButton("Export JSON")
        self.export_json_btn.clicked.connect(self.export_json)
        self.export_pdf_btn = QPushButton("Export PDF")
        self.export_pdf_btn.clicked.connect(self.export_pdf)
        export_row.addWidget(self.export_json_btn)
        export_row.addWidget(self.export_pdf_btn)
        side_layout.addLayout(export_row)

        side_group.setLayout(side_layout)
        bottom_layout.addWidget(side_group, stretch=2)

        splitter.addWidget(bottom_widget)
        splitter.setStretchFactor(0, 4)
        splitter.setStretchFactor(1, 2)

        root_layout.addWidget(splitter, stretch=1)

        # Footer watermark
        footer = QLabel(APP_FOOTER)
        footer.setObjectName("footer")
        footer.setAlignment(Qt.AlignCenter)
        root_layout.addWidget(footer)

        # Status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage(f"{APP_TITLE}  |  {APP_FOOTER}")

    def _on_hosts_updated(self, hosts):
        self.all_export_data["discovery"] = hosts

    def _on_status_changed(self, label, color_hex):
        self.status_indicator.setText(f"●  {label}")
        self.status_indicator.setStyleSheet(
            f"color:{color_hex}; font-weight:700; font-size:11pt; background-color:transparent;"
        )
        self.status_bar.showMessage(f"{APP_TITLE}  |  Status: {label}  |  {APP_FOOTER}")

    LOG_ICONS = {"INFO": "ℹ", "SUCCESS": "✔", "WARN": "⚠", "ERROR": "✖"}
    MAX_LOG_BLOCKS = 500  # trim old lines so the log stays fast during long sessions

    def _append_log(self, text, level):
        colors_map = {
            "INFO": "#58a6ff",
            "SUCCESS": "#39d353",
            "WARN": "#d29922",
            "ERROR": "#f85149",
        }
        color = colors_map.get(level, "#c9d1d9")
        icon = self.LOG_ICONS.get(level, "•")
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_panel.append(
            f'<span style="color:#8b949e;">[{timestamp}]</span> '
            f'<span style="color:{color}; font-weight:700;">{icon} [{level:<7}]</span> '
            f'<span style="color:#c9d1d9;">{text}</span>'
        )
        self.log_panel.moveCursor(QTextCursor.End)

        # Keep the log bounded so very long sessions stay smooth.
        doc = self.log_panel.document()
        if doc.blockCount() > self.MAX_LOG_BLOCKS:
            cursor = QTextCursor(doc)
            cursor.movePosition(QTextCursor.Start)
            excess = doc.blockCount() - self.MAX_LOG_BLOCKS
            cursor.movePosition(QTextCursor.Down, QTextCursor.KeepAnchor, excess)
            cursor.removeSelectedText()

    def _clear_log(self):
        self.log_panel.clear()
        LOGGER.log("Log cleared.", "INFO")

    def _save_log(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Diagnostic Log", "audit_log.txt", "Text Files (*.txt)"
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.log_panel.toPlainText())
            LOGGER.log(f"Log saved to {path}", "SUCCESS")
        except Exception as e:
            LOGGER.log(f"Failed to save log: {e}", "ERROR")

    def _gather_export_data(self):
        self.all_export_data["discovery"] = self.discovery_tab.discovered_hosts
        self.all_export_data["onvif_devices"] = self.discovery_tab.onvif_devices
        self.all_export_data["rtsp_checks"] = self.rtsp_tab.path_results
        self.all_export_data["encryption_checks"] = self.rtsp_tab.encryption_results
        self.all_export_data["auth_tests"] = self.auth_tab.test_log
        self.all_export_data["isolation_actions"] = self.incident_tab.action_log
        self.all_export_data["exported_at"] = datetime.now().isoformat()
        self.all_export_data["tool"] = APP_TITLE
        self.all_export_data["footer"] = APP_FOOTER
        return self.all_export_data

    def export_json(self):
        data = self._gather_export_data()
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Diagnostic Report (JSON)", "audit_report.json", "JSON Files (*.json)"
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            LOGGER.log(f"JSON report exported to {path}", "SUCCESS")
            QMessageBox.information(self, "Export Complete", f"Report saved to:\n{path}")
        except Exception as e:
            LOGGER.log(f"JSON export failed: {e}", "ERROR")
            QMessageBox.critical(self, "Export Failed", str(e))

    def export_pdf(self):
        if not REPORTLAB_AVAILABLE:
            QMessageBox.warning(
                self, "ReportLab Missing",
                "Install reportlab to enable PDF export:\n\npip install reportlab"
            )
            return
        data = self._gather_export_data()
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Diagnostic Report (PDF)", "audit_report.pdf", "PDF Files (*.pdf)"
        )
        if not path:
            return
        try:
            self._write_pdf(path, data)
            LOGGER.log(f"PDF report exported to {path}", "SUCCESS")
            QMessageBox.information(self, "Export Complete", f"Report saved to:\n{path}")
        except Exception as e:
            LOGGER.log(f"PDF export failed: {e}", "ERROR")
            QMessageBox.critical(self, "Export Failed", str(e))

    def _pdf_table(self, table_data, styles_table=None):
        t = Table(table_data, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#161b22")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ]))
        return t

    def _write_pdf(self, path, data):
        doc = SimpleDocTemplate(path, pagesize=A4)
        styles = getSampleStyleSheet()
        elements = []

        elements.append(Paragraph(APP_TITLE, styles["Title"]))
        elements.append(Paragraph(f"Generated: {data.get('exported_at', '')}", styles["Normal"]))
        elements.append(Spacer(1, 14))

        # Discovery section
        elements.append(Paragraph("Network Discovery Results", styles["Heading2"]))
        disc = data.get("discovery", [])
        if disc:
            table_data = [["IP", "Hostname", "Ports", "Services", "Time"]]
            for h in disc:
                table_data.append([
                    h.get("ip", ""), h.get("hostname", ""),
                    ", ".join(str(p) for p in h.get("ports", [])),
                    h.get("services", ""), h.get("timestamp", "")
                ])
            elements.append(self._pdf_table(table_data))
        else:
            elements.append(Paragraph("No discovery data.", styles["Normal"]))
        elements.append(Spacer(1, 16))

        # ONVIF section
        elements.append(Paragraph("ONVIF WS-Discovery Results", styles["Heading2"]))
        onvif = data.get("onvif_devices", [])
        if onvif:
            table_data = [["IP", "XAddrs", "Manufacturer/Model Hint", "Time"]]
            for d in onvif:
                table_data.append([d.get("ip", ""), d.get("xaddrs", ""), d.get("hint", ""), d.get("timestamp", "")])
            elements.append(self._pdf_table(table_data))
        else:
            elements.append(Paragraph("No ONVIF devices discovered.", styles["Normal"]))
        elements.append(Spacer(1, 16))

        # RTSP section
        elements.append(Paragraph("RTSP Path Verification", styles["Heading2"]))
        rtsp = data.get("rtsp_checks", [])
        if rtsp:
            table_data = [["Path", "Status", "Detail"]]
            for r in rtsp:
                table_data.append([r.get("path", ""), r.get("status", ""), r.get("detail", "")])
            elements.append(self._pdf_table(table_data))
        else:
            elements.append(Paragraph("No RTSP audit data.", styles["Normal"]))
        elements.append(Spacer(1, 16))

        # Encryption section
        elements.append(Paragraph("RTSP Encryption Assessment", styles["Heading2"]))
        enc = data.get("encryption_checks", [])
        if enc:
            table_data = [["IP", "Plaintext Port Open", "TLS/RTSPS Available", "Verdict"]]
            for e in enc:
                table_data.append([
                    e.get("ip", ""), str(e.get("plaintext_open", "")),
                    str(e.get("tls_available", "")), e.get("verdict", "")
                ])
            elements.append(self._pdf_table(table_data))
        else:
            elements.append(Paragraph("No encryption assessment data.", styles["Normal"]))
        elements.append(Spacer(1, 16))

        # Auth section
        elements.append(Paragraph("Manual Authentication Tests", styles["Heading2"]))
        auth = data.get("auth_tests", [])
        if auth:
            table_data = [["Time", "IP", "Service", "Username", "Result", "Detail"]]
            for a in auth:
                table_data.append([
                    a.get("timestamp", ""), a.get("ip", ""), a.get("service", ""),
                    a.get("username", ""), a.get("result", ""), a.get("detail", "")
                ])
            elements.append(self._pdf_table(table_data))
        else:
            elements.append(Paragraph("No authentication test data.", styles["Normal"]))
        elements.append(Spacer(1, 16))

        # Incident response section
        elements.append(Paragraph("Incident Response / Isolation Actions", styles["Heading2"]))
        iso = data.get("isolation_actions", [])
        if iso:
            table_data = [["Time", "IP", "Action", "Command", "Success"]]
            for a in iso:
                table_data.append([
                    a.get("timestamp", ""), a.get("ip", ""), a.get("action", ""),
                    a.get("command", ""), str(a.get("success", ""))
                ])
            elements.append(self._pdf_table(table_data))
        else:
            elements.append(Paragraph("No isolation actions taken.", styles["Normal"]))
        elements.append(Spacer(1, 20))

        elements.append(Paragraph(APP_FOOTER, styles["Italic"]))
        doc.build(elements)

    def closeEvent(self, event):
        """Ensure all worker threads are stopped cleanly before exit."""
        worker_sources = [
            ("scanner", self.discovery_tab),
            ("onvif_worker", self.discovery_tab),
            ("checker", self.rtsp_tab),
            ("preview_worker", self.rtsp_tab),
            ("worker", self.auth_tab),
            ("exec_worker", self.incident_tab),
        ]
        for worker_attr, tab in worker_sources:
            worker = getattr(tab, worker_attr, None)
            if worker is not None and worker.isRunning():
                if hasattr(worker, "stop"):
                    worker.stop()
                worker.wait(2000)
        self.matrix_bg.timer.stop()
        event.accept()


# ====================================================================
#  ENTRY POINT
# ====================================================================
def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setStyleSheet(DARK_QSS)
    app.setApplicationName(APP_TITLE)

    window = MainWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
