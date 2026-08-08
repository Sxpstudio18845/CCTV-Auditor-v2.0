# JAWAD ABBASI Security Auditor v2.0

A dark-themed PyQt5 dashboard for **authorized** local-network CCTV / IP-camera
diagnostics: device discovery, RTSP path/stream verification, and a manual
(one-at-a-time) authentication checker.

> ⚠️ **Use only on networks and devices you own or have explicit written
> authorization to test.** Unauthorized scanning or access of computer
> systems is illegal in most jurisdictions.

## Features

| Tab | What it does |
|---|---|
| **Network Discovery** | Multithreaded subnet scan (default ports 80, 554, 8000, 8080, 8899), live results table with IP, hostname, open ports, detected services |
| **RTSP / ONVIF Audit** | Probes common RTSP stream paths via raw `DESCRIBE` requests to classify them as Available / Auth Required / Not Found / Unreachable; live preview panel (OpenCV) once you supply valid credentials for a verified stream |
| **Auth Tester** | Runs **one** credential pair at a time against a chosen IP/port/service (HTTP Basic or RTSP), logs the outcome, and includes a *read-only reference table* of publicly documented default manufacturer credentials for you to consult manually — it does **not** loop through credentials automatically |
| **Incident Response (SOC Mode)** | Generates host-based firewall isolation rules (iptables / ufw / Windows netsh) for a suspicious IP, with review-before-run confirmation, one-click revert, and an action log |
| **Settings** | Timeout, thread/concurrency control, port range, Matrix background toggle |
| **Export** | JSON and PDF diagnostic reports (PDF requires `reportlab`) |

## v2.1 refactor (window, branding, UX)

- **Window** - explicit `setMinimumSize(1080, 700)` alongside the default resizable/maximizable/minimizable `QMainWindow` behavior (no restrictive flags anywhere), so the layout stays usable across window sizes; expanding size policies on the log panel and throughput graph so panels stretch smoothly on resize.
- **Branding** - header title is "CCTV & IP-Camera Security Auditor v2.0"; "Developed by: Jawad Abbasi" now lives in the footer/credits line and the About panel in Settings, not the main header.
- **Logo slot** - drop a `logo.png` next to the script and it's picked up automatically in the top-left of the header; falls back to a clean shield badge if no logo file is present (no missing-asset errors).
- **Dynamic status pill** - a lightweight `StatusBus` (Qt signals) now drives the header status indicator in real time: READY / SCANNING / ONVIF PROBE / RTSP AUDIT / AUTH TEST / ISOLATING, updated directly by the worker threads as they run.
- **Real throughput graph** - the old static placeholder is now `ThroughputGraphWidget`, a `QPainter`-based rolling line chart fed by real scan-rate samples (hosts/sec) from the subnet scanner, with an idle heartbeat animation when nothing is running.
- **Log panel** - level icons (ℹ ✔ ⚠ ✖), Clear/Save-to-file buttons, and a 500-block cap so long sessions stay smooth.
- **Visual polish** - rounded tabs/buttons/inputs, and panel backgrounds switched to translucent `rgba()` so the faint matrix rain bleeds through subtly behind every panel (not just the gaps) while text stays fully opaque and readable.
- **More powerful scanning** - thread ceiling raised 300 → 500 with guidance in Settings on safe concurrency for typical LANs.

## v2.0 additions

- **Matrix rain background** - a lightweight `QPainter`/`QTimer` animation (~12 fps) layered behind the dashboard via `QStackedLayout.StackAll`. Data panels keep opaque backgrounds so tables/buttons stay fully readable; the effect shows through the margins.
- **ONVIF WS-Discovery** - sends a standard WS-Discovery UDP multicast probe (239.255.255.250:3702) and parses `ProbeMatch` responses to list responding devices' service addresses, then attempts an unauthenticated `GetDeviceInformation` SOAP call for manufacturer/model/firmware where the device allows it. This is passive, standards-based discovery - not a scanning/exploitation technique.
- **RTSP transport encryption check** - checks, per-stream, whether the server exposes plaintext RTSP (554) and/or RTSPS-over-TLS (322), and reports the TLS handshake result. **This replaces a "passive packet sniffer"**: capturing and inspecting the contents of other devices' live video streams on a shared network is a wiretapping/interception technique regardless of framing, so instead the tool does a protocol-level, connection-based check against a specific target you enter - functionally equivalent for the "is this stream encrypted?" question, without any traffic interception capability.
- **Incident Response tab** - generates copy/paste-ready `iptables`, `ufw`, or `netsh advfirewall` commands to block (and revert) a specific suspicious IP on the *local* machine running the app, with an optional guarded "Execute Locally" action (confirmation dialog, subprocess with timeout, full result logging). **ARP-based host isolation was intentionally not implemented** - forging ARP replies to knock a host off the network is mechanically the same technique used in ARP-spoofing/MITM attacks, so it doesn't belong in a tool meant to stay strictly defensive. For isolating *other* hosts on the network, use your router's or managed switch's port-isolation/VLAN/ACL features.

## Why authentication testing is manual, not automated

Automatically trying lists of default credentials against camera login
endpoints is a brute-force technique regardless of the stated intent — the
code behaves identically whether run by an authorized auditor or an
attacker. This tool instead makes each credential check a deliberate,
logged, single action, which is also better audit practice: it produces a
clear record of exactly what was tested, when, and against what target.

## Installation

```bash
pip install -r requirements.txt
```

`opencv-python` and `reportlab` are optional — the app detects their
absence at startup and disables only the related feature (stream preview /
PDF export) rather than failing to launch.

## Running

```bash
python jawad_security_auditor.py
```

## Notes on multithreading / stability

- The subnet scanner uses a `QThread` wrapping a `ThreadPoolExecutor`, so
  the GUI thread is never blocked; results stream into the table via Qt
  signals as they're found.
- Every long-running operation (scan, RTSP check, stream preview, auth
  test) runs on its own `QThread` with a cooperative `stop()` flag, and
  `MainWindow.closeEvent` waits for all active workers to stop cleanly on
  exit to prevent crashes.
- All network calls use explicit timeouts (configurable in Settings) and
  are wrapped in `try/except` so a single unreachable host can't hang or
  crash the app.

## Author

Jawad Abbasi — *Authorized Educational & Audit Tool*
