#!/usr/bin/env python3
"""
tcpSentinel — Real-time network threat detection powered by tcpdump.

Detects reverse shells, brute-force attacks, C2 beaconing, data exfiltration,
port scanning, and other suspicious network activity on Linux systems.

Requires: Python 3.11+, tcpdump, root privileges.
Author : Un4G173N
License: MIT
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import logging
import math
import os
import pathlib
import re
import signal
import subprocess
import sys
import textwrap
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Optional imports — degrade gracefully
# ---------------------------------------------------------------------------
try:
    import yaml  # type: ignore[import-untyped]
except ImportError:
    yaml = None  # type: ignore[assignment]

try:
    from colorama import Fore, Style, init as colorama_init  # type: ignore[import-untyped]

    colorama_init(autoreset=True)
except ImportError:
    # Provide no-op colour stubs so the rest of the code works without colorama
    class _NoColor:
        def __getattr__(self, _: str) -> str:
            return ""

    Fore = Style = _NoColor()  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
APP_NAME = "tcpsentinel"
VERSION = "1.0.0"
DEFAULT_CONFIG_PATH = pathlib.Path("/etc/tcpsentinel/config.yaml")
FALLBACK_CONFIG_PATH = pathlib.Path("config.yaml")
LOG_DIR = pathlib.Path("/var/log/tcpsentinel")
ALERT_LOG = LOG_DIR / "alerts.log"
PID_FILE = pathlib.Path(f"/run/{APP_NAME}.pid")
PRIVILEGE_DROP_UID = 65534  # nobody


# ---------------------------------------------------------------------------
# Enums & Data Classes
# ---------------------------------------------------------------------------
class Severity(Enum):
    LOW = auto()
    MEDIUM = auto()
    HIGH = auto()
    CRITICAL = auto()

    def colour(self) -> str:
        return {
            Severity.LOW: Fore.CYAN,
            Severity.MEDIUM: Fore.YELLOW,
            Severity.HIGH: Fore.RED,
            Severity.CRITICAL: Fore.RED + Style.BRIGHT,
        }[self]

    def label(self) -> str:
        return self.name


class ThreatCategory(Enum):
    REVERSE_SHELL = "Reverse Shell"
    BRUTE_FORCE = "Brute-Force Attempt"
    PORT_SCAN = "Port Scan"
    C2_BEACON = "C2 / Beaconing"
    DATA_EXFIL = "Data Exfiltration"
    SUSPICIOUS = "Suspicious Activity"


@dataclass
class PacketInfo:
    """Parsed representation of a single tcpdump packet."""

    timestamp: str = ""
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 0
    protocol: str = "TCP"
    flags: str = ""
    length: int = 0
    payload_hex: str = ""
    payload_ascii: str = ""
    raw_lines: list[str] = field(default_factory=list)


@dataclass
class Alert:
    """Represents a single security alert."""

    timestamp: str
    category: ThreatCategory
    severity: Severity
    src: str
    dst: str
    protocol: str
    matched_pattern: str
    payload_snippet: str
    details: str = ""

    def as_dict(self) -> dict[str, str]:
        return {
            "timestamp": self.timestamp,
            "category": self.category.value,
            "severity": self.severity.label(),
            "src": self.src,
            "dst": self.dst,
            "protocol": self.protocol,
            "matched_pattern": self.matched_pattern,
            "payload_snippet": self.payload_snippet[:200],
            "details": self.details,
        }


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
_DEFAULT_CONFIG: dict[str, Any] = {
    "interface": "any",
    "snaplen": 0,
    "bpf_filter": "",
    "whitelist_ips": ["127.0.0.1", "::1"],
    "whitelist_ports": [],
    "ignore_src_ips": [],
    "ignore_dst_ips": [],
    "ignore_dst_ports": [],
    "reverse_shell_signatures": [
        r"/bin/(?:ba)?sh\s+-i",
        r"sh\s+-i\s+>(?:&|\s)/dev/tcp/",
        r"/dev/tcp/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d+",
        r"nc(?:at)?\s+.*-e\s+/bin/(?:ba)?sh",
        r"nc(?:at)?\s+.*-c\s+/bin/(?:ba)?sh",
        r"ncat\s+.*--(?:exec|sh-exec)",
        r"socat\s+.*(?:exec|pty|stdin)",
        r"openssl\s+s_client\s+.*-connect",
        r"mkfifo\s+/tmp/",
        r"(?:python|python3|perl|ruby|php)\s+-(?:e|c)\s+.*(?:socket|reverse|connect|exec|system)",
        r"import\s+(?:socket|subprocess|os).*connect",
        r"exec\s+\d+<>/dev/tcp/",
        r"bash\s+-c\s+.*(?:exec|/dev/tcp|socket)",
        r"powershell.*-e(?:nc(?:odedcommand)?)?",
        r"certutil.*-urlcache",
        r"msfvenom|meterpreter|metasploit",
        r"pty\.spawn",
        r"subprocess\.call.*shell\s*=\s*True",
        r"os\.(?:system|popen|exec)",
        r"perl\s+-MIO::Socket",
        r"ruby\s+-rsocket",
        r"php\s+-r\s+.*fsockopen",
        r"lua.*socket\.tcp",
        r"telnet\s+\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
        r"wget\s+.*-O\s*-\s*\|",
        r"curl\s+.*\|\s*(?:ba)?sh",
    ],
    "custom_signatures": [],
    "c2_beacon_interval_seconds": 60,
    "c2_beacon_tolerance": 0.15,
    "c2_min_beacon_count": 5,
    "exfil_threshold_bytes": 10_000_000,
    "exfil_window_seconds": 60,
    "bruteforce_threshold": 10,
    "bruteforce_window_seconds": 60,
    "portscan_threshold": 15,
    "portscan_window_seconds": 10,
    "high_port_min": 1024,
    "entropy_threshold": 4.5,
    "interactive_shell_max_payload": 120,
    "interactive_shell_min_packets": 8,
    "interactive_shell_window_seconds": 15,
    "notifications": {
        "desktop": True,
        "telegram": {
            "enabled": False,
            "bot_token": "YOUR_BOT_TOKEN",
            "chat_id": "YOUR_CHAT_ID",
        },
        "email": {
            "enabled": False,
            "smtp_server": "smtp.example.com",
            "smtp_port": 587,
            "username": "alerts@example.com",
            "password": "YOUR_PASSWORD",
            "recipient": "admin@example.com",
        },
    },
    "log_max_payload_chars": 200,
    "alert_cooldown_seconds": 30,
    "drop_privileges": False,
}


def load_config(path: Optional[pathlib.Path] = None) -> dict[str, Any]:
    """Load YAML config, falling back to defaults for missing keys."""
    config = dict(_DEFAULT_CONFIG)

    candidates = [path, DEFAULT_CONFIG_PATH, FALLBACK_CONFIG_PATH]
    for candidate in candidates:
        if candidate and candidate.exists():
            if yaml is None:
                print(
                    f"{Fore.YELLOW}[!] pyyaml not installed — using built-in defaults.{Style.RESET_ALL}"
                )
                break
            with open(candidate, "r", encoding="utf-8") as fh:
                user = yaml.safe_load(fh) or {}
            # Merge – one level deep for nested dicts
            for key, val in user.items():
                if isinstance(val, dict) and isinstance(config.get(key), dict):
                    config[key] = {**config[key], **val}
                else:
                    config[key] = val
            print(f"[*] Loaded config from {candidate}")
            break
    else:
        print(f"[*] No config file found — using built-in defaults.")

    return config


# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------
def setup_logging() -> logging.Logger:
    """Configure the alert file logger."""
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(APP_NAME)
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.FileHandler(ALERT_LOG, encoding="utf-8")
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(message)s", datefmt="%Y-%m-%dT%H:%M:%S")
        )
        logger.addHandler(handler)
    return logger


# ---------------------------------------------------------------------------
# Notification helpers
# ---------------------------------------------------------------------------
def notify_desktop(alert: Alert) -> None:
    """Send a desktop notification via notify-send (best-effort)."""
    try:
        summary = f"⚠ {APP_NAME}: {alert.category.value}"
        body = (
            f"Severity: {alert.severity.label()}\n"
            f"{alert.src} → {alert.dst}\n"
            f"Pattern: {alert.matched_pattern[:80]}"
        )
        subprocess.Popen(
            ["notify-send", "-u", "critical", "-a", APP_NAME, summary, body],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        pass  # notify-send not installed


def notify_telegram(alert: Alert, cfg: dict[str, Any]) -> None:
    """Send alert to Telegram (placeholder-ready)."""
    tg = cfg.get("notifications", {}).get("telegram", {})
    if not tg.get("enabled"):
        return
    token = tg.get("bot_token", "")
    chat_id = tg.get("chat_id", "")
    if "YOUR_" in token or "YOUR_" in chat_id:
        return
    text = (
        f"🚨 *{APP_NAME}* — {alert.category.value}\n"
        f"Severity: `{alert.severity.label()}`\n"
        f"`{alert.src}` → `{alert.dst}`\n"
        f"Pattern: `{alert.matched_pattern[:80]}`\n"
        f"Payload: `{alert.payload_snippet[:100]}`"
    )
    try:
        import urllib.request

        url = f"https://api.telegram.org/bot{token}/sendMessage"
        data = json.dumps({"chat_id": chat_id, "text": text, "parse_mode": "Markdown"}).encode()
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5)
    except Exception:
        pass


def notify_email(alert: Alert, cfg: dict[str, Any]) -> None:
    """Send alert via email (placeholder-ready)."""
    em = cfg.get("notifications", {}).get("email", {})
    if not em.get("enabled"):
        return
    if "YOUR_" in em.get("password", "YOUR_"):
        return
    try:
        import smtplib
        from email.mime.text import MIMEText

        body = json.dumps(alert.as_dict(), indent=2)
        msg = MIMEText(body)
        msg["Subject"] = f"[{APP_NAME}] {alert.severity.label()}: {alert.category.value}"
        msg["From"] = em["username"]
        msg["To"] = em["recipient"]
        with smtplib.SMTP(em["smtp_server"], em["smtp_port"]) as srv:
            srv.starttls()
            srv.login(em["username"], em["password"])
            srv.send_message(msg)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Shannon entropy
# ---------------------------------------------------------------------------
def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of a byte sequence."""
    if not data:
        return 0.0
    freq: dict[int, int] = defaultdict(int)
    for b in data:
        freq[b] += 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


# ---------------------------------------------------------------------------
# Packet parser
# ---------------------------------------------------------------------------
# Regex for the header line of tcpdump -nn -q output, e.g.:
#   14:23:01.123456 IP 10.0.0.1.12345 > 10.0.0.2.80: tcp 52
#   14:23:01.123456 IP 10.0.0.1.12345 > 10.0.0.2.80: Flags [S], seq ...
_HEADER_RE = re.compile(
    r"^(?P<ts>[\d:.]+)\s+"
    r"IP6?\s+"
    r"(?P<src>[\da-fA-F.:]+)\.(?P<sp>\d+)\s+>\s+"
    r"(?P<dst>[\da-fA-F.:]+)\.(?P<dp>\d+):\s+"
    r"(?P<rest>.*)"
)

_FLAGS_RE = re.compile(r"Flags\s+\[(?P<flags>[^\]]+)\]")
_LENGTH_RE = re.compile(r"length\s+(?P<len>\d+)")

# Hex dump lines from -X:  0x0000:  4500 003c ...  E..<
_HEX_LINE_RE = re.compile(
    r"^\s+0x[0-9a-fA-F]+:\s+(?P<hex>(?:[0-9a-fA-F]{4}\s?)+)\s*(?P<ascii>.*)$"
)


def _parse_ipv6_addr(raw: str) -> tuple[str, str]:
    """
    Handle IPv6 addresses where tcpdump uses dots as separators.
    For IPv4 the last dot-separated token is the port.  For IPv6 the address
    contains colons so tcpdump still appends  .<port>.
    """
    # Already handled by the main regex for simple cases; this is a fallback.
    idx = raw.rfind(".")
    if idx == -1:
        return raw, "0"
    return raw[:idx], raw[idx + 1 :]


class PacketParser:
    """Stateful parser that assembles multi-line tcpdump output into PacketInfo objects."""

    def __init__(self) -> None:
        self._current: Optional[PacketInfo] = None

    def feed(self, line: str) -> Optional[PacketInfo]:
        """Feed one raw line.  Returns a complete PacketInfo when a new header starts."""
        completed: Optional[PacketInfo] = None

        header = _HEADER_RE.match(line)
        if header:
            # Emit previous packet if any
            completed = self._current
            pkt = PacketInfo()
            pkt.timestamp = header.group("ts")
            pkt.src_ip = header.group("src")
            pkt.src_port = int(header.group("sp"))
            pkt.dst_ip = header.group("dst")
            pkt.dst_port = int(header.group("dp"))
            rest = header.group("rest")

            fm = _FLAGS_RE.search(rest)
            if fm:
                pkt.flags = fm.group("flags")

            lm = _LENGTH_RE.search(rest)
            if lm:
                pkt.length = int(lm.group("len"))

            if "UDP" in rest or "udp" in rest:
                pkt.protocol = "UDP"
            elif "ICMP" in rest or "icmp" in rest:
                pkt.protocol = "ICMP"
            else:
                pkt.protocol = "TCP"

            pkt.raw_lines.append(line)
            self._current = pkt
        elif self._current is not None:
            # Try to parse hex dump line
            hm = _HEX_LINE_RE.match(line)
            if hm:
                self._current.payload_hex += hm.group("hex").replace(" ", "")
                self._current.payload_ascii += hm.group("ascii")
            self._current.raw_lines.append(line)

        return completed

    def flush(self) -> Optional[PacketInfo]:
        """Return any buffered packet."""
        pkt = self._current
        self._current = None
        return pkt


# ---------------------------------------------------------------------------
# Detection Engine
# ---------------------------------------------------------------------------
class DetectionEngine:
    """Stateful detection engine that inspects packets for threats."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.cfg = config
        self._compile_signatures()

        # --- State tracking ---
        # Brute-force: {src_ip -> [(timestamp, dst_port)]}
        self._auth_attempts: dict[str, list[tuple[float, int]]] = defaultdict(list)
        # Port scan: {src_ip -> set(dst_port)}  with window
        self._scan_tracker: dict[str, list[tuple[float, int]]] = defaultdict(list)
        # Beaconing: {(src_ip, dst_ip, dst_port) -> [timestamps]}
        self._beacon_tracker: dict[tuple[str, str, int], list[float]] = defaultdict(list)
        # Exfil: {(src_ip, dst_ip) -> [(timestamp, bytes)]}
        self._exfil_tracker: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(list)
        # Interactive shell: {(src,dst) pair -> [(ts, length, direction_bit)]}
        self._interactive_tracker: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(
            list
        )
        # Cooldown: {alert_key -> last_alert_ts}
        self._cooldowns: dict[str, float] = {}

        self._lock = threading.Lock()

    # ---- Signature compilation ----
    def _compile_signatures(self) -> None:
        raw = self.cfg.get("reverse_shell_signatures", []) + self.cfg.get(
            "custom_signatures", []
        )
        self._shell_patterns: list[re.Pattern[str]] = []
        for pat in raw:
            try:
                self._shell_patterns.append(re.compile(pat, re.IGNORECASE))
            except re.error as exc:
                print(f"{Fore.YELLOW}[!] Bad regex skipped: {pat!r} ({exc}){Style.RESET_ALL}")

    def reload(self, config: dict[str, Any]) -> None:
        self.cfg = config
        self._compile_signatures()

    # ---- Helpers ----
    def _now(self) -> float:
        return time.time()

    def _is_whitelisted(self, pkt: PacketInfo) -> bool:
        wl_ips = set(self.cfg.get("whitelist_ips", []))
        wl_ports = set(self.cfg.get("whitelist_ports", []))
        ign_src = set(self.cfg.get("ignore_src_ips", []))
        ign_dst = set(self.cfg.get("ignore_dst_ips", []))
        ign_dp = set(self.cfg.get("ignore_dst_ports", []))

        if pkt.src_ip in wl_ips and pkt.dst_ip in wl_ips:
            return True
        if pkt.src_ip in ign_src or pkt.dst_ip in ign_dst:
            return True
        if pkt.dst_port in ign_dp or pkt.src_port in wl_ports or pkt.dst_port in wl_ports:
            return True
        return False

    def _cooled_down(self, key: str) -> bool:
        """Return True if this alert key is still in cooldown (should be suppressed)."""
        now = self._now()
        cd = self.cfg.get("alert_cooldown_seconds", 30)
        last = self._cooldowns.get(key, 0.0)
        if now - last < cd:
            return True
        self._cooldowns[key] = now
        return False

    def _prune_window(
        self, lst: list[tuple[float, int]], window: float
    ) -> list[tuple[float, int]]:
        cutoff = self._now() - window
        return [(ts, v) for ts, v in lst if ts >= cutoff]

    def _decode_payload(self, pkt: PacketInfo) -> str:
        """Best-effort ASCII representation of payload for signature matching."""
        text = pkt.payload_ascii
        # Also try hex -> ASCII
        if pkt.payload_hex:
            try:
                raw = bytes.fromhex(pkt.payload_hex)
                text += raw.decode("ascii", errors="replace")
            except ValueError:
                pass
        return text

    def _try_base64_decode(self, text: str) -> str:
        """Attempt to find and decode Base64-encoded payloads."""
        b64_re = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
        decoded_parts: list[str] = []
        for match in b64_re.finditer(text):
            try:
                raw = base64.b64decode(match.group(), validate=True)
                decoded_parts.append(raw.decode("utf-8", errors="replace"))
            except Exception:
                pass
        return " ".join(decoded_parts)

    # ---- Core detection methods ----
    def inspect(self, pkt: PacketInfo) -> list[Alert]:
        """Run all detectors on a packet.  Returns list of alerts (usually 0 or 1)."""
        if self._is_whitelisted(pkt):
            return []

        alerts: list[Alert] = []
        ts_str = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        src = f"{pkt.src_ip}:{pkt.src_port}"
        dst = f"{pkt.dst_ip}:{pkt.dst_port}"

        with self._lock:
            # 1. Signature-based reverse shell detection
            a = self._check_signatures(pkt, ts_str, src, dst)
            if a:
                alerts.append(a)

            # 2. Heuristic interactive-shell detection (bidirectional tiny packets on high port)
            a = self._check_interactive_shell(pkt, ts_str, src, dst)
            if a:
                alerts.append(a)

            # 3. Brute-force detection
            a = self._check_bruteforce(pkt, ts_str, src, dst)
            if a:
                alerts.append(a)

            # 4. Port scan detection
            a = self._check_portscan(pkt, ts_str, src, dst)
            if a:
                alerts.append(a)

            # 5. C2 beaconing
            a = self._check_beacon(pkt, ts_str, src, dst)
            if a:
                alerts.append(a)

            # 6. Data exfiltration
            a = self._check_exfil(pkt, ts_str, src, dst)
            if a:
                alerts.append(a)

            # 7. High-entropy payload on non-TLS port
            a = self._check_entropy(pkt, ts_str, src, dst)
            if a:
                alerts.append(a)

        return alerts

    def _check_signatures(
        self, pkt: PacketInfo, ts: str, src: str, dst: str
    ) -> Optional[Alert]:
        payload = self._decode_payload(pkt)
        # Also check base64-decoded version
        decoded_b64 = self._try_base64_decode(payload)
        combined = payload + " " + decoded_b64

        for pat in self._shell_patterns:
            m = pat.search(combined)
            if m:
                key = f"sig:{pkt.src_ip}-{pkt.dst_ip}-{pat.pattern[:30]}"
                if self._cooled_down(key):
                    return None
                snippet = combined[max(0, m.start() - 20) : m.end() + 20]
                return Alert(
                    timestamp=ts,
                    category=ThreatCategory.REVERSE_SHELL,
                    severity=Severity.CRITICAL,
                    src=src,
                    dst=dst,
                    protocol=pkt.protocol,
                    matched_pattern=pat.pattern,
                    payload_snippet=snippet,
                    details=f"Matched at offset {m.start()}; decoded_b64={'yes' if decoded_b64 else 'no'}",
                )
        return None

    def _check_interactive_shell(
        self, pkt: PacketInfo, ts: str, src: str, dst: str
    ) -> Optional[Alert]:
        """Detect tiny bidirectional traffic on high ports — hallmark of an active reverse shell."""
        high_port_min = self.cfg.get("high_port_min", 1024)
        max_payload = self.cfg.get("interactive_shell_max_payload", 120)
        min_pkts = self.cfg.get("interactive_shell_min_packets", 8)
        window = self.cfg.get("interactive_shell_window_seconds", 15)

        if pkt.src_port < high_port_min and pkt.dst_port < high_port_min:
            return None
        if pkt.length > max_payload or pkt.length == 0:
            return None

        # Normalise pair key so both directions map to same bucket
        pair = tuple(sorted([f"{pkt.src_ip}:{pkt.src_port}", f"{pkt.dst_ip}:{pkt.dst_port}"]))
        now = self._now()
        lst = self._interactive_tracker[pair]
        lst.append((now, pkt.length))
        # Prune
        self._interactive_tracker[pair] = [(t, l) for t, l in lst if now - t < window]
        current = self._interactive_tracker[pair]

        if len(current) >= min_pkts:
            key = f"interactive:{pair}"
            if self._cooled_down(key):
                return None
            return Alert(
                timestamp=ts,
                category=ThreatCategory.REVERSE_SHELL,
                severity=Severity.HIGH,
                src=src,
                dst=dst,
                protocol=pkt.protocol,
                matched_pattern="Bidirectional interactive traffic on high port",
                payload_snippet=f"{len(current)} small packets in {window}s window",
                details=f"Avg size: {sum(l for _, l in current) / len(current):.0f}B",
            )
        return None

    def _check_bruteforce(
        self, pkt: PacketInfo, ts: str, src: str, dst: str
    ) -> Optional[Alert]:
        auth_ports = {22, 21, 3389, 5900, 3306, 5432, 23, 110, 143, 993, 995, 25, 587}
        if pkt.dst_port not in auth_ports:
            return None
        # Only count SYN packets (new connections) to avoid inflating on data exchange
        if "S" not in pkt.flags:
            return None

        window = self.cfg.get("bruteforce_window_seconds", 60)
        threshold = self.cfg.get("bruteforce_threshold", 10)

        now = self._now()
        lst = self._auth_attempts[pkt.src_ip]
        lst.append((now, pkt.dst_port))
        self._auth_attempts[pkt.src_ip] = self._prune_window(lst, window)

        if len(self._auth_attempts[pkt.src_ip]) >= threshold:
            key = f"brute:{pkt.src_ip}:{pkt.dst_port}"
            if self._cooled_down(key):
                return None
            return Alert(
                timestamp=ts,
                category=ThreatCategory.BRUTE_FORCE,
                severity=Severity.HIGH,
                src=src,
                dst=dst,
                protocol=pkt.protocol,
                matched_pattern=f"{len(self._auth_attempts[pkt.src_ip])} SYN packets to auth port in {window}s",
                payload_snippet="",
                details=f"Target port: {pkt.dst_port}",
            )
        return None

    def _check_portscan(
        self, pkt: PacketInfo, ts: str, src: str, dst: str
    ) -> Optional[Alert]:
        if "S" not in pkt.flags or pkt.flags.replace("S", "").replace(".", "").strip():
            # Only pure SYN (S or S.) — not SYN-ACK
            if "S" not in pkt.flags:
                return None

        window = self.cfg.get("portscan_window_seconds", 10)
        threshold = self.cfg.get("portscan_threshold", 15)

        now = self._now()
        lst = self._scan_tracker[pkt.src_ip]
        lst.append((now, pkt.dst_port))
        self._scan_tracker[pkt.src_ip] = self._prune_window(lst, window)

        unique_ports = len({p for _, p in self._scan_tracker[pkt.src_ip]})
        if unique_ports >= threshold:
            key = f"scan:{pkt.src_ip}"
            if self._cooled_down(key):
                return None
            return Alert(
                timestamp=ts,
                category=ThreatCategory.PORT_SCAN,
                severity=Severity.MEDIUM,
                src=src,
                dst=dst,
                protocol=pkt.protocol,
                matched_pattern=f"{unique_ports} unique ports from {pkt.src_ip} in {window}s",
                payload_snippet="",
            )
        return None

    def _check_beacon(
        self, pkt: PacketInfo, ts: str, src: str, dst: str
    ) -> Optional[Alert]:
        """Detect periodic outbound connections (C2 beaconing)."""
        if pkt.dst_port in {80, 443, 53}:
            return None  # Skip very common ports to reduce noise
        if "S" not in pkt.flags:
            return None

        interval = self.cfg.get("c2_beacon_interval_seconds", 60)
        tolerance = self.cfg.get("c2_beacon_tolerance", 0.15)
        min_count = self.cfg.get("c2_min_beacon_count", 5)

        bkey = (pkt.src_ip, pkt.dst_ip, pkt.dst_port)
        now = self._now()
        self._beacon_tracker[bkey].append(now)
        # Keep last 20 entries
        self._beacon_tracker[bkey] = self._beacon_tracker[bkey][-20:]
        timestamps = self._beacon_tracker[bkey]

        if len(timestamps) < min_count:
            return None

        # Compute deltas and check regularity
        deltas = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
        if not deltas:
            return None
        avg_delta = sum(deltas) / len(deltas)
        if avg_delta < 5:
            return None  # Too fast — likely normal traffic
        # Check if most deltas are within tolerance of average
        conforming = sum(1 for d in deltas if abs(d - avg_delta) / avg_delta <= tolerance)
        if conforming / len(deltas) >= 0.7:
            key = f"beacon:{bkey}"
            if self._cooled_down(key):
                return None
            return Alert(
                timestamp=ts,
                category=ThreatCategory.C2_BEACON,
                severity=Severity.HIGH,
                src=src,
                dst=dst,
                protocol=pkt.protocol,
                matched_pattern=f"Periodic connection every ~{avg_delta:.1f}s ({conforming}/{len(deltas)} conforming)",
                payload_snippet="",
                details=f"Tracked {len(timestamps)} connections to {pkt.dst_ip}:{pkt.dst_port}",
            )
        return None

    def _check_exfil(
        self, pkt: PacketInfo, ts: str, src: str, dst: str
    ) -> Optional[Alert]:
        threshold = self.cfg.get("exfil_threshold_bytes", 10_000_000)
        window = self.cfg.get("exfil_window_seconds", 60)

        if pkt.length < 100:
            return None

        ekey = (pkt.src_ip, pkt.dst_ip)
        now = self._now()
        self._exfil_tracker[ekey].append((now, pkt.length))
        self._exfil_tracker[ekey] = self._prune_window(self._exfil_tracker[ekey], window)

        total = sum(sz for _, sz in self._exfil_tracker[ekey])
        if total >= threshold:
            key = f"exfil:{ekey}"
            if self._cooled_down(key):
                return None
            return Alert(
                timestamp=ts,
                category=ThreatCategory.DATA_EXFIL,
                severity=Severity.CRITICAL,
                src=src,
                dst=dst,
                protocol=pkt.protocol,
                matched_pattern=f"{total:,} bytes transferred to {pkt.dst_ip} in {window}s",
                payload_snippet="",
            )
        return None

    def _check_entropy(
        self, pkt: PacketInfo, ts: str, src: str, dst: str
    ) -> Optional[Alert]:
        """Flag high-entropy payloads on non-standard ports (possible encrypted C2)."""
        # Skip well-known encrypted ports
        if pkt.dst_port in {443, 993, 995, 465, 8443, 22} or pkt.src_port in {
            443, 993, 995, 465, 8443, 22,
        }:
            return None
        if not pkt.payload_hex or len(pkt.payload_hex) < 40:
            return None

        try:
            raw = bytes.fromhex(pkt.payload_hex)
        except ValueError:
            return None

        ent = shannon_entropy(raw)
        if ent >= self.cfg.get("entropy_threshold", 4.5):
            key = f"entropy:{pkt.src_ip}-{pkt.dst_ip}:{pkt.dst_port}"
            if self._cooled_down(key):
                return None
            return Alert(
                timestamp=ts,
                category=ThreatCategory.SUSPICIOUS,
                severity=Severity.MEDIUM,
                src=src,
                dst=dst,
                protocol=pkt.protocol,
                matched_pattern=f"High entropy payload ({ent:.2f} bits/byte) on port {pkt.dst_port}",
                payload_snippet=pkt.payload_ascii[:80],
            )
        return None


# ---------------------------------------------------------------------------
# Alert dispatcher
# ---------------------------------------------------------------------------
class AlertDispatcher:
    """Handles logging, console output, and notifications for alerts."""

    def __init__(self, config: dict[str, Any], logger: logging.Logger) -> None:
        self.cfg = config
        self.logger = logger
        self._stats: dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()

    def dispatch(self, alert: Alert) -> None:
        with self._lock:
            self._stats[alert.category.value] += 1
            self._stats["total"] += 1

        # 1. Console
        sev_colour = alert.severity.colour()
        print(
            f"\n{sev_colour}{'═' * 78}\n"
            f"  ⚠  ALERT: {alert.category.value}  |  Severity: {alert.severity.label()}\n"
            f"{'─' * 78}\n"
            f"  Time    : {alert.timestamp}\n"
            f"  Source  : {alert.src}\n"
            f"  Dest    : {alert.dst}\n"
            f"  Protocol: {alert.protocol}\n"
            f"  Pattern : {alert.matched_pattern}\n"
            f"  Payload : {alert.payload_snippet[:self.cfg.get('log_max_payload_chars', 200)]}\n"
            f"  Details : {alert.details}\n"
            f"{'═' * 78}{Style.RESET_ALL}\n"
        )

        # 2. File log
        self.logger.info(json.dumps(alert.as_dict()))

        # 3. Desktop notification
        if self.cfg.get("notifications", {}).get("desktop", True):
            notify_desktop(alert)

        # 4. Telegram
        notify_telegram(alert, self.cfg)

        # 5. Email
        notify_email(alert, self.cfg)

    def print_stats(self) -> None:
        print(f"\n{Fore.CYAN}{'─' * 40}")
        print(f"  Alert Statistics")
        print(f"{'─' * 40}")
        with self._lock:
            for cat, count in sorted(self._stats.items()):
                print(f"  {cat:.<30} {count}")
        print(f"{'─' * 40}{Style.RESET_ALL}")


# ---------------------------------------------------------------------------
# Main Sentinel process
# ---------------------------------------------------------------------------
class TcpSentinel:
    """Main orchestrator: launches tcpdump, feeds packets to the detection engine."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.cfg = config
        self.logger = setup_logging()
        self.parser = PacketParser()
        self.engine = DetectionEngine(config)
        self.dispatcher = AlertDispatcher(config, self.logger)
        self._tcpdump_proc: Optional[subprocess.Popen[str]] = None
        self._running = threading.Event()
        self._packets_processed = 0

    # ---- tcpdump management ----
    def _build_tcpdump_cmd(self) -> list[str]:
        iface = self.cfg.get("interface", "any")
        snaplen = self.cfg.get("snaplen", 0)
        cmd = [
            "tcpdump",
            "-i", str(iface),
            "-nn",             # No name/port resolution (speed + clarity)
            "-l",              # Line-buffered for real-time streaming
            "-X",              # Hex + ASCII payload dump
            "-s", str(snaplen),  # Capture full packets (0 = 262144)
            "-q",              # Quieter protocol output (cleaner parsing)
            "--immediate-mode",  # Immediately deliver packets (no OS buffering)
        ]
        bpf = self.cfg.get("bpf_filter", "").strip()
        if bpf:
            cmd.append(bpf)
        return cmd

    def _start_tcpdump(self) -> subprocess.Popen[str]:
        cmd = self._build_tcpdump_cmd()
        print(f"{Fore.GREEN}[+] Launching: {' '.join(cmd)}{Style.RESET_ALL}")
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,  # line-buffered
        )
        # Verify it started
        time.sleep(0.5)
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            print(f"{Fore.RED}[!] tcpdump failed to start: {stderr}{Style.RESET_ALL}")
            sys.exit(1)
        return proc

    # ---- Main loop ----
    def start(self) -> None:
        """Start the sentinel monitoring loop."""
        if os.geteuid() != 0:
            print(f"{Fore.RED}[!] tcpSentinel requires root privileges. Use sudo.{Style.RESET_ALL}")
            sys.exit(1)

        # Write PID file
        PID_FILE.write_text(str(os.getpid()))

        self._running.set()
        self._tcpdump_proc = self._start_tcpdump()

        print(
            f"{Fore.GREEN}"
            f"╔══════════════════════════════════════════════════════════╗\n"
            f"║  tcpSentinel v{VERSION} — Real-time Network Monitoring    ║\n"
            f"║  Interface: {self.cfg.get('interface', 'any'):<44}║\n"
            f"║  Signatures loaded: {len(self.engine._shell_patterns):<36}║\n"
            f"║  Alert log: {str(ALERT_LOG):<44}║\n"
            f"║  Press Ctrl+C to stop                                   ║\n"
            f"╚══════════════════════════════════════════════════════════╝"
            f"{Style.RESET_ALL}\n"
        )

        # Drop privileges for non-capture threads if configured
        if self.cfg.get("drop_privileges", False):
            self._drop_privileges()

        try:
            self._read_loop()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def _read_loop(self) -> None:
        assert self._tcpdump_proc is not None
        assert self._tcpdump_proc.stdout is not None

        for line in self._tcpdump_proc.stdout:
            if not self._running.is_set():
                break

            line = line.rstrip("\n")
            if not line:
                continue

            pkt = self.parser.feed(line)
            if pkt is not None:
                self._process_packet(pkt)
                self._packets_processed += 1

        # Flush last packet
        pkt = self.parser.flush()
        if pkt:
            self._process_packet(pkt)

    def _process_packet(self, pkt: PacketInfo) -> None:
        alerts = self.engine.inspect(pkt)
        for alert in alerts:
            self.dispatcher.dispatch(alert)

    def stop(self) -> None:
        """Gracefully shut down."""
        self._running.clear()
        if self._tcpdump_proc and self._tcpdump_proc.poll() is None:
            self._tcpdump_proc.terminate()
            try:
                self._tcpdump_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._tcpdump_proc.kill()
            print(f"\n{Fore.YELLOW}[*] tcpdump process terminated.{Style.RESET_ALL}")

        if PID_FILE.exists():
            PID_FILE.unlink(missing_ok=True)

        print(f"{Fore.CYAN}[*] Processed {self._packets_processed:,} packets.{Style.RESET_ALL}")
        self.dispatcher.print_stats()
        print(f"{Fore.GREEN}[*] tcpSentinel stopped cleanly.{Style.RESET_ALL}")

    def reload_config(self) -> None:
        """Hot-reload configuration."""
        new_cfg = load_config()
        self.cfg = new_cfg
        self.engine.reload(new_cfg)
        self.dispatcher.cfg = new_cfg
        print(f"{Fore.GREEN}[*] Configuration reloaded.{Style.RESET_ALL}")

    @staticmethod
    def _drop_privileges() -> None:
        """Drop to nobody — note: tcpdump itself still needs root."""
        try:
            os.setuid(PRIVILEGE_DROP_UID)
            print(f"{Fore.YELLOW}[*] Dropped privileges to UID {PRIVILEGE_DROP_UID}{Style.RESET_ALL}")
        except OSError:
            print(f"{Fore.YELLOW}[!] Could not drop privileges.{Style.RESET_ALL}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def cli_status() -> None:
    """Print daemon status."""
    if PID_FILE.exists():
        pid = PID_FILE.read_text().strip()
        # Check if process exists
        try:
            os.kill(int(pid), 0)
            print(f"{Fore.GREEN}[✓] tcpSentinel is running (PID {pid}){Style.RESET_ALL}")
        except (OSError, ValueError):
            print(f"{Fore.YELLOW}[?] PID file exists ({pid}) but process not found.{Style.RESET_ALL}")
    else:
        print(f"{Fore.RED}[✗] tcpSentinel is not running.{Style.RESET_ALL}")


def cli_stop() -> None:
    """Stop the daemon by sending SIGTERM."""
    if not PID_FILE.exists():
        print(f"{Fore.RED}[!] No PID file found — is tcpSentinel running?{Style.RESET_ALL}")
        return
    pid = int(PID_FILE.read_text().strip())
    try:
        os.kill(pid, signal.SIGTERM)
        print(f"{Fore.GREEN}[*] Sent SIGTERM to PID {pid}.{Style.RESET_ALL}")
    except OSError as e:
        print(f"{Fore.RED}[!] Could not signal PID {pid}: {e}{Style.RESET_ALL}")


def cli_tail(lines: int = 25) -> None:
    """Tail the alert log."""
    if not ALERT_LOG.exists():
        print(f"{Fore.YELLOW}[!] No alert log found at {ALERT_LOG}{Style.RESET_ALL}")
        return
    try:
        result = subprocess.run(
            ["tail", "-n", str(lines), str(ALERT_LOG)],
            capture_output=True, text=True,
        )
        print(result.stdout)
    except FileNotFoundError:
        # Fallback: pure Python
        with open(ALERT_LOG, "r") as f:
            all_lines = f.readlines()
            for ln in all_lines[-lines:]:
                print(ln.rstrip())


def main() -> None:
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description="tcpSentinel — Real-time network threat detection powered by tcpdump",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              sudo tcpsentinel start                  Start monitoring
              sudo tcpsentinel start -c /etc/tcpsentinel/config.yaml
              tcpsentinel status                      Check if running
              tcpsentinel tail                        View recent alerts
              tcpsentinel tail -n 50                  View last 50 alerts
              sudo tcpsentinel stop                   Stop the daemon
              sudo tcpsentinel reload                 Reload configuration
        """),
    )
    sub = parser.add_subparsers(dest="command", help="Command to run")

    p_start = sub.add_parser("start", help="Start monitoring")
    p_start.add_argument("-c", "--config", type=pathlib.Path, help="Path to config.yaml")

    sub.add_parser("stop", help="Stop the running daemon")
    sub.add_parser("status", help="Check daemon status")

    p_tail = sub.add_parser("tail", help="Tail alert log")
    p_tail.add_argument("-n", "--lines", type=int, default=25, help="Number of lines")

    p_reload = sub.add_parser("reload", help="Reload configuration (sends SIGHUP)")

    parser.add_argument("-v", "--version", action="version", version=f"{APP_NAME} {VERSION}")

    args = parser.parse_args()

    if args.command == "start":
        config = load_config(args.config)
        sentinel = TcpSentinel(config)

        # Register signal handlers
        def handle_term(signum: int, frame: Any) -> None:
            sentinel.stop()
            sys.exit(0)

        def handle_hup(signum: int, frame: Any) -> None:
            sentinel.reload_config()

        signal.signal(signal.SIGTERM, handle_term)
        signal.signal(signal.SIGINT, handle_term)
        signal.signal(signal.SIGHUP, handle_hup)

        sentinel.start()

    elif args.command == "stop":
        cli_stop()

    elif args.command == "status":
        cli_status()

    elif args.command == "tail":
        cli_tail(args.lines)

    elif args.command == "reload":
        if PID_FILE.exists():
            pid = int(PID_FILE.read_text().strip())
            try:
                os.kill(pid, signal.SIGHUP)
                print(f"{Fore.GREEN}[*] Sent SIGHUP to PID {pid} — config will reload.{Style.RESET_ALL}")
            except OSError as e:
                print(f"{Fore.RED}[!] Could not signal PID {pid}: {e}{Style.RESET_ALL}")
        else:
            print(f"{Fore.RED}[!] No running instance found.{Style.RESET_ALL}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()