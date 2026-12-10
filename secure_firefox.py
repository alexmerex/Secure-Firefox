"""Secure Firefox Pro — One-click hardened, ephemeral Firefox session launcher.

Configures isolated temporary Firefox profiles with strict DNS-over-HTTPS (TRR Mode 3),
Encrypted Client Hello (ECH over TLS 1.3 & HTTP/3 QUIC), HTTPS-Only Mode, Total Cookie
Protection, WebRTC/ICE IP-leak prevention, and optional Cloudflare WARP tunnel routing.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence
from urllib.parse import urlsplit

__version__ = "2.0.0"

PROFILE_ROOT_DIRNAME = "SecureFirefoxProfiles"
PROFILE_DIR_PREFIX = "SecureFF_"
PROFILE_MARKER_FILENAME = ".secure_firefox_profile"

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
_PREF_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_FORBIDDEN_URL_CHARS = set("\"'\\`;")


@dataclass(frozen=True)
class DohProvider:
    key: str
    label: str
    uri: str
    bootstrap_ip: str


DOH_PROVIDERS: tuple[DohProvider, ...] = (
    DohProvider(
        key="cloudflare",
        label="Cloudflare (1.1.1.1)",
        uri="https://cloudflare-dns.com/dns-query",
        bootstrap_ip="1.1.1.1",
    ),
    DohProvider(
        key="quad9",
        label="Quad9 (9.9.9.9)",
        uri="https://dns.quad9.net/dns-query",
        bootstrap_ip="9.9.9.9",
    ),
    DohProvider(
        key="mullvad",
        label="Mullvad Privacy DNS (194.242.2.2)",
        uri="https://dns.mullvad.net/dns-query",
        bootstrap_ip="194.242.2.2",
    ),
    DohProvider(
        key="adguard",
        label="AdGuard DNS (94.140.14.14)",
        uri="https://dns.adguard-dns.com/dns-query",
        bootstrap_ip="94.140.14.14",
    ),
    DohProvider(
        key="google",
        label="Google Public DNS (8.8.8.8)",
        uri="https://dns.google/dns-query",
        bootstrap_ip="8.8.8.8",
    ),
)

DOH_PROVIDER_BY_KEY: dict[str, DohProvider] = {p.key: p for p in DOH_PROVIDERS}


def _subprocess_kwargs() -> dict[str, int]:
    """Suppress transient console window flashes when running GUI on Windows."""
    if sys.platform == "win32":
        flag = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if flag:
            return {"creationflags": flag}
    return {}


def discover_firefox_path() -> str:
    """Locate the Firefox executable across env overrides, standard paths, and PATH."""
    env_override = os.environ.get("SECURE_FIREFOX_BIN", "").strip()
    if env_override:
        return env_override

    candidates: list[Path] = []
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "")
        candidates.extend(
            [
                Path(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
                Path(r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe"),
            ]
        )
        if local_app:
            candidates.append(Path(local_app) / "Mozilla Firefox" / "firefox.exe")
    elif sys.platform == "darwin":
        candidates.append(Path("/Applications/Firefox.app/Contents/MacOS/firefox"))
    else:
        candidates.extend([Path("/usr/bin/firefox"), Path("/snap/bin/firefox")])

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    which_hit = shutil.which("firefox")
    if which_hit:
        return which_hit

    return str(candidates[0]) if candidates else "firefox"


def discover_warp_cli_path() -> str:
    """Locate Cloudflare warp-cli across env overrides, standard paths, and PATH."""
    env_override = os.environ.get("SECURE_FIREFOX_WARP_CLI", "").strip()
    if env_override:
        return env_override

    candidates: list[Path] = []
    if sys.platform == "win32":
        candidates.extend(
            [
                Path(r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe"),
                Path(r"C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe"),
            ]
        )
    elif sys.platform == "darwin":
        candidates.append(
            Path("/Applications/Cloudflare WARP.app/Contents/Resources/warp-cli")
        )
    else:
        candidates.extend([Path("/usr/bin/warp-cli"), Path("/usr/local/bin/warp-cli")])

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    which_hit = shutil.which("warp-cli")
    if which_hit:
        return which_hit

    return str(candidates[0]) if candidates else "warp-cli"


# Default discovered paths (can still be overridden in code or via constructor/env)
FIREFOX_PATH = discover_firefox_path()
WARP_CLI = discover_warp_cli_path()


def _is_valid_hostname(hostname: str) -> bool:
    if not hostname or len(hostname) > 253:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass

    labels = hostname.rstrip(".").split(".")
    if not labels or any(not _DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        return False
    # Reject all-numeric TLDs that were invalid IPv4 addresses
    if labels[-1].isdigit():
        return False
    return True


def validate_doh_url(url: str) -> str:
    """Validate a DNS-over-HTTPS endpoint URL and reject injection characters."""
    if not isinstance(url, str):
        raise ValueError("DoH URL must be a string.")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("DoH URL must not be empty.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("DoH URL must not contain whitespace or control characters.")
    if any(ch in _FORBIDDEN_URL_CHARS for ch in cleaned):
        raise ValueError("DoH URL contains forbidden characters.")

    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError("DoH URL must start with https://.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("DoH URL must not contain embedded credentials.")
    if not parsed.hostname or not _is_valid_hostname(parsed.hostname):
        raise ValueError("DoH URL must specify a valid domain or IP address.")

    # Accessing parsed.port validates the 0..65535 range; enforce 1..65535 if present
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("DoH URL port must be between 1 and 65535.")

    return cleaned


def validate_bootstrap_ip(ip_text: str | None) -> str | None:
    """Validate an optional IPv4/IPv6 bootstrap address for Firefox TRR."""
    if ip_text is None:
        return None
    cleaned = ip_text.strip()
    if not cleaned:
        return None
    return str(ipaddress.ip_address(cleaned))


def format_user_pref(name: str, value: bool | int | str) -> str:
    """Safely serialize a single Firefox user.js preference statement."""
    if not _PREF_NAME_RE.match(name):
        raise ValueError(f"Invalid Firefox preference name: {name!r}")
    if not isinstance(value, (bool, int, str)):
        raise TypeError(f"Unsupported preference value type: {type(value).__name__}")
    return f"user_pref({json.dumps(name)}, {json.dumps(value, ensure_ascii=False)});"


def _infer_ip_hostname(dns_url: str) -> str | None:
    host = urlsplit(dns_url).hostname
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def build_user_js(
    dns_url: str,
    bootstrap_ip: str | None = None,
    *,
    disable_webrtc: bool = True,
    strict_ech: bool = True,
    https_only: bool = True,
) -> str:
    """Generate a hardened, injection-safe Firefox user.js configuration."""
    validated_dns = validate_doh_url(dns_url)
    effective_bootstrap = validate_bootstrap_ip(bootstrap_ip) or _infer_ip_hostname(
        validated_dns
    )

    prefs: list[tuple[str, bool | int | str]] = [
        # --- DNS over HTTPS (Strict TRR Mode 3 — never leak to ISP DNS) ---
        ("network.trr.mode", 3),
        ("network.trr.uri", validated_dns),
    ]
    if effective_bootstrap:
        prefs.append(("network.trr.bootstrapAddress", effective_bootstrap))
    prefs.extend(
        [
            ("network.trr.wait-for-A-and-AAAA", True),
            # --- Encrypted Client Hello (ECH over TLS 1.3 & HTTP/3 QUIC) ---
            ("network.dns.echconfig.enabled", True),
            ("network.dns.http3_echconfig.enabled", True),
            ("network.dns.force_waiting_https_rr", True),
            ("network.dns.use_https_rr_as_altsvc", True),
            (
                "network.dns.echconfig.fallback_to_origin_when_all_failed",
                not strict_ech,
            ),
            ("network.http.http3.enable", True),
            # --- HTTPS-Only & Cross-Site Tracking / Cookie Isolation ---
            ("dom.security.https_only_mode", https_only),
            ("dom.security.https_only_mode_pbm", True),
            ("network.cookie.cookieBehavior", 5),
            ("privacy.trackingprotection.enabled", True),
            ("privacy.trackingprotection.socialtracking.enabled", True),
            ("network.http.referer.XOriginPolicy", 2),
            ("network.http.referer.XOriginTrimmingPolicy", 2),
            # --- Ephemeral Private Session & Cache/History Zero-Persistence ---
            ("browser.privatebrowsing.autostart", True),
            ("browser.cache.disk.enable", False),
            ("browser.cache.memory.enable", False),
            ("browser.cache.offline.enable", False),
            ("browser.sessionstore.privacy_level", 2),
            ("places.history.enabled", False),
            ("browser.formfill.enable", False),
            # --- WebRTC & ICE Local/Public IP Leak Prevention ---
            ("media.peerconnection.enabled", not disable_webrtc),
            ("media.peerconnection.ice.default_address_only", True),
            ("media.peerconnection.ice.no_host", disable_webrtc),
            ("media.peerconnection.ice.proxy_only_if_behind_proxy", True),
            # --- Speculative Connection, Prefetch & Beacon Suppression ---
            ("network.prefetch-next", False),
            ("network.dns.disablePrefetch", True),
            ("network.dns.disablePrefetchFromHTTPS", True),
            ("network.predictor.enabled", False),
            ("network.http.speculative-parallel-limit", 0),
            ("beacon.enabled", False),
            # --- Clean Ephemeral Startup (No Welcome Tabs or Telemetry Pings) ---
            ("browser.shell.checkDefaultBrowser", False),
            ("browser.startup.homepage_override.mstone", "ignore"),
            ("browser.aboutwelcome.enabled", False),
            ("datareporting.healthreport.uploadEnabled", False),
            ("datareporting.policy.dataSubmissionEnabled", False),
            ("toolkit.telemetry.enabled", False),
        ]
    )

    header = [
        "// Auto-generated by Secure Firefox Pro — Ephemeral Hardened Profile",
        "// Do not edit manually; this profile directory is removed on session exit.",
        "",
    ]
    body = [format_user_pref(k, v) for k, v in prefs]
    return "\n".join(header + body) + "\n"


def parse_warp_status(stdout: str, stderr: str = "", returncode: int = 0) -> str:
    """Parse `warp-cli status` JSON or plain-text output into a normalized state.

    Returns one of: 'connected', 'connecting', 'disconnected', 'unknown'.
    """
    raw = _ANSI_ESCAPE_RE.sub("", (stdout or "").strip())
    if not raw:
        return "unknown"

    if raw.startswith("{"):
        try:
            payload = json.loads(raw)
            if isinstance(payload, dict) and isinstance(payload.get("status"), str):
                token = payload["status"].strip().lower()
                if token == "connected":
                    return "connected"
                if token in {"connecting", "reconnecting"}:
                    return "connecting"
                if token.startswith("disconnect"):
                    return "disconnected"
        except json.JSONDecodeError:
            pass

    match = re.search(
        r"\bstatus(?:\s+update)?\s*:\s*([A-Za-z_-]+)",
        raw,
        flags=re.IGNORECASE,
    )
    if match:
        word = match.group(1).strip().lower()
        if word == "connected":
            return "connected"
        if word in {"connecting", "reconnecting"}:
            return "connecting"
        if word.startswith("disconnect"):
            return "disconnected"

    return "unknown"


def is_warp_registered_output(returncode: int, stdout: str, stderr: str = "") -> bool:
    """Determine whether `warp-cli registration show` output confirms an active registration."""
    if returncode != 0:
        return False

    combined = _ANSI_ESCAPE_RE.sub("", f"{stdout or ''}\n{stderr or ''}").strip()
    if not combined:
        return False

    lower = combined.lower()
    negative_markers = (
        "not registered",
        "missing registration",
        "no registration",
        "unable to connect",
        "daemon is not running",
        "error:",
    )
    if any(marker in lower for marker in negative_markers):
        return False

    if combined.startswith("{"):
        try:
            payload = json.loads(combined)
            if isinstance(payload, dict):
                return bool(
                    payload.get("id")
                    or payload.get("registration_id")
                    or payload.get("account_type")
                )
        except json.JSONDecodeError:
            pass

    positive_markers = ("registration id", "account type", "organization", "type:")
    return any(marker in lower for marker in positive_markers)


def default_profile_root() -> Path:
    """Return the dedicated directory under system temp for ephemeral profiles."""
    return Path(tempfile.gettempdir()) / PROFILE_ROOT_DIRNAME


def create_ephemeral_profile(
    dns_url: str,
    bootstrap_ip: str | None = None,
    *,
    disable_webrtc: bool = True,
    strict_ech: bool = True,
    https_only: bool = True,
    profile_root: Path | None = None,
) -> Path:
    """Create a fresh temporary Firefox profile directory containing user.js and ownership marker."""
    user_js = build_user_js(
        dns_url=dns_url,
        bootstrap_ip=bootstrap_ip,
        disable_webrtc=disable_webrtc,
        strict_ech=strict_ech,
        https_only=https_only,
    )
    root = Path(profile_root) if profile_root is not None else default_profile_root()
    root.mkdir(parents=True, exist_ok=True)

    profile_dir = Path(tempfile.mkdtemp(prefix=PROFILE_DIR_PREFIX, dir=str(root)))
    marker = profile_dir / PROFILE_MARKER_FILENAME
    marker.write_text(f"SecureFirefoxPro/{__version__}\n", encoding="utf-8")
    (profile_dir / "user.js").write_text(user_js, encoding="utf-8")
    return profile_dir


def _is_profile_locked(profile_dir: Path) -> bool:
    for lock_name in ("parent.lock", ".parentlock", "lock"):
        lock_file = profile_dir / lock_name
        if lock_file.is_symlink():
            return True
        if lock_file.exists():
            try:
                lock_file.unlink()
            except OSError:
                return True
    return False


def safe_remove_profile_dir(
    profile_dir: Path | str,
    profile_root: Path | str | None = None,
    *,
    skip_if_locked: bool = False,
) -> bool:
    """Safely remove an ephemeral profile after verifying root containment, depth, and ownership marker."""
    root = (
        Path(profile_root).resolve()
        if profile_root is not None
        else default_profile_root().resolve()
    )
    candidate = Path(profile_dir)
    if candidate.is_symlink():
        return False

    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return False

    # Enforce allowlisted root, exact depth of 1 below root, and expected prefix
    if resolved == root or resolved.parent != root:
        return False
    if not resolved.name.startswith(PROFILE_DIR_PREFIX):
        return False

    marker = resolved / PROFILE_MARKER_FILENAME
    if marker.is_symlink() or not marker.is_file():
        return False

    if skip_if_locked and _is_profile_locked(resolved):
        return False

    try:
        shutil.rmtree(resolved)
        return True
    except OSError:
        return False


def sweep_stale_profiles(profile_root: Path | None = None) -> int:
    """Clean up orphaned, unlocked ephemeral profiles left over from earlier sessions."""
    root = Path(profile_root) if profile_root is not None else default_profile_root()
    if not root.is_dir():
        return 0
    removed = 0
    for child in list(root.iterdir()):
        if child.is_dir() and child.name.startswith(PROFILE_DIR_PREFIX):
            if safe_remove_profile_dir(child, root, skip_if_locked=True):
                removed += 1
    return removed


# ---------------------------------------------------------------------------
# PyQt6 Worker & Desktop GUI (loaded when PyQt6 is available)
# ---------------------------------------------------------------------------

try:
    from PyQt6.QtCore import QObject, QThread, QTimer, pyqtSignal
    from PyQt6.QtWidgets import (
        QApplication,
        QCheckBox,
        QComboBox,
        QFrame,
        QGroupBox,
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QMessageBox,
        QProgressBar,
        QPushButton,
        QVBoxLayout,
        QWidget,
    )

    _PYQT_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only on headless systems without PyQt6
    _PYQT_AVAILABLE = False


if _PYQT_AVAILABLE:

    class WarpWorker(QObject):
        status = pyqtSignal(str)
        finished = pyqtSignal(bool, str, str)  # success, message, action

        def __init__(self, action: str, warp_cli: str):
            super().__init__()
            self.action = action
            self.warp_cli = warp_cli

        def _query_warp_state(self) -> str:
            result = subprocess.run(
                [self.warp_cli, "--no-ansi", "status"],
                capture_output=True,
                text=True,
                timeout=6,
                **_subprocess_kwargs(),
            )
            state = parse_warp_status(result.stdout, result.stderr, result.returncode)
            if state == "unknown" and result.returncode != 0:
                fallback = subprocess.run(
                    [self.warp_cli, "status"],
                    capture_output=True,
                    text=True,
                    timeout=6,
                    **_subprocess_kwargs(),
                )
                state = parse_warp_status(
                    fallback.stdout, fallback.stderr, fallback.returncode
                )
            return state

        def run(self) -> None:
            if self.action == "launch":
                self._run_launch()
                return
            if self.action == "disconnect":
                self._run_disconnect()
                return
            self.finished.emit(False, f"Unknown worker action: {self.action}", self.action)

        def _run_launch(self) -> None:
            try:
                self.status.emit("Checking WARP tunnel state...")
                state_before = self._query_warp_state()
                if state_before == "connected":
                    self.finished.emit(True, "WARP already connected", self.action)
                    return

                self.status.emit("Connecting Cloudflare WARP...")
                subprocess.run(
                    [self.warp_cli, "--no-ansi", "connect"],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    **_subprocess_kwargs(),
                )

                max_attempts = 15
                for attempt in range(1, max_attempts + 1):
                    current = self._query_warp_state()
                    if current == "connected":
                        self.finished.emit(True, "WARP connected", self.action)
                        return
                    self.status.emit(
                        f"Waiting for WARP tunnel ({attempt}/{max_attempts}) — {current}..."
                    )
                    time.sleep(1)

                self.finished.emit(
                    False,
                    "WARP did not reach Connected state within 15 seconds.",
                    self.action,
                )
            except Exception as exc:
                self.finished.emit(
                    False,
                    f"Failed to connect WARP: {exc}",
                    self.action,
                )

        def _run_disconnect(self) -> None:
            try:
                self.status.emit("Disconnecting Cloudflare WARP...")
                subprocess.run(
                    [self.warp_cli, "--no-ansi", "disconnect"],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    **_subprocess_kwargs(),
                )
                self.finished.emit(True, "WARP disabled", self.action)
            except Exception as exc:
                self.finished.emit(
                    False,
                    f"Failed to disable WARP: {exc}",
                    self.action,
                )

    class SecureFirefoxLauncher(QWidget):
        def __init__(
            self,
            firefox_path: str | None = None,
            warp_cli_path: str | None = None,
            profile_root: Path | None = None,
        ):
            super().__init__()
            self.firefox_path = firefox_path or FIREFOX_PATH
            self.warp_cli_path = warp_cli_path or WARP_CLI
            self.profile_root = (
                Path(profile_root) if profile_root is not None else default_profile_root()
            )

            self.active_sessions: list[tuple[subprocess.Popen, Path]] = []
            self.warp_thread: QThread | None = None
            self.warp_worker: WarpWorker | None = None
            self.pending_dns_for_warp: tuple[str, str | None] | None = None
            self.status_state = "ready"

            sweep_stale_profiles(self.profile_root)

            self.setWindowTitle(f"Secure Firefox Pro v{__version__} (DoH + ECH + WARP)")
            self.setMinimumWidth(540)
            self._build_ui()
            self._refresh_environment_badge()

            self.session_timer = QTimer(self)
            self.session_timer.setInterval(2000)
            self.session_timer.timeout.connect(self.cleanup_finished_sessions)
            self.session_timer.start()

        def _build_ui(self) -> None:
            self.setStyleSheet(
                """
                QGroupBox {
                    font-weight: 600;
                    border: 1px solid #d0d7de;
                    border-radius: 8px;
                    margin-top: 10px;
                    padding: 10px;
                }
                QGroupBox::title {
                    subcontrol-origin: margin;
                    left: 10px;
                    padding: 0 5px;
                }
                QPushButton {
                    padding: 8px 14px;
                    border-radius: 6px;
                    font-weight: 600;
                    border: 1px solid #d0d7de;
                    background-color: #f6f8fa;
                }
                QPushButton:hover {
                    background-color: #eaeef2;
                }
                """
            )

            layout = QVBoxLayout()
            layout.setSpacing(10)

            header_row = QHBoxLayout()
            title = QLabel("Secure Firefox Pro")
            title.setStyleSheet("font-size: 20px; font-weight: 700;")
            header_row.addWidget(title)
            header_row.addStretch(1)

            self.session_badge = QLabel("Active sessions: 0")
            self.session_badge.setStyleSheet(
                "color: #57606a; font-size: 12px; font-weight: 600;"
            )
            header_row.addWidget(self.session_badge)
            layout.addLayout(header_row)

            subtitle = QLabel(
                "One-click ephemeral Firefox launcher with strict DNS-over-HTTPS, "
                "Encrypted Client Hello (TLS 1.3 + HTTP/3), and Cloudflare WARP."
            )
            subtitle.setWordWrap(True)
            subtitle.setStyleSheet("color: #57606a; font-size: 12px;")
            layout.addWidget(subtitle)

            # Environment detection bar
            env_frame = QFrame()
            env_frame.setObjectName("envFrame")
            env_frame.setStyleSheet(
                "QFrame#envFrame { background-color: rgba(175, 184, 193, 0.18); "
                "border: 1px solid #d0d7de; border-radius: 6px; }"
            )
            env_row = QHBoxLayout(env_frame)
            env_row.setContentsMargins(10, 6, 10, 6)
            self.env_label = QLabel()
            self.env_label.setStyleSheet("font-size: 12px; font-weight: 500; background: transparent;")
            env_row.addWidget(self.env_label, 1)

            self.refresh_env_btn = QPushButton("Refresh")
            self.refresh_env_btn.setToolTip("Re-check Firefox binary and live WARP status.")
            self.refresh_env_btn.clicked.connect(self._refresh_environment_badge)
            env_row.addWidget(self.refresh_env_btn)
            layout.addWidget(env_frame)

            # Group 1: DNS over HTTPS configuration
            dns_group = QGroupBox("DNS over HTTPS (Strict TRR Mode 3)")
            dns_layout = QVBoxLayout(dns_group)

            self.dns_combo = QComboBox()
            for provider in DOH_PROVIDERS:
                self.dns_combo.addItem(provider.label, (provider.uri, provider.bootstrap_ip))
            self.dns_combo.addItem("Custom", ("", None))
            self.dns_combo.setToolTip(
                "Select a trusted DoH resolver. Each preset pairs its URI with its matching "
                "bootstrap IP so strict TRR Mode 3 never leaks DNS to your ISP."
            )
            self.dns_combo.currentIndexChanged.connect(self._on_dns_selection_changed)
            dns_layout.addWidget(self.dns_combo)

            self.custom_dns_label = QLabel("Custom DoH URL (https:// required):")
            dns_layout.addWidget(self.custom_dns_label)

            self.custom_dns = QLineEdit()
            self.custom_dns.setPlaceholderText("https://your-dns-provider.example/dns-query")
            self.custom_dns.setToolTip("Enter a valid https:// DoH endpoint URL.")
            dns_layout.addWidget(self.custom_dns)

            self.custom_bootstrap_label = QLabel("Custom Bootstrap IP (optional IPv4/IPv6):")
            dns_layout.addWidget(self.custom_bootstrap_label)

            self.custom_bootstrap = QLineEdit()
            self.custom_bootstrap.setPlaceholderText("Optional, e.g. 94.140.14.14")
            self.custom_bootstrap.setToolTip(
                "Optional static resolver IP used to bootstrap your custom DoH hostname without system DNS."
            )
            dns_layout.addWidget(self.custom_bootstrap)
            layout.addWidget(dns_group)

            # Group 2: Privacy & Network Hardening toggles
            hardening_group = QGroupBox("Session Hardening Controls")
            hardening_layout = QVBoxLayout(hardening_group)

            self.webrtc_check = QCheckBox(
                "Disable WebRTC && ICE host candidates (prevent local/public IP leaks)"
            )
            self.webrtc_check.setChecked(True)
            hardening_layout.addWidget(self.webrtc_check)

            self.strict_ech_check = QCheckBox(
                "Strict ECH anti-downgrade (block cleartext SNI fallback if ECH is interfered with)"
            )
            self.strict_ech_check.setChecked(True)
            hardening_layout.addWidget(self.strict_ech_check)

            self.https_only_check = QCheckBox(
                "Enforce HTTPS-Only Mode across all windows"
            )
            self.https_only_check.setChecked(True)
            hardening_layout.addWidget(self.https_only_check)
            layout.addWidget(hardening_group)

            # Launch action buttons
            self.normal_btn = QPushButton("🔐 Normal Secure Mode (DoH + ECH)")
            self.normal_btn.setStyleSheet(
                "QPushButton { background-color: #1f6feb; color: white; border: 1px solid #1a5fd0; }"
                "QPushButton:hover { background-color: #1a5fd0; }"
                "QPushButton:disabled { background-color: #8c959f; color: #eaeef2; border: none; }"
            )
            self.normal_btn.setToolTip(
                "Launch Firefox in an isolated ephemeral profile with DoH + ECH hardening."
            )
            self.normal_btn.clicked.connect(self.launch_normal)
            layout.addWidget(self.normal_btn)

            warp_row = QHBoxLayout()
            self.warp_btn = QPushButton("🔥 Launch via Cloudflare WARP")
            self.warp_btn.setStyleSheet(
                "QPushButton { background-color: #d97706; color: white; border: 1px solid #b45309; }"
                "QPushButton:hover { background-color: #b45309; }"
                "QPushButton:disabled { background-color: #8c959f; color: #eaeef2; border: none; }"
            )
            self.warp_btn.setToolTip(
                "Verify & connect Cloudflare WARP tunnel first, then launch hardened Firefox."
            )
            self.warp_btn.clicked.connect(self.launch_warp)
            warp_row.addWidget(self.warp_btn, 2)

            self.warp_off_btn = QPushButton("⛔ Disable WARP")
            self.warp_off_btn.setToolTip("Disconnect Cloudflare WARP tunnel if active.")
            self.warp_off_btn.clicked.connect(self.disable_warp)
            warp_row.addWidget(self.warp_off_btn, 1)
            layout.addLayout(warp_row)

            # Status & progress bar
            status_row = QHBoxLayout()
            self.status_icon = QLabel("●")
            self.status_label = QLabel("Ready")
            status_row.addWidget(self.status_icon)
            status_row.addWidget(self.status_label, 1)
            layout.addLayout(status_row)

            self.progress = QProgressBar()
            self.progress.setVisible(False)
            self.progress.setTextVisible(False)
            layout.addWidget(self.progress)

            info = QLabel(
                "• Every launch creates an isolated profile in system temp (zero home-folder clutter)\n"
                "• Profiles are automatically wiped as soon as each Firefox instance closes\n"
                "• WARP failures fail closed by default so your real IP is never leaked silently"
            )
            info.setWordWrap(True)
            info.setStyleSheet("color: #6e7781; font-size: 11px;")
            layout.addWidget(info)

            self.setLayout(layout)
            self._on_dns_selection_changed()
            self.set_status("ready", "Ready")

        def _on_dns_selection_changed(self) -> None:
            is_custom = self.dns_combo.currentText() == "Custom"
            self.custom_dns_label.setVisible(is_custom)
            self.custom_dns.setVisible(is_custom)
            self.custom_dns.setEnabled(is_custom)
            self.custom_bootstrap_label.setVisible(is_custom)
            self.custom_bootstrap.setVisible(is_custom)
            self.custom_bootstrap.setEnabled(is_custom)

        def _refresh_environment_badge(self) -> None:
            ff_ok = os.path.isfile(self.firefox_path)
            warp_installed = os.path.isfile(self.warp_cli_path)
            warp_state = "not installed"
            if warp_installed:
                try:
                    res = subprocess.run(
                        [self.warp_cli_path, "--no-ansi", "status"],
                        capture_output=True,
                        text=True,
                        timeout=3,
                        **_subprocess_kwargs(),
                    )
                    warp_state = parse_warp_status(
                        res.stdout, res.stderr, res.returncode
                    )
                except Exception:
                    warp_state = "unreachable"

            ff_badge = "Firefox: Found" if ff_ok else "Firefox: Not Found"
            warp_badge = f"WARP: {warp_state.capitalize()}"
            self.env_label.setText(f"{ff_badge}   |   {warp_badge}")

        def set_status(self, state: str, message: str) -> None:
            palette = {
                "ready": "#2e7d32",
                "busy": "#d97706",
                "error": "#c62828",
            }
            self.status_state = state
            color = palette.get(state, "#57606a")
            self.status_icon.setStyleSheet(
                f"color: {color}; font-size: 14px; font-weight: bold;"
            )
            self.status_label.setStyleSheet(f"color: {color}; font-weight: 600;")
            self.status_label.setText(message)

        def set_busy(self, busy: bool, message: str = "") -> None:
            is_custom = self.dns_combo.currentText() == "Custom"
            self.normal_btn.setDisabled(busy)
            self.warp_btn.setDisabled(busy)
            self.warp_off_btn.setDisabled(busy)
            self.refresh_env_btn.setDisabled(busy)
            self.dns_combo.setDisabled(busy)
            self.custom_dns.setDisabled(busy or not is_custom)
            self.custom_bootstrap.setDisabled(busy or not is_custom)
            self.webrtc_check.setDisabled(busy)
            self.strict_ech_check.setDisabled(busy)
            self.https_only_check.setDisabled(busy)

            self.progress.setVisible(busy)
            if busy:
                self.progress.setRange(0, 0)
                self.set_status("busy", message or "Working...")
            else:
                self.progress.setRange(0, 100)
                # Preserve explicit error/ready message set during the operation
                if message:
                    self.set_status("ready", message)
                elif self.status_state == "busy":
                    self.set_status("ready", "Ready")

        def get_dns_config(self) -> tuple[str, str | None] | None:
            if self.dns_combo.currentText() == "Custom":
                raw_url = self.custom_dns.text().strip()
                raw_bootstrap = self.custom_bootstrap.text().strip()
                try:
                    validated_url = validate_doh_url(raw_url)
                except ValueError as exc:
                    QMessageBox.warning(
                        self,
                        "Invalid Custom DoH URL",
                        f"Invalid DoH URL:\n{exc}\n\nExample: https://dns.quad9.net/dns-query",
                    )
                    self.set_status("error", f"Invalid custom DoH URL: {exc}")
                    return None

                try:
                    validated_ip = validate_bootstrap_ip(raw_bootstrap)
                except ValueError:
                    QMessageBox.warning(
                        self,
                        "Invalid Bootstrap IP",
                        "Custom Bootstrap IP must be a valid IPv4 or IPv6 address (or left blank).",
                    )
                    self.set_status("error", "Invalid custom bootstrap IP")
                    return None
                return validated_url, validated_ip

            data = self.dns_combo.currentData()
            if isinstance(data, tuple) and len(data) == 2:
                return data[0], data[1]
            return str(data), None

        def get_dns(self) -> str | None:
            """Backward-compatible helper returning only the validated DoH URI."""
            cfg = self.get_dns_config()
            return cfg[0] if cfg is not None else None

        def _ensure_firefox_available(self) -> bool:
            if os.path.isfile(self.firefox_path):
                return True
            QMessageBox.critical(
                self,
                "Firefox Not Found",
                f"Mozilla Firefox executable was not found at:\n{self.firefox_path}\n\n"
                "Install Firefox or set the SECURE_FIREFOX_BIN environment variable.",
            )
            self.set_status("error", "Firefox executable not found")
            return False

        def create_profile(
            self, dns_url: str, bootstrap_ip: str | None = None
        ) -> str:
            profile_dir = create_ephemeral_profile(
                dns_url=dns_url,
                bootstrap_ip=bootstrap_ip,
                disable_webrtc=self.webrtc_check.isChecked(),
                strict_ech=self.strict_ech_check.isChecked(),
                https_only=self.https_only_check.isChecked(),
                profile_root=self.profile_root,
            )
            return str(profile_dir)

        def is_warp_registered(self) -> bool:
            try:
                result = subprocess.run(
                    [self.warp_cli_path, "--no-ansi", "registration", "show"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    **_subprocess_kwargs(),
                )
                return is_warp_registered_output(
                    result.returncode, result.stdout, result.stderr
                )
            except Exception:
                return False

        def ensure_warp_registered(self) -> bool:
            if self.is_warp_registered():
                return True

            reply = QMessageBox.question(
                self,
                "WARP Not Registered",
                "Cloudflare WARP client is not registered on this device.\n\n"
                "Register a new WARP client now?\n"
                "(By choosing Yes, Cloudflare's Terms of Service are accepted via warp-cli.)",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )

            if reply != QMessageBox.StandardButton.Yes:
                self.set_status("error", "WARP registration cancelled")
                return False

            self.set_busy(True, "Registering Cloudflare WARP...")
            try:
                subprocess.run(
                    [
                        self.warp_cli_path,
                        "--no-ansi",
                        "--accept-tos",
                        "registration",
                        "new",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=45,
                    **_subprocess_kwargs(),
                )
                QMessageBox.information(
                    self, "WARP Registered", "Cloudflare WARP has been registered."
                )
                self.set_status("ready", "WARP registered")
                return True
            except Exception as exc:
                QMessageBox.critical(
                    self,
                    "WARP Registration Failed",
                    f"Failed to register Cloudflare WARP:\n{exc}",
                )
                self.set_status("error", "WARP registration failed")
                return False
            finally:
                self.set_busy(False)

        def launch_firefox(self, profile_dir: str) -> subprocess.Popen:
            args = [
                self.firefox_path,
                "-no-remote",
                "-new-instance",
                "-profile",
                profile_dir,
                "-private-window",
            ]
            proc = subprocess.Popen(args)
            self.active_sessions.append((proc, Path(profile_dir)))
            self._update_session_badge()
            return proc

        def _update_session_badge(self) -> None:
            self.session_badge.setText(f"Active sessions: {len(self.active_sessions)}")

        def cleanup_finished_sessions(self) -> int:
            remaining: list[tuple[subprocess.Popen, Path]] = []
            cleaned = 0
            for proc, profile_dir in self.active_sessions:
                if proc.poll() is None:
                    remaining.append((proc, profile_dir))
                else:
                    if safe_remove_profile_dir(profile_dir, self.profile_root):
                        cleaned += 1
            self.active_sessions = remaining
            self._update_session_badge()
            return cleaned

        def launch_normal(self) -> None:
            if not self._ensure_firefox_available():
                return

            dns_cfg = self.get_dns_config()
            if dns_cfg is None:
                return

            dns_url, bootstrap_ip = dns_cfg
            self.set_busy(True, "Preparing hardened ephemeral profile...")
            profile_dir: str | None = None
            try:
                profile_dir = self.create_profile(dns_url, bootstrap_ip)
                self.launch_firefox(profile_dir)
                self.set_status("ready", "Firefox launched (Normal Secure Mode)")
                QMessageBox.information(
                    self,
                    "Launched",
                    "Hardened Firefox session started (Strict DoH + ECH).",
                )
            except Exception as exc:
                if profile_dir is not None:
                    safe_remove_profile_dir(profile_dir, self.profile_root)
                self.set_status("error", f"Failed to launch Firefox: {exc}")
                QMessageBox.critical(
                    self,
                    "Launch Error",
                    f"Could not launch Firefox:\n{exc}",
                )
            finally:
                self.set_busy(False)

        def start_warp_worker(self, action: str) -> None:
            self.warp_thread = QThread(self)
            self.warp_worker = WarpWorker(action=action, warp_cli=self.warp_cli_path)
            self.warp_worker.moveToThread(self.warp_thread)

            self.warp_thread.started.connect(self.warp_worker.run)
            self.warp_worker.status.connect(lambda msg: self.set_status("busy", msg))
            self.warp_worker.finished.connect(self.on_warp_worker_finished)

            self.warp_worker.finished.connect(self.warp_thread.quit)
            self.warp_worker.finished.connect(self.warp_worker.deleteLater)
            self.warp_thread.finished.connect(self.warp_thread.deleteLater)

            self.warp_thread.start()

        def launch_warp(self) -> None:
            if not self._ensure_firefox_available():
                return

            if not os.path.isfile(self.warp_cli_path):
                QMessageBox.critical(
                    self,
                    "Cloudflare WARP Not Found",
                    f"warp-cli was not found at:\n{self.warp_cli_path}\n\n"
                    "Please install Cloudflare WARP (https://1.1.1.1/) or set SECURE_FIREFOX_WARP_CLI.",
                )
                self.set_status("error", "warp-cli not found")
                return

            dns_cfg = self.get_dns_config()
            if dns_cfg is None:
                return

            if not self.ensure_warp_registered():
                return

            self.pending_dns_for_warp = dns_cfg
            self.set_busy(True, "Verifying Cloudflare WARP tunnel...")
            self.start_warp_worker("launch")

        def disable_warp(self) -> None:
            if not os.path.isfile(self.warp_cli_path):
                QMessageBox.warning(self, "Error", "warp-cli not found.")
                self.set_status("error", "warp-cli not found")
                return

            self.set_busy(True, "Disconnecting Cloudflare WARP...")
            self.start_warp_worker("disconnect")

        def on_warp_worker_finished(
            self, success: bool, message: str, action: str
        ) -> None:
            dns_cfg = self.pending_dns_for_warp
            self.pending_dns_for_warp = None
            self.warp_thread = None
            self.warp_worker = None

            try:
                if action == "launch":
                    if success and dns_cfg is not None:
                        dns_url, bootstrap_ip = dns_cfg
                        profile_dir = self.create_profile(dns_url, bootstrap_ip)
                        self.launch_firefox(profile_dir)
                        self.set_status("ready", "Firefox launched via Cloudflare WARP")
                        self._refresh_environment_badge()
                        QMessageBox.information(
                            self,
                            "WARP Mode Active",
                            "Firefox launched through Cloudflare WARP tunnel (IP masked).",
                        )
                    else:
                        self.set_status("error", message)
                        self._refresh_environment_badge()
                        fallback_reply = QMessageBox.question(
                            self,
                            "WARP Connection Failed (Fail-Closed)",
                            f"{message}\n\n"
                            "Launch was blocked to prevent exposing your real IP address.\n"
                            "Do you want to launch in Normal Mode WITHOUT WARP IP masking instead?",
                            QMessageBox.StandardButton.Yes
                            | QMessageBox.StandardButton.No,
                            QMessageBox.StandardButton.No,
                        )
                        if fallback_reply == QMessageBox.StandardButton.Yes:
                            self.launch_normal()

                elif action == "disconnect":
                    self._refresh_environment_badge()
                    if success:
                        self.set_status("ready", "WARP disabled")
                        QMessageBox.information(self, "WARP Disabled", "Cloudflare WARP disconnected.")
                    else:
                        self.set_status("error", message)
                        QMessageBox.warning(self, "WARP Disconnect Error", message)
            finally:
                self.set_busy(False)

        def closeEvent(self, event) -> None:  # type: ignore[override]
            if self.session_timer.isActive():
                self.session_timer.stop()

            if self.warp_thread is not None and self.warp_thread.isRunning():
                self.warp_thread.quit()
                self.warp_thread.wait(2000)

            # Only remove profiles whose Firefox processes have already exited.
            # Active Firefox sessions keep their profile intact and are swept on next launch.
            self.cleanup_finished_sessions()
            super().closeEvent(event)


# ---------------------------------------------------------------------------
# CLI & Application Entrypoint
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secure_firefox",
        description="One-click & CLI launcher for hardened, ephemeral Firefox sessions (DoH + ECH + WARP).",
    )
    parser.add_argument(
        "--version", action="version", version=f"Secure Firefox Pro {__version__}"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Print JSON diagnostic info for Firefox and Cloudflare WARP paths/status and exit.",
    )
    parser.add_argument(
        "--print-userjs",
        action="store_true",
        help="Print the generated hardened user.js configuration to stdout and exit.",
    )
    parser.add_argument(
        "--provider",
        choices=tuple(DOH_PROVIDER_BY_KEY.keys()),
        default="cloudflare",
        help="Built-in DoH provider key for --print-userjs or --headless-launch (default: cloudflare).",
    )
    parser.add_argument(
        "--custom-doh",
        default=None,
        help="Custom https:// DoH endpoint URL (overrides --provider).",
    )
    parser.add_argument(
        "--bootstrap-ip",
        default=None,
        help="Optional bootstrap IP address when using --custom-doh.",
    )
    parser.add_argument(
        "--allow-webrtc",
        action="store_true",
        help="Keep WebRTC enabled instead of disabling media.peerconnection.enabled.",
    )
    parser.add_argument(
        "--allow-ech-fallback",
        action="store_true",
        help="Allow fallback to cleartext SNI if all ECH handshakes fail.",
    )
    parser.add_argument(
        "--no-https-only",
        action="store_true",
        help="Disable strict HTTPS-Only Mode enforcement.",
    )
    parser.add_argument(
        "--headless-launch",
        choices=("normal", "warp"),
        default=None,
        help="Launch a hardened ephemeral Firefox session directly from the CLI and clean up on exit.",
    )
    return parser


def _resolve_cli_dns(args: argparse.Namespace) -> tuple[str, str | None]:
    if args.custom_doh:
        return validate_doh_url(args.custom_doh), validate_bootstrap_ip(
            args.bootstrap_ip
        )
    provider = DOH_PROVIDER_BY_KEY[args.provider]
    bootstrap = (
        validate_bootstrap_ip(args.bootstrap_ip)
        if args.bootstrap_ip
        else provider.bootstrap_ip
    )
    return provider.uri, bootstrap


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args, qt_extra = parser.parse_known_args(argv)

    if args.print_userjs:
        try:
            dns_url, bootstrap_ip = _resolve_cli_dns(args)
            sys.stdout.write(
                build_user_js(
                    dns_url=dns_url,
                    bootstrap_ip=bootstrap_ip,
                    disable_webrtc=not args.allow_webrtc,
                    strict_ech=not args.allow_ech_fallback,
                    https_only=not args.no_https_only,
                )
            )
            return 0
        except ValueError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2

    if args.check:
        ff_path = discover_firefox_path()
        warp_path = discover_warp_cli_path()
        warp_state = "not_installed"
        if os.path.isfile(warp_path):
            try:
                res = subprocess.run(
                    [warp_path, "--no-ansi", "status"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    **_subprocess_kwargs(),
                )
                warp_state = parse_warp_status(res.stdout, res.stderr, res.returncode)
            except Exception:
                warp_state = "error"

        report = {
            "version": __version__,
            "firefox_path": ff_path,
            "firefox_found": os.path.isfile(ff_path),
            "warp_cli_path": warp_path,
            "warp_cli_found": os.path.isfile(warp_path),
            "warp_status": warp_state,
            "pyqt6_available": _PYQT_AVAILABLE,
        }
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0 if report["firefox_found"] else 1

    if args.headless_launch:
        ff_path = discover_firefox_path()
        if not os.path.isfile(ff_path):
            sys.stderr.write(f"Error: Firefox not found at {ff_path}\n")
            return 1
        try:
            dns_url, bootstrap_ip = _resolve_cli_dns(args)
        except ValueError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2

        if args.headless_launch == "warp":
            warp_path = discover_warp_cli_path()
            if not os.path.isfile(warp_path):
                sys.stderr.write(f"Error: warp-cli not found at {warp_path}\n")
                return 1
            res = subprocess.run(
                [warp_path, "--no-ansi", "status"],
                capture_output=True,
                text=True,
                timeout=6,
                **_subprocess_kwargs(),
            )
            if parse_warp_status(res.stdout, res.stderr, res.returncode) != "connected":
                subprocess.run(
                    [warp_path, "--no-ansi", "connect"],
                    check=True,
                    timeout=20,
                    **_subprocess_kwargs(),
                )

        sweep_stale_profiles()
        profile_dir = create_ephemeral_profile(
            dns_url=dns_url,
            bootstrap_ip=bootstrap_ip,
            disable_webrtc=not args.allow_webrtc,
            strict_ech=not args.allow_ech_fallback,
            https_only=not args.no_https_only,
        )
        try:
            proc = subprocess.Popen(
                [
                    ff_path,
                    "-no-remote",
                    "-new-instance",
                    "-profile",
                    str(profile_dir),
                    "-private-window",
                ]
            )
            return proc.wait()
        finally:
            safe_remove_profile_dir(profile_dir)

    if not _PYQT_AVAILABLE:
        sys.stderr.write(
            "Error: PyQt6 is required for GUI mode. Install with `pip install PyQt6` "
            "or use `--headless-launch` / `--print-userjs`.\n"
        )
        return 1

    app = QApplication([sys.argv[0], *qt_extra])
    window = SecureFirefoxLauncher()
    window.show()
    return int(app.exec())


if __name__ == "__main__":
    sys.exit(main())
