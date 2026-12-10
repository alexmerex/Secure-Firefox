import os
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PyQt6.QtWidgets import QApplication, QMessageBox

import secure_firefox as sf


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


# ---------------------------------------------------------------------------
# 1. DoH URL Validation & user.js Injection Prevention
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid_url",
    [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.quad9.net/dns-query",
        "https://94.140.14.14/dns-query",
        "https://[2606:4700:4700::1111]:443/dns-query",
    ],
)
def test_validate_doh_url_accepts_valid_https_endpoints(valid_url):
    assert sf.validate_doh_url(valid_url) == valid_url


@pytest.mark.parametrize(
    "malicious_or_invalid",
    [
        "",
        "   ",
        "https://",
        "http://cloudflare-dns.com/dns-query",
        "ftp://1.1.1.1/dns-query",
        "https://user:pass@cloudflare-dns.com/dns-query",
        'https://evil.test"); user_pref("network.proxy.type", 1); //',
        "https://evil.test/dns-query\nuser_pref('dom.security.https_only_mode', false);",
        "https://evil.test/dns query",
        "https://evil.test\\dns-query",
        "https://-badlabel.example/dns-query",
        "https://example.com:99999/dns-query",
    ],
)
def test_validate_doh_url_rejects_invalid_and_injection_payloads(malicious_or_invalid):
    with pytest.raises(ValueError):
        sf.validate_doh_url(malicious_or_invalid)


def test_format_user_pref_escapes_special_characters_safely():
    rendered = sf.format_user_pref(
        "network.trr.uri",
        'https://example.test/"); user_pref("pwned", true); //',
    )
    assert rendered.startswith('user_pref("network.trr.uri", "')
    assert rendered.endswith('");')
    # Only a single user_pref call line may be produced, with inner quotes escaped
    assert "\n" not in rendered
    assert '\\"pwned\\"' in rendered


# ---------------------------------------------------------------------------
# 2. DoH Provider Bootstrap IP Mapping & Verified Mozilla Preferences
# ---------------------------------------------------------------------------


def test_quad9_profile_uses_quad9_bootstrap_ip_not_cloudflare():
    content = sf.build_user_js(
        dns_url="https://dns.quad9.net/dns-query",
        bootstrap_ip="9.9.9.9",
        disable_webrtc=True,
    )
    assert 'user_pref("network.trr.uri", "https://dns.quad9.net/dns-query");' in content
    assert 'user_pref("network.trr.bootstrapAddress", "9.9.9.9");' in content
    assert '"1.1.1.1"' not in content


def test_google_profile_uses_google_bootstrap_ip_not_cloudflare():
    content = sf.build_user_js(
        dns_url="https://dns.google/dns-query",
        bootstrap_ip="8.8.8.8",
        disable_webrtc=True,
    )
    assert 'user_pref("network.trr.bootstrapAddress", "8.8.8.8");' in content
    assert '"1.1.1.1"' not in content


def test_custom_domain_doh_omits_cloudflare_bootstrap_unless_ip_known():
    domain_content = sf.build_user_js(
        dns_url="https://dns.example.org/dns-query",
        bootstrap_ip=None,
        disable_webrtc=True,
    )
    assert "network.trr.bootstrapAddress" not in domain_content

    ip_url_content = sf.build_user_js(
        dns_url="https://94.140.14.14/dns-query",
        bootstrap_ip=None,
        disable_webrtc=True,
    )
    assert 'user_pref("network.trr.bootstrapAddress", "94.140.14.14");' in ip_url_content


def test_user_js_contains_verified_mozilla_ech_and_privacy_prefs():
    content = sf.build_user_js(
        dns_url="https://cloudflare-dns.com/dns-query",
        bootstrap_ip="1.1.1.1",
        disable_webrtc=True,
        strict_ech=True,
        https_only=True,
    )
    # Real Mozilla StaticPrefList ECH prefs
    assert 'user_pref("network.dns.echconfig.enabled", true);' in content
    assert 'user_pref("network.dns.http3_echconfig.enabled", true);' in content
    assert 'user_pref("network.dns.force_waiting_https_rr", true);' in content
    assert (
        'user_pref("network.dns.echconfig.fallback_to_origin_when_all_failed", false);'
        in content
    )
    # Non-existent hallucinated / obsolete prefs must NOT appear
    assert "network.http.http3_ech_fallback" not in content
    assert "network.http.http3.enabled" not in content
    assert 'user_pref("network.http.http3.enable", true);' in content
    # WebRTC & HTTPS-Only hardening
    assert 'user_pref("media.peerconnection.enabled", false);' in content
    assert 'user_pref("media.peerconnection.ice.no_host", true);' in content
    assert 'user_pref("dom.security.https_only_mode", true);' in content


def test_strict_ech_toggle_controls_fallback_pref():
    relaxed = sf.build_user_js(
        dns_url="https://cloudflare-dns.com/dns-query",
        bootstrap_ip="1.1.1.1",
        disable_webrtc=False,
        strict_ech=False,
        https_only=False,
    )
    assert (
        'user_pref("network.dns.echconfig.fallback_to_origin_when_all_failed", true);'
        in relaxed
    )
    assert 'user_pref("media.peerconnection.enabled", true);' in relaxed
    assert 'user_pref("dom.security.https_only_mode", false);' in relaxed


# ---------------------------------------------------------------------------
# 3. WARP CLI Status & Registration Parsing + Worker Behavior
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_output", "expected"),
    [
        ("Status update: Disconnected\nReason: Manual", "disconnected"),
        ("Status: Disconnected", "disconnected"),
        ('{"status": "Disconnected"}', "disconnected"),
        ("Status update: Connecting", "connecting"),
        ('{"status": "Connecting"}', "connecting"),
        ("Status update: Connected", "connected"),
        ("Status: Connected\nMode: Warp", "connected"),
        ('{"status": "Connected"}', "connected"),
        ("", "unknown"),
    ],
)
def test_parse_warp_status_distinguishes_disconnected_and_connected(raw_output, expected):
    assert sf.parse_warp_status(raw_output) == expected


def test_is_warp_registered_output_rejects_errors_and_empty_output():
    assert sf.is_warp_registered_output(returncode=1, stdout="", stderr="Error: Missing registration") is False
    assert sf.is_warp_registered_output(returncode=0, stdout="Error: Not registered", stderr="") is False
    assert sf.is_warp_registered_output(returncode=0, stdout="", stderr="") is False
    assert (
        sf.is_warp_registered_output(
            returncode=1,
            stdout="",
            stderr="Unable to connect to CloudflareWARP daemon",
        )
        is False
    )


def test_is_warp_registered_output_accepts_valid_registration():
    sample = (
        "Account type: Free\n"
        "Registration ID: 12345678-1234-1234-1234-1234567890ab\n"
    )
    assert sf.is_warp_registered_output(returncode=0, stdout=sample, stderr="") is True
    assert (
        sf.is_warp_registered_output(
            returncode=0,
            stdout='{"account_type": "Free", "id": "abc"}',
            stderr="",
        )
        is True
    )


def test_warp_worker_connects_when_initially_disconnected(monkeypatch):
    calls = []
    status_responses = iter(
        [
            MagicMock(returncode=0, stdout="Status update: Disconnected", stderr=""),
            MagicMock(returncode=0, stdout="Status update: Connecting", stderr=""),
            MagicMock(returncode=0, stdout="Status update: Connected", stderr=""),
        ]
    )

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "status" in cmd:
            return next(status_responses)
        if "connect" in cmd:
            return MagicMock(returncode=0, stdout="Success", stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr(sf.subprocess, "run", fake_run)
    monkeypatch.setattr(sf.time, "sleep", lambda _: None)

    worker = sf.WarpWorker(action="launch", warp_cli="warp-cli")
    results = []
    worker.finished.connect(lambda ok, msg, act: results.append((ok, msg, act)))
    worker.run()

    assert any("connect" in cmd for cmd in calls), "Must call warp-cli connect when Disconnected!"
    assert results == [(True, "WARP connected", "launch")]


# ---------------------------------------------------------------------------
# 4. GUI Behavior: Error Status Preservation, Fail-Closed WARP, Profile Cleanup
# ---------------------------------------------------------------------------


def test_invalid_custom_doh_preserves_error_status(qapp, monkeypatch, tmp_path):
    fake_ff = tmp_path / "firefox.exe"
    fake_ff.write_text("stub", encoding="utf-8")
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **kw: QMessageBox.StandardButton.Ok)

    launcher = sf.SecureFirefoxLauncher(
        firefox_path=str(fake_ff),
        warp_cli_path=str(tmp_path / "missing-warp.exe"),
        profile_root=tmp_path / "profiles",
    )
    custom_idx = launcher.dns_combo.findText("Custom")
    launcher.dns_combo.setCurrentIndex(custom_idx)
    launcher.custom_dns.setText("http://insecure-plain-http.example/dns-query")

    launcher.launch_normal()

    assert launcher.status_state == "error"
    assert "Invalid" in launcher.status_label.text()


def test_warp_failure_fails_closed_by_default(qapp, monkeypatch, tmp_path):
    fake_ff = tmp_path / "firefox.exe"
    fake_ff.write_text("stub", encoding="utf-8")
    launched = []

    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *a, **kw: QMessageBox.StandardButton.No,
    )

    launcher = sf.SecureFirefoxLauncher(
        firefox_path=str(fake_ff),
        warp_cli_path=str(tmp_path / "warp-cli.exe"),
        profile_root=tmp_path / "profiles",
    )
    monkeypatch.setattr(launcher, "launch_firefox", lambda p: launched.append(p))
    launcher.pending_dns_for_warp = ("https://cloudflare-dns.com/dns-query", "1.1.1.1")

    launcher.on_warp_worker_finished(False, "WARP daemon unreachable", "launch")

    assert launched == [], "Must NOT leak real IP by launching without WARP when user declines!"
    assert launcher.status_state == "error"


def test_missing_firefox_binary_shows_error_without_leaking_profile(qapp, monkeypatch, tmp_path):
    profile_root = tmp_path / "profiles"
    monkeypatch.setattr(QMessageBox, "critical", lambda *a, **kw: QMessageBox.StandardButton.Ok)

    launcher = sf.SecureFirefoxLauncher(
        firefox_path=str(tmp_path / "nonexistent_firefox.exe"),
        warp_cli_path=str(tmp_path / "missing_warp.exe"),
        profile_root=profile_root,
    )
    launcher.launch_normal()

    assert launcher.status_state == "error"
    created = list(profile_root.glob("SecureFF_*")) if profile_root.exists() else []
    assert created == []


def test_ephemeral_profile_lifecycle_and_safe_deletion(qapp, monkeypatch, tmp_path):
    fake_ff = tmp_path / "firefox.exe"
    fake_ff.write_text("stub", encoding="utf-8")
    profile_root = tmp_path / "profiles"

    fake_proc = MagicMock()
    fake_proc.poll.return_value = None  # Firefox still running
    monkeypatch.setattr(sf.subprocess, "Popen", lambda *a, **kw: fake_proc)
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **kw: QMessageBox.StandardButton.Ok)

    launcher = sf.SecureFirefoxLauncher(
        firefox_path=str(fake_ff),
        warp_cli_path=str(tmp_path / "missing_warp.exe"),
        profile_root=profile_root,
    )
    # Select Quad9 to verify end-to-end provider -> bootstrap IP wiring
    quad9_idx = next(
        i for i in range(launcher.dns_combo.count()) if "Quad9" in launcher.dns_combo.itemText(i)
    )
    launcher.dns_combo.setCurrentIndex(quad9_idx)
    launcher.launch_normal()

    profiles = list(profile_root.glob("SecureFF_*"))
    assert len(profiles) == 1
    profile_dir = profiles[0]
    assert (profile_dir / sf.PROFILE_MARKER_FILENAME).is_file()
    user_js = (profile_dir / "user.js").read_text(encoding="utf-8")
    assert '"9.9.9.9"' in user_js

    # While Firefox is still running, polling must keep the profile intact
    launcher.cleanup_finished_sessions()
    assert profile_dir.exists()

    # Once Firefox exits, polling must automatically remove the temporary profile
    fake_proc.poll.return_value = 0
    launcher.cleanup_finished_sessions()
    assert not profile_dir.exists()


def test_safe_remove_profile_dir_blocks_unowned_or_outside_paths(tmp_path):
    profile_root = tmp_path / "profiles"
    profile_root.mkdir()

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    (outside_dir / sf.PROFILE_MARKER_FILENAME).write_text("marker", encoding="utf-8")

    unmarked_inside = profile_root / "SecureFF_unmarked"
    unmarked_inside.mkdir()
    (unmarked_inside / "important.txt").write_text("keep", encoding="utf-8")

    assert sf.safe_remove_profile_dir(outside_dir, profile_root) is False
    assert outside_dir.exists()

    assert sf.safe_remove_profile_dir(unmarked_inside, profile_root) is False
    assert unmarked_inside.exists()
    assert sf.safe_remove_profile_dir(profile_root, profile_root) is False
    assert profile_root.exists()


# ---------------------------------------------------------------------------
# 5. Headless CLI Support
# ---------------------------------------------------------------------------


def test_cli_print_userjs_outputs_hardened_config(capsys):
    rc = sf.main(["--print-userjs", "--provider", "quad9"])
    captured = capsys.readouterr()
    assert rc == 0
    assert 'user_pref("network.trr.bootstrapAddress", "9.9.9.9");' in captured.out
    assert 'user_pref("network.dns.http3_echconfig.enabled", true);' in captured.out


def test_cli_check_outputs_valid_diagnostic_json(capsys, monkeypatch, tmp_path):
    fake_ff = tmp_path / "firefox.exe"
    fake_ff.write_text("stub", encoding="utf-8")
    monkeypatch.setenv("SECURE_FIREFOX_BIN", str(fake_ff))
    monkeypatch.setenv("SECURE_FIREFOX_WARP_CLI", str(tmp_path / "missing_warp.exe"))

    rc = sf.main(["--check"])
    captured = capsys.readouterr()
    assert rc == 0
    import json

    payload = json.loads(captured.out)
    assert payload["firefox_found"] is True
    assert payload["warp_cli_found"] is False
    assert payload["warp_status"] == "not_installed"


def test_warp_failure_allows_normal_fallback_only_on_explicit_yes(
    qapp, monkeypatch, tmp_path
):
    fake_ff = tmp_path / "firefox.exe"
    fake_ff.write_text("stub", encoding="utf-8")
    launched = []

    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *a, **kw: QMessageBox.StandardButton.Yes,
    )
    monkeypatch.setattr(
        QMessageBox,
        "information",
        lambda *a, **kw: QMessageBox.StandardButton.Ok,
    )

    launcher = sf.SecureFirefoxLauncher(
        firefox_path=str(fake_ff),
        warp_cli_path=str(tmp_path / "warp-cli.exe"),
        profile_root=tmp_path / "profiles",
    )
    fake_proc = MagicMock()
    fake_proc.poll.return_value = None
    monkeypatch.setattr(
        sf.subprocess,
        "Popen",
        lambda args, **kw: (launched.append(args), fake_proc)[1],
    )
    launcher.pending_dns_for_warp = ("https://cloudflare-dns.com/dns-query", "1.1.1.1")

    launcher.on_warp_worker_finished(False, "WARP daemon unreachable", "launch")

    assert len(launched) == 1
    assert launcher.status_state == "ready"


def test_sweep_stale_profiles_removes_orphans_on_startup(tmp_path):
    profile_root = tmp_path / "profiles"
    orphan = sf.create_ephemeral_profile(
        dns_url="https://cloudflare-dns.com/dns-query",
        bootstrap_ip="1.1.1.1",
        profile_root=profile_root,
    )
    assert orphan.exists()

    removed = sf.sweep_stale_profiles(profile_root)
    assert removed == 1
    assert not orphan.exists()

