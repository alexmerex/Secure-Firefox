import sys
import os
import time
import subprocess
import tempfile
from pathlib import Path

from PyQt6.QtCore import QObject, QThread, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QWidget,
    QVBoxLayout,
    QLabel,
    QPushButton,
    QComboBox,
    QLineEdit,
    QMessageBox,
    QCheckBox,
    QProgressBar,
    QHBoxLayout,
)

# Paths — adjust if your Firefox is installed elsewhere
FIREFOX_PATH = r"C:\Program Files\Mozilla Firefox\firefox.exe"
WARP_CLI = r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe"


class WarpWorker(QObject):
    status = pyqtSignal(str)
    finished = pyqtSignal(bool, str, str)  # success, message, action

    def __init__(self, action: str, warp_cli: str):
        super().__init__()
        self.action = action
        self.warp_cli = warp_cli

    def _get_warp_status(self):
        result = subprocess.run(
            [self.warp_cli, "status"],
            capture_output=True,
            text=True,
            timeout=6,
        )
        return result.stdout.lower()

    def run(self):
        if self.action == "launch":
            self._run_launch()
            return

        if self.action == "disconnect":
            self._run_disconnect()
            return

        self.finished.emit(False, "Unknown worker action", self.action)

    def _run_launch(self):
        try:
            self.status.emit("Checking WARP status...")
            status_before = self._get_warp_status()

            if "connected" in status_before:
                self.finished.emit(True, "WARP already connected", self.action)
                return

            self.status.emit("Connecting WARP...")
            subprocess.run([self.warp_cli, "connect"], check=True, timeout=20)

            for i in range(12):
                self.status.emit(f"Connecting WARP... ({i + 1}/12)")
                if "connected" in self._get_warp_status():
                    self.finished.emit(True, "WARP connected", self.action)
                    return
                time.sleep(1)

            self.finished.emit(False, "WARP did not report connected status in time", self.action)
        except Exception as e:
            self.finished.emit(False, f"Failed to connect WARP: {str(e)}", self.action)

    def _run_disconnect(self):
        try:
            self.status.emit("Disconnecting WARP...")
            subprocess.run([self.warp_cli, "disconnect"], check=True, timeout=15)
            self.finished.emit(True, "WARP disabled", self.action)
        except Exception as e:
            self.finished.emit(False, f"Failed to disable WARP: {str(e)}", self.action)


class SecureFirefoxLauncher(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Secure Firefox Pro (DoH + ECH + WARP)")
        self.setGeometry(300, 300, 520, 470)
        self.temp_profiles = []

        self.warp_thread = None
        self.warp_worker = None
        self.pending_dns_for_warp = None

        layout = QVBoxLayout()

        title = QLabel("Secure Firefox Pro")
        title.setStyleSheet("font-size: 18px; font-weight: bold;")
        layout.addWidget(title)

        dns_label = QLabel("DNS over HTTPS server:")
        dns_label.setToolTip(
            "DoH (DNS over HTTPS): mã hóa truy vấn DNS qua HTTPS, giảm rò rỉ DNS ISP."
        )
        layout.addWidget(dns_label)

        self.dns_combo = QComboBox()
        self.dns_combo.addItem("Cloudflare (1.1.1.1)", "https://cloudflare-dns.com/dns-query")
        self.dns_combo.addItem("Quad9 (9.9.9.9)", "https://dns.quad9.net/dns-query")
        self.dns_combo.addItem("Google (8.8.8.8)", "https://dns.google/dns-query")
        self.dns_combo.addItem("Custom", "")
        self.dns_combo.setToolTip(
            "Chọn máy chủ DoH dùng để phân giải tên miền an toàn hơn DNS thường."
        )
        layout.addWidget(self.dns_combo)

        custom_dns_label = QLabel("Custom DoH URL (if Custom selected):")
        custom_dns_label.setToolTip(
            "Ví dụ: https://your-dns-provider/dns-query (bắt buộc https://)."
        )
        layout.addWidget(custom_dns_label)

        self.custom_dns = QLineEdit()
        self.custom_dns.setPlaceholderText("https://your-dns-provider/dns-query")
        self.custom_dns.setToolTip("Nhập endpoint DoH tùy chỉnh của bạn.")
        layout.addWidget(self.custom_dns)

        self.webrtc_check = QCheckBox("Disable WebRTC (maximum protection)")
        self.webrtc_check.setChecked(True)
        self.webrtc_check.setToolTip(
            "Tắt WebRTC để giảm nguy cơ rò rỉ IP nội bộ/public qua cơ chế RTC."
        )
        layout.addWidget(self.webrtc_check)

        self.normal_btn = QPushButton("🔐 Normal mode (DoH + ECH)")
        self.normal_btn.setToolTip(
            "DoH + ECH giúp ẩn truy vấn DNS và một phần thông tin handshake TLS."
        )
        self.normal_btn.clicked.connect(self.launch_normal)
        layout.addWidget(self.normal_btn)

        self.warp_btn = QPushButton("🔥 Launch via WARP")
        self.warp_btn.setToolTip(
            "Kết nối Cloudflare WARP trước khi mở Firefox để ẩn IP tốt hơn."
        )
        self.warp_btn.clicked.connect(self.launch_warp)
        layout.addWidget(self.warp_btn)

        self.warp_off_btn = QPushButton("⛔ Disable WARP")
        self.warp_off_btn.setToolTip("Ngắt kết nối WARP nếu đang bật.")
        self.warp_off_btn.clicked.connect(self.disable_warp)
        layout.addWidget(self.warp_off_btn)

        status_row = QHBoxLayout()
        self.status_icon = QLabel("●")
        self.status_icon.setStyleSheet("color: #2e7d32; font-size: 14px; font-weight: bold;")
        status_row.addWidget(self.status_icon)

        self.status_label = QLabel("Ready")
        self.status_label.setStyleSheet("color: #2e7d32;")
        status_row.addWidget(self.status_label)
        status_row.addStretch(1)
        layout.addLayout(status_row)

        self.progress = QProgressBar()
        self.progress.setVisible(False)
        self.progress.setTextVisible(False)
        layout.addWidget(self.progress)

        info = QLabel(
            "• Each launch uses a fresh temporary profile\n"
            "• Profiles are automatically removed when Firefox closes\n"
            "• WARP mode requires an installed and registered client\n"
            "• ECH support can vary depending on network/target website"
        )
        info.setStyleSheet("color: gray;")
        layout.addWidget(info)

        self.setLayout(layout)

    def set_status(self, state: str, message: str):
        palette = {
            "ready": "#2e7d32",  # green
            "busy": "#f9a825",   # yellow
            "error": "#c62828",  # red
        }
        color = palette.get(state, "#666")
        self.status_icon.setStyleSheet(f"color: {color}; font-size: 14px; font-weight: bold;")
        self.status_label.setStyleSheet(f"color: {color};")
        self.status_label.setText(message)

    def set_busy(self, busy: bool, message: str = ""):
        self.normal_btn.setDisabled(busy)
        self.warp_btn.setDisabled(busy)
        self.warp_off_btn.setDisabled(busy)
        self.dns_combo.setDisabled(busy)
        self.custom_dns.setDisabled(busy)
        self.webrtc_check.setDisabled(busy)

        self.progress.setVisible(busy)
        if busy:
            self.progress.setRange(0, 0)  # indeterminate
            self.set_status("busy", message or "Working...")
        else:
            self.progress.setRange(0, 100)
            self.set_status("ready", message or "Ready")

    def get_dns(self):
        dns_url = self.dns_combo.currentData()
        if self.dns_combo.currentText() == "Custom":
            dns_url = self.custom_dns.text().strip()
            if not dns_url or not dns_url.startswith("https://"):
                QMessageBox.warning(self, "Error", "Please enter a valid DoH URL (starts with https://)")
                self.set_status("error", "Invalid custom DoH URL")
                return None
        return dns_url

    def create_profile(self, dns_url):
        profile_temp = tempfile.TemporaryDirectory(prefix="SecureFF_", dir=Path.home())
        profile_dir = Path(profile_temp.name)

        webrtc = "false" if self.webrtc_check.isChecked() else "true"

        userjs_content = f"""
// DNS over HTTPS
user_pref("network.trr.mode", 3);
user_pref("network.trr.uri", "{dns_url}");
user_pref("network.trr.bootstrapAddress", "1.1.1.1");
user_pref("network.trr.wait-for-A-and-AAAA", true);
// ECH / Encrypted Client Hello
user_pref("network.dns.echconfig.enabled", true);
user_pref("network.dns.use_https_rr_as_altsvc", true);
user_pref("network.http.http3_ech_fallback", true);
// HTTP/3 and privacy
user_pref("network.http.http3.enabled", true);
// Privacy and leaks
user_pref("browser.privatebrowsing.autostart", true);
user_pref("browser.cache.disk.enable", false);
user_pref("browser.cache.memory.enable", false);
user_pref("places.history.enabled", false);
user_pref("media.peerconnection.enabled", {webrtc});
user_pref("network.prefetch-next", false);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.http.referer.XOriginPolicy", 2);
"""
        (profile_dir / "user.js").write_text(userjs_content, encoding="utf-8")

        self.temp_profiles.append(profile_temp)
        return str(profile_dir)

    def is_warp_registered(self):
        try:
            result = subprocess.run([WARP_CLI, "registration", "show"], capture_output=True, text=True, timeout=8)
            return "Not registered" not in result.stdout
        except Exception:
            return False

    def ensure_warp_registered(self):
        if self.is_warp_registered():
            return True

        reply = QMessageBox.question(
            self,
            "WARP not registered",
            "WARP client is not registered.\n\nWould you like to register it now?\n(Cloudflare consent window will appear)",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )

        if reply != QMessageBox.StandardButton.Yes:
            self.set_status("error", "WARP registration cancelled")
            return False

        try:
            self.set_busy(True, "Registering WARP...")
            subprocess.run([WARP_CLI, "registration", "new"], check=True, timeout=45)
            QMessageBox.information(self, "Success", "WARP has been registered.")
            self.set_status("ready", "WARP registered")
            return True
        except Exception as e:
            QMessageBox.critical(self, "Registration error", f"Failed to register WARP:\n{str(e)}")
            self.set_status("error", "WARP registration failed")
            return False
        finally:
            self.set_busy(False, "Ready")

    def launch_firefox(self, profile_dir):
        args = [FIREFOX_PATH, "-no-remote", "-profile", profile_dir, "-private-window"]
        subprocess.Popen(args)

    def launch_normal(self):
        self.set_busy(True, "Preparing secure profile...")
        try:
            dns = self.get_dns()
            if not dns:
                return
            profile = self.create_profile(dns)
            self.launch_firefox(profile)
            QMessageBox.information(self, "Launched", "Normal secure mode (DoH + ECH)")
            self.set_status("ready", "Firefox launched (normal secure mode)")
        finally:
            self.set_busy(False, "Ready")

    def start_warp_worker(self, action: str):
        self.warp_thread = QThread(self)
        self.warp_worker = WarpWorker(action=action, warp_cli=WARP_CLI)
        self.warp_worker.moveToThread(self.warp_thread)

        self.warp_thread.started.connect(self.warp_worker.run)
        self.warp_worker.status.connect(lambda msg: self.set_status("busy", msg))
        self.warp_worker.finished.connect(self.on_warp_worker_finished)

        self.warp_worker.finished.connect(self.warp_thread.quit)
        self.warp_worker.finished.connect(self.warp_worker.deleteLater)
        self.warp_thread.finished.connect(self.warp_thread.deleteLater)

        self.warp_thread.start()

    def launch_warp(self):
        if not os.path.exists(WARP_CLI):
            QMessageBox.critical(self, "Error", "warp-cli not found.\nPlease install Cloudflare WARP.")
            self.set_status("error", "warp-cli not found")
            return

        dns = self.get_dns()
        if not dns:
            return

        if not self.ensure_warp_registered():
            return

        self.pending_dns_for_warp = dns
        self.set_busy(True, "Checking WARP client...")
        self.start_warp_worker("launch")

    def disable_warp(self):
        if not os.path.exists(WARP_CLI):
            QMessageBox.warning(self, "Error", "warp-cli not found")
            self.set_status("error", "warp-cli not found")
            return

        self.set_busy(True, "Disconnecting WARP...")
        self.start_warp_worker("disconnect")

    def on_warp_worker_finished(self, success: bool, message: str, action: str):
        try:
            if action == "launch":
                if success:
                    profile = self.create_profile(self.pending_dns_for_warp)
                    self.launch_firefox(profile)
                    QMessageBox.information(self, "WARP mode", "Firefox launched via WARP (IP hidden)")
                    self.set_status("ready", "Firefox launched via WARP")
                else:
                    QMessageBox.warning(
                        self,
                        "WARP issue",
                        f"{message}\nLaunching without WARP.",
                    )
                    self.set_status("error", message)
                    self.launch_normal()

            elif action == "disconnect":
                if success:
                    QMessageBox.information(self, "Success", "WARP disabled")
                    self.set_status("ready", "WARP disabled")
                else:
                    QMessageBox.warning(self, "Disable error", message)
                    self.set_status("error", message)
        finally:
            self.set_busy(False, "Ready")
            self.pending_dns_for_warp = None
            self.warp_thread = None
            self.warp_worker = None

    def closeEvent(self, event):
        if self.warp_thread is not None and self.warp_thread.isRunning():
            self.warp_thread.quit()
            self.warp_thread.wait(2000)

        for tmp in self.temp_profiles:
            try:
                tmp.cleanup()
            except Exception:
                pass
        super().closeEvent(event)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = SecureFirefoxLauncher()
    window.show()
    sys.exit(app.exec())
