"""VPN Watch: shows a click-through warning on every screen when your VPN is off.

Runs on Windows and macOS. Needs Python 3.11 or newer.

Vibe coded with AI (Claude). Provided as is, without warranty. This is a
reminder, not a security tool: see the disclaimer in README.md.
"""

from __future__ import annotations

import argparse
import ctypes
import signal
import socket
import sys
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path

import psutil
from PySide6.QtCore import QDir, QLockFile, QPoint, QRectF, Qt, QTimer
from PySide6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon, QWidget

IS_WINDOWS = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"

CONNECTED = "connected"
DISCONNECTED = "disconnected"
OFFLINE = "offline"

# Anything in config.toml overrides these.
DEFAULTS = {
    "check_every_seconds": 2,
    "bad_checks_before_warning": 2,
    "snooze_minutes": 15,
    "message": "VPN not connected",
    "tint_colour": "#D32F2F",
    "tint_opacity": 0.18,
    "route_target": "1.1.1.1",
    "mac_vpn_prefixes": ["utun", "ipsec", "ppp"],
    "windows_vpn_words": ["wireguard", "wintun", "tap-", "openvpn", "vpn"],
    "show_dot": True,
}


def load_config() -> dict:
    path = Path(__file__).resolve().with_name("config.toml")
    user = tomllib.loads(path.read_text("utf-8-sig")) if path.exists() else {}
    unknown = set(user) - set(DEFAULTS)
    if unknown:
        sys.exit(f"Unknown setting in config.toml: {', '.join(sorted(unknown))}")
    return DEFAULTS | user


# --- Detection ---------------------------------------------------------------


@dataclass(frozen=True)
class Adapter:
    name: str
    description: str
    is_vpn: bool
    is_network: bool  # a real Wi-Fi, Ethernet or mobile link that is up
    carries_traffic: bool  # internet traffic currently leaves through it


class WinAdapter(ctypes.Structure):
    """The first part of the Windows IP_ADAPTER_ADDRESSES structure."""


WinAdapter._fields_ = [
    ("Length", ctypes.c_uint32),
    ("IfIndex", ctypes.c_uint32),
    ("Next", ctypes.POINTER(WinAdapter)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.c_void_p),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", ctypes.c_uint32),
    ("Flags", ctypes.c_uint32),
    ("Mtu", ctypes.c_uint32),
    ("IfType", ctypes.c_uint32),
    ("OperStatus", ctypes.c_int),
]

WIN_PPP, WIN_LOOPBACK = 23, 24  # PPP is how built-in (IKEv2) VPNs appear
WIN_NETWORK_TYPES = {6, 71, 243, 244}  # Ethernet, Wi-Fi, mobile broadband
WIN_VIRTUAL_WORDS = ("hyper-v", "vmware", "virtualbox", "bluetooth", "wi-fi direct")


def windows_adapters(cfg: dict) -> list[Adapter]:
    api = ctypes.WinDLL("iphlpapi")

    # Ask Windows which adapter it would use to reach the internet.
    target = int.from_bytes(socket.inet_aton(cfg["route_target"]), sys.byteorder)
    index = ctypes.c_uint32()
    error = api.GetBestInterface(ctypes.c_uint32(target), ctypes.byref(index))
    route_index = None if error else index.value

    # List the adapters. The buffer grows until everything fits.
    size = ctypes.c_uint32(16 * 1024)
    for _ in range(5):
        buffer = ctypes.create_string_buffer(size.value)
        # 2 = IPv4; 0xE = skip address lists that are not needed here
        error = api.GetAdaptersAddresses(2, 0xE, None, buffer, ctypes.byref(size))
        if error != 111:  # ERROR_BUFFER_OVERFLOW
            break
    if error:
        raise OSError(f"Windows could not list network adapters (error {error})")

    words = [word.lower() for word in cfg["windows_vpn_words"]]
    adapters = []
    item = ctypes.cast(buffer, ctypes.POINTER(WinAdapter))
    while item:
        raw = item.contents
        item = raw.Next
        if raw.IfType == WIN_LOOPBACK:
            continue
        text = (raw.Description or "").lower()
        is_vpn = raw.IfType == WIN_PPP or any(word in text for word in words)
        adapters.append(
            Adapter(
                name=raw.FriendlyName or "?",
                description=raw.Description or "",
                is_vpn=is_vpn,
                is_network=raw.IfType in WIN_NETWORK_TYPES
                and raw.OperStatus == 1
                and not is_vpn
                and not any(word in text for word in WIN_VIRTUAL_WORDS),
                carries_traffic=raw.IfIndex == route_index,
            )
        )
    return with_unknown_route(adapters, route_index is not None)


def mac_adapters(cfg: dict) -> list[Adapter]:
    # "Connecting" a UDP socket only picks a route. Nothing is sent.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect((cfg["route_target"], 53))
            route_ip = probe.getsockname()[0]
        except OSError:
            route_ip = None

    stats = psutil.net_if_stats()
    adapters = []
    for name, addresses in psutil.net_if_addrs().items():
        ips = [a.address for a in addresses if a.family == socket.AF_INET]
        ips = [ip for ip in ips if not ip.startswith(("127.", "169.254."))]
        if ips and name in stats and stats[name].isup:
            adapters.append(
                Adapter(
                    name=name,
                    description="",
                    is_vpn=name.startswith(tuple(cfg["mac_vpn_prefixes"])),
                    is_network=name.startswith("en"),
                    carries_traffic=route_ip in ips,
                )
            )
    return with_unknown_route(adapters, route_ip is not None)


def with_unknown_route(adapters: list[Adapter], has_route: bool) -> list[Adapter]:
    """Traffic leaving through an adapter we cannot identify is never 'safe'."""
    if has_route and not any(a.carries_traffic for a in adapters):
        adapters.append(Adapter("unknown adapter", "", False, False, True))
    return adapters


def list_adapters(cfg: dict) -> list[Adapter]:
    return windows_adapters(cfg) if IS_WINDOWS else mac_adapters(cfg)


def decide(adapters: list[Adapter]) -> tuple[str, str]:
    for adapter in adapters:
        if adapter.carries_traffic:
            if adapter.is_vpn:
                return CONNECTED, f"Protected through {adapter.name}"
            return DISCONNECTED, f"Traffic is going through {adapter.name}"
    if any(adapter.is_network for adapter in adapters):
        return DISCONNECTED, "No internet route. A kill switch may be blocking it."
    return OFFLINE, "No network"


def check_vpn(cfg: dict) -> tuple[str, str]:
    try:
        return decide(list_adapters(cfg))
    except Exception as error:  # a failed check must never look like "connected"
        return DISCONNECTED, f"Could not check the VPN: {error}"


# --- Overlay -----------------------------------------------------------------


class Overlay(QWidget):
    """A tinted, click-through window covering one screen."""

    def __init__(self, screen, cfg: dict):
        super().__init__(
            None,
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.WindowTransparentForInput
            | Qt.WindowType.WindowDoesNotAcceptFocus,
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WidgetAttribute.WA_MacAlwaysShowToolWindow)
        self.message = cfg["message"]
        self.detail = ""
        self.tint = QColor(cfg["tint_colour"])
        self.tint.setAlphaF(cfg["tint_opacity"])
        self.setScreen(screen)
        # One pixel short, so Windows does not treat it as a full-screen app.
        self.setGeometry(screen.geometry().adjusted(0, 0, 0, -1))

    def show_warning(self, detail: str) -> None:
        if detail != self.detail:
            self.detail = detail
            self.update()
        if not self.isVisible():
            self.show()
            if IS_MAC:
                float_above_full_screen_apps(self, click_through=True)
        if IS_WINDOWS:
            self.raise_()  # stay above other always-on-top windows

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), self.tint)

        def use_font(size: int, bold: bool):
            font = QFont(self.font())
            font.setPixelSize(size)
            font.setBold(bold)
            painter.setFont(font)
            return painter.fontMetrics()

        # text, font size, bold, distance from banner top, line height
        lines = [
            (self.message, 13, True, 6, 18),
            (self.detail, 11, False, 24, 16),
        ]
        widest = max(use_font(s, b).horizontalAdvance(t) for t, s, b, _, _ in lines)
        width, height, margin, padding = min(320, widest + 28), 46, 12, 12

        # Top right corner, below the menu bar.
        full, usable = self.screen().geometry(), self.screen().availableGeometry()
        left = usable.right() - full.left() - width - margin
        top = usable.top() - full.top() + margin
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(125, 15, 15, 235))
        painter.drawRoundedRect(QRectF(left, top, width, height), 10, 10)

        painter.setPen(QColor("white"))
        for text, size, bold, offset, line_height in lines:
            area = QRectF(
                left + padding, top + offset, width - 2 * padding, line_height
            )
            text = use_font(size, bold).elidedText(
                text, Qt.TextElideMode.ElideRight, int(area.width())
            )
            painter.drawText(area, Qt.AlignmentFlag.AlignVCenter, text)


def float_above_full_screen_apps(widget: QWidget, click_through: bool) -> None:
    """macOS only: keep a window visible, even over full-screen apps."""
    import AppKit
    import objc

    window = objc.objc_object(c_void_p=int(widget.winId())).window()
    window.setLevel_(AppKit.NSScreenSaverWindowLevel)
    window.setCollectionBehavior_(
        AppKit.NSWindowCollectionBehaviorCanJoinAllSpaces
        | AppKit.NSWindowCollectionBehaviorFullScreenAuxiliary
        | AppKit.NSWindowCollectionBehaviorStationary
        | AppKit.NSWindowCollectionBehaviorCanJoinAllApplications
    )
    if window.isKindOfClass_(AppKit.NSPanel):  # do not take focus when shown
        window.setStyleMask_(
            window.styleMask() | AppKit.NSWindowStyleMaskNonactivatingPanel
        )
    window.setHidesOnDeactivate_(False)
    window.setIgnoresMouseEvents_(click_through)
    window.orderFrontRegardless()


class StatusDot(QWidget):
    """A small dot that is always visible. Click for the menu, drag to move."""

    SIZE = 26

    def __init__(self, menu: QMenu):
        super().__init__(
            None,
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.WindowDoesNotAcceptFocus,
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setAttribute(Qt.WidgetAttribute.WA_MacAlwaysShowToolWindow)
        self.setAttribute(Qt.WidgetAttribute.WA_AlwaysShowToolTips)
        self.setFixedSize(self.SIZE, self.SIZE)
        self.menu = menu
        self.icon = QIcon()
        self.grab_point = QPoint()
        self.dragged = False

    def show_in_corner(self, screen) -> None:
        area = screen.availableGeometry()
        self.move(area.right() - self.SIZE - 16, area.bottom() - self.SIZE - 16)
        if not self.isVisible():
            self.show()
            if IS_MAC:
                float_above_full_screen_apps(self, click_through=False)

    def set_status(self, icon: QIcon, text: str) -> None:
        self.icon = icon
        self.setToolTip(text)
        self.update()

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        self.icon.paint(painter, self.rect())

    def mousePressEvent(self, event) -> None:
        self.grab_point = event.position().toPoint()
        self.dragged = False

    def mouseMoveEvent(self, event) -> None:
        offset = event.position().toPoint() - self.grab_point
        if self.dragged or offset.manhattanLength() > 4:
            self.dragged = True
            self.move(self.pos() + offset)

    def mouseReleaseEvent(self, _event) -> None:
        if not self.dragged:
            above = QPoint(0, -self.menu.sizeHint().height())
            self.menu.popup(self.mapToGlobal(above))


# --- Tray app ----------------------------------------------------------------


def make_icon(state: str) -> QIcon:
    colour, symbol = {
        CONNECTED: ("#2E7D32", "✓"),
        DISCONNECTED: ("#C62828", "!"),
        OFFLINE: ("#757575", "–"),
    }[state]
    pixmap = QPixmap(64, 64)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(colour))
    painter.drawEllipse(4, 4, 56, 56)
    font = QFont()
    font.setPixelSize(42)
    font.setBold(True)
    painter.setFont(font)
    painter.setPen(QColor("white"))
    painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, symbol)
    painter.end()
    return QIcon(pixmap)


class VpnWatch:
    def __init__(self, app: QApplication, cfg: dict, demo: bool = False):
        self.app = app
        self.cfg = cfg
        self.demo = demo
        self.state = OFFLINE
        self.detail = ""
        self.shown_state = None
        self.bad_checks = 0
        self.snoozed_until = 0.0
        self.overlays: list[Overlay] = []
        self.screen_layout: list = []

        self.menu = QMenu()
        self.status_line = QAction("Checking...")
        self.status_line.setEnabled(False)
        self.snooze_item = QAction("Snooze")
        self.snooze_item.triggered.connect(self.toggle_snooze)
        self.quit_item = QAction("Quit VPN Watch")
        self.quit_item.triggered.connect(app.quit)
        self.menu.addAction(self.status_line)
        self.menu.addSeparator()
        self.menu.addAction(self.snooze_item)
        self.menu.addAction(self.quit_item)

        self.tray = QSystemTrayIcon(make_icon(OFFLINE))
        self.tray.setContextMenu(self.menu)
        self.tray.show()

        self.dot_menu = QMenu()
        self.dot_menu.addActions(self.menu.actions())
        self.dot = StatusDot(self.dot_menu)

        self.timer = QTimer()
        self.timer.timeout.connect(self.check)
        self.timer.start(int(cfg["check_every_seconds"] * 1000))
        self.check()

    def check(self) -> None:
        if self.demo:
            self.state, self.detail = DISCONNECTED, "This is a demo"
        else:
            self.state, self.detail = check_vpn(self.cfg)
        self.bad_checks = self.bad_checks + 1 if self.state == DISCONNECTED else 0
        self.refresh()

    def toggle_snooze(self) -> None:
        snoozed = time.time() < self.snoozed_until
        minutes = 0 if snoozed else self.cfg["snooze_minutes"]
        self.snoozed_until = time.time() + minutes * 60
        self.refresh()

    def refresh(self) -> None:
        snoozed = time.time() < self.snoozed_until
        if self.state != self.shown_state:
            self.tray.setIcon(make_icon(self.state))
            self.shown_state = self.state
        self.tray.setToolTip(f"VPN {self.state}: {self.detail}")
        self.status_line.setText(f"VPN {self.state}: {self.detail}")
        self.dot.set_status(make_icon(self.state), f"VPN {self.state}: {self.detail}")
        self.snooze_item.setText(
            "Resume warnings" if snoozed else f"Snooze {self.cfg['snooze_minutes']} min"
        )

        self.match_screens()
        warn = self.bad_checks >= self.cfg["bad_checks_before_warning"] and not snoozed
        for overlay in self.overlays:
            if warn:
                overlay.show_warning(self.detail)
            else:
                overlay.hide()

    def match_screens(self) -> None:
        """Rebuild the overlays when a monitor is added, removed or resized."""
        screens = self.app.screens()
        layout = [(s.name(), s.geometry().getRect()) for s in screens]
        if layout != self.screen_layout:
            for overlay in self.overlays:
                overlay.hide()
                overlay.deleteLater()
            self.overlays = [Overlay(screen, self.cfg) for screen in screens]
            self.screen_layout = layout
            if self.cfg["show_dot"]:
                self.dot.show_in_corner(self.app.primaryScreen())


def print_adapters(cfg: dict) -> None:
    for adapter in list_adapters(cfg):
        arrow = "->" if adapter.carries_traffic else "  "
        kind = "VPN" if adapter.is_vpn else "   "
        print(f"{arrow} {kind}  {adapter.name}  {adapter.description}")
    state, detail = check_vpn(cfg)
    print(f"\nResult: {state.upper()}. {detail}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Warns you when your VPN is off.")
    parser.add_argument("--list", action="store_true", help="show adapters and exit")
    parser.add_argument("--demo", action="store_true", help="always show the warning")
    args = parser.parse_args()
    cfg = load_config()

    if args.list:
        print_adapters(cfg)
        return

    app = QApplication(sys.argv[:1])
    app.setApplicationName("VPN Watch")
    app.setQuitOnLastWindowClosed(False)
    signal.signal(signal.SIGINT, signal.SIG_DFL)  # let Ctrl+C stop it

    lock = QLockFile(QDir.temp().filePath("vpn-watch.lock"))
    lock.setStaleLockTime(0)
    if not lock.tryLock(100):
        sys.exit("VPN Watch is already running.")

    if IS_MAC:  # menu bar only, no Dock icon
        import AppKit

        AppKit.NSApplication.sharedApplication().setActivationPolicy_(
            AppKit.NSApplicationActivationPolicyAccessory
        )

    watch = VpnWatch(app, cfg, demo=args.demo)  # noqa: F841 (keeps it alive)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()