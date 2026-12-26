"""SCC-plus static USB topology discovery & Asterisk port protection.

Key design principles:
  1. Pure static sysfs scan (/sys/bus/usb/devices) - NEVER opens /dev or sends AT during scan.
  2. Resolves /dev/serial/by-path/* and /proc/<pid>/fd/* via os.path.realpath() so ports
     occupied by Asterisk (even via by-path symlinks) are 100% detected and skipped.
  3. Automatically groups ttyUSB* (with bInterfaceNumber), cdc-wdm*, and wwan* belonging to
     the same physical USB modem.
  4. Generates clean udev rules & Asterisk quectel.conf snippets for drift-free multi-modem setups.
"""

from __future__ import annotations

import glob
import logging
import os
import re
from dataclasses import dataclass, field

log = logging.getLogger("scc-plus.discovery")

# Known cellular modem USB Vendor IDs (Quectel, SimCom, Fibocom, Sierra, Huawei, DJI-rebranded)
KNOWN_MODEM_VIDS = {
    "2c7c",  # Quectel (EC20/EC25/EG25/EM05/RM500)
    "1e0e",  # SimCom
    "2cb7",  # Fibocom
    "1199",  # Sierra Wireless
    "12d1",  # Huawei
    "2ca3",  # DJI 4G module (rebranded)
    "05c6",  # Qualcomm generic
}


@dataclass
class SerialPortInfo:
    dev: str                   # e.g. /dev/ttyUSB3
    interface: str = ""        # e.g. "03" (bInterfaceNumber)
    by_path: str = ""          # e.g. /dev/serial/by-path/platform-...-usb-0:1.3:1.3-port0
    locked_by: str = ""        # e.g. "asterisk (pid 1234)" if currently held
    role_hint: str = ""        # "dm" | "audio/nmea" | "asterisk-voice" | "sms-at" | "other"


@dataclass
class DiscoveredModem:
    usb_path: str              # e.g. "1-1.3"
    vid: str = ""
    pid: str = ""
    product: str = ""
    manufacturer: str = ""
    serial: str = ""
    ports: list[SerialPortInfo] = field(default_factory=list)
    sms_port: str = ""         # Auto-selected AT port for SCC-plus (skips Asterisk!)
    sms_by_path: str = ""
    qmi_dev: str = ""          # e.g. /dev/cdc-wdm0
    wwan_iface: str = ""       # e.g. wwan0

    def to_dict(self) -> dict:
        return {
            "usb_path": self.usb_path,
            "vid": self.vid,
            "pid": self.pid,
            "product": self.product,
            "manufacturer": self.manufacturer,
            "serial": self.serial,
            "sms_port": self.sms_port,
            "sms_by_path": self.sms_by_path,
            "qmi_dev": self.qmi_dev,
            "wwan_iface": self.wwan_iface,
            "ports": [
                {
                    "dev": p.dev,
                    "interface": p.interface,
                    "by_path": p.by_path,
                    "locked_by": p.locked_by,
                    "role_hint": p.role_hint,
                }
                for p in self.ports
            ],
        }


def _read_sysfs(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read().strip()
    except OSError:
        return ""


def map_by_path_links() -> dict[str, str]:
    """Return mapping of realpath('/dev/ttyUSBx') -> '/dev/serial/by-path/...'."""
    mapping: dict[str, str] = {}
    base = "/dev/serial/by-path"
    if not os.path.isdir(base):
        return mapping
    for name in sorted(os.listdir(base)):
        full = os.path.join(base, name)
        try:
            real = os.path.realpath(full)
            mapping[real] = full
        except OSError:
            continue
    return mapping


def scan_port_owners(my_pid: int | None = None) -> dict[str, str]:
    """Inspect /proc/<pid>/fd to find processes holding /dev/ttyUSB* or /dev/ttyACM*.

    Uses os.path.realpath() so symlinks like /dev/serial/by-path/... resolve cleanly
    to their underlying /dev/ttyUSBx device.
    """
    owners: dict[str, str] = {}
    if not os.path.isdir("/proc"):
        return owners
    if my_pid is None:
        my_pid = os.getpid()

    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == my_pid:
            continue
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        comm = ""
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if not (
                target.startswith("/dev/ttyUSB")
                or target.startswith("/dev/ttyACM")
                or target.startswith("/dev/serial/")
            ):
                continue
            real = os.path.realpath(target)
            if real in owners:
                continue
            if not comm:
                comm = _read_sysfs(f"/proc/{pid}/comm") or f"pid-{pid}"
            owners[real] = f"{comm} (pid {pid})"
    return owners


def _role_hint_for_iface(iface_num: str, locked_by: str) -> str:
    if locked_by and "asterisk" in locked_by.lower():
        return "asterisk-voice"
    return {
        "00": "dm",
        "01": "audio/nmea",
        "02": "asterisk-voice",
        "03": "sms-at",
    }.get(iface_num, "other")


def discover_usb_modems(
    skip_interfaces: list[str] | None = None,
    prefer_interface: str = "03",
    blacklist_ports: list[str] | None = None,
) -> list[DiscoveredModem]:
    """Pure static sysfs discovery of all attached USB 4G/5G modems."""
    sys_usb = "/sys/bus/usb/devices"
    if not os.path.isdir(sys_usb):
        return []

    skip_set = {str(x).zfill(2) for x in (skip_interfaces or ["00", "01", "02"])}
    prefer_iface = str(prefer_interface or "03").zfill(2)
    if prefer_iface in skip_set:
        log.warning("首选接口 %s 已禁用，将仅考虑其他未禁用接口", prefer_iface)
    bl_real = {os.path.realpath(p) for p in (blacklist_ports or []) if p}

    by_path_map = map_by_path_links()
    owners = scan_port_owners()
    results: list[DiscoveredModem] = []

    for name in sorted(os.listdir(sys_usb)):
        # Physical USB device nodes look like "1-1.3", interfaces have ":" like "1-1.3:1.2"
        if ":" in name or name.startswith("usb"):
            continue
        dev_dir = os.path.join(sys_usb, name)
        vid = _read_sysfs(os.path.join(dev_dir, "idVendor")).lower()
        pid = _read_sysfs(os.path.join(dev_dir, "idProduct")).lower()
        if not vid:
            continue

        # Collect interfaces belonging to this USB device
        iface_dirs = sorted(glob.glob(os.path.join(dev_dir, f"{name}:*")))
        if not iface_dirs:
            continue

        ports: list[SerialPortInfo] = []
        qmi_dev = ""
        wwan_iface = ""

        for idir in iface_dirs:
            iface_num = _read_sysfs(os.path.join(idir, "bInterfaceNumber")).zfill(2)

            # Check ttyUSB* / ttyACM*
            for tty_path in sorted(
                glob.glob(os.path.join(idir, "ttyUSB*"))
                + glob.glob(os.path.join(idir, "tty", "ttyACM*"))
            ):
                tty_name = os.path.basename(tty_path)
                dev_node = f"/dev/{tty_name}"
                real = os.path.realpath(dev_node)
                locked_by = owners.get(real, "")
                ports.append(
                    SerialPortInfo(
                        dev=dev_node,
                        interface=iface_num,
                        by_path=by_path_map.get(real, ""),
                        locked_by=locked_by,
                        role_hint=_role_hint_for_iface(iface_num, locked_by),
                    )
                )

            # Check QMI control device (/dev/cdc-wdm*)
            for usbmisc in sorted(glob.glob(os.path.join(idir, "usbmisc", "cdc-wdm*"))):
                qmi_dev = f"/dev/{os.path.basename(usbmisc)}"

            # Check WWAN net interface (wwan0, etc.)
            for net_dir in sorted(glob.glob(os.path.join(idir, "net", "*"))):
                net_name = os.path.basename(net_dir)
                if net_name.startswith(("wwan", "usb", "eth")):
                    wwan_iface = net_name

        # Filter out non-modem USB devices (must have known VID or QMI/wwan + multiple tty ports)
        if vid not in KNOWN_MODEM_VIDS and not (qmi_dev or (wwan_iface and len(ports) >= 2)):
            continue
        if not ports and not qmi_dev:
            continue

        # Select safest SMS AT port: never touch locked ports, blacklisted ports, or skip_interfaces
        sms_port = ""
        sms_by_path = ""
        candidates = [
            p for p in ports
            if p.interface not in skip_set and not p.locked_by and os.path.realpath(p.dev) not in bl_real
        ]
        # 1. Exact preferred interface (default: if03)
        for p in candidates:
            if p.interface == prefer_iface:
                sms_port, sms_by_path = p.dev, p.by_path
                break
        # 2. Any non-skipped interface
        if not sms_port:
            for p in candidates:
                if p.interface not in skip_set:
                    sms_port, sms_by_path = p.dev, p.by_path
                    break

        results.append(
            DiscoveredModem(
                usb_path=name,
                vid=vid,
                pid=pid,
                product=_read_sysfs(os.path.join(dev_dir, "product")),
                manufacturer=_read_sysfs(os.path.join(dev_dir, "manufacturer")),
                serial=_read_sysfs(os.path.join(dev_dir, "serial")),
                ports=ports,
                sms_port=sms_port,
                sms_by_path=sms_by_path,
                qmi_dev=qmi_dev,
                wwan_iface=wwan_iface,
            )
        )

    return results


def find_qmi_for_tty(tty_port: str) -> tuple[str, str]:
    """Find (qmi_dev, wwan_iface) on the same physical USB modem as tty_port."""
    if not tty_port:
        return "", ""
    real = os.path.realpath(tty_port)
    for m in discover_usb_modems():
        for p in m.ports:
            if os.path.realpath(p.dev) == real:
                return m.qmi_dev, m.wwan_iface
    return "", ""


def generate_udev_and_asterisk_config(modems: list[DiscoveredModem]) -> dict:
    """Generate persistent udev rules + Asterisk quectel.conf snippet for discovered modems.

    Binds by physical USB slot (KERNELS==usb_path + bInterfaceNumber) so ports never drift
    across reboots and swapping a faulty modem into the same physical USB slot works seamlessly.
    """
    udev_lines = [
        "# /etc/udev/rules.d/99-scc-plus-modems.rules",
        "# Generated by SCC-plus. Reload with:",
        "#   sudo udevadm control --reload-rules && sudo udevadm trigger",
        "",
    ]
    asterisk_lines = [
        "; /etc/asterisk/quectel.conf snippet (generated by SCC-plus)",
        "; Uses stable udev symlinks (or /dev/serial/by-path) to prevent ttyUSB drift.",
        "",
    ]

    for idx, m in enumerate(modems, start=1):
        slot = f"slot{idx}"
        udev_lines.append(f"# Slot {idx}: USB {m.usb_path} ({m.manufacturer} {m.product} {m.vid}:{m.pid})")
        for iface, suffix in (("01", "audio"), ("02", "voice"), ("03", "sms")):
            udev_lines.append(
                f'SUBSYSTEM=="tty", KERNELS=="{m.usb_path}:1.{int(iface)}", '
                f'SYMLINK+="ec20-{slot}-{suffix}"'
            )
        udev_lines.append("")

        by_path_audio = next((p.by_path for p in m.ports if p.interface == "01"), "")
        by_path_voice = next((p.by_path for p in m.ports if p.interface == "02"), "")
        asterisk_lines.extend(
            [
                f"[quectel{idx - 1}]",
                f"audio=/dev/ec20-{slot}-audio",
                f"data=/dev/ec20-{slot}-voice",
                f"; Alternative raw by-path (no udev needed):",
                f"; audio={by_path_audio or '(not detected)'}",
                f"; data={by_path_voice or '(not detected)'}",
                "",
            ]
        )

    return {
        "udev_rules": "\n".join(udev_lines),
        "asterisk_conf": "\n".join(asterisk_lines),
    }
