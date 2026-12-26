"""SCC-plus per-module QMI cellular data control + comprehensive diagnostics engine.

Iron rules preserved:
  - Pure QMI (wwanX), NEVER add a default route on wwanX, NEVER modify /etc/resolv.conf.
  - Isolate bearer handles, DHCP and source routing by module and USB enumeration.
  - Cross-distro binary resolution (/usr/sbin, /sbin fallback for Debian/Ubuntu/Armbian).

New in SCC-plus:
  - Fixed legacy bugs (manual APN respected, operator dict bug fixed, targeted qmicli cleanup).
  - 7-layer dial-up & network diagnostics (`diagnose()`) pinpointing hardware, usbnet mode,
    SIM/CPIN, flight mode/signal, CS/PS/LTE registration, APN/PDP, IMS/VoLTE, and QMI/DHCP issues.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time

from core.apn_db import detect_carrier

log = logging.getLogger("scc-plus.data")

USBNET_MODES = {0: "PPP/QMI", 1: "ECM", 2: "MBIM", 3: "RNDIS"}
REG_STAT_TEXT = {
    0: "未注册（未搜网）",
    1: "已注册（本地网）",
    2: "搜索网络中",
    3: "注册被运营商拒绝",
    4: "未知状态",
    5: "已注册（漫游）",
}


def _which_sys(name: str) -> str:
    """Resolve system binary across PATH + /usr/sbin + /sbin (systemd-safe on Debian/Ubuntu)."""
    found = shutil.which(name)
    if found:
        return found
    for prefix in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        cand = os.path.join(prefix, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return ""


def _run(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", f"timeout ({timeout}s)"
    except FileNotFoundError as e:
        return -2, "", f"command not found: {e}"
    except Exception as e:
        return -3, "", str(e)


class QmiDataController:
    """Per-module isolated QMI data controller."""

    def __init__(
        self,
        qmi_dev: str,
        iface: str,
        state_dir: str,
        script_dir: str,
        apn: str = "",
        store=None,
        imei: str = "",
        identity=None,
        binding_valid=None,
    ):
        if not qmi_dev or not iface:
            raise ValueError("QMI 控制端口和网卡均须明确指定")
        self.qmi_dev = qmi_dev
        self.iface = iface
        self.identity = identity or self.usb_identity(qmi_dev, iface)
        self._binding_valid = binding_valid
        self._invalidated = threading.Event()
        self._cancel = threading.Event()
        self._operation = threading.Lock()
        self._traffic_lock = threading.RLock()
        self._policy_lock = threading.RLock()
        self._stopping = False
        self._policy_ip = ""
        self._legacy_policy = False
        self._total_rx = self._total_tx = 0
        self.apn = apn or ""
        self.state_dir = state_dir
        self.script_dir = script_dir
        self.store = store
        self.imei = imei or ""

        binding = hashlib.sha256(repr((imei, self.identity, iface, qmi_dev)).encode()).hexdigest()[:24]
        self._binding = binding
        self._state_file = os.path.join(state_dir, f"qmi_handle_{binding}")
        self._pidfile = f"/run/udhcpc-{binding}.pid"
        self._dnsfile = f"/run/udhcpc-{binding}.dns"
        self._udhcpc_log = os.path.join(state_dir, f"udhcpc-{binding}.log")

        self._handle, self._cid = self._load_handle()
        self._ip_type: int | None = None
        self._udhcpc_proc = None
        self._udhcpc_logf = None
        self._dialing = False
        self._lock = threading.Lock()
        self._op_log: list[str] = []
        self._traffic_sid: int = 0
        self._base_rx: int = 0
        self._base_tx: int = 0

    @staticmethod
    def usb_identity(qmi_dev, iface, usb_path=""):
        """Both endpoints must resolve to the same live USB interface and enumeration."""
        if (not re.fullmatch(r"/dev/cdc-wdm[0-9]+", qmi_dev or "")
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", iface or "")):
            return None
        control = "/sys/class/usbmisc/" + os.path.basename(qmi_dev) + "/device"
        network = "/sys/class/net/" + iface + "/device"
        try:
            if not os.path.samefile(control, network) or not os.path.exists(qmi_dev):
                return None
            real = os.path.realpath(control)
            usb = os.path.basename(os.path.dirname(real))
            if not usb or (usb_path and usb != usb_path):
                return None
            if not os.path.exists(f"/sys/class/net/{iface}/qmi/raw_ip"):
                return None
            return usb, os.stat(real).st_ino, os.stat(qmi_dev).st_ctime_ns, os.stat(network).st_ino
        except OSError:
            return None

    @staticmethod
    def serial_matches_usb(ser, port: str, usb_path: str) -> bool:
        """Check that the open AT file descriptor still belongs to this USB device."""
        try:
            tty = os.path.basename(os.path.realpath(port))
            if not re.fullmatch(r"tty(?:USB|ACM)[0-9]+", tty) or not usb_path:
                return False
            # Checking the path alone would accept a new node reusing an old tty number.
            if not os.path.samefile(port, ser.fileno()):
                return False
            interface = os.path.realpath(f"/sys/class/tty/{tty}/device")
            # usb-serial exposes an extra ttyUSBn child below the USB interface.
            if os.path.basename(interface) == tty:
                interface = os.path.dirname(interface)
            return os.path.samefile(os.path.dirname(interface), f"/sys/bus/usb/devices/{usb_path}")
        except (AttributeError, OSError, TypeError, ValueError):
            return False

    def _same_usb(self):
        return (not self._invalidated.is_set() and self.identity is not None
                and self.usb_identity(self.qmi_dev, self.iface) == self.identity)

    def _current(self):
        return self._same_usb() and (self._binding_valid is None or self._binding_valid())

    def invalidate(self):
        """Cancel queued jobs without issuing any command on a reassigned device."""
        self._invalidated.set()
        self._cancel.set()
        if self._traffic_sid:
            threading.Thread(target=self.sync_traffic, args=(False,), daemon=True).start()
        if self._udhcpc_proc:
            threading.Thread(target=self._kill_udhcpc, daemon=True).start()

    def _olog(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] [{self.iface}] {msg}"
        log.info("QMI: %s", line)
        self._op_log.append(line)
        if len(self._op_log) > 200:
            self._op_log.pop(0)

    def get_op_log(self, last_n: int = 100) -> list[str]:
        return self._op_log[-last_n:]

    def clear_op_log(self) -> None:
        self._op_log.clear()

    def _load_handle(self) -> tuple[str | None, str | None]:
        try:
            with open(self._state_file, "r", encoding="utf-8") as f:
                parts = f.read().strip().split(",")
                supported = len(parts) in (2, 3) or (len(parts) == 4 and parts[3] == "v2")
                if supported and parts[0].isdigit() and (not parts[1] or parts[1].isdigit()):
                    if len(parts) >= 3 and parts[2]:
                        self._policy_ip = str(ipaddress.IPv4Address(parts[2]))
                        # Existing v1.16.1 connections keep their original table until disconnect.
                        self._legacy_policy = len(parts) == 3
                    return parts[0], parts[1] or None
        except (ValueError, OSError):
            pass
        return None, None

    def _save_handle(self, handle: str, cid: str | None = None) -> None:
        try:
            os.makedirs(self.state_dir, exist_ok=True)
            with open(self._state_file, "w", encoding="utf-8") as f:
                marker = ",v2" if self._policy_ip and not self._legacy_policy else ""
                f.write(f"{handle},{cid or ''},{self._policy_ip}{marker}")
        except OSError:
            pass

    def _clear_handle(self) -> None:
        self._handle = None
        self._cid = None
        self._ip_type = None
        try:
            os.remove(self._state_file)
        except OSError:
            pass

    @staticmethod
    def find_qmi_holder(qmi_dev: str) -> str:
        """Inspect /proc/<pid>/fd to detect if another process (e.g. vohive/ModemManager) holds qmi_dev."""
        if not qmi_dev or not os.path.isdir("/proc"):
            return ""
        target_real = os.path.realpath(qmi_dev)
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
            for fd in fds:
                try:
                    link = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                if link == qmi_dev or link == target_real:
                    try:
                        with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="ignore") as cf:
                            comm = cf.read().strip()
                    except OSError:
                        comm = f"pid-{pid}"
                    if comm == "qmi-proxy":
                        continue
                    return f"{comm} (PID {pid})"
        return ""

    def reset_traffic_tracking(self) -> None:
        with self._traffic_lock:
            self._traffic_sid = 0
            self._total_rx = self._total_tx = 0

    def _qmi_run(self, args: list[str], timeout: int = 30, retries: int = 1) -> tuple[int, str, str]:
        qmicli = _which_sys("qmicli")
        if not qmicli:
            return -2, "", "qmicli 未安装 (请安装 libqmi-utils)"
        cmd = [qmicli, "-d", self.qmi_dev] + args
        last = (-1, "", "not run")
        for attempt in range(retries + 1):
            if not self._current() or (self._cancel.is_set() and not any(
                    a.startswith("--wds-stop-network") for a in args)):
                return -1, "", "QMI 任务已取消或 USB 绑定已变更"
            rc, out, err = _run(cmd, timeout=timeout)
            # A transient AT verification failure must not lose a successful WDS
            # start/stop result on the same USB enumeration. No new command is
            # allowed until the worker verifies this enumeration again.
            bearer_result = rc == 0 and any(a.startswith(("--wds-start-network=", "--wds-stop-network="))
                                            for a in args)
            if not self._current() and not (bearer_result and self._same_usb()):
                return -1, "", "QMI 命令执行期间 USB 绑定已变更"
            if rc == 0:
                return rc, out, err
            last = (rc, out, err)
            if "endpoint hangup" in (err or "").lower():
                holder = self.find_qmi_holder(self.qmi_dev)
                if holder:
                    self._olog(f"QMI 通道被其他进程占用: {holder}")
                    return rc, out, f"QMI 设备 {self.qmi_dev} 正被进程 {holder} 占用，请先释放或停用该进程"
            if attempt < retries and self._cancel.wait(1.5):
                break
        return last

    def _policy_table_id(self) -> int:
        if self._legacy_policy:
            key = hashlib.sha256(self.iface.encode()).digest()
            return 100000 + int.from_bytes(key[:3], "big")
        # Removing a netdev drops its routes but may leave old source rules.
        # Keep the new per-enumeration range separate from legacy iface tables.
        return 20000000 + int(self._binding[:8], 16) % 2000000000

    def _policy_rule(self, ipv4):
        tid = self._policy_table_id()
        return ["from", f"{ipv4}/32", "table", str(tid), "pref", str(1000 + tid % 29000)]

    def _setup_policy_route(self, ipv4: str) -> bool:
        with self._policy_lock:
            if not ipv4 or not self._current() or self._cancel.is_set():
                return False
            if self._policy_ip == ipv4:
                return True
            if self._policy_ip:
                self._clear_policy_route()
            ip = _which_sys("ip") or "ip"
            tid = str(self._policy_table_id())
            rc, out, err = _run([ip, "route", "show", "table", tid], timeout=6)
            if out.strip() or (rc and "does not exist" not in err):
                self._olog(f"无法确认路由表 {tid} 空闲，保留现有配置")
                return False
            rc, out, _ = _run([ip, "-4", "rule", "show", "table", tid], timeout=6)
            if rc or out.strip():
                self._olog(f"路由表 {tid} 已有策略规则或无法确认，保留现有配置")
                return False
            route = ["default", "dev", self.iface, "table", tid]
            if not self._current() or _run([ip, "route", "add", *route], timeout=6)[0]:
                return False
            if not self._current():
                return False
            if _run([ip, "rule", "add", *self._policy_rule(ipv4)], timeout=6)[0]:
                if self._current():
                    _run([ip, "route", "del", *route], timeout=6)
                return False
            self._policy_ip = ipv4
            if self._handle:
                self._save_handle(self._handle, self._cid)
            self._olog(f"已建立独立源策略路由 table {tid} (from {ipv4} -> {self.iface})")
            return True

    def _clear_policy_route(self) -> None:
        with self._policy_lock:
            if not self._policy_ip or not self._current():
                return
            ip = _which_sys("ip") or "ip"
            _run([ip, "rule", "del", *self._policy_rule(self._policy_ip)], timeout=6)
            if not self._current():
                return
            _run([ip, "route", "del", "default", "dev", self.iface, "table",
                  str(self._policy_table_id())], timeout=6)
            self._policy_ip = ""
            self._legacy_policy = False
            if self._handle and self._current():
                self._save_handle(self._handle, self._cid)

    def get_dns_servers(self) -> list[str]:
        if not self._current():
            return []
        servers: list[str] = []
        try:
            raw = open(self._dnsfile, "r", encoding="utf-8").read()
            for tok in re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", raw):
                if tok not in servers:
                    servers.append(tok)
        except OSError:
            pass
        for fb in ("223.5.5.5", "1.1.1.1"):
            if fb not in servers:
                servers.append(fb)
        return servers

    def _kill_udhcpc(self) -> None:
        proc = self._udhcpc_proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=4)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        self._udhcpc_proc = None
        if self._udhcpc_logf:
            try:
                self._udhcpc_logf.close()
            except Exception:
                pass
            self._udhcpc_logf = None
        # Neither PID files nor command-line patterns prove process ownership.

    def _step_driver_raw_ip(self) -> bool:
        raw_ip_path = f"/sys/class/net/{self.iface}/qmi/raw_ip"
        ip_bin = _which_sys("ip") or "ip"
        try:
            with open(raw_ip_path, "r", encoding="utf-8") as raw:
                cur = raw.read().strip()
            if cur == "Y":
                self._olog("驱动侧 raw_ip 已是 Y")
                return True
        except OSError as e:
            self._olog(f"读取 {raw_ip_path} 失败: {e}")
            return False
        try:
            # Opening sysfs before taking the link down catches read-only mounts.
            with open(raw_ip_path, "w", encoding="utf-8") as f:
                if not self._current() or self._cancel.is_set():
                    return False
                if _run([ip_bin, "link", "set", self.iface, "down"], timeout=8)[0]:
                    return False
                try:
                    f.write("Y\n")
                    f.flush()
                finally:
                    if self._current():
                        _run([ip_bin, "link", "set", self.iface, "up"], timeout=8)
        except OSError as e:
            self._olog(f"写入 raw_ip=Y 失败: {e}")
            return False
        return True

    def _step_dhcp(self) -> bool:
        udhcpc = _which_sys("udhcpc")
        ip_bin = _which_sys("ip") or "ip"
        if not udhcpc:
            self._olog("失败: 未安装 udhcpc (Debian/Ubuntu 请执行 apt install udhcpc)")
            return False
        script = os.path.join(self.script_dir, "udhcpc-noroute.sh")
        if not os.path.isfile(script):
            self._olog(f"失败: 缺少 DHCP 脚本 {script}")
            return False
        if not os.access(script, os.X_OK):
            try:
                os.chmod(script, 0o755)
            except OSError as e:
                self._olog(f"无法给 DHCP 脚本加执行权限: {e}")
                return False

        self._kill_udhcpc()
        if not self._current() or self._cancel.is_set():
            return False
        _run([ip_bin, "link", "set", self.iface, "up"], timeout=8)
        cmd = [udhcpc, "-f", "-n", "-i", self.iface, "-s", script, "-p", self._pidfile]
        self._olog(f"启动 DHCP: {' '.join(cmd)}")
        if not self._current() or self._cancel.is_set():
            return False
        try:
            env = dict(os.environ, SCC_DHCP_INTERFACE=self.iface, SCC_DHCP_BINDING=self._binding,
                       SCC_DHCP_IFINDEX=str(socket.if_nametoindex(self.iface)))
            if not self._current() or self._cancel.is_set():
                return False
            lf = open(self._udhcpc_log, "w", encoding="utf-8")
            self._udhcpc_logf = lf
            proc = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, start_new_session=True, env=env)
            self._udhcpc_proc = proc
        except OSError as e:
            self._kill_udhcpc()
            self._olog(f"启动 udhcpc 失败: {e}")
            return False

        deadline = time.time() + 25
        while time.time() < deadline and self._current() and not self._cancel.is_set():
            if proc.poll() is not None:
                self._kill_udhcpc()
                self._olog(f"udhcpc 提前退出 (rc={proc.returncode})")
                try:
                    self._olog(open(self._udhcpc_log, encoding="utf-8", errors="replace").read()[-400:])
                except OSError:
                    pass
                return False
            v4 = self.get_ipv4()
            if v4:
                self._olog(f"DHCP 成功获取 IPv4: {v4}")
                if not self._setup_policy_route(v4):
                    self._kill_udhcpc()
                    return False
                self._traffic_begin()
                return True
            time.sleep(1.0)
        self._olog("DHCP 超时 (25s 内未获取到 IPv4)")
        self._kill_udhcpc()
        return False

    def _dial_once(self, ip_type: int, apn: str | None) -> bool:
        ip_bin = _which_sys("ip") or "ip"
        wds_arg = f"--wds-start-network=apn={apn},ip-type={ip_type}" if apn else f"--wds-start-network=ip-type={ip_type}"
        self._olog(f"建立 bearer: {wds_arg}")
        rc, out, err = self._qmi_run([wds_arg, "--client-no-release-cid"], timeout=45, retries=1)
        if rc == 0:
            m = re.search(r"Packet data handle:\s*'(\d+)'", out)
            c = re.search(r"CID:\s*'(\d+)'", out)
            if m:
                self._handle, self._cid = m.group(1), (c.group(1) if c else None)
                self._save_handle(self._handle, self._cid)
                self._olog(f"Bearer 已建立 handle={self._handle} cid={self._cid}")
        else:
            self._olog(f"start-network 失败: {(err or out).strip()[:180]}")
            return False

        if not self._handle or not self._current():
            return False
        if self._cancel.wait(1.5) or not self._current():
            return False
        if ip_type == 4:
            if not self._step_dhcp():
                return False
        else:
            sysctl = _which_sys("sysctl")
            if sysctl:
                _run([sysctl, "-w", f"net.ipv6.conf.{self.iface}.disable_ipv6=0"], timeout=8)
            args = ["--wds-get-current-settings"]
            if self._cid:
                args += [f"--client-cid={self._cid}", "--client-no-release-cid"]
            rc, out, err = self._qmi_run(args, timeout=15, retries=0)
            m6 = re.search(r"IPv6 address:\s*([0-9a-fA-F:]+/\d+)", out or "")
            if not m6:
                self._olog(f"未获取到 IPv6 地址: {(err or out).strip()[:150]}")
                return False
            if not self._current() or self._cancel.is_set():
                return False
            _run([ip_bin, "link", "set", self.iface, "up"], timeout=8)
            if not self._current() or self._cancel.is_set():
                return False
            if _run([ip_bin, "-6", "addr", "add", m6.group(1), "dev", self.iface], timeout=8)[0]:
                return False
            self._olog(f"已配置 IPv6: {m6.group(1)}")

        self._ip_type = ip_type
        return True

    def start_async(self, detected_apn: str = "") -> tuple[bool, str]:
        with self._lock:
            if self._stopping or not self._current():
                return False, "正在断开或设备绑定已变化，请等待重新识别"
            if self._dialing:
                return True, "正在拨号中，请稍候"
            holder = self.find_qmi_holder(self.qmi_dev)
            if holder:
                return False, f"QMI 设备正被进程 {holder} 占用"
            self._cancel.clear()
            self._dialing = True
            manual = self.apn.strip()
            apn = (manual or detected_apn or "").strip()

        def _job():
            try:
                with self._operation:
                    if self._cancel.is_set() or not self._current():
                        return
                    if not self._step_driver_raw_ip():
                        return
                    # Keep one owner for bearer, DHCP and policy route. A queued
                    # disconnect cancels this job and runs after its last command.
                    attempts = [(4, manual or None)]
                    if not manual and apn:
                        attempts.append((4, apn))
                    attempts.append((6, apn or None))
                    for family, chosen in attempts:
                        if self._cancel.is_set() or not self._current():
                            return
                        if self._handle:
                            self._kill_udhcpc()
                            self._clear_policy_route()
                            self._stop_bearer()
                            if self._handle:
                                return
                        if self._cancel.is_set() or not self._current():
                            return
                        if self._dial_once(family, chosen):
                            if not self._cancel.is_set():
                                self._olog(f"IPv{family} 拨号成功")
                            return
                    if self._handle and self._current():
                        self._stop_bearer()
                    self._olog("IPv4/IPv6 拨号失败，请检查诊断信息")
            except Exception as e:
                self._olog(f"拨号异常: {e}")
            finally:
                with self._lock:
                    self._dialing = False

        threading.Thread(target=_job, daemon=True, name=f"qmi-dial-{self.iface}").start()
        return True, "已启动后台拨号"

    def _stop_bearer(self) -> None:
        if self._handle and self._current():
            args = [f"--wds-stop-network={self._handle}"]
            if self._cid:
                args.append(f"--client-cid={self._cid}")
            rc, _, err = self._qmi_run(args, timeout=20, retries=0)
            if rc:
                self._olog(f"停止 bearer 失败: {err[:120]}")
                return
            self._clear_handle()

    def stop_async(self) -> tuple[bool, str]:
        with self._lock:
            if self._stopping:
                return True, "正在断开"
            if not self._current():
                return False, "USB 绑定已变更，请重新识别"
            self._stopping = True
            self._cancel.set()

        def _job():
            try:
                with self._operation:
                    self._kill_udhcpc()
                    if not self._current():
                        return
                    self.sync_traffic(False)
                    self._clear_policy_route()
                    ip = _which_sys("ip") or "ip"
                    if self._handle and self._current():
                        _run([ip, "addr", "flush", "dev", self.iface], timeout=8)
                        if self._current():
                            _run([ip, "link", "set", self.iface, "down"], timeout=8)
                        self._stop_bearer()
                    if not self._handle:
                        self._olog("已断开")
            finally:
                with self._lock:
                    self._stopping = False

        threading.Thread(target=_job, daemon=True, name=f"qmi-stop-{self.iface}").start()
        return True, "正在断开"

    def get_ipv4(self) -> str:
        if not self._current():
            return ""
        ip_bin = _which_sys("ip") or "ip"
        rc, out, _ = _run([ip_bin, "-4", "addr", "show", self.iface], timeout=8)
        if rc != 0 or not self._current():
            return ""
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", out)
        return m.group(1) if m else ""

    def get_ipv6(self) -> list[str]:
        if not self._current():
            return []
        ip_bin = _which_sys("ip") or "ip"
        rc, out, _ = _run([ip_bin, "-6", "addr", "show", self.iface], timeout=8)
        if rc != 0 or not self._current():
            return []
        return re.findall(r"inet6\s+([0-9a-fA-F:]+)/\d+\s+scope global", out)

    def get_dns(self) -> list[str]:
        if not self._current():
            return []
        try:
            with open(self._dnsfile, "r", encoding="utf-8") as f:
                return [ln.strip() for ln in f if ln.strip()]
        except OSError:
            return []

    def read_iface_bytes(self) -> tuple[int, int]:
        """Read kernel rx/tx byte counters from /sys/class/net/<iface>/statistics/."""
        base = f"/sys/class/net/{self.iface}/statistics"
        try:
            with open(f"{base}/rx_bytes", "r", encoding="utf-8") as frx:
                rx = int(frx.read().strip())
            with open(f"{base}/tx_bytes", "r", encoding="utf-8") as ftx:
                tx = int(ftx.read().strip())
            return rx, tx
        except (OSError, ValueError):
            return -1, -1

    def _traffic_begin(self) -> None:
        self.sync_traffic(True)

    def sync_traffic(self, connected: bool) -> None:
        if not (self.store and self.imei):
            return
        with self._traffic_lock:
            if not connected and not self._traffic_sid:
                return
            rx, tx = self.read_iface_bytes() if self._current() else (-1, -1)
            if not self._current():
                connected, rx, tx = False, -1, -1
            try:
                if not self._traffic_sid:
                    if min(rx, tx) < 0:
                        return
                    self._traffic_sid = self.store.traffic_start_session(self.imei, self.iface)
                    self._total_rx = self._total_tx = 0
                    self._base_rx, self._base_tx = rx, tx
                if min(rx, tx) >= 0:
                    self._total_rx += rx - self._base_rx if rx >= self._base_rx else rx
                    self._total_tx += tx - self._base_tx if tx >= self._base_tx else tx
                    self._base_rx, self._base_tx = rx, tx
                update = self.store.traffic_update_session if connected else self.store.traffic_end_session
                update(self._traffic_sid, self._total_rx, self._total_tx)
                if not connected:
                    self._traffic_sid = 0
            except Exception as exc:
                log.warning("流量统计写入失败: %s", exc)

    def test_egress(self) -> dict:
        """Test bot egress connectivity strictly through this wwanX source-policy route."""
        import socket
        from core.notify import _resolve_ipv4_via_source

        v4 = self.get_ipv4()
        if not v4:
            return {"ok": False, "error": f"{self.iface} 尚未拨号获取 IPv4，无法测试出口"}
        if not self._setup_policy_route(v4):
            return {"ok": False, "error": "无法验证出口策略路由"}
        dns_list = self.get_dns_servers()
        targets = [
            ("QQ 机器人 API", "bots.qq.com", 443, False),
            ("Bark / 国内 HTTPS", "api.day.app", 443, False),
            ("Telegram API", "api.telegram.org", 443, True),
        ]
        results = []
        any_ok = False
        for name, host, port, optional in targets:
            if not self._current():
                return {"ok": False, "error": "测试期间 USB 绑定已变更，请重新识别"}
            t0 = time.time()
            ip = _resolve_ipv4_via_source(host, v4, dns_list, timeout=3.0)
            if not ip:
                results.append({"name": name, "host": host, "ok": False, "optional": optional, "ms": 0, "detail": "DNS 解析超时"})
                continue
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if not self._current():
                    return {"ok": False, "error": "测试期间 USB 绑定已变更，请重新识别"}
                s.settimeout(4.0)
                s.bind((v4, 0))
                s.connect((ip, port))
                ms = round((time.time() - t0) * 1000)
                any_ok = True
                results.append({"name": name, "host": host, "ok": True, "optional": optional, "ms": ms, "detail": f"{ip} · {ms}ms"})
            except Exception as e:
                results.append({"name": name, "host": host, "ok": False, "optional": optional, "ms": 0, "detail": f"{ip} 不可达 ({type(e).__name__})"})
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        return {"ok": any_ok, "iface": self.iface, "ipv4": v4, "dns": dns_list, "results": results}

    def get_status(self) -> dict:
        v4 = self.get_ipv4()
        v6 = self.get_ipv6()
        if not self._current():
            v4, v6 = "", []
        conn = bool(v4 or v6)
        self.sync_traffic(conn)
        traffic = self.store.traffic_summary(self.imei) if (self.store and self.imei) else None
        return {
            "mode": "qmi",
            "qmi_dev": self.qmi_dev,
            "iface": self.iface,
            "apn": self.apn,
            "dialing": self._dialing or self._stopping,
            "connected": conn,
            "ip_type": self._ip_type or (4 if v4 else (6 if v6 else None)),
            "ipv4": v4,
            "ipv6": v6,
            "dns": self.get_dns(),
            "traffic": traffic,
        }

    def ping_test(self, target: str, count: int = 3, timeout: int = 10) -> dict:
        target = (target or "").strip()
        if not target or target.startswith("-") or not re.fullmatch(r"[A-Za-z0-9.:-]+", target):
            return {"ok": False, "avg_ms": 0.0, "loss_pct": 100.0, "raw": "无效的 Ping 目标地址"}
        if not self._current():
            return {"ok": False, "avg_ms": 0.0, "loss_pct": 100.0, "raw": "USB 绑定已变更，请重新识别"}
        ping_bin = _which_sys("ping")
        if not ping_bin:
            return {"ok": False, "avg_ms": 0.0, "loss_pct": 100.0, "raw": "ping 未安装 (请安装 iputils-ping)"}
        is_v6 = ":" in target
        cmd = [ping_bin] + (["-6"] if is_v6 else ["-4"]) + ["-c", str(int(count)), "-W", "3", "-I", self.iface, "--", target]
        rc, out, err = _run(cmd, timeout=timeout + 8)
        res = {"ok": rc == 0, "avg_ms": 0.0, "loss_pct": 100.0, "raw": (out or err).strip()}
        m_loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
        if m_loss:
            res["loss_pct"] = float(m_loss.group(1))
        m_rtt = re.search(r"=\s*[\d.]+/([\d.]+)/", out)
        if m_rtt:
            res["avg_ms"] = float(m_rtt.group(1))
        return res

    # ------------------------------------------------------------------
    # 7-Layer Cellular Dial-up & Network Diagnostics Engine
    # ------------------------------------------------------------------
    def diagnose(self, worker) -> dict:
        """Run end-to-end diagnostics for why dial-up / internet / SMS may fail."""
        checks: list[dict] = []
        suggestions: list[str] = []

        def add(step: str, status: str, summary: str, detail: str = "", suggestion: str = ""):
            checks.append({"step": step, "status": status, "summary": summary, "detail": detail})
            if suggestion:
                suggestions.append(suggestion)

        # 1. System tools & QMI hardware device nodes
        missing_tools = [t for t in ("qmicli", "udhcpc", "ip", "ping") if not _which_sys(t)]
        qmi_exists = os.path.exists(self.qmi_dev)
        iface_exists = os.path.isdir(f"/sys/class/net/{self.iface}")
        if missing_tools or not qmi_exists or not iface_exists:
            det = f"缺工具={missing_tools or '无'}, qmi={self.qmi_dev}({'存在' if qmi_exists else '缺失'}), iface={self.iface}({'存在' if iface_exists else '缺失'})"
            sug = []
            if missing_tools:
                sug.append(f"安装缺失系统工具: {', '.join(missing_tools)}")
            if not qmi_exists or not iface_exists:
                sug.append("检查模块 usbnet 模式是否为 0 (PPP/QMI)，以及内核 qmi_wwan 驱动是否加载")
            add("1. 系统工具与 QMI 硬件接口", "fail", "工具或 QMI 设备缺失", det, "；".join(sug))
        else:
            raw_ip = ""
            try:
                raw_ip = open(f"/sys/class/net/{self.iface}/qmi/raw_ip").read().strip()
            except OSError:
                raw_ip = "不可读"
            add("1. 系统工具与 QMI 硬件接口", "ok", f"{self.qmi_dev} + {self.iface} 就绪", f"raw_ip={raw_ip}")

        # 2-6. AT layer diagnostics via worker serialized lock
        at_diag: dict = {}
        try:
            def _probe(m):
                return {
                    "sim_state": m.get_sim_state(),
                    "imsi": _safe_call(m.get_imsi, ""),
                    "iccid": _safe_call(m.get_iccid, ""),
                    "flight": _safe_call(m.get_flight_mode, False),
                    "signal": _safe_call(m.get_signal, {}),
                    "reg": _safe_call(m.get_registration, {}),
                    "ps_reg": _safe_call(m.get_ps_registration, {}),
                    "operator": _safe_call(m.get_operator, {}),
                    "nwinfo": _safe_call(m.get_network_info, {}),
                    "pdp_ims": _safe_call(m.get_pdp_and_ims, {}),
                    "model_info": _safe_call(m.get_model_info, {}),
                    "band_mbn": _safe_call(m.get_band_and_mbn, {}),
                }
            at_diag = worker.run_with_modem(_probe, op_name="diagnose")
        except Exception as e:
            add("2. AT 串口通信", "fail", "无法打开模块 AT 串口", str(e), "检查模块是否掉线、供电是否不足或串口被其他进程占用")
            return {"ok": False, "checks": checks, "suggestions": suggestions, "status": self.get_status()}

        # 2. SIM status
        sim_st = at_diag.get("sim_state", "")
        imsi = at_diag.get("imsi", "")
        if sim_st == "READY" and imsi:
            add("2. SIM 卡状态", "ok", "SIM 就绪 (READY)", f"IMSI={imsi} · ICCID={at_diag.get('iccid', '-')}")
        else:
            add(
                "2. SIM 卡状态",
                "fail",
                f"SIM 异常: {sim_st or '无响应'}",
                f"IMSI={imsi or '空'}",
                "检查 SIM/eSIM 卡是否插好、是否需要 PIN 解锁，或 eSIM 是否尚未启用任何 Profile",
            )

        # 3. Radio / Flight mode / Signal
        flight = at_diag.get("flight", False)
        sig = at_diag.get("signal") or {}
        rssi = sig.get("rssi")
        dbm = sig.get("dbm")
        nw = at_diag.get("nwinfo") or {}
        if flight:
            add("3. 射频与信号", "fail", "飞行模式已开启 (CFUN=0)", "", "请在设备概览中关闭飞行模式 (AT+CFUN=1)")
        elif rssi is None or rssi == 99 or rssi == 0:
            add(
                "3. 射频与信号",
                "fail",
                f"无信号 (RSSI={rssi})",
                f"制式={nw.get('rat') or '无服务'} · QCSQ={nw.get('qcsq') or '-'}",
                "检查 4G 天线是否接紧、所在位置信号覆盖，或确认卡是否已停机/欠费",
            )
        elif rssi < 10:
            add(
                "3. 射频与信号",
                "warn",
                f"信号偏弱 (RSSI={rssi}, {dbm}dBm)",
                f"制式={nw.get('rat') or '-'} · 频段={nw.get('band') or '-'}",
                "信号较弱可能导致拨号丢包或断流，建议调整天线位置",
            )
        else:
            add(
                "3. 射频与信号",
                "ok",
                f"信号正常 (RSSI={rssi}, {dbm}dBm)",
                f"制式={nw.get('rat') or '-'} · 频段={nw.get('band') or '-'}",
            )

        # 4. CS & PS/LTE Registration
        cs_stat = (at_diag.get("reg") or {}).get("stat")
        ps = at_diag.get("ps_reg") or {}
        lte_stat = ps.get("cereg") if ps.get("cereg") is not None else ps.get("cgreg")
        oper_name = (at_diag.get("operator") or {}).get("oper", "")
        if lte_stat in (1, 5):
            add(
                "4. 网络注册 (CS / LTE分组域)",
                "ok",
                f"分组域已注册 ({REG_STAT_TEXT.get(lte_stat, lte_stat)})",
                f"运营商={oper_name or '-'} · CS={REG_STAT_TEXT.get(cs_stat, cs_stat)}",
            )
        else:
            sug = "分组域(LTE/数据)未注册，无法拨号。"
            if lte_stat == 3:
                sug += " 运营商拒绝注册（可能欠费停机、物联卡机卡绑定、或海外卡未开漫游）。"
            else:
                sug += " 请检查天线、SIM 卡是否支持本地 4G 频段，或等待搜网完成。"
            add(
                "4. 网络注册 (CS / LTE分组域)",
                "fail",
                f"分组域未注册 ({REG_STAT_TEXT.get(lte_stat, lte_stat)})",
                f"运营商={oper_name or '-'} · CS={REG_STAT_TEXT.get(cs_stat, cs_stat)}",
                sug,
            )

        # 5. USBNet mode + APN / PDP + IMS/VoLTE
        pdp_ims = at_diag.get("pdp_ims") or {}
        usbnet_raw = pdp_ims.get("usbnet", "")
        m_usb = re.search(r'"usbnet",(\d)', usbnet_raw)
        usbnet_mode = int(m_usb.group(1)) if m_usb else None
        if usbnet_mode is not None and usbnet_mode != 0:
            add(
                "5. USB 网络模式 (QCFG usbnet)",
                "fail",
                f"当前为 {USBNET_MODES.get(usbnet_mode, usbnet_mode)} 模式，非 QMI",
                usbnet_raw,
                'SCC-plus 使用纯 QMI（保证 Asterisk 语音不中断），请用 AT 终端执行 AT+QCFG="usbnet",0 后重启模块',
            )
        else:
            add("5. USB 网络模式 (QCFG usbnet)", "ok", "PPP/QMI 模式 (0)", usbnet_raw or "默认")

        carrier_hit = detect_carrier(imsi=imsi, cops_name=oper_name) or {}
        rec_apn = carrier_hit.get("apn", "")
        cgdcont = "; ".join(pdp_ims.get("cgdcont") or [])
        ims_raw = pdp_ims.get("ims", "")
        ims_warn = bool(ims_raw and re.search(r'"ims",2', ims_raw))
        if ims_warn:
            add(
                "6. APN / PDP 与 IMS (VoLTE)",
                "warn",
                "IMS/VoLTE 当前被强制关闭",
                f"推荐APN={rec_apn or '未识别'} · PDP={cgdcont or '-'} · IMS={ims_raw}",
                '广电/纯 LTE 卡需要 VoLTE 才能正常语音/短信，如遇异常可检查 AT+QCFG="ims",1 与 MBN 配置',
            )
        else:
            add(
                "6. APN / PDP 与 IMS (VoLTE)",
                "ok",
                f"推荐 APN: {rec_apn or '自动/未命中'}",
                f"PDP={cgdcont or '-'} · IMS={ims_raw or '模块未返回'}",
            )

        # 7. IP & No-Default-Route & Ping
        st = self.get_status()
        ip_bin = _which_sys("ip") or "ip"
        _, route_out, _ = _run([ip_bin, "route", "show", "default", "dev", self.iface], timeout=6)
        has_def_route = bool(route_out.strip())
        if st["connected"]:
            target = "223.5.5.5" if st["ipv4"] else "2400:3200::1"
            pr = self.ping_test(target, count=2, timeout=5)
            route_note = "⚠️ 发现残留默认路由！" if has_def_route else "无默认路由残留(符合铁律)"
            if pr["ok"]:
                add(
                    "7. 网卡 IP 与外网连通性",
                    "warn" if has_def_route else "ok",
                    f"外网连通 ({pr['avg_ms']}ms, 丢包 {pr['loss_pct']}%)",
                    f"IPv4={st['ipv4'] or '-'} · IPv6={','.join(st['ipv6']) or '-'} · {route_note}",
                    f"请清理 {self.iface} 默认路由" if has_def_route else "",
                )
            else:
                add(
                    "7. 网卡 IP 与外网连通性",
                    "fail",
                    f"已拿到 IP 但 Ping {target} 不通",
                    f"IPv4={st['ipv4'] or '-'} · IPv6={','.join(st['ipv6']) or '-'} · {route_note}",
                    "可能是 SIM 卡未开通数据流量、欠费停网、或 APN 不匹配（可尝试手动下发推荐 APN 后重拨）",
                )
        else:
            add(
                "7. 网卡 IP 与外网连通性",
                "warn",
                "当前未拨号（无 IP）",
                "点击开启数据开关后可实测拨号与连通性",
            )

        # 8. Read-only Hardware / Band / Carrier Compatibility Check
        mi = at_diag.get("model_info") or {}
        model_str = f"{mi.get('model') or ''} {mi.get('revision') or ''}".strip()
        model_up = model_str.upper()
        bm = at_diag.get("band_mbn") or {}
        bands = bm.get("lte_bands") or []
        band_txt = "/".join(f"B{b}" for b in bands[:14]) + ("…" if len(bands) > 14 else "")
        active_mbn = bm.get("active_mbn") or ""

        compat_issues: list[str] = []
        compat_level = "ok"

        # Domestic card on foreign regional hardware variants
        if imsi.startswith("460"):
            if re.search(r"\bEC2[05]-A\b|\bEC2[05]A\b", model_up):
                compat_level = "fail"
                compat_issues.append("检测到北美版模组 (-A)，频段不覆盖中国大陆运营商，硬件不支持国内卡")
            elif re.search(r"\bEC2[05]-E\b", model_up):
                compat_level = "warn"
                compat_issues.append("检测到欧洲版模组 (-E)，国内频段缺失（不支持电信，移动/联通覆盖受限）")
        if re.search(r"HDLG|CEHDG", model_up):
            compat_level = "warn"
            compat_issues.append("检测到纯数据后缀型号 (HDLG/CEHDG)，部分批次裁剪了语音/短信协议栈")

        # China Broadnet (46015): heavily relies on B28 (700MHz) + VoLTE
        if imsi.startswith("46015"):
            if bands and 28 not in bands:
                compat_level = "fail" if lte_stat not in (1, 5) else "warn"
                compat_issues.append("广电主打 B28(700MHz)，当前模组未开启/硬件不支持 B28；无移动共享 B41 基站时将无法入网（属硬件限制，需支持 B28 的模组）")
            if ims_warn or (lte_stat in (1, 5) and cs_stat not in (1, 5)):
                if compat_level == "ok":
                    compat_level = "warn"
                compat_issues.append("广电为纯 4G/5G 网络，短信与语音强依赖 VoLTE(IMS)")

        # China Telecom (46003 / 46005 / 46011): CDMA retired, SMS relies on VoLTE/IMS
        if imsi.startswith(("46003", "46005", "46011")):
            if bands and not ({1, 3, 5} & set(bands)):
                compat_level = "fail"
                compat_issues.append("当前模组缺少电信常用频段 B1/B3/B5，硬件可能不支持电信卡")
            if ims_warn or (lte_stat in (1, 5) and cs_stat not in (1, 5)):
                if compat_level == "ok":
                    compat_level = "warn"
                compat_issues.append("电信已退网 2G/3G，当前仅 LTE 注册或 IMS 未开，可能出现「能上网但无法收发短信」（需模组固件支持电信 VoLTE/MBN）")

        detail_parts = [
            f"型号={mi.get('model') or '-'}",
            f"固件={mi.get('revision') or '-'}",
            f"LTE频段={band_txt or '未返回'}",
            f"MBN={active_mbn or '未返回'}",
        ]
        if compat_issues:
            add(
                "8. 模组与运营商兼容性 (只读检测)",
                compat_level,
                "发现硬件/制式兼容风险",
                " · ".join(detail_parts),
                "；".join(compat_issues),
            )
        else:
            add(
                "8. 模组与运营商兼容性 (只读检测)",
                "ok",
                "未发现明显硬件/频段冲突",
                " · ".join(detail_parts),
            )

        return {
            "ok": True,
            "checks": checks,
            "suggestions": suggestions,
            "recommended_apn": rec_apn,
            "status": st,
        }


def _safe_call(fn, default):
    try:
        return fn()
    except Exception:
        return default
