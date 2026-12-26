"""SCC-plus Pure-Linux Cellular Failover Engine (「蜂窝网络-备援」).

Automatically monitors primary wired/Wi-Fi WAN connectivity and, ONLY on pure Linux hosts
with NET_ADMIN privileges (explicitly disabled on OpenWrt), installs and verifies a temporary
default route + DNS backup over a selected 4G QMI module when the primary
WAN goes down, and cleanly reverts as soon as the primary WAN recovers.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import deque

log = logging.getLogger("scc-plus.failover")

SO_BINDTODEVICE = 25
RESOLV_CONF = "/etc/resolv.conf"
RESOLV_BAK = "/run/scc-plus-resolv.conf.bak"

DEFAULT_FAILOVER_CFG: dict = {
    "enabled": False,
    "module": "",
    "check_interval": 15,
    "fail_threshold": 3,
    "recover_threshold": 3,
    "probe_targets": ["223.5.5.5:53", "1.1.1.1:443"],
    "metric": 800,
    "notify": True,
}

_SKIP_IFACE_PREFIXES = ("wwan", "lo", "docker", "br-", "veth", "virbr", "tailscale", "wg")


def is_openwrt() -> bool:
    return os.path.exists("/etc/openwrt_release") or shutil.which("opkg") is not None


def is_docker() -> bool:
    return os.path.exists("/.dockerenv")


def has_net_admin() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        if os.geteuid() == 0:
            return True
    except AttributeError:
        return False
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    cap_eff = int(line.split(":", 1)[1].strip(), 16)
                    return bool(cap_eff & (1 << 12))  # CAP_NET_ADMIN = 12
    except Exception:
        pass
    return False


def _run_cmd(cmd: list[str], timeout: int = 8) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except Exception as e:
        return -1, "", str(e)


class CellularFailoverManager:
    """Monitors primary WAN and manages safe 4G default-route failover on pure Linux."""

    def __init__(self, cfg_mgr, pool):
        self.cfg_mgr = cfg_mgr
        self.pool = pool
        self._lock = threading.RLock()
        self._transition = threading.RLock()
        self._owned_route = None
        self._managed_dns = None
        self._stop_evt = threading.Event()
        self._wake_evt = threading.Event()
        self._thread: threading.Thread | None = None

        self.supported, self.unsupported_reason = self._detect_support()

        # Live runtime state
        self.active: bool = False
        self.active_imei: str = ""
        self.active_iface: str = ""
        self.active_ipv4: str = ""
        self.active_metric: int = 800
        self.primary_iface: str = ""
        self.primary_gw: str = ""
        self.primary_ok: bool = True
        self.consec_fails: int = 0
        self.consec_recovers: int = 0
        self.last_check_at: str = ""
        self.last_probe_detail: str = ""
        self._resolv_backup: str | None = None
        self.events: deque[dict] = deque(maxlen=80)

    def _detect_support(self) -> tuple[bool, str]:
        if not sys.platform.startswith("linux"):
            return False, "当前非 Linux 系统，整机网络备援不可用"
        if is_openwrt():
            return False, "检测到 OpenWrt 环境，已自动屏蔽整机备援（避免干扰路由器多 WAN 路由表）"
        if not has_net_admin():
            return False, "缺少 NET_ADMIN/root 权限（Docker 环境请使用 --network host --cap-add NET_ADMIN）"
        if not shutil.which("ip"):
            return False, "系统未安装 iproute2 (ip 命令)"
        return True, ""

    def _log_event(self, kind: str, msg: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            self.events.appendleft({"time": ts, "kind": kind, "msg": msg})
        log.info("Failover [%s]: %s", kind, msg)

    def get_config(self) -> dict:
        raw = self.cfg_mgr.get("data", "failover", default={}) or {}
        cfg = dict(DEFAULT_FAILOVER_CFG)
        cfg.update(raw)
        cfg["check_interval"] = max(5, min(300, int(cfg.get("check_interval", 15) or 15)))
        cfg["fail_threshold"] = max(1, min(20, int(cfg.get("fail_threshold", 3) or 3)))
        cfg["recover_threshold"] = max(1, min(20, int(cfg.get("recover_threshold", 3) or 3)))
        cfg["metric"] = max(200, min(9999, int(cfg.get("metric", 800) or 800)))
        targets = cfg.get("probe_targets")
        if isinstance(targets, str):
            targets = [x.strip() for x in re.split(r"[\s,;]+", targets) if x.strip()]
        if not targets:
            targets = list(DEFAULT_FAILOVER_CFG["probe_targets"])
        cfg["probe_targets"] = targets[:6]
        cfg["enabled"] = bool(cfg.get("enabled", False))
        cfg["notify"] = bool(cfg.get("notify", True))
        cfg["module"] = str(cfg.get("module") or "").strip()
        return cfg

    def save_config(self, updates: dict) -> dict:
        cur = self.get_config()
        cur.update(updates or {})
        # Sanitize via get_config rules
        self.cfg_mgr.set("data", "failover", value=cur)
        sanitized = self.get_config()
        self.cfg_mgr.set("data", "failover", value=sanitized)
        if not sanitized["enabled"]:
            self._exit_failover(notify=False, reason="用户已关闭蜂窝备援开关")
        self._wake_evt.set()
        return sanitized

    def reset_defaults(self) -> dict:
        defaults = dict(DEFAULT_FAILOVER_CFG)
        if self.active:
            self._exit_failover(notify=False, reason="恢复默认配置")
        self.cfg_mgr.set("data", "failover", value=defaults)
        self._wake_evt.set()
        return defaults

    def start(self) -> None:
        if not self.supported:
            log.info("Cellular failover disabled: %s", self.unsupported_reason)
            return
        self._stop_evt.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="cellular-failover")
        self._thread.start()
        log.info("CellularFailoverManager started")

    def stop(self) -> None:
        self._stop_evt.set()
        self._wake_evt.set()
        self._exit_failover(notify=False, reason="SCC-plus 服务停止")

    def _find_primary_route(self) -> tuple[str, str]:
        """Return (iface, gw) of the primary non-cellular default route in table main."""
        rc, out, _ = _run_cmd(["ip", "-4", "route", "show", "table", "main"])
        if rc != 0:
            return "", ""
        best: tuple[int, str, str] | None = None
        for line in out.splitlines():
            line = line.strip()
            if not line.startswith("default "):
                continue
            m_dev = re.search(r"\bdev\s+(\S+)", line)
            if not m_dev:
                continue
            dev = m_dev.group(1)
            if dev.startswith(_SKIP_IFACE_PREFIXES):
                continue
            if self.active and dev == self.active_iface:
                continue
            m_gw = re.search(r"\bvia\s+(\S+)", line)
            m_met = re.search(r"\bmetric\s+(\d+)", line)
            gw = m_gw.group(1) if m_gw else ""
            metric = int(m_met.group(1)) if m_met else 0
            if best is None or metric < best[0]:
                best = (metric, dev, gw)
        if best:
            return best[1], best[2]
        return "", ""

    def _probe_primary(self, targets: list[str]) -> tuple[bool, str]:
        iface, gw = self._find_primary_route()
        if iface:
            self.primary_iface = iface
            self.primary_gw = gw
        if not iface:
            return False, f"主网无默认路由（{self.primary_iface or 'eth0'} 已断开）"

        last_err = ""
        for target in targets:
            host, _, port_s = target.partition(":")
            port = int(port_s) if port_s.isdigit() else 443
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.settimeout(3.0)
                s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode("ascii") + b"\x00")
                t0 = time.monotonic()
                s.connect((host, port))
                ms = int((time.monotonic() - t0) * 1000)
                return True, f"{iface} → {host}:{port} 通 ({ms}ms)"
            except Exception as e:
                last_err = f"{host}:{port} ({e})"
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        return False, f"{iface} 探测全部失败: {last_err}"

    def _select_backup_worker_and_ctrl(self, preferred_imei: str):
        if preferred_imei:
            w = self.pool.get_worker(preferred_imei)
            return w, self.pool.get_qmi_ctrl(w) if w else None
        candidate = (None, None)
        for w in list(self.pool.workers.values()):
            ctrl = self.pool.get_qmi_ctrl(w)
            if ctrl:
                candidate = (w, ctrl)
                if ctrl.get_status().get("ipv4"):
                    return candidate
        return candidate

    def _restore_resources(self):
        # Track each step independently. Stop can retry even when activation failed.
        if self._owned_route:
            rc, _, err = _run_cmd(["ip", "-4", "route", "del", *self._owned_route])
            if not rc or "No such" in err or "Cannot find device" in err:
                self._owned_route = None
            else:
                self._log_event("error", f"清理备援路由失败: {err}")
        if self._resolv_backup is not None:
            try:
                with open(RESOLV_CONF, "r+", encoding="utf-8") as f:
                    now = f.read()
                    if now == self._managed_dns or self._managed_dns.startswith(now):
                        f.seek(0)
                        f.write(self._resolv_backup)
                        f.truncate()
                    elif now != self._resolv_backup:
                        self._log_event("info", "DNS 已由其他程序更新，保留现状")
                os.remove(RESOLV_BAK)
                self._resolv_backup = self._managed_dns = None
            except OSError as exc:
                self._log_event("error", f"恢复 DNS 失败: {exc}")
        return self._owned_route is None and self._resolv_backup is None

    def _verify_egress(self, iface, ipv4, targets):
        # Check the kernel's unbound route, then require a TCP connection whose
        # selected source is the intended cellular address.
        for target in targets:
            host, _, port = target.partition(":")
            try:
                addr = socket.gethostbyname(host)
                rc, out, _ = _run_cmd(["ip", "-4", "route", "get", addr])
                if rc or not re.search(r"\bdev\s+" + re.escape(iface) + r"(?:\s|$)", out):
                    continue
                with socket.create_connection((addr, int(port or 443)), timeout=3.0) as sock:
                    if sock.getsockname()[0] == ipv4:
                        return True
            except (OSError, ValueError):
                continue
        return False

    def _enter_failover(self, cfg: dict, reason: str) -> bool:
        with self._transition:
            if self.active:
                return True
            if self._stop_evt.is_set() or not self._restore_resources():
                return False
            return self._activate(cfg, reason)

    def _activate(self, cfg: dict, reason: str) -> bool:
        w, ctrl = self._select_backup_worker_and_ctrl(cfg.get("module", ""))
        if not w or not ctrl:
            self._log_event("error", "主网中断，但未找到可用的 4G QMI 备援模块")
            return False

        st = ctrl.get_status()
        if not st.get("connected"):
            self._log_event("info", f"备援模块 {w.alias} 尚未拨号，正在自动拉起 QMI…")
            ctrl.start_async()
            for _ in range(10):
                if self._stop_evt.wait(1.5):
                    return False
                st = ctrl.get_status()
                if st.get("connected") and st.get("ipv4"):
                    break
        if not st.get("connected") or not st.get("ipv4"):
            self._log_event("error", f"备援模块 {w.alias} QMI 拨号未就绪，无法切入 4G 备援")
            return False

        iface = st["iface"]
        ipv4 = st["ipv4"]
        metric = cfg["metric"]

        try:
            # Never replace an existing default. Prefer a lower metric only during
            # an outage and let the kernel reject an occupied destination/metric.
            rc, routes, err = _run_cmd(["ip", "-4", "route", "show", "default"])
            if rc:
                raise RuntimeError(err)
            for line in routes.splitlines():
                if line.startswith("default "):
                    found = re.search(r"\bmetric\s+(\d+)", line)
                    metric = min(metric, max(0, int(found.group(1)) - 1) if found else 0)
            route = ["default", "dev", iface, "metric", str(metric)]
            rc, _, err = _run_cmd(["ip", "-4", "route", "add", *route])
            if rc:
                raise RuntimeError(f"无法安装备援路由: {err}")
            self._owned_route = route
            if not self._verify_egress(iface, ipv4, cfg["probe_targets"]):
                raise RuntimeError("主机实际出口未通过蜂窝连通性检测")
            dns_list = []
            for raw in [*(st.get("dns") or []), "223.5.5.5", "1.1.1.1"]:
                try:
                    addr = str(ipaddress.IPv4Address(raw))
                except ValueError:
                    continue
                if addr not in dns_list:
                    dns_list.append(addr)
            content = "# Managed temporarily by SCC-plus cellular failover\n" + "".join(
                f"nameserver {d}\n" for d in dns_list[:3])
            with open(RESOLV_CONF, "r+", encoding="utf-8") as f:
                backup = f.read()
                with open(RESOLV_BAK, "x", encoding="utf-8") as bak:
                    bak.write(backup)
                self._resolv_backup, self._managed_dns = backup, content
                f.seek(0)
                f.truncate()
                f.write(content)
            from core.notify import _resolve_ipv4_via_source
            if not _resolve_ipv4_via_source("example.com", ipv4, dns_list[:3], timeout=2.0):
                raise RuntimeError("蜂窝 DNS 解析验证失败")
            if self._stop_evt.is_set() or not self.get_config()["enabled"]:
                raise RuntimeError("已取消备援")
        except Exception as exc:
            self._restore_resources()
            self._log_event("error", f"备援切换失败: {exc}")
            return False

        with self._lock:
            self.active = True
            self.active_imei = w.imei
            self.active_iface = iface
            self.active_ipv4 = ipv4
            self.active_metric = metric
            self.consec_recovers = 0

        self._log_event("failover", f"已切入 4G 备援（{w.alias} / {iface} / {ipv4} / metric {metric}），原因：{reason}")
        if cfg.get("notify"):
            try:
                self.pool.notifier.send_alert_all(
                    "⚠️ [SCC-plus] 主网中断，已切入 4G 备援",
                    f"主网（{self.primary_iface or '有线/Wi-Fi'}）连续探测失败，整机出口已切换至 {w.alias} ({iface} · {ipv4})。",
                )
            except Exception:
                pass
        return True

    def _exit_failover(self, notify: bool = True, reason: str = "主网恢复") -> None:
        with self._transition:
            if not self._restore_resources() or not self.active:
                return
            with self._lock:
                self.active = False
                self.active_imei = self.active_iface = self.active_ipv4 = ""
                self.consec_fails = self.consec_recovers = 0

        self._log_event("recover", f"已退出 4G 备援并恢复主网（{reason}）")
        if notify and self.get_config().get("notify"):
            try:
                self.pool.notifier.send_alert_all(
                    "✅ [SCC-plus] 主网已恢复，退出 4G 备援",
                    f"主网（{self.primary_iface or '有线/Wi-Fi'}）已恢复连通，整机出口已自动切回主网。",
                )
            except Exception:
                pass

    def check_once(self) -> dict:
        if not self.supported:
            return self.get_status()
        cfg = self.get_config()
        ok, detail = self._probe_primary(cfg["probe_targets"])
        with self._lock:
            self.primary_ok = ok
            self.last_check_at = time.strftime("%Y-%m-%d %H:%M:%S")
            self.last_probe_detail = detail
            if ok:
                self.consec_fails = 0
                self.consec_recovers += 1
            else:
                self.consec_recovers = 0
                self.consec_fails += 1

        if cfg["enabled"]:
            if not self.active and not ok and self.consec_fails >= cfg["fail_threshold"]:
                self._enter_failover(cfg, detail)
            elif self.active and ok and self.consec_recovers >= cfg["recover_threshold"]:
                self._exit_failover(notify=True, reason=detail)
        elif self.active:
            self._exit_failover(notify=False, reason="备援已禁用")

        return self.get_status()

    def _loop(self) -> None:
        # Initial route detection without switching
        iface, gw = self._find_primary_route()
        if iface:
            self.primary_iface = iface
            self.primary_gw = gw
        while not self._stop_evt.is_set():
            cfg = self.get_config()
            if cfg["enabled"] or self.active:
                try:
                    self.check_once()
                except Exception as e:
                    log.debug("Failover check error: %s", e)
            else:
                iface, gw = self._find_primary_route()
                if iface:
                    self.primary_iface = iface
                    self.primary_gw = gw
            self._wake_evt.wait(timeout=cfg["check_interval"])
            self._wake_evt.clear()

    def has_ready_qmi(self, preferred_imei: str = "") -> tuple[bool, str]:
        """Check if the target (or any) QMI module currently has an active IPv4 connection."""
        pref = (preferred_imei or "").strip()
        if pref:
            w = self.pool.workers.get(pref)
            if not w or not w.qmi_dev:
                return False, "所选备援模块不在线或无 QMI 接口"
            ctrl = self.pool.get_qmi_ctrl(w)
            st = ctrl.get_status() if ctrl is not None else {}
            if st.get("connected") and st.get("ipv4"):
                return True, w.alias
            return False, f"请先在「蜂窝网络」开启 {w.alias} 的数据开关并等待获取 IPv4"
        for w in list(self.pool.workers.values()):
            if w.qmi_dev:
                ctrl = self.pool.get_qmi_ctrl(w)
                st = ctrl.get_status() if ctrl is not None else {}
                if st.get("connected") and st.get("ipv4"):
                    return True, w.alias
        return False, "请先在「蜂窝网络」开启至少一个模块的数据开关并等待获取 IPv4"

    def clear_events(self) -> None:
        with self._lock:
            self.events.clear()

    def get_status(self) -> dict:
        cfg = self.get_config()
        qmi_ready, qmi_hint = self.has_ready_qmi(cfg.get("module", ""))
        # Resolve traffic summary for the active/selected backup module
        tr_imei = ""
        tr_alias = ""
        tr_summary = None
        w_tr, ctrl_tr = self._select_backup_worker_and_ctrl(cfg.get("module", ""))
        if w_tr and ctrl_tr:
            tr_imei = w_tr.imei
            tr_alias = w_tr.alias
            try:
                tr_summary = ctrl_tr.get_status().get("traffic")
            except Exception:
                tr_summary = None
        with self._lock:
            return {
                "supported": self.supported,
                "unsupported_reason": self.unsupported_reason,
                "qmi_ready": qmi_ready,
                "qmi_hint": "" if qmi_ready else qmi_hint,
                "traffic_imei": tr_imei,
                "traffic_alias": tr_alias,
                "traffic": tr_summary,
                "is_openwrt": is_openwrt(),
                "is_docker": is_docker(),
                "config": cfg,
                "active": self.active,
                "active_imei": self.active_imei,
                "active_iface": self.active_iface,
                "active_ipv4": self.active_ipv4,
                "active_metric": self.active_metric,
                "primary_iface": self.primary_iface,
                "primary_gw": self.primary_gw,
                "primary_ok": self.primary_ok,
                "consec_fails": self.consec_fails,
                "consec_recovers": self.consec_recovers,
                "last_check_at": self.last_check_at,
                "last_probe_detail": self.last_probe_detail,
                "events": list(self.events),
            }
