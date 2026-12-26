"""SCC-plus configuration management with atomic save and PBKDF2 password hashing."""

from __future__ import annotations

import copy
import hashlib
import hmac
import os
import secrets
import threading
import yaml

VERSION = "1.16.4"
AUTHOR = "jason-vr3"
REPO_URL = "https://github.com/jason-vr3/scc-plus"

DEFAULT_CONFIG: dict = {
    "data_dir": "./data",
    "web": {
        "host": "0.0.0.0",
        "port": 7578,
        "username": "admin",
        "password": "admin",
        "secret_key": "",
        "idle_timeout_min": 30,
    },
    "sms": {
        "poll_interval": 12,
        "delete_after_forward": True,
    },
    "discovery": {
        "auto_discover": True,
        "scan_interval": 30,
        "skip_interfaces": ["00", "01", "02"],
        "prefer_interface": "03",
        "blacklist_ports": [],
    },
    "data": {
        "apn": "",
        "notify_via_cellular": False,
        "notify_module": "",
        "auto_connect": {},
        "failover": {
            "enabled": False,
            "module": "",
            "check_interval": 15,
            "fail_threshold": 3,
            "recover_threshold": 3,
            "probe_targets": ["223.5.5.5:53", "1.1.1.1:443"],
            "metric": 800,
            "notify": True,
        },
    },
    "esim": {
        "engine": "lpac",
        "dns_fallback": True,
        "lpac_path": "",
    },
    "alerts": {
        "enabled": True,
        "cooldown_sec": 600,
        "module_offline": True,
        "sim_drop": True,
        "no_signal": False,
    },
    "notifications": {
        "channels": [],
    },
}


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def hash_password(password: str) -> str:
    """Hash password with PBKDF2-HMAC-SHA256 (stdlib only, cross-platform)."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("ascii"), 200_000)
    return f"pbkdf2:sha256:200000${salt}${dk.hex()}"


def verify_password(stored: str, candidate: str) -> bool:
    """Verify password against either PBKDF2 hash or legacy plaintext."""
    if not stored:
        return False
    if stored.startswith("pbkdf2:sha256:"):
        try:
            header, salt, expected = stored.split("$", 2)
            iterations = int(header.split(":")[2])
            dk = hashlib.pbkdf2_hmac(
                "sha256", candidate.encode("utf-8"), salt.encode("ascii"), iterations
            )
            return hmac.compare_digest(dk.hex(), expected)
        except Exception:
            return False
    return hmac.compare_digest(stored, candidate)


def is_default_password(stored: str) -> bool:
    return verify_password(stored, "admin")


class ConfigManager:
    """Thread-safe configuration store backed by YAML."""

    def __init__(self, path: str):
        self.path = os.path.abspath(path)
        self._lock = threading.RLock()
        self._data: dict = copy.deepcopy(DEFAULT_CONFIG)
        self.load()

    def _read_yaml_safe(self, path: str) -> dict | None:
        if not os.path.exists(path) or os.path.getsize(path) == 0:
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def load(self) -> dict:
        with self._lock:
            user_cfg = self._read_yaml_safe(self.path)
            restored = False
            if user_cfg is None:
                bak_path = self.path + ".bak"
                bak_cfg = self._read_yaml_safe(bak_path)
                if bak_cfg is not None:
                    import logging
                    logging.getLogger("scc-plus.config").warning(
                        "config.yaml missing/corrupted (power loss?), auto-restored from %s", bak_path
                    )
                    user_cfg = bak_cfg
                    restored = True
                else:
                    user_cfg = {}
            self._data = _deep_merge(DEFAULT_CONFIG, user_cfg)

            # Resolve relative data_dir against config file directory
            # (Avoid nested .../data/data when config.yaml already lives inside data/, e.g. Docker)
            cfg_dir = os.path.dirname(self.path) or "."
            data_dir = self._data.get("data_dir") or "./data"
            if not os.path.isabs(data_dir):
                if os.path.basename(cfg_dir) == "data" and data_dir in ("./data", "data"):
                    data_dir = os.path.abspath(cfg_dir)
                else:
                    data_dir = os.path.abspath(os.path.join(cfg_dir, data_dir))
            self._data["data_dir"] = data_dir

            # Migrate legacy single-channel notifications dict -> channels[] list
            if not isinstance(self._data.get("notifications"), dict):
                self._data["notifications"] = {}
            notif = self._data["notifications"]
            if not isinstance(notif.get("channels"), list):
                notif["channels"] = []
            raw_notif = user_cfg.get("notifications")
            if isinstance(raw_notif, dict) and "channels" not in raw_notif:
                legacy_map = (
                    ("qq", "QQ 机器人", ("app_id", "app_secret", "openid")),
                    ("telegram", "Telegram 机器人", ("bot_token", "chat_id")),
                    ("bark", "Bark 推送", ("key", "server")),
                    ("webhook", "Webhook", ("url", "headers", "secret")),
                )
                for ltype, lname, lkeys in legacy_map:
                    lcfg = notif.get(ltype)
                    if isinstance(lcfg, dict) and (lcfg.get("enabled") or any(lcfg.get(k) for k in lkeys if k != "server")):
                        notif["channels"].append(
                            {
                                "id": f"{ltype}-default",
                                "type": ltype,
                                "name": lname,
                                "enabled": bool(lcfg.get("enabled", False)),
                                "allow_commands": ltype in ("qq", "telegram"),
                                "scope": [],
                                "config": {k: lcfg.get(k, {} if k == "headers" else "") for k in lkeys},
                            }
                        )

            for legacy_key in ("qq", "telegram", "bark", "webhook"):
                notif.pop(legacy_key, None)

            # Ensure persistent Flask secret key & materialize config.yaml on first boot (e.g. Docker)
            if not self._data["web"].get("secret_key"):
                self._data["web"]["secret_key"] = secrets.token_hex(32)
                try:
                    self.save()
                except Exception:
                    pass
            elif not os.path.exists(self.path) or restored:
                try:
                    self.save()
                except Exception:
                    pass
            return copy.deepcopy(self._data)

    def get(self, *keys, default=None):
        with self._lock:
            cur = self._data
            for k in keys:
                if not isinstance(cur, dict) or k not in cur:
                    return default
                cur = cur[k]
            return copy.deepcopy(cur)

    def all(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._data)

    def update(self, patch: dict) -> dict:
        with self._lock:
            self._data = _deep_merge(self._data, patch)
            self.save()
            return copy.deepcopy(self._data)

    def set(self, *keys, value=None) -> dict:
        if not keys:
            return self.all()
        with self._lock:
            cur = self._data
            for k in keys[:-1]:
                if not isinstance(cur.get(k), dict):
                    cur[k] = {}
                cur = cur[k]
            cur[keys[-1]] = copy.deepcopy(value)
            self.save()
            return copy.deepcopy(self._data)

    def set_credentials(self, username: str, password: str) -> None:
        with self._lock:
            self._data["web"]["username"] = username.strip()
            self._data["web"]["password"] = hash_password(password)
            self.save()

    def _atomic_write_yaml(self, target: str, data: dict) -> None:
        tmp = target + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            yaml.safe_dump(data, f, allow_unicode=True, sort_keys=False)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp, target)
        # fsync parent directory on POSIX so rename survives sudden eMMC power cut
        if hasattr(os, "O_DIRECTORY"):
            try:
                dir_fd = os.open(os.path.dirname(target) or ".", os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass

    def save(self) -> None:
        with self._lock:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            self._atomic_write_yaml(self.path, self._data)
            try:
                self._atomic_write_yaml(self.path + ".bak", self._data)
            except Exception:
                pass
