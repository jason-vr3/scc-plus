#!/usr/bin/env bash
# SCC-plus Root SSH Rescue & Admin Credential Reset Tool
# Usage:
#   sudo scc-reset-admin                     # 交互式修改管理员用户名与密码（推荐，密码不留历史记录）
#   sudo scc-reset-admin <user> <password>   # 命令行直接修改管理员账密
#   sudo scc-reset-admin --reset-listen      # 仅恢复 Web 监听地址为 0.0.0.0:7578（救砖用）
set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "❌ 请使用 root 或 sudo 运行此工具"
  exit 1
fi

APP_DIR="/opt/scc-plus"
if [ -f "${APP_DIR}/data/config.yaml" ] && [ ! -f "${APP_DIR}/config.yaml" ]; then
  CFG_PATH="${APP_DIR}/data/config.yaml"
else
  CFG_PATH="${SCC_CONFIG:-${APP_DIR}/config.yaml}"
fi
PY_BIN="${APP_DIR}/.venv/bin/python3"
[ -x "$PY_BIN" ] || PY_BIN="python3"

if [ "${1:-}" = "--reset-listen" ]; then
  "$PY_BIN" - "$APP_DIR" "$CFG_PATH" << 'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
from config import ConfigManager
cfg = ConfigManager(sys.argv[2])
cfg.update({"web": {"host": "0.0.0.0", "port": 7578}})
print("✅ 已将监听地址恢复为 0.0.0.0:7578")
PYEOF
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files | grep -q '^scc-plus\.service'; then
    systemctl restart scc-plus.service
    echo "✅ 已重启 scc-plus.service"
  fi
  exit 0
fi

NEW_USER="${1:-}"
NEW_PASS="${2:-}"

if [ -z "$NEW_USER" ]; then
  read -r -p "请输入新的管理员用户名（回车保持原用户名）: " NEW_USER
fi

if [ -z "$NEW_PASS" ]; then
  read -r -s -p "请输入新的管理员密码（至少 6 位，输入不回显）: " NEW_PASS
  echo ""
  read -r -s -p "请再次确认新密码: " NEW_PASS2
  echo ""
  if [ "$NEW_PASS" != "$NEW_PASS2" ]; then
    echo "❌ 两次输入的密码不一致，已取消。"
    exit 1
  fi
fi

if [ "${#NEW_PASS}" -lt 6 ]; then
  echo "❌ 密码长度不能少于 6 位。"
  exit 1
fi

"$PY_BIN" - "$APP_DIR" "$CFG_PATH" "$NEW_USER" "$NEW_PASS" << 'PYEOF'
import sys
sys.path.insert(0, sys.argv[1])
from config import ConfigManager
cfg = ConfigManager(sys.argv[2])
user = sys.argv[3].strip() or cfg.get("web", "username", default="admin")
pw = sys.argv[4]
cfg.set_credentials(user, pw)
print(f"✅ 管理员账密已安全更新（PBKDF2 加密 + fsync 落盘）：用户名 = {user}")
PYEOF

if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files | grep -q '^scc-plus\.service'; then
  systemctl restart scc-plus.service
  echo "✅ 已重启 scc-plus.service（并自动解除所有登录锁定）"
fi
