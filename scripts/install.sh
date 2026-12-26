#!/usr/bin/env bash
# SCC-plus multi-arch / multi-distro installer (ARM64 / ARMv7 / x86_64; Ubuntu / Debian / Fedora / Arch / openSUSE)
# Usage: sudo bash scripts/install.sh
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
DST="/opt/scc-plus"
ARCH="$(uname -m)"

echo "==> SCC-plus Installer (arch=$ARCH)"

# 1. Install system dependencies ONLY when missing (fast & immune to unrelated third-party apt repo errors)
NEED_SYS=0
for _c in python3 qmicli ip ping udhcpc flock pgrep; do
    if ! command -v "$_c" >/dev/null 2>&1; then
        NEED_SYS=1
        break
    fi
done

python3 -c 'import venv, ensurepip, ctypes; ctypes.CDLL("libcurl.so.4"); ctypes.CDLL("libpcsclite.so.1")' 2>/dev/null || NEED_SYS=1

if [ "$NEED_SYS" -eq 1 ]; then
    echo "==> Installing missing system dependencies"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update || echo "!! apt-get update 有第三方源警告，继续安装..."
        apt-get install -y python3 python3-venv python3-pip libqmi-utils iproute2 iputils-ping udhcpc curl libcurl4 libpcsclite1 procps util-linux unzip
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y pcsc-lite-libs procps-ng util-linux python3 python3-pip libqmi iproute iputils curl unzip
    elif command -v pacman >/dev/null 2>&1; then
        pacman -S --needed --noconfirm pcsclite procps-ng util-linux python python-pip libqmi iproute2 iputils curl unzip
    elif command -v zypper >/dev/null 2>&1; then
        zypper refresh || true
        zypper install -y libpcsclite1 procps util-linux python3 python3-pip libqmi iproute2 iputils curl unzip
    else
        echo "!! 未识别的包管理器，请手动安装: python3, python3-venv, qmicli(libqmi-utils), iproute2, ping, udhcpc, libcurl"
        exit 1
    fi
else
    echo "==> 系统依赖已齐全，跳过包管理器更新（极速升级模式）"
fi

# 2. Upgrade the standard systemd installation only from a separate source tree.
if [[ "$SRC" == "$DST" || "$SRC" == "$DST/"* ]]; then
    echo "!! 请在 /opt/scc-plus 之外的源码目录执行安装"
    exit 1
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "!! 需要 Python 3.9 以上"; exit 1; }
umask 077
exec 8>/run/scc-plus-install.lock
flock -n 8 || { echo "!! 另一安装进程正在运行"; exit 1; }

UNIT=/etc/systemd/system/scc-plus.service
BACKUP=""
WAS_RUNNING=0
CHANGED=0
DATA="$DST/data"
if [[ -L "$DST" || -L "$DATA" || -L "$DST/config.yaml" ]]; then
    echo "!! 程序、数据或配置是符号链接，请按自定义部署单独备份并升级"
    exit 1
fi
if [[ -f "$DST/config.yaml" ]]; then
    PY="$DST/.venv/bin/python3"
    if ! "$PY" -c 'import yaml' 2>/dev/null; then PY=python3; fi
    DATA=$("$PY" -c '
import os, sys, yaml
with open(sys.argv[1]) as f:
    config = yaml.safe_load(f) or {}
print(os.path.realpath(os.path.join(os.path.dirname(sys.argv[1]), config.get("data_dir") or "data")))
' "$DST/config.yaml") || { echo "!! 无法解析原配置，请确认 YAML 和 Python 环境"; exit 1; }
    if [[ "$DATA" != "$DST/"* ]]; then
        echo "!! 数据目录 $DATA 位于安装目录之外，请先单独备份并按自定义部署升级"
        exit 1
    fi
fi
mkdir -p "$DATA"
exec 9>"$DATA/.esim.lock"
flock -n 9 || { echo "!! eSIM 任务正在执行，稍后再升级"; exit 1; }
if pgrep -x lpac >/dev/null; then
    echo "!! 检测到 lpac 正在运行，暂不停止服务"
    exit 1
fi

recover() {
    rc=$?
    trap - EXIT INT TERM
    if (( rc != 0 )); then
        echo "!! 安装未完成，尝试恢复原服务"
        if (( CHANGED )); then
            if [[ -f "$UNIT" ]] || (( WAS_RUNNING )); then
                flock -w 60 9 || { echo "!! eSIM 正忙，保留当前安装与备份，请人工核实"; exit 1; }
                systemctl stop scc-plus.service || exit 1
            fi
            if [[ -n "$BACKUP" && -d "$BACKUP/app" ]]; then
                echo "!! 本次尝试产生的新数据保留在 $BACKUP/failed，回滚后请核对期间短信"
                # No service or helper is running. Release the file inside the directory before renaming it.
                exec 9>&-
                mv "$DST" "$BACKUP/failed" || exit 1
                mv "$BACKUP/app" "$DST" || exit 1
                if [[ -f "$BACKUP/service" ]]; then
                    cp -a "$BACKUP/service" "$UNIT"
                fi
                systemctl daemon-reload
            fi
        fi
        if (( WAS_RUNNING )); then
            systemctl reset-failed scc-plus.service || true
            systemctl start scc-plus.service
        fi
    fi
    exit "$rc"
}
trap recover EXIT
trap 'exit 130' INT TERM
if [[ -f "$UNIT" ]] || systemctl cat scc-plus.service >/dev/null 2>&1; then
    case "$(systemctl show -p ActiveState --value scc-plus.service)" in
        active|activating|reloading) WAS_RUNNING=1 ;;
    esac
    systemctl stop scc-plus.service
fi
if [[ -f "$DST/main.py" ]]; then
    BACKUP=$(mktemp -d /opt/scc-plus-backup.XXXXXXXX)
    echo "==> 备份目录 $BACKUP"
    cp -a "$DST" "$BACKUP/app"
    if [[ -f "$UNIT" ]]; then cp -a "$UNIT" "$BACKUP/service"; fi
fi
CHANGED=1
# 3. Copy project files cleanly (including bundled multi-arch lpac in bin/)
echo "==> Installing files to $DST"
mkdir -p "$DST/data" "$DST/bin"
cp -rf --remove-destination "$SRC/main.py" "$SRC/config.py" "$SRC/storage.py" "$SRC/requirements.txt" \
      "$SRC/config.yaml.example" "$SRC/core" "$SRC/web" "$SRC/scripts" "$SRC/bin" "$DST/"
[ -f "$DST/config.yaml" ] || cp "$SRC/config.yaml.example" "$DST/config.yaml"
chmod +x "$DST/main.py" "$DST/scripts/udhcpc-noroute.sh" "$DST/scripts/install.sh" "$DST/scripts/reset-admin.sh"
ln -sf "$DST/scripts/reset-admin.sh" /usr/local/bin/scc-reset-admin 2>/dev/null || true
find "$DST/bin" -name "lpac" -exec chmod +x {} \; 2>/dev/null || true

# 3. Create isolated Python venv (avoids Debian 12 / Ubuntu 24.04 PEP-668 system pip issues)
echo "==> Setting up Python virtualenv"
python3 -m venv "$DST/.venv"
"$DST/.venv/bin/python3" -m pip install --no-cache-dir -r "$DST/requirements.txt"

# 4. Check bundled lpac for eSIM support
if [ -x "$DST/bin/$ARCH/lpac" ]; then
    echo "==> 已内置 lpac ($ARCH): $DST/bin/$ARCH/lpac"
    (cd "$DST" && .venv/bin/python3 -c '
import os
from core.esim import EsimManager
result = EsimManager(None, os.getcwd()).availability()
if not result["available"]:
    print("!! lpac 无卡自检未通过，请先核对依赖，暂停 eSIM 操作。", result["hint"])
else:
    print("==> lpac 自检通过", result["version"])
native = EsimManager(None, os.getcwd())._native_check()
if native["available"]:
    print("==> libeuicc 自检通过", native["version"])
else:
    print("!!", native["hint"])
')
elif [ ! -x "$DST/bin/lpac" ] && ! command -v lpac >/dev/null 2>&1; then
    echo "==> 提示: 未检测到适用于 $ARCH 的 lpac，可在 Web「设备管理 → eSIM 切卡」中一键下载或上传。"
fi

# 5. Driver & environment self-check (zero-risk: load standard kernel modules & detect conflicts)
echo "==> 正在进行 4G 模组驱动与环境自检..."
for mod in option qmi_wwan; do
    modprobe "$mod" 2>/dev/null || true
done
if [ -d /etc/modules-load.d ]; then
    printf "option\nqmi_wwan\n" > /etc/modules-load.d/scc-plus.conf 2>/dev/null || true
fi

shopt -s nullglob
ttys=(/dev/ttyUSB*)
qmis=(/dev/cdc-wdm*)
TTY_CNT=${#ttys[@]}
QMI_CNT=${#qmis[@]}
shopt -u nullglob
echo "    检测到串口设备 (ttyUSB*): ${TTY_CNT} 个 | QMI 设备 (cdc-wdm*): ${QMI_CNT} 个"

if [ "$TTY_CNT" = "0" ] && command -v lsusb >/dev/null 2>&1 && lsusb | grep -qiE "2c7c|quectel|qualcomm"; then
    echo "⚠️  警告：USB 已识别到 4G 模组，但未生成 /dev/ttyUSB*，请检查内核 option 串口驱动是否安装！"
fi
if systemctl is-active --quiet ModemManager 2>/dev/null; then
    echo "⚠️  警告：检测到 ModemManager 正在运行，可能会抢占 4G 串口导致超时或拨号失败。"
    echo "    建议执行：sudo systemctl disable --now ModemManager"
fi
if systemctl is-active --quiet scc-lite 2>/dev/null || systemctl is-active --quiet scc-web 2>/dev/null; then
    echo "⚠️  警告：检测到旧版 scc-lite / scc-web 服务仍在运行！它们会与 scc-plus 抢占 EC20 串口导致漏收短信。"
    echo "    请执行：sudo systemctl disable --now scc-lite scc-web"
fi

# 6. Install and restart single systemd service (restart ensures upgrades take effect!)
echo "==> Enabling & restarting scc-plus.service"
install -m 0644 "$DST/scripts/scc-plus.service" "$UNIT"
systemctl daemon-reload
systemctl enable scc-plus.service
flock -u 9
systemctl restart scc-plus.service
"$DST/.venv/bin/python3" "$DST/scripts/healthcheck.py" "$DST/config.yaml" --wait 45
systemctl is-active --quiet scc-plus.service
trap - EXIT INT TERM

echo ""
echo "==> SCC-plus 安装完成！"
echo "    Web 界面: http://<本机IP>:7578  (默认 admin/admin，请立即修改密码)"
echo "    配置文件: $DST/config.yaml"
echo "    查看日志: journalctl -u scc-plus -f"
echo "    老库迁移: 将旧 scc-lite.db 复制到 $DST/data/scc-lite.db 后重启 scc-plus 即可自动无损迁移"
