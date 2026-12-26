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
for _c in python3 qmicli ip ping udhcpc; do
    if ! command -v "$_c" >/dev/null 2>&1; then
        NEED_SYS=1
        break
    fi
done

if [ "$NEED_SYS" -eq 1 ]; then
    echo "==> Installing missing system dependencies"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update || echo "!! apt-get update 有第三方源警告，继续安装..."
        apt-get install -y python3 python3-venv python3-pip libqmi-utils iproute2 iputils-ping udhcpc curl libcurl4 unzip
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y python3 python3-pip libqmi iproute iputils curl unzip
    elif command -v pacman >/dev/null 2>&1; then
        pacman -Sy --noconfirm python python-pip libqmi iproute2 iputils curl unzip
    elif command -v zypper >/dev/null 2>&1; then
        zypper refresh || true
        zypper install -y python3 python3-pip libqmi iproute2 iputils curl unzip
    else
        echo "!! 未识别的包管理器，请手动安装: python3, python3-venv, qmicli(libqmi-utils), iproute2, ping, udhcpc, libcurl"
        exit 1
    fi
else
    echo "==> 系统依赖已齐全，跳过包管理器更新（极速升级模式）"
fi

# 2. Wait for any active eSIM profile download before stopping service (never kill an active BPP write!)
if pgrep -f "/lpac.*profile download" >/dev/null 2>&1; then
    if [ "${SCC_FORCE_UPGRADE:-0}" != "1" ]; then
        echo "==> 检测到正在进行 eSIM Profile 写入，等待其安全结束（最长 90s）..."
        for _w in $(seq 1 90); do
            pgrep -f "/lpac.*profile download" >/dev/null 2>&1 || break
            sleep 1
        done
        if pgrep -f "/lpac.*profile download" >/dev/null 2>&1; then
            echo "!! eSIM 写入仍在进行中，为避免损坏订单或卡片已中止升级（如需强制中断请设 SCC_FORCE_UPGRADE=1）"
            exit 1
        fi
    fi
fi

if systemctl is-active --quiet scc-plus.service 2>/dev/null; then
    echo "==> Stopping running scc-plus.service before upgrade"
    systemctl stop scc-plus.service || true
    pkill -15 -f "/opt/scc-plus/bin/.*/lpac" 2>/dev/null || true
fi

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
"$DST/.venv/bin/pip" install --no-cache-dir --upgrade pip
"$DST/.venv/bin/pip" install --no-cache-dir -r "$DST/requirements.txt"

# 4. Check bundled lpac for eSIM support
if [ -x "$DST/bin/$ARCH/lpac" ]; then
    echo "==> 已内置 lpac ($ARCH): $DST/bin/$ARCH/lpac"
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

TTY_CNT=$(ls /dev/ttyUSB* 2>/dev/null | wc -l | tr -d ' ')
QMI_CNT=$(ls /dev/cdc-wdm* 2>/dev/null | wc -l | tr -d ' ')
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
cp "$DST/scripts/scc-plus.service" /etc/systemd/system/scc-plus.service
systemctl daemon-reload
systemctl enable scc-plus.service
systemctl restart scc-plus.service

echo ""
echo "==> SCC-plus 安装完成！"
echo "    Web 界面: http://<本机IP>:7578  (默认 admin/admin，请立即修改密码)"
echo "    配置文件: $DST/config.yaml"
echo "    查看日志: journalctl -u scc-plus -f"
echo "    老库迁移: 将旧 scc-lite.db 复制到 $DST/data/scc-lite.db 后重启 scc-plus 即可自动无损迁移"
