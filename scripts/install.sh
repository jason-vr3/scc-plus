#!/usr/bin/env bash
# SCC-plus multi-arch / multi-distro installer (ARM64 / ARMv7 / x86_64; Ubuntu / Debian / Fedora / Arch / openSUSE)
# Usage: sudo bash scripts/install.sh
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
DST="/opt/scc-plus"
ARCH="$(uname -m)"

echo "==> SCC-plus Installer (arch=$ARCH)"

# 1. Detect package manager
if command -v apt-get >/dev/null 2>&1; then
    PM="apt"
    apt-get update
    apt-get install -y python3 python3-venv python3-pip libqmi-utils iproute2 iputils-ping udhcpc curl libcurl4 unzip
elif command -v dnf >/dev/null 2>&1; then
    PM="dnf"
    dnf install -y python3 python3-pip libqmi iproute iputils curl unzip
elif command -v pacman >/dev/null 2>&1; then
    PM="pacman"
    pacman -Sy --noconfirm python python-pip libqmi iproute2 iputils curl unzip
elif command -v zypper >/dev/null 2>&1; then
    PM="zypper"
    zypper refresh
    zypper install -y python3 python3-pip libqmi iproute2 iputils curl unzip
else
    echo "!! 未识别的包管理器，请手动安装: python3, python3-venv, qmicli(libqmi-utils), iproute2, ping, udhcpc, libcurl"
    exit 1
fi

# 2. Copy project files cleanly (including bundled multi-arch lpac in bin/)
echo "==> Installing files to $DST"
mkdir -p "$DST/data" "$DST/bin"
cp -r "$SRC/main.py" "$SRC/config.py" "$SRC/storage.py" "$SRC/requirements.txt" \
      "$SRC/config.yaml.example" "$SRC/core" "$SRC/web" "$SRC/scripts" "$SRC/bin" "$DST/"
[ -f "$DST/config.yaml" ] || cp "$SRC/config.yaml.example" "$DST/config.yaml"
chmod +x "$DST/main.py" "$DST/scripts/udhcpc-noroute.sh" "$DST/scripts/install.sh"
find "$DST/bin" -name "lpac" -exec chmod +x {} \; 2>/dev/null || true

# 3. Create isolated Python venv (avoids Debian 12 / Ubuntu 24.04 PEP-668 system pip issues)
echo "==> Setting up Python virtualenv"
python3 -m venv "$DST/.venv"
"$DST/.venv/bin/pip" install --no-cache-dir --upgrade pip
"$DST/.venv/bin/pip" install --no-cache-dir -r "$DST/requirements.txt"

# 4. Optional: check lpac for eSIM support
if [ ! -x "$DST/bin/lpac" ] && ! command -v lpac >/dev/null 2>&1; then
    echo "==> 提示: 未检测到 lpac (eSIM 工具)。"
    echo "    如需 eSIM 切卡/写卡，请从 https://github.com/estkme-group/lpac/releases 下载对应架构 ($ARCH) 二进制并放到 $DST/bin/lpac 后 chmod +x。"
    echo "    (不装 lpac 不影响短信收发、多模块发现、QMI 拨号与告警功能)"
fi

# 5. Install single systemd service
echo "==> Enabling scc-plus.service"
cp "$DST/scripts/scc-plus.service" /etc/systemd/system/scc-plus.service
systemctl daemon-reload
systemctl enable --now scc-plus.service

echo ""
echo "==> SCC-plus 安装完成！"
echo "    Web 界面: http://<本机IP>:7578  (默认 admin/admin，请立即修改密码)"
echo "    配置文件: $DST/config.yaml"
echo "    查看日志: journalctl -u scc-plus -f"
echo "    老库迁移: 将旧 scc-lite.db 复制到 $DST/data/scc-lite.db 后重启 scc-plus 即可自动无损迁移"
