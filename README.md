# SCC-plus

多模块 4G 短信控制中心 · eSIM 切卡 · QMI 拨号与 7 层诊断 · Asterisk 语音共存

> 从 `SCC-lite` 彻底重构的**单进程一体化**版本：纯 Python + 零编译原生 HTML/CSS/JS，支持 **ARM64 / ARMv7 / x86_64**（Ubuntu / Debian / Armbian / Docker）。

## 核心特性

- **单进程一体化架构**：只需 1 个服务（`scc-plus.service`）或 1 个 Docker 容器，端口默认 `:7578`，配置/模块/推送修改**即时热生效，无需重启**。
- **Asterisk 语音共存保护（零冲突）**：
  - 纯静态 `/sys/bus/usb/devices` 拓扑发现，扫描阶段不打开 `/dev`；
  - 自动跳过 `if00/if01/if02` 及 `/proc/*/fd`（含 `by-path` 软链接）已被 Asterisk 占用的端口，自动绑定 `if03` 短信口与同设备 QMI；
  - 内置**一键生成 Asterisk `udev` 防漂移规则 & `quectel.conf` 片段**。
- **三栏短信中心（移动端自适应）**：
  - 按 SIM / eSIM 号码隔离归档（IMSI 为纲），支持 5 秒增量自动刷新、搜索、验证码一键复制、`Ctrl+Enter` 发送、标准 3GPP PDU 中英文长短信收发、字母发件人解码（`Google`/`Apple` 等）。
- **eSIM 手动切卡与写卡（基于 `lpac`）**：
  - 自动探测主流实体 eUICC 卡 AID（标准 GSMA、eSTK.me SE0/SE1、9eSIM、5ber、XeSIM、eSIM.me、LinksField、GlocalMe）；
  - 支持粘贴 `LPA:1$...` 激活码或直接 `Ctrl+V` 粘贴二维码截图/上传图片解析；
  - 切卡时自动暂停本模块短信轮询并软重载 SIM，不影响其他模块。
- **QMI 蜂窝拨号 & 7 层一键诊断**：
  - 严格遵守**禁默认路由铁律**，多模块 `wwan*` / `udhcpc` / `qmi_handle` 彻底隔离；
  - 内置 7 层拨号排查引擎：硬件/QMI 工具、SIM/CPIN、射频/信号/飞行模式、CS/LTE 注册、`usbnet` 模式、APN/PDP/IMS(VoLTE)、IP 与外网连通性，自动给出中文根因建议。
- **可靠推送 & 多模块离线告警**：
  - 支持 QQ Bot（含热启停 WebSocket 自动抓 OpenID）、Telegram（HTML 安全转义）、Bark（JSON POST）、Webhook，每渠道支持**一键测试推送**与转发队列手动重推；
  - 支持模块离线/恢复在线、SIM 掉卡、持续无信号告警（带冷却防刷屏）。
- **老库无损兼容**：直接将旧 `scc-lite.db` 复制到 `data/` 目录，启动自动平滑迁移。

## 快速安装（Ubuntu / Debian / ARM / x86_64）

```bash
sudo bash scripts/install.sh
```

安装完成后打开 `http://<你的IP>:7578`（默认 `admin / admin`，登录后请立即修改密码）。

### Docker 运行

```bash
docker compose up -d --build
```

### eSIM (`lpac`) 可选配置

从 [lpac Releases](https://github.com/estkme-group/lpac/releases) 下载对应 CPU 架构（`arm64` / `armv7` / `amd64`）的二进制放入 `bin/lpac` 并 `chmod +x bin/lpac` 即可启用 eSIM 切卡/写卡功能（未安装时其他功能不受任何影响）。
