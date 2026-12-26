# 📡 SCC-plus

> 轻量级单进程多模块 4G 短信网关 · eSIM 切卡 · 纯 QMI 拨号控制中心  
> 作者：**jason-vr3** · 支持 `ARM64` / `x86_64` · 适配 Debian / Ubuntu / Armbian / Docker / OpenWrt

---

<img width="800" height="400" alt="image" src="https://github.com/user-attachments/assets/4334fdd4-991e-40d6-953a-974476970ceb" />
<img width="800" height="400" alt="image" src="https://github.com/user-attachments/assets/f0d072fb-8637-4dc3-bbd5-1b844f115388" />
<img width="800" height="400" alt="image" src="https://github.com/user-attachments/assets/977c5502-92f7-4d2a-aeb3-5925398999c0" />


## ✨ 核心特色

- **多模块热拔插 & 硬件 IMEI 强绑定**：按硬件 `IMEI` + USB 拓扑自动绑定 `if03` 短信口，绝不触碰 Asterisk `if01`/`if02` 语音口；3 秒级热插拔感知、开机与轮询双重 IMEI 校验、未插模块零串台，任意换口、互换 USB 口或跨模块换卡均自动自愈。
- **独立「号码管理」& 3GPP 长短信中心**：按模块对照管理在线与历史 SIM / eSIM（跨模块换卡自动归属最新模块，含孤儿卡兜底）；支持 GSM-7 / UCS-2 计费、Emoji 防劈半、紧凑气泡、阅读历史不强制回弹与「↓ 有新消息」一键直达。
- **eSIM 管理** 支持扫码、LPA 写入、切换和删除，按模块与卡身份核验目标。下载、删除后回读卡内列表，独立记录回执状态，异常时可按任务号核对。
- **7 大推送渠道 & 内置图文开通指南 & 全链路 4G 出口**：原生支持 **QQ 机器人 / Telegram Bot / Bark (iOS) / 企业微信群 / 钉钉群（支持 SEC 加签）/ 飞书群（支持签名校验）/ 自定义 Webhook** 多实例并行，内置零门槛图文开通指南、自动抓取 OpenID/ChatID 与保存前草稿测试；支持卡片内联多选下拉按模块分流，以及指定 4G 模块作为机器人独立出口（**主动推送 + QQ/TG 双向聊天指令**全走独立策略路由与 4G DNS，拔网线照常运行）。
- **纯 QMI 蜂窝拨号 & 流量统计 & 断网 4G 备援**：
  - 严守平时“不污染系统默认路由、不改 `/etc/resolv.conf`”铁律；数据开关集成**开机自动拨号 + 断线自愈**，并支持 QMI 进程占用点名提示与 8 层纯只读硬件/四运营商（含纯 4G `CEREG`）诊断；
  - 内置**单次 / 按天 / 按月（近 12 月自动清理、20 条分页）**蜂窝流量统计与一键清空；
  - 独立「🛡️ 蜂窝网络-备援」：纯 Linux 主网中断时自动借道 4G 恢复整机与 Cloudflare Tunnel，主网恢复自动无感切回（自动屏蔽 OpenWrt）。
- **一屏尽览多主题 & 生产级安全运维**：4 张彩色直达 KPI 主角卡 + 紧凑本机/出口状态条（按需查公网 IP，平时零外网流量）；左侧边栏收纳 **4 套内置主题**（苹果便当盒 / iOS 磨砂 / 暗夜极客 / 经典原版）；支持网页一键**重启服务 / 重启设备**（重启前后自动推送机器人通知）、两级权限（管理员 / 只读）、登录防爆破锁定、无操作自动退出与 `fsync` + `.bak` 硬断电自愈。

---

## 🚀 快速部署

### 方式一：Linux / Armbian / 斐讯 N1 一键安装（推荐）

```bash
git clone https://github.com/jason-vr3/scc-plus.git ~/scc-plus
cd ~/scc-plus && sudo bash scripts/install.sh
```

- Web 地址：`http://<本机IP>:7578`（默认账号密码 `admin / admin`，首次登录请立即修改）
- 已安装用户请看 [v1.16.4 Armbian 升级与 DNS 容错](docs/upgrade-v1.16.4.md)、[切卡回执只读检查与单条验证](docs/check-esim-network.md)。libeuicc 优先使用系统解析，失败时默认向公共 DNS 发起加密查询，可关闭。保留已有引擎选择，默认仍用 lpac。实验性 libeuicc 尚未验证真实运营商写入。另见[双引擎只读对比](docs/upgrade-v1.16.3.md)和 [EasyLPAC 与 lpac 失败路径研究](docs/lpac-recovery.md)。
- 若此前装过旧版 `scc-lite`，请先停用避免抢占串口：`sudo systemctl disable --now scc-lite scc-web`

---

### 方式二：Docker 一键直拉（免本地编译，支持 Linux & OpenWrt）

已通过 GitHub Actions 自动构建 `linux/amd64` + `linux/arm64` 双架构镜像并推送至 GHCR：

```bash
mkdir -p ~/scc-plus && cd ~/scc-plus
curl -fsSLO https://raw.githubusercontent.com/jason-vr3/scc-plus/main/docker-compose.yml
docker compose up -d
# 日常更新镜像：docker compose pull && docker compose up -d
```

或使用单条 `docker run`（适合 OpenWrt Docker / 软路由）：

```bash
docker run -d --name scc-plus \
  --restart unless-stopped \
  --network host \
  --privileged \
  -e TZ=Asia/Shanghai \
  -v /opt/scc-plus/data:/opt/scc-plus/data \
  -v /sys:/sys:ro \
  -v /dev:/dev \
  ghcr.io/jason-vr3/scc-plus:latest
```

> **OpenWrt 宿主机提示**：
> 1. 需安装 USB 串口驱动 `kmod-usb-serial-option`（如需 QMI 拨号另装 `kmod-usb-net-qmi-wwan`）；
> 2. 切勿将宿主机空目录挂载覆盖容器内 `/opt/scc-plus/bin`（镜像已内置多架构 `lpac`）；
> 3. 若宿主机 OpenWrt 已启用 `modemmanager` 或配置了 `wwan` 自动拨号，请停用或错开接口以免串口冲突。

---

## 🛠️ 常用运维与救砖命令

```bash
# 查看运行日志
journalctl -u scc-plus -f

# Root SSH 交互式重置管理员账号/密码（同时解除登录锁定）
sudo scc-reset-admin

# 改错监听 IP/端口导致 Web 失联时，一键恢复 0.0.0.0:7578
sudo scc-reset-admin --reset-listen

# Docker 容器内重置管理员账密
docker exec -it scc-plus scc-reset-admin
```

---

## 🤖 AI 辅助开发说明

本项目由作者 **jason-vr3** 主导产品需求设计、多模块硬件架构规划、Asterisk 语音共存与实机联调验证，并在开发、重构与文档整理过程中结合 AI 编程助手进行辅助编码实现。

---

## ⚠️ 开源协议与禁止商业用途声明

本项目采用 **CC BY-NC-SA 4.0（署名-非商业性使用-相同方式共享）** 协议发布，详见 [LICENSE](./LICENSE)：

- ✅ 欢迎个人学习、研究及非商业自用，二次分发须保留原作者（`jason-vr3`）署名与仓库链接。
- ❌ **严禁任何形式的商业用途**（包括但不限于软件/硬件预装售卖、商用接码/群发平台、去署名闭源商用等）。
- 第三方组件声明见 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。
