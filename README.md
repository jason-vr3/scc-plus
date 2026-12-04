# 📡 SCC-plus

> 轻量级单进程多模块 4G 短信网关 · eSIM 切卡 · 纯 QMI 拨号控制中心  
> 作者：**jason-vr3** · 支持 `ARM64` / `x86_64` · 适配 Debian / Ubuntu / Armbian / Docker / OpenWrt

---

<img width="800" height="500" alt="image" src="https://github.com/user-attachments/assets/4334fdd4-991e-40d6-953a-974476970ceb" />
<img width="800" height="500" alt="image" src="https://github.com/user-attachments/assets/f0d072fb-8637-4dc3-bbd5-1b844f115388" />
<img width="800" height="500" alt="image" src="https://github.com/user-attachments/assets/977c5502-92f7-4d2a-aeb3-5925398999c0" />


## ✨ 核心特色

- **多模块自动发现 & 避让 Asterisk**：按硬件 `IMEI` + USB 拓扑自动绑定 `if03` 短信口，绝不触碰 `if01`/`if02` 语音口，USB 热拔插/串口漂移自动自愈。
- **eSIM 0ms 秒开 & 在线切卡**：内置多架构 `lpac`（stdio→AT 桥接），开机/换卡后台自动缓存 Profile，支持扫码/LPA 写入、原地无闪烁切卡与自动备注同步。
- **完整 3GPP 长短信收发**：支持 GSM-7 / UCS-2 国际标准计费统计、Emoji 防劈半、跨境 `+` 区号、断电持久化长短信重组与验证码一键复制。
- **多机器人推送 & 远程指令**：同一平台可添加多个 QQ / Telegram / Bark / Webhook 机器人，支持 `/list` `/sms` `/send` `/esim` `/switch` 远程操控，断网自动重连。
- **纯 QMI 蜂窝拨号 & 8 层只读诊断**：严守“不加默认路由、不改 `/etc/resolv.conf`”铁律；内置 8 层纯只读体检（含模组频段与移动/联通/电信/广电兼容性检测）。
- **高颜值多主题 & 生产级安全**：内置 **4 套主题**（苹果便当盒 / iOS 磨砂 / 暗夜极客 / 经典原版）+ 透明柔焦动效；两级权限（管理员 / 只读用户）、登录防爆破锁定、无操作自动退出、自定义监听 IP/端口（适配 Cloudflare Tunnel）、配置 `fsync` + `.bak` 硬断电自愈。

---

## 🚀 快速部署

### 方式一：Linux / Armbian / 斐讯 N1 一键安装（推荐）

```bash
git clone https://github.com/jason-vr3/scc-plus.git ~/scc-plus
cd ~/scc-plus && sudo bash scripts/install.sh
```

- Web 地址：`http://<本机IP>:7578`（默认账号密码 `admin / admin`，首次登录请立即修改）
- 日常升级：`cd ~/scc-plus && git pull && sudo bash scripts/install.sh`
- 若此前装过旧版 `scc-lite`，请先停用避免抢占串口：`sudo systemctl disable --now scc-lite scc-web`

---

### 方式二：Docker 一键直拉（免本地编译，支持 Linux & OpenWrt）

已通过 GitHub Actions 自动构建 `linux/amd64` + `linux/arm64` 双架构镜像并推送至 GHCR：

```bash
mkdir -p ~/scc-plus && cd ~/scc-plus
curl -fsSLO https://raw.githubusercontent.com/jason-vr3/scc-plus/main/docker-compose.yml
docker compose up -d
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
