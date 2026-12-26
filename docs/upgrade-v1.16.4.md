# SCC-plus v1.16.4 升级与 eSIM 网络检查

## 从 v1.16.3 升级 Armbian

适用于标准 systemd 安装。保持现有 `config.yaml`、数据目录及引擎选择。已使用 `libeuicc` 的设备无需手动改配置。默认引擎仍为 `lpac`，切换方法见[双引擎说明](upgrade-v1.16.3.md#3-可选的实验性引擎)。本次不改网页布局、系统 DNS、hosts 或路由器配置。

1. 先从网页下载系统备份并妥善保存。确认磁盘空间充足，当前没有收发短信、备份、拨号切换或 eSIM 操作。请使用有线网络或本机控制台，重启服务可能中断蜂窝连接。
2. 以 root 在 Armbian 执行以下命令。安装程序会备份原安装并重启服务。使用独立临时源码目录，保留现有工作目录。

```bash
(
  set -eu
  test -f /opt/scc-plus/config.yaml
  df -h /opt
  src="$(mktemp -d)"
  git clone --depth 1 --branch v1.16.4 https://github.com/jason-vr3/scc-plus.git "$src"
  cd "$src"
  test "$(git describe --tags --exact-match)" = v1.16.4
  bash scripts/install.sh
  cd /opt/scc-plus
  systemctl is-active scc-plus.service
  .venv/bin/python3 scripts/healthcheck.py config.yaml
)
```

3. 记录本次 `/opt/scc-plus-backup.XXXXXXXX` 的实际目录。确认 lpac 和 libeuicc 自检均通过，输出包含 `active` 和 `SCC-plus v1.16.4 ready`。等待模块上线，再核对短信记录和 Profile 清单。升级和探测不会自动补发历史回执。
4. 有待发切卡回执时，先按[回执只读检查与单条验证](check-esim-network.md)执行第一步。管理员密码在本机交互输入。只有显式选择序号、类型并确认才会发送。没有回执也可按[六个 Profile 核对流程](upgrade-v1.16.3.md#2-对比现有-profile)比较卡片。

如启动失败，先核实安装程序自动恢复的结果，再参考[手动恢复](upgrade-v1.16.1.md#手动恢复标准安装)。若已收发短信或执行过卡片操作，请先保存最新数据库并核实订单和回执。还原旧文件无法撤回运营商操作。自定义部署请自行备份并沿用原安装路径。Docker 可固定 `ghcr.io/jason-vr3/scc-plus:1.16.4`，备份卷及 Compose 后执行 `docker compose pull && docker compose up -d`。同一机身和数据卷只运行一个服务实例。

## 网络策略与隐私

- 新的网络路径仅用于 libeuicc 的 eSIM 下载、回执和诊断。lpac 的 curl 驱动继续使用原网络设置。两个引擎都不会在结果不明时自动重投订单或立即重复提交回执。
- 优先使用系统 DNS，包括正常返回的 IPv4、IPv6 及 OpenClash 常见的 `198.18.0.0/15` Fake-IP。系统查询失败或超过 2.5 秒时，默认按顺序尝试阿里公共 DNS、Cloudflare、Google 的 [DNS over HTTPS](https://www.rfc-editor.org/rfc/rfc8484)。每家最多等待 2 秒，首个有效的公网 IPv4 答案生效。只对 DNS 故障使用备用解析，证书失败、TCP 不通或运营商拒绝不会切换 DNS 服务商重发。系统若已给出 Fake-IP 但路由器无法转发，需要单独检查网络。专用内网 SM-DP+ 及自定义非公网地址范围不在新路径的支持范围内。
- 备用解析服务可见查询域名和出口 IP，查询不含激活码、回执内容、EID 或 ICCID。需禁用时，在现有 `esim` 节点设置 `dns_fallback: false`，然后重启 SCC-plus。无需更改操作系统。禁用后仅等待系统 DNS，最长约 8.5 秒。
- 运营商连接始终使用原域名、SNI 和证书校验，动态解析目标 IP。DoH 使用系统公共 CA，运营商使用现有 WebPKI 和 GSMA 合并证书。DNS 预检会向解析服务查询域名，运营商侧只做 TCP/TLS 握手。下载预检失败不会提交订单，预检通过无法保证后续网络或安装成功。若已发起下载后结果不明，请按[订单核实指南](upgrade-v1.16.2.md)操作。
- 只有原生工作进程明确在 DNS 或 TCP 建连阶段失败，且通道正常关闭，才允许延迟 2 秒再试一次回执连接。请求发出后响应丢失、TLS 错误或服务器拒绝都保留回执，不自动重投。服务记录已确认送达后才尝试卡内清理。启动、探测、定时轮询均不会扫描并发送历史回执。
- 日志中 `source=system`、`source=fake-ip`、`source=doh:alidns` 等表示实际使用的解析来源。延迟以毫秒计。出现 `DNS: timeout+doh_failed` 请检查网络能否访问解析服务，`TLS: certificate` 请检查时钟与证书链。不要关闭验证或固化临时 IP。

## 离线验证

运行 `python3 -m unittest discover -s tests -v`。依赖和架构见[旧版测试说明](upgrade-v1.16.3.md#离线验证)。测试使用合成卡片、模拟运营商和回环 HTTP 服务。重点验证 DNS 超时、Fake-IP、CNAME、TLS 拒绝、丢失确认、同卡多条回执、目标变化、重启以及升级恢复。测试不会向真实运营商发送回执或下载真实套餐。
