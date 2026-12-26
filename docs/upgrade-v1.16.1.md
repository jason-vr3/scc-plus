# SCC-plus v1.16.1 升级与故障恢复

适用于使用项目自带脚本安装的单进程 systemd 服务。程序目录为 `/opt/scc-plus`，配置为 `/opt/scc-plus/config.yaml`，数据默认在 `/opt/scc-plus/data`。软件升级不改变 eUICC 上已有的 Profile，不会自动重试历史订单。

## 先确认操作条件

1. 保持交流供电稳定。在旧版中等所有 eSIM、短信发送、备份和拨号任务结束，通知其他管理员暂停操作。不要在操作期间拔卡、拔模块、重启或强杀 lpac。旧版没有新版维护锁，仅检查 lpac 进程不能覆盖任务间隙。
2. 如正在通过 4G 远程管理设备，先建立有线、其他网络或本地控制台连接。确认备用连接能用后，在旧版关闭 4G 备援、自动连接和正在使用的蜂窝连接。新版本不会沿用仅按网卡名保存的旧连接句柄。
3. 查看 `systemctl cat scc-plus` 的实际程序和配置路径。确认 `df -h /opt` 能容纳一份完整备份和依赖。外置数据、软链接、挂载点或自定义 systemd 单元需单独备份、核对路径后按原部署方式升级。下方脚本针对标准安装。不要同时运行两个实例访问同一数据目录。
4. 记录模块别名、IMEI 末四位和 SIM 对应关系，在管理页面下载备份，妥善保管。备份含密码配置及短信，勿公开上传。若从更早版本升级，已提交的订单没有新版本任务记录，需另外核查运营商状态。

## Armbian / Debian / Ubuntu

用 root 运行以下命令。普通用户可先执行 `sudo -i`。从独立临时目录取指定版本，保留原有源码目录。脚本会检查依赖，自动停启 SCC-plus 服务，不需要停止 Asterisk 或重启系统。

```bash
(
  set -e
  src="$(mktemp -d)"
  git clone --depth 1 --branch v1.16.1 https://github.com/jason-vr3/scc-plus.git "$src"
  cd "$src"
  git describe --tags --exact-match
  bash scripts/install.sh
  systemctl is-active scc-plus.service
  cd /opt/scc-plus
  .venv/bin/python3 scripts/healthcheck.py config.yaml
)
```

如果系统没有 git，先运行 `apt-get update && apt-get install -y git`。安装过程可能联网安装系统依赖和 Python 包。脚本在修改程序文件前停止服务，将原程序、虚拟环境、配置、默认数据目录及服务文件备份到新建的 `/opt/scc-plus-backup.XXXXXXXX`，请记下实际路径。若安装或版本健康检查失败，脚本尝试自动恢复旧程序并保留本次失败的目录。磁盘故障、断电、持续占锁等情况需要人工检查。软件回滚不会撤销 apt 等系统级操作。

## 升级后检查

- 健康检查应显示 `SCC-plus v1.16.1 ready`。只表示 Web 服务启动并返回正确版本。查看 `journalctl -u scc-plus.service -n 60 --no-pager` 检查模块发现和初始化情况。对外分享前遮盖号码、IMSI、IMEI、EID、ICCID、令牌和激活码。
- 在原 Web 地址强制刷新页面，核对模块、短信历史、号码和转发渠道。分别打开各模块的 eSIM 页面，检查 lpac 状态，执行“重新探测卡槽”，确认 EID、AID 和 Profile 清单。此步骤不需要激活码。比较时认准硬件身份，重启后的 ttyUSB 编号可能变化。
- 如出现 `GLIBC_2.34` 缺失等依赖错误，暂停写卡，使用兼容的系统环境或与本机匹配的 lpac 构建。不要手工替换系统 libc。内置工具对 ARM64 与 x86_64 提供预编译包。旧系统和非标准硬件需现场确认。
- 分别验证每张卡接收短信、选卡发送和推送授权。再逐一启用蜂窝连接、自动连接、备援，检查各模块 APN、出口 IP、路由和 DNS。老版队列中无法确认原始接收目标的待发消息会停止自动发送，需确认收件人和授权后手动重推。
- 真机首测可用允许重复下载且能补发的测试套餐。记录操作前后列表和任务号。不要拿唯一在用的套餐测试删除。卡内删除不可通过软件备份恢复，收到删除回执也不能保证运营商重新开放激活码。

## eSIM 恢复与 API 变化

- 写卡、删除、切换、改名、手动同步均要求 JSON 中有当前卡的 `eid`、`aid`，并明确指定 `module`。管理页面会自动传递。更新后旧页面或未适配的 API 客户端会被拒绝。
- 下载和删除支持客户端预分配的 `task_id`，格式为 `esim-dl-` 加 32 个小写十六进制字符。重新打开同一浏览器的模块页面或重新探测时，会根据保存的任务号查单。登录后也可用 `GET /api/esim/download/task/<task_id>` 查询。请求超时不表示任务停止。不要再次点击提交或换另一模块重试。
- `installed_confirmed` 表示同卡回读确认新增目标，`deleted_confirmed` 表示原卡列表确认删除。回执发送和清理单独记录。回执未送达时请先看待同步列表，再按需手动同步。卡内状态与运营商订单是否可用需分开核实。
- `verification_required` 表示证据不足或任务被中断，先核实卡内清单和运营商的订单状态。非空 Matching ID 的同一服务器订单跨模块去重，待核实任务不会因重启或超时自动解除。已确认安装的重复订单阻止 24 小时。无 Matching ID 的请求按服务器和卡区分。已结案记录在后续提交时按 30 天清理。
- 只有人工核实后，管理员才可通过已登录的同源 API 向 `POST /api/esim/download/task/<task_id>/resolve` 提交 `{"verified":true,"eid":"原卡 EID","aid":"原应用 AID"}`。此操作将本地记录标记为已核对，并解除该条待核实任务的拦截。它不会写卡、重发回执或恢复运营商订单。不要以此试探一次性激活码。
- 任务记录和已送待清的回执保存在数据目录的 `esim-operations.sqlite3`，随新版管理页面备份导出。数据库不保存激活码原文。lpac 仍使用命令行参数，主机进程列表可能包含凭据。不要分享带参数的进程截图。突然断电可能发生在接收方确认和本地记账之间，无法保证外部系统只收到一次。

## 手动恢复标准安装

优先检查是否已自动回滚。下述操作会恢复到升级前的数据快照。升级后收到的短信和任务仍在保留的目录内，需另行核对。特别是升级后有 eSIM 操作时，先保存最新任务记录并查明运营商状态，避免旧版本缺少去重保护。

确认无任何卡操作后，将 `backup` 改为安装时打印的真实备份路径。示例仅适用于默认数据目录且备份中有旧 service 文件的情况。

```bash
(
  set -e
  backup=/opt/scc-plus-backup.XXXXXXXX
  test -f "$backup/app/main.py"
  test -f "$backup/service"
  cd /opt
  exec 9>/opt/scc-plus/data/.esim.lock
  flock -n 9 || { echo 'eSIM 正忙，取消回滚'; exit 1; }
  if pgrep -x lpac >/dev/null; then echo 'lpac 正在运行，取消回滚'; exit 1; fi
  hold=$(mktemp -d /opt/scc-plus-hold.XXXXXXXX)
  cp -a "$backup/app" "$hold/restored"
  systemctl stop scc-plus.service
  mv /opt/scc-plus "$hold/newer"
  mv "$hold/restored" /opt/scc-plus
  install -m 0644 "$backup/service" /etc/systemd/system/scc-plus.service
  systemctl daemon-reload
  systemctl reset-failed scc-plus.service || true
  systemctl start scc-plus.service
  systemctl is-active scc-plus.service
  echo "保留的较新版本与数据位于 $hold/newer"
)
```

## Docker Compose 用户

在原 Compose 目录确认挂载的数据目录，暂停操作并停止容器，备份数据和 Compose 文件。将 image 固定到 `ghcr.io/jason-vr3/scc-plus:1.16.1`，建议设置 `stop_grace_period: 10m`。执行 `docker compose pull && docker compose up -d`，通过 `docker compose ps` 和上述只读流程核对。不要在同一主机上并行运行 systemd 版和容器版。
