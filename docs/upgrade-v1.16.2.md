# SCC-plus v1.16.2 升级与验证

适用于从 v1.16.1 标准 systemd 安装升级。默认程序目录为 `/opt/scc-plus`，配置为 `config.yaml`，数据库在 `data/`。若定制过数据目录、挂载、软链接或 service 文件，先备份实际文件并按原部署方式更新。

## Armbian 升级

1. 先在页面下载系统备份，妥善保存。备份含短信、账号和渠道配置。确认供电稳定，并在升级前检查可用空间。安装脚本会在 /opt 下再做一份完整备份。
2. 确认没有写卡、切卡、回执、短信和备份任务。使用 4G 远程登录时，先切换到已验证能用的有线网络或本地控制台。记录原设置，关闭 4G 备援、自动连接，再断开旧版蜂窝拨号。旧 DHCP 进程不带本版需要的网卡标识。
3. 在 Armbian 上用 root 运行下列命令。默认使用已安装的 git 和 systemd。脚本会处理依赖并停启 SCC-plus，无需重启主机。不要在 /opt/scc-plus 内直接覆盖文件。

```bash
(
  set -eu
  test -f /opt/scc-plus/config.yaml
  df -h /opt
  src="$(mktemp -d)"
  git clone --depth 1 --branch v1.16.2 https://github.com/jason-vr3/scc-plus.git "$src"
  cd "$src"
  test "$(git describe --tags --exact-match)" = v1.16.2
  bash scripts/install.sh
  cd /opt/scc-plus
  systemctl is-active scc-plus.service
  .venv/bin/python3 scripts/healthcheck.py config.yaml
)
```

记录安装时打印的 `/opt/scc-plus-backup.XXXXXXXX` 实际路径。预期最后显示 `active` 和 `SCC-plus v1.16.2 ready`。健康检查只确认服务版本。强制刷新原页面，核对所有模块别名、IMEI 末四、SIM 对应关系和短信历史。仅重新探测 eSIM，核对原 EID、Profile 列表、回执数量和剩余空间。逐个验证蜂窝、推送出口，再恢复原自动连接及备援配置。

安装失败时先查脚本是否已自动恢复，保留备份目录及可能产生的 failed 目录。需手动恢复时参照[标准安装手动恢复步骤](upgrade-v1.16.1.md#手动恢复标准安装)，务必使用本次备份路径。恢复旧数据库会回退新短信、去重记录和任务，不能撤销卡片安装或删除。升级后有写操作时请先保留新数据库并核对实际状态。

Docker 用户应先备份原 Compose 与数据卷，确认停止任务和旧拨号后将 image 固定为 `ghcr.io/jason-vr3/scc-plus:1.16.2`，再运行 `docker compose pull && docker compose up -d`。不要同时启动两个实例。

## 操作结果和保护范围

- 下载或删除前读取回执列表，失败最多尝试三次。三次均无效则停止。空列表是一个有效结果。切换 Profile 不会主动清理旧安装和删除回执。
- 新版确认安装后默认保留 24 小时保护。仅同一 EID、AID、ICCID 已确认删除，且对应的删除回执送达，才能在这段时间内由用户重新提交同一订单。程序会重新核对卡内清单，若目标已被读卡器装回则阻止该请求。能否重新下载仍由运营商决定。旧任务缺乏关联凭据时继续执行原保护。
- 认证阶段断线、取包后结果未知或服务重启中断时，保留 `verification_required` 和原任务号。先核实卡内与运营商订单，勿重复提交。具体诊断字段见 [lpac 研究与结果判读](lpac-recovery.md)。核实后可沿用[管理员核对接口](upgrade-v1.16.1.md#esim-恢复与-api-变化)。
- 管理员可从 `GET /api/esim/overview?module=<IMEI>&force=1` 的 `notification_items` 获取当前回执序号、类型、ICCID 末四。读取失败时为 null。向 `POST /api/esim/notifications/sync` 提交当前 `module`、`eid`、`aid` 和可选整数 `target_seq`。指定序号时只处理此回执，不存在则返回 `not_observed`。不指定时默认每批六条，按卡轮转，重启后重新排序。仅对能与本次删除精确关联的待送回执，补发成功后才提前解除本地限制。
- 短信逐段核对 +CMGS 和 OK。`submitted` 表示模块确认提交，无法保证对方收件。`partial` 或 `unconfirmed` 应先核实，勿整条重发。主库 `sms_submissions` 保存提交时间、标识末四、引用号和段数等元数据，后续提交清理超过 30 天的记录。普通短信历史只记录完整提交。Telegram /send 以机器人和 update_id 去重，保留七天。登记后若进程中断，指令可能尚未提交，系统不会自动重发。

## 离线复核

在源码根目录用已安装 requirements.txt 的 Python 环境、Node.js 和 POSIX shell 运行。测试项目使用模拟硬件、临时数据库、假网络响应及本地子进程。

```bash
bash -n scripts/install.sh
sh -n scripts/udhcpc-noroute.sh
python3 -m unittest discover -s tests -v
```

测试覆盖旧库迁移、系统 ZIP 备份恢复、16 模块同时重新枚举、16 个同单并发请求、短信分段确认、回执及写卡故障。真实模块、SIM、DHCP 网络和运营商后台需要另行现场验证。已有故障订单不作为试写套餐。
