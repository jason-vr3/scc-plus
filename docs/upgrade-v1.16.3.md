# SCC-plus v1.16.3 双引擎与只读核对

现有用户升级后默认继续使用 `lpac`。比较工具会依次调用两个引擎，不改配置。只想核对卡片时，完成前两节即可。

## 1. Armbian 升级

适用于已按标准方式安装到 `/opt/scc-plus` 的 systemd 服务。从 v1.16.1 直接升级的用户请先按 [v1.16.2 指南](upgrade-v1.16.2.md) 断开旧拨号。若已在 v1.16.2，无需为本版清除拨号设置。自定义服务、数据目录或挂载请先单独备份，沿用原部署方式。

1. 从管理页面下载系统备份并安全保存。确认电源稳定、磁盘空间充足，当前没有短信、拨号切换、备份、写卡、切卡或回执任务。用有线网络或本机控制台维护，服务重启可能中断蜂窝连接。
2. 在 Armbian 以 root 执行。脚本会备份并停启服务，无需手动停服务或重启主机。避免在安装目录直接覆盖。

```bash
(
  set -eu
  test -f /opt/scc-plus/config.yaml
  df -h /opt
  src="$(mktemp -d)"
  git clone --depth 1 --branch v1.16.3 https://github.com/jason-vr3/scc-plus.git "$src"
  cd "$src"
  test "$(git describe --tags --exact-match)" = v1.16.3
  bash scripts/install.sh
  cd /opt/scc-plus
  systemctl is-active scc-plus.service
  .venv/bin/python3 scripts/healthcheck.py config.yaml
)
```

记录安装输出中的 `/opt/scc-plus-backup.XXXXXXXX` 实际路径。检查 lpac 和 libeuicc 自检，最后应显示 `active` 和 `SCC-plus v1.16.3 ready`。版本检查只验证本地服务。确认网页模块和短信数据与升级前一致，再进行只读对比。

若服务无法启动，先核对安装程序的恢复结果，再按[标准回滚流程](upgrade-v1.16.1.md#手动恢复标准安装)使用本次备份。若升级后已操作卡片或收发短信，先保留新的数据库并核实实际卡片、回执和订单。回退数据库不能撤回运营商操作或恢复已删除的套餐。

Docker 用户可备份 Compose 和数据卷后固定镜像 `ghcr.io/jason-vr3/scc-plus:1.16.3`，执行 `docker compose pull && docker compose up -d`。只启动一个实例。比较脚本在容器内运行时需传入 `--config /opt/scc-plus/data/config.yaml`，请以实际挂载为准。

## 2. 对比现有 Profile

保持 SCC-plus 运行，等待模块上线、SIM 就绪。不要同时运行其他控制同一串口的软件。对比时 SCC 暂停该模组的轮询，结束后恢复。只接收 Web 管理员密码，无需激活码或确认码。不要将密码放在命令行。

下面的末四为示例。将 1234 换成模块 IMEI 末四，5678 换成 eUICC EID 末四。数量参数表示期望的总数，可按实际调整。不要按 ttyUSB 编号认卡。

```bash
cd /opt/scc-plus
.venv/bin/python3 scripts/compare_esim.py --imei-last4 1234 --eid-last4 5678 --expect-count 6
```

- 通过本机回环地址登录，自动读取配置中的端口和管理员名。不会通过代理传输凭据或跟随重定向。若 Web 仅监听特定局域网地址、IMEI 末四无法唯一匹配、模块忙，脚本停止。
- 管理员接口 `POST /api/esim/compare` 仅接受 JSON 字段 `module`。持有同一个模组的串口锁，要求唯一可访问的 ISD-R AID，每次重新校验 IMEI。每个引擎在读取列表前后核对 EID。对比时只允许卡片信息、Profile 列表、通知列表及相应的 GET RESPONSE 指令。不会申请下载、改名、切换、删除、发送或清理回执。
- 脚本在本地比较完整 EID、AID、ICCID 与各自状态、剩余空间及通知。服务端还对比通知序号、类型、完整 ICCID 与目的地址。终端只展示标识末四。相同末四只用于选卡和人工核对，不能代替完整身份校验。
- 成功会打印“只读对比通过”，退出码为 0。还要与原有清单核实，不能只看两边是否相等。未通过请保留脱敏输出，检查卡片、引擎自检和工作状态。遇到 409 请检查有无多 AID、逻辑通道占用、旧驱动依赖缺失或配置过自定义 lpac。保持默认引擎，不要用写操作排错。

## 3. 可选的实验性引擎

[EasyLPAC 的发布包](https://github.com/creamlike1024/EasyLPAC/releases/tag/v0.9.4)是图形应用。新版采用其分阶段调用协议库的思路，未嵌入 EasyLPAC。SCC 的新工作进程直接动态加载仓库中的 libeuicc，使用独立的 HTTPS 和 APDU 回调。两个引擎共享同一版本的协议库、设备锁、目标校验、订单日志及写后核对。通信仍走原有 AT+CCHO、AT+CGLA、AT+CCHC。没有新增 USB 读卡器或 AT+CSIM 驱动。

只读对比不要求启用新引擎。确需试用时，先确认没有运行中或结果不明的任务，并备份配置。在现有 `config.yaml` 的 `esim` 节点增改一项，保留其他键，勿重复创建节点。

```yaml
esim:
  engine: libeuicc
```

执行 `systemctl restart scc-plus.service` 后生效，对所有模组有效。恢复时将值改回 `lpac` 并重启。拼写错误或原生库校验失败时会停止相应操作。原有 `lpac_path` 只影响旧引擎。上传替换整套 lpac 文件也可能替换共享库，ABI 摘要不匹配时实验引擎将不可用。

- 新引擎要求 Linux ARM64 或 x86_64、原版匹配的 libeuicc.so、可访问的 /proc 和逻辑通道 1 至 3。每个操作独立进程，激活信息通过标准输入传递。采用证书验证和单次 HTTPS 请求，不跟随重定向，也不继承 HTTP 代理。仅能经代理访问运营商时请继续使用原引擎。
- 新引擎没有主动拒绝按钮。技术故障时不会一律报告用户拒绝，也不执行自动换引擎重投。上游会话可能需等待过期或客服处理。安装前后结果不明请按 [v1.16.2 核实流程](upgrade-v1.16.2.md) 处理。新旧引擎共用本地拦截记录。旧版未记录的订单仍需人工核实。
- 不要通过卸载、删库、切换引擎或重放旧回执来试探已拒绝订单。读卡成功不能证明运营商接受订单或真实写卡成功。实际写入仅建议使用可补发的专用测试套餐。

## 离线验证

运行 `python3 -m unittest discover -s tests -v`。Linux 需要 requirements.txt、Node.js、POSIX shell、libcurl 和 PC/SC 运行库。Linux 容器构建还会在两个架构分别执行 `test_euicc_*.py`。测试使用虚构卡片、激活信息与本地模拟响应，覆盖分包、卡片安装结果、回执、断线、重启及六个 Profile 对比。没有验证真实无线网络、运营商证书链、设备固件或实际套餐。
