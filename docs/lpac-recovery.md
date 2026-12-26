# eSIM 下载失败处理与 EasyLPAC 对照

本文记录 v1.16.2 的研究。v1.16.3 新增的实验性引擎、只读对比与限制见[双引擎指南](upgrade-v1.16.3.md)。

## 本版结论

v1.16.2 继续使用仓库内的 lpac 2.3.0.r469.2b8cfbcd2cd1。它运行在独立进程中，SCC 通过标准输入输出把 APDU 传给模组。若配置了自定义 lpac，实际行为取决于所选文件。读卡器成功和模组失败可以发生在不同的传输及会话路径上，不能单凭现象确定根因。

| 环节 | 源码观察 | SCC-plus 的处理 |
| --- | --- | --- |
| 写前检查 | [EasyLPAC 的 writeTask](https://github.com/creamlike1024/EasyLPAC/blob/d0b855a790c0b1d19109a7cd4923ba3567e41ad2/internal/app/app.go#L545-L572) 在启停、删除前读取回执列表。其下载另走 Download 流程。 | 下载和删除要求有效的写前列表。最多读三次，持续失败则在请求下载或停用前退出。切换场景仅自动处理本次观察到的启停回执。 |
| 加载配置包失败 | [EasyLPAC 的实际加载分支](https://github.com/creamlike1024/EasyLPAC/blob/d0b855a790c0b1d19109a7cd4923ba3567e41ad2/internal/lpa/euiccsvc/download.go#L247-L266) 直接返回错误。其[较早阶段的失败处理](https://github.com/creamlike1024/EasyLPAC/blob/d0b855a790c0b1d19109a7cd4923ba3567e41ad2/internal/lpa/euiccsvc/download.go#L287-L307)仍可能请求取消。 | [内置 lpac 对应的命令行实现](https://github.com/estkme-group/lpac/blob/2b8cfbcd2cd1c42e6ca05997706bd7eabbebaf4d/src/applet/profile/download.c)在加载失败后进入通用错误分支，以 ENDUSERREJECTION 尝试取消。SCC 记录观察到的阶段，不截断进程、不修改卡片指令、不自动复投订单。 |
| 安装结果 | [EasyLPAC 按序号处理新通知和重读卡片](https://github.com/creamlike1024/EasyLPAC/blob/d0b855a790c0b1d19109a7cd4923ba3567e41ad2/internal/app/app.go#L732-L758)。 | SCC 检查写前、写后 ICCID 集合及原卡 EID，按序号和目标核实回执。存在冲突或无法确认唯一新增时保留待核实状态。安装失败通知也可能送达，送达不代表安装成功。 |
| 送达和清理 | [EasyLPAC 的 NotificationProcess](https://github.com/creamlike1024/EasyLPAC/blob/d0b855a790c0b1d19109a7cd4923ba3567e41ad2/internal/lpa/euiccsvc/download.go#L101-L134) 将送达与清理失败区分开。 | SCC 保存已送待清标记。按序号补发时只处理该条，查不到时不退回全量发送。断电可能发生在远端接收和本机记账之间，无法保证远端恰收一次。 |

对照版本仅用于行为研究。旧版 EasyLPAC 使用的后端可能不同。此处没有引入 EasyLPAC 源代码或替换底层库。

## 诊断解释

可在登录管理员账号后使用 `GET /api/esim/download/task/<task_id>` 读取 `task.diagnostics`。未开始的阶段、旧任务或未收到的事件可能没有记录。新记录不包含原始 APDU、配置包、确认码或 Matching ID。原任务对象仍包含模块标识，分享前需脱敏。主机本地进程参数仍可能含激活信息。

- `phase` 表示本地最后记录到的处理阶段。`complete` 表示本轮核对已结束，成功与否请读 `status`。
- `stages` 仅记录 lpac 输出的已知阶段名。出现 `es9p_get_bound_profile_package` 只能说明开始请求。进入 `es10b_load_bound_profile_package` 表明开始加载。两者都无法证明卡片已经安装。
- `apdu_count` 与 `first_apdu_error_at` 按下载进程的传输次数统计，排除取消清理阶段。`bppCommandId` 和 `errorReason` 如有值，来自 lpac 的安装结果。`unknown,unknown` 无法定位具体硬件故障。
- `cancel=attempted_unconfirmed` 仅表示观察到取消阶段。命令行版本未提供服务器确认，不能推断订单已经终止或绑定。收到 `matching_id_refused` 后应核对运营商可下载状态。
- `verification_required` 的同一订单会跨模块、跨重启拦截。不得靠更换端口、删除数据库或重发旧回执试探真实订单。

## 下一步底层验证

1. 在独立构建分支固定同一个 libeuicc 版本，以可控的模拟卡和本地测试服务覆盖用户拒绝、认证应答丢失、取包超时、卡片返回明确安装失败、传输中断、成功后收尾失败。记录卡片结果、取消调用的返回值及服务端实际收到的事件。
2. 设计分阶段的退出策略。把用户明确拒绝与技术故障分开，保留原始错误。针对已经收到卡片安装结果的分支，核实 [GSMA SGP.22 关于安装结果和下载重试的要求](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2024/09/SGP.22-v2.6.pdf#page=35)，再决定是否以及如何结束当前会话。不能一律禁止取消或一律返回用户拒绝。
3. 在 ARM64 和 x86_64 重建并验证动态库、驱动和命令行自检。使用可补发测试套餐对比同卡读卡器、AT 通道，记录每种情况下的卡内列表、回执和服务端状态。通过后再更新依赖、摘要与恢复下载来源。

现有模拟测试用假卡和子进程事件验证 SCC 的处理逻辑，不会访问真实运营商、消耗订单或重放签名通知。
