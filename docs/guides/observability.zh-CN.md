# 运行时可观测性

[English](observability.md) | **简体中文**

[部署与本地操作](deployment.zh-CN.md) · [配置指南](configuration.zh-CN.md)

## 查看运行时资源

在 Ingress 上用下列命令检查运行时状态。请将占位符替换为列表中的 ID。

```sh
pathchordctl api-resources
pathchordctl get sessions -o wide
pathchordctl get paths -o name
pathchordctl describe path SESSION_ID:PATH_ID
pathchordctl get streams --page-size 50
pathchordctl get listeners --no-headers
pathchordctl get subscriptions
pathchordctl status --watch
```

资源类型支持单复数和大小写变体，名称区分大小写。可用 `TYPE NAME` 或
`TYPE/NAME`。Path 和 Stream 分别使用 `SESSION_ID:PATH_ID` 和
`SESSION_ID:STREAM_ID`。在 Egress 上可用 `get enrollment local-ingress`
查看一条授权。用 `--page-token` 传入 Ingress 列表返回的下一页令牌。
`-w` 或 `--watch` 每秒刷新一次 `status` 或 `get` 的快照，可能错过短暂变化。
按 Ctrl+C 停止。脚本需要单个 JSON 或 YAML 文档时，请省略该选项。

## 导出诊断

使用具有 `metrics:read` 权限的 actor 通过本地控制 socket 查询诊断信息。
响应包含进程实例、保留的 Path 终止记录、原因计数器和生产者丢失计数器。
在 Ingress 主机上运行下列命令，查看诊断信息并导出有界、已脱敏的 JSON 快照。
示例使用 Linux 软件包的 socket 路径，其他部署请替换为实际配置的路径。

```sh
pathchordctl --socket /run/pathchord/ingress.sock get diagnostics -o json
pathchordctl --socket /run/pathchord/ingress.sock export-diagnostics --file ingress-diagnostics.json -o json
```

在 Egress 主机上，通过 Egress 控制 socket 导出该端的快照。

```sh
pathchordctl --socket /run/pathchord/egress.sock export-diagnostics --file egress-diagnostics.json
```

`--file` 指定新的 JSON 文件，`-o json` 或 `--output yaml` 选择终端回执格式。
旧命令省略 `--file` 时，子命令后的 `--output FILE` 仍表示文件路径。

在导出文件中，Ingress 的记录位于 `response.result.diagnostics.records`，
Egress 的记录位于 `response.result.path_diagnostics.records`。
使用 `ids.session_id` 和 `ids.path_id` 关联已接纳的 Path 记录，查看每端观察到的触发原因。

记录列表为空时，检查 `expired`、`evicted` 和 `producer_drops`。这些值
非零时，缺少记录不能证明对应阶段从未发生。启用并通过认证的 Web
Gateway 后，Prometheus 暴露 `pathchord_path_terminations_total` 和
`pathchord_diagnostic_records_dropped_total`。

## 排查短时传输中断

在 Ingress 端对比传输中断前、中、后的 `pathchordctl get sessions -o json` 和
`pathchordctl get paths -o json` 输出。`suspended` 记录的就绪 Path 数为零。
观察 `suspension_duration_ms` 和 `suspension_last_reason`。成功加入后，
`session_id` 不变，`path_id` 改变，`suspension_recoveries` 增加。
另行核对应用字节进度。可通过 `suspension_count`、`suspension_expired`、
`suspension_rejected` 和 `suspension_udp_drops` 区分结果。

两端都要支持 `session-suspend/1`。15 秒窗口从本端检测到中断开始计时。
记录消失时，请检查票据可用性、登记状态、资源限制和应用截止时间。
重启、显式停止或信任失败后需要重新认证。不要记录私有凭据或 TLS 票据。
直连和普通 Proxy 连接不具备 Session 恢复能力。

## 目标连接超时

如果某个连接停止传输，可以用 Stream ID 对比同一 Session 上其他 Stream 的状态。
Egress 建立目标 TCP 连接的时限为 10 秒，打开目标 UDP 套接字或发送单个数据报的时限为 5 秒。
TCP 写操作连续 30 秒没有进展时，该 Stream 会被重置。每次成功写入部分数据都会重新计时。
没有待写数据的空闲 TCP 连接可以保持打开。目标写入超时可在 Egress 日志中查看 `stream_local_io_error`。

## 详细服务日志

服务启动时读取 `PATHCHORD_LOG_LEVEL`，默认值为 `info`。
每个等级都包含表中在它上方的等级。

| 等级 | 记录内容 |
| --- | --- |
| `fatal` | 导致服务异常退出的启动或运行故障 |
| `error` | 监听器故障和 Session 失败 |
| `warn` | Path 故障、建连或准入失败、DNS 和 Stream I/O 失败、刷新失败后保留旧订阅数据、日志队列丢弃 |
| `info` | 服务就绪与关闭、监听器启动与停止，以及正常结束的 Session 和 Path |
| `debug` | 路由决策、连接生命周期、准入及目标建连成功、常规 DNS 和订阅结果 |
| `trace` | 帧元数据、载体写入、调度、重传、流控及 DNS 缓存结果 |
| `off` | 关闭服务日志输出 |

使用 systemd 时，在 `[Service]`
drop-in 中设置 `Environment=PATHCHORD_LOG_LEVEL=trace`，用
`journalctl -u pathchord-ingressd -f` 或 `journalctl -u pathchord-egressd -f`
查看日志。使用 OpenRC 时，在对应的 `/etc/conf.d/pathchord-ingressd`
或 `/etc/conf.d/pathchord-egressd` 中加入
`export PATHCHORD_LOG_LEVEL=trace`，再查看对应角色的 `service.log`。

DEBUG 记录监听器、策略和 DNS 的处理结果、订阅刷新、Path 建立和终止，
以及 Stream 连接和关闭。TRACE 还记录帧号和类型、数据偏移和字节数、ACK
区间、调度选择、重传、流控上限及载体写入耗时和结果。用 Session 和 Path
ID 关联两端记录。Ingress 在信息可用时包含 Transit Proxy ID、显示名、
订阅 ID、协议和选中的 Egress 端点索引。Egress 可以标识本地监听器索引。

下载缓慢时，用 `session_id` 和 `stream_id` 对齐两端 DEBUG 级别的
`stream_progress` 采样。采样间隔至少一秒。将 Egress 发送侧的连续 ACK
边界和发送上限与 Ingress 接收侧的连续交付偏移及本次采样区间内的乱序
缓冲峰值对照。累计微秒计数器 `read_us`、`window_wait_us` 和
`budget_wait_us` 分别记录已完成的读取、等待发送窗口和预留发送额度的耗时。
等待结束后才会计入耗时。请在同一 Stream 内比较计数增量。仅凭窗口用满
无法判断哪条 Path 较慢。

传输中断时，先检查 WARN 级别的 `stream_reset` 中的发起端、原因和 I/O
错误类型，再检查 `path_error` 和监听器失败记录。对端重置可以传播为本地
连接重置。若对端原因缺失或无法识别，则无法据此判定最初的触发原因。

JSON 记录输出到 stderr。诊断摘要通过 `log_drops` 报告日志丢弃数，日志
输出可用时还会发出 `diagnostic_log_loss`。日志保留由服务的日志管理器负责。
详细日志记录元数据，并省略凭据、密钥、流量正文和对端原始错误文本。
