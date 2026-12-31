# PathChord 技术选型

[English](technology-selection.md) | **简体中文**

本文定义选定的技术和实现边界。协议和行为要求由架构及协议文档定义。

## 选定技术

| 领域 | 选择 | 原因 |
|---|---|---|
| 语言 | Rust | 对缓冲区、并发、平台集成和长时间运行的网络服务具有较强控制力 |
| 异步运行时 | Tokio | 异步 I/O、定时器、取消、任务监管以及 Linux/Windows/FreeBSD 支持成熟 |
| v2 密码学 | 使用 vendored Rustls 和 AWS-LC 实现 TLS 1.3 | Session 建立时验证双方的 ML-DSA-65 凭据，每条 Path 独立协商 X25519MLKEM768 密钥 |
| 序列化 | 配置和管理 API 模型使用 `serde` | 共享强类型模型，同时不将线协议耦合到文本格式 |
| 线协议帧封装 | 使用 QUIC 风格无符号变长整数的专用 Rust 编解码器 | 协议要求显式帧封装，并且不依赖通用 RPC 模式定义 |
| 配置 | 人工编写的文件使用 YAML，并规范化为强类型 Rust 快照 | 在保持运行时求值强类型的同时提供易读的静态配置 |
| 控制面 | 类型化 command/query service，通过 Unix Socket/Named Pipe 传输带版本的长度分隔 JSON；可选认证 Web Gateway | 保持特权本地管理隔离，同时提供浏览器接入点，且不把运行时状态绑定到单一外部 API 风格 |
| 嵌入式状态 | Egress 授权和持久本地元数据使用 SQLite | 提供原子事务、代次编号并便于检查 |
| 规则 | 启动时编译的专用受限规则语言 | 求值具有确定性且输出模型狭窄；不能任意访问主机 |
| Linux 拦截 | `nix`/`socket2` 加平台专用的 netlink 和 TPROXY 代码 | 能够访问套接字选项和路由原语，同时不隐藏内核行为 |
| Linux TUN | 通过 `PacketDevice` 封装 `tun-rs` 异步包设备，并使用直接的 `smoltcp` reactor | 安全、可替换的设备生命周期以及维护中的 TCP/UDP 状态机 |
| Linux 容器分发 | 使用已校验的 musl 角色归档分别组装 Alpine 镜像并发布到 GHCR | 复用发布的二进制文件，保持各守护进程的运行时依赖相互独立 |
| Windows TUN | 通过同一接口封装 `tun-rs` Wintun 包设备，并使用直接的 `smoltcp` reactor | 无需平台专用 TCP 重建的标准 Windows 驱动集成方式 |
| HTTP/SOCKS | Hyper HTTP/1 消息 codec，配合内部 HTTP 路由和 SOCKS4/4a/5 adapter | 维护中的 HTTP 解析、消息 framing、流式背压，以及显式的策略和认证边界 |
| Transit 协议 | 原生 direct/HTTP/SOCKS/SS/VLESS/Trojan、VMess TCP/TLS/WebSocket/UDP、AnyTLS、Hysteria2、TUIC 和 VLESS REALITY adapter，并提供类型化 rustls/QUIC TLS 选项 | 复用聚焦的协议实现，同时保留节点参数、进程所有权和明确的不支持错误 |
| 订阅导入 | 有界节点规范化及 HTTP provider 展开，之后执行适配器验证 | 文档格式不等于协议可用性；错误节点保持可见且不丢弃有效兄弟节点 |
| DNS 线协议处理 | 路由 adapter 后使用 `hickory-proto` | 使用成熟的 DNS 解析/编码，同时保持 local、Transit、Egress 和 blocked 路由可替换 |
| 桌面客户端 | Tauri 2、原生 WebView 与随包分发的本地控制 sidecar | 跨 Windows/Linux 的界面与服务特权、任意路径隔离 |
| Android 客户端 | Kotlin / Jetpack Compose 前台 `VpnService` 与 JNI `pathchord-android` | 由宿主管理 VPN 授权、TUN 描述符与网络回调，由 Rust 运行数据面 |
| 配置同步 | TypeScript / Hono（Node.js SQLite 与 Cloudflare D1）配合 Rust 协议/客户端 crate 及 OpenSSH `ssh-keygen -Y` 签名 | 可移植同步服务与可校验分离签名，独立于守护进程 Cargo 构建 |
| 测试 | `cargo test`、确定性模拟传输、属性测试、数据包跟踪和故障注入 | 多路径正确性依赖可复现的丢包、重复、重排序和重启测试 |

调度器使用有效容量加权。配置的关系权重提供基线；Ingress 分别观测上行和下行 Path 的容量、拥塞、RTT、抖动、丢包和重传，以调整即时分配。Egress 执行全局 wire 硬上限，并报告聚合的配置/有效容量和准入状态；它不解释 Ingress 规则，也不提供期望 Path 数。每个 Egress 绑定提供一个 Session Path 池和 TrafficPolicy。Session 建立时必须协商复制硬上限；每个发送方在所有 flow 和 Path 之间共享 outbound allowance，额外副本只能使用主流量、普通重传和必要控制流量之后的剩余容量。

一个 Egress runtime 可以在同一 identity 和授权库下拥有多个公共 listener socket。Ingress 保存有序 endpoint 候选列表，并为每条 Path 选择一个候选；Session、策略、wire budget 和目标连接上限仍然共享。endpoint 候选属于本地传输元数据，不进入 TLS 握手或 wire status 布局。

Egress 资源面保持刻意简单：authored 配置只提供 aggregate wire 上限和全局入站目标连接上限。Path 安全上限与 reservation 由运行时计算。Egress wire budget 使用有界 token 窗口，并优先保障主流量、重传和控制流量；可选复制只能使用剩余容量。

## 架构边界

实现划分为以下 crate 或等效模块：

```text
pathchord-core             protocol types, frame codec, Session, Stream, UDP
pathchord-path             TLS authentication, Path lifecycle, loss handling, scheduling, congestion reports
pathchord-policy           configuration snapshots, rule compiler, selectors
pathchord-transit          Transit Proxy adapters and subscription normalization
pathchord-egress           target dialing, Egress status, authorization store
pathchord-ingress          local listeners, transparent interception, process metadata
pathchord-ingress-service  共享 Ingress 守护进程与嵌入式服务运行层
pathchord-android          JNI 桥接与 Android VPN 生命周期集成
pathchord-peer-trust       对端审核、信任记录与 ML-DSA-65 轮换证明
pathchord-sync-protocol    规范同步编码、证明与签名校验
pathchord-sync-client      同步工作区对账、调度与恢复
pathchord-config           共享的角色配置加载层
pathchord-control          共享的本地控制传输和 Web Gateway
pathchordctl               local management API client and operational commands
pathchord-ingressd         Ingress 服务入口
pathchord-egressd          Egress 服务入口
pathchord-e2e              仅测试使用的跨角色集成与进程测试
```

配套的非 Rust 应用位于 `desktop/`（Tauri 2 界面）、`android/`（Gradle/Kotlin 宿主）
和 `sync/`（独立 TypeScript 同步服务）。

`pathchord-core` 不得依赖 Linux、Windows、FreeBSD、订阅格式或监听器实现。平台适配器通过面向字节传输、本地套接字、目标拨号和进程元数据的窄 trait 进行通信。

两个守护进程分别负责自身的启动，直接使用共享诊断模块，各自的生产依赖遵循角色划分。

`pathchord-control` 的默认特性 `web-gateway` 将 Web Gateway 支持编入守护进程。
监听器默认关闭，配置后才会启用。CLI 和桌面客户端关闭该特性并使用本地控制传输。
两个守护进程显式启用 `service-signals` 处理退出信号。CLI 不启用 Tokio 信号支持。
桌面端 MCP 服务自行处理信号。单独构建客户端可以避免 Cargo 合并守护进程启用的特性。

Android VPN 宿主提供内存配置和私有管理通道，同时关闭 `pathchord-ingress` 和
`pathchord-ingress-service` 的默认特性。服务的 `standalone` 特性启用文件监听、
Web Gateway 和本机网络接口枚举。网络切换或订阅刷新时，共享运行时仍会保护
DNS、Egress、Transit Proxy 和订阅端点。

## Ingress 控制面和可观测性

Ingress 拥有一个类型化 command/query service，用于节点元数据、订阅、运行时快照、连接视图和结构化事件。权威本地适配器是 Linux 和 FreeBSD 上的 Unix domain socket，或 Windows 上的 Named Pipe，使用协议设计中选定的带版本长度分隔 JSON 封装。

可选 Web Gateway 调用同一个 service，默认关闭，且不能通过 Transit 或数据 Path 访问。选定的内置浏览器适配器使用 REST 资源接口加 Server-Sent Events（SSE）：资源 URL 和 HTTP 状态语义适合 command/query，单向 SSE 更新适合 metric 和事件。也可以在同一个类型化 service 边界后提供 GraphQL 适配器，但必须承担额外的授权、查询成本、缓存和订阅复杂度。类型化 service 拥有内部状态模型，独立于浏览器 API 风格。内置控制台资源嵌入 Rust 二进制，生产环境不需要 Node.js runtime。

节点 tag/label 修改、订阅创建/删除/刷新及其他变更都是带代次检查、幂等和审计的 command。动态快照原子替换；订阅刷新失败时保留最近一次成功快照。观测 provider 发布类型化的节点、Path、Session、Stream、目标连接、订阅和策略 metric。Web Gateway 暴露这些快照和有界事件流；运维人员不能依靠解析日志重建当前状态。

`STATUS_REPORT` 仍然是用于 Egress 全局资源和准入状态的紧凑认证 data-Path 消息。它不是管理 API，不携带 Ingress 规则或 TrafficClass 元数据，也不是 Path-local 质量的权威来源；Ingress 在本地推导方向性 Path 观测。

Transit 适配器构造 TLS 时默认加载系统根证书，并接受由 `system` 和本地 PEM/DER 来源组成的有序 `truststore` 列表。来源校验是原子且 fail-closed 的，读取有界，并检查符号链接目标必须是普通文件。本地控制传输分别限制 framing、dispatch 和响应写入时间，避免慢客户端长期占用 request permit。

Prometheus 导出通过 Web Gateway 的认证与 capability 边界，从同一份观测快照读取聚合 gauge。
提供方用量是可选的显式元数据，与私有订阅快照共同持久化，并由调度器消费；不得变成硬性限制。
[Transit Proxy 契约](../../openspec/specs/transit-proxies/spec.zh-CN.md)拥有节点和导入语义，包括原生 UDP 与可选
引擎生命周期。

## v2 TLS 和记录处理

v2 Path 使用仓库内 Rustls 的 TLS 1.3 实现和 AWS-LC provider。Path 端点使用预先登记的
公钥指纹核验对端。建立 Session 时使用双向
ML-DSA-65 认证及 X25519MLKEM768 密钥交换。每条替换 Path 使用一张一次性有状态票据恢复，
并独立执行 X25519MLKEM768 密钥交换。TLS 记录直接保护带长度前缀的 PathChord 帧。
Session 控制序号和 Stream 偏移负责跨 Path 去重。

Egress 将每张票据绑定到获准的 Session。Session 终止清理时作废其票据。
协商挂起时，仅在一次性票据和有界在途握手凭证尚未过期且 Session 未退役时保留它们。
恢复使用新的 PathID 和独立 TLS 密钥，禁止早期数据和证书回退。
Ingress 的恢复尝试须等待已认证的就绪确认后再发送业务。
幸存的 Path 可以承载补票请求。Session 所有者提交 Path 后才能分发其业务帧。

每条 Path 使用独立的 TLS 连接和有序且有界的写队列。
解码器分配内存前检查长度上限，仅交付已认证的完整帧。
精简的路由视图和详细观测使用同一份已发布的 Session 快照。

实现不得重用 WireGuard 密钥材料，也不得将 Transit Proxy 视为经过身份验证的对等方。

## 规则引擎选择标准

规则引擎必须是确定的、有界的，并且不能执行 I/O。它可以读取连接上下文、监听器元数据、进程元数据、目标元数据、静态标签和观测状态。它可以选择 Egress 或普通 Proxy 动作，但绝不能输出具体套接字、Transit Path 子集、规则级最小值、业务类别或任意节点对象。

内置规则引擎使用小型原生 AST 编译器。替代的 WASM 或类 eBPF 后端可以实现同一个受限规则接口，但必须保持确定、有界且无 I/O 的求值。该接口定义策略编译与运行时求值之间的边界。

## 配置和热重载

人工编写的配置会被解析为强类型数据，经过验证、规范化并编译为不可变快照。快照替换是原子的。静态 Egress 拓扑、Transit 绑定、公共 Path 要求、已解析 TrafficPolicy 和本地密钥材料仍是启动配置；Transit Proxy 成员和编译后的动态规则可以依照配置规则进行热重载。

Ingress 探测调度器随当前生效的策略统一更新启用状态、周期和参数。订阅刷新恢复时，持久化修订号决定使用哪一版缓存。发布一个订阅源时，其他节点保留管理员元数据和探测历史。本地控制库按顺序提交变化的行和新增事件，独立的转发任务可以同时推进。

Egress 授权变更使用 SQLite 事务。运行中的 Egress 进程拥有数据库，并将生成的代次编号发布到其内存授权快照。

## 平台架构

mixed TCP 监听器在不消耗首字节的情况下选择 HTTP 或 SOCKS，然后复用现有协议编解码器、
凭据 verifier、flow opener 和任务监督。其 SOCKS5 UDP Association 与独立 SOCKS 监听器
保留相同的有界 relay 生命周期。

Linux、Windows 和 FreeBSD 共享普通 HTTP 转发、HTTP CONNECT、SOCKS4/4a/5 CONNECT 和 SOCKS5 UDP ASSOCIATE adapter。HTTP 消息 framing 使用 Hyper，每个普通请求使用与其他本地 flow 相同的 TCP flow opener 和策略引擎。规范配置名 `socks5` 接受输入别名 `socks` 及全部三个 SOCKS 版本。协议行为以[平台与 DNS 规范](../../openspec/specs/platform-and-dns/spec.zh-CN.md#http-和-socks-监听器)为准。FreeBSD 使用 Unix 本地控制，v1 平台契约禁止其暴露 TPROXY、REDIRECT 或 TUN 监听器。系统代理 mutation 仅限 Windows；Linux 和 FreeBSD 报告激活不受支持。平台无法安全获取的进程元数据保持 unknown。

Linux 通过平台适配器集成 TPROXY、REDIRECT、进程元数据和透明路由。Windows 使用 Wintun，并通过控制面选择监听器来集成系统代理。TUN 适配器只暴露有界 IP 包；单一所有者的 `smoltcp` reactor 持有 `Interface`、`SocketSet`、TCP Listener、UDP socket、计时器和 flow 生命周期，并通过与普通 Listener 相同的 Ingress opener 连接已接受 flow。三个平台复用核心和策略 crate。

一个 Ingress 平台运行时模块统一持有普通 Listener、透明 Listener、策略路由、UDP 适配器和 TUN
reactor 的启动与关闭。启动时先验证所有 Listener，并以一个事务获取资源；任何失败都会回滚已持有路由并
释放已获取设备。一棵取消树监督所有适配器，在恢复路由前 join 它们，因此 CLI 不重复平台生命周期逻辑。

平台适配器负责操作系统专用的打包、服务集成、套接字行为和路由行为。Linux 透明路由支持 IPv4 和 IPv6。Tokio 任务监管和取消必须在 Path 频繁变动时避免任务或资源泄漏。SQLite 事务在并发状态查询和注册操作期间保持授权一致性。帧编解码器依据协议上限约束内存分配，规则编译器保证有界求值成本。
