# PathChord 架构

[English](architecture.md) | **简体中文**

## 1. 范围

独立守护进程支持 Linux、Windows 和 FreeBSD。三个平台都必须支持普通 HTTP 转发、HTTP CONNECT、SOCKS4/4a/5 CONNECT 和 SOCKS5 UDP ASSOCIATE 监听器。Linux 支持 TPROXY、REDIRECT，可以支持 TUN；Windows 通过控制面选择监听器来提供 TUN 和系统代理集成。v1 平台契约禁止 FreeBSD 暴露 TPROXY、REDIRECT 或 TUN 监听器。三个平台共享策略、节点、传输安全、Session 和多路径核心。

在 Linux 上，托管的 TPROXY 从 Ingress 使用的同一份有序策略快照推导内核 Direct 决策。
TC 可以筛选候选来源，prerouting 钩子检查最终报文元组和受保护端点。无法确定的匹配交由 Ingress 处理。
连接跟踪在策略更新时保持已有流量的投递路径。

系统支持 TCP、UDP 和独立 DNS。Fake-IP、通用 ICMP 转发、组播代理和任意 IP 隧道不在协议范围内。

### Android VPN 所有权

Android 在前台 VPN 服务内运行 Ingress。服务负责授权、前台状态和单个系统 TUN 接口。
Activity 只负责观察和控制。启动时 Kotlin 临时借出已建立的描述符，调用返回时关闭原件。
Rust 持有独立的非阻塞副本，运行有界的 TCP、UDP 和 DNS 数据面，无需通过 JNI 传送数据包。
只有原生运行时就绪后才能报告激活。停止、撤销授权或启动失败时必须释放接口，
结束这一代服务后才能再次启动。

宿主将自身应用排除在接管范围之外以支持系统解析，并在出站套接字使用网络前调用
`VpnService.protect`。保护失败时关闭该套接字。Android 授权不代表对 Egress 的信任，
仍须显式登记并独立认证每条 Path。

激活配置时，宿主先在内存中验证完整资源图，再替换 VPN。只有启动成功才持久化选择，
失败时尝试恢复之前的配置。配置和身份分别由 Keystore 密钥保护。
管理操作通过有界进程内通道完成，检查配置代次并对观测数据脱敏。
网络回调跟踪系统选出的最佳非 VPN 网络，忽略过期的断网事件。
替换运行时后按现有信任规则建立新的 Session。

Android 仅在 Activity 处于已启动状态时采集当前标签页所需的统计数据。
切换标签页时先取消上一次观测，再启动下一次。托管订阅任务在刷新或重试到期、
接受手动请求或获取完成时唤醒。尚未完成的适配器准入及排空中的节点仍会定期检查。
移动网络策略没有可用主网络时，定时节点探测暂停，恢复时跳过积压的周期。
这些调度与 Path 存活检测及提升计时器相互独立。

### 物理网络所有权

切换物理网络时，VPN 和有界 TUN 反应器继续运行。宿主选择符合策略的非 VPN 网络，
为每次绑定分配本地代次 ID。运行时独立选择网络 ID 和 Transit Proxy。
套接字先受保护、绑定到指定网络，再复核可用性。DNS 使用相同网络，
底层连接不能跨网络代次复用。失效绑定会被撤销，直连和普通 Proxy 套接字仍可能中断。

系统默认模式跟随 Android。冷备用仅在可用 Wi-Fi 消失后请求蜂窝网络。
热备用保留受限 Path，双方发送方在提升前都不通过它传输业务。
聚合允许两张网络承载普通业务。两种备用模式在 Wi-Fi 稳定恢复后优先回切。
即使 Session 没有可用业务容量，仍可提升存活的备用 Path。
没有就绪 Path 存活时，只有独立协商的挂起能力才能保留符合条件的 Session。

设备在所有配置和 Session 间共享额度，对每个最外层套接字只计量一次。
发送前持久化计费预留上界，正常停止时结算未使用的预留。已在途的接收数据可能超过阈值，
设备和运营商计费也可能包含其他开销。
[Android 指南](../guides/android.zh-CN.md#选择-android-网络模式)介绍控制方式和限制。

## 2. 拓扑

```text
local applications / LAN devices
              |
           Ingress
              |
   +----------+----------+
   |          |          |
Transit A  Transit B  Transit C
   |          |          |
   +----------+----------+
              |
           Egress
              |
           Target
```

首先选择 Egress，随后由该 Egress 的 Ingress 侧 Transit 绑定提供公共候选集和 Session Path 池。一个流绝不会跨越多个 Egress 节点，路由规则也不选择 Transit 或 Path 子集。

一个 Egress identity 可以暴露多个公共 Path listener bind。所有 bind 共享授权库和运行时资源上限。
Ingress 侧 Egress 资源保存有序 endpoint 候选列表，每条 Path 可以使用不同候选，同时继续共享同一
Session 和 TrafficPolicy。一个 endpoint 故障时，只移除或替换使用该 endpoint 的 Path；只要仍有健康
endpoint 支持的 ready Path，就保留关系可用。

## 3. 路由模式

- `egress: <id-or-selector>`：Ingress 通过一个或多个 Transit Path 到达选定的 Egress。默认使用多路径聚合。
- `mode: none`：Ingress 选择一个 Transit Proxy，由该代理连接目标。这是普通代理回退模式。
- `proxy: direct`：direct 是一种无需第三方中继、直接建立连接的 Transit Proxy 传输方式。
- 全局回退必须显式配置为 `reject` 或 `direct`。

## 4. 规则阶段

Android 在可移植规则阶段之前评估配置的本机覆盖规则。首条命中决定该流的出口。选定的 Egress 保留共享 Session 和自动 Path 选择。独立 Console 通过认证并校验版本的配置事务编辑可移植规则。本机覆盖规则由 Android 私有保存。

### Egress 阶段

规则按顺序执行。对于新流，首个条件匹配且 Egress 当前可用的规则胜出。可用性是持续维护的运行时状态，而不是在规则匹配期间执行的探测。

如果没有有效的 Egress 规则，则评估普通 Proxy 规则。如果没有普通 Proxy 规则匹配，则执行全局回退。

### Egress Path 阶段

选择 Egress 后，其 `transit` 绑定根据公共选择器和运行时状态筛选同 namespace 的 Transit Proxy。绑定及其 `trafficPolicyRef` 与 flow 匹配无关。已准入的 Proxy 到 Egress 关系构成多路径候选集。权重作用于整个关系；经由同一 Proxy 的多条 Path 不会成倍增加其配置权重。

## 5. 运行时状态

`connected` 表示当前 Ingress 到 Egress 的 Session 至少存在一条经过
认证且双向就绪的 Transit Proxy Path。它是 Session 关系事实，不是 Egress
全局健康事实。Egress 服务状态还可以是 `up`、`degraded`、`draining` 或
`down`，并通过独立的 `admission_allowed` 表示当前是否接受新的目标连接。

- `up`：已连接并满足当前全局资源和准入要求。
- `degraded`：已连接，但容量、Path、质量或资源要求低于理想状态；可以允许或拒绝新准入。
- `draining`：管理员或生命周期正在排空；拒绝新流并排空现有流。
- `down`：经认证的硬故障、授权失败或管理员显式关闭会关闭相关 Session 和业务资源。仅凭传输中断不能判定 Egress 故障。

Egress 通过现有 Path 上报聚合资源事实：配置的 wire 容量上限、有效容量、
当前 wire 速率、容量可信度、活跃目标连接数、服务状态和全局准入状态。
Egress 不上报或解释 Ingress 规则。Ingress 拥有每条 Path 的方向性观测和
每个 Session 的聚合 demand。系统不保证跨 Ingress 的公平性。

Egress 资源的 authored 配置只有全局资源上限：wire 带宽上限
(`maxWireBandwidthBps`) 和入站目标连接上限
(`maxInboundTargetConnections`)。Path 安全上限、pending reservation、测得的容量
和准入原因都由运行时拥有；desired Path 数量和 per-Ingress 配额不是配置输入。

## 6. 故障语义

- Transit Path 故障：移除该 Path；现有 Stream 可以继续通过其他合规 Path 传输。
- Egress Session 低于公共可用 Path 最小值：仍有 ready Path 时拒绝新业务，已有流继续运行。
- Egress 故障：双方关闭所有相关 Path、Session、Stream、本地连接以及 Egress 到目标的连接。应用程序必须重试。
- Ingress 或 Egress 任一进程重启都会使相关连接和 Session 失效。
- 目标端的 FIN/RST 会反映给本地应用程序；代理层不会静默重建目标 TCP 连接。

## 7. Session 与 Path

每个活跃的 Ingress 到 Egress 关系对应一个 Session，并且该 Session 与
Egress 严格一一对应。Session 拥有自己的 Path 集合、流控、demand 窗口、
复制记账和生命周期。Session 重连始终创建新的 SessionID，并重置运行时状态。

Session 至少需要一条处于 `PATH_READY` 状态的双向 Path 才能传输流量。Session 管理器可以保留一条 Path 数量为零、正在重连的记录，但该记录
不能承载业务流量。Transit 关系与 Path 实例分离，因此同一个 Transit Proxy
可以承载多条独立 Path。关系权重只计算一次，再由这些 Path 实例共享该关系分配。

每条 Path 都在可靠有序的字节流上使用 TLS 1.3。建立 Session 时，双方使用各自预先登记的公钥
指纹进行双向认证。后续每条 Path 使用绑定到该存活 Session 的一次性票据并协商独立的流量密钥。
Transit Proxy 负责承载 TLS 字节流，不参与对端身份认证或授权决策。

Ingress 创建、扩展、排空和关闭 Path。Stream 和 UDP 会话独立于 Path 标识，
可以在公共 Egress Session 池的 Path 之间迁移。Egress 的
`pathPool.minUsablePaths` 是公共准入最小值；只有非排空的 ready Path 计入新业务
准入。`pathPool.targetUsablePaths` 是尽力维持的空闲基线；省略时默认是最小值
加一。只要最小值仍满足，未达到基线不会让 Session 降级。低于最小值时 Session
进入 degraded 但保留已有工作。最后一条就绪 Path 意外丢失时，可选的
`session-suspend/1` 允许满足条件的 Session 进入 `SUSPENDED`，最长 15 秒。
不满足条件时立即关闭。

原内存所有者保留槽位、套接字、控制序列、ACK 账本和流控额度。挂起期间拒绝新业务，
限制 TCP 预读并丢弃普通 UDP 数据报。各流的截止时间和资源计费继续生效。
在窗口过期前，新授权的 Path 可以恢复原 Session。终止清理后只能建立新的已认证 Session。
任何一端都不能仅凭 ID 重建已退役的 Session，应用自身的超时也可能提前结束业务。

Session 控制和可选额外复制使用协商出的 Session 硬上限。每个发送方在所有 flow
和 Path 之间共享一个 outbound allowance，上下行分别受该标量上限约束。即使
可选复制耗尽，第一份副本和普通可靠重传仍然可用。Egress 执行全局资源上限，并优先保障业务
主流量、普通重传和必要控制流量；它不解释 Ingress 规则，也不承诺跨 Ingress 公平性。
经过认证的 future ACK 属于 Session 信任失败：关闭全部 Path 和业务资源，废弃旧
SessionID，并通过有界退避和断路器使用新的 SessionID 恢复。

按序控制帧和业务数据可能经由不同 Path 传输。控制确认只覆盖已应用操作的连续前缀。
控制窗口满时，Session 继续处理控制确认。尚未交付的 TCP 字节可在有界缓冲区暂存，
无法暂存时保持未确认状态以便重传。Ingress 发出的首个 Stream 窗口确认它已能接收目标欢迎语。
Stream 结束后，发送历史仅保留到足以校验迟到 ACK 的控制窗口结束。应用重置与正常半关闭分别处理。

## 8. 动态调度

发送方在调度时按方向记录加权服务量。新就绪的 Path 从当前调度进度开始，
评分调整只影响后续分配。Ingress 补池和缩容时优先考虑近期质量。
质量接近时，补池优先选择承载 Path 较少的关系，再选占比较低的订阅，并计入本批次预留。多条 Path 可能共用一条 QUIC 连接。不同 Transit 的数量
用于观测路径多样性，不能保证物理链路独立，也不改变准入最小值。

Egress 上报全局资源事实：配置的 wire 容量上限、测得的有效容量、当前
wire 速率、容量状态（`unknown`、`provisional`、`measured` 或 `stale`）、
活跃目标连接数、`admission_allowed` 和稳定的准入原因。`recommendedPathCount`
不是 Egress 契约。

Ingress 使用有界 counter、ACK、heartbeat、数据速率、丢包、重传、RTT、抖动
和拥塞反馈，分别测量每条 Path 的上行和下行状态。它每个 Session 聚合 demand，
不保留无界的 per-Stream 或 per-rule 历史。健康采样和 demand 窗口以低频运行；
数据路径只更新有界 counter。

对于每个 Egress Session，Ingress 根据有效空闲基线、合规 Transit 关系、聚合方向性
demand、Path 质量和 Egress 硬安全上限计算一个 Path target。物理 Path target
覆盖上行和下行中需求较大的方向，并且可以超过基线。负载下降后，缩容会逐步回到
该基线。扩容和缩容使用迟滞，检查所有选定排空后仍剩余的非排空可用 Path，并排除
新增容量低于调度开销的候选。

Egress 的有效容量是全局 scheduler/resource 估计值，受配置 wire 上限约束，
并通过 aggregate wire 速率、队列、重传和资源反馈被动计算；空闲吞吐不能伪造
测得容量。Egress 不计算规则级 demand，也不执行跨 Ingress 公平调度。

支持 TLS 的 Transit 适配器默认加载系统根证书。按顺序排列的 `truststore` 来源列表
可以追加本地 PEM/DER 文件；来源无效、过大或不是普通文件时，适配器准备以原子方式失败。
本地控制分别限制前缀读取、payload 读取、dispatch 和响应写入时间。

订阅配额和流量倍率是可选的参考元数据。它们可以生成标签或影响权重；它们不是硬性限制，也不会直接改变 Egress 连通性。

订阅文档规范化独立于节点传输支持。适配器保留类型化连接语义，并在准入前拒绝不支持参数；
请求 TLS 的 HTTP 节点不能变成明文连接。不支持的协议输入在对应的 PathChord 原生适配器完成前
保持不可用，且不拥有 PathChord 授权或密码状态。[Transit Proxy 契约](../../openspec/specs/transit-proxies/spec.zh-CN.md)定义受支持
文档类型、provider 展开及用量事实。

Hysteria2 和 TUIC 在各自的 Transit 适配器内复用健康的已认证 QUIC 连接。
TCP 流和 UDP 关联各自独立关闭，节点可以在 60 秒内再次使用空闲连接。

AnyTLS Transit Proxy 通过节点范围内的池为 TCP 和 UoT v2 UDP 复用健康的 TLS Session，
每个 AnyTLS Session 同时承载一个活跃 Stream。这些传输状态独立于 PathChord Session
及其每条 Path 的密码状态。池和失败语义由 Transit Proxy 契约定义。

## 9. 元数据

节点使用相互分离的命名空间：

- `node`：静态标签/标记以及订阅派生的标签/标记。
- `source`：导入的订阅身份和来源元数据。
- `observed`：运行时 Path 质量和健康状态标签。
- `quota`：可选的订阅配额参考信息。
- `billing`：可选的流量倍率参考元数据。
- `admin`：管理状态。

本地覆盖优先于订阅注解。管理员禁用、授权撤销和断开连接等硬状态不能被偏好标签覆盖。

## 10. 入口与 DNS

多个 HTTP/SOCKS 监听器各自具有唯一 ID，并参与策略评估。`mixed` 监听器在一个 TCP 端点上共用 HTTP 和 SOCKS，两个协议分支保留同一个身份。监听器认证和来源网络限制独立于 Ingress 到 Egress 的端到端认证。

普通 HTTP 请求分别独立路由，包括同一个客户端持久连接中发往不同目标的请求。代理凭据保留在本地，按 framing 转发以保留消息边界和流式背压。HTTP CONNECT 和 SOCKS 连接只有在目标准入成功后才成为字节流。请求、认证、升级和 SOCKS 兼容性的细节以[平台与 DNS 规范](../../openspec/specs/platform-and-dns/spec.zh-CN.md#http-和-socks-监听器)为准。

Windows 系统代理集成是控制面开关，按 ID 选择一个 HTTP/SOCKS 或 mixed 监听器。选中 mixed 监听器时，使用共享端点的 HTTP 代理设置。Linux 和 FreeBSD 不暴露系统代理激活模式；其监听器及系统代理不受支持的状态仍可通过控制面查看。Linux 和 FreeBSD 的本地控制使用 Unix socket，Windows 使用 Named Pipe。

透明入口不执行域名路由。HTTP/SOCKS 请求显式携带域名，因此可以按域名路由。DNS 独立运行，并选择查询的解析位置：本地、通过 Transit Proxy、通过选定的 Egress，或阻止查询。不使用 Fake-IP 映射。

## 11. 配置生命周期

一个文件或目录资源集合定义一张资源图。Ingress 按显式命令行来源、环境变量、账号默认值的
优先级选择配置。目录文件按确定顺序加载、统一验证并发布为一个快照；候选失败时保留原图。

Egress 拓扑、Egress 公钥指纹、Transit 绑定、公共 Path 要求、已解析 TrafficPolicy 和 Ingress 本地私钥属于静态配置，发生变更时需要重启 Ingress。Transit Proxy 列表是运行时数据，从订阅刷新到磁盘缓存并热重载。刷新失败时保留当前列表；订阅中已删除的 Proxy 进入排空状态。Egress 容量和全局连接限制是资源上限；期望 Path 数由 Ingress 运行时决定。

静态规则配置在启动时编译。订阅派生数据和获准的动态规则快照可以在后台编译并原子热重载。运行时分别维护策略、Egress、Proxy、认证和指标快照。Ingress 内部流量绕过自身的透明拦截，以防止形成环路。

Ingress 管理员元数据和订阅操作属于控制面 mutation。它们原子发布新的代次，使用期望代次检查处理并发编辑；刷新失败时保留最近一次成功的订阅快照。Web/API 适配器调用拥有者的类型化 service，不能直接编辑配置文件或缓存。

两个 daemon 与 `pathchordctl` 共用按角色解析的资源、运行端点和私有状态目录。
CLI 资源编辑更新所选目录中的声明式资源图。资源迁移事务协调两个文件的替换与配置读取，
并在下次读取前恢复中断的编辑。运行时发布由 daemon 负责。Egress 授权通过 Egress 主机的
控制接口操作。

按来源独立调度订阅工作。即使最终配置值相同，生命周期变化也会使旧任务失效。
缓存回执和准入分别检查。管理员偏好跟随稳定的 provider 归属。只有本地策略可以选择直连。

### MCP 管理边界

桌面与独立安装的 MCP 主机使用不同的私有目录和进程生命周期。
两者共用工具注册表、事务校验和授权逻辑。只有桌面 HTTPS 监听器在连接两端均使用回环地址时允许无密钥查询状态。
此授权与本地 stdio 授权相互独立。其他所有 HTTPS 访问均需为每个客户端单独签发的预共享密钥，包括通过回环地址访问独立服务。
操作系统保护的本地适配器限制委托命令并保留客户端身份。
审批只在受信任的桌面界面完成。恢复监督器独立于 Agent 连接和被管理的
Ingress，在变更前记录快照，并在失联时恢复自管状态。

桌面远程 MCP 在每个目录中使用专用 TLS 密钥对，由原生主机负责生成和校验。
渲染层可请求公开叶证书以供独立核验。本地权限变更在确认后生效，禁用或退出时失效。

### 客户端与服务归属

独立服务由其服务管理器负责。桌面客户端通过本机端点只读连接独立 Ingress，
以专用子进程和私有管道管理自行启动的 Ingress。管道关闭触发正常关停。
桌面界面仅能执行指定操作，不能任意运行命令或指定本机文件路径。
Windows 的恢复日志与原账户绑定。代理启用需要核验交互账户、会话和实际生效状态。

桌面端管理当前私有目录中的一份资源图。原生目录选择器将确认操作绑定到目标设置、
偏好和设备身份。各目录独立保管凭据和运行状态。切换时重启正在运行的自管服务，
已停止的服务保持停止。仅在切换成功后才更新记住的目录。

Android 在应用前固定配置、应用范围和规则版本，在返回系统授权结果时再次核对。
客户端分别展示接管范围、监听状态与 Egress 可用性。控制台按认证角色和权限读取资源，
独立维护各项观测的新鲜度，切换身份时清除前一身份的数据。事件流恢复后重新读取快照。
后台观测不能批准变更，也不能在服务仍未启动时清除启动失败提示。
订阅 HTTP 客户端按需初始化信任库。缺失 CA 证书包可能导致订阅获取失败，但不会阻止
不使用订阅的本地配置启动。每条 Path 仍须验证对端。

### 设备登记与身份轮换

公开登记请求和连接卡使用同一套文件与二维码格式。Ingress 和 Egress
各自保管私有身份。接收方独立核验对端身份，Egress 管理员显式批准登记。
单次邀请只允许提交申请，审批和授权写入属于同一事务。
公开交换操作与管理凭据隔离。连接卡不携带路由规则。桌面端将每次核对与本机设备指纹和
核验过的 HTTPS 来源绑定。仅原生桥接层持有回执。延迟的响应只属于发起请求的那次核对。
离线连接卡可先于批准保存。通过邀请保存配置时须先获批，并再次检查本机身份和已保存的
Egress 指纹。添加服务器保留已有规则。显式同意重启后，运行中的桌面服务可应用该变更。
同一目录内，重试和相机故障不会改变设备 ID。
已保存的指纹发生冲突时，必须在导入流程之外独立解决。

桌面端优先提供公开请求 JSON、文件导入和粘贴连接卡。用户主动粘贴的图片、选定的
PNG 或 JPEG 文件及可选的相机画面共用本机原生解码器。客户端只接受单个二维码，
并沿用文本配对的审核流程。界面接收审核字段和本地句柄，原生桥接解码出的邀请秘密
不会返回界面。剪贴板和文件导入独立于相机支持。客户端不监控剪贴板，也不主动截屏。

同一设备可以同时持有一个主指纹和一个待提升指纹。运行时按实际认证指纹
分别统计连接。取消轮换只撤回待提升身份，完成轮换只撤回原主身份。
授权状态、连接状态和观测数据新鲜度相互独立。

## 12. 服务 artifact

PathChord 每个版本的各角色产物合计提供三个可执行文件。
`pathchord-ingressd` 负责本地监听器、Transit Proxy 适配器、订阅、DNS、策略以及透明/TUN 平台集成。
`pathchord-egressd` 负责认证的 Path 准入、TCP/UDP 目标转发、授权和全局资源上限。
`pathchordctl` 是角色无关的本地管理客户端。两个服务以独立进程运行，使用独立的控制 socket、身份、凭据和状态目录。管理客户端不会启动服务。

管理客户端通过各角色的本地控制服务读取已授权的快照。Ingress 负责 Session、Path、
Stream、监听器和订阅的运行时视图，Egress 负责登记记录。客户端分别判断服务运行、
监听器就绪和数据通路连通状态，保留观测数据的新鲜度信息。等待和持续观察固定使用
选定的端点，按顺序读取有界快照，不改变准入决策。

安装原生软件包时，每台设备选择一个角色。客户端运行 Ingress，落地主机运行 Egress。
互斥的角色软件包只包含所选 daemon 和 `pathchordctl`，以及该角色的服务与配置。
Unix 使用本机不可登录的 `pathchord` 账号。该部署模式不要求两个默认服务账号，也不要求
在同一系统同时运行两个服务；切换角色需要显式替换软件包，并保留操作者的私有状态。

Linux 容器隔离各角色的文件系统和控制 socket。使用独立存储且端口互不冲突时，
Ingress 和 Egress 容器可共享宿主机。只读资源描述服务配置。每个私有状态卷只有一个写入者，
在替换容器时保留身份、授权或订阅数据。新容器重新创建管理 socket 并建立新的 Session。

网络命名空间决定监听器的可达性和路由归属。桥接网络可以发布显式 TCP 代理。
SOCKS5 UDP 客户端需要可达的中继地址和动态端口，Linux 宿主机网络模式可满足本地客户端的这一需求。
TUN 的接管范围限于与选定应用共享的网络命名空间。宿主机网关依赖管理员配置的数据包投递规则。
隔离和清理规则见[部署契约](../../openspec/specs/deployment/spec.zh-CN.md#requirement-container-network-profiles)。

Ingress 从 Ingress 配置根读取完整策略资源图。Egress 从 Egress 配置根读取恰好一个
`EgressService`，不会加载 listener、Transit Proxy、subscription、routing、DNS、fallback 或 geodata 资源。
Egress 不包含 TUN、TPROXY、eBPF 或 system-proxy 运行时依赖，打包时不授予网络管理 capability。Egress 启动字段发生变化时报告需要重启，活动运行时继续使用原配置。

## 13. 可选配置同步

角色依靠自身已验证的资源图和登记存储运行。Sync Server 保存可移植变更和公开证据，不承载 Session 流量，也不通过租约授予建立 Path 的权利。连接中断会推迟获知新撤销，角色继续执行所有已知拒绝。

客户端将本地决定与远程发布分开。获取将授权视图暂存。应用组按已有重载规则改变本地期望状态。提交为工作分配不可变身份。仅在条件事务成功后，发布才推进远程 Revision。签名授权特定声明，不能替代发布或本地登记。

每台设备为每个 Namespace 绑定唯一活动来源。迁移转移完整留存历史，本地信任、私有绑定、解除关联决定及发件箱状态保留在设备上。各设备须先核验连续性并批准新目标再发送数据。存储损坏时不能依靠服务器响应初始化信任。参见[协议](../../openspec/specs/sync-protocol/spec.zh-CN.md)、[服务端](../../openspec/specs/sync-server/spec.zh-CN.md)及[信任](../../openspec/specs/sync-trust/spec.zh-CN.md)契约。

Namespace 删除通过一次持久代次变更阻断访问。分批回收可在重启后继续。离线设备保留自身配置和拒绝记录。

可信操作者通过两个独立 HTTPS 会话协调主机切换。各主机持久记录本地阶段。结果不确定时旧写入者保持封存。设备审核保持独立。

本地恢复控制器独立于远程存储读取可信证据。绑定、Epoch、目录和发件箱的决定共享一个事务。旧 Epoch 保留投递身份供核查。

大规模 Epoch 恢复按同一来源代次验证不可变分段。目标 Epoch 隔离预备索引，直至单个事务发布头部。普通发布保持原有限制。
