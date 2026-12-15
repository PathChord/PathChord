# PathChord 协议规范

[English](spec.md) | **简体中文**

## Purpose

定义一个 Ingress 与一个 Egress 之间经过认证的多路径行为，包括 TCP Stream、UDP Association、控制可靠性、调度、授权和故障传播。配套的线协议 profile 负责可互操作的字节表示。

## Requirements

### Requirement: Complete protocol contract

声称符合 v2 协议的实现 SHALL 同时满足完整的[详细契约](#detailed-contract)及其引用的 [v2 线协议](../wire-profile/spec.zh-CN.md#tls-13-线路协议-v2)。这些要求和场景补充详细契约中的不变量、消息语义和管理边界。

#### Scenario: Last ready Path is lost

- **WHEN** Session 失去最后一条 `PATH_READY` Path
- **THEN** 各所有者只挂起已协商且符合条件的 Session，否则立即退役该 Session，建立替代 Session 时须重新进行双向认证

### Requirement: Explicit trust and independent Path admission

第一条 Path SHALL 通过双向认证的混合密钥建立过程创建新的 Session，并与已登记的 IngressID 和 EgressID 绑定。每条后续 Path SHALL 在两个方向上证明其属于仍然存活的 Session，无需再次使用长期凭据。每条 Path SHALL 在就绪前为两个方向安装独立的流量密钥。实现 SHALL 保持显式登记，且 SHALL NOT 使用 TOFU 或将 Transit Proxy 视为已认证对端。

#### Scenario: Authenticated key lacks authorization

- **WHEN** 建立 Session 时已认证发起端凭据，但 Egress 没有为其启用的授权记录
- **THEN** 该 Path 在进入 `PATH_READY` 前被拒绝，且不承载任何业务流量

#### Scenario: Authorization is disabled or revoked

- **WHEN** 已应用的授权代次禁用或撤销某个 Ingress 授权
- **THEN** 立即拒绝新的 Path，并终止对应的活跃 Path、Session、Stream 和目标连接

### Requirement: Ordered and idempotent TCP Streams

TCP Stream SHALL 在符合条件的 Path 发生变化时保持有序字节交付、重复抑制、每方向半关闭、有界流控和目标 FIN/RST 语义。使用同一 RequestID 重试打开操作时 SHALL 最多创建一条 Egress 目标连接；未确认数据在重传时 SHALL 保留原有 Stream 偏移量。

#### Scenario: Open is retried on another Path

- **WHEN** `STREAM_OPEN` 的结果不确定，导致使用相同 RequestID 在另一条合规 Path 上重试
- **THEN** Egress 幂等应用打开操作，不创建第二条目标连接

#### Scenario: TCP ranges arrive out of order

- **WHEN** TCP 范围经不同 Path 乱序或重复到达
- **THEN** 接收方按偏移量顺序仅交付每个字节一次，并在有界缓冲区耗尽时施加背压

### Requirement: UDP socket identity and datagram boundaries

Egress UDP Association SHALL 在 Path 迁移期间保留一个 Egress 端套接字上下文，并保留应用程序数据报边界。聚合层 SHALL NOT 可靠重传普通应用数据报；可靠控制操作保持独立语义。

#### Scenario: UDP traffic moves to another Path

- **WHEN** 已打开的 UDP Association 经另一条符合条件的 Path 发送数据报
- **THEN** 不重新创建或绑定其 Egress 端套接字，目标所见的地址和端口保持不变

### Requirement: Reliable control and flow Path restrictions

Session 控制消息 SHALL 使用 Session 范围内的序列空间、重复抑制、依赖排序、保留和重传机制，直至收到确认或 Session 传输关闭。控制和数据 SHALL 使用共用的 Egress Session Path 池，不设置各流专属的合格 Path 子集；取消操作 SHALL 保持不透明取消边界。

#### Scenario: Flow loses all eligible Paths

- **WHEN** 某个流所属的共用 Session 池失去最后一条就绪 Path
- **THEN** 符合挂起条件时待处理工作仍绑定到同一 Session，关闭时丢弃，绝不迁移到新 Session

#### Scenario: One flow is cancelled while the Session remains live

- **WHEN** 本地取消正在打开或已活跃的流，而 Session 中仍有其他流
- **THEN** 现有的不透明取消编码可以替换或推进该流的控制序列，不暴露目标或业务数据，其他流继续工作

### Requirement: Uniform Egress Session scheduling

所有已准入 Stream 和 UDP Association SHALL 使用其 Session 的公共 Path 池和不可变 Egress TrafficPolicy。调度 SHALL 保留关系权重、方向性有效容量与质量输入，并在有待发送 flow 之间提供有界公平服务。不得使用公开业务类别策略或逐 flow 的 Path/策略覆盖。

#### Scenario: Several rules share one Session

- **WHEN** 不同路由规则选择同一个 Egress Session
- **THEN** 两个方向都在同一合规 Path 池上使用一个策略调度，并遵循 Path 生命周期和每资源流控

#### Scenario: One Path fails

- **WHEN** 一条 Path 失败但公共池仍有另一条 ready Path
- **THEN** TCP 数据可在剩余池上重传，UDP 套接字身份保持不变，不选择另一个 Egress

### Requirement: Replication uses one shared Session allowance

每个发送方 SHALL 为所有 flow 和控制在一个 outbound Session allowance 中记账，并受协商硬上限约束。Egress 执行该上限但不接收策略身份。必要控制和普通可靠重传优先于可选副本；可选副本耗尽不得导致 flow 失败或阻止首份发送。

#### Scenario: Optional replication exhausts its budget

- **WHEN** 一个发送方没有剩余 outbound Session 复制额度
- **THEN** 首份或普通重传仍可发送，跳过可选副本，Stream 不因缺少复制单独失败

#### Scenario: More flows or Paths are admitted

- **WHEN** 另一个 flow 或 Path 加入现有 Session
- **THEN** 它共享现有额度，不提高协商上限，也不重置已用量

### Requirement: Egress hard failure closes the Session

经认证的 Egress 硬故障报告、授权失败或最后一条就绪 Path 丢失且不符合挂起条件时 SHALL 关闭相关 Session 及其业务资源。替换连接 SHALL 使用新的 SessionID；除非另有硬故障，`degraded` 和过时状态 SHALL 保留已有工作。

#### Scenario: Egress reports down

- **WHEN** 新收到的、经认证的 Egress 报告给出 `connected=0` 且 `service_state=down`
- **THEN** Ingress 关闭相关的 Path、Session、Stream、UDP Association、本地连接和目标连接，随后退役 SessionID

### Requirement: Stale health blocks new admission only

Ingress SHALL 将 heartbeat liveness 与 Egress health freshness 分开处理。Egress health stale 或缺失时，若 Path liveness 仍健康，只拒绝新的业务准入并保留已有工作。

#### Scenario: Heartbeat is fresh but status is stale

- **WHEN** Path 仍交换 heartbeat，但最新 Egress status 超过本地新鲜度限制
- **THEN** Path 保持控制和已有工作的可用性，新的 Stream 和 UDP Association 被拒绝

### Requirement: Validated future ACKs are Session trust failures

Ingress SHALL 在应用 ACK 前按本地 emitted Stream 区间校验。认证的 future ACK SHALL 关闭 Session 的所有 Path，废弃 SessionID，并触发有界新 Session 恢复，而不是只失败一条 Path。

#### Scenario: Future ACK follows a correct local frontier

- **WHEN** 对端认证 ACK 超过本地已发送区间且本地 frontier 记账有效
- **THEN** Session 以协议信任失败关闭，ACK 不释放保留数据，后续 Session 使用新 SessionID

### Requirement: Session trust failures are circuit-broken

协议信任失败后的自动恢复 SHALL 使用有界指数退避，并在失败窗口内重复失败时打开断路器。断路器停止新尝试，但不得自动撤销授权。

#### Scenario: Repeated protocol violations occur

- **WHEN** 同一 Egress 在失败窗口内重复造成 Session 信任失败
- **THEN** Ingress 将其标记为新 Session 不可用，保留诊断，等待冷却或显式恢复

### Requirement: Candidate failover ends at business admission

选定 Egress 在 `STREAM_OPEN` 或 `UDP_OPEN` 准入前失败时，Ingress MAY 在同一捕获代次尝试下一个合规候选。目标连接准入后，Egress 故障 SHALL 关闭业务资源，不得透明重建目标连接。

#### Scenario: Path admission fails before Stream open

- **WHEN** 第一个候选在 `STREAM_OPEN` 前无法建立合规 Path
- **THEN** Ingress 尝试下一个合规候选，或返回类型化准入失败，不进入未配置 Proxy fallback

#### Scenario: Egress fails after target admission

- **WHEN** 已准入 Stream 丢失 Egress Session
- **THEN** Stream 和目标连接关闭，由应用程序重试，代理不静默拨号替代目标

### Requirement: Egress does not interpret Ingress policy

Egress SHALL 只接收 wire 所需的窄资源限制和调度数据，不得接收或求值路由规则、Egress Transit selector、TrafficPolicy identity、业务类别策略或 Ingress demand 元数据。

#### Scenario: Session carries a requested replication cap

- **WHEN** Ingress 使用请求复制上限附加 Session
- **THEN** Egress 将其作为不透明资源限制处理，不推断生成它的 Ingress 规则或策略

### Requirement: Pipelined join preserves business semantics

本地未挂起时，Ingress MAY 在发送其 TLS Finished 后，连续发送加密的加入请求和紧随其后的业务帧。Egress SHALL 验证 Finished 并提交准入后才可分发这些帧。若加入确认丢失而 Session 仍存活，重试 SHALL 保留 RequestID、控制序列和 Stream 偏移量。普通 UDP 数据报 SHALL NOT 自动重传。

#### Scenario: Confirmation is lost after an open executes

- **WHEN** Egress 在新准入的 Path 上处理了 Stream 打开请求，但确认丢失
- **THEN** 在仍然可用的合格 Path 上重试该请求，累计最多创建一个目标连接

#### Scenario: Rejected join carries business data

- **WHEN** 缓冲的业务帧位于被拒绝的加入请求之后
- **THEN** Egress 丢弃这些帧，不打开目标连接，也不改变业务状态

### Requirement: Stream admission across independent Paths

Egress SHALL 等待 Ingress 确认 Stream 打开后再发送下行业务字节。退役记录 SHALL 有界并保留 ACK 校验，健康 Session 不得受累计流数限制。本地客户端 SHALL 能区分目标重置与 EOF。

#### Scenario: A server greets the client immediately

- **WHEN** 目标在 Ingress 处理 STREAM_OPEN_OK 前发送数据
- **THEN** Egress 暂存这些字节，等 Ingress 确认就绪后按序交付一次

#### Scenario: A long flow outlasts repeated short flows

- **WHEN** 大量 TCP Stream 结束时仍有活动 Stream 或 UDP Association
- **THEN** 已结束的 Stream 累计数量本身不会阻止新的 TCP 或 UDP 准入

### Requirement: Reliable delivery under control pressure

接收端 SHALL 保留已接收的每个 TCP 字节，直至交付本地或显式报告 Stream 失败，控制窗口满时也不例外。

#### Scenario: A control receipt is delayed

- **WHEN** Stream ACK 发送方没有空闲控制槽位
- **THEN** 接收端采用有界背压或保留待交付数据，并在容量恢复后恰好交付一次

### Requirement: Scheduling across Transit relationships

调度器 SHALL 按发送时的评分计入本次服务量。新 Path 不补偿历史流量。补充 Path 和计划排空时 SHALL 优先考虑质量，仅在候选质量接近时考虑 Transit 多样性。分配冗余副本时 SHALL 继续在满足资格、容量和复制预算的前提下优先选择不同的已知 Transit 关系。

#### Scenario: A Path joins a busy Session

- **WHEN** 一条新 Path 加入已传输大量数据的 Session
- **THEN** 两条同等条件且可写的 Path 从当前进度开始公平分配后续数据

#### Scenario: A replica has a choice of Transit

- **WHEN** 主副本经由 Transit A，且 A 和 B 都有合规的非排空 Path 可发送额外副本
- **THEN** Ingress 优先选择 B，只有 A 可用时仍允许选择 A 的另一条合规 Path

### Requirement: Subscription diversity during Path establishment

Ingress SHALL 先按近期质量排列合规候选线路，再考虑关系或订阅的多样性。质量接近时 SHALL 优先选择承载 Path 较少的关系，再优先选择占比较低的来源，并计入本批次已预留的尝试。没有订阅的静态节点归为同一来源。质量未知的节点 MAY 在现有限制内试用。失败记录 SHALL 过期。多样性 SHALL NOT 形成订阅配额。

#### Scenario: Quality differs materially

- **WHEN** 实测较优的候选线路所属的订阅已经在使用，另一条线路质量明显较差
- **THEN** 优先选择较优的线路，即使另一条线路能增加订阅来源

#### Scenario: A large subscription sorts first

- **WHEN** 空池中两个订阅均有质量接近的合规关系，且可安排两次尝试
- **THEN** 即使一个订阅的所有 ID 都排在前面，Ingress 也为每个订阅各安排一次尝试

#### Scenario: A missing source can supply a replacement

- **WHEN** 所有已分配的 Path 来自同一订阅，且不同订阅中各有一条质量接近、未使用的合规关系可填补空缺
- **THEN** Ingress 优先选择尚未使用的订阅中的关系

#### Scenario: Only one source is usable

- **WHEN** 仅一个来源拥有合规候选线路
- **THEN** Ingress 可仅用该来源补足基线，并在占用相同的关系间轮转

#### Scenario: A preferred subscription cannot refill the pool

- **WHEN** 基线补池失败
- **THEN** 在成功建立 Path 前，Ingress 可忽略现有来源负载，但仍计入本批次预留并尊重质量差异

### Requirement: Preserve source diversity during Path pool maintenance

Ingress 探测未知或质量接近的来源时 SHALL 遵守现有的单条备用 Path 和退避限制。计划缩容 SHALL 在满足最低数量和容量约束的前提下优先移除较差的 Path。质量接近时，先排空重复载体和同一来源的多余关系，再移除该来源的最后一条关系。

#### Scenario: A new subscription joins an occupied pool

- **WHEN** 所有基线 Path 均使用同一来源，另一个质量接近的来源获得资格
- **THEN** Ingress 可在保留现有 Path 的同时探测一条备用 Path，仅按正常缩容规则移除多余 Path

#### Scenario: Scale-in can preserve two sources

- **WHEN** 目标从三条质量接近的不同关系降至两条，且其中两条关系来自同一订阅
- **THEN** 若两种移除方式都满足容量和最低数量要求，Ingress 优先移除拥有两条关系的订阅中的一条

#### Scenario: Scale-in must not immediately undo itself

- **WHEN** 计划缩容刚排空一个节点
- **THEN** 在观测有效期内，Ingress 抑制该节点的可选备用尝试，但必要恢复或需求增长时仍可立即使用该节点

### Requirement: Reliable work survives only within its suspended Session

符合条件的 Session 挂起期间，双方 SHALL 保留 SessionID、策略、控制序号、请求去重状态、TCP 偏移量、ACK 和信用账本、半关闭状态及留存字节。双方 SHALL 暂停新业务准入，并在现有上限内施加背压。恢复时 SHALL 按既有的顺序、取消和重试规则核对待处理控制消息，且只重传尚未确认的可靠数据范围。

#### Scenario: An ACK and an open confirmation were lost

- **WHEN** 对端在中断前已执行打开操作并交付字节，此后同一 Session 恢复
- **THEN** 重试沿用原标识符和偏移量，不再建立第二条目标连接，也不重复交付字节。

#### Scenario: A target closes during suspension

- **WHEN** 保留的目标连接关闭或 Stream 截止时间到达
- **THEN** 所有者记录相应的终止或半关闭结果，在可行时通过正常可靠控制机制传播该结果，且绝不自动重新打开目标。

### Requirement: Suspended datagram handling

所有者 SHALL 在正常限额内保留未过期的 UDP Association 及其既有目标套接字。它 SHALL 丢弃 Path 丢失时待发送或挂起期间到达的普通数据报，且恢复时 SHALL NOT 重放这些数据报。

#### Scenario: UDP arrives with no ready Path

- **WHEN** 挂起期间收到数据包，随后该 Association 恢复
- **THEN** 只有新数据报可以使用保留的套接字，且计入中断期间的丢包数。

### Requirement: Bilateral standby and copy restrictions

双方发送方 SHALL 在调度主流量、重试或可选副本前，按已认证的 Path 使用限制筛选公共 Path 池。备用 Path SHALL 仅承载有界的认证、存活检测、必要的 Path 维护、启用及关闭流量。双方均 SHALL NOT 在尚未启用的备用 Path 上发送 Stream 或 UDP 载荷、重传、应用控制或推测性副本。

#### Scenario: A faster standby has spare capacity

- **WHEN** Egress 正在传输大文件，且蜂窝备用 Path 的 RTT 最低
- **THEN** 无论调度权重如何或其他 Path 是否拥塞，显式启用前 Egress 都不会在该 Path 上发送业务字节。

#### Scenario: Optional copies are prohibited on one active Path

- **WHEN** Session 有正的复制额度，但某条 Path 禁止可选副本
- **THEN** 双方都不通过该 Path 发送副本，活跃 Path 的正常主流量和必要重传仍受物理网络限制。

#### Scenario: A legacy peer cannot enforce the requested policy

- **WHEN** 对端无法确认备用限制或禁止复制
- **THEN** Ingress 不建立不受限制的备用 Path。需要禁止复制时，可以使用已确认的零 Session 复制上限，否则排除受影响的 Path。

## Detailed contract

[线协议](../wire-profile/spec.zh-CN.md)定义可靠有序载体上 TLS 1.3 的成帧、准入与互操作规则。

### 摘要

本文档定义 PathChord 协议：在一个 Ingress 与一个 Egress 之间建立经过认证的
多路径逻辑通道，并通过一个或多个 Transit Proxy Path 承载 TCP Stream、UDP
Association、控制消息和健康报告。本文档定义协议行为、生命周期不变量、故障传播、
调度职责和管理边界。规范性的字节布局及注册表由配套的[线协议 profile](../wire-profile/spec.zh-CN.md)定义。

### 本规范的状态

本文档是 PathChord 协议的最终行为契约。声明符合规范的实现 MUST 同时实现本文档
以及所选 Session 线协议 profile 中的要求。

### 约定和要求

本文档中的 **MUST**、**MUST NOT**、**REQUIRED**、**SHALL**、**SHALL NOT**、
**SHOULD**、**SHOULD NOT**、**RECOMMENDED**、**NOT RECOMMENDED**、**MAY** 和
**OPTIONAL** 等英文大写关键词，按照
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) 和
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174) 解释。只有英文大写形式具有规范性效力。

### 术语

* **Ingress**：本地策略和流量入口。
* **Transit Proxy**：用于到达 Egress 的非受控传输。
* **Egress**：经过认证的最终流量出口。
* **Session**：恰好由一个 Ingress 和一个 Egress 共享的逻辑通道。
* **Path**：Session 中一条独立认证的长连接双向字节流。多条 Path 可以共用同一底层传输连接。
* **Stream**：Session 中一条有序的目标 TCP 字节流。
* **UDP Association**：Session 中一个 Egress 端 UDP 套接字上下文。

### 1. 密码学

双方 MUST 使用 TLS 1.3 和各自预先登记的 ML-DSA-65 公钥指纹建立 Session。
加入时使用一次性有状态票据。每条 Path MUST 协商新的 X25519MLKEM768 密钥份额和独立的方向密钥。
双方 MUST 验证对端持有与已登记公钥对应的私钥。Transit Proxy、X.509 CA 或 PGP 签名均不能
替代登记。实现 MUST NOT 复用 WireGuard 密钥或接受 TOFU。密码提供方 MUST 在使用后清零
自己持有的私钥、密钥协商及流量密钥缓冲区。

### 2. 协议分层

```text
Ingress adapter / local socket
        |
Flow and policy layer
        |
Session / Stream layer
        |
Path framing and scheduling
        |
TLS 1.3 per Path
        |
Transit Proxy transport
```

### 3. 身份与附加

概念标识符：

```text
IngressID
EgressID
SessionID
PathID
StreamID
RequestID
```

Path 完成 TLS 握手并发送受保护的 HELLO 和附加帧。Egress MUST 校验对端身份和选定的
Egress 与活动 Session 匹配，且当前授权允许附加。

### 4. 控制消息

规范帧注册表由第 10 至 12 节中的生命周期、TCP Stream 和 UDP 列表定义。Session 和 Path 控制使用：

```text
PATH_HELLO
SESSION_ATTACH
SESSION_ATTACH_OK
SESSION_ATTACH_REJECT
PATH_READY_CAPABILITIES
PATH_DRAIN
PATH_CLOSE
STATUS_REPORT
HEARTBEAT
CONTROL_ACK
SESSION_CONTROL
SESSION_CONTROL_ACK
SESSION_CONTROL_CANCEL
TICKET_REFILL
PATH_PROMOTE
PATH_PROMOTE_ACK
SESSION_CLOSE
```

版本和能力协商属于 `PATH_HELLO`，并遵循[线协议 profile 注册表](../wire-profile/spec.zh-CN.md#帧封装)。`STATUS_REPORT` 是 Egress 状态报告的规范名称，`HEARTBEAT` 用于 Path 存活检测。需要返回结果的操作使用各自的成功和错误帧，例如 `STREAM_OPEN_OK` 和 `STREAM_OPEN_ERR`，而不是通用 `ERROR` 帧。

控制流量拥有预留容量。传输流量需要就绪 Path。除非适用已协商的挂起机制，最后一条就绪 Path 丢失即终止 Session。状态报告和心跳使用各自的 Path 本地序列。Session 控制消息使用 Session 范围的控制序列号抑制重复，并 MAY 携带依赖序列号。控制和数据交换使用可用且符合策略的 Path。

当剩余 Session allowance 允许时，Session 控制消息可以在当前多条可用且符合条件的 Path 上复制；必要控制和普通重传优先于可选副本。接收方对每个 `control_seqno` 最多应用一次。`SESSION_CONTROL_ACK` 报告已应用的最高连续序列号，不携带选择性范围。发送方保留未确认的 Session 控制消息，并持续重传，直至消息得到确认或 Session transport 关闭。`CONTROL_ACK` 用于确认 Path 本地心跳。

所有存活业务 flow 共享 Egress Session Path 池。`SESSION_CONTROL_CANCEL` 仍是本地取消或超时的通用 flow 清理操作，只使用不透明 flow ID 推进或替换控制序号，不携带目标或业务 payload。它不恢复私有 flow Path 子集，也不将已准入 flow 迁移到另一个 Egress。

### 5. TCP Stream

一个 Stream 表示恰好位于一个 Ingress 到 Egress Session 中的一条目标 TCP 连接。数据使用 Stream 偏移量成帧，并可拆分到多条双向 Path 上。帧可能乱序到达；接收方按偏移量重排帧，然后将连续字节写入目标连接。Stream MAY 在 Path 之间迁移，而不改变其身份或目标连接。

REQUIRED 的语义：

- 有序字节交付；
- 每个方向均支持半关闭；
- 传播目标 FIN/RST；
- 每 Stream 和 Session 流量控制；
- ACK 范围和重复抑制；
- 对未确认数据进行跨 Path 重传；重传 MAY 使用任何当前符合要求的 Path，并且在可选复制耗尽后仍可用；
- 有界重排缓冲区；
- 使用背压，而不是静默丢弃 TCP 字节。

出站控制窗口耗尽时，接收方 MUST NOT 关闭健康的 Path 或阻塞 `SESSION_CONTROL_ACK` 的处理。
在推进接收偏移量前，接收方 MUST 确保已接收的字节有界保存，直至交付本地或显式报告 Stream 失败。
无法保存的字节 MUST 保持未确认状态并允许重传。容量恢复后，暂存数据和重传数据都按偏移量排序并去重。

连接请求携带唯一的 RequestID。在另一条 Path 上重试请求时，Egress MUST 保证幂等，以免不确定的响应创建第二条目标连接。`STREAM_OPEN` 在可用时携带原始主机名，也 MAY 携带已解析的候选地址；Egress 应用其配置的 DNS 策略。如果 Session 已消失且结果不确定，则使本地连接失败，并让应用程序重试。

Egress 的初始下行 Stream 额度为零。Ingress 应用 `STREAM_OPEN_OK` 并建立
Stream 后发送首个 `STREAM_WINDOW`。Egress MAY 提前将欢迎语读入有界缓冲区，
但 MUST 等收到窗口后再发送载荷。按序发送的 FIN 排在所有待发数据之后。
重置时本地应用收到错误，MUST NOT 将重置表示为成功的 EOF。

发送区间的保留独立于诊断历史，直到终止控制得到确认且对端控制序号推进一个完整窗口。
对端重置 Stream 或完成该方向的接收后 MUST NOT 再为其产生新的 ACK。
已应用的控制消息视为重复。没有有效发送记录的新 ACK 属于 Session 信任失败。
重置时 MUST 只返还一次未收到字节占用的额度，核对迟到的确认，并维持其他流的绝对窗口。

### 6. UDP Session

本节描述通过 PathChord Egress 承载的 UDP。普通 direct 或第三方代理 UDP 不创建 PathChord
Session，遵循[原生 UDP 适配器契约](../transit-proxies/spec.zh-CN.md#udp-路由边界)。Egress UDP Session
需要可用的字节流 Transit Path，不要求第三方节点支持原生 UDP。

一个 UDP Session 绑定到一个 Egress 和一个 Egress 端套接字上下文。TCP 和 UDP 都独立于 Path 身份。Path 迁移不会重新创建或重新绑定 Egress 端套接字，因此目标所见的地址和端口保持不变。

UDP 保留数据报边界。普通应用程序数据报不会由聚合层重传，并可能在过期或超出预算时被丢弃。控制消息仍然可靠。如果 Path 由可靠的字节流传输承载，则接受其自身的队头阻塞行为作为实现限制。

### 7. Path 调度

Ingress 负责 Path 的创建和准入。Path 状态对 Stream 和 UDP Session 透明，因此添加或移除 Path 不需要同步覆盖层 Stream 或套接字状态。每条 Path 拥有自己的拥塞控制和流量控制窗口，并向 Session 调度器报告可用容量、质量和调度状态。Ingress 调度上行数据；Egress 在任意现有且符合要求的 Path 上调度下行数据。

每 Path 调度使用有效容量加权：配置的 Proxy 到 Egress 关系权重建立基线，随后每条 Path 报告的有效容量、拥塞窗口、RTT、抖动和丢包率会调整其当前份额。通过一个 Transit Proxy 的多条 Path 共享关系权重，而各自观测到的容量决定如何分配该关系的份额。

重传复制受协商的 Session 硬上限和每个发送方在所有 flow、Path 之间共享的 outbound allowance 限制。上下行分别受已接受的标量上限约束，不存在同步的双向合并桶。必要控制和普通重传优先，可选业务和控制副本只能使用剩余 allowance。Egress 不接收或解释 TrafficPolicy、TrafficClass、规则或 demand 身份；每 flow 队列仍有界并公平服务，不再提供公开业务类别配置。

发送方按方向记录每条 Path 在发送当时评分下获得的服务量，新增 Path 不补偿历史流量。
Ingress 按每个 Egress 的近期质量排列合规节点，用观测丢包率修正 RTT 与抖动之和，
优先选择健康线路。各档成本不超过该档最低成本的 120%。Path 样本五分钟后过期，
近期故障降权 30 秒。同档内先选占用较少的关系，再选占比较低的订阅，计入本批次预留，
同等条件下轮转。
Ingress 在同一关系的可用 Path 之间分摊权重，成员或资格变化时重新分配。
计划排空在保留最低数量和所需容量的前提下，先移除较差的 Path，质量同档时优先移除重复载体。
发送额外副本时优先选用其他已知可用 Transit。可选副本预算为零时，主发送尝试仍可轮转。
不能从未知的 Transit 归属推断链路独立性。
独立认证的 Path 可共享同一传输连接。Transit 数量不替代准入所需的 Path 数。

### 8. 版本控制

创建 Session 时协商 `wire-profile-v2` 及其注册能力，包括独立可选的 `session-suspend/1` 和 `path-usage/1`。如果 REQUIRED 能力不匹配，则从有效规则集中排除该 Egress。 OPTIONAL 能力取交集。一个 Session 中的所有 Path 使用相同的 Session 语义。版本、能力 ID 以及拒绝行为由 [wire-profile-v2](../wire-profile/spec.zh-CN.md) 定义。

### 9. 帧格式与编号

TLS 保护带长度前缀的[帧](../wire-profile/spec.zh-CN.md#帧封装)。
帧序号按每条 Path 的每个方向独立分配。经另一条 Path 重试时分配新的帧序号，
并保留 Session 控制序号或 Stream 字节范围。帧序号 MUST NOT 回绕。

通用帧头包含 profile 规定的字段：

~~~text
version        protocol version
type           frame type
flags          zero in v2
session_id     logical Session identifier
path_id        sending Path identifier
frame_seq      monotonically increasing sequence on this Path
payload_len    payload length
~~~

`session_id` 标识 Ingress 到 Egress 的逻辑通道。`path_id` 标识一条经过认证的 Path。
`frame_seq` 为帧编号，独立于 TLS 记录序号和 Stream 偏移量。SessionID、PathID 和 RequestID
均为 128 位随机值。StreamID 是本地分配的 62 位值，在一个 Session 内绝不复用。

TCP 和其他可靠字节流使用单独的数据头：

```text
stream_id      Stream identifier within the Session
offset         first byte offset in this frame
stream_flags   FIN or RST bits
data_len       number of data bytes following this header
```

方向由发送该 Path 帧的、经过认证的端点推导；v2 载荷不会再次编码方向。
`STREAM_ACK` 确认从对端接收的范围，因此被确认的方向是经过认证的发送端方向的
反方向。对端 MUST NOT 提供冲突的 direction 字段。

`STREAM_ACK` 帧携带一个或多个闭区间偏移范围，方向由经认证的发送端角色推导。
接收方 MAY 乱序确认范围。重复范围无害，也 MAY 在多条 Path 上重复发送。
发送方在释放保留字节前 MUST 将每个范围与本地已发送区间集合校验。覆盖未发送
间隙或未来偏移的认证 ACK 属于 Session 信任失败：关闭所有 Path 和业务资源，废弃
SessionID，并使用新的 SessionID 恢复。

重传不会分配新的 Stream 偏移量。重传帧携带相同的 Stream 范围，并可使用不同的 `path_id`；复制的副本按 Stream 范围去重。

Session 控制帧使用 Session 范围的 `control_seqno`。控制帧 MAY 包含 OPTIONAL 的 `depends_on` 序列号。接收方丢弃已经应用的序列号，并延迟处理其依赖尚未应用的帧。控制帧应尽可能保持幂等。

Path 管理帧使用 Path 本地管理序列号，并且仅对承载它们的 Path 有效。只要还有另一条 Path 可用或 Session 仍处于有效的挂起状态，单独的 Path 管理失败就不能使 Stream 状态失效。

流量控制帧分别报告 Stream、Session 和 Path 作用域的限制。Path 级限制由 Path 拥塞控制器生成；Session 调度将这些限制视为当前可准入容量，不直接修改它们。

### 10. 控制消息序列

TLS 握手后，Ingress 发送包含版本 2、能力、PathID 和传输元数据的 PATH_HELLO。
首次建立及未协商位 3 的加入使用空元数据。协商位 3 的加入使用一个限制字节。
随后发送 SESSION_ATTACH，包含双方身份、SessionID、值为零的初始控制序号和请求的复制上限。
Egress 以 SESSION_ATTACH_REJECT 拒绝请求，或提交 Path 并依次发送 SESSION_ATTACH_OK
和 PATH_READY_CAPABILITIES。本地未挂起时，仅无限制的加入可流水发送可靠重试。
即使只有 Egress 观察到中断，Egress 也 MUST 在准入后才分发。
加入无需重放现有 Stream 状态。

Path 生命周期消息为：

```text
PATH_HELLO
SESSION_ATTACH
SESSION_ATTACH_OK
SESSION_ATTACH_REJECT
PATH_READY_CAPABILITIES
PATH_DRAIN       stop admitting new data, finish acknowledged work
PATH_CLOSE       close this Path
SESSION_CLOSE    close the Session and all related Streams
STATUS_REPORT    Egress capacity and health report
HEARTBEAT        liveness and control sequence exchange
CONTROL_ACK      applied Path heartbeat sequence and selective ranges
SESSION_CONTROL  Session-scoped control operation and sequence
SESSION_CONTROL_ACK  highest contiguous applied Session control sequence
SESSION_CONTROL_CANCEL  opaque cancellation of a flow's control sequence
TICKET_REFILL    replenishment request on a surviving Path
PATH_PROMOTE     activate the carrying reserve
PATH_PROMOTE_ACK confirm promotion on that same Path
```

`PATH_DRAIN` 是建议性的，可能被紧急故障中断。`PATH_CLOSE` 对该 Path 而言是最终状态。`SESSION_CLOSE` 对该 Session 而言是最终状态；Path 丢失导致 Session 终止、挂起期满或任一端点重启后，MUST 建立新 Session。载荷布局和排空原因由 [wire-profile-v2](../wire-profile/spec.zh-CN.md#path-和-session-控制) 定义。

#### 双向使用限制

双方 MUST 在选择承载 Path 前独立执行已认证的使用限制。未启用的备用 Path 仅可承载
认证与加入、HEARTBEAT、CONTROL_ACK、STATUS_REPORT、TICKET_REFILL、
PATH_PROMOTE、PATH_PROMOTE_ACK、PATH_DRAIN 和 PATH_CLOSE。收到任何业务数据、
Session 控制或其确认时，接收方 MUST 拒绝分发并关闭违规 Path。备用 Path 的状态报告
不能增加其业务容量。双方只交换使用许可，不传送底层网络身份或路由策略。

Egress 将确认排入同一条有序加密 Path 后才可调度业务。Ingress 收到并验证该确认后
才可调度业务。禁止复制的 Path 启用后仍然不承载任何可选副本，包括控制副本；
主发送及必要重传遵循普通规则。所有限制均独立于 Session 的复制额度。

#### 最后一条就绪 Path 丢失后的挂起

仅当双方确认 `SESSION_SUSPEND` 且存活的 Session 未处于排空状态时，意外传输中断才允许
进入 `SUSPENDED`。所有者 MUST 保留原 Session 槽位和现有套接字，前提是仍有业务工作、
授权有效、资源充足，且有未过期票据或可行的在途加入。
[生命周期契约](../state-machines/spec.zh-CN.md)规定状态迁移。每个所有者用单调时钟从本地
观察到中断时起计时 15 秒。重试不能延长此期限。主动关闭、经认证的硬故障、信任失效、
凭据撤销和端点重启仍会终止 Session。逾期即退役 SessionID 并取消待处理的加入。

所有者 MUST 阻止新业务，遵守全部现有截止时间，保留的状态仍计入既有限额。
所有者 MUST 对 TCP 施加背压，保留原请求、ACK、信用、数据和关闭状态，并丢弃已排队和
新到达的普通 UDP 数据报。可靠控制消息继续排队。本地发起恢复的一方 MUST 等到认证就绪
后才发送业务。恢复成功后，双方在同一 Session 上按正常重试限制核对待处理工作。
新业务仍须满足配置的可用 Path 最小数量和最新准入状态要求。若恢复失败，待处理工作
和目标套接字均不得转移到新 Session。

### 11. TCP Stream 消息

```text
STREAM_OPEN      request_id, stream_id, target endpoint
STREAM_OPEN_OK   stream_id, target result metadata
STREAM_OPEN_ERR  stream_id, normalized error code
STREAM_DATA      stream_id, offset, stream flags, length-prefixed bytes
STREAM_ACK       stream_id, ACK ranges for the peer direction
STREAM_WINDOW    stream/session receive limits
STREAM_FIN       half-close one direction
STREAM_RST       abort the Stream with error code
```

`STREAM_OPEN` 包含唯一的 RequestID。使用相同 RequestID 的重试在 Egress 处是幂等的。`STREAM_DATA` MAY 拆分到任意数量的 Path 上，并可对不重叠的偏移范围并发发送。`STREAM_FIN` 排在其方向上的所有先前字节之后；`STREAM_RST` 丢弃待处理数据并关闭目标端连接。

### 12. UDP 消息

```text
UDP_OPEN         association identifier, target endpoint, options
UDP_OPEN_OK       association metadata
UDP_OPEN_ERR      normalized error code
UDP_DATAGRAM      association identifier, datagram sequence, payload
UDP_CLOSE         close association
```

UDP 数据报保留边界并独立于 Path 身份。数据报 MAY 使用任何可用 Path，且 Path 迁移不会重新创建或重新绑定 Egress 端套接字。数据报序列号用于诊断和 OPTIONAL 的重复抑制；它们并不表示可靠重传。确切的 UDP 载荷由 [wire-profile-v2](../wire-profile/spec.zh-CN.md#udp-session) 定义。

### 13. 错误模型

错误被分为五个稳定类别：

```text
LOCAL_POLICY       rejected by Ingress rules or listener policy
PATH_FAILURE       this Path cannot carry traffic
EGRESS_FAILURE     the Egress or Session is unavailable
TARGET_FAILURE     the Egress-to-target operation failed
RESOURCE_LIMIT     a bounded Egress or local resource is exhausted
RESOURCE_LIMIT     a bounded Egress or local resource is exhausted
```

目标 FIN/RST 和目标连接错误会作为目标结果传播。只要还有另一条符合要求的 Path 可用或 Session 仍处于有效的挂起状态，Path 故障就不会暴露为目标重置。Egress 或 Session 故障会关闭本地连接，以便普通应用程序重试。

### 14. 线格式编码默认值

协议使用紧凑的二进制编码，规则如下：

- 整数使用 QUIC 风格的无符号可变长度编码；
- 需要定宽整数时，使用网络字节序；
- 长度计算字节数，而不是编码元素数；
- 字符串使用 UTF-8 并带长度前缀；
- 端点地址使用显式的地址族判别字段；
- v2 不包含未注册的 OPTIONAL 字段或标志；未来扩展 MUST 由 profile 定义带长度的扩展；
- 未知的强制帧类型或格式错误的长度会终止 Path；
- 分配前检查所有长度字段；
- 实现 MUST 同时执行每帧和 Session 聚合限制；
- 每个帧都有明确边界，不能消耗属于下一帧的字节。

用于签名、哈希、RequestID 派生或控制消息幂等性的字段 MUST 使用规范编码。在这些上下文中，重复的映射键和非规范整数编码会被拒绝。

v2 的硬上限、协商限制规则和一致性测试向量由 [wire-profile-v2](../wire-profile/spec.zh-CN.md#profile-限制) 规范定义。对等方 MAY 协商不高于这些上限的值，MUST NOT 协商更高的值；每个解码器都 MUST 在分配内存前执行限制。

### 15. 协议不变量

以下不变量具有规范性：

1. 一个 Session 恰好有一个 Ingress 和一个 Egress。
2. 除有界且已协商的挂起期外，存活的 Session 至少有一条 `PATH_READY` Path。
3. 一个 Stream 在其整个生命周期内只属于一个 Session。
4. 一个 Stream 偏移量绝不会用于不同字节。
5. Path 故障不能改变目标套接字的身份。
6. 目标重置或 FIN MUST 传播，不能改写为 Path 错误。
7. 重复的控制消息不能执行两次其副作用。
8. 重复的数据范围不能向目标交付两次。
9. Session 关闭后禁止创建新 Stream。
10. 端点重启会使所有先前的 Session 和 Path 失效。

### 16. Path 传输抽象

每个 Transit 适配器 MUST 为 TLS 提供可靠有序的双向字节流。截断帧或 TLS 错误使该 Path
失败。独立 Path 上的帧可能乱序到达。Session 通过幸存 Path 保证控制消息和 Stream 数据可靠。
UDP_DATAGRAM 保留数据报边界，Session 层不重传。

### 17. 注册与授权

注册是分别在 Ingress 和 Egress 上通过受信任的本地或带外通道执行的管理操作。PathChord 不使用 TOFU、自动信任发现或在线第三方 CA。

注册记录包含：

```text
IngressID
Ingress ML-DSA-65 public-key fingerprint
EgressID
Egress ML-DSA-65 public-key fingerprint
authorization state: enabled | disabled | revoked
OPTIONAL administrator labels
record generation
```

Ingress 固定规范 EgressID 和已核验的指纹。Egress 将经过认证的 Ingress 指纹映射至启用的
IngressID。加密的 SESSION_ATTACH MUST 与两个逻辑 ID 匹配。恢复加入 MUST 绑定到同一
活动 Session 及其当前授权。

授权变更基于代次：

- 启用 Ingress 密钥允许创建新 Path 和 Session；
- 禁用或撤销密钥会立即阻止创建新 Path，并关闭所有相关的 Path、Session、Stream 以及 Egress 到目标的连接；
- 配置写入失败后，不会静默升级现有授权状态；
- 静态密钥发生更改时，受影响的端点 MUST 重启；
- 如果仅 Egress 端列表发生变化，更新 Egress 授权列表无需重启 Ingress。

注册控制 API 位于数据 Path 协议之外。它 MAY 修改 Egress 授权数据库或配置文件，但 MUST 使用原子代次更新，并在验证或持久化失败时保留先前的有效记录。

### 18. Ingress 控制面和管理 API

Ingress 拥有一个类型化 command/query service，用于节点元数据、订阅、运行时快照、连接、metrics 和结构化事件。该 service 与二进制 data Path 分离，也是唯一 MAY 发布可变运行时快照的组件。

权威的本地管理 API 仅限本地使用：

```text
Linux   Unix domain socket
Windows named pipe
FreeBSD Unix domain socket
```

`pathchord` CLI 是受支持的本地管理客户端。API 通过操作系统对套接字或管道的所有权和权限模型来授权调用方。它不通过 Transit Proxy 或 Egress 数据 Path 暴露。

管理消息使用带长度前缀的 UTF-8 JSON 封装结构。该封装包含 API 版本、操作名称、请求 ID，以及具有类型的请求或响应正文。Command 还携带 actor、 OPTIONAL 的期望代次和幂等请求 ID。JSON 仅用于管理适配器；data Path 继续使用专用二进制帧编解码器。

Ingress 控制操作包括管理员节点 tag/label 修改、订阅创建/删除、手动订阅刷新、监听器清单查询以及
`system_proxy.get`、`system_proxy.enable` 和 `system_proxy.disable`。get 是所有平台上的结构化状态查询。
enable 和 disable 只在 Windows 上修改代理设置；Linux 和 FreeBSD 对这两个 mutation MUST 返回
`UNSUPPORTED_OPERATION`，而 get 返回 `enabled: false` 和 `platform_effect: unsupported`。完整的操作、
资源、响应、错误、分页和事件注册表由[Ingress 控制面规范](../ingress-control-plane/spec.zh-CN.md)定义；该文档
具有权威性，本节不得被解释为更小的子集。mutation 原子发布动态快照，使用代次检查处理并发更新；
刷新失败时保留最近一次成功的订阅快照，并产生结构化审计事件。`observed.*` 和运行时拥有的 quota
字段不能通过管理员元数据 command 写入。

Ingress 同时发布节点、Path、Session、Stream、目标连接、订阅和策略代次的结构化观测快照及有界事件流。当前状态和 metrics MUST 查询，不能要求解析日志。`STATUS_REPORT` 仍然是认证 data-Path 健康消息，不是管理 API 或 metrics API。

OPTIONAL 的认证 Web Gateway 为前端提供接入点。它调用同一个类型化 command/query service，默认关闭。选定的内置适配器提供 REST 资源接口和 Server-Sent Events（SSE）；替代适配器 MUST 保留相同的类型化 command/query、授权、脱敏、审计、代次和资源限制契约。Gateway MUST NOT 把本地 socket/pipe 直接暴露给浏览器，也 MUST NOT 通过 Transit Proxy 或数据 Path 访问。非 loopback 监听 MUST 显式配置，并启用强认证、来源控制、限流、脱敏和审计日志。

运行中的 Egress 进程拥有 Egress 授权存储，Ingress 控制服务拥有 Ingress 节点/订阅快照。客户端从不直接编辑数据库、配置文件或订阅缓存；它们向拥有者 service 提交类型化操作。

注册操作是事务性的：

1. CLI 提交注册、禁用、撤销或删除请求。
2. Egress 验证标识符、密钥编码、重复身份和策略约束。
3. Egress 将新的授权代次原子写入其数据库或配置存储。
4. Egress 无需重启即可替换其内存中授权快照。
5. Egress 将撤销或禁用的影响应用到活跃 Path、Session 及相关目标连接。
6. API 返回已应用的代次和有效状态。

如果持久化成功但内存更新失败，Egress MUST 尽可能回滚持久化的代次；否则，它将代次报告为 `pending_apply`，拒绝后续更改，并通过状态暴露不匹配。如果验证或持久化失败，则不发布任何代次变更。

撤销或禁用 Ingress 的授权变更会立即应用于新握手，随后根据撤销规则终止所有匹配的活跃 Path、Session、Stream 和目标连接。

### 安全考虑

Egress MUST 在业务分发前验证已登记的身份、当前授权与 Session 绑定。不得将 Transit Proxy
作为受信对端，不得使用 TOFU。管理接口 MUST NOT 暴露私钥、握手材料、持有者令牌、订阅凭据、
密文或应用载荷。实现 SHOULD 测试有界分配、票据失效、密钥清零以及终止或传输丢失后的清理。

### 注册表和扩展策略

`wire-profile-v2` 拥有帧类型、能力、错误和数值限制注册表。实现 MUST NOT 在本地分配
未注册值。新增值或载荷字段 MUST 使用新的版本化 profile 或 profile 定义的带长度扩展；
扩展 MUST 定义协商方式、边界、未知值处理和安全影响。

### TLS v2 Session 认证

v2 建立 Session 时一次性绑定已登记的对端身份。候选 Path 将其 TLS 票据绑定到该 Session，并
使用独立传输密钥。受保护的加入消息携带逻辑身份和限制，并继续受 Egress 当前授权约束。
Transit Proxy 转发字节，不参与对端认证。失败的加入请求后排队的可靠操作不会产生业务影响。
跨 Path 重试保留 RequestID、Session 控制序号和 TCP 偏移。字节格式见
[线路协议](../wire-profile/spec.zh-CN.md)。
