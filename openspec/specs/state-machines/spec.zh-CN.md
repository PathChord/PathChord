# PathChord 状态机规范

[English](spec.md) | **简体中文**

## Purpose

定义 Egress 关系、Path、Session、TCP Stream、UDP Association、订阅、授权和系统代理状态的可观察生命周期、转换所有权、准入守卫、资源清理、重试及调度控制。

## Requirements

### Requirement: Complete lifecycle and admission contract

生命周期所有者 SHALL 执行[详细契约](#detailed-contract)中的全部状态图、守卫、动作、失败原因、定时器和重试规则。Path SHALL 仅在完成认证、身份/授权检查、能力协商和限制协商后成为 ready；内部连接中或已关闭的记录 SHALL NOT 暴露为可用资源。

#### Scenario: Path has not completed admission

- **WHEN** Path 尚未完成 `PATH_READY` 要求的检查和协商
- **THEN** 不将它报告为 ready，也不允许其承载业务流量

### Requirement: Draining and terminal Session cleanup

排空中的 Path 和 Session SHALL 拒绝新业务工作，并按其截止时间保留已有工作。最后一条 ready Path 丢失且不符合协商的挂起条件、整个 Egress 运行时重启、发生硬故障或授权失败时，SHALL 关闭受影响的资源并退役 SessionID。只要仍有其他端点支持的就绪 Path，单个已配置 Egress 端点的故障或管理排空 SHALL 只影响使用该端点的 Path。

#### Scenario: Only draining Paths remain

- **WHEN** Session 仍包含 ready 的 draining Path，但没有 `ACTIVE` 或 `DEGRADED` Path
- **THEN** 已有工作可以完成，但新的 Stream 和 UDP Association 被拒绝

#### Scenario: Last ready Path disappears

- **WHEN** Session 失去最后一条 ready Path 且不满足挂起守卫
- **THEN** 关闭业务资源、废弃 SessionID，后续任何 Session 都使用新 SessionID

#### Scenario: One configured endpoint fails

- **WHEN** 一个 listener 或传输 endpoint 故障，但另一个 endpoint 支持的 Path 仍为 `ACTIVE` 或 `DEGRADED`
- **THEN** 只有使用故障 endpoint 的 Path 进入失败或替换，Session 保持存活，健康 Path 上的已有业务继续保留

#### Scenario: The whole Egress runtime restarts

- **WHEN** 所有配置的 Egress listener 及共享 runtime 重启或失去授权状态
- **THEN** 受影响 Session 按现有端点重启规则关闭，恢复时创建新的 SessionID

### Requirement: Stream and association resource ownership

打开中的 TCP Stream SHALL 使用一个幂等 RequestID，并最多创建一条目标连接；FIN SHALL 排在前置字节之后，RST SHALL 丢弃待处理字节。已打开的 UDP Association SHALL 恰好拥有一个 Egress 端套接字上下文，保留数据报边界，并在规定的关闭转换中释放套接字。 Egress 目标写入在有界时限内未取得进展时 SHALL 重置该 Stream。

#### Scenario: UDP drain deadline is reached

- **WHEN** 排空中的 UDP Association 到达截止时间
- **THEN** 在截止时间关闭套接字，不等待尚未完成的排队数据报，且不再准入新数据报

#### Scenario: Target stops consuming an active write

- **WHEN** Egress 的目标写入超过无进展时限
- **THEN** Egress 为该 Stream 报告目标失败并释放目标连接，其他 Stream 继续工作

#### Scenario: Slow target continues consuming data

- **WHEN** 目标在每个无进展时限内都接受了部分待写数据
- **THEN** 写入持续到完整字节序列被交付或目标返回错误

### Requirement: Atomic subscription refresh and failure retention

订阅刷新 SHALL 针对当前 revision 求值，并原子发布成功的动态代次。刷新失败时 SHALL 保留最近一次成功的节点快照、记录类型化失败并使用有界退避；禁用或删除的来源 SHALL 遵循规定的刷新和排空规则。

#### Scenario: Subscription refresh fails

- **WHEN** 已启用订阅的当前刷新失败
- **THEN** 最近一次成功的快照保持可用，记录类型化失败，并按有界退避重试

### Requirement: Authorization transitions affect all matching resources

禁用和撤销的授权记录 SHALL 立即拒绝新握手并终止所有匹配的存活资源。撤销 SHALL 是该记录身份的终态；重新启用禁用记录时 SHALL 使用新代次，不能复活旧 Session。

#### Scenario: Disabled authorization is re-enabled

- **WHEN** 禁用的授权通过新代次变为 `ENABLED`
- **THEN** 可以准入新 Session，但不恢复旧 SessionID

### Requirement: Platform scoped system-proxy restoration

系统代理所有者 SHALL 验证 Windows Listener，保存精确的旧设置，使重复选择保持幂等，并在失败时保留恢复状态。Linux 和 FreeBSD 上的 mutation SHALL 返回 `UNSUPPORTED_OPERATION`，其状态查询报告不支持的平台效果。

#### Scenario: Windows proxy restoration fails

- **WHEN** 禁用已应用的 Windows 系统代理时无法恢复保存的值
- **THEN** 开关进入 `FAILED`，保留保存的值，且不报告 `DISABLED`

### Requirement: Bounded scheduling and autoscaling guards

调度 SHALL 保留一个不可变的 Egress Session 策略快照、有界公平服务、关系及方向性质量权重和按发送方共享的复制记账。容量自动扩缩容 SHALL 使用滞回、新增容量排除和计数器重置。计划性容量缩容必须在所有选中排空后保留有效基线和公共最小值；计划性容量缩容移除的每条 Path SHALL 先进入 `DRAINING`。

#### Scenario: Autoscaler scales a Path in

- **WHEN** 容量富余持续达到配置的非零缩容窗口，且移除所有选中的排空候选后仍保留足够容量、另一条合规可用 Path、有效基线和 Egress 最小值
- **THEN** 选中的 Path 在移除前进入 `DRAINING`，并保留规定的滞回和预算守卫

#### Scenario: A draining Path cannot justify another drain

- **WHEN** 公共最小值为 2、已有 2 条可用 Path，且另有 1 条 Path 正在排空
- **THEN** owner 拒绝排空任一可用 Path，并在检查最小值时扣除并发选中的排空候选

#### Scenario: Spare capacity still belongs to the baseline

- **WHEN** 最小值为 1，有效基线为 3，仍有 3 条可用 Path，且业务需求为零
- **THEN** 容量缩容保留 3 条 Path，不得缩减到准入最小值

#### Scenario: Several drains would cross the baseline

- **WHEN** 有效基线为 3，有 4 条可用 Path，另有 1 条正在排空
- **THEN** 最多再选 1 条可用 Path 进行容量缩容，且已有排空 Path 不得成为再选第二条的理由

### Requirement: One owner validates lifecycle transitions

一个 Session/Path lifecycle owner SHALL 校验每个 Path 和 Session 转换、更新状态并发出转换事件。协议处理器、调度器和控制适配器 SHALL 通过该 owner 请求转换，不得直接修改生命周期状态。

#### Scenario: A peer requests an invalid transition

- **WHEN** 对端消息试图将 draining Session 恢复为 active
- **THEN** owner 拒绝请求、保持当前状态，并发出类型化诊断

### Requirement: Service state and admission state are independent

Egress service state SHALL 表示生命周期和健康；独立的 admission state SHALL 表示是否接受新的目标连接。`degraded` 可以允许或拒绝新工作；`draining` 和 `down` 必须拒绝，`down` 还必须关闭相关资源。

#### Scenario: Capacity is exhausted while a Session remains healthy

- **WHEN** Egress 有 ready Path 但没有目标连接余量
- **THEN** 报告 `service_state=degraded`、`admission_allowed=false`，保留已有工作，并对新打开返回类型化资源限制结果

### Requirement: Reconnected Sessions start fresh

Session 因 Egress 故障、Path 丢失、授权失败或协议信任失败关闭时，替代 Session SHALL 使用新的 SessionID 并捕获配置的 Egress 策略。替代 Session SHALL 根据配置和当前上限重新计算请求基线及有效基线，同时重置 demand target、复制用量、重试/滞回状态（受信任失败守卫约束）和 Session 生命周期观测。

#### Scenario: Egress recovers after Session closure

- **WHEN** Ingress 重新连接同一配置 Egress
- **THEN** 新 Session 使用配置的最小值和请求基线以及新鲜 demand 观测，不继承旧的负载扩张 target，也不复用旧 Session 状态

#### Scenario: A busy Session reconnects while idle

- **WHEN** 一个曾因需求扩张到 6 条 Path、配置基线为 3 的 Session 关闭，替代 Session 启动时无业务需求
- **THEN** 替代 Session 尝试维持受限基线 3，不继承 6 条，也不退回到 1 条

### Requirement: Egress Session Path pool lifecycle

Ingress owner SHALL 为每个 Egress 关系维护一个认证 Path 池，不依赖路由命中或业务连接。计划维护 SHALL 保留 Path 资格和硬上限。低于请求基线本身不得在达到最小值时降级或拒绝准入。低于最小值时 SHALL 拒绝新业务，但不得仅因数量不足关闭已有工作。除非满足挂起条件，最后一条 ready Path 丢失时 SHALL 退役 Session。

#### Scenario: Ready Paths fall below the configured minimum

- **WHEN** Egress 要求两条可用 Path，但故障后只剩一条认证且非排空的 ready Path
- **THEN** Session 进入 degraded，拒绝新的 Stream 和 UDP Association，已有工作可继续使用剩余 Path，并进行有界恢复尝试

#### Scenario: Draining Paths do not count toward the pool minimum

- **WHEN** Session 只剩认证的 draining Path
- **THEN** 已有工作遵循排空截止时间，新业务被拒绝，排空 Path 不计入新准入最小值

#### Scenario: Last ready Path is lost

- **WHEN** 公共池最后一条 ready Path 失败且不具备挂起资格
- **THEN** 关闭所有相关业务资源，废弃的 SessionID 不得复用

#### Scenario: A baseline Path fails above the minimum

- **WHEN** 最小值为 1、请求基线为 3，故障后仍有 2 条健康可用 Path
- **THEN** 数量守卫允许已有和新业务继续，且维护会有界地补回第三条 Path

#### Scenario: No business resources are open

- **WHEN** 配置的 Egress 有合格候选且允许建立 Path，但没有 Stream 或 UDP Association
- **THEN** owner 无需等待业务打开或构造目标连接，即建立或补充有界基线

### Requirement: Endpoint failure preserves shared lifecycle ownership

endpoint 级 Path 故障 SHALL 由现有 Session/Path lifecycle owner 处理。endpoint 选择、listener accept loop 和 endpoint 健康观测 SHALL 通过 owner 请求转换，不得直接修改 Session 或 Path 状态。替代 Path SHALL 使用新的 PathID，整个 Egress runtime 重启仍属于 Session 重启。

#### Scenario: A failed endpoint is replaced

- **WHEN** 有界恢复通过另一个配置 endpoint 建立替代 Path
- **THEN** lifecycle owner 按当前 Session 状态记录新 Path，不复用已废弃的 PathID

#### Scenario: All endpoint-backed Paths are draining

- **WHEN** 每一条 ready Path 都关联到正在排空或已失败的 endpoint
- **THEN** Session 拒绝新业务准入并遵循正常排空或最后 ready Path 转换，不把仅配置存在的 endpoint 当作 ready

### Requirement: Directional Path capacity drives scaling

Ingress SHALL 分别维护上行和下行 Path 观测。Session 当前 target SHALL 覆盖有效基线和较大的方向 Path 需求，并受硬资源上限约束。每个方向保留自身调度输入，且需求变化 SHALL 重新计算 target，不得把过去扩张值当成新基线。

#### Scenario: Downstream is the bottleneck

- **WHEN** 上行需求适合一条 Path 而下行需求需要三条
- **THEN** 物理 Path target 在硬上限内至少为三，且上下行调度分别使用各自观测

#### Scenario: Capacity demand exceeds the baseline

- **WHEN** 有效基线为 3，新鲜下行容量观测要求 5 条 Path，且硬上限允许 5
- **THEN** 持续需求可使连接池扩张到 5，同时配置基线仍为 3

#### Scenario: Demand falls after expansion

- **WHEN** 基线为 3 的 5-Path 池获得新鲜方向性观测且容量持续富余
- **THEN** 计算出的需求 target 可降回 3，并在缩容守卫下逐步排空多余 Path

### Requirement: Autoscaling remains bounded and low-frequency

Path 采样、Session demand 聚合和基线维护 SHALL 使用有界 counter 与低频操作。容量扩张和缩容 SHALL 使用独立滞回，计划缩容 SHALL 保留有效基线和公共最小值。已知新增容量低于调度开销的候选 SHALL 继续排除；容量未知不得通过将其视作零来阻止有界基线维护。

#### Scenario: Unknown capacity at startup

- **WHEN** Session 尚未收集足够新鲜的有效容量测量
- **THEN** Ingress 使用配置 Egress 上限作为临时调度上限，标记 provisional，不创建无界额外 Path

#### Scenario: Idle startup has no measured Path capacity

- **WHEN** 启动时业务需求为零，Path 容量尚未知
- **THEN** Ingress 可以建立有界配置基线，不伪造零容量或实测容量，也不因未知容量反复扩张超过基线

#### Scenario: No candidate can satisfy the target

- **WHEN** 所有合格建连尝试均失败，导致请求基线无法达到
- **THEN** 维护保留现存 Path，暴露基线缺口，并使用有界退避重试，避免忙循环或反复打开目标连接

### Requirement: A single owner orders Path joins and terminal transitions

Session 所有者 SHALL 将 Path 准入提交、最后一条就绪 Path 丢失、关闭和撤销授权串行处理。替换期间，Ingress SHALL 在收到就绪确认后才能主动关闭最后一条旧的就绪 Path。终止清理 SHALL 立即退役 SessionID，使全部票据失效，取消待处理的加入请求并释放关联的业务资源。

#### Scenario: Last ready Path fails while a candidate is joining

- **WHEN** 最后一条就绪 Path 的丢失先于候选 Path 的准入提交，且无法挂起
- **THEN** Session 立即关闭，迟到的准入结果被拒绝；恢复时必须使用新的 SessionID 并重新进行完整的双向认证

#### Scenario: Replacement commits first

- **WHEN** 旧的就绪 Path 失效前，替换 Path 已在本地完成准入提交
- **THEN** 本地所有者在存活的就绪 Path 上保留 Session 及其业务资源

### Requirement: Ticket exhaustion delays only joins

两端 SHALL 按 Session 维护容量有界的票据库存，并支持通过就绪 Path 补充票据。仍有就绪 Path 存活时，票据耗尽 SHALL 保持 Session 存活、维持现有业务流量，并推迟后续 Path 的加入。

#### Scenario: Failed joins consume the remaining tickets

- **WHEN** 最后一张票据已消耗，且仍有就绪 Path 存活
- **THEN** Ingress 通过就绪 Path 请求补充票据，待新票据可用后使用新票据重试

#### Scenario: Last Path fails while awaiting refill

- **WHEN** 票据补充完成前丢失最后一条就绪 Path，且不再有有效票据或可行的加入尝试
- **THEN** 优先执行终止清理，迟到的票据补充无法恢复该 Session

### Requirement: Stream recovery follows contiguous acknowledgment progress

发送方 SHALL 对保留的 TCP 数据使用带抖动的有界指数退避。仅达到固定重试次数 SHALL NOT 重置 Stream。仍有未确认数据时，连续确认前缀持续 30 秒未推进，发送方 SHALL 仅重置该 Stream。完整覆盖数据范围的排队 ACK MAY 抑制定时重传，但 SHALL NOT 释放额度、延长时限或绕过有序控制处理。

#### Scenario: A delayed ACK arrives after several retries

- **WHEN** 同一范围重传三次后，Stream 的连续 ACK 前缀在时限前推进
- **THEN** Stream 保持打开，剩余数据的无进展时限重新计时

#### Scenario: A control gap delays a covering ACK

- **WHEN** 有效 ACK 因更早的控制消息未到而排队
- **THEN** 发送方保留数据和额度，直至按序应用该 ACK 或 Stream 终止

#### Scenario: A hole persists while later bytes are acknowledged

- **WHEN** 仍有保留数据且连续 ACK 前缀已 30 秒未推进
- **THEN** 发送方重置停滞的 Stream，保留其他 Stream 和 Path

### Requirement: Bounded suspension after involuntary final Path loss

Session 所有者 SHALL 仅在最后一条就绪 Path 因传输故障意外丢失时进入 `SUSPENDED`。该 Session 必须仍然存活、未排空、已协商挂起能力、保留业务、授权有效、资源充足，且有未过期的票据或有效的认证加入正在进行。所有者 SHALL 使用本地单调时钟，从观察到丢失时起设置 15 秒期限。已有的更短时限 SHALL 优先。

#### Scenario: A retry races expiry

- **WHEN** 到期时替换 Path 仍在握手，或在到期时或之后才提交
- **THEN** 到期优先。所有者释放全部保留资源并作废票据，迟到的回调不得恢复已退役的 SessionID。

#### Scenario: A replacement commits in time

- **WHEN** 所有者验证同一 Session，并在到期前提交一条新的就绪 Path
- **THEN** 所有者结束挂起，按正常准入守卫恢复已有业务，并忽略本次挂起的过期定时器。

#### Scenario: Authorization changes during suspension

- **WHEN** 撤销授权、信任失败、端点重启、收到经认证的硬故障或关闭通知，或者所有者停止服务
- **THEN** 即使恢复握手尚未完成，也立即优先执行终止清理。

### Requirement: Suspended resource accounting

挂起中的 Session SHALL 继续占用适用的 Session、套接字、缓冲区和对端配额。所有者 SHALL 维持流、进度、空闲和票据定时器运行，失败尝试不得延长挂起窗口。资源耗尽、失去全部恢复凭据或释放最后一项业务资源时 SHALL 退役 Session。所有者 SHALL 报告挂起、时长、恢复或终止原因，不得泄露秘密。

#### Scenario: Resource pressure while offline

- **WHEN** 挂起中的 Session 无法在限制内保留必要状态
- **THEN** 所有者关闭 Session，恰好释放一次所占配额，并且仅在策略允许时才可重新认证并引导新 Session。

### Requirement: Authenticated reserve lifecycle

协商的备用 Path SHALL 计入 Path 和资源硬上限，并为维持 Session 存活保持就绪。启用前其业务容量 SHALL 为零，且 SHALL NOT 计入可用 Path 最小值或目标值。在热备用模式下，Ingress 默认 SHALL 为每个 Session 至多维持一条蜂窝备用 Path。备用 Path SHALL NOT 造成最后一条业务 Path 因缩容被移除。

#### Scenario: Only the reserve remains

- **WHEN** 最后一条业务 Path 失败，备用 Path 仍通过认证
- **THEN** Session 保持存活，新建请求等待普通准入条件满足，仅显式获准的启用操作允许传输数据。若有界重试后仍未启用，则关闭备用 Path 并适用通常的最后一条 Path 丢失规则。

#### Scenario: Metered permission disappears during promotion

- **WHEN** 等待启用确认时用户撤回许可
- **THEN** Ingress 立即停用并退役受影响的套接字。迟到的确认不能使其重新获得资格。

#### Scenario: No spare capacity for a reserve

- **WHEN** 满足活跃容量要求后，Path 硬上限内没有空余槽位
- **THEN** Ingress 报告热备用不可用，不驱逐所需的活跃 Path，也不超出上限。

### Requirement: Withdraw a staged identity independently

每条 Egress 授权 SHALL 最多接受一个与主指纹不同的暂存指纹。提升 SHALL 停用原主指纹。取消 SHALL 仅停用暂存指纹。两种撤回操作都 SHALL 使匹配的票据失效、停止待处理的准入、关闭受影响的 Session 并报告清理结果，保留另一指纹和记录状态。撤销 SHALL 为终态。

#### Scenario: Cancellation with both identities active

- **WHEN** 两个指纹均有活动 Session 时取消暂存指纹
- **THEN** 仅清退暂存指纹的 Session 及其依赖资源，后续使用该指纹的认证失败

#### Scenario: Revoked during review

- **WHEN** 待处理密钥操作之前已提交撤销
- **THEN** 提升和取消均无法重新激活该记录

### Requirement: Single-use invitation lifecycle

邀请 SHALL 绑定一个 Egress 和过期时间。只有一次未过期的提交可原子地将已签发状态改为待审批。显式批准已核验的设备 SHALL 原子地提交登记并标记邀请已批准。已签发或待审批时的过期、取消以及待审批时的拒绝均 SHALL 为终态。重启 SHALL 保留消费状态与过期时间。幂等重放 SHALL NOT 产生额外授权。

#### Scenario: Concurrent submissions

- **WHEN** 两台设备同时提交同一邀请
- **THEN** 最多一个请求进入待审批状态，提交本身不会使任何设备获得访问权

#### Scenario: Expired pending review

- **WHEN** 批准事务提交前已到期
- **THEN** 批准失败且不创建授权

## Detailed contract

本文档定义可观察的生命周期状态，以及使状态转换有效的守卫和动作。管理器MAY 在内部
保留连接中或已关闭阶段的记录，但MUST NOT 将该记录暴露为可用的 Session、Path、Stream 或
Association。

本文档中的 **MUST**、**MUST NOT**、**SHOULD**、**SHOULD NOT** 和 **MAY** 按照
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) 与 [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
解释；只有英文大写形式具有规范性效力。

### 共享规则

`PATH_READY` 是协议准入点，Egress 通过 `PATH_READY_CAPABILITIES` 通知对端。
只有在 TLS 握手、身份与授权检查、能力协商和限制协商
全部成功后，Path 才是 **ready**。`ACTIVE` 和 `DEGRADED` Path 属于 ready 状态；
`DRAINING` 仍经过认证，MAY 完成已有工作，但不能准入新的业务工作。

除有界的 `SUSPENDED` 保留期外，协议层面的存活 Session MUST 至少包含一条 ready Path，包括 draining Path。只有包含至少一条
可用于业务的 `ACTIVE` 或 `DEGRADED` Path 的 Session 才能准入新的 Stream 或 UDP Association。仅有 draining
Path 的 Session 属于关闭中的 Session，MUST 拒绝新的业务操作。

每个转换只有一个拥有者：Ingress Session manager 拥有 Session 和 Path 的准入；Egress 拥有
目标连接和授权影响；Stream 或 Association 所有者拥有字节/数据报完成。对端消息MAY 请求
转换，但拥有者MUST 先验证守卫。

### Egress 关系和服务状态

关系状态图如下：

```text
CONFIGURED → CONNECTING → CONNECTED
CONNECTING → DOWN
CONNECTED → DEGRADED
DEGRADED → CONNECTED
CONNECTED/DEGRADED → DRAINING
CONNECTED/DEGRADED/DRAINING → DOWN
DOWN → CONNECTING
```

`CONNECTED` 表示 `connected=true`：至少存在一条经过身份认证、双向连通且 ready 的 Path。
对外报告的服务状态按下表推导：

| 服务状态 | 守卫 |
|---|---|
| `up` | `connected=true`、未排空且满足当前所有准入要求 |
| `degraded` | `connected=true`、未排空，但容量、Path 数量或能力要求未满足 |
| `draining` | 管理排空生效；拒绝新流并完成已有工作 |
| `down` | 没有 ready Path，或处于管理员关闭/授权失败状态 |

`CONNECTED` 和 `DEGRADED` 是关系管理器状态，`up` 和 `degraded` 是服务状态值。
挂起时本地连通性为假，不能准入新业务。仅凭该观测 MUST NOT 触发关系终止转换。
经认证的硬故障报告仍立即终止 Session。终止性的 `DOWN`
MUST 关闭相关 Session、Stream、UDP Association、本地连接和 Egress 目标连接。配置和授权允许
时，管理器MAY 使用有界指数退避重试 `DOWN → CONNECTING`。

Egress authored resource limit 只有全局 aggregate wire capacity 和全局入站目标连接容量。
pending target dial 在拨号前预留 slot，并在成功、失败、超时或 reset 时释放。资源耗尽报告
degraded、拒绝准入和稳定的 `RESOURCE_LIMIT`/connection-limit 原因，不关闭已有工作。

### Path

```text
DISCOVERED → PROBING → ACTIVE
PROBING → FAILED
ACTIVE ↔ DEGRADED
ACTIVE/DEGRADED → DRAINING → CLOSED
ACTIVE/DEGRADED → FAILED → CLOSED
PROBING/FAILED → CLOSED
```

`ACTIVE` 表示 Path 已达到 `PATH_READY` 并可承载新的业务流量。`DEGRADED` 仍是 ready，但因
质量或容量低于策略而减少分配。`DRAINING` 停止新的准入，在确认或排空截止时间前保留已有
工作，随后进入 `CLOSED`。TLS 握手失败、TLS 记录认证失败或授权 disable/revoke 都是
`FAILED` 转换，MUST NOT 单独改写为目标错误。

Path 所有者MUST 为每次状态转换发出变更事件。质量采样MAY 导致 `ACTIVE ↔ DEGRADED`；恢复
分配MUST 由调度器稳定化。达到排空截止时间或发生传输故障时，即使仍有未完成工作也MUST 关闭。

### Session

```text
CONFIGURED → CONNECTING → ACTIVE
ACTIVE ↔ DEGRADED
ACTIVE/DEGRADED → SUSPENDED → ACTIVE
SUSPENDED → CLOSED
ACTIVE/DEGRADED → DRAINING
CONNECTING → CLOSED
CONFIGURED → CLOSED
ACTIVE/DEGRADED/DRAINING → CLOSED
```

`ACTIVE` 要求至少一条可用于业务的 `ACTIVE` 或 `DEGRADED` Path，并允许新的业务操作。`DEGRADED` 至少有
一条 ready Path，但当前容量、Path 数量或能力要求未满足。`DRAINING` 拒绝新的 Stream 和
Association，并等待已有工作，MAY 包含 ready 的 draining Path。最后一条 ready Path 丢失时，
所有者 MUST 检查下列挂起守卫。任一条件不满足时，关闭所有业务资源并退役 SessionID。
管理器可以使用新的 SessionID 创建新的 `CONFIGURED` 记录。

#### 备用 Path 的启用

`path-usage/1` 的备用标志与 Path 健康状态独立。已认证的备用 Path 计入就绪总数及硬上限，
但不计入可用数量、基线、需求目标、Transit 权重分母、容量或缩容后余量。
只有备用 Path 时，Session 保持存活并拒绝新业务，不因可用数量为零而进入 `SUSPENDED`。
在普通截止时间和缓冲区上限内保留 TCP 工作，丢弃暂停期间的普通 UDP 数据报。
丢失最后一条就绪 Path 时，独立应用挂起守卫。

Ingress 只可请求启用已授权且非排空的备用 Path。每条 Path 同时只允许一次启用过程。
首次发送后按一秒间隔重试，最多发送三次，最后一次发送一秒后仍无确认则退役该 Path。
关闭、超时、权限撤回或取消后，迟到的确认不能重新启用它。Egress 对同一 Path
重复确认时不再更改状态。启用后双方重新计算可用容量，仍须检查准入最小值和健康状态。
返回备用必须通过独立的新受限加入。

#### 挂起守卫与恢复

仅已协商 `SESSION_SUSPEND`（位 2）的存活 `ACTIVE` 或 `DEGRADED` Session 可进入
`SUSPENDED`。最后一条未排空的就绪 Path 必须因传输故障或心跳超时而丢失。
计划排空或关闭、认证无效、协议错误、管理员关闭或单纯空闲维护 MUST NOT 触发挂起。
所有者必须保留业务工作、有效授权、足够配额，以及一张未过期且未使用的票据，
或一个持有未过期票据使用权且仍可完成的加入尝试。

挂起时，就绪和可用 Path 数均为零。继续保留 Session 槽位、SessionID、本地和目标套接字及可靠传输状态，
并计入正常配额。拒绝新建业务，对 TCP 施加背压，保留 ACK 进度、RequestID、偏移、额度、取消和半关闭状态。
丢弃排队和新到的普通 UDP 数据报，不重放。保留未过期的关联和原目标套接字身份。
流、进度、票据及空闲定时器继续运行。最后一项业务资源释放、恢复凭据耗尽或无法在限制内保留状态时立即结束挂起。

每一端以自身单调时钟观测到丢失的时刻加 15 秒为截止时间。重试和重复丢失通知均不改变期限。
提交时所有者 MUST 重新核验票据使用权、绑定、授权和到期时间。到期前使用新 PathID 和独立密钥成功认证并加入后，
恢复同一 Session。立即重新检查正常容量及准入守卫，仅恢复未完成的工作，并忽略过期定时器。
到期时及其后，即使握手仍在进行也优先清理。作废全部票据及待处理的票据使用权，恰好释放一次资源。
退役后任何替代 Session 都必须重新双向认证并使用新的 SessionID。

#### 终止事件

端点重启、Egress 硬故障或授权 disable/revoke 会关闭 Session 和所有相关目标资源。端点重启
和授权失败MUST NOT 自动恢复旧 SessionID。心跳及其确认属于 Path 本地消息。Session 控制重传
使用 ready 且符合策略的 Path，并由 Session 控制序列去重。

认证的 future Stream ACK 若覆盖本地已发送区间集合之外的字节，属于 Session 信任失败，而不是
单独的 Path 故障。owner 关闭全部 Path 和业务资源、废弃 SessionID，并允许使用新 SessionID
进行有界恢复；窗口内重复信任失败会打开断路器，但不会自动撤销授权。

### TCP Stream

```text
NEW → OPENING → OPEN
NEW/OPENING → CLOSED
NEW/OPENING → RESET
OPEN → HALF_CLOSED_LOCAL
OPEN → HALF_CLOSED_REMOTE
HALF_CLOSED_LOCAL/HALF_CLOSED_REMOTE → CLOSED
HALF_CLOSED_LOCAL/HALF_CLOSED_REMOTE → RESET
OPEN → RESET
```

`OPENING` 拥有一个幂等 RequestID，最多创建一条目标连接。目标拨号成功后进入 `OPEN`；策略、
Egress 或目标失败进入带规范化错误的 `RESET` 或 `CLOSED`。FIN 在方向上的前置字节之后有序
到达，只改变该方向；RST 丢弃待处理字节并关闭目标连接。Stream 在整个生命周期内绑定其
Egress 和 Session，但数据MAY 在符合要求的 Path 之间迁移。

Stream 每个方向从保留首个数据块起启动 30 秒 ACK 进度计时器，保留数据清空后停表。
只有按序应用且推进连续前缀的 ACK 才能续期。重复、稀疏和排队的 ACK 均不能续期。
定时重传以 Path 估算值为基础，以近期未重传数据的 ACK 延迟确定下限，采用带抖动的
有界指数退避，最长五秒。Path 失效可触发立即切换，本地队列拒绝不消耗重试次数。

Egress 在目标写入挂起时开始计时，每次成功写入部分数据都重新计时。等待关闭目标连接的写端也有时限。超时后，Egress 重置受影响的 Stream，释放目标连接配额，并归还丢弃字节占用的 Session 接收窗口额度。

### UDP Association

```text
NEW → OPENING → OPEN
NEW/OPENING → CLOSED
NEW/OPENING → RESET
OPEN → DRAINING → CLOSED
OPEN → RESET
```

`OPEN` Association 恰好拥有一个 Egress 端套接字上下文。数据报保留边界，聚合层不可靠重传。
`DRAINING` 拒绝新数据报，允许已接受的数据报过期或完成，并在截止时间关闭套接字。Session
关闭、目标故障、端点重启以及授权 disable/revoke 都会关闭 Association 并释放套接字上下文。

### 订阅刷新

```text
DISABLED → ENABLED
ENABLED → REFRESHING
REFRESHING → ENABLED
REFRESHING → FAILED
FAILED → REFRESHING
ENABLED → DISABLED
ENABLED/DISABLED/FAILED → DELETED
```

`REFRESHING` 针对当前订阅 revision 求值。成功时原子发布一个动态代次并回到 `ENABLED`；
失败时保留最近一次成功的节点快照，记录类型化失败，并在有界退避后重试。`DISABLED` 订阅
不刷新。删除会从后续刷新中移除来源，并排空仅由该来源导入的节点。

文档获取/解析失败必须与单节点失败区分。有效兄弟节点可以发布，无效或不支持节点则保留可见、
不可选状态和脱敏诊断。有界 provider 展开可以在其他 provider 成功时保留失败 provider 的
上一批节点。缓存重载必须保留这些失败状态；[Transit Proxy 契约](../transit-proxies/spec.zh-CN.md)
定义规范化、验证和元数据所有权。

### 授权记录

```text
PENDING → ENABLED
PENDING → DISABLED
PENDING → REVOKED
ENABLED → DISABLED
ENABLED → REVOKED
DISABLED → ENABLED
DISABLED → REVOKED
```

`PENDING` 仅用于验证后的代次提交期间。`ENABLED` 允许新 Path。`DISABLED` 和 `REVOKED` 都会
立即拒绝新的握手，并终止所有匹配的存活 Path、Session、Stream、UDP Association 和 Egress
目标连接。`REVOKED` 对该记录身份是终态，MUST 重新注册；`DISABLED` MAY 通过新代次恢复为
`ENABLED`，但不会复活旧 SessionID。

### Windows 系统代理开关

该开关由控制面拥有，独立于 Listener 生命周期：

```text
DISABLED → APPLYING
APPLYING → APPLIED
APPLYING → FAILED
APPLIED → RESTORING → DISABLED
APPLIED → FAILED
FAILED → APPLYING
```

`APPLYING` MUST 验证请求的 `listener_id` 在 Windows 上解析为 HTTP、SOCKS 或 Mixed Listener。对已选择的
同一 Listener 重复启用MUST 幂等，返回当前已应用状态，MUST NOT 重新覆盖已保存值。`APPLIED` MUST 记录
环境变量和操作系统代理的精确旧值。Disable MUST 恢复这些值；恢复失败进入 `FAILED`，保留已保存值，
且MUST NOT 报告为 `DISABLED`。Linux 和 FreeBSD 对 enable/disable MUST 返回 `UNSUPPORTED_OPERATION`，MUST NOT 进入此状态机。
其 `system_proxy.get` 响应 MUST 返回 `enabled: false` 和 `platform_effect: unsupported`。
每次转换都发出 `system_proxy.changed`，包含 Listener ID、平台效果以及错误/恢复状态。

### 调度和自动扩缩容守卫

每个准入的 Stream 和 UDP Association 使用其 Egress Session 捕获的不可变 TrafficPolicy 快照。
业务类别的 priority/share 不再是公开配置面；调度器提供有界公平服务，并在有待发送的 Stream 之间轮询。
Stream 只有在其排队 DATA 已发送并确认后才能发出 FIN；已关闭 Stream 的观测可以保留在有界的近期历史中。

对于每条符合条件的 Path，调度器计算：

```text
score(path) = relationship_weight
              × billing_multiplier
              × advertised_effective_capacity
              × quality_factor
```

`quality_factor` 是由拥塞窗口、RTT、抖动、丢包和乱序推导出的有界值。具体系数属于配置，但MUST
单调，即质量变差不能提高 Path 评分。同一关系的多条 Path 在分配关系权重后再按 Path 评分分配。
必要控制和普通重传优先于可选业务复制；每个发送方的可选副本 MUST NOT 超过其剩余 outbound Session allowance，
上下行分别受同一已接受的标量上限约束。

设 `R` 为配置请求的基线（显式指定的目标，省略时取公共最小值加一），`H` 为当前运行时或协商的
Path 硬上限，则有效基线为 `B = min(R, H)`。当前需求目标为
`min(H, max(B, directional capacity need))`，按当前观测重新计算。硬上限阻止达到 `R` 时，
该缺口必须可观测，配置和公共最小值保持原值。硬上限低于公共最小值时，沿用原有的准入不足处理规则。

自动扩缩容 MUST 使用滞回。聚合容量低于需求或当前目标大于可用 Path 数量，且持续达到配置的连续采样窗口时，
可以增加 Path。补充基线和恢复故障 Path 可以独立于业务连接、提前于容量不足窗口启动，但 MUST 遵守有界尝试与退避、
授权、准入、候选资格及排除规则、正在进行的 attach 和硬上限。仅凭空闲需求为零，不得排除符合条件的基线 Path 或生成容量测量值。

容量富余持续达到独立的非零低利用率窗口、恢复已稳定且冷却结束后，才可以缩容。
每次决策最多移除一条 Path，且 MUST 先进入 `DRAINING`。排除未启用的备用 Path 和所有选定排空的 Path 后，
剩余可用 Path 必须满足有效基线和公共准入最小值，并有足够容量承载当前各方向的需求。
硬故障、授权、信任、管理或资源限制要求的状态转换保留原有优先级，可使 Path 池低于请求的基线。

已知新增容量低于调度开销时 MUST 排除该 Path，并在观测中暴露有界原因。
未知容量不得记录为测得的零值，也不得阻止有界的基线维护。扩缩容状态转换或探测失败后 MUST 重置反向计数器。
阈值和窗口可以配置。这些守卫、滞回、排空动作和预算记账规则均具有规范性。

### 转换影响和失败原因

| 触发条件 | REQUIRED 守卫和动作 |
|---|---|
| Path 认证及 attach 成功 | 身份、EgressID、能力和限制匹配。创建或加入一个 Session 并依次发出 `SESSION_ATTACH_OK` 和 `PATH_READY_CAPABILITIES` |
| 最后一条 ready Path 丢失 | 发出 `session.changed`，满足所有守卫时挂起，否则立即退役 |
| 到期前提交恢复加入 | 保留 SessionID，恢复已有业务，单独检查新业务的准入条件 |
| 挂起到期或无法继续保留 | 释放业务资源、作废票据、退役 SessionID，仅按策略允许重新引导 |
| Path 排空 | 不接受新工作；在截止时间前完成已确认工作，然后关闭 |
| 经认证的 Egress 硬故障或端点运行时重启 | 关闭所有相关资源并退役 SessionID |
| 授权 disable/revoke | 原子发布授权代次，拒绝新握手，关闭所有匹配的存量资源 |
| 订阅刷新失败 | 保留最近成功快照，带失败发出 `subscription.changed`，用有界退避重试 |
| 资源达到上限 | 按资源类别拒绝新操作或施加背压；绝不静默丢弃已接受的 TCP 字节 |

关闭原因使用稳定标识符：`last_path_lost`、`egress_unavailable`、`endpoint_restart`、
`authorization_disabled`、`authorization_revoked`、`drain_deadline`、`target_failure`、
`local_policy`、`path_failure` 和 `resource_limit`。每个关闭事件包含原因及触发它的代次。

Session 观测提供 `suspension_count`、`suspension_recoveries`、`suspension_expired`、
`suspension_rejected` 和 `suspension_udp_drops`。每次进入挂起计一次，结果只计入恢复、到期或其他终止中的一类，
单独统计丢弃的数据报。使用 `suspension_duration_ms` 报告当前已用时间或最近一次时长，
使用 `suspension_last_reason` 报告有界结果。退役后保留角色累计计数且不得重复计入。
挂起的 Session 数是存活 Session 数的子集。观测不得包含票据、密钥材料或载荷。

### 定时器和重试

握手、attach、目标打开、心跳、排空、订阅刷新和控制重传定时器都是有界配置值。超时MUST
产生类型化失败并执行状态转换，MUST NOT 留下半开资源。重试使用带抖动的有界指数退避，成功
转换后重置；端点重启或授权撤销终态后禁止继续重试。

### TLS v2 加入和终止顺序

Session 所有者决定 Path 提交与最后一条就绪 Path 丢失的顺序。替换 Path 先提交时即计为就绪。
最后一条就绪 Path 先丢失时，所有者先检查挂起守卫再决定是否退役。迟到的完成结果
不能恢复已退役的 Session。没有就绪 Path 时无法补票，失败的加入也会消耗其票据。
计划轮替时，Ingress 等待新 Path 的就绪确认再关闭最后一条旧就绪 Path。
票据耗尽时推迟加入，幸存的就绪 Path 继续承载业务并可发送补票请求。

### 邀请与密钥状态转换

每个 Egress 最多允许 128 个未结束的邀请。每个邀请签发后 600 秒到期。
提交消费令牌，将 `issued` 转为 `pending`，绑定一个设备 ID、指纹及独立回执摘要。
批准时匹配两个设备字段，在同一事务内提交授权并转为 `approved`。
拒绝只能从 `pending` 转为 `rejected`。取消或过期会将 `issued` 或 `pending`
转为 `cancelled` 或 `expired`。终态不能重新打开。重启、重放和批准失败均不能延长
期限或恢复已消费的令牌。

暂存、提升和取消均保留授权状态。代次过期或暂存指纹不同会中止变更。
停用指纹时清除其待准入项和票据，仅关闭其 Session 及依赖的 Path、Stream、
UDP Association 和目标连接。整条记录的禁用或撤销作用于两个身份。
