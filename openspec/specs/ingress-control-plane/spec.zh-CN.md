# Ingress 控制平面规范

[English](spec.md) | **简体中文**

## Purpose

定义用于操作 PathChord 的权威类型化管理服务、本地和可选 Web 适配器、资源操作、授权边界及事务式变更语义。

## Requirements

### Requirement: Detailed control-plane contract

控制平面 SHALL 遵循下文完整详细契约，包括封装格式、资源和操作注册表、限制、错误码以及 REST/SSE 映射。这些要求和场景补充该契约，不替代其字段定义或失败语义。

#### Scenario: Oversized local envelope

- **WHEN** 本地请求声明的封装长度超过 1 MiB
- **THEN** 服务在分配 JSON 对象前拒绝该请求。

### Requirement: Shared service and authenticated adapters

每个管理适配器 SHALL 调用同一个类型化 command/query service，并 SHALL 执行其 actor、capability 和脱敏规则。本地管理 SHALL 在 Linux 和 FreeBSD 上使用操作系统保护的 Unix socket，在 Windows 上使用 Named Pipe。可选 Web Gateway SHALL 默认关闭并与 Transit 和 Egress 数据 Path 隔离；非 loopback 绑定 SHALL 满足详细契约中的受保护传输、token、origin、限流和审计要求。

#### Scenario: Console assets do not authorize API access

- **WHEN** 客户端加载控制台后发起 REST 或 SSE 请求
- **THEN** 该请求仍需经过 actor 和 capability 检查；提供静态资源不会授予 API 访问权限。

### Requirement: Scoped atomic and idempotent mutations

变更 SHALL 携带所属作用域的期望代次或显式授权的 force capability，SHALL 在冲突时不发布部分变更，并 SHALL 按 `(actor.id, request_id)` 及详细保留契约实现幂等性。

#### Scenario: Stale mutation generation

- **WHEN** 变更提供过期的期望代次，且没有已授权的 force capability
- **THEN** 服务返回 `GENERATION_CONFLICT`，且不发布部分变更。

#### Scenario: Request identifier replay

- **WHEN** 原幂等记录仍在保留期内，actor 使用相同请求标识重复请求
- **THEN** 相同规范正文获得原响应，变化的规范正文返回 `IDEMPOTENCY_CONFLICT`。

### Requirement: Bounded typed resource queries

查询 SHALL 暴露稳定资源标识、类型化字段、所属代次或 revision，以及有界分页、过滤和确定性排序。未知查询或过滤键、不支持的排序字段、无效分页 token 及越界分页大小 SHALL 返回 `VALIDATION_FAILED`。Label/tag 变更 SHALL 保留 source、observed、quota 和硬状态字段的所有权。Session 查询和事件 SHALL 暴露同一类型化 Path 池规划状态。

#### Scenario: Unknown list query field

- **WHEN** 列表请求包含未注册的查询字段
- **THEN** 服务以 `VALIDATION_FAILED` 拒绝请求，不忽略该字段。

#### Scenario: Inspect an idle Session Path pool

- **WHEN** 已授权客户端读取一个没有活动业务连接的 Session
- **THEN** 列表和详情暴露公共最小值、请求基线、有效基线、当前 demand target、ready/usable 数量及类型化基线 shortfall，并遵循可观测性规范

#### Scenario: A Path baseline changes without a health transition

- **WHEN** Session 保持 active，而当前有界 target、usable 数量、运行时截断值或基线 shortfall 主导原因发生变化
- **THEN** 共享观测服务可查询新值，并发出语义一致的 `session.changed`，不因健康状态未变而抑制该变化

#### Scenario: An event client recovers outside the replay window

- **WHEN** 已授权 SSE 客户端携带不可重放的 `Last-Event-ID` 重新连接
- **THEN** 完整恢复快照会在后续增量前包含当前 Session Path 池规划字段，并遵循现有有界重放和代次契约

### Requirement: Durable subscription control decisions

订阅变更 SHALL 在释放或排空来源可见性前，原子提交决定及其配置代次。对于声明式 Subscription，API 的启用、禁用、删除和显式重新创建决定 SHALL 在声明不变时跨重载和重启保持权威。刷新失败 SHALL 保留上一成功快照；删除 SHALL 排空仅由该来源导入的节点。

#### Scenario: Reload preserves an administrative disable

- **WHEN** 声明式 Subscription 通过 API 禁用，随后重载其未变化的声明
- **THEN** Subscription 保持禁用，不被该声明重新启用。

### Requirement: Egress-owned authorization and cleanup

授权管理 SHALL 保持为 Egress 本地操作，使用所属持久化存储，并在持久化审计写入无法完成时失败关闭。Disable 和 revoke SHALL 拒绝新握手并终止匹配存活资源；revoke SHALL 对该记录身份为终态，删除 SHALL 等待清理。授权和 system-proxy 变更 SHALL 返回详细契约规定的非负清理计数摘要。

#### Scenario: Ingress gateway cannot administer Egress authorization

- **WHEN** Web Gateway 连接到 Ingress dispatcher
- **THEN** 它省略 `/api/v1/authorizations*`，不把 Egress 授权操作作为 Ingress 能力暴露。

#### Scenario: Revocation terminates live resources

- **WHEN** 授权成功撤销
- **THEN** 新的匹配握手被拒绝，匹配的 Path、Session、Stream、UDP Association 和目标连接被终止，并报告清理结果。

### Requirement: Local request stages are time-bounded

Unix socket 和 Named Pipe 适配器 SHALL 分别限制前缀读取、envelope/payload 读取、dispatcher 执行和响应写入。超时 SHALL 关闭连接、释放 request permit 并发布脱敏诊断。持久提交前到期 SHALL 不产生变更。提交后响应丢失时，客户端看到的结果 SHALL 为未知。同一 actor 向原端点以相同请求 ID 重试相同变更，SHALL 得到已提交的结果且不得重复执行。

#### Scenario: A client sends a partial length prefix

- **WHEN** 本地客户端在完整规范长度前缀到达前停止发送
- **THEN** 适配器超时并释放并发槽位，不阻塞后续管理请求

#### Scenario: Mutation response is lost after commit

- **WHEN** 服务已持久提交变更但响应交付失败
- **THEN** 客户端可以查询资源，或向原端点重放带原代次前置条件的同一请求，取回结果且不重复变更

### Requirement: Local resource exhaustion is typed

本地控制服务 SHALL 对有界 request、pending-work 或并发资源耗尽返回 `RESOURCE_LIMIT`，可重试操作包含 retry hint，不得无界排队。

#### Scenario: All control request permits are occupied

- **WHEN** 新客户端超过全局控制 request 限制
- **THEN** 服务以类型化资源限制响应拒绝请求，并保留已有请求

### Requirement: Runtime resource limits do not create hidden fallback

Ingress SHALL 区分资源限制、目标失败和策略失败。资源限制结果不得静默切换到 direct 或无关 Proxy 规则。

#### Scenario: Egress target connection capacity is exhausted

- **WHEN** 准入前 Egress open 返回 `RESOURCE_LIMIT`
- **THEN** 有可用候选时尝试同一捕获代次中的其他合规 Egress，否则返回类型化可重试错误

### Requirement: Subscription User-Agent persists through control operations

订阅控制 API SHALL 接受并返回配置的 User-Agent，且在重启后保留该值。没有此字段的旧订阅 SHALL 保留管理决定并使用默认 User-Agent。

#### Scenario: A managed subscription is restarted

- **WHEN** 客户端创建带有效 User-Agent 的订阅，随后 Ingress 重启
- **THEN** 后续控制读取和刷新保留该值

### Requirement: Unix control socket group access

Unix 控制服务 SHALL 将控制 socket 权限设为 `0660`，其生命周期锁仅所有者可访问。Unix 软件包服务 SHALL 使用 `pathchord:pathchord` 作为控制 socket 和运行目录的所有者及属组，并将运行目录权限设为 `0750`。获得 socket 访问权的调用者 SHALL 通过现有本地适配器获得本地管理权限。私有状态目录 SHALL 仅所有者可访问。

#### Scenario: A local operator is a service group member

- **WHEN** `pathchord` 组内操作者在新的登录会话中对 Unix 软件包服务运行 `pathchordctl`
- **THEN** 操作者可以连接控制 socket 并执行本地管理操作，无需提升权限。

#### Scenario: A local operator is outside the service group

- **WHEN** `pathchord` 组外的非特权操作者尝试连接 Unix 软件包的控制 socket
- **THEN** 操作系统拒绝访问。

### Requirement: Independent subscription publication

Ingress SHALL 立即阻止选择已删除或禁用的来源，重新验证再次启用的来源，并在无关编辑发生时保留待发布工作。每个准备就绪的来源 SHALL 独立于其他抓取操作发布。已移除的静态节点 SHALL 退出活动名录并释放容量。

#### Scenario: A subscription changes during asynchronous work

- **WHEN** 加载缓存时来源被删除
- **THEN** 丢弃过期结果，守护进程继续处理其他流量

#### Scenario: An edit overlaps publication

- **WHEN** 准备已启用的订阅时节点编辑改变了控制代次
- **THEN** worker 重新校验并发布当前来源，无需手动刷新

### Requirement: Subscription static node conflicts

因声明节点占用相同 ID 而被拒绝且未处于排空状态的导入节点必须（SHALL）计入对应订阅的 `static_node_conflict_count`。Ingress 必须（SHALL）在 `imported_node_count` 中排除这些节点，保留声明节点的元数据和健康状态。

#### Scenario: A subscription contains a single colliding node

- **WHEN** 订阅仅发布一个与声明节点 ID 相同的节点
- **THEN** 订阅列表报告一个静态节点冲突和零个导入节点，声明节点保留自己的观测数据

### Requirement: Durable subscription cache ownership

Ingress SHALL 仅在有证据证明当前订阅实例拥有该次发布时才恢复缓存节点。删除订阅 SHALL 使旧实例的回执失效。

#### Scenario: Recreation while the provider is offline

- **WHEN** 管理员删除并以相同配置重建订阅，且提供方无法刷新
- **THEN** 旧缓存节点不能接纳新流量

### Requirement: Legacy cache conflict reporting

Ingress SHALL 保留订阅原始配置，并在 `subscriptions.list` 中为每个持久化配置冲突的订阅返回值为 `cache_path_conflict` 的 `cache_metadata.cache_diagnostic`。

#### Scenario: The operator resolves a legacy collision

- **WHEN** 删除或修改配置使先前共享的缓存只剩下一个所有者
- **THEN** 剩余所有者在遵守回执校验要求的前提下恢复正常的缓存处理，不再报告该冲突

### Requirement: Authorized local runtime queries

本地 Ingress 服务 SHALL 通过版本化管理信封提供下列列表和详情操作。两类操作都必须在查询前检查服务分配的相应能力。详情请求只能携带表中列出的标识字段，值必须是非空字符串，拼写与对应列表行完全一致。

#### Scenario: Operation and capability registry

- **WHEN** 本地客户端选择表中的资源类型
- **THEN** 服务执行对应的操作、标识字段与能力映射。

| List operation | Detail operation | Detail body fields | Capability |
| --- | --- | --- | --- |
| `sessions.list` | `sessions.get` | `session_id` | `status:read` |
| `metrics.paths` | `paths.get` | `session_id`, `path_id` | `metrics:read` |
| `metrics.streams` | `streams.get` | `session_id`, `stream_id` | `metrics:read` |
| `listeners.list` | `listeners.get` | `id` | `listeners:read` |
| `subscriptions.list` | `subscriptions.get` | `id` | `status:read` |

#### Scenario: Capability check precedes disclosure

- **WHEN** 已认证主体缺少列表或详情所需能力，即使客户端请求了该能力
- **THEN** 服务也返回 `CAPABILITY_DENIED`，不泄露资源是否存在、数量、字段或续页令牌。

#### Scenario: Session scopes a child identity

- **WHEN** 两个 Session 包含相同 Stream ID，已获授权的调用者指定其中一个 Session ID 和该 Stream ID
- **THEN** 服务仅返回该 Session 中唯一匹配的 Stream。
- **AND** 查询 Path 同样需要同时匹配 Session ID 和 Path ID。

#### Scenario: Invalid and missing identities

- **WHEN** 已获授权的详情请求缺少必填字段，或包含额外、空值或类型错误的字段
- **THEN** 服务返回 `VALIDATION_FAILED`。
- **AND** 合法标识在所选快照中不存在时返回 `NOT_FOUND`，不得查找其他 Session 或用配置资源代替。

### Requirement: Bounded runtime resource views

五种本地运行时列表 SHALL 遵守统一的类型化过滤、排序、分页和校验规则。每次详情查询成功时，`result` 必须包含一个资源，提供其列表字段、所属代次或修订号，并沿用相同的授权与脱敏规则。Path 和 Stream 行必须采用各自的可观测性视图，保留快照新鲜度与作用域。

#### Scenario: Equal sort keys span pages

- **WHEN** 已获授权的调用者对包含相同排序键的未变化快照翻页
- **THEN** 服务按完整标识确定稳定顺序，Path 和 Stream 的标识包含所属 Session，每条匹配记录只出现一次。
- **AND** 默认每页最多 100 条，末页令牌为 null，页大小超过 1000 时返回 `VALIDATION_FAILED`。

#### Scenario: Detail beyond the first page

- **WHEN** 资源位于第一页之外且客户端请求精确标识
- **THEN** 服务独立于分页位置解析该资源，从同一快照返回观测值，保留未知和已过期的测量状态。
- **AND** 监听器认证与订阅详情不得暴露凭据、原始提供方 URL 或私有引擎文档。

### Requirement: Private Android management

Android 管理 SHALL 通过共享类型化服务执行 actor、能力、代次、幂等和脱敏检查。它 SHALL 向宿主应用提供配置激活、身份公钥指纹、订阅刷新、合规节点选择、延迟检查、连接摘要与流量计数，不开放管理端口。观测队列 SHALL 有界。使用 Egress 仍 SHALL 显式核验并登记对端。

#### Scenario: Stale selection after subscription refresh

- **WHEN** 刷新删除了节点，待执行选择仍使用先前代次
- **THEN** 选择失败且路由不变，界面可以获取新的合规节点集合。

#### Scenario: Observe an active connection

- **WHEN** 用户查看连接、流量和探测结果
- **THEN** 可获取当前摘要，其中不含私钥、提供方凭据或完整引擎文档。

#### Scenario: Operate without Egress

- **WHEN** 有效配置只使用直连和普通 Transit Proxy 路由
- **THEN** 用户无需登记 Egress 即可开始接管流量和管理订阅。

### Requirement: Android physical network usage and policy feedback

应用 SHALL 展示请求模式和实际模式、各网络传输层收发字节、计费与漫游状态、剩余额度、备用和提升状态以及受限原因。应用 SHALL 区分这些计数、TUN 载荷和运营商计费。用户同意前，控件 SHALL 提醒蜂窝费用，并允许切回系统默认。

#### Scenario: An idle reserve uses maintenance traffic

- **WHEN** 蜂窝备用 Path 上只有心跳和必要的控制字节
- **THEN** 蜂窝用量增加，应用载荷保持不变，界面将该 Path 标为备用。

#### Scenario: A peer or device lacks required support

- **WHEN** 无法同时使用多个网络或不能落实双向限制
- **THEN** 客户端报告哪些保护不可用并展示实际模式，不静默开启聚合或打开被禁止的路由。

### Requirement: Private Android routing editor

Android 客户端 SHALL 支持添加、编辑、启用、排序和删除规则，并区分已保存的规则与当前 VPN 规则。诊断 SHALL 提供有界的逐规则命中次数和归属无法解析的次数，不记录包名或目的地。

#### Scenario: Editing a running profile

- **WHEN** 操作员在接管流量期间保存有效规则集
- **THEN** 变更在下次激活时生效，运行中的策略保持不变

#### Scenario: Invalid rules

- **WHEN** 新规则集未通过校验
- **THEN** 原有已保存策略仍可用

### Requirement: Authenticated web routing editor

独立 Ingress Console SHALL 提供已持久化 EgressRule、ProxyRule 和 FallbackPolicy 资源的可视化和多文档 YAML 视图。编辑器 SHALL 只公开规则标识和 spec、目标名称及编辑器状态。预览和保存 SHALL 校验完整资源图。保存 SHALL 保留其他资源并使用现有配置事务和重载机制。

#### Scenario: Concurrent edit

- **WHEN** 加载草稿后其他操作者更改任意源文件
- **THEN** 旧版本保存失败，Console 保留草稿

#### Scenario: Invalid YAML

- **WHEN** 转换为可视化模式时草稿校验失败
- **THEN** 保留 YAML 供修正，存储内容不变

### Requirement: Rule endpoint permissions

GET /api/v1/rules 和 POST /api/v1/rules/preview SHALL 要求 bearer 认证和 rules:read。PUT /api/v1/rules SHALL 额外要求 rules:write、已启用的 editRules 和当前配置来源版本。

#### Scenario: Viewing without write permission

- **WHEN** 通过 bearer 认证的读者打开未启用编辑的 Console
- **THEN** 可查看两种形式，替换请求被拒绝

### Requirement: Device evidence and actionable enrollment results

经授权的 Egress 读取 SHALL 区分登记状态、当前活动与轮换。详情 SHALL 分别展示主指纹和可选的暂存公开指纹，以及各自经认证的 Session 和 Path 数量与新鲜度。CLI 和 Console SHALL 使用脱敏原因区分重复登记、身份冲突、已撤销记录和过期代次。原有手动命令与代次检查 SHALL 保留。

#### Scenario: Staged identity not observed

- **WHEN** 只有原密钥的活动得到确认
- **THEN** 即使汇总数量为正，替换密钥仍显示为未确认活动

#### Scenario: Missing activity source

- **WHEN** 运行时无法提供当前活动
- **THEN** 获准的读取者仍能查看授权，活动显示为未知

#### Scenario: Already assigned ID

- **WHEN** 为已登记 ID 提交不同的指纹
- **THEN** 操作报告身份冲突，不改变记录，不暴露受保护的请求字段

### Requirement: Egress device administration and key review

Egress Console SHALL 支持设备搜索、登记、连接卡导出、启用、禁用、撤销、检查清理状态后的删除和密钥轮换。

#### Scenario: Review a device

- **WHEN** 授权管理员选择一台设备
- **THEN** Console 分开展示授权、连接证据与轮换控制，并在撤回前显示清理影响

### Requirement: Egress key actions

Egress SHALL 支持本地暂存、提升和取消操作，以及同一记录路径下经认证的 POST 操作 `/api/v1/authorizations/{ingress_id}/stage-key`、`promote-key` 和 `cancel-key`。写入 SHALL 强制检查授权能力和代次，保证幂等性并持久审计。Ingress SHALL NOT 提供这些管理操作。

#### Scenario: Promotion without fresh proof

- **WHEN** 暂存密钥没有已确认的当前 Session
- **THEN** 交互式提升要求显式确认离线影响，确认绑定已核对的密钥和代次，本地无人值守提升仍保留显式确认标志

#### Scenario: Review superseded

- **WHEN** 审核后替换密钥发生变化
- **THEN** 旧确认无法提升或取消更新的密钥

### Requirement: Isolated optional invitation exchange

Egress SHALL 默认禁用远程配对，并将有界的 HTTPS 提交和回执操作与管理操作隔离。创建、取消和批准 SHALL 要求有权限的管理员。邀请 SHALL 包含经验证的目标连接卡、HTTPS 交换地址和一次性秘密。秘密不得出现在日志、URL、普通导出和进程参数中。

#### Scenario: Remote request

- **WHEN** 受邀设备提交公开请求
- **THEN** 设备收到仅供查询状态的回执，不获得管理权限或自动批准

### Requirement: Private terminal invitation display

`pathchordctl enroll invite --qr` SHALL 仅在显式交互终端上支持相同的紧凑、ASCII 和反色打印模式。

#### Scenario: Redirected invitation

- **WHEN** 邀请显示被重定向
- **THEN** CLI 在创建邀请或打印秘密之前拒绝操作

### Requirement: Independent connection evidence

客户端 SHALL 区分本地服务或 VPN 活动、接管范围、目标可用性与观测到的流路由决策。详情 SHALL 仅限获准的观测，且 SHALL NOT 由运行中的服务或就绪的 Path 推断实际路由。

#### Scenario: Direct VPN with no Session

- **WHEN** 仅直连的配置在没有 Egress 时启动 VPN 接管
- **THEN** 概览显示正在接管和直连路由，不声称已远程连接，也不提示登记

#### Scenario: Partially available target

- **WHEN** 某目标的三条 Path 中两条就绪，且没有流观测
- **THEN** 客户端展示该目标的两条就绪 Path，实际流路由保持未知

### Requirement: Console capability discovery

GET `/api/v1/capabilities` SHALL 使用与其他管理读取相同的认证、来源和限流约束。结果 SHALL 包含服务 `role`、不透明的网关实例 `context` 及获准的 `reads` 和 `writes`。服务器 SHALL 对每次操作独立重新授权。写权限本身不能证明平台支持或交互用户归属。

#### Scenario: Service or identity changes

- **WHEN** 客户端切换凭据或收到不同的上下文标识
- **THEN** 旧资源值和迟到的响应均不能填入新视图

#### Scenario: Legacy service

- **WHEN** 服务不支持能力发现
- **THEN** 客户端仅尝试读取状态，不提供变更控件

### Requirement: Scoped Console observations

经认证的 Console SHALL 根据角色和权限请求资源，独立更新每个面板，显示上次成功时间及新鲜度。访问权丢失时 SHALL 清除无权访问的数据，拒绝旧上下文的响应，并在观测刷新时保留同一上下文中的编辑草稿。

#### Scenario: Egress administration

- **WHEN** 获准的 Egress 操作员打开概览
- **THEN** 可访问 Session、Path、容量和授权管理，无需请求 Ingress 资源

#### Scenario: Resource timeout

- **WHEN** 容量读取超时且 Session 刷新成功
- **THEN** Session 正常更新，容量标记过期并显示上次成功时间，无历史时显示未知，并可重试

#### Scenario: Principal changes

- **WHEN** 更换令牌后收到旧请求的响应
- **THEN** 新视图不显示上一主体的任何受保护值

#### Scenario: Realtime channel ends

- **WHEN** 事件流正常结束或发生错误
- **THEN** Console 标记实时更新中断，按有界退避重试，在获得新读取前保留相关过期标记

### Requirement: Deliberate administrative changes

删除订阅或禁用、撤销、删除授权前，Console SHALL 显示目标与后果。它 SHALL 区分终态撤销，展示返回的清理结果，并遵守服务器端权限和操作资格检查。

#### Scenario: Incomplete cleanup

- **WHEN** 撤销成功但清理未完成
- **THEN** 记录显示已撤销和待清理，满足资格前仍不可删除

### Requirement: Android activation review and draft recovery

Android SHALL 在所有激活入口集中审核运行中 VPN 的全部待应用变更。确认 SHALL 绑定已审核的选择，旋转时保留编辑，并为失败的操作提供相应的恢复方式。

#### Scenario: Pending profile and application selection

- **WHEN** 配置 A 运行中，用户导入 B 后确认新的应用范围
- **THEN** 审核在重启前列出 A、B、范围、规则变更和中断影响，取消后 A 继续运行

#### Scenario: Consent outlives review

- **WHEN** 系统授权返回前已审核的修订发生改变
- **THEN** 应用要求再次审核后才能使用新选择

#### Scenario: Rotation and discarded edits

- **WHEN** 用户编辑规则时旋转设备，随后返回
- **THEN** 草稿在旋转后保留，用户可以取消丢弃

#### Scenario: Selected application disappears

- **WHEN** 因所选软件包被移除而激活失败
- **THEN** 应用报告实际 VPN 状态并提供直接修复应用范围的操作

### Requirement: Local node actions

本地节点偏好和探测操作必须要求 nodes:write 权限和观测到的配置版本。偏好只能调整普通代理策略已允许的候选顺序。

#### Scenario: Probe policy absent

- **WHEN** 尚未配置探测目标
- **THEN** 探测请求失败且不会建立连接

### Requirement: Authenticated MCP transports

MCP 必须支持由操作系统验证用户并经本地显式授权的 stdio，以及仅通过 HTTPS 传输的 Streamable HTTP。
只有桌面端的监听地址和套接字对端地址均为回环地址时，才允许请求省略 `Authorization` 头。
此类请求仅具备 `status:read` 权限。其他所有 HTTPS 请求（包括访问独立操作系统服务的回环请求）
均须提供单独为该客户端签发的预共享密钥。代理头和会话标识不得赋予访问权限。

#### Scenario: Desktop loopback without credentials

- **WHEN** 回环对端访问桌面端回环监听器时省略 `Authorization`
- **THEN** 客户端可以查询状态，并且只能发现 `status:read` 允许使用的工具
- **AND** 尝试写入时返回 HTTP 403

#### Scenario: Session ID alone

- **WHEN** 调用者仅提供会话标识
- **THEN** 端点拒绝请求

### Requirement: MCP credential validation

提供凭据时必须使用唯一的 `Authorization: Bearer <key>` 头。服务端分派前必须按当前授权校验密钥。
即使在桌面回环监听器上，也必须拒绝格式错误、重复、已撤销或未知的凭据。
桌面密钥在轮换、撤销、停止监听或退出桌面端时失效。独立服务的授权一小时后失效。
端点不得接受外部签发方的凭据或发布授权服务器元数据。

#### Scenario: Invalid key on desktop loopback

- **WHEN** 调用者向桌面回环监听器发送无效密钥
- **THEN** 请求返回 HTTP 401，不得回退到只读访问

#### Scenario: Desktop listener restarts

- **WHEN** 客户端在监听器重启后出示之前的桌面密钥
- **THEN** 服务端拒绝该密钥

#### Scenario: Expired automation token

- **WHEN** 独立服务的授权过期
- **THEN** 该密钥失去访问权限

### Requirement: MCP request limits

服务必须拒绝携带 Origin 或会话标识头的请求，并在高成本处理之前限制连接数、并发数、请求大小、请求频率和鉴权失败次数。

#### Scenario: Anonymous initialization on a trusted network

- **WHEN** 客户端在桌面端非回环监听器或独立服务任一监听器上无密钥初始化或列出工具
- **THEN** HTTP 返回 401 和 Bearer 质询
- **AND** 不签发 MCP 会话或返回工具结果

#### Scenario: Wrong resource or revoked access

- **WHEN** 客户端出示其他主机的密钥，或已撤销、已过期的密钥
- **THEN** 后续使用该密钥的请求收到 401
- **AND** 出示旧会话标识不能恢复访问

#### Scenario: Cross-client reuse

- **WHEN** 另一已认证客户端出示会话标识
- **THEN** 服务拒绝访问且不泄露会话内容

### Requirement: Scoped agent operations

两种传输必须共用类型化管理处理逻辑。有效权限取客户端范围、当前主体权限、目标所有权与可用能力的交集。发现只公开获准的工具和类型化输入输出模式。执行时必须再次检查权限，包括审批后。缺少远程权限时必须在执行前返回 HTTP 403。

#### Scenario: Permission lost after discovery

- **WHEN** 发现工具后主体失去权限
- **THEN** 即使缓存了工具元数据，调用仍然失败

### Requirement: MCP scope mapping

MCP 必须执行下表的权限矩阵。每个后缀分别与权限族名称通过冒号组合为一项权限。写操作还必须通过底层命令权限和配置代数检查。

#### Scenario: Required scope matrix

- **WHEN** 客户端请求表中的操作
- **THEN** 服务要求列出的权限和所有底层权限

| 权限族 | 后缀 | 操作 |
| --- | --- | --- |
| status, metrics, logs | read  | 健康状态、能力、Session、Path、连接、流量和有界事件 |
| diagnostics | run  | 健康检查和修复建议 |
| listeners | write | 编辑当前桌面目录中的监听器 |
| nodes | read, write  | 查询、导入、编辑、删除节点，探测已配置目标和设置偏好 |
| subscriptions | read, write  | 查看、添加、编辑、刷新和移除订阅源 |
| routing | read, write  | 解释决策和管理有序规则 |
| dns | read, write  | 查看和编辑解析策略 |
| geodata | read, write  | 查看版本、下载和更新数据集 |
| enrollment | read, write  | 查看 Egress 关联和显式注册设备 |
| service | control  | 启动、停止和重启自管 Ingress |
| system-proxy | write  | 启用、禁用和恢复系统代理 |
| config | read, apply, rollback  | 查看、验证、预览、快照、提交和恢复 |

### Requirement: Agent approval modes

默认只读。辅助写入必须由本地一次性审批，绑定主体、客户端、目标、准确操作及基础代数。自主授权仅允许明确委托的操作。自定义授权必须逐项指定模式。修复与直接更改要求相同权限。任何 MCP 权限均不得允许编辑授权、关闭审计、执行任意命令或导出秘密。

#### Scenario: Read-only diagnosis

- **WHEN** 具备路由读取权限的客户端解释某个目标
- **THEN** 无需建立连接即可获得命中规则和决策
- **AND** 尝试修改规则时失败，草稿和运行状态不变

#### Scenario: Changed proposal

- **WHEN** 已批准的草稿改变或目标代数前进
- **THEN** 原审批失效，必须重新审核

### Requirement: Private and accountable management

响应、错误、预览和日志必须隐藏私钥、令牌、原始订阅 URL、私有引擎文档和敏感选项。快照必须保持私有并使用不透明引用。导入的标签和事件始终视为不可信数据。服务必须记录鉴权、拒绝、变更、确认与恢复的时间、可验证的身份、目标、操作和结果。审计失败须阻止新变更，但不得阻止恢复。

#### Scenario: Failed subscription refresh

- **WHEN** 上游错误包含带凭据的 URL
- **THEN** 客户端与审计记录只收到不含该 URL 的脱敏失败信息

### Requirement: Transactional management and confirmed commits

MCP 必须支持隔离的多次编辑草稿、完整配置图校验、脱敏影响预览、检查版本的原子配置发布、运行验证和私有快照恢复。提交和恢复要求对应的 config 权限与所有受影响资源权限。相同主体使用相同请求键和负载重试时必须返回已记录的操作状态，不得重复产生副作用。

#### Scenario: Invalid draft edit

- **WHEN** 任何一次编辑验证失败
- **THEN** 不发布该草稿中的任何编辑

### Requirement: Remote recovery prerequisites

远程操作可能中断连通性时，包括直接操作服务、代理、DNS 和路由，本地监督器必须在应用前持久化可恢复快照并启动 120 秒倒计时。没有安全恢复路径时必须拒绝变更，并跨适配器串行处理冲突写入。

#### Scenario: Unavailable snapshot

- **WHEN** 无法取得安全快照
- **THEN** 服务在产生副作用之前拒绝操作

### Requirement: Confirmation deadline

验证成功后仅允许仍获授权的发起客户端在期限前确认准确事务和结果代数。验证失败或超时必须由本地恢复原配置、运行状态和自管的系统设置，无需客户端参与。恢复必须保留外部无关变更，在本地报告未解决的冲突。重启不得延长期限。

#### Scenario: Network loss after apply

- **WHEN** Agent 失联并超时未确认
- **THEN** 本地恢复先前状态并记录结果
- **AND** 迟到的确认和重新提交均不得恢复已过期变更

#### Scenario: Confirmed change

- **WHEN** 发起客户端在期限前确认已验证的代数
- **THEN** 服务持久化最终结果并解除自动恢复

#### Scenario: Supervisor restart

- **WHEN** 监督器启动时存在已过期的待确认事务
- **THEN** 接受冲突变更前先恢复事务

### Requirement: Authenticated MCP node actions

桌面端仅可在完成鉴权且确认远程 MCP 客户端具有当前显式 `nodes:write` 授权后，委托其对自管 Ingress 执行探测及偏好调整。适配器必须保留客户端归属，要求观测到的配置代数，且只探测已配置目标。Web Gateway 和其他远程适配器仍不得执行此类操作。不得通过报文中的主体或自称的来源获取权限。

#### Scenario: Remote probe without write grant

- **WHEN** 远程只读客户端直接调用缓存的探测工具
- **THEN** 端点返回 403，未开始探测

#### Scenario: Scoped preference

- **WHEN** 具备节点写权限的已认证 MCP 客户端以观测代数选择符合条件的普通代理
- **THEN** 仅能改变已准入候选的顺序
- **AND** Web Gateway 仍拒绝同一请求

### Requirement: Runtime ordinary Proxy rule views

控制平面 MUST 为不选择 Egress 的每条普通 Proxy 规则暴露稳定标识、名称、有序可用成员、当前自动选择、活动 pin、观测配置代际和脱敏可用性状态。

#### Scenario: Rule inventory

- **WHEN** 获得授权的客户端请求普通 Proxy 规则运行时选择
- **THEN** 响应包含规则状态和可用节点 ID，不包含凭据或私有订阅数据

#### Scenario: Empty or unavailable rule

- **WHEN** 规则没有可用候选节点，或已固定的节点变为不可用
- **THEN** 规则报告类型化的不可用状态，新流不会使用失效的 pin

### Requirement: Pin and unpin ordinary Proxy rules

控制平面 MUST 提供带代际检查的操作，将普通 Proxy 规则固定到一个可用候选节点，或清除 pin 并恢复自动选择。

#### Scenario: Pin an eligible member

- **WHEN** 具有 `nodes:write` 的客户端提交规则 ID、可用节点 ID、观测代际和幂等键
- **THEN** 服务原子记录 pin，使后续新流使用该节点，写入审计事件并返回新代际

#### Scenario: Unpin a rule

- **WHEN** 具有 `nodes:write` 权限的客户端按观测代际提交规则 ID，节点 ID 为 null
- **THEN** 服务清除覆盖，后续新流恢复自动选择，既有 Session 和 Stream 不变

#### Scenario: Stale or invalid pin

- **WHEN** 代际过期、规则不存在或节点不是规则的可用候选
- **THEN** 操作返回类型化冲突或资格错误，既有选择不变

### Requirement: Runtime override lifetime

Proxy 规则 pin MUST 只影响匹配该规则的新流，优先于普通 Proxy 自动选择，且在规则或节点移除、禁用或不再接纳时清除。服务重启 MUST 清除所有临时 pin。

#### Scenario: Existing flow during pin

- **WHEN** 活动 Session 或 Stream 存在时 pin 规则
- **THEN** 既有流保持原分配，只有后续流使用 pin

#### Scenario: Service restart

- **WHEN** 服务带有临时规则 pin 重启
- **THEN** 新流接受前清除 pin，规则恢复自动选择，并向管理客户端提供清除原因

#### Scenario: Runtime invalidation before restart

- **WHEN** 服务运行期间已固定的节点被移除、被管理员禁用或不再被接纳
- **THEN** 服务清除 pin，规则恢复自动选择，管理客户端可以查询清除原因

### Requirement: Managed adapters and accountability

本地控制、管理界面和经过认证的桌面 MCP MUST 使用相同的规则列表、pin 和 unpin 处理器，并执行权限、代际、幂等、脱敏和审计检查。

#### Scenario: Read-only inspection

- **WHEN** 客户端只有 `nodes:read`
- **THEN** 可以查看候选节点和 pin，但 pin 或 unpin 在修改前被拒绝

#### Scenario: MCP write scope

- **WHEN** 具有 `nodes:write` 权限且已认证的 MCP 客户端调用规则 pin 或 unpin 操作
- **THEN** 服务记录发起调用的客户端，并执行与其他运行时写操作相同的审批和恢复策略

### Requirement: Established-flow path provenance

控制平面 MUST 为获授权的已建立连接和 Stream 暴露有界溯源，包括所属 Session、活动 Path ID、选中节点、命中的规则以及 Path 被接纳的规则和运行时原因。

#### Scenario: Inspect an established flow

- **WHEN** 具有 `connections:read` 或 `routing:read` 权限的客户端请求活动流
- **THEN** 响应包含 Session、Path、节点、规则、选择模式和脱敏原因，不暴露目标或凭据

#### Scenario: Path changes during a flow

- **WHEN** 流仍处于活动状态时，Session 添加、移除或替换 Path
- **THEN** 观测记录包含有界的当前 Path 集合和带时间戳的变更原因，并保留该流原有的路由分配语义

### Requirement: Proxy-rule operation contract

规则覆盖 API MUST 提供有界的列表、详情、pin 和 unpin 操作，执行代际检查、请求键幂等和脱敏审计。

#### Scenario: Operation and response schema

- **WHEN** 客户端通过本地控制、REST 或获授权的 MCP 调用 `proxy_rules.runtime_list`、`proxy_rules.runtime_get`、`proxy_rules.pin` 或 `proxy_rules.unpin`
- **THEN** pin 请求包含 `rule_id`、`node_id`、`observed_generation` 和 `request_key`，unpin 请求省略节点或将其设为 null。响应包含 `rule_id`、`selected_node_id`（可为 null）、`selection_mode`（`automatic` 或 `pinned`）、`generation` 和可选的 `cleared_reason`

#### Scenario: Rule membership and replay safety

- **WHEN** 请求将规则固定到 Direct、Egress、Transit Proxy、已禁用的节点或编译后规则候选范围外的节点，或使用相同请求键提交不同载荷
- **THEN** 服务返回类型化资格或冲突错误且不改变状态。以相同请求键重放相同载荷时，服务返回已记录的结果且不重复执行副作用

### Requirement: Reviewed Web Egress additions

GET /api/v1/egresses 返回公开设备请求、已保存的服务器和版本。POST /api/v1/egresses 接受原始连接卡字符串、版本和显式核验确认。独立 Ingress SHALL 要求 bearer 认证和显式资源权限才能添加 Egress，检查配置来源版本并校验结果图，且不得泄露订阅私有数据。

#### Scenario: Reviewed Web Egress additions review

- **WHEN** 操作员添加已独立核验的 Egress
- **THEN** 原有规则和身份保持不变，应用配置后才会生效

### Requirement: Single desktop management target

桌面 MCP SHALL 移除方案的创建、克隆、列出、删除和选择操作。编辑监听器时，除事务权限外 SHALL 另行要求 listeners:write。

#### Scenario: Discover desktop tools

- **WHEN** 拥有全部权限的操作员请求发现桌面工具
- **THEN** 所有配置操作均指向同一本地资源图，且不返回任何方案管理工具

### Requirement: Public rule names

Web 规则编辑器 SHALL 通过 `pathchord.io/display-name` 注解接受 Unicode 显示名，同时保留既有标识符语法并保护所有其他注解。

#### Scenario: Rename an existing Web rule

- **WHEN** 用户在已有规则上保存新的显示名
- **THEN** 资源 ID、私有注解和标签保持不变

### Requirement: Shared role-local management

CLI 必须通过角色本地控制提供完整管理。桌面、Android 及角色 Web 界面须提供适用的日常来源管理、同步、公开身份审核、差异和冲突解决。Android 须能独立完成。所有界面必须执行已有本地主体、能力、代次、脱敏和重试控制。Web 不得读取主机私钥或调用任意 Agent 操作。

#### Scenario: Independent Android review

- **WHEN** Android 操作者加入来源并选择未签名 Egress 公钥
- **THEN** 设备无需其他管理客户端即可检查指纹、本地批准、审核资源冲突并同步。

#### Scenario: Browser requests a signature

- **WHEN** 角色 Web 操作者提交需签名的变更
- **THEN** 浏览器可向可信签名客户端展示审核请求，但不能访问主机密钥或无限制签名。

### Requirement: Explicit invitation and trust bootstrap

客户端须支持手动设置、含终端可打印输出的二维码、深链接及邀请文件。须将短期一次性邀请兑换为受签发者依赖约束、可单独撤销的设备 Token，要求独立本地确认初始 Owner 和可选 Recovery Key 指纹。邀请不得启用自动信任。根未经验证时允许手动审核，禁止自动信任。

#### Scenario: Valid invite with unconfirmed root

- **WHEN** 客户端兑换含陌生 Owner 及已知 Checkpoint 的邀请
- **THEN** 保留 Checkpoint 作为拟议基线，要求本地验证，单凭兑换不授予设备权限或自动接受签名。

### Requirement: Independent local operations

客户端须区分应用、提交、签名和推送，支持带唯一 ID 的离线提交、对可用内容离线签名、持久且可取消的未发送队列及显式差异审核。重连时须先获取，发布前协调，内容有变须重新签名。自动签名默认关闭，只可按来源和类型为用户明确编辑的普通配置启用。

#### Scenario: Unsaved remote progress

- **WHEN** 待处理本地提交跨重启保留，远程基线已前进
- **THEN** 推送前获取新状态并解决冲突，不得静默复用旧签名。

#### Scenario: Agent refuses a request

- **WHEN** 选定签名 Agent 拒绝或不可用
- **THEN** 请求保持待处理，不静默发布签名结果或改为未签名发布。

#### Scenario: Background change

- **WHEN** API、MCP、文件监视、合并或入站更新改变资源
- **THEN** 不自动签名，身份或管理签名始终须由人明确批准。

### Requirement: Source-local policy and ownership

各来源须在本地独立持久化过滤器、方向、传输、间隔、凭据类别、签名及信任策略。获取的编辑默认不传播至其他来源。分离时须预览影响，分别选择配置与授权处置，并保留永久撤销。

#### Scenario: Two writable sources

- **WHEN** 本地资源匹配两个可写来源且无已保存的目标决定
- **THEN** 操作者可选一个或多个目标并在本地记住选择，不增加 Token 权限。

#### Scenario: Detach defaults

- **WHEN** 操作者按默认选择确认移除
- **THEN** 独占配置及凭据转为本地，该来源授权消失，其他来源不变，不发起上传。

### Requirement: Direction and publication controls

各来源须支持拉取、推送、双向及手动操作。仅推送模式的协调不得向活动图导入远程资源。手动来源须显式传输。每次发布须重查目标和 Token 范围。CLI 须区分获取、合并、恢复、提交、签名及推送。

#### Scenario: Restored remembered destination

- **WHEN** 记住的上传目标不再允许写入
- **THEN** 保留排队变更并报告限制，不重定向到其他来源。

### Requirement: Local synchronization capabilities

两个角色均须对脱敏检查要求 `sync:read`，传输及队列编辑要求 `sync:write`，来源管理要求 `sync:admin`，信任根及批准决定要求 `sync:trust`。仍须具有底层资源权限。Egress 必须提供要求 `authorization:write` 的 `authorizations.remove_source`，用于移除单项授权而保留来源。

#### Scenario: Operator can transfer but cannot delegate trust

- **WHEN** 仅有同步写权限的调用者请求自动批准对端或新增签名根
- **THEN** 即使有远程 Admin Token，角色也拒绝请求且不改策略。

#### Scenario: Remove one grant

- **WHEN** 获授权 Egress 操作者以当前授权代次对一项授权执行 `remove-source`
- **THEN** Egress 审计变更，报告有效状态及清理情况，保留无关授权和来源绑定。

### Requirement: Revocation target selection

Egress 对 `authorizations.revoke` 和 `authorizations.revoke_key` 必须要求 `authorization:write`。前者针对设备记录，后者须指定与设备关联的精确指纹。两者都须按授权代次核验已审核目标集并报告持久审计及清理结果。

#### Scenario: Rotation changed after preview

- **WHEN** 设备级或单密钥撤销的批准和执行之间暂存指纹发生变化
- **THEN** 过期变更失败，不拒绝新暂存身份，要求重新审核。

### Requirement: Generation-checked synchronization mutations

来源、信任策略、审核及队列变更必须采用持久 `sync` 代次和已有主体绑定幂等规则。跨存储操作在既有封装中携带一个 `sync` 预期值，在正文携带绑定主体的 `preview_id`，精确引用动作和所有相关代次。须持久化可跨存储恢复的决定，所有受影响所有者持久确认后才报告完成。

#### Scenario: Grant changed after detach preview

- **WHEN** 分离开始前相关授权代次推进
- **THEN** 角色拒绝过期预览，不改变来源所有权、配置或授权。

#### Scenario: Configuration changed after localization preview

- **WHEN** 本地化请求的同步代次正确但预览捕获的配置代次过期
- **THEN** 角色报告 `GENERATION_CONFLICT`，REST 返回 HTTP 409，各存储不变，须重新预览。

#### Scenario: Retry after a lost response

- **WHEN** 授权调用者用原预览 ID 和请求 ID 重复相同已提交动作
- **THEN** 返回记录结果，不重复执行，同一结果无需重新预览。

#### Scenario: Interrupted detach

- **WHEN** 一个所有者提交后重启打断分离
- **THEN** 角色隔离受影响记录，直到幂等完成已记录操作或进入恢复审核，不恢复已撤销访问。

### Requirement: Persisted source preconditions

影响配置的预览必须把持久来源修订、文件成员及相关文件摘要绑定到 `preview_id`。角色提交任何变更前须在来源事务锁下重查，包括等待重载或重启的编辑。过期预览须失败，不得部分写入。

#### Scenario: Persisted edit awaiting activation

- **WHEN** 分离或本地化预览后源文件被外部编辑，活动代次未变
- **THEN** 写入前报告 `GENERATION_CONFLICT`，保留编辑并要求重新预览。

### Requirement: Sync invitation isolation

同步邀请必须携带区别于 Egress 登记的版本化类型，提供签发者已知的可信 Checkpoint（若有），标明未经验证的基线。导入方须在兑换前拒绝错误类型。深链接仅携带非秘密定位信息，一次性秘密另行提供。终端二维码须在签发前确认可交互显示。

#### Scenario: Invitation misrouted or redirected

- **WHEN** 同步导入方收到配对邀请，或创建终端二维码邀请时 CLI 输出被重定向
- **THEN** 兑换或签发前拒绝，不泄露秘密。

#### Scenario: Server-only invitation without a verified baseline

- **WHEN** 仅由服务器发出的邀请无独立验证的基线
- **THEN** 接收方显示该限制并保留本地已接受的任何更高 Checkpoint。

### Requirement: Independent destination outcomes

客户端须按目标跟踪投递和审核，部分成功返回非零 CLI 退出码并保留成功回执。只能取消未发送工作。结果不确定时，重试或报告取消前须协调。

#### Scenario: Mixed delivery outcomes

- **WHEN** 一个 Namespace 接受提交，一个拒绝访问，第三个超时
- **THEN** 保留已接受发布，分别报告结果，只协调未解决目标，不跨服务器回滚。

### Requirement: Ownership-aware configuration commands

既有配置命令须在编辑前解析所有权。客户端须拒绝重复创建及直接接管同步所有的资源。对这类资源，修改及确认删除须创建未提交编辑，不隐式发布。`sync.localize` 要求 `sync:write` 及底层资源权限，将所选资源转为本地所有，不改变身份信任或删除远程数据。

#### Scenario: Synchronized patch and delete

- **WHEN** 客户端修改同步所有的资源后拒绝拟议删除
- **THEN** 修改保持未提交，资源仍存在，二者均未发布。

#### Scenario: Explicit deletion

- **WHEN** 用户确认已验证的同步所有资源删除
- **THEN** 工作区记录未提交删除，仅编辑不发布远程墓碑。

#### Scenario: Bulk adoption contains a sync-owned entry

- **WHEN** 操作者直接或通过 `config adopt --all-from` 接管同步所有的资源
- **THEN** 命令在改文件前拒绝并提示使用 `sync localize`。

#### Scenario: Localize shared configuration

- **WHEN** 授权操作者显式本地化同步所有的 Egress
- **THEN** 保留内容和本地凭据，移除同步链接，不转换授权，永久拒绝持续有效，其他资源保留来源绑定。

#### Scenario: User file associated with a remote source

- **WHEN** 用户接管同时匹配远程资源的合格用户声明
- **THEN** 客户端保留来源关联，按普通接管规则处理，无需本地化。

#### Scenario: Managed resource beside a single file

- **WHEN** 操作者在选定单一用户配置文件时修改同步所有的数据库资源
- **THEN** 客户端验证并暂存数据库编辑，所选文件保持只读。

### Requirement: Explicit link control

客户端须按 Namespace UUID 和资源 UUID 在本地持久化每次显式解除关联，跨迁移和 Epoch 变化保留。匹配时须抑制自动关联和投递。仅经人工审核、具有 `sync:write` 及相应资源权限的 `sync.link` 可重新绑定所选对。须完整暂停相关未发送 Commit，不确定投递只可查回执。

#### Scenario: Localized member of a pending batch

- **WHEN** 操作者本地化未发送原子 Commit 的一个成员，另一包含它的提交结果尚未确认
- **THEN** 暂停整个未发送 Commit，只能查询回执来解决不确定提交，不重发内容。

#### Scenario: Explicit rebind after migration

- **WHEN** 迁移后新 Epoch 中的来源匹配先前解除关联的资源
- **THEN** 客户端保留解除决定直到人工比较和确认，不静默释放已暂停工作。

### Requirement: Device recovery confirmation

每台设备必须明确确认任何 Epoch 切换及未签名 Namespace 恢复。审核须展示旧历史、拟议历史及永久拒绝。未确认设备须维持独立有效的本地运行，同时暂停相关同步。Admin Token 不得代替设备批准信任决定。

#### Scenario: Recovery offered to an unsigned device

- **WHEN** 用户推迟审核由全范围 Namespace Admin Token 发起的服务器恢复
- **THEN** 设备保留现有有效配置及本地拒绝，不引入签名密钥，保持同步暂停。

### Requirement: Destination review before sending data

本地目标审核完成前，客户端须阻止向迁移目标发送资源数据，包括草稿、审核附件、签名、重试和手动推送。独立授权的归档传输不赋予持续许可。可在不发送资源内容时执行必要的端点检查、历史及撤销读取和回执查询。

#### Scenario: Draft upload pending at cutover

- **WHEN** 待处理订阅 Commit 即将在新目标批准前自动上传
- **THEN** 即使草稿存储不占正式 Revision，客户端也不发送草稿或重试正文。

### Requirement: Local signing initialization review

`sync.initialize_signing` 须同时具备 `sync:admin`、`sync:trust`、全范围 Namespace Admin API 权限及首任 Owner 对两项声明的批准。客户端须显示未签名头部及拟议指纹，区分服务器模式和本地根确认。未确认设备保留本地运行，不启用自动接受或向签名 Namespace 正式发布未签名内容。

#### Scenario: Device defers Genesis confirmation

- **WHEN** 设备观察到转换时自身提案在队列中
- **THEN** 报告等待根确认，允许按既有策略手动审核或提交草稿，不将旧提案视为已批准。

#### Scenario: Only one local permission

- **WHEN** 调用者仅有 `sync:admin` 和 `sync:trust` 之一，即使远程凭据及首任 Owner 批准有效
- **THEN** 角色在请求签名或发送变更前拒绝初始化并审计拒绝。

### Requirement: Reviewed initialization execution

初始化须采用检查代次、绑定主体的预览，覆盖 Namespace、Epoch、未签名头部、候选 Revision 及拟议根。角色须审计操作并确保请求幂等，不泄露秘密。本地权限不得替代远程访问或 Owner 的任一签名。

#### Scenario: Initialization loses local authority

- **WHEN** 预览后主体失去任一必需本地权限
- **THEN** 执行在发布前失败，要求重新授权审核。

#### Scenario: Changed initialization preview

- **WHEN** 同步代次或拟议密钥与已批准预览不同
- **THEN** 角色拒绝过期或不匹配请求，不提交 Genesis 事务。

#### Scenario: Initialization response lost

- **WHEN** 获授权调用者在响应不确定后重试相同初始化请求
- **THEN** 角色协调原回执，返回已记录成功，不再分配 Revision。

### Requirement: Resumable device recovery review

本地恢复须展示所选来源、旧头部与拟议头部、验证缺口、拒绝记录、差异及暂停投递。每台设备须将确认绑定到准确的已审核方案和本地代次。推迟或失效的决定须保持相关同步暂停。

#### Scenario: Interrupted review

- **WHEN** 桌面用户推迟恢复后重启
- **THEN** 客户端展示待审核项并保留有效本地运行及投递暂停。

#### Scenario: Independent Android recovery review

- **WHEN** 另一设备已接受 Epoch 转换
- **THEN** Android 仍须独立核验并明确决定，无需依赖桌面端。

#### Scenario: Changed evidence

- **WHEN** 预览后 Epoch、覆盖头部或本地排除发生变化
- **THEN** 拒绝过期决定，要求重新预览。

#### Scenario: Replacement Namespace

- **WHEN** 原 Genesis 无法恢复
- **THEN** 客户端将全新登记与抢救区分开，不继承权限或排队上传。

## Detailed contract

### MCP 传输与恢复契约

唯一的 HTTPS 资源为 `/mcp`。JSON-RPC POST 请求使用
`application/json`，每个请求体只包含一条消息。通知返回 202。
无状态端点不签发会话标识，拒绝 Origin 和会话标识头。请求体上限为 65,536 字节。
stdio 每行含换行符也受此限制。每个 HTTPS 主机最多允许 16 个并发连接，
每秒最多接纳 40 次连接尝试，包括鉴权失败。未知工具不得转发至 Ingress。

回环地址指 IPv4 `127.0.0.0/8` 或 IPv6 `::1`。桌面端无密钥请求使用专用审计身份，与本地 stdio 授权相互独立。
预共享密钥格式为 `pc1.<id>.<secret>`。服务端保存验证值，读取请求体后再次检查授权。
HTTP 401 响应包含 `WWW-Authenticate: Bearer realm="PathChord"`。
操作系统保护的委托仅接受带客户端标识和类型化参数的 `mcp.nodes.probe`
和 `mcp.nodes.prefer`，不能提供 Ingress 管理员权限。

写请求键使用 1–64 个 ASCII 字母、数字、下划线或连字符。相同键的负载改变视为冲突。
不确定回执不得触发自动重执行。最多保留 16 个私有草稿，有效期 15 分钟，每个最多
允许 128 次编辑。校验必须覆盖完整配置图。暂存、提交与恢复均要求受影响的资源授权。
替换时检查新旧两种资源类型。审批在五分钟后失效，绑定审核负载和已观测的基础版本。

可能影响连通性的变更从写入日志转入已验证待确认状态，最终确认或回滚。
期限从产生副作用前开始。恢复必须比较准确的配置版本并保留无关编辑。
启动时发现待确认日志必须立即恢复。审计失败阻止新写入，但不能关闭恢复计时器。

本文档定义用于操作 Ingress 的本地控制平面，以及供前端使用的可选 Web 网关。它独立于
PathChord 数据 Path。所有适配器都调用同一个类型化 command/query service；不得直接编辑
配置文件、订阅缓存或数据库。

### Android 进程内适配器

Android 使用宿主进程内的受限适配器。它不得开放本地 socket、Named Pipe 或 Web Gateway，
也不对外部调用方注册额外的操作。下文的传输封装和 REST/SSE 映射只约束对应的外部适配器。
服务分配 `android-app` actor。应用不能提供任意 actor、权限集或通用控制封装。
身份、配置选择、应用范围和网络偏好由宿主管理。每个运行代次的订阅和节点状态保存在内存中。

| 操作 | 输入 | 行为 |
|---|---|---|
| `snapshot` | 无 | 仅返回经授权和脱敏的运行状态、Session、Path 计数、连接、节点与订阅摘要 |
| `refresh` | 订阅 ID | 按当前来源版本请求刷新，保留凭据来源和下载预算边界 |
| `select` | 节点 ID | 为合规的新建普通 Proxy 流切换偏好，不更改直连或 Egress 路由 |
| `probe` | 无 | 请求有界的已配置探测。未启用时返回 `PROBE_UNAVAILABLE` |

后三项还需请求标识和期望代次。最多排队 8 个请求，每个请求最多 2048 字节，
每类摘要最多 256 行，每个运行代次最多保留 256 份重放结果。
队列满时返回 `RESOURCE_LIMIT`，服务不可用或等待超过 4 秒时返回 `UNAVAILABLE`。
丢失响应不能使同一请求重复执行变更。

网络策略视图 MUST 区分请求模式和有效模式，展示各网络代次的传输类型、计费属性、
漫游状态及实际观测到的外层收发字节。套接字关闭后不得把流量归入新的网络代次。
状态还须包括共享用量、余额、限制原因和各 Egress 的备用或提升状态。
只有成功进入外层传输的流量才计入对应的传输字节。必要控制、心跳、重试和复制均适用。
计量缺失时必须明确报告，禁止用 TUN 载荷替代或将结果作为运营商账单。

### 架构和封装

```text
pathchord CLI --------------------+
Android in-process adapter --------+
                                   |
optional authenticated web gateway +--> typed Ingress command/query service
                                   |             |
Unix socket / named pipe ----------+             +--> atomic snapshots
                                                 +--> subscription workers
                                                 +--> authorization/policy store
                                                 +--> metrics registry
```

必需的特权本地适配器在 Linux 和 FreeBSD 上是 Unix domain socket，在 Windows 上是 Named Pipe。操作系统
所有者/ACL 是第一道授权边界。可选 Web Gateway 默认关闭，必须与数据 Path 分离，不能通过
Transit Proxy 或 Egress 数据 Path 访问。非 loopback 绑定还必须显式配置受保护通道、强身份
认证、来源允许列表、限流、脱敏和管理员可见的审计记录。
选定的 Gateway 默认绑定 loopback。非 loopback 绑定 MUST 要求显式 protected-transport 声明、
至少 32 字节的 bearer token 和非空的精确 origin allowlist。静态控制台资源不授予 API 访问；
每个 REST 和 SSE 请求都经过与本地 adapter 相同的 actor/capability 检查。

本地 socket 和管道协议使用带长度前缀的 UTF-8 JSON 封装。长度是一个规范的 QUIC 风格无符号变长整数，
表示恰好一个 JSON 对象的 UTF-8 字节数。封装上限为 1 MiB；零长度、截断前缀、非规范变长
整数、尾随字节或超限对象必须在 JSON 分配前拒绝。

请求格式如下：

```json
{
  "api_version": "1",
  "operation": "nodes.patch_labels",
  "request_id": "01JEXAMPLE",
  "actor": {"id": "local-admin", "capabilities": ["nodes:write"]},
  "expected_generation": {"scope": "configuration", "value": 12},
  "body": {"node_id": "provider-a-node-01", "set": {"admin.region": "jp"}, "remove": []}
}
```

每个响应都包含 `api_version`、原样返回的 `request_id`、布尔 `ok` 和 `observed_generation`。
成功响应包含 `result`；失败响应包含具有 `code`、安全 `message` 和类型化 `details` 的
`error` 对象：

```json
{
  "api_version": "1",
  "request_id": "01JEXAMPLE",
  "ok": false,
  "observed_generation": {"scope": "configuration", "value": 12},
  "error": {"code": "GENERATION_CONFLICT", "message": "generation mismatch", "details": {"expected": 11, "current": 12}}
}
```

`observed_generation` 是响应采集时的观测提供器代次；资源还会暴露其拥有者的 `generation`
或 `revision`。变更前置条件使用明确的 scope/value 对象，不得从整数猜测作用域。

### 订阅生命周期与节点名录

异步读取缓存和准备适配器之后，worker MUST 核对来源身份和生命周期。
禁用再启用或删除再创建后，配置值相同不足以证明是同一生命周期。
丢弃过期结果时不得终止 Ingress。来源重新启用后 MUST 安排验证，无需等待原有的周期截止时间。
无关的元数据编辑 MUST NOT 丢失待发布工作。成功的缓存回执记录已持久化的刷新进度。
只有当前来源中准备就绪的适配器可以接收新流量。

按集合核对声明式节点。先释放已移除声明的容量，再检查新增节点。保留其他动态节点的元数据。
每批节点名录变更与相应的逐节点审计记录一起提交。

压实后的私有缓存 MUST 保留与 SQLite 一起提交的随机发布回执。
恢复时还需检查来源指纹、有效期和适配器有效性。回执缺失或不匹配时不得恢复。
删除或更换来源使原回执失效，重启时同一个持久订阅保留回执。

### 资源模型和查询

资源使用稳定的不透明 ID。列表端点支持有界的 `page_size`（默认 100，最大 1000）、不透明
`page_token`、类型化 `filter`，以及带明确升降序的有界 `sort` 字段。未知过滤器、排序字段
和查询参数必须拒绝。列表结果包含 `items`、末尾为 null 的 `next_page_token` 和响应元数据。

通用列表查询语法如下：

```text
page_size   无符号整数，1..=1000；默认 100
page_token  上一响应返回的不透明 token
filter      已注册的类型化过滤对象
sort        已注册字段名
direction   asc | desc；默认 asc
```

未知查询键、过滤字段、排序字段、无效 token 或越界 page size 必须返回
`VALIDATION_FAILED`。资源响应必须使用类型化字段，并包含所有者 generation 或 revision。注册字段包括：

```text
status:         ingress.state、control_plane.state、runtime_snapshot.state、
                data_path_summary、configuration_generation、observation_generation
listeners:      id、kind、platform、bind、allowed_sources、authentication、
                state、generation、status.reason
sessions:       session_id、egress_id、state、ready_path_count、usable_path_count、
                minimum_usable_paths、requested_target_usable_paths、
                effective_target_usable_paths、target_path_count、
                active_transit_count、target_shortfall、target_shortfall_reason、
                admission_generation、close_reason、created_at、last_change_at
connections:    connection_id、session_id、stream_id、listener_id、protocol、
                target_kind、state、bytes_sent、bytes_received、close_reason
subscriptions:  id、source_type、enabled、revision、state、last_refresh_at、
                next_refresh_at、imported_node_count、static_node_conflict_count、last_error
authorizations: ingress_id、egress_id、public_key、state、generation、
                active_path_count、active_session_count
system-proxy:   enabled、listener_id、platform_effect、environment_applied、
                operating_system_applied、restoration_state、error
```

脱敏值必须使用 `null` 表示，并附带类型化脱敏原因。

Session Path 池规划字段只读，并来自同一份有界观测快照：

| 字段 | 含义 |
| --- | --- |
| `minimum_usable_paths` | 配置的公共准入最小值 |
| `requested_target_usable_paths` | 运行时截断前的请求基线，无符号 64 位 |
| `effective_target_usable_paths` | 按硬运行时 Path 上限截断后的请求基线 |
| `target_path_count` | 当前由 demand 得出的物理 Path target，不是历史峰值 |
| `ready_path_count` | 按生命周期语义认证完成的 ready Path 数 |
| `usable_path_count` | 合格、认证完成且非排空的 `ACTIVE` 或 `DEGRADED` Path 数 |
| `active_transit_count` | 活跃或降级的非排空 Path 使用的不同 Transit Proxy ID 数量，归属不完整时为 null |
| `target_shortfall` | 请求基线与 usable 数量之差的非负值 |
| `target_shortfall_reason` | shortfall 为零时为 null，否则为注册的主导原因 |

请求基线是显式 target 或最小值加一的默认值，最大可达 `4294967296`；有效基线会被截断，但不改变配置请求。shortfall 计算为 `max(requested_target_usable_paths - usable_path_count, 0)`，不得拿扩大的 demand target 来比较。原因含义和优先级见[可观测性规范](../observability/spec.zh-CN.md)。基线 shortfall 单独 MUST NOT 改变健康或准入。原因是有界标识符，不能包含原始传输错误。

Session 列表/详情、基于快照的 drill-down、`session.changed` 事件和 SSE 恢复快照 SHALL 使用相同的类型化规划值和观测代次。即使健康和业务连接数未改变，规划字段变化仍可观察。没有 live Session 的已配置 Egress MUST NOT 被伪造成认证 Session 行。这些字段只读，不创建 Path-target mutation，也不加入认证 Egress wire 字段。

已注册过滤字段必须有界且按资源区分：

```text
nodes:          namespace、state、label.<key>、source.subscription
listeners:      kind、platform、state
sessions:       egress_id、state、admission_generation
connections:    listener_id、protocol、state、session_id
subscriptions:  enabled、state、source_type
authorizations: ingress_id、egress_id、state
paths/streams:  state、session_id、egress_id
```

过滤值只能使用精确字符串、布尔值、数值相等或已注册的前缀匹配；API 不提供任意表达式或无界正则表达式。
排序字段必须来自资源列出的稳定字段，并以不透明资源 ID 作为确定性平局打破规则。

REST 查询资源如下：

```text
GET /api/v1/status
GET /api/v1/capabilities
GET /api/v1/nodes
GET /api/v1/nodes/{node_id}
GET /api/v1/sessions
GET /api/v1/sessions/{session_id}
GET /api/v1/connections
GET /api/v1/listeners
GET /api/v1/subscriptions
GET /api/v1/authorizations
GET /api/v1/authorizations/{ingress_id}
GET /api/v1/invitations
GET /api/v1/system-proxy
GET /api/v1/metrics/snapshot
GET /api/v1/metrics/paths
GET /api/v1/metrics/streams
GET /api/v1/rules
GET /api/v1/events (SSE)
```

节点响应保留所有权命名空间：

```text
node.*       static identity and protocol attributes
source.*     imported subscription attributes
admin.*      local administrator labels/tags
observed.*   runtime-owned health and quality values
quota.*      provider quota metadata
```

客户端不得通过 label/tag 操作写入 `source.*`、`observed.*`、`quota.*` 或硬状态字段。硬
状态必须作为类型化值返回，而不是可覆盖的偏好标记。

### 操作注册表

以下操作名称具有规范性；REST 适配器把资源映射到同样的操作：

```text
status.get
nodes.list             nodes.get
nodes.patch_labels     nodes.patch_tags
nodes.prefer           nodes.probe
payload.get
sessions.list          sessions.get
connections.list
listeners.list         listeners.get
paths.get              streams.get
subscriptions.get
subscriptions.list     subscriptions.create
subscriptions.delete   subscriptions.enable
subscriptions.disable  subscriptions.refresh
authorizations.list    authorizations.get
authorizations.enroll  authorizations.enable
authorizations.stage_key  authorizations.promote_key  authorizations.cancel_key
invite.create  invite.list  invite.approve  invite.reject  invite.cancel
authorizations.disable authorizations.revoke
authorizations.revoke_key authorizations.remove_source
authorizations.delete
metrics.snapshot       metrics.paths
metrics.streams         events.subscribe
system_proxy.get        system_proxy.enable
system_proxy.disable
```

本地 payload.get 要求 metrics:read 权限。它返回本次运行成功读写的 TCP、UDP
应用字节、有限数量的活动出口及规则决策计数，省略目标和凭据。
nodes.prefer 接受 node_id，传入 null 取消偏好。nodes.probe 只接受空对象，
复用已配置探测目标与批次限制。这两项要求本地分派或经鉴权的桌面 MCP 委托，要求配置代数相符，
不跨进程重启保留。偏好不能绕过路由或能力限制。

节点 patch 正文是完整操作，不是任意 JSON merge patch：

```json
{
  "node_id": "provider-a-node-01",
  "set": {"admin.region": "jp"},
  "remove": ["admin.temporary"]
}
```

订阅创建/刷新正文包含来源引用、验证策略、启用状态和当前 revision。成功刷新原子发布一个
动态配置代次；失败保留最近成功快照并返回类型化失败。删除会排空仅由该来源导入的节点。

对于资源包中声明的 Subscription，通过此 API 启用、禁用、删除或显式重新创建后，只要声明未改变，
该决定必须跨重载和重启保持权威。声明改变时替换声明式 spec；移除声明时只移除该声明式资源。
该决定及其配置代次必须在数据面释放或排空来源可见性之前原子提交。

规范的 `subscriptions.create` 正文如下：

```json
{
  "id": "provider-a",
  "display_name": "Provider A",
  "enabled": true,
  "source": {
    "type": "clash",
    "url": "https://example.invalid/subscription",
    "credentials_ref": "provider-a-token",
    "user_agent": "clash.meta"
  },
  "refresh": {
    "interval_seconds": 3600,
    "timeout_seconds": 30,
    "max_attempts": 3,
    "backoff_seconds": 5
  },
  "cache": {
    "path": "provider-a.snapshot",
    "max_age_seconds": 86400
  }
}
```

`source.type` 必须是规范[订阅类型](../transit-proxies/spec.zh-CN.md#订阅文档类型)或已定义输入别名；
`source.url` 必须是不能包含内嵌凭据的
HTTP(S) URL；`credentials_ref` 必须是不透明引用，不能是机密值。`source.user_agent` 可选，
其范围与默认值遵循配置 schema。刷新和缓存字段使用配置
schema 中相同的边界；`cache` 可以为 null。列表读模型返回来源类型和凭据引用，但不解析或
返回所引用的机密值。由于 URL 路径、查询参数和片段可能包含凭据，`source.url` 返回为
`null`，`source.url_redaction_reason` 设置为 `sensitive_source`；`source.origin` 只包含
scheme、主机和端口。完整 URL 私下保留供刷新操作使用。

系统代理开关是控制面运行时 mutation，不是 YAML 资源。`system_proxy.enable` 必须包含 `listener_id`，
且该 ID 必须引用 HTTP、SOCKS 或 Mixed Listener。Windows 将其应用到环境变量和操作系统代理配置；
`system_proxy.disable` 恢复之前的值。Linux 和 FreeBSD 对启用和关闭都返回 `UNSUPPORTED_OPERATION`，并继续通过
`nodes` 和 status 展示普通 Listener。

```text
GET  /api/v1/system-proxy
POST /api/v1/system-proxy/enable
     {"listener_id":"local-http"}
POST /api/v1/system-proxy/disable
```

响应和 `system_proxy.changed` 事件包含 `enabled`、当前 `listener_id`（如有）、平台效果以及恢复/错误状态。
在 Linux 和 FreeBSD 上，GET 返回 `enabled: false` 和 `platform_effect: unsupported`。

变更成功响应使用以下结构：

```json
{
  "api_version": "1",
  "request_id": "01JEXAMPLE",
  "ok": true,
  "observed_generation": {"scope": "observation", "value": 42},
  "result": {
    "applied_generation": {"scope": "configuration", "value": 13},
    "resource": {"id": "local-http", "state": "active"},
    "cleanup": {"paths": 0, "sessions": 0, "streams": 0, "target_connections": 0}
  }
}
```

授权和 system-proxy 变更必须包含 `cleanup`，其中为非负计数；没有影响时也必须返回零值。

授权操作使用 Egress 所有的存储：

```text
POST   /api/v1/authorizations
POST   /api/v1/authorizations/{ingress_id}/enable
POST   /api/v1/authorizations/{ingress_id}/disable
POST   /api/v1/authorizations/{ingress_id}/revoke
DELETE /api/v1/authorizations/{ingress_id}
POST   /api/v1/authorizations/{ingress_id}/stage-key
POST   /api/v1/authorizations/{ingress_id}/promote-key
POST   /api/v1/authorizations/{ingress_id}/cancel-key
POST   /api/v1/enrollment/preview
POST   /api/v1/enrollment/connection-card
POST   /api/v1/invitations/{id}/approve
POST   /api/v1/invitations/{id}/reject
POST   /api/v1/invitations/{id}/cancel
```

这些 REST 路由只在 Web Gateway 连接到 Egress 授权 dispatcher 时挂载。Ingress Web Gateway
会有意省略 `/api/v1/authorizations*`；授权是 Egress 本地操作，不得伪装成 Ingress 能力。

登记正文包含 `ingress_id`、规范的 `egress_id`、`public_key` 以及可选的
`administrator_labels`。`public_key` 是 Ingress 原始 ML-DSA-65 公钥的 32 字节
SHA-256 摘要，使用区分大小写的无填充 base64url 编码。授权代次通过请求信封中的
`expected_generation` 或 REST 请求头 `X-PathChord-Generation` 传递。

`authorizations.stage_key` 使用双方 ID 和 `public_key` 暂存一个额外指纹。
`authorizations.promote_key` 停用原主指纹，`authorizations.cancel_key` 仅停用暂存指纹。
两者都保留记录的授权状态，终止被停用身份的 Session 并使其票据失效。
核对后的请求携带 `ingress_id`、`staged_public_key` 和授权代次。无新鲜 Session 证据时，
提升要求 `offline_acknowledged` 为 true。保留原有本地无人值守提升的显式
`--yes` 形式，不能通过 Web 使用此例外。预览和连接卡导出不改变授权。

Enable 允许新 Path。
Disable 和 revoke 都会立即拒绝新握手，并终止匹配的存活 Path、Session、Stream、UDP
Association 及 Egress 目标连接。Revoke 对该记录身份是终态；delete 只有在存量资源清理完成
后才移除记录。每次授权变更都返回已应用代次、有效状态和清理摘要。

### 代次、幂等性和错误

可变代次的作用域包括 `configuration` 表示静态/动态策略快照，`observation` 表示运行时
快照，`authorization` 表示 Egress 授权存储，`sync` 表示本地工作区。变更必须携带所属作用域的
`expected_generation`，或显式授权的 `force` capability。冲突不得发布部分变更。

所有变更按 `(actor.id, request_id)` 幂等。重放相同请求返回原响应；相同 request ID 携带不同
规范正文时返回 `IDEMPOTENCY_CONFLICT`。幂等记录保留到所属代次被替换且至少 24 小时，以较长
者为准。

稳定错误码如下：

```text
MALFORMED_REQUEST       invalid envelope or JSON
AUTHENTICATION_REQUIRED missing or invalid actor authentication
CAPABILITY_DENIED       actor lacks the required capability
VALIDATION_FAILED       typed field or policy validation failed
NOT_FOUND               resource does not exist
GENERATION_CONFLICT     expected generation is stale
IDEMPOTENCY_CONFLICT    request ID was reused with a different body
RESOURCE_LIMIT          a bounded service resource was exhausted
PERSISTENCE_UNAVAILABLE durable store or audit sink is unavailable
UNSUPPORTED_OPERATION   operation or API version is not supported
```

REST 按情况映射为 `400`、`401/403`、`404`、`409`、`429` 和 `500/503`；本地调用方收到相同
类型码。错误消息仅用于诊断，绝不能包含机密、文件系统路径、对端任意文本或完整请求正文。

### 身份验证和审计

本地 socket/pipe 使用操作系统所有权和 ACL 作为主要边界。服务为每个请求分配 actor 和
capability。标准 capability 为 `status:read`、`metrics:read`、`nodes:read`、`nodes:write`、
`listeners:read`、`subscriptions:write`、`authorization:write`、`rules:read`、`rules:write`、`sync:read`、`sync:write`、`sync:admin`、`sync:trust` 和 `system_proxy:write`。
显式授予的 `force` capability 可以在调用方无法提供期望代次时满足 mutation 的代次前置条件；
默认 Web actor 不会获得它。

每次变更和身份验证失败都发出包含以下字段的审计事件：

```text
event_id, timestamp, actor_id, source, operation, request_id,
target_resource, expected_generation, applied_generation, result, reason
```

审计记录包含标识符和结果元数据，不包含机密或完整请求正文。授权变更无法完成持久化审计
写入时必须失败关闭；非敏感元数据操作报告降级状态。

### 资源限制

本地服务和 Web Gateway 必须限制每个 actor 及全局并发请求数、封装/请求/响应大小、刷新频率
和工作器数量、SSE 连接数和重放积压、分页大小、label/tag 基数以及键和值长度。超限返回
`RESOURCE_LIMIT`/HTTP `429` 并附带重试提示，且不得发布任何变更。

Unix socket 和 Named Pipe 分别限制长度前缀读取、载荷读取、调度执行和响应写入的时限。
超时关闭连接、释放并发槽并产生脱敏诊断。变更的可见性以持久提交点为界。
结果未知时，客户端重试使用相同端点、actor、请求 ID、请求体和原代次前置条件。

### REST 和 SSE 合同

REST 仅对控制面载荷使用 JSON。状态映射如下：

```text
200/201  successful query or mutation
400      malformed request or validation failure
401/403  authentication or capability failure
404      unknown resource
409      generation or idempotency conflict
429      rate/resource limit
500/503  unavailable persistence, audit, or service dependency
```

以下事件注册表与可观测性规范共享：

```text
metrics.snapshot
node.changed
path.changed
session.changed
stream.changed
connection.changed
subscription.changed
authorization.changed
system_proxy.changed
audit.notice
```

每个事件包含 `id`、`type`、`generation`、`emitted_at`、`resource_type`、`resource_id` 和
类型化 `payload`。`generation` 使用与响应元数据相同的 `{scope,value}` 形式；资源载荷可以
另外携带自身的 `revision`。事件在每个 Ingress 进程内有序。`Last-Event-ID` 要么从有界缓冲区重放，
要么先发送完整快照事件再发送新的增量。查询和事件载荷使用相同的 actor 授权和脱敏策略。
SSE 连接使用独立的有界 client 预算。producer MUST 施加背压，不得为每个 client 建立无界事件
队列，并 MUST 定期发送 comment heartbeat，使失效 client 释放其预算。

### 明确边界

控制平面不替代数据 Path 的 `STATUS_REPORT`。该消息用于 Path/Session 准入和远端健康；本地
状态和指标是控制服务拥有的结构化视图。客户端绝不直接编辑数据库、配置文件或订阅缓存。

本文档中的操作注册表是权威管理操作集合。协议规范只定义传输边界和封装，不定义第二套更小的操作集合。

### 独立服务规则事务

独立 Ingress 规则 API 的预览和替换请求使用 JSON，必须在 `rules`（资源数组）和 `yaml`（多文档字符串）中提供且仅提供一个。替换还要求 `revision`，在事务锁内对照完整持久化来源校验。版本过期时写入返回 HTTP 409。请求上限为 64 KiB，一次保存最多修改两个文件。规则文档禁止使用别名。标识不变时保留标签和注解。持久化后异步激活。

### 角色发现与邀请交换

`GET /api/v1/capabilities` 返回 `role`、`context`、`reads` 和 `writes`。
资源结果绑定端点、主体、网关上下文和请求序号。上下文变更后丢弃旧响应。
事件流恢复后必须重新读取获准的快照，不能仅凭重连清除过期标记。

邀请管理仅属于显式启用交换的 Egress。版本 1 邀请对象包含 `v`、值为
`invitation` 的 `kind`、`connection`、`exchangeUrl` 和 `token`。
`POST /api/v1/pairing/submit` 仅接受 `token` 与公开的 `request`，
`POST /api/v1/pairing/receipt` 仅接受 `receipt`。提交成功返回独立状态回执。
令牌与回执各为独立生成的 32 字节随机值，采用无填充 base64url 编码。
服务端仅持久保存其 SHA-256 摘要。

这两个交换端点仅接受 `application/json`，正文最多 16 KiB，读取时限 5 秒。
拒绝查询串及 `Authorization`、`Origin`、`Cookie` 请求头。两端点共享独立预算，
每分钟最多 120 次请求，并发最多 8 个，网关配置更严格时采用较低限制。
回执只允许读取相应请求的状态。批准时必须核对待审批记录的 `ingress_id` 和
`public_key`，提交和回执均不授予管理能力。

### 本地同步操作登记表

沿用 v1 封装、主体身份及脱敏规则。预览要求提供目标操作和正文。将 `preview_id` 绑定主体、精确参数和相关代次。跨存储操作提供一个作用域为 `sync` 的 `expected_generation`。写入前在锁内核验所有相关所有者。输入过期返回 `GENERATION_CONFLICT`。重放不得再次披露秘密。签名在可信客户端执行，仅传递公开证据。对端变更还需所属角色的登记或授权权限。

| 操作 | 必需能力 |
| --- | --- |
| `sync.status` | `sync:read` |
| `sync.diff` | `sync:read` |
| `sync.history` | `sync:read` |
| `sync.preview` | `sync:read` |
| `sync.fetch` | `sync:write` |
| `sync.pull` | `sync:write`, `config:apply` |
| `sync.commit` | `sync:write`, `config:read` |
| `sync.merge` | `sync:write`, `config:apply` |
| `sync.restore` | `sync:write`, `config:apply` |
| `sync.cancel` | `sync:write` |
| `sync.push` | `sync:write` |
| `sync.export` | `sync:write`, `config:read` |
| `sync.localize` | `sync:write`, `config:apply` |
| `sync.link` | `sync:write`, `config:apply` |
| `sync.configure` | `sync:admin` |
| `sync.invite` | `sync:admin` |
| `sync.join` | `sync:admin` |
| `sync.detach` | `sync:admin`, `config:apply` |
| `sync.migrate` | `sync:admin` |
| `sync.recover` | `sync:admin`, `sync:trust`, `config:apply` |
| `sync.trust` | `sync:trust` |
| `sync.review` | `sync:trust` |
| `sync.sign` | `sync:trust`, `sync:write` |
| `sync.initialize_signing` | `sync:admin`, `sync:trust` |

当 TransitProxy 的 `requires` 为 `["spec.credentialsRef"]` 时，本地 Ingress 的 `sync.review`
可通过 `credentials` 将资源 UUID 映射到已有私有凭据。预览和执行均要求 `sync:trust`、`sync:write`
及 `config:apply`。拒绝 Web 请求和缺失或多余的绑定。批准须绑定整个组、目标及凭据名称。
预览、回执和同步载荷不得返回凭据名称或值。

### 恢复决定

本地 `sync.recover` 支持 inspect、resume、defer 和 confirm。inspect 与 resume 只请求预览。
每页最多返回 32 项变更身份。执行须绑定主体、操作、配置档案、本地代次及新证据。
旧 Epoch 发件箱保持隔离。已签名转换要求设备独立验证的信任锚。
