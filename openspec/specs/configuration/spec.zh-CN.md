# PathChord 配置规范

[English](spec.md) | **简体中文**

## Purpose

定义 PathChord 的声明式资源模型、有序路由决策、不可变运行时快照和动态配置所有权，并与管理编码及 data Path 编码保持独立。

## Requirements

### Requirement: Declarative configuration contract

配置处理必须（SHALL）遵守完整的[详细契约](#detailed-contract)，包括对象模型、示例、监听器引用、命名空间所有权和更新规则。期望配置与只读运行时状态必须（SHALL）保持分离。

#### Scenario: Publish validated desired resources

- **WHEN** 一个配置集合被接受并准备发布
- **THEN** 必须验证其完整对象图并转换成类型化不可变快照，运行时观测通过独立的只读 `status` 视图暴露

### Requirement: Ordered routing and explicit fallback

Ingress 必须（SHALL）先评估有效 Egress 规则，再评估普通 Proxy 规则和必需的全局回退。Egress 规则只能选择 Egress 引用或选择器，或通过 `mode: none` 明确进入普通 Proxy 模式；Transit 选择来自被选 Egress 的绑定。不支持的普通 UDP 路由必须（SHALL）按策略失败，不得绕过为 direct。

#### Scenario: No effective Egress route is selected

- **WHEN** 有序的有效 Egress 规则没有为新 flow 选出可准入路由
- **THEN** Ingress 按顺序评估普通 Proxy 规则，然后应用配置的全局回退

#### Scenario: Different rules select the same Egress

- **WHEN** 两个 flow 匹配不同的 Egress 规则但选择同一个 Egress
- **THEN** 两者都使用该 Egress 的 Session Path 池和 TrafficPolicy，规则不得为它们推导不同的 Transit 候选或 Path 要求

### Requirement: Bounded ordinary Proxy pre-admission failover

普通 Proxy 规则必须（SHALL）在同一策略代次内按稳定的评分和 ID 顺序尝试合格 Transit 节点，最多八次且共享配置的连接超时。适配器返回 stream 或数据报 handle 后，后续失败不得（SHALL NOT）触发替换或重试。

#### Scenario: The preferred ordinary Transit node fails before admission

- **WHEN** 评分最高的合格节点在新 TCP 或 UDP flow 准入前打开失败
- **THEN** Ingress 在有界尝试次数内按编译顺序尝试下一个合格节点，不选择 Direct，也不改变策略代次

### Requirement: Immutable decision generation

新连接必须（SHALL）在规则求值前捕获一个单调编号的快照代次，并在完整 Egress 和 Proxy 决策中使用该代次。现有 Session、Stream 和 Path 必须（SHALL）保留准入时的代次，除非硬撤销或 Egress 故障将其关闭。

#### Scenario: Publish configuration during route evaluation

- **WHEN** 一个连接正在评估路由时发布了新快照
- **THEN** 该连接仍使用已捕获的代次完成 Egress 和 Proxy 选择

### Requirement: Bounded replication policy

每个 Session SHALL 捕获其 Egress 选择的 TrafficPolicy，并在每个发送方向共享一个受协商 Session 上限约束的复制额度。该 Session 中所有 Stream 和 UDP Association 使用同一个不可变策略，不得被规则、flow 或业务类别覆盖。即使引用同一 TrafficPolicy，不同 Session 仍独立记账。

#### Scenario: Two flows use different Egress policies

- **WHEN** 两个 flow 选择具有不同 TrafficPolicy 的 Egress
- **THEN** 每个 flow 使用自身 Session 的策略和共享额度，不改变另一个 Session 的预算

#### Scenario: Two flows use different policies

- **WHEN** 两个 flow 选择具有不同 TrafficPolicy 的 Egress
- **THEN** 每个 flow 使用自身 Session 的策略和共享额度，不改变另一个 Session 的预算

#### Scenario: Unknown traffic class is configured

- **WHEN** 配置包含业务类别引用或已退休的类别策略字段
- **THEN** 验证拒绝该字段，不得使用默认或任意业务类别准入 flow

#### Scenario: Several flows share the replication allowance

- **WHEN** 一个 Session 中的 Stream 和 UDP Association 在同一发送方向并发请求可选副本
- **THEN** 合计记账保持在该方向的 Session 剩余额度内，必要控制预留优先，额度不随 flow 数量倍增

### Requirement: Atomic dynamic updates and draining

订阅和编译规则更新必须（SHALL）原子替换各自快照，刷新或编译失败时必须（SHALL）保留最近一次成功的快照。移除的 Transit Proxy 必须（SHALL）从新选择中排除，现有 Path 则继续排空或失败。

#### Scenario: Remove a Transit Proxy with an existing Path

- **WHEN** 订阅更新移除了一个承载现有 Path 的 Transit Proxy
- **THEN** 该节点进入排空状态并从新选择中排除，现有 Path 保留至排空完成或失败

### Requirement: Owned metadata mutations

管理员 label/tag 编辑必须（SHALL）只修改 `admin.*`，携带期望代次或显式授权的 force capability，并原子发布。运行时观测必须（SHALL）由运行时拥有；已撤销、已禁用或已断开等硬状态必须（SHALL）使节点不具备资格，不受 label 影响。

#### Scenario: Labels are present on a revoked node

- **WHEN** 节点的 label 满足选择器，但其运行时硬状态为已撤销
- **THEN** 选择器不能使该节点具备被选择的资格

### Requirement: Session maintenance per Egress

Ingress SHALL 为每个已配置 Egress 维护一个 Session 槽位，即使没有业务连接，也尽力维持其请求的可用 Path 基线。存活的空闲 Session 供后续 Stream 和 UDP Association 复用。当该 Egress 发生终止性故障或协商的挂起期限届满时，Ingress SHALL 销毁 Session 及相关业务连接。只要达到公共最小值，基线缺口本身 SHALL NOT 使服务降级或拒绝准入。

#### Scenario: Egress recovers after hard failure

- **WHEN** Egress 在先前 Session 已因硬故障销毁后重新上线
- **THEN** Ingress 创建新的 Session 和 Path 集合，不得恢复旧 Session

#### Scenario: Egress warms before a business match

- **WHEN** Ingress 启动时 Egress 绑定有效但还没有业务 flow 命中规则
- **THEN** Ingress 可以直接为该 Egress 建立初始 Path，不得为此构造目标、监听器、flow tag 或 geodata 匹配

#### Scenario: Only destination-specific routing rules exist

- **WHEN** Ingress 启动时 Egress 绑定有效但还没有业务 flow 命中规则
- **THEN** Ingress 可以直接为该 Egress 建立初始 Path，不得为此构造目标、监听器、flow tag 或 geodata 匹配

#### Scenario: An idle Egress has an unmet usable-Path baseline

- **WHEN** 合格 Egress 没有业务连接，且可用 Path 数低于有效基线
- **THEN** Ingress 进行有界的后台建连，尽力达到该基线，无需等待路由命中

#### Scenario: The minimum is met while the baseline is short

- **WHEN** 公共最小值为 1，请求基线为 3，且仍有 2 条可用 Path
- **THEN** Ingress 继续尽力恢复基线，不会只因缺少第三条 Path 而降级或拒绝新业务

#### 维护空闲 Path 基线

Egress 的 `pathPool.minUsablePaths` 是基于数量的公共准入最小值。
`pathPool.targetUsablePaths` 是请求的稳态可用 Path 基线；省略时解析为 minimum 加一，
显式目标不再额外增加备用 Path。该基线属于 Ingress 侧 Egress 配置，不是 EgressService
建议值，也不是路由规则要求。

维护过程独立于监听器、业务规则命中、活动 Stream、UDP Association 和 DNS 流量，按运行时
上限尽力建立 Path，并遵循现有的退避、资格、授权、容量、增量开销和生命周期守卫。候选不可用
或建连失败不得导致无界重试、隐式 Direct 路由或切换到其他 Egress。

基线缺口表示期望状态，不得单独改变服务健康、准入许可或公共最小值。现有能力、授权、资源、
新鲜度和硬故障检查独立生效。低于公共最小值仍会拒绝新业务，但保留剩余 ready Path 上的现有
工作。除非符合协商的挂起条件，最后一条 ready Path 丢失时须退役 Session。

### Requirement: Suspended slots retain immutable admission policy

挂起期间，Ingress SHALL 保留原有 Egress 槽位。它 SHALL 遵守现有退避、网络策略、票据、资源及 Path 限制，只尝试向同一对端加入合格的 Path。Ingress SHALL NOT 为该槽位并行引导另一个 Session，也不得为恢复已准入的业务而改用其他 Egress 或隐式 Direct 路由。

#### Scenario: Policy forbids the only remaining network

- **WHEN** 挂起窗口内没有策略允许的网络
- **THEN** 维护过程等待而不拨号，期限继续计时，到期终止并释放槽位。

#### Scenario: One replacement Path restores a two-Path minimum only partially

- **WHEN** 恢复加入成功的 Path 已就绪，但数量仍低于准入最小值
- **THEN** 已有业务可以继续，新业务须等到正常的数量、健康及授权检查通过后才能准入。

### Requirement: Ingress owns Path target decisions

Ingress SHALL 为每个 Session 根据 Egress 请求的可用 Path 基线和最小值、合规 Transit 关系、聚合方向性 demand、Path 质量及硬资源上限，计算一个有界的 Path target。路由身份和 flow 匹配不得定义额外 Path target，Egress 建议不得覆盖该决定。容量驱动扩张可以超过基线；需求降低后，Path SHALL 逐步排空并收缩至有效基线。

#### Scenario: Egress has no Path recommendation

- **WHEN** Egress 只报告容量和准入状态而不提供 Path 数建议
- **THEN** Ingress 根据 Egress 配置和运行时观测计算一个有界 Session target

#### Scenario: An omitted baseline preserves the default reserve

- **WHEN** Egress 设置 minimum 为 2 并省略 target
- **THEN** 应用运行时上限前，请求基线为 3

#### Scenario: An explicit baseline adds no hidden reserve

- **WHEN** Egress 显式设置 minimum 为 1、target 为 3
- **THEN** 请求基线恰好为 3，而不是 4

#### Scenario: Capacity demand exceeds the baseline

- **WHEN** 新鲜方向性需求需要 5 条可用 Path，请求基线为 3，且运行时上限允许 5
- **THEN** Ingress 可在现有扩容守卫下向 5 扩张，不把基线当成最大值

#### Scenario: An expanded Session becomes idle

- **WHEN** 扩大的 Session 需求降低，并且剩余容量持续超过稳定窗口
- **THEN** Ingress 在现有冷却和排空守卫下逐步向有效基线排空富余 Path，不保留历史需求峰值

#### 计算 Session 的 Path 目标数量

令 `R` 为 Egress 配置解析出的请求基线，`H` 为当前硬运行时 Path 上限。有效基线为
`B = min(R, H)`。当前物理 target 覆盖有效基线和上行/下行容量需求中的较大值，并受 `H` 限制。
target 根据当前观测重新计算，不得变成历史最大负载的单调记录。未知需求仍为 unknown，不得伪造成
测量零值或无界需求。

硬上限阻止达到请求基线时，必须保留并暴露请求值。运行时限幅不得改写配置或降低公共准入最小值。
若 `H` 无法满足最小值，沿用现有 minimum 缺口和准入语义。

计划性缩容必须保留有效基线与公共最小值，同时允许独立的硬故障和生命周期转换。缩容应缓慢、
使用滞回且先排空；不得只为达到空闲基线而中断已接受流量。扩张、排空和恢复共享同一合格 Session
Path 池及一份不可变 TrafficPolicy。

### Requirement: Egress Session Path eligibility

同一 Session 中的所有 Stream 和 UDP Association SHALL 共享由 Egress Transit 绑定、Path 认证就绪、健康及生命周期状态定义的 Path 资格。flow 的路由、目标、监听器或业务协议不得缩小 Transit 集合；Egress 协议能力和每个资源的流控仍必须执行。只有合格、已认证、非排空的可用 Path 才计入最小值和基线。

#### Scenario: Warmup finds an ineligible Transit

- **WHEN** ready Transit adapter 不满足 Egress Transit 绑定
- **THEN** 该 adapter 从 Session 池排除，也不计入 Egress 最小要求

#### Scenario: TCP-only Transit carries Egress UDP

- **WHEN** Transit 提供合规字节流且所选 Egress 支持 UDP
- **THEN** UDP Association 可以使用共享 Path 池，不要求 Transit 自身支持原生 UDP

#### Scenario: One Transit carries several Paths

- **WHEN** 一个合规 Transit 关系承载多个独立认证的 Path
- **THEN** 该关系中非排空的 `ACTIVE` 或 `DEGRADED` Path 可以满足 Egress 最小要求，并共享该关系的配置权重

#### Scenario: A draining Path does not satisfy the baseline

- **WHEN** Session 有两条合格、已认证且可用的 Path，另有一条 Path 正在排空
- **THEN** 最小值和基线的可用数量为 2，维护不得将排空 Path 用于支持另一条计划性排空

#### 可用 Path 的计数规则

准入、基线维护和计划缩容共用同一数量定义：处于 `ACTIVE` 或 `DEGRADED`、符合资格、已独立
认证且未排空的 ready Path 数。连接中、关闭、失败、不合格和排空的 Path SHALL NOT 满足任一门槛。
多条独立认证 Path 即使共享同一个 Transit 关系仍可计数；关系配置权重仍由其全部 Path 共享，不因
Path 数量而倍增。

旧 `statusRequirements.capabilities` 要求保留为原生配置中的
`admission.requiredCapabilities`。键名迁移 SHALL NOT 弱化能力检查、身份绑定或授权。

### Requirement: Resource failure does not fall through silently

当候选 Egress 在准入前以 `RESOURCE_LIMIT` 拒绝打开时，Ingress SHALL 在同一捕获代次中尝试其他合规候选；没有候选成功时返回类型化可重试资源错误，不得静默切换 direct 或无关 Proxy。

#### Scenario: All candidates are saturated

- **WHEN** 所有合规 Egress 候选在 Stream 准入前都返回资源限制
- **THEN** 本地 flow 失败并返回可重试资源错误，不使用未配置的 fallback

### Requirement: Session demand aggregation is bounded

Ingress SHALL 每个 Session 聚合上行和下行 demand，使用有界 counter 和低频窗口。路由身份、policy ID 和业务类别不得划分 Path demand。替换后的 Session 必须从空 counter 和观测开始，同时保留配置的 Egress 基线；不得保留无界 per-flow 历史或将本地策略元数据发送给 Egress。

#### Scenario: A Session reconnects

- **WHEN** 新 SessionID 替换失败 Session
- **THEN** 新 Session 的 demand counter 和 EWMA 从空状态开始，旧值只能作为有界观测保留

#### Scenario: Many matching rules share an Egress

- **WHEN** 多条路由规则将流量发送到同一个 Egress
- **THEN** 这些流量进入同一 Session 的方向性 demand 窗口，不为每条规则分配独立 Path 要求或 demand 历史

#### Scenario: A replacement Session restores its configured baseline

- **WHEN** 请求基线为 3、此前因需求扩张到 6 条 Path 的 Session 被替换
- **THEN** 新 Session 保留基线 3，应用当前硬上限，并从新 demand 状态开始，不继承旧 target 6

### Requirement: Geodata predicates participate in ordered routing

EgressRule 和 ProxyRule 的 flow match SHALL 使用与其余路由决策相同的不可变 geodata 代次，对配置的 geosite 和 geoip 条件求值。这些条件 SHALL 遵循 [geodata 路由契约](../geodata-routing/spec.zh-CN.md)，不改变规则顺序或隐式回退行为，也不得在 Egress 内选择 Transit 关系。

#### Scenario: Hugging Face redirect uses the same Egress policy

- **WHEN** 显式代理 flow 的目标主机名属于已配置的 `huggingface` geosite 集合，包括 CDN 子域名
- **THEN** 匹配的 Egress 规则选择其配置的 Egress，flow 使用该 Egress 的共享 Path 池，无需逐一列出主机名

#### Scenario: GeoIP predicate receives an original destination address

- **WHEN** 以 IP 为目标的 TCP 或 UDP flow 命中具有匹配 geoip 集合的规则
- **THEN** 规则在选择 Egress、Proxy 或配置的回退前，使用已捕获代次对原始目标 IP 求值

#### Scenario: Geodata fact is unavailable

- **WHEN** 规则需要监听器未提供的主机名或 IP
- **THEN** 相应 geodata 条件不匹配，Ingress 继续执行配置的有序规则和回退，不得经其他 DNS 路由解析

### Requirement: Egress Paths select endpoint candidates independently

对于一个配置的 Egress，Ingress SHALL 维护一个 Session Path 池，并在每条 Path 建立时选择一个规范化
endpoint。选择必须是确定且有界的，不得为每个 endpoint 创建独立 Session、策略或 Egress identity。

#### Scenario: One Session uses IPv4 and IPv6 endpoints

- **WHEN** Egress 拥有不同地址族的 ready endpoint，且 Session 需要多条 Path
- **THEN** 不同 Path 可以通过不同候选连接，同时仍属于同一个认证 Session Path 池

#### Scenario: Endpoint candidate order is reused

- **WHEN** Path 建立从有序 endpoint 列表开始
- **THEN** cursor 和有界回绕保留配置顺序，不会无限重试单个候选

### Requirement: Endpoint attempts use one static bounded sequence

每次 Egress Path 建立 SHALL 从该 Egress 的 endpoint 选择 cursor 开始，使用一个共享截止时间，按顺序循环访问规范化候选且每个候选最多一次。成功准入或候选耗尽后 SHALL 前移 cursor；endpoint failover 仅适用于 Path 准入前。

#### Scenario: A Path sequence reaches a successful candidate

- **WHEN** 一个候选连接成功且 Path 准入达到 ready
- **THEN** Path 记录该候选并前移 cursor，后续 Stream 或 UDP 重试不会更改 Path 的传输连接

#### Scenario: A Path sequence is exhausted

- **WHEN** 所有候选均在 ready 前失败或超时
- **THEN** 操作返回现有类型化 Path 连接失败，不延长截止时间，也不绕过 Egress Transit binding 和 TrafficPolicy

### Requirement: Endpoint failure uses bounded pre-admission failover

Path 达到认证 ready 前，Ingress SHALL 在 Path 连接截止时间和有限尝试次数内尝试合规 Egress endpoint。
所有候选失败时，Path 尝试 SHALL 返回类型化连接失败，不得选择 Direct、无关 Egress 或普通 Proxy 路由。

#### Scenario: The preferred endpoint is unavailable

- **WHEN** 第一个 endpoint 在 Path 准入完成前失败且仍有其他候选
- **THEN** Ingress 在同一个有界 Path 建立操作中尝试下一个候选

#### Scenario: All endpoint candidates fail

- **WHEN** 所有候选在 Path 准入前失败
- **THEN** Egress Path 尝试返回规范化 Egress/Transit 连接错误，不创建目标 Stream 或 UDP Association

### Requirement: Established Paths retain endpoint ownership

Path 达到 ready 后 SHALL 保留其 endpoint 候选，直到 Path 排空或失败。endpoint 故障只影响使用该候选的
Path，不得通过静默更换对端 socket 迁移已建立 Path。

#### Scenario: One endpoint fails while another Path is ready

- **WHEN** 使用一个 endpoint 的 Path 传输失败，而使用另一个 endpoint 的非排空 ready Path 仍存在
- **THEN** Session 按现有最小值保持可用，只有失败 Path 进入恢复或替换

#### Scenario: A Path endpoint is drained

- **WHEN** 管理员在下一份静态配置中移除 endpoint，或对该 endpoint 发起管理排空
- **THEN** 新 Path 排除该 endpoint，现有 Path 按正常 Path 排空截止时间再关闭

### Requirement: Hostname candidates preserve family and port semantics

Egress endpoint 主机名 SHALL 由所选 Transit Adapter 按配置端口解析；同一主机名的 IPv4/IPv6 结果只是
该端口的候选。不同端口必须使用不同 endpoint 表达，不能从 DNS 地址记录推断端口。

#### Scenario: One hostname returns A and AAAA records

- **WHEN** 一个主机名候选在 7443 端口返回 IPv4 和 IPv6 地址
- **THEN** 适配器可以在有界尝试中选择任一地址族，Egress identity 保持不变

#### Scenario: IPv4 and IPv6 use different ports

- **WHEN** IPv4 使用 7443 端口而 IPv6 使用 8443 端口
- **THEN** Ingress 将它们视为两个显式候选，Path 可以独立选择任一候选

### Requirement: Explicit enrollment of v2 peer credentials

每个角色 SHALL 将预期对端的角色和逻辑 ID 与已登记的 ML-DSA-65 公钥显式关联。每个角色 SHALL 通过 TLS 握手验证对端持有相应私钥，且仅当自签名证书使用该对端已获授权的公钥时才接受证书。管理员 MAY 在有界的轮换期内同时登记新旧密钥。撤销凭据时 SHALL 终止以该凭据认证的 Session，并使其票据失效。

#### Scenario: A replacement key is pre-enrolled

- **WHEN** 显式授权的替换密钥在同一对端 ID 下通过认证
- **THEN** 新 Session 可以使用该凭据，无需分配新的逻辑 ID

#### Scenario: An enrolled key is withdrawn

- **WHEN** 撤销操作生效时，对应的 Session 仍有未使用的票据
- **THEN** 该 Session 关闭，尚未使用的票据无法再准入 Path

### Requirement: Versioned TLS identity file

v2 身份文件 SHALL 以 ASCII 行 `PATHCHORD-IDENTITY-V2` 开头，后接一个 PEM `CERTIFICATE` 和一个未加密的 PKCS#8 PEM `PRIVATE KEY`。文件 SHALL 使用 ML-DSA-65，大小不得超过 32 KiB。Unix 上的私有文件 SHALL 禁止所属组及其他用户访问。登记的公钥值和 Egress 的 `publicKey` SHALL 使用无填充 base64url 表示 1,952 字节原始公钥的 SHA-256 摘要。

#### Scenario: Identity key does not match its certificate

- **WHEN** 守护进程加载 v2 身份时发现私钥与证书不匹配
- **THEN** 启动过程在接受或拨出任何 Path 之前拒绝该文件

### Requirement: Explicit credential overlap

对于 v2，Ingress MAY 在 Egress 的 `publicKey` 旁配置一个值不同的 `nextPublicKey`。Egress MAY 在现有授权下预置一个不同的 Ingress 替换指纹。提升替换指纹时 SHALL 保留逻辑身份和授权状态，撤销旧指纹并清理使用旧指纹的 Session 和票据。

#### Scenario: Promotion withdraws only the superseded credential

- **WHEN** Egress 在已启用的 Ingress 记录下将预置密钥提升为当前密钥
- **THEN** 替换密钥继续获得授权，旧指纹无法再用于认证或恢复 Session

#### Scenario: The local Egress identity changes

- **WHEN** Egress 使用替换后的 TLS 身份启动，且显式提供的旧指纹与数据库中的记录匹配
- **THEN** Egress 将数据库重新绑定到替换指纹，同时保留已登记的 Ingress 记录

### Requirement: Private Android profile selection

Android Ingress SHALL 在显式指定的应用私有根目录内，按已有 schema 规则校验完整的导入 YAML 资源图。它 SHALL 拒绝越界路径和不支持的宿主设置。只有成功激活后才能替换所选配置。身份、凭据和运行时数据 SHALL 位于资源图之外。机密数据 SHALL 使用由 Keystore 保护的密钥加密，并从备份中排除。应用列表和网络偏好 SHALL 仅保存在本机，不写入可移植资源。

#### Scenario: A replacement profile cannot start

- **WHEN** 候选配置校验或 VPN 建立失败
- **THEN** 保留原选定配置，不发布部分候选状态，并报告原 VPN 实际是否仍然运行。

#### Scenario: Identity cannot be decrypted

- **WHEN** 所选身份的密钥不可访问
- **THEN** 需要该身份的激活操作明确失败，不生成替代身份，不接受未经核验的对端。

#### Scenario: Import contains an external credential path

- **WHEN** 资源引用解析到允许的私有存储以外
- **THEN** 应用在读取该目标前拒绝导入，诊断信息不包含机密值。

### Requirement: Device-local mobile data policy

Android SHALL 从系统默认、冷备用、热备用和双网聚合中选择且仅持久化一种模式。可选模式使用蜂窝回退或并行传输前 SHALL 取得显式同意。策略 SHALL 提供禁止漫游、默认开启的蜂窝额外复制抑制，以及可选的共享计费字节上限与显式重置操作。无需增加可移植 YAML 字段。

#### Scenario: Upgrade an existing installation

- **WHEN** 没有显式保存的模式
- **THEN** 客户端跟随策略允许的系统默认网络，不自动启动额外的蜂窝 Path。

#### Scenario: Revoke consent while connected

- **WHEN** 用户撤销对可选蜂窝网络用法的同意
- **THEN** 立即释放额外蜂窝请求和 Path，系统默认模式继续遵守其余费用限制。

### Requirement: Shared metered allowance

额度 SHALL 覆盖所有计费网络、Session 和后台工作的可观测收发流量。Ingress SHALL 在提交前预留发送字节，接收时立即扣减额度，拒绝超出余额的发送并在额度耗尽时退役计费传输。无法进行必要的计量时 SHALL 拒绝相关流量。切换网络、配置或进程 SHALL NOT 重置用量。

#### Scenario: Two Sessions compete for remaining bytes

- **WHEN** 两个 Session 计划发送的字节总和超过剩余额度
- **THEN** 原子预留防止发送超支，已在途的接收流量即使跨过上限也会继续归入原网络。

### Requirement: Ordered device-local flow overrides

Android Ingress SHALL 在可移植 YAML 之外按配置保存覆盖规则。常规流路由之前 SHALL 按列表顺序评估已启用的规则，不同条件按 AND 组合，同一条件的备选项按 OR 组合。动作 SHALL 支持 Direct、Reject、单个 Egress、单个普通代理和普通代理组。Egress 动作 MUST 保留已有自动 Path 池。命中的出口不可用时 MUST NOT 回退到直连或其他无关出口。

#### Scenario: A selected exit is not usable

- **WHEN** 规则命中但没有符合该协议要求的候选出口
- **THEN** 该流失败，不再尝试后续规则

#### Scenario: No override matches

- **WHEN** 新流未命中已启用的覆盖规则
- **THEN** 沿用原有 Egress、Proxy 和回退评估

#### Scenario: Target facts

- **WHEN** 规则指定 IP 地址或 CIDR、精确域名或域名后缀、协议、端口或导入的地理集合
- **THEN** 条件使用原始目的地及可用的域名证据，不改变拨号目标

### Requirement: Local enrollment from a shared directory

角色必须支持手动核验公开目录项，私钥保留在本机。每个来源分别设置是否自动信任已签名的 Ingress 和 Egress 密钥，两项默认关闭，且各自需要授权相应操作的有效管理员签名。成员身份、显示名称和 Token 权限均不足以授权流量。仍须检查对端 ID、目标、凭据持有证明及每条 Path 的 TLS。

#### Scenario: Only one peer enables automatic acceptance

- **WHEN** 已签名关联到达已启用自动接受的 Ingress 和手动审核的 Egress
- **THEN** 只有 Ingress 可以自动接受，Egress 仍需显式批准登记。

#### Scenario: Device selects an unsigned entry

- **WHEN** 操作者核验显示的指纹并在本机明确接受对端及目标
- **THEN** 角色记录该关联，其他对端和设备不因此获得批准。

### Requirement: Independent grant provenance

角色必须共享指纹身份并分别保留本地及各来源授权。同一对端与目标只需任一有效授权即可满足登记要求，全局泄露或本地强制禁用阻止准入。强制禁用仅限本地，须显式解除。Egress 必须按观察到的授权代次协调。有效授权丧失时必须关闭相关 Session 并使票据失效。

#### Scenario: One source removes access

- **WHEN** 一个 Namespace 撤回授权，另一来源仍有有效授权
- **THEN** 访问继续，原来源以后仍可明确重新授权。

#### Scenario: Synchronized approval follows a local block

- **WHEN** 另一来源授权本地已禁用的对端
- **THEN** 对端保持禁用，直到本地显式解除。

### Requirement: Credential continuity and forced replacement

正常同步轮换必须验证从有效前任密钥延续的证明，保留已有的有限暂存和提升规则。无连续性证明的替换必须由本地明确批准，或同时具备可信替换签名及该来源独立的本地许可，后者默认关闭。同名不得覆盖不同指纹。

#### Scenario: Revoked predecessor signs a rotation

- **WHEN** 已泄露的前任密钥尝试授权后继密钥
- **THEN** 角色拒绝连续性声明，要求用新密钥明确替换或登记，名称可复用。

### Requirement: Permanent fingerprint revocation

一旦确认泄露，必须移除该指纹的现有信任并在相应范围永久禁止复用。客户端必须区分此决定与可逆的授权移除。未签名撤回须手动确认，自动执行签名撤回须有对该来源的本地委托。

#### Scenario: Unsigned withdrawal request

- **WHEN** 对端收到针对有效授权的未签名撤回
- **THEN** 移除前须在本地确认。

### Requirement: Local control of global revocation

扩大到全部来源及本地手动授权，必须由本地明确批准或独立委托该来源执行已签名的全局撤销，默认不委托。永久拒绝必须经受分离、恢复和后续批准尝试。

#### Scenario: Global request without global delegation

- **WHEN** 已接受来源内的泄露声明，但没有扩大范围的本地委托
- **THEN** 角色在来源内拒绝该指纹，影响其他授权前请求确认。

#### Scenario: Offline peer catches up

- **WHEN** 离线角色再次获取适用的永久撤销，普通配置编辑仍未解决
- **THEN** 独立执行已接受的拒绝，并阻止该指纹在范围内重新登记。

#### Scenario: Missing directory entry

- **WHEN** 记录消失、Token 失去访问权或服务不可达
- **THEN** 保留已有本地授权，不推定撤回，也不要求联网续期。

### Requirement: Distinct local authorization operations

现有授权必须原样迁移到 `Local`。`remove-source` 只移除所选来源。本地 `revoke` 必须终止设备记录并在本机所有来源永久拒绝全部当前关联指纹。`delete` 须等待清理并保留永久拒绝。同一逻辑 ID 的其他密钥须经过轮换或替换，不得增设主密钥。

#### Scenario: Final grant removed without compromise

- **WHEN** 操作者移除某指纹的唯一来源
- **THEN** 角色停止准入并清理活动连接，忽略已移除授权的重放，允许后续显式登记。

#### Scenario: Terminal local revocation

- **WHEN** 删除并重启后，本地撤销的指纹通过另一来源返回
- **THEN** 本机继续拒绝，其他设备不会自动收到撤回。

#### Scenario: Conflicting key for a legacy enrollment

- **WHEN** 来源为已迁移本地记录的同一 Ingress ID 提议新主密钥
- **THEN** Egress 保留本地记录并报告冲突，不扩大允许暂存的集合。

### Requirement: Device and fingerprint revocation

设备级 `revoke` 必须覆盖主密钥和暂存密钥。`revoke-key` 只在本机全部关联中永久拒绝指定指纹。二者都须停止相关准入，使票据失效并关闭匹配的 Session，不自动远程发布。撤销主密钥不得自动提升其他密钥。迁移时须在本地永久拒绝旧撤销记录中所有可识别指纹。

#### Scenario: Device lost during rotation

- **WHEN** 操作者撤销同时具有主指纹与暂存指纹的设备
- **THEN** 两个指纹在本机全部来源中永久被拒绝，清理、删除和重启后依然有效，不自动向远程发布撤回。

#### Scenario: Primary alone compromised

- **WHEN** 操作者仅撤销主指纹
- **THEN** 暂存密钥仅保留原有资格，经显式审核后才能提升为主密钥。

#### Scenario: Staged key withdrawn

- **WHEN** 操作者对暂存指纹执行 `revoke-key`
- **THEN** 主密钥保留独立授权，暂存指纹永久被拒绝，普通取消则不记录泄露。

#### Scenario: Upgrade with legacy revocations

- **WHEN** 迁移遇到可恢复主指纹和暂存指纹的旧撤销记录
- **THEN** 准入或记录清理前持久化两项本地拒绝，重复迁移不能恢复访问或触发同步。

### Requirement: Independent eligibility of configured Egress keys

Ingress 必须保留同步的 Egress 描述符，按本地身份策略独立评估 `publicKey` 和 `nextPublicKey`。失去有效授权时必须立即停止相关连接。生成的 YAML、本地化、重载和重启均不得建立信任。用户编写的本地 YAML 保留显式登记语义，仍受本地禁用和永久指纹拒绝约束。

#### Scenario: Retained descriptor after detach

- **WHEN** 分离后保留配置但移除主密钥最后一项授权
- **THEN** 其连接停止，重启后仍可见但不可用，直到明确重新授权。

#### Scenario: Secondary fingerprint in a signed configuration

- **WHEN** 已签名配置在没有已批准身份操作时添加第二把 Egress 密钥
- **THEN** 新增密钥不可用，独立获授权的主密钥可继续运行。

#### Scenario: Local configuration follows revocation

- **WHEN** 用户编写的 YAML 指定本机已撤销的指纹
- **THEN** 本地拒绝优先。

### Requirement: Priority of compromise processing

在获授权的同步中，客户端必须先于普通配置处理独立永久撤销目录，不受资源过滤和工作文件冲突影响。必须按本地策略验证并执行适用记录。普通撤回仅影响对应授权关系。

#### Scenario: Changed labels after enrollment

- **WHEN** 已登记密钥不再匹配设备资源选择器，但仍可读取所在 Namespace
- **THEN** 仍可取得永久撤销记录并在本地核验执行，无需访问被排除资源。

#### Scenario: Revocation history incomplete during enrollment

- **WHEN** 客户端无法验证拟自动授权所需的撤销历史
- **THEN** 暂缓该自动授权，保留独立有效的现有授权及全部已知拒绝。

### Requirement: Checkpoint coverage for automatic trust

可信 Checkpoint 必须绑定 Namespace 所需的撤销水位。授予新的自动身份信任（包括替换）前，客户端须验证目录连续覆盖至该水位。读取过期、证据缺失或历史分叉时须暂缓决定直到协调完成。独立有效的已有授权、已知拒绝和无关配置继续有效。

#### Scenario: Concurrent withdrawal between reads

- **WHEN** 客户端读取目录到版本 100，候选 Checkpoint 要求版本 101
- **THEN** 信任候选身份前补取并核验缺失记录，先执行适用撤回。

#### Scenario: Numerically newer but divergent directory

- **WHEN** 数值更高的目录版本无法证明与候选 Checkpoint 连续
- **THEN** 客户端暂缓自动信任并保留已知永久拒绝。

## Detailed contract

本文档说明 Kubernetes 风格配置对象和求值顺序。规范性的字段、类型、默认值和验证契约见[版本化配置 schema](../configuration-schema/spec.zh-CN.md)；平台监听器和独立 DNS 见[平台与 DNS 规范](../platform-and-dns/spec.zh-CN.md)。配置使用 `apiVersion: pathchord.io/v1`、`kind`、`metadata` 和 `spec` 对象；多资源通常使用 `kind: List`。下文片段会明确标注是完整对象还是 `spec` 片段。配置适配器必须验证完整对象图，并在发布前将其转换为不可变类型化快照。运行时观测以只读 `status` 视图暴露，不能混入期望的 `spec`。管理操作使用[协议规范](../protocol/spec.zh-CN.md)定义的 JSON 封装；配置 YAML 不作为管理消息或 data Path 的线编码。

### Android 私有配置与费用策略

每份导入配置 MUST 为一个不超过 4 MiB 的自包含 UTF-8 YAML 文件，可以包含多个文档。
配置只允许使用[Android TUN](../platform-and-dns/spec.zh-CN.md#android-vpn-与物理网络)
和一份 DNS 策略。外部凭据引用、订阅磁盘缓存、地理数据库、Web Gateway、
宿主身份文件、数据目录、凭据目录及控制套接字路径均不允许。
在打开引用的文件前必须拒绝不支持的资源。私有配置和身份分别由 Keystore 密钥保护。
登记只使用公钥指纹。导入成功不会自动激活。替换失败时，宿主 MUST 先停止候选实例，
再尝试恢复原选择。恢复失败时保留选择并报告实际未接管状态。

本机网络策略应用于所有配置。其取值不扩展可移植 YAML schema。

| 设置 | 默认值 | 约束 |
|---|---|---|
| `mode` | `system` | 只能选择 `system`、`cold`、`hot`、`aggregate` 之一 |
| `consent` | `false` | 只有显式同意才能使用任一可选模式。系统默认模式不申请额外蜂窝网络 |
| `allowRoaming` | `false` | 关闭时排除所有被标记为漫游的网络 |
| `suppressCopies` | `true` | 禁止在蜂窝 Path 上额外复制。对端不支持时，协商 Session 复制上限为零或排除该 Path |
| `limit` | `null` | 不设上限或设置一个正的 64 位有符号整数，单位为字节 |

计费属性与是否为蜂窝网络相互独立。上限同时覆盖收发两个方向和所有计费网络。
原子预留必须先于发送，收包立即计费。在途接收可能使已用字节数超过上限。
正常停止时可返还未使用的预留额度，崩溃不能导致额度虚增。显式重置 MUST
启动新的计量代次并拒绝旧代次的持久化更新。修改模式、上限、配置或网络均不能清零。
缺失或损坏的既有计量状态不能当作首次启动。

### 规范对象集合

配置可以是单个资源文件，也可以是递归载入的资源目录。Ingress 按命令行、环境变量、账号
默认值的优先级选择来源，并统一验证完整资源集合。目录发现、默认路径、限制和重载语义见
[配置来源](../configuration-schema/spec.zh-CN.md#配置来源)。

```yaml
# pathchord-check: ingress
apiVersion: pathchord.io/v1
kind: List
metadata:
  name: default
items:
  - apiVersion: pathchord.io/v1
    kind: Egress
    metadata:
      name: jp-1
      labels:
        region: jp
    spec:
      endpoints:
        - host: egress.example.net
          port: 443
      publicKey: <ml-dsa-65-fingerprint>
      capabilities:
        tcp: true
        udp: true
      pathPool:
        minUsablePaths: 2
        targetUsablePaths: 3
      admission:
        requiredCapabilities: [tcp]
      transit:
        require:
          labels:
            region: jp
        reject:
          tags: [quota-exhausted]
      trafficPolicyRef: jp-default
  - apiVersion: pathchord.io/v1
    kind: TrafficPolicy
    metadata:
      name: jp-default
    spec:
      scheduler: effectiveCapacityWeighted
  - apiVersion: pathchord.io/v1
    kind: TransitProxy
    metadata:
      name: jp-direct
      labels:
        region: jp
    spec:
      protocol: direct
  - apiVersion: pathchord.io/v1
    kind: EgressRule
    metadata:
      name: route-via-jp
    spec:
      order: 10
      catchAll: true
      egressRef: jp-1
  - apiVersion: pathchord.io/v1
    kind: Listener
    metadata:
      name: local-mixed
    spec:
      type: mixed
      bind: 127.0.0.1:7890
  - apiVersion: pathchord.io/v1
    kind: DNSPolicy
    metadata:
      name: default-dns
    spec:
      defaultRoute: local
      local:
        servers: [192.168.1.1:53]
  - apiVersion: pathchord.io/v1
    kind: FallbackPolicy
    metadata:
      name: default-fallback
    spec:
      action: reject
```

资源引用使用 `metadata.name`（例如 `egressRef: jp-1`），不再使用集合内部的 `id` 字段。控制面发布后生成 `metadata.generation` 和只读 `status`。

### 静态 Egress 拓扑

以下资源可替换上例中的 `jp-1`，为同一个 Egress 声明三个端点。

```yaml
apiVersion: pathchord.io/v1
kind: Egress
metadata:
  name: jp-1
  labels:
    region: jp
    role: egress
spec:
  endpoints:
    - host: egress-v4.example.net
      port: 7443
    - host: egress-v6.example.net
      port: 8443
    - host: egress.example.net
      port: 443
  publicKey: <ml-dsa-65-fingerprint>
  capabilities:
    tcp: true
    udp: true
  pathPool:
    minUsablePaths: 2
    targetUsablePaths: 3
  admission:
    requiredCapabilities: [tcp]
  transit:
    require:
      labels:
        region: jp
    reject:
      tags: [quota-exhausted]
  trafficPolicyRef: jp-default
```

### 动态 Transit Proxy 数据

节点协议、类型化 `options`、导入格式、凭据边界和提供方用量遵循
[Transit Proxy 契约](../transit-proxies/spec.zh-CN.md)。订阅格式与可执行节点协议是独立能力。

```yaml
apiVersion: pathchord.io/v1
kind: TransitProxy
metadata:
  name: provider-a-node-01
  labels:
    region: jp
    provider: provider-a
spec:
  source:
    type: clash
    subscriptionRef: provider-a
  protocol: socks5
  host: proxy.example.net
  port: 443
  tags: [gaming]
  weight: 100
```

以下是只读运行时 `status` 视图，不是管理员编写的期望 YAML：

```yaml
status:
  observed:
    connected: true
    rttMs: 42
    jitterMs: 5
    lossRate: 0.002
    effectiveCapacityBps: 180000000
  quota:
    remainingRatio: 0.42
    resetAt: 2026-12-01T00:00:00Z
  billing:
    trafficMultiplier: 2.0
```

### 有序 Egress 规则

```yaml
apiVersion: pathchord.io/v1
kind: EgressRule
metadata:
  name: jp-gaming
spec:
  order: 10
  match:
    flowTags: [gaming]
    protocols: [tcp, udp]
  egressRef: jp-1
```

首个条件匹配且选定 Egress 当前可用的规则胜出。Egress 可用性由运行时状态管理器预先计算。Geosite 和 geoip 条件使用 flow 的原始主机名或原始目标 IP 以及不可变的 [geodata 路由](../geodata-routing/spec.zh-CN.md)代次；事实缺失时不匹配，也不触发 DNS。规则只选择 Egress，不选择 Transit 关系、Path 子集、最小数量或 TrafficPolicy。

TrafficPolicy 可以定义多路径调度和复制预算：

```yaml
apiVersion: pathchord.io/v1
kind: TrafficPolicy
metadata:
  name: gaming-default
spec:
  scheduler: effectiveCapacityWeighted
  sessionReplicationBudgetBps: 2000000
  retransmissionReplication: allowed
```

`retransmissionReplication: disabled` 即使配置了正预算也请求零 Session 复制上限；`allowed` 请求策略 bit rate 除以 8 后向下取整的 wire bytes/s，Egress 可以接受更低值。零上限会在两个方向禁用可选业务和控制副本，但保留首份数据、必要控制和普通可靠重传。`TrafficPolicy.classes`、`classReplicationBudgetBps` 和规则级 `trafficClassRef` 已退休。

Session 预算在每个发送方向都是硬上限。同一 Session 的所有 Stream 和 UDP Association 共享 Egress 策略及其额度；路由身份不会划分 demand 或复制记账。Ingress 根据有效配置基线和当前上行/下行容量需求，在硬运行时上限内计算 Session Path target。负载需求可使 target 超过基线；缩容必须渐进并遵循排空守卫。Egress 状态不提供或覆盖 Path 数建议。只有合格且非排空的 `ACTIVE` 或 `DEGRADED` Path 才计入准入和基线；排空 Path 只完成已有工作。只要达到公共准入最小值，基线缺口本身不会使服务降级或拒绝业务。

### 普通 Proxy 规则与回退

选定节点允许 UDP 时，普通路由可以通过 direct、SOCKS5 和 SS 适配器执行原生 UDP。
Egress UDP Session 流量独立于 Transit 节点的原生 UDP 能力。不支持的普通 UDP 路由必须
按策略失败，不得绕过为 direct。

```yaml
apiVersion: pathchord.io/v1
kind: ProxyRule
metadata:
  name: direct-jp
spec:
  order: 30
  match:
    flowTags: [web]
  require:
    labels:
      region: jp
  select: any

---
apiVersion: pathchord.io/v1
kind: FallbackPolicy
metadata:
  name: default-fallback
spec:
  action: reject # or direct
```

选择顺序如下：

```text
ordered effective Egress rules
→ ordered ordinary Proxy rules
→ mandatory global fallback
```

### 监听器

完整监听器 schema（包括 Linux、Windows 和 FreeBSD 都必须支持的普通 HTTP 转发、HTTP CONNECT、
SOCKS4/4a/5 CONNECT 和 SOCKS5 UDP ASSOCIATE、Linux 透明模式和可选 TUN、Windows TUN
及 Windows 控制面的 system-proxy 开关、认证引用、来源限制
以及环路防护）见[平台与 DNS 规范](../platform-and-dns/spec.zh-CN.md)。
`spec.platform` 接受 `linux`、`windows`、`freebsd` 和 `any`；`any` 使用实际主机的平台矩阵。
FreeBSD 拒绝 `tproxy`、`redirect` 和 `tun`。Android 只允许 `any` 下的 `tun`。
`spec.type: socks` 是规范名称 `socks5` 的输入别名；规范化输出使用 `socks5`，两个名称都接受
SOCKS4/4a/5。客户端持久连接上的 HTTP 请求分别独立认证和路由。完整的请求 framing、头字段过滤、
升级和版本专用认证契约见链接的平台规范。

```yaml
apiVersion: pathchord.io/v1
kind: Listener
metadata:
  name: lan-socks
spec:
  type: socks5
  bind: 0.0.0.0:1080
  allowedSources: [192.168.1.0/24]
  flowTags: [interactive]
  processMetadata:
    executable: true
  authentication:
    mode: required
    credentialsRef: lan-socks-users
```

规则可以使用 `listener_id`、来源地址、认证身份、进程元数据、协议和目标地址。

DNS 是独立策略。其 `local`、`transit`、`egress` 和 `blocked` 路由、解析器限制、缓存行为、主机名/候选地址
处理以及 Fake-IP 禁止规则在[平台与 DNS 规范](../platform-and-dns/spec.zh-CN.md)中规范定义。

`spec.type: mixed` 为前述 HTTP 和 SOCKS 契约绑定一个 TCP 端口。其 `protocols` 默认值为
`[tcp, udp]`，且必须包含 TCP。SOCKS5 UDP 使用协商的 relay 端点。协议识别和共用认证语义见
[mixed 分流](../platform-and-dns/spec.zh-CN.md#mixed-监听器分流)。

### 运行时快照

配置通过不可变快照进行评估：

```text
Static Egress topology
        +
Dynamic Transit Proxy snapshot
        +
Compiled rule snapshot
        +
Observed node and Egress state
        = effective runtime snapshot
```

每个快照都有一个单调递增的代次。新连接在规则评估开始时捕获一个代次，并在完整的 Egress 和 Proxy 选择过程中使用该快照。除非硬撤销或 Egress 故障将其关闭，否则现有 Session、Stream 和 Path 会继续使用准入时的代次。

规则评估只生成策略数据：

```yaml
decision:
  egressSelector: { labels: { region: jp } }
  proxySelector: { tags: [gaming] }
  trafficPolicyRef: gaming-default
```

规则不会嵌入具体的动态 Proxy 标识。调度器根据当前运行时状态解析选择器，并应用健康状态、容量、权重、配额元数据和 Path 策略。

### 标签和标记命名空间

内部节点模型使用带命名空间的属性：

```text
node.*      static identity and protocol attributes
admin.*     local administrator annotations
source.*    subscription source and imported metadata
observed.*  runtime measurements and derived state
quota.*     optional provider quota metadata
billing.*   optional provider billing metadata
```

本地管理员属性覆盖导入的来源属性。观测属性由运行时管理，不能被订阅数据覆盖。无论标签如何，已撤销、已禁用或已断开连接等运行时硬状态始终排除相应节点。

### 动态更新规则

- 静态 Egress 拓扑、Path-pool 数量、准入要求、Transit 绑定以及引用的已解析 TrafficPolicy 的规范化值变化需要重启 Ingress。
- Transit Proxy 订阅更新以原子方式替换动态快照。
- 订阅刷新失败时保留上一次成功的快照。
- 已移除的 Transit Proxy 进入排空状态，并从新的选择中排除。
- 使用已移除 Transit Proxy 的现有 Path 会保留到排空完成或发生故障。
- 在 Egress 绑定不变时，Transit 成员变化可以动态发布，并排空被移除的关系。
- 已编译规则以原子方式替换；编译失败时保留上一个规则快照。
- 运行时观测独立于配置代次更新。

Ingress 管理员 label/tag 编辑属于控制面动态 mutation，只能更新 `admin.*` 命名空间，必须携带期望代次（或显式授权的 force capability），并原子发布新的快照。它们不能覆盖 `source.*`、`observed.*` 或 `quota.*` 值。

订阅是控制面资源，支持创建、删除、启用/禁用和手动刷新。刷新基于当前订阅 revision 执行；成功时发布一个新的动态代次，失败时保留最近一次成功的节点快照。删除会将订阅从后续刷新中移除，并排空仅由该来源导入的节点。每个 mutation 按 actor 和 request ID 幂等，并产生审计事件。

控制面为节点、Path、Session、Stream、目标连接、订阅和策略代次提供结构化快照及有界变更事件。这些视图是前端和 metrics endpoint 的数据源；日志不是权威状态存储。

### 物理网络和业务准入

物理网络选择在 Egress 的 Transit 资格和策略约束内生效，不改变流的路由规则。
经认证但尚未提升的备用 Path 占用 Path 资源上限并可维持 Session 存活。
它对业务容量的贡献为零，不计入 `minUsablePaths` 或 `targetUsablePaths`。
禁止为了建立备用 Path 而驱逐必需的业务 Path。网络模式变更不能放宽已经协商的复制上限。

### Session 维护

Ingress 为每个已配置 Egress 维护一个 Session 槽位，可以在任何业务 flow 命中规则前预热或补充其绑定对应的 Path。Session 捕获一个不可变 TrafficPolicy 和协商的复制上限，拥有一个公共 Path 池，空闲时由后续 Stream、UDP Association 以及经 Egress 路由的 DNS 复用。Ingress 尽力维持有效基线（请求目标与硬运行时上限中的较小值）。请求目标默认为公共最小值加一，显式目标不额外增加备用 Path。只要达到公共最小值，基线缺口本身不会使服务降级或拒绝新业务。低于最小值时拒绝新业务。最后一条 Path 丢失时，除非[挂起守卫](../state-machines/spec.zh-CN.md#session)允许进入 `SUSPENDED`，所有者 MUST 退役 Session。仅为空闲预热不得挂起。

挂起期间，原槽位保留 SessionID、准入代次、TrafficPolicy 和复制用量。只有维护过程可消耗恢复票据。
此时暂停正常扩缩容，优先恢复一条通往同一 Egress 的就绪 Path。仅因状态过期或目标连接配额已满，
MUST NOT 阻止为保留业务而发起的恢复加入。硬故障、授权和传输资格检查仍然有效。重试退避受
15 秒窗口剩余时间限制。没有可用候选时不拨号，也不得绕过策略。这些规则不增加用户配置字段。

恢复成功后继续使用原槽位并恢复正常的基线维护。新业务仍需达到配置的最小值并取得有效期内的准入许可。
终止性故障或到期会关闭 Session 和相关业务连接。只有退役后，Ingress 才能以新 SessionID 和配置基线
引导新的 Session。新 Session 不继承保留的业务或旧的负载扩张目标。

容量驱动的扩张可以超过基线。需求降低后，Ingress 根据当前方向需求重算目标，并在容量、生命周期和排空守卫下逐步将多余 Path 收缩到有效基线。基线补充有界运行，且不依赖业务路由规则命中。

### TLS v2 身份与凭据轮换

v2 身份以 `PATHCHORD-IDENTITY-V2` 行起始，其后为单个自签名 ML-DSA-65 PEM 证书和对应的单个
未加密 PKCS#8 PEM 私钥。文件最大为 32 KiB，在 Unix 上禁止组和其他用户访问。v2 登记密钥和
`publicKey` 字段使用无填充 base64url 编码原始 1,952 字节公钥的 SHA-256 摘要。
`nextPublicKey` 可以增加一个不同的 Egress 指纹。

Egress 每个已登记逻辑 ID 可暂存一个替换 Ingress 指纹。提升保留登记记录状态，退役旧指纹并关闭
用其认证的 Session。以新 TLS 凭据和显式匹配的旧指纹启动 Egress 时，重新绑定授权数据库并保留
已登记的对端。

### Android 覆盖规则限制

Android 每份配置最多接受 128 条规则，每个列表字段最多 64 项。当前规则集在 VPN 重新激活前保持不变。

### 有效对端授权

对每个对端、目标和指纹，先评估永久本地或全局拒绝以及强制禁用。排除来源内拒绝覆盖的授权后，至少须有一个剩余有效授权。准入和协调时分别检查当前及暂存密钥。同步描述符不提供登记证明。本地授权及已确认拒绝独立于[来源工作区](../configuration-schema/spec.zh-CN.md#detailed-contract)保留。
