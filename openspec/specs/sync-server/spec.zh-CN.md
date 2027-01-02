# 同步服务

[English](spec.md) | **简体中文**

## Purpose

为独立的 Namespace 提供可选的持久化同步存储和分范围管理，支持互换部署目标。

## Requirements

### Requirement: Account-free Namespace administration

Sync Server 必须按稳定 UUID 隔离多个 Namespace，独立于主机地址、显示名及资源 `metadata.namespace`。创建、删除 Namespace，设置实例限制及重置 Namespace Admin Token 均须实例 Root Token。初始化时须支持显式配置默认 Namespace，无需用户账户。

#### Scenario: Anonymous creation request

- **WHEN** 无实例权限者尝试创建 Namespace
- **THEN** 拒绝创建，不签发凭据。

#### Scenario: Repeat initialization

- **WHEN** 重启时已有预置默认 Namespace
- **THEN** 身份、数据及访问凭据保持不变。

### Requirement: Per-device Tokens

每个 Namespace 须支持多个命名 Token，具有 Read、Write 或 Admin 权限，可选到期时间并单独撤销。Write 包括许可的读取及提交。Admin 还可在范围内管理委托 Token 和邀请。委托不得超出签发者权限。API 凭据不赋予签名或流量授权。

#### Scenario: One device loses access

- **WHEN** 管理员撤销一个 Token 或其过期
- **THEN** 该 Token 后续请求及重试均失败，无关有效设备 Token 仍可用。

#### Scenario: Distinct administration credentials

- **WHEN** 调用者仅出示 Owner SSH 签名要求签发设备 Token
- **THEN** 因缺少 Namespace Admin API 权限而拒绝。

### Requirement: Namespace administration by declared scope

只有没有配置或继承资源限制的 Namespace Admin Token 才具全范围权限。Namespace 全局 Token 管理、保留策略变更、完整归档导出和导入、签名初始化、灾难恢复及 Epoch 变更均须全范围 Namespace Admin Token。Root 权限独立。API 权限不可替代操作所需签名权限。

#### Scenario: Selector happens to cover all data

- **WHEN** 受限 Admin 匹配所有当前资源并请求变更 Epoch、完整归档或 Namespace 全局策略更新
- **THEN** 无论当前内容如何都拒绝，仅允许导出恢复证据等授权对象操作。

#### Scenario: Instance administration alone

- **WHEN** 目标预置后调用者仅提供实例 Root Token
- **THEN** 完整导入仍须目标 Namespace 全范围 Admin Token。

### Requirement: Restricted delegation

受限 Admin 可在权限内签发 Token 和邀请，并撤销自己签发的 Token。服务须在签发及兑换时检查范围包含关系，拒绝不可验证或更宽授权，禁止受限 Admin 管理无关 Token。

#### Scenario: Indirect scope expansion

- **WHEN** 受限 Admin 直接或通过邀请请求无限制下级 Admin Token
- **THEN** 即使当前能看到所有对象也拒绝扩权。

#### Scenario: Delegation within scope

- **WHEN** 受限 Admin 签发范围更窄的邀请并被设备兑换
- **THEN** 设备 Token 保留限制，签发者可撤销该 Token，不获得无关 Token 管理权。

### Requirement: Independent and dependent Token lifetimes

服务须为每个 Token 保留签发者身份和签发类别。全范围 Admin 签发允许独立有效期，包括永久 Token。签发者后续到期、普通撤销、重置或缩权不影响这些授权。受限 Admin 签发须将委托子树的后代绑定到上级有效权限及绝对期限。

#### Scenario: Routine administrator reset

- **WHEN** 全范围 Admin 签发永久设备 Token 和受限 Admin Token 后被重置
- **THEN** 两者仍按各自授权可用，受限 Admin 的下级仍依赖它。

#### Scenario: Delegation exceeds remaining time

- **WHEN** 有期限的受限 Admin 请求永久 Token 或晚于其有效截止时间到期的 Token
- **THEN** 拒绝签发，包括通过另一受限 Admin 或邀请签发。

#### Scenario: Unbounded restricted grant

- **WHEN** 无有效截止时间的受限 Admin 在权限内签发永久 Token
- **THEN** Token 无时间限制，仍保留受限委托关系。

### Requirement: Descendant enforcement and explicit cascade

撤销或到期须使任意深度的依赖后代失效。缩权须立即收窄依赖授权，日后扩权不得自动恢复权限或移除继承限制。全范围 Namespace Admin 可明确跨独立签发边界撤销所有历史后代。失去 Token 不得移除本地配置或流量授权。

#### Scenario: Restricted chain changes

- **WHEN** 受限 Admin 签发另一受限 Admin，后者签发设备 Token，首位 Admin 随后失去某资源权限
- **THEN** 两级后代均失去该权限，首位恢复权限也不自动恢复，撤销首位使两者失效。

#### Scenario: Original issuance class survives reclassification

- **WHEN** 全范围签发者缩权后又签发下级再被撤销
- **THEN** 普通撤销使新依赖下级失效，旧的独立下级仍有效。

#### Scenario: Explicit full cascade

- **WHEN** 全范围 Admin 确认连同原全范围签发者的历史后代一起撤销
- **THEN** 所有受影响分支均失效，包括独立签发的下级，不影响无关签发者。

### Requirement: Delegation visibility and audit

服务须按范围提供委托链及撤销影响预览，持久审计签发、兑换、缩权和撤销结果，排除秘密。变更须与相关授权的并发签发和使用串行化。

#### Scenario: Issuance during cascade

- **WHEN** 兑换与撤销受限签发者竞争
- **THEN** 兑换失败或其依赖 Token 被撤销覆盖，审计反映实际结果。

### Requirement: Resource-level access enforcement

Token 可限制类型、名称、资源 `metadata.namespace` 和标签。只在无继承限制时默认访问整个 Namespace。普通资源须先应用 Token 范围再应用客户端过滤。单项读取、清单、增量、历史、差异、证明和导出均须执行可见性限制，不附加隐藏资源元数据。写入须检查所有适用的变更前后范围。

#### Scenario: Relabeling to escape a restriction

- **WHEN** 更新会使资源移入或移出写入者授权集，而写入者未同时获授权访问两种状态
- **THEN** 整批失败，不发布任何资源。

#### Scenario: Partial visibility of a signed batch

- **WHEN** 读取者仅能访问批次中一个资源
- **THEN** 完整返回该对象及独立证明，允许证明固有的批次结构，不附加隐藏资源列表或统计。

#### Scenario: Authorized object references a hidden resource

- **WHEN** 获授权规则引用 Token 范围外的 Egress
- **THEN** 原样保留引用，不披露额外 Egress 内容或元数据，引用不授予相应访问权。

#### Scenario: Access narrowed after a read

- **WHEN** 客户端以旧游标、历史标识或导出链接请求当前范围外的数据
- **THEN** 按当前限制执行，不泄露排除的元数据，不将失去可见性解释为删除。

### Requirement: Authorized groups and client selection

客户端选择截断返回的 Token 授权原子组时，服务须独立于分页标明截断，不额外披露未授权成员信息。客户端须暂缓该组，不阻塞独立组。

#### Scenario: Permission hides the second member

- **WHEN** Token 仅允许组 A/B 中的 A，客户端选择 A
- **THEN** 返回 A 的完整授权视图，无客户端截断标志或额外 B 元数据。

#### Scenario: Local exclusion hides the second member

- **WHEN** Token 允许 A 和 B，但客户端仅选 A
- **THEN** 服务标记选择截断，即使本地已有 B，客户端也暂缓该组。

### Requirement: Minimum trust evidence for every reader

所有有效 Namespace 读取者须不受普通选择器影响，取得独立验证所需的公开证据，包括必要的 Genesis、公钥继任、Admin 授权和撤回、恢复、Epoch 及 Checkpoint 连续性证明。排除隐藏资源详情、无关管理数据及秘密。客户端仍须本地验证和确认。

#### Scenario: Empty visible set after rotation

- **WHEN** Owner 轮换和 Admin 撤回后，后来设备有有效 Read Token 但无匹配普通资源
- **THEN** 可取得核验继任和撤回的最少证据，不接收隐藏资源名称、载荷、计数或管理备注。

#### Scenario: Evidence access revoked during paging

- **WHEN** 读取者在两次验证证据请求之间失去权限
- **THEN** 拒绝进一步读取，客户端保留最近验证基线，不从不完整历史推断信任。

### Requirement: Independent permanent key revocation directory

服务须为各 Namespace 单独保留永久密钥撤销目录，允许所有有效 Namespace 读取者访问，不受普通过滤器影响。条目仅含指纹、类型、范围、版本及必要验证证据。普通授权移除仅影响对应授权。目录访问不得增加写入权或改变本地信任。

#### Scenario: Labels no longer match

- **WHEN** 有效读取 Token 在标签变更后看不到原已信任设备
- **THEN** 持有者仍可获取永久密钥撤销，不接收设备名称、标签、地址或其他额外元数据。

#### Scenario: Token revoked

- **WHEN** 调用者失去 Namespace 读取权限
- **THEN** 即使使用先前签发的目录游标也无法读取后续条目。

### Requirement: Single-use device invitations

只有 Namespace Admin Token 可授权创建短期邀请。须绑定目标 Namespace、所得 Token 权限、到期策略及设备备注。服务须允许兑换前取消，按委托链将每个有效邀请原子兑换为一个设备 Token。邀请材料、日志及导出不得含可复用的持有者凭据。

#### Scenario: Web invitation lacks a trusted baseline

- **WHEN** 服务器 Web 界面创建邀请时没有独立可信 Checkpoint
- **THEN** 标记基线未验证，不赋予自动信任或流量批准。

#### Scenario: Concurrent redemption

- **WHEN** 两个客户端并发兑换同一邀请
- **THEN** 仅一个成功，恰好创建一个设备 Token。

#### Scenario: Invalid invitation

- **WHEN** 提交已过期、取消或消费的邀请
- **THEN** 不再签发凭据。

#### Scenario: Root credentials alone

- **WHEN** 实例操作者仅用 Root Token 尝试创建邀请
- **THEN** 服务要求 Namespace Admin Token。

### Requirement: Invitation authority at redemption

每次兑换必须在消费邀请的同一原子操作中复查原签发者当前有效性、委托链、Admin 权限、请求权限及所得 Token 期限。邀请和当前权限共同限制授权。兑换须保留适用签发者依赖。邀请期限独立于设备 Token 截止时间。

#### Scenario: Full-scope issuer expires before redemption

- **WHEN** 未使用邀请仍有效但签发者已到期、重置或撤销
- **THEN** 兑换失败，不创建 Token，该管理员已签发的独立 Token 仍有效。

#### Scenario: Scope or deadline changed

- **WHEN** 邀请请求的授权现已超过签发者有效权限或期限
- **THEN** 兑换失败，不发放范围更宽或期限更长的凭据。

### Requirement: Portable envelope storage

服务须独立于资源语义检查封装、摘要、配额和并发，存储含未知资源类型的受支持封装。在签名发布旁保留待审未签名提案，允许跨设备独立审核。配置验证、签名信任、合并及设备登记由客户端决定。

#### Scenario: Candidate from a newer client

- **WHEN** 获授权客户端提交服务端不认识的类型且格式正确的未签名候选
- **THEN** 候选可供审核，先前签名发布仍可访问。

#### Scenario: Lost durable binding

- **WHEN** 现有部署无法打开存储或发现模式不兼容
- **THEN** 发布失败，不静默替换为空存储。

### Requirement: Linear Namespace publication

服务端仅在原子比较预期 Epoch 及头部且正式发布成功时，才在该 Namespace Epoch 内分配严格递增且不复用的 Revision。Commit ID 独立于正式版本分配。拒绝过期发布、服务端合并、强制替换和历史改写。写入者可在未签名 Namespace 显式发布未签名 Commit。

#### Scenario: Draft approval competes with a newer publication

- **WHEN** 两个提案引用相同正式 Revision，其中一个先发布
- **THEN** 只有该发布推进头部，另一方须先在本地协调再尝试发布。

#### Scenario: Review activity and duplicate requests

- **WHEN** 客户端提交或拒绝草稿、查询候选 Revision 或按相同身份和内容重试已接受发布
- **THEN** 均不再分配正式 Revision，获授权重试返回原回执。

#### Scenario: Unsigned Namespace

- **WHEN** 写入者在未签名 Namespace 显式发布当前未签名提案
- **THEN** 新正式 Revision 不赋予自动信任，读取者须手动接受。

### Requirement: Atomic signing initialization

服务端须要求全范围 Namespace Admin 权限、首任 Owner 签署的初始化 Commit 和由 Owner 单独签署且无父项的 Genesis Checkpoint。须检查与 Namespace、Epoch、预期未签名头部及候选 Revision 的结构绑定。模式、权限元数据、Revision、Commit、Genesis Checkpoint 和回执须原子提交。仅客户端决定签名信任。

#### Scenario: Initialize an existing unsigned Namespace

- **WHEN** 首任 Owner 和全范围管理员基于当前未签名头部初始化签名
- **THEN** 保留历史、待审提案、授权和永久拒绝，不赋予已有内容信任，不代任何设备批准。

#### Scenario: Authorization or evidence missing

- **WHEN** 调用者仅有全范围 Admin Token、仅有 Owner 签名或仅有 Owner 签名和受限 Admin Token
- **THEN** 拒绝初始化，不改模式或消耗 Revision。

#### Scenario: Concurrent unsigned publication

- **WHEN** 初始化提交之前未签名发布推进预期头部
- **THEN** 初始化原子失败，须针对新头部重新审核，若未签名正式写入在转换成功后竞争，则模式检查失败。

### Requirement: Irreversible signed mode

服务须禁止签名 Namespace 原地降级，包括 Root 或全范围 Admin 操作。仍允许未签名提案供审核。重置及恢复均不得取消签名发布要求。

#### Scenario: Pre-initialization archive

- **WHEN** 操作者试图用早期未签名归档覆盖已签名 Namespace
- **THEN** 拒绝降级，签名模式不变。

### Requirement: Atomic signed publication

服务端须提供不预留编号的候选 Revision。签名 Namespace 正式发布须分别签署 Commit 和 Checkpoint。服务端检查结构、摘要、范围、候选、基线和存储尖端后，在同一事务中持久化 Revision、匹配的 Checkpoint 及回执。拒绝独立普通 Checkpoint 写入。客户端决定签名信任。

#### Scenario: Signing interrupted

- **WHEN** 客户端读取候选但在提交两个签名前停止
- **THEN** 即使草稿已存储，两个头部也不推进，候选仍未分配。

#### Scenario: Two writers prepare the same candidate

- **WHEN** 基于同一头部的两次完整发布中服务端先接受一次
- **THEN** 第二次前提检查失败，不额外消耗 Revision 或追加 Checkpoint。

#### Scenario: Interrupted transaction

- **WHEN** 写入资源数据后、保存匹配 Checkpoint 前持久化失败
- **THEN** 两者均不可见，编号分配、用量和成功回执一起回滚。

### Requirement: Receipt lookup without retransmission

服务须支持获授权者按 Namespace、Epoch 和操作身份只读查询回执，无需资源正文。出站数据暂停或显式解除关联时，不确定投递只允许查询回执。回执不可用不能证明投递失败。

#### Scenario: Uncertain result while transfer is blocked

- **WHEN** 具有当前读权限的客户端在解除关联后或迁移期间检查不确定投递
- **THEN** 可按标识查询原回执，不上传资源数据或触发另一次写入。

### Requirement: Recovery Epoch

正常迁移须保留 Epoch。仅当灾难恢复无法证明历史完整时才可为同一 Namespace UUID 创建新唯一 Epoch。恢复须推进至已知正式 Revision 以上并保留全部已验证永久撤销。各设备须显式确认 Epoch 变化后才恢复该来源。发起恢复须有全范围 Namespace Admin Token。

#### Scenario: Archive from before an unknown last publication

- **WHEN** 幸存证据无法确定之前最终 Revision
- **THEN** 恢复使用新 Epoch，即使数字相同，旧 Epoch 请求也无法发布。

#### Scenario: Unsigned recovery

- **WHEN** 全范围 Namespace Admin Token 发起未签名 Namespace 恢复
- **THEN** 不安装签名密钥，各设备保留本机确认的拒绝及有效状态，暂停同步等待各自确认。

### Requirement: Conditional storage recovery

签名修复须分开比较已观察的存储尖端和引用最近可信父项。服务端须原子追加恢复发布、匹配的 Checkpoint 和审计证据，不擦除历史或复用 Revision。存储接受不决定签名信任。

#### Scenario: Invalid candidate occupies the tip

- **WHEN** 全范围 Namespace Admin 提交带必要签名的恢复记录，引用较早可信父项及未变的当前存储尖端
- **THEN** 原子追加恢复记录和审计条目，保留中间历史。

#### Scenario: Concurrent recovery

- **WHEN** 恢复提交前存储尖端变化
- **THEN** 发布前提检查失败，无部分变更，写入者须获取新状态。

### Requirement: Protected revision retention

Sync Server 必须支持实例保留默认值、Namespace 覆盖和存储配额、显式修订固定及按类别清理。须保留当前版本和仍需要的签名版本、尚未解决或显式清除的待审提案、固定修订、精简删除证据、永久撤销及验证信任连续性所需证据。配额不得凌驾于这些保护之上。

#### Scenario: Quota exhausted by protected records

- **WHEN** 允许的清理后普通事务仍将超过 Namespace 配额
- **THEN** 报告配额错误，不部分发布或清理受保护记录。

#### Scenario: Pin survives age limit

- **WHEN** 固定版本达到普通历史上限
- **THEN** 取消固定之前该版本及验证材料保持可用。

#### Scenario: Missing merge base

- **WHEN** 保留策略已移除所请求的普通历史修订
- **THEN** 报告不可用，不将资源表示为已删除。

### Requirement: Reserved emergency capacity

服务须为永久密钥撤销和信任恢复预留有界容量，涵盖必要证据、Checkpoint 和审计写入。普通写入不得使用预留空间。紧急事务持久化失败须告警操作者，拒绝整个事务，绝不确认发布。

#### Scenario: Ordinary quota full

- **WHEN** 普通数据无法增长但获授权的撤销及证据可放入预留空间
- **THEN** 可提交撤销，不驱逐受保护历史。

#### Scenario: Emergency reserve exhausted

- **WHEN** 预留空间也容不下恢复事务
- **THEN** 报告恢复未发布，保留原存储尖端及已有撤销。

### Requirement: Complete migration archives

备份及迁移仅可使用完整留存的 Namespace 归档。服务须要求导入导出使用全范围 Namespace Admin 权限，排除私钥、API 访问秘密、邀请材料及本地设置。导出和导入客户端须在导出及向导入目标传输前分别警告敏感内容并要求显式确认。确认归档不授权未来上传。

#### Scenario: Historical secret and cancelled transfer

- **WHEN** 留存历史含已移除订阅且操作者拒绝导入警告
- **THEN** 目标不收到任何归档数据，包括暂存存储。

#### Scenario: Restricted export

- **WHEN** 受限读取者请求仅迁移可见资源
- **THEN** 服务拒绝选择性迁移，允许的资源导出也不能用于备份导入。

### Requirement: Lightweight administration interface

两个部署目标须提供相同 Web 界面，通过 Token 认证管理 Namespace、配额、邀请、存储、版本、差异及备份。界面仅显示获准操作，服务独立执行权限检查。配置编辑、本地信任、设备批准及签名仍由客户端负责。

#### Scenario: Direct API request from a read-only session

- **WHEN** Read Token 持有者绕过界面提交管理变更
- **THEN** 服务拒绝请求并保留原状态。

#### Scenario: Administrator reviews a proposed change

- **WHEN** Namespace 管理员在服务端检查获准差异
- **THEN** 界面可显示差异，不请求私钥、调用 SSH Agent 或批准变更。

### Requirement: Frozen Namespace after unrecoverable Genesis

全范围 Namespace Admin 须可冻结不可恢复的 Namespace，保留签名模式。冻结须与普通写入串行化，跨重启持久化并保留历史和审计。服务须拒绝修改冻结历史、再次初始化及原地重置信任。获授权者仍可只读检查、查询回执和受保护导出。

#### Scenario: Publication races a freeze

- **WHEN** 冻结在排队写入达到持久提交边界前提交
- **THEN** 拒绝写入，不分配 Revision，重启后授权审核者仍可查看冻结历史。

### Requirement: Conditional Namespace retirement

删除须具备实例 Root 权限、当前清单 ETag 和请求 ID。删除成功后须立即拒绝对该 UUID 的所有访问，保留脱敏重放记录并禁止在本实例复用。冻结历史须继续受保护。

#### Scenario: Deletion races a publication

- **WHEN** 已审核清单快照之后有发布提交
- **THEN** 删除返回 412，保留 Namespace。

#### Scenario: Uncertain deletion result

- **WHEN** 重启后 Root 以相同参数重试已接受的删除
- **THEN** 服务返回 204，不重复清理或披露已删除数据。

#### Scenario: Frozen history

- **WHEN** Root 请求删除冻结的 Namespace
- **THEN** 服务返回 409，保留受保护检查和导出。

#### Scenario: Previously issued credentials

- **WHEN** 删除后读取者、邀请持有者或暂存导入者尝试继续
- **THEN** 服务拒绝访问，其他 Namespace 不受影响。

### Requirement: Conditional host handoff

全范围 Namespace Admin 必须能按已审核清单封存原写入者并有条件激活暂存目标。持久切换身份须绑定 Namespace、Epoch、源与目标地址、最终头部及完整归档摘要。切换期间须保留检查、证据及回执查询。

#### Scenario: Old writer restarts

- **WHEN** 已封存的写入者在目标激活前重启
- **THEN** 拒绝新变更，仍提供已授权的比较证据。

#### Scenario: Inventory changes before sealing

- **WHEN** 待审提案改变而正式头部未推进
- **THEN** 过期封存失败，目标保持未激活。

#### Scenario: Lost activation response

- **WHEN** 授权操作者重试同一已提交切换
- **THEN** 目标返回持久结果，不分配 Revision 或重开来源。

### Requirement: Isolated Epoch staging

仅当前获授权的全范围 Namespace Admin 可暂存或完成延续。服务须计入临时存储、支持过期和取消，并在来源状态未变时原子发布唯一完整且通过验证的代次。

#### Scenario: Interrupted upload

- **WHEN** 发送者重试已存储分段
- **THEN** 相同字节幂等成功，变更字节冲突。

#### Scenario: Incomplete inventory

- **WHEN** 资源或墓碑在各段中缺失或重复
- **THEN** 激活失败，Epoch、Revision 和 Checkpoint 均不推进。

#### Scenario: Expired or unauthorized staging

- **WHEN** 暂存到期或签发者失去权限
- **THEN** 拒绝后续写入，清理不得移除活动历史。

## Detailed contract

### 存储与归档格式

[v1 API](../../../sync/openapi.yaml) 定义各操作的角色和条件。提供请求服务前验证存储模式。签发授权只返回一次持有者秘密。响应不确定时，替换前必须检查签发情况并撤销丢失的凭据。

归档字节采用 UTF-8 NDJSON。每行是含 `section` 和 `record` 的 JCS 对象，以 LF 结束。[字段登记表](#归档记录)为封闭集合。各节按所列键排序，保留序列化证据字符串。每 1,048,576 字节分块，末块可较短，边界可位于 UTF-8 字符内部。清单摘要覆盖含 `namespaceId`、`epoch`、`complete: true` 及有序 `chunks` 的 JCS 对象，各项为原始块的 SHA-256 十六进制摘要。下载的备份将含摘要的清单（`archive`）与按索引排列的标准 base64 `chunks` 配对。

显式指定 UUID 预置会保留空的隔离目标。以目标新全范围 Admin 凭据暂存已确认清单，保留返回的 ETag。上传时重查权限、代次、配额及对应索引摘要。激活要求 If-Match 并连续验证到声明的头部，包括回执、审计、资源索引及拒绝承诺。所有记录和 Revision 下限必须全部应用或全部不应用。清理留下的存根仅为被取代的未签名变更保留前任及访问元数据，不可替代活动内容。存储事务成功不赋予本地信任。

### 归档记录

| 节 | 字段 | 顺序 |
| --- | --- | --- |
| `namespace` | `id,name,epoch,head` | `id` |
| `epoch_parts` | `epoch,part,descriptor,body` | `epoch,part` |
| `publications` | `epoch,revision,commit_id,body,receipt` | `revision` |
| `resources` | `epoch,id,revision,commit_id,change` | `epoch,id` |
| `proposals` | `epoch,id,body,digest,decision` | `epoch,id` |
| `receipts` | `epoch,actor,operation,request,fingerprint,result` | `epoch,actor,operation,request` |
| `genesis_repairs` | `epoch,revision,actor,request,observed,body` | `epoch,revision,actor,request` |
| `pins` | `epoch,revision` | `epoch,revision` |
| `policies` | `retention` | `—` |
| `retired` | `epoch,id` | `epoch,id` |
| `denials` | `epoch,revision,position,digest` | `position` |
| `audit` | `seq,actor,operation,target,recorded` | `seq` |

### 恢复存储

全范围 Admin 须为 Epoch 转换提供观察到的发布 ETag 和请求身份。新 Epoch、发布、
资源索引、回执、配额使用及审计必须在同一事务中提交。旧 Epoch 行按原键保留。
按延续顺序导出发布，在这一条存储谱系内即为 Revision 递增顺序。
不同 Epoch 的独立分支不得按数值比较。查询旧回执时须重查当前授权。
`GET /api/v1/namespaces/{namespaceId}/epochs/{epochId}` 仅返回公开声明、签名封装、
候选及 Checkpoint。

### 停用与删除

`DELETE /api/v1/namespaces/{namespaceId}` 要求使用 Root 清单条目的 `If-Match` 和 UUID
`Idempotency-Key`。缺少条件返回 428。阻断访问后返回 204，冲突重试返回 409。回收后仅保留
UUID、请求 ID、指纹、时间和清理进度。不得重新分配已停用 UUID。

### 切换版本 1

Namespace 的 `/handoff` 资源返回发布 ETag 和阶段。条件 POST 接受 `prepare`、`seal`、`cancel` 或 `release`。对含规范方案字符串和私有随机证明的数组计算 JCS 摘要，将证明绑定到方案。仅在来源封存后公开来源证明，目标取消后公开目标证明。激活在导入事务中消费 `X-Handoff-Seal`。封存来源拒绝普通写入，包括 Root 删除。

### 暂存生命周期

Namespace 的 `/epoch-staging` GET 返回限制和每页最多 128 个描述符，页号从零起。
条件 POST 为单一目标准备 24 小时预留。按索引向子路径 PUT 不可变分段，使用预留 ETag。
DELETE 取消预留。向 `/activate` POST 时重查权限、代次、期限、清单、完整前任覆盖和配额。
仅最终事务暴露预备索引。归档在发布节之前包含已提交分段，排除未提交分段和资源。
