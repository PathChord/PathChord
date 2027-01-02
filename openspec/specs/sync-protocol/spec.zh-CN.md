# 同步协议

[English](spec.md) | **简体中文**

## Purpose

在独立发布的客户端与服务端之间交换版本化资源，保留身份、受限可见性和离线工作。

## Requirements

### Requirement: Portable resource identity and signed representation

HTTPS JSON REST API 必须独立版本化并提供 OpenAPI 定义。客户端对签名 JSON 和摘要输入必须使用 RFC 8785 JCS，保留数组顺序，排除 YAML 表现形式。封装必须区分稳定的 Namespace UUID、Epoch、资源 UUID、配置身份、修订、父项、操作、兼容性及内容。重命名保留 UUID 和历史，不改变本地 YAML 模式。服务端须将应用内容视为不透明数据。

#### Scenario: Reformat without changing content

- **WHEN** 两份 YAML 仅在注释、空白和映射键顺序上不同
- **THEN** 规范化后的资源载荷摘要相同，交换有序路由规则则改变摘要。

#### Scenario: Move with dependent references

- **WHEN** 编辑器在同一同步 Namespace 内跨配置命名空间移动资源并更新依赖方
- **THEN** 提交保留资源 UUID，同时记录移动及引用。

#### Scenario: Unknown resource kind

- **WHEN** 兼容封装包含旧客户端未知的类型
- **THEN** 仍可存储和授权读取，旧客户端报告不支持，不激活、改写或删除内容。

### Requirement: Conditional atomic commits

客户端须独立于服务端修订标识每个离线提交。服务端必须执行条件写入，提交前逐项授权，整批发布或全部不发布，对已接受操作的相同重试保持幂等。客户端须分开保留并发待审提案及签名发布。父项变化须重新协调，签名发布还须重新签署 Checkpoint。

#### Scenario: Failed member

- **WHEN** 批内某项与预期基线冲突或超出调用者范围
- **THEN** 整批成员、删除及 Checkpoint 均不可见。

#### Scenario: Lost response after durable acceptance

- **WHEN** 授权发送者丢失响应后以相同标识和内容重试
- **THEN** 返回原结果，不重复分配修订，复用标识提交不同内容失败。

#### Scenario: Concurrent review

- **WHEN** 两台设备上传同一签名版本的不同未签名替代方案
- **THEN** 两项提案均可审核且不替换签名版本，第三台设备上的授权审核者可接受、拒绝或签署候选项。

### Requirement: Restricted incremental synchronization

API 必须支持条件清单、游标增量、有界分页及通过授权全量比较恢复。须完整返回获授权对象，包括原有引用和必要证明。不得附加隐藏对象的详情、列表或统计。激活前须暂存完整可见组，独立跟踪获取进度、本地接受、激活和可信 Checkpoint。结果缺失不代表删除。

#### Scenario: Partial transaction visibility

- **WHEN** Token 只能读取三资源提交中的两个成员
- **THEN** 客户端可独立验证这两个成员，本地兼容依赖足够时一起应用，否则仅该组等待。

#### Scenario: Cursor lost or permissions changed

- **WHEN** 游标过期或可见范围变化
- **THEN** 客户端重新建立授权基线，不擦除先前应用的资源，不暴露新近禁止访问的历史。

#### Scenario: Interrupted page sequence

- **WHEN** 可见组尚未完整时连接断开
- **THEN** 不激活部分组，重试从持久进度恢复或重复幂等获取。

### Requirement: Compatible revisions and explicit deletion

客户端须按角色 SemVer 和本地审核策略选择最新合格兼容原子组。各成员均须遵守已应用下限、墓碑和永久撤销。恢复内容须以新的前进 Revision 发布。可先在本地手动使用或提交未签名提案，可信重新发布须重新签名。普通删除须显式墓碑。

#### Scenario: Restore under different trust policies

- **WHEN** 用户恢复固定的历史资源
- **THEN** 手动审核的副本可在本地使用或未签名提交，原签名不能授权新修订。

#### Scenario: Compatible predecessor

- **WHEN** 最新修订要求更高运行时版本，合格兼容前任不低于应用下限且中间没有删除
- **THEN** 客户端可选该前任，升级后重新评估。

#### Scenario: Pruned or deleted predecessor

- **WHEN** 历史清理、墓碑或版本下限检查后无合格修订
- **THEN** 客户端说明原因，保留仍有效的本地状态，绝不复活已删除或已撤销的数据。

### Requirement: Stable offline ancestry

客户端首次本地提交时必须在签名前按目标分配资源 UUID。签名基线须支持同一 Namespace 及资源的前序本地提交 ID。发布时须解析既有回执，不改写签名引用。未解决的父项须阻止依赖发布。

#### Scenario: Two signed edits before connectivity

- **WHEN** 客户端离线创建并编辑资源，随后按序发布两项提交
- **THEN** 无中间变化需要协调时，第二项引用第一项本地提交，服务端解析正式父回执，两个签名都不改变。

#### Scenario: Cancelled predecessor

- **WHEN** 用户取消仍有已签名编辑依赖的排队父项
- **THEN** 依赖编辑等待协调，签名祖先关系如有改变，可信发布前须重新签名。

### Requirement: Per-destination commit receipts

多目标推送必须按目标原子提交，分别报告结果，保存成功回执，只重试未解决目标。投递不确定时须按原身份协调。迁移审核期间或解除关联后，该投递仅可查询回执，不得携带正文。取消只影响未发送的工作。

#### Scenario: Mixed push result

- **WHEN** 一个目标接受，一个拒绝权限，另一个超时
- **THEN** 报告部分成功，保留已接受目标，重试前查询不确定的回执，避免重复已接受修订。

### Requirement: Complete visible groups

提交可含多个可独立应用的原子组。激活前客户端须验证各授权组视图完整，不得混用不同组版本的修订绕过兼容检查或静默遗漏可见成员。适用的现有本地依赖可满足授权视图外的引用。

#### Scenario: One incompatible member

- **WHEN** A2 与 B2 同组，仅 B2 不兼容，A1 和 B1 一起仍合格
- **THEN** 保留 A1 和 B1，排除 A2 和 B1 的混搭，可独立应用同一提交的其他合格组。

#### Scenario: No group clears all floors

- **WHEN** 选择兼容前任会使任一已应用成员回退
- **THEN** 保留仍有效的活动组，报告不匹配并在升级后重新评估。

### Requirement: Independent submission and publication identities

不可变 Commit ID 必须标识离线工作及待审提案。仅正式发布成功才获得 Namespace Revision。本地应用提案须以工作副本保留来源和基线，不推进正式或可信下限。Checkpoint 独立标识可信状态。获授权写入者可在未签名 Namespace 显式发布未签名内容，各接收方须手动接受。

#### Scenario: Newer draft applied before earlier proposal approved

- **WHEN** A 和 B 均针对 Revision 12，客户端手动应用 B 后 A 发布为 13
- **THEN** B 不消耗 Revision，客户端评估 13，与已修改工作副本协调，不丢弃 B。

#### Scenario: Proposal rejected without publication

- **WHEN** 已上传提案签名后在发布前被拒绝
- **THEN** 保留独立 Commit ID 和审核历史，正式 Revision 及可信 Checkpoint 不变。

### Requirement: Linear publication and local reconciliation

推送前客户端必须获取变化、本地协调并验证结果，已签名内容或祖先关系有变时重新签名。服务端须原子比较 Epoch 和正式头部，再分配该 Epoch 内严格递增且永不复用的 Revision。正常运行禁止强制推送、服务端合并、分支和改写历史。只有灾难恢复可协调分叉的正式历史。

#### Scenario: Concurrent publishers

- **WHEN** 两个发布者基于 Revision 100 提交，第一个发布 101
- **THEN** 第二个发布失败且不产生变化，须获取 101、本地协调并验证、取得必要签名，再针对当前头部条件发布。

#### Scenario: Lost publication acknowledgement

- **WHEN** 出现更高 Revision 后获授权发布者重复相同的成功发布
- **THEN** 返回原发布回执，不推进头部，不与提案回执混淆。

#### Scenario: Unpublished predecessor no longer available

- **WHEN** 排队链依赖被拒绝或已清理的远程提案
- **THEN** 停止依赖发布，保留原工作和审计历史，允许基于当前正式状态在本地重建，基线缺失时手动审核。

### Requirement: Epoch-scoped formal versions

正式版本必须由 Namespace UUID、唯一 Epoch 和 Revision 组成。仅同一 Namespace 和 Epoch 内可以数值比较。回执、基线、游标和发布前提必须区分 Epoch。旧 Epoch 普通写入即使数字相同也必须失败。

#### Scenario: A late device has a matching number

- **WHEN** Namespace 从 A/100 恢复后发布 B/101，设备随后出示 A/101
- **THEN** 保留两个身份及迟到证据供审核，不视为同版本，也不重放旧写入。

### Requirement: Conditional signed publication

候选 Revision 不得预留编号。签名 Namespace 必须接受未签名提案，正式发布须有 Commit 签名及单独匹配的 Checkpoint 签名。单个事务须一起发布候选 Revision、Checkpoint 和回执，失败不消耗 Revision。必须拒绝普通的独立 Checkpoint 写入。

#### Scenario: Interruption between signature preparation and commit

- **WHEN** 客户端准备候选后停止或事务在持久提交前失败
- **THEN** 两个头部均不推进，基线不变时该候选编号仍可用。

#### Scenario: Concurrent candidate or interrupted response

- **WHEN** 两个写入者准备相同候选，其中一个提交成功但丢失响应
- **THEN** 胜者可查询原子回执，另一方须协调并重新签署 Checkpoint，迟到的独立签名无法改变结果。

### Requirement: Genesis publication boundary

初始化必须要求未签名 Namespace，绑定当前 UUID、Epoch、未签名头部或显式空头部，以及未预留的候选 Revision。首任 Owner 须分别签署初始化和 Genesis 声明。模式及头部比较与单向转换须原子执行。获授权的相同重试须返回原回执。

#### Scenario: First publication in an empty Namespace

- **WHEN** 首任 Owner 和全范围 Namespace Admin 初始化空 Namespace
- **THEN** Genesis 绑定显式空基线，无父 Checkpoint，新 Revision 与签名模式同时可见。

#### Scenario: Competing first Owners

- **WHEN** 两个不同初始化请求针对同一未签名头部
- **THEN** 仅一次转换成功，另一方不能替换 Owner 或消耗 Revision，胜者重试得到已有回执。

#### Scenario: Interruption during initialization

- **WHEN** 全部初始化状态和证据持久化前写入失败
- **THEN** 整个事务回滚，保留未签名模式、原头部和待审提案。

### Requirement: Segmented Epoch continuation

协商后的分段格式须将有序有界分段绑定到单个恢复身份、候选、旧头部和决定摘要。各段声明索引、长度、成员数和摘要。保留原有单请求上限。

#### Scenario: Oversized continuation

- **WHEN** 完整图超过 1,024 个变更或请求字节上限
- **THEN** 支持的客户端可为同一延续暂存有界分段，不拆分激活组。

#### Scenario: Unsupported peer

- **WHEN** 接收方不支持分段恢复
- **THEN** 客户端报告不兼容，不发送部分替代内容或降级签名。

## Detailed contract

### V1 编码与限制

[OpenAPI 模式](../../../sync/openapi.yaml) 定义 `/api/v1` 下的方法、参数、响应、枚举及限制。必须验证 HTTPS。持有者凭据不得进入 URL、共享缓存或日志。私有响应采用 `Cache-Control: no-store`。模式验证前拒绝重复 JSON 键、无效 Unicode 和有损数值。拒绝超过 127 层的嵌套、传输或展开后超过 1,048,576 字节的请求正文，以及超过 2,105,344 字节的变更页。每页至多 100 项。不得为符合上限拆组。

生成小写随机 UUIDv4 标识。Revision 为不超过 9007199254740991 的正整数，零表示空头部，不得回绕。仅在同一 Namespace 及 Epoch 内比较版本。创建的基线为空，其他基线为匹配当前资源的 Revision 或前任 Commit ID。组 ID 将 Commit 分成可独立激活的单元。

### 承诺与证明

结构化摘要均对无末尾换行的 RFC 8785 JCS UTF-8 使用 SHA-256，以小写十六进制编码。内容摘要包括墓碑的 null。按顺序对每项完整规范 Change（含内容摘要及新生成的 16 字节小写十六进制随机数）前置字节 0 后哈希。成对时对字节 1 后依次拼接两个原始 32 字节子摘要做哈希。末尾未配对节点原样提升，单叶即根。对 1–1024 片叶，按零起索引奇偶和计数自底向上核验兄弟节点，跳过未配对层。拒绝多余或缺失的兄弟及超过十步的路径。专用证据 Commit 无普通变更，对仅含该证据一个属性的对象做哈希。

提案回执标识未签名 Commit 声明的摘要。正式回执标识完整发布正文摘要及其 Revision。按主体、操作、Namespace、Epoch 和 Idempotency-Key 处理重试。重放前复查权限，在检查当前已过期的前提之前返回已接受结果。改变输入复用标识返回 409。缺少必需条件返回 428，过期返回 412。游标到期（410）时比较完整授权视图。仅对连接失败、429 和临时 5xx 响应重试，配额耗尽（507）除外。遵守 Retry-After，采用 1 到 60 秒的带抖动指数退避，每周期最多五次尝试。保留未解决工作，优先查询不确定的回执。

### Epoch 延续

仅在历史不完整时允许 `POST /api/v1/namespaces/{namespaceId}/epochs`。
[EpochPublication 模式](../../../sync/openapi.yaml)定义封闭封装。
将 `previousEpoch`、`previousRevision`、`previousDigest` 和 `previousCheckpoint`
绑定到所选存储头部。在 `covered` 中包含该头部，已签名时使用 Checkpoint 摘要，
否则使用发布摘要。各条目均属于所选旧 Epoch。使用全新 UUID，将候选与转换的 Revision
设为最高覆盖 Revision 加一。拒绝重复项、已退役 Epoch 和数值耗尽。

Commit 声明原样包含 `transition`。每个当前资源和墓碑恰好延续一次，保留身份、组、
元数据、内容和摘要。使用新随机数并在 `base` 中引用旧 Commit ID。
活动记录用 `update`，墓碑用 `delete`。计算普通有序 Merkle 根，空图则对仅含
`transition` 属性的 JCS 对象计算摘要。整个延续受普通请求及组限制约束，不允许部分延续。

### 分段延续编码

上传前协商 `epoch-segments-v1`。清单覆盖 1–1,024 个非空分段，每段包含有序 JCS Change 数组，
最多 1,024 项、1,048,576 字节。描述符含从零起的 `index`、规范字节数 `bytes`、成员数 `count`、
SHA-256 摘要 `digest` 和普通 Change 树根 `root`。清单包含 `format`、`segments`、总 `count`、
总 `bytes` 和有序描述符树根 `root`。紧凑 Epoch Commit 携带清单、完整转换和空变更数组。
非分段消息保持原编码。
