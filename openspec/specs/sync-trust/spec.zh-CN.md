# 同步信任

[English](spec.md) | **简体中文**

## Purpose

定义离线设备上的客户端如何验证可选管理签名、管理员继任和可信发布历史。

## Requirements

### Requirement: Local trust establishment

客户端必须允许 Namespace 无限期保持未签名并显式在本地批准未签名数据。每台设备须通过独立确认在本地核验初始 Owner 和可选 Recovery Key 指纹。服务凭据、邀请和首次接触均不得建立签名权限。本地接受不得代替其他设备批准变更。

#### Scenario: Existing unsigned source gains an Owner

- **WHEN** 服务器为原未签名来源公布新 Owner
- **THEN** 每个客户端在独立确认指纹前继续手动审核。

### Requirement: Initial signing authority

只有全范围 Namespace Admin Token 加上首任 Owner 对初始化 Commit 和 Genesis Checkpoint 的签名才可启用签名。Genesis 必须绑定 Namespace、Epoch、此前未签名头部或显式空状态、候选 Revision 及拟议信任根，不含父 Checkpoint。每台设备须独立验证证据并确认指纹。禁止原地降级。

#### Scenario: Existing devices confirm independently

- **WHEN** 一台设备确认 Genesis，另一台推迟
- **THEN** 后者保留有效配置、授权及拒绝，可手动审核未签名数据，不自动信任拟议根。

#### Scenario: Downgrade through administration or restore

- **WHEN** 操作者尝试以未签名映像覆盖已签名 Namespace 或用管理凭据关闭签名
- **THEN** 拒绝转换，已签名历史保持权威。

### Requirement: Progressive review of legacy resources

Genesis 必须保留原配置、授权、永久拒绝、待审提案和未签名历史，不赋予这些资源任何批准。客户端须支持以后通过新签名发布逐项或批量批准，不改写先前记录。

#### Scenario: Partial endorsement after initialization

- **WHEN** Genesis 紧随 Revision 100，Owner 随后只签署五十项资源中的两项
- **THEN** 仅审核过的两项在通过本地检查后获得签名批准，其他旧条目保持未签名，待审提案仍可审核。

### Requirement: Initial evidence failure

客户端须区分未提交尝试、缺失证据、等待本地确认及已提交 Genesis 验证失败。失败时须维持有效本地运行，暂停相关自动决定。无可信父项时，普通 Checkpoint 修复不得替换根。单个客户端报告不得触发自动冻结 Namespace。

#### Scenario: Confirmation deferred or evidence temporarily unavailable

- **WHEN** 受邀设备未确认指纹或无法获取所需链路
- **THEN** 暂缓自动接受，不宣告原 Genesis 无效，不重新初始化 Namespace，也不冻结其他设备。

#### Scenario: Committed Genesis has no valid first Owner signature

- **WHEN** 结构上已接受的初始化在任一必需声明上授权失败，且无可信父项
- **THEN** 客户端保留证据和有效本地状态，暂停相关同步，要求恢复原证据，不回退到未签名模式。

### Requirement: Minimal public trust evidence

所有有效 Namespace 读取者必须不受普通选择器限制，取得验证 Genesis、权限变更、Checkpoint 连续性及适用永久撤销所需的最少公开证据。证据不得含无关资源详情、私密材料及管理注释。客户端须独立验证连续性，有缺口时暂缓相关自动决定。

#### Scenario: No ordinary resources after Owner rotation

- **WHEN** 没有匹配普通对象的后来读取者在 Owner 轮换后验证永久撤销目录
- **THEN** 无需列出被排除对象即可获取必要的初始及继任证据，仍须在本地确认初始根。

### Requirement: Administrator succession and recovery

已签名 Namespace 必须有一个 Owner、零或多个 Admin 和至多一个独立 Recovery Key。Owner 可执行普通管理、变更 Admin 成员、轮换 Owner 并初次委托恢复。Admin 权限涵盖范围内的普通配置和设备决定。Genesis 后每次权限转换须有前任可信权限的证明。

#### Scenario: Owner rotates without recovery

- **WHEN** 当前 Owner 签署普通继任转换
- **THEN** 新 Owner 接任，恢复绑定不变。

### Requirement: Independent recovery authority

已绑定 Recovery Key 对其移除或替换有最终决定权，可替换 Owner 并保留或清空全部 Admin。单凭恢复权限不得批准普通变更。

#### Scenario: Stolen Owner key attempts to remove recovery

- **WHEN** Owner 未经已绑定 Recovery Key 同意即签署移除
- **THEN** 客户端拒绝操作并保留恢复绑定。

#### Scenario: Recovery retains administrators

- **WHEN** 经验证的恢复替换 Owner 并选择保留 Admin
- **THEN** 前任 Owner 失去签名权限，已有 Admin 和设备授权保留。

#### Scenario: Admin attempts elevation through a checkpoint

- **WHEN** 可信 Admin 在无有效继任证明时签署授予自身 Owner 权限的 Checkpoint
- **THEN** 即使 Checkpoint 签名验证通过，客户端也拒绝转换。

### Requirement: Management signing and review

客户端必须使用 SSHSIG 并区分提交与 Checkpoint 用途。签名客户端须支持 OpenSSH 生成、含加密密钥的导入及兼容 SSH Agent 签名。默认 Ed25519，接受 ECDSA P-256、P-384、P-521 及 RSA SHA-256 或 SHA-512。导入 RSA 至少 2048 位，生成至少 3072 位，拒绝 DSA 和 SHA-1 签名。

#### Scenario: Undersized RSA import

- **WHEN** 用户导入 1024 位 RSA 私钥
- **THEN** 客户端在签名前拒绝该密钥。

### Requirement: Explicit approval for signing

自动签名须按来源和类型默认关闭，仅限用户直接编辑的普通配置。身份及权限变更始终须显式批准签名。

#### Scenario: Remote change arrives at a signing client

- **WHEN** 待处理变更来自其他设备、外部 API、合并、文件监视器或后台刷新
- **THEN** 即使相应普通资源类型已启用自动签名，也不得自动签名。

#### Scenario: Agent declines review batch

- **WHEN** 选定 Agent 拒绝批量签名请求
- **THEN** 整批保持待处理，不切换签名者或按已批准发布。

### Requirement: Selective verification of signed batches

签名提交必须绑定 Namespace、Epoch、提交身份和规范变更的 Merkle 根，涵盖资源身份、基线、操作、兼容性和内容。客户端须用包含证明及获授权签名独立验证可见变更，无需隐藏名称或内容。

#### Scenario: Batch member substitution

- **WHEN** 服务器更改已签名成员的兼容性元数据
- **THEN** 客户端拒绝其包含证明。

### Requirement: Independent signature evaluation

每项必需声明须独立具备一个覆盖该操作的有效授权签名。附加失败签名不得否决有效批准。客户端须分别诊断未知和无效签名，不得把验证失败静默降级为未签名数据。签名封装须区分版本、用途、签名者和算法，支持多签名及独立的生成和历史验证策略。

#### Scenario: Restricted reader verifies a batch member

- **WHEN** 读取者可访问签名批次中的一个成员
- **THEN** 通过兄弟摘要对照签名根验证该成员，拒绝替换的操作或载荷。

#### Scenario: Extra invalid signature

- **WHEN** 一个签名以充分权限覆盖操作，另一个失败
- **THEN** 失败签名产生诊断，不否决有效批准。

#### Scenario: Invalid signature alone

- **WHEN** 批次只有失败签名
- **THEN** 不能走未签名接受流程。

#### Scenario: Valid approvals with invalid extras

- **WHEN** Commit 和 Checkpoint 均有有效授权签名，其中任一另含无效或未知签名
- **THEN** 客户端报告附加签名并继续正常处理。

#### Scenario: Only one statement is approved

- **WHEN** Commit 或 Checkpoint 之一无有效授权签名，另一项通过
- **THEN** 客户端暂停相关自动接受及发布，保留最近验证状态，拒绝未签名回退。

### Requirement: Linear trusted checkpoints

客户端须持久化最近验证的 Checkpoint，自接受的邀请基线或本地历史验证连续性。可信 Checkpoint 必须绑定 Namespace、Epoch、候选 Revision、父摘要、资源承诺、权限状态及撤销目录版本和承诺。签名发布须比较已观察的尖端并原子提交两项声明。除 Genesis 外，客户端必须独立验证可信父项。

#### Scenario: History rollback after restart

- **WHEN** 设备重新打开同一 Namespace，服务端 Checkpoint 更旧
- **THEN** 拒绝替换本地持久基线。

### Requirement: Checkpoint enforcement

客户端须独立于 Checkpoint 发布验证操作权限并拒绝回滚。无效 Checkpoint 或不兼容历史须暂停相关自动发布与应用并报告异常。未签名来源保留版本检查和人工审核。本地服务无需周期性重签或服务器租约。

#### Scenario: Concurrent checkpoint publication

- **WHEN** 发布前另一授权签名者推进父项
- **THEN** 竞争发布者获取新尖端，将冲突交给审核，重试前重新签署 Checkpoint。

#### Scenario: Previously accepted branch disappears

- **WHEN** 重启的客户端收到有效但冲突的签名分支
- **THEN** 保留可信基线，报告分叉并暂停自动应用。

### Requirement: Signing key compromise

客户端须区分移除与泄露。移除须保留既有授权及可验证的移除前历史。泄露须永久拒绝该密钥的新批准，保留已应用配置和授权并标记待审，阻止自动应用受影响的待处理变更，保留永久设备撤销。须报告受影响记录，支持批量审核、重签或撤回，包括 Owner 恢复之后。

#### Scenario: Backdated approval

- **WHEN** 被移除签名者的批准仅有较早时间戳，无先前接受的可信证据
- **THEN** 客户端拒绝自动按历史接受。

#### Scenario: Compromised Owner replaced

- **WHEN** Owner 泄露后执行恢复
- **THEN** 客户端报告相关变更供审核，不撤销永久拒绝，也不自动禁用所有设备。

### Requirement: Invitation continuity

有已验证 Checkpoint 的邀请客户端须包含最近已知基线。接收者须区分缺失或未经验证的证据与独立验证基线。仅兑换不得建立信任。

#### Scenario: Older invitation after local progress

- **WHEN** 邀请中的 Checkpoint 早于接收方本地已验证历史
- **THEN** 保留较新的已验证基线并拒绝由此导致的回退。

### Requirement: Explicit recovery of checkpoint history

签名恢复须有全范围 Namespace 管理权限及获授权签名。须一起发布新 Revision 和 Checkpoint，指明最近可信父项，单独比较观察到的存储尖端。服务端须保留异常历史及审计记录。客户端恢复运行前须独立验证恢复。有效分叉须显式灾难恢复，不自动按时间或版本偏好选择。

#### Scenario: Invalid stored successor

- **WHEN** Checkpoint 101 可信，存储的 Revision 102 签名验证失败
- **THEN** 暂停该历史的自动发布与应用，已有可信运行继续，管理员可引用异常并延伸可信 101，无需信任 102。

#### Scenario: Recovery races another write

- **WHEN** 追加审核过的恢复记录前存储尖端发生变化
- **THEN** 服务拒绝过期追加，保留证据，管理员重试前审核新尖端。

#### Scenario: Divergent signed histories

- **WHEN** 竞争的有效分支版本高于本地已接受分支
- **THEN** 客户端要求显式选择，保留本地下限和永久拒绝，验证连续性和权限后才恢复。

### Requirement: Disaster recovery across accepted histories

签名分叉须由具备全范围 Namespace Admin 权限及签名批准者显式执行灾难恢复。操作者须在本地协调，保留证据及范围内所有已验证拒绝，在已知 Revision 之上发布。签名决定须标识所选历史及覆盖的头部。其他历史上的设备须验证其已接受头部被覆盖并本地确认后才能恢复。

#### Scenario: Devices previously accepted different branches

- **WHEN** 两台设备分别接受 102-A 和 102-B，管理员选择 A
- **THEN** 恢复版本高于双方历史，保留双方已验证拒绝，第二台设备须验证显式覆盖 B 并本地确认后才能恢复。

#### Scenario: Unknown divergent head discovered late

- **WHEN** 设备持有恢复决定未涵盖的已验证分叉头部
- **THEN** 即使提供更高 Revision，仍保留基线和待处理变更，继续暂停等待进一步恢复。

### Requirement: Unsigned disaster recovery

只有全范围 Namespace Admin Token 持有者可在没有签名 Checkpoint 时发起未签名恢复。各设备须独立审核恢复依据、先前版本、所选数据和差异后再恢复。须保留本地永久拒绝，不得安装 Owner 或管理员密钥、自动授权对端或降级已签名 Namespace。

#### Scenario: Two devices manually accepted different histories

- **WHEN** 一台设备确认未签名恢复，另一台拒绝
- **THEN** 前者恢复未签名运行，后者保留有效本地状态并暂停该来源，两者均不获得签名根。

#### Scenario: Unconfirmed withdrawal from another device

- **WHEN** 未签名恢复含此前未知的撤销报告
- **THEN** 接收方请求手动审核，执行本机已确认的永久拒绝，要求显式确认任何 Epoch 切换。

### Requirement: Whole-continuation approval

签名分段恢复的 Commit 和 Checkpoint 批准均须绑定完整有序承诺及已审核决定。各设备恢复前须独立验证连续性、拒绝覆盖及显式确认。受限证明只披露获准叶子和必要承诺。

#### Scenario: Substitution after review

- **WHEN** 签名后分段被重排或替换
- **THEN** 即使替换分段自身摘要有效也拒绝验证。

#### Scenario: Restricted device

- **WHEN** 读取者只能看到一个延续成员
- **THEN** 可以对照签名承诺核验成员，无需隐藏资源名称和载荷。

#### Scenario: Unsigned continuation

- **WHEN** 设备收到未签名的分段恢复
- **THEN** 须人工审核且不安装签名权限。

## Detailed contract

### SSHSIG 声明登记表

对[规范编码](../sync-protocol/spec.zh-CN.md#detailed-contract)使用 SSHSIG 哈希 `sha256`。签名封装携带版本 1、格式 `sshsig`、用途、密钥 ID、算法、哈希及文本封装签名。每项声明至多保留 32 个封装。按已验证转换时的权限核验历史，独立于当前生成策略。仅凭时间戳不能确定该顺序。

| SSHSIG 命名空间 | 签名输入 |
| --- | --- |
| `pathchord-sync-commit-v1` | `version=1`, `hash=sha256`, `namespaceId`, `epoch`, `commitId`, `count`, `root` 及适用的单个证据字段（若有） |
| `pathchord-sync-checkpoint-v1` | 仅排除 `signatures` 的完整 Checkpoint。其摘要标识下一可信父项。 |

### Epoch 批准

`decisionDigest` 绑定本地恢复方案，包括候选、原 Genesis（若有）、所选和覆盖的头部、
拒绝集合、目录承诺，以及协调后的状态和差异的摘要。验证方须将完整转换与独立准备的方案比对。
已签名转换须在所选前任权限下具备两种 SSHSIG 用途的签名，覆盖配置和设备。
记录决定前核验父项、状态、权限及撤销承诺。未签名转换须使用空签名列表和空 Checkpoint。
每台设备切换前须确认精确的方案摘要。确认或验证失败时保留原 Epoch 及全部本地拒绝。

### 分段承诺

对 JCS 数组使用 SHA-256。叶子哈希输入为 `["epoch-segment-v1", descriptor]`，
父项输入为含小写十六进制子摘要的 `["epoch-pair-v1", left, right]`，未配对节点原样提升。
两层均须核验精确兄弟数量。签名根为 `["epoch-continuation-v1", manifest, transition]` 的摘要。
Checkpoint 绑定相同根，Commit 声明包含清单和总成员数。
