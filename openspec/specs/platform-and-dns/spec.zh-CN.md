# PathChord 平台与 DNS 规范

[English](spec.md) | **简体中文**

## Purpose

定义平台监听器行为、显式和透明代理准入、有界 TUN 操作、Windows 系统代理所有权以及独立 DNS 路由，并保持 PathChord Session 和线协议不变。

## Requirements

### Requirement: Platform listener contract

平台适配器必须（SHALL）遵守完整的[详细契约](#detailed-contract)，包括监听器矩阵、schema、有界 TUN 生命周期、来源身份、认证、受保护目标和失败行为。不支持的类型/平台组合必须（SHALL）拒绝，不得静默替换为其他监听器类型。

#### Scenario: Request a TUN listener on FreeBSD

- **WHEN** 配置选择在 FreeBSD 上使用 `tun` 监听器
- **THEN** 平台验证拒绝该不支持的组合，不得启动其他类型的监听器

### Requirement: Independent HTTP requests and credential handling

HTTP 转发必须（SHALL）对每个普通请求独立认证和路由，保留正确且有界的消息 framing，以背压流式传输 body，并按规范过滤凭据和逐跳字段。CONNECT 和 Upgrade 必须（SHALL）仅在相应目标打开或上游握手成功后报告成功。

#### Scenario: Persistent HTTP connection omits later credentials

- **WHEN** 要求认证的 HTTP 监听器在持久连接上收到缺少必需 Basic 凭据的后续请求
- **THEN** 返回 `407 Proxy Authentication Required`，关闭受影响连接，并且不得为该被拒绝请求打开目标 flow

### Requirement: SOCKS authentication and UDP ownership

SOCKS 准入必须（SHALL）执行版本专用认证和命令规则，不得降级。SOCKS5 UDP Association 必须（SHALL）固定允许的来源端点，保留数据报边界，拒绝非零 `FRAG`，并受到所属 TCP 控制连接、资源限制和关停时限的约束。

#### Scenario: Password authentication is required for SOCKS4

- **WHEN** SOCKS4 或 SOCKS4a CONNECT 到达要求密码认证的监听器
- **THEN** 监听器以 reply code 91 拒绝，不得绕过配置的 verifier 或打开目标 flow

#### Scenario: SOCKS5 control connection closes

- **WHEN** 拥有 SOCKS5 UDP Association 的 TCP 控制连接关闭
- **THEN** 取消其 UDP Association，不得继续作为无所有者的 relay 运行

### Requirement: Shared-port mixed dispatch

Mixed 监听器必须（SHALL）为每条 TCP 连接独立识别 HTTP 或 SOCKS，且不得消耗首字节；两个 parser 必须（SHALL）共用配置的监听器身份、凭据、来源限制和策略元数据。无效输入不得（SHALL NOT）转换为直接目标连接。

#### Scenario: Detect SOCKS on a mixed endpoint

- **WHEN** Mixed 监听器收到某条连接的首字节 `0x05`
- **THEN** 选择 SOCKS parser 并保留该字节，同时应用相同的监听器认证和来源限制

### Requirement: Transparent routing ownership and loop prevention

透明适配器必须（SHALL）保留原始目标，在应用前将拥有的路由变更写入 journal，并且只恢复仍匹配所有权记录的对象。受保护控制端点必须（SHALL）绕过拦截；无法避免的环路必须（SHALL）使受影响监听器降级，并以 `LOCAL_POLICY` 拒绝新 flow。

#### Scenario: Journaled route changes before recovery

- **WHEN** 路由恢复遇到预先存在的对象，或不再精确匹配 journal 中所有权元组的对象
- **THEN** 报告所有权冲突，不得删除该对象

### Requirement: Windows proxy restoration and local control

Windows 系统代理变更必须（SHALL）持久记录精确旧值，在禁用、关停或恢复时还原，并发送必需的 WinINet 通知。Windows Named Pipe 必须（SHALL）拒绝远程客户端，并将访问限制为对象所有者、本机 Administrators 和 SYSTEM。Linux 与 FreeBSD 必须（SHALL）以 `UNSUPPORTED_OPERATION` 拒绝激活。

#### Scenario: Recover an interrupted Windows proxy change

- **WHEN** Windows 启动时发现遗留的系统代理恢复 journal
- **THEN** 在接受下一次系统代理 mutation 前恢复已保存的状态，并将恢复失败暴露为类型化结构化 status

### Requirement: Independent DNS routing without bypass

DNS 必须（SHALL）在普通 flow 规则之前应用配置的 `local`、`transit`、`egress` 或 `blocked` 路由，不得隐式回退到其他路由或生成 Fake-IP。端口 53 的 UDP flow 必须（SHALL）在所有结果后仍由 DNS runtime 拥有，并遵守详细的解析器、重试、缓存、限制和错误规则。

#### Scenario: Configured DNS route fails

- **WHEN** 语法有效的端口 53 UDP 查询遭遇解析器超时、不可用、容量或协议失败
- **THEN** DNS runtime 返回保留原请求标识符的 `SERVFAIL`，不得将 flow 委托给普通 UDP opener 或其他路由

#### Scenario: Local DNS response requires TCP retry

- **WHEN** local DNS adapter 收到带 `TC=1` 的有效 UDP 响应
- **THEN** 使用 DNS TCP 对同一个 upstream 重试，不得改变配置的路由

### Requirement: Android VPN admission and DNS

每个活动 VPN 中 Android SHALL 仅准入一个由系统提供设备的 TUN 监听器，并在激活前拒绝其他监听器类型或多个 TUN 监听器。Android SHALL 应用已校验的地址、MTU、IPv4 和 IPv6 路由以及 DNS 设置，通过有界 TUN 数据流处理 TCP 和 UDP，按现有 DNS 策略处理接管的 DNS。接管所有应用、允许列表和排除列表 SHALL 互斥。

#### Scenario: Invalid capture scope

- **WHEN** 同时提供两种列表、无法解析所选应用包或允许列表为空
- **THEN** 激活失败，不扩大为接管所有应用。

#### Scenario: Dual-stack application traffic

- **WHEN** 纳入与排除的应用发送 IPv4 和 IPv6 的 TCP、UDP 和 DNS 流量
- **THEN** 只有纳入范围的流量进入 Ingress。被阻止的 DNS 请求获得策略规定的结果，不发起回退查询。

### Requirement: Protected Android outbound traffic

Ingress SHALL 防止任何出站连接或数据报被 VPN 再次接管，包括直连转发、Path、Transit 传输、引导解析和上游 DNS、探测、订阅与重试。首次使用前 SHALL 确保成功排除 VPN 并完成必要的网络绑定。失败时 SHALL 中止该次尝试，不进行未受保护的重试或隐式直连回退。

#### Scenario: Protection fails on a retry

- **WHEN** 替换传输时套接字保护失败
- **THEN** 连接或发送任何数据报前关闭该套接字，并提供脱敏的失败诊断。

### Requirement: Physical network selection for Android Paths

Android SHALL 默认跟随系统选择，并提供独立于 Transit 选择的冷备用、热备用和双网聚合。物理网络切换时 SHALL 保留 VPN 和 TUN reactor，使用新套接字和 DNS 前绑定到合规网络，并退役过期绑定。Android SHALL NOT 重新分配已连接的套接字，也不得仅因默认网络改变就重启整个 Ingress。

#### Scenario: System default moves to cellular

- **WHEN** Android 选择蜂窝网络作为默认网络且策略允许使用
- **THEN** 新流量可以使用蜂窝网络，无需申请第二个网络，客户端报告相应用量。

#### Scenario: Cold standby loses Wi-Fi

- **WHEN** 原本可用的 Wi-Fi 消失
- **THEN** 在 Wi-Fi 合规可用期间客户端没有发起蜂窝流量，只有此时才可请求已获同意且策略允许的蜂窝回退。

#### Scenario: No ready Path survives

- **WHEN** 替换 Path 就绪前最后一条 Path 失效
- **THEN** 只有另行协商且满足条件的挂起才允许恢复原 Session，否则关闭该 Session，替代 Session 使用新的 SessionID。

#### Scenario: Concurrent networks lose Wi-Fi

- **WHEN** 聚合模式中的 Session 仍有合规蜂窝 Path 存活
- **THEN** 存活的 Path 可继续承载已有业务，失效的 Path 被退役，恢复 Wi-Fi 时使用新的套接字。

#### Scenario: Wi-Fi returns during standby failover

- **WHEN** 首选网络恢复稳定并且其替换 Path 已就绪
- **THEN** 两个方向都切回 Wi-Fi，临时蜂窝数据 Path 被退役，只有热备用模式可以保留受限的备用 Path。

#### Scenario: An outdated callback races a prohibited network

- **WHEN** 解析或绑定过程中策略禁止漫游或网络消失
- **THEN** Ingress 丢弃过期结果，关闭受影响的套接字，在该网络上不再发起新流量，包括后台探测和 DNS。

### Requirement: Android flow ownership and DNS evidence

在支持的系统上，Android 设备分流 SHALL 使用原始套接字元组查询 TCP 和 UDP 连接归属。身份不可用时 SHALL NOT 匹配应用条件。接管的 DNS SHALL 保持独立的 DNS 策略处理。域名提示 SHALL 受当前运行实例、容量和记录有效期限制。

#### Scenario: Shared or unknown owner

- **WHEN** 无法确定归属或识别出的 UID 包含规则外的可见包
- **THEN** 应用条件不匹配

#### Scenario: DNS evidence is ambiguous or absent

- **WHEN** 目标 IP 没有唯一且仍有效的关联主机名
- **THEN** 域名条件不匹配，不虚构名称

### Requirement: Verified proxy effect for an interactive user

Windows 桌面激活 SHALL 要求验证交互用户归属匹配且监听器符合条件。客户端 SHALL 分别报告已验证的作用范围与监听器就绪状态，并保留原所有者的日志恢复能力。不支持激活的平台 SHALL 在有监听器时提供可复制的地址，并隐藏或禁用激活操作。

#### Scenario: Service account mismatch

- **WHEN** 连接的 Windows 服务与桌面用户使用不同账号
- **THEN** 桌面激活不可用，显示原因，尝试激活不会更改代理设置

#### Scenario: Restoration failure

- **WHEN** 无法恢复操作系统设置
- **THEN** 客户端持续显示恢复状态，在恢复成功前禁止再次激活

#### Scenario: Unsupported operating system

- **WHEN** Linux 或 FreeBSD 仅支持手动配置监听器
- **THEN** 客户端说明需要手动配置，不提供可操作的系统代理开关

### Requirement: Owner evidence and recovery

系统代理读取 SHALL 区分 `owner_scope`、`activation_available` 和 `effect_verified`。活动 Windows 账号和管道会话 SHALL 在本地验证。API SHALL 省略 SID、账号名和进程标识。恢复 SHALL 要求与首次变更前记录的账号完全匹配。

#### Scenario: Missing restoration owner

- **WHEN** Windows 恢复日志缺少所有者绑定
- **THEN** 恢复保留日志，报告失败并禁止重新激活，不写入当前账号的设置

### Requirement: Policy-equivalent managed forwarding

托管 Ingress 必须限定 LAN 接口、来源、地址族和协议，保留外部标记、本机投递和受保护端点绕行。两种后端必须支持可确定的来源和目标 CIDR、GeoIP 网段、传输协议和端口的内核 Direct。只有按有序策略和全部必要检查确定为 Direct 的流量才能绕过监听器，其他符合接管条件的流量必须保留原目标并交给 TPROXY。

#### Scenario: Monitoring delivery

- **WHEN** 管理员查看托管监听器统计
- **THEN** Ingress 必须按监听器提供 Direct 和接管的聚合计数。

#### Scenario: Direct LAN traffic

- **WHEN** 首条决定性规则要求转发的 UDP 123 端口流量直连，且全部必要检查通过
- **THEN** 报文按主机正常路径转发，不设置接管标记或创建用户态关联。

#### Scenario: Earlier policy may win

- **WHEN** 前置域名规则可能在 GeoIP Direct 规则之前要求代理
- **THEN** 内核将流量交给 Ingress 判断。

#### Scenario: Policy publication

- **WHEN** 策略或地理数据更新
- **THEN** 新流量使用同一个完整版本，已有 TCP 连接和活动 UDP 关联保持投递路径直至到期或关闭。

## Detailed contract

本文档定义平台专用监听器契约以及[配置 schema](../configuration-schema/spec.zh-CN.md)引用的独立 DNS
策略。平台适配器在 Linux、Windows、FreeBSD 和 Android 上提供相同的策略上下文和失败类别。
物理网络的选择独立于 Transit Proxy。Path 用途和 Session 恢复各自依赖对应的协商能力。

### 平台矩阵

| 监听器类型 | Linux | Windows | FreeBSD | Android | 地址语义 |
|---|---|---|---|---|---|
| `http` | 必须支持 | 必须支持 | 必须支持 | 必须不支持 | 显式 HTTP 主机名或地址 |
| `socks5` | 必须支持 | 必须支持 | 必须支持 | 必须不支持 | 显式 SOCKS4/4a/5 主机名或地址 |
| `mixed` | 必须支持 | 必须支持 | 必须支持 | 必须不支持 | 在一个 TCP 监听器上接收 HTTP 和 SOCKS |
| `tproxy` | 必须支持 | 必须不支持 | 必须不支持 | 必须不支持 | 透明 TCP/UDP IP 流 |
| `redirect` | 必须支持 | 必须不支持 | 必须不支持 | 必须不支持 | 透明 TCP 流 |
| `tun` | 可以支持 | 必须支持 | 必须不支持 | 必须支持 | 通过 TUN 适配器传输的 IP 包 |

不支持的类型/平台组合属于配置错误。平台适配器必须将不可用监听器报告为类型化本地失败，
不得静默替换为另一种监听器类型。
HTTP/SOCKS 要求包括三个独立部署平台上的普通 HTTP 转发、HTTP CONNECT、SOCKS4/4a/5 CONNECT 和 SOCKS5
UDP ASSOCIATE。FreeBSD v1 支持显式 `http`、`socks5` 和 `mixed` 监听器类型。`socks` 是 `socks5` 的输入别名；
规范化配置和序列化均使用 `socks5`。该名称不限制可接受的 SOCKS 协议版本。

### 通用监听器 schema

每个监听器使用以下结构：

```yaml
apiVersion: pathchord.io/v1
kind: Listener
metadata:
  name: lan-socks
spec:
  type: socks5
  platform: linux
  bind: 0.0.0.0:1080
  allowedSources: [192.168.1.0/24]
  flowTags: [interactive]
  processMetadata:
    executable: true
    user: true
    group: true
  authentication:
    mode: required
    credentialsRef: lan-socks-users
```

`metadata.name` 是唯一资源名。`spec.type` 为矩阵中的一种类型，`spec.platform` 为 `linux`、`windows`、`freebsd` 或 `any`
（默认 `any`）。显式平台必须与实际主机匹配。`any` 选择实际主机对应的矩阵列，不得绕过类型/平台验证。
`bind` 是套接字地址，对 `http`、`socks5`、`mixed`、`tproxy` 和 `redirect` 必填；对 `tun`
禁止。系统代理集成由仅限 Windows 的控制面开关管理，不增加 Listener 类型。`spec.allowedSources` 是最多 256 个 CIDR 的列表；回环绑定默认只允许本机，
显式非回环监听器的空列表表示“所有来源地址”。非回环绑定应当使用显式列表。

`spec.flowTags` 是可选的、最多 256 个有界标识符集合。静态 tags 会复制到该监听器接收的每个
TCP 或 UDP flow，并可用于 `FlowMatch.flowTags`；它们不会从协议头推断，也不会在 flow 期间改变。
每个 tag 使用其他配置 tag 相同的标识符语法。`spec.processMetadata` 是可选对象，字段
`executable`、`user` 和 `group` 均为布尔值；空对象无效。所选平台 provider 可能只返回被请求的
事实。缺失、权限不足或平台不支持的进程数据表示 unknown，绝不会隐式匹配进程规则。进程发现必须
有界、只读，且不得执行 shell 命令。FreeBSD 监听器在原生进程发现不可用时遵循同样的 unknown 值语义。

以下是 `spec.authentication` 片段，不是独立资源对象。认证可以是标量 `disabled`，也可以是映射：

```yaml
authentication:
  mode: required # disabled | required
  credentialsRef: listener-users
```

`mode: required` 时必须提供 `credentialsRef`；该引用只能通过本地秘密存储解析，绝不能通过 data
Path 发送或由控制 API 返回。监听器认证独立于 Ingress 到 Egress 的 TLS 认证。认证失败属于
`LOCAL_POLICY`，且必须只关闭或拒绝受影响的本地连接。

可选的 `processMetadata` 块请求进程可执行文件、用户或进程组元数据用于策略求值。缺失元数据
表示 unknown；不得从日志行伪造，也不得因此隐式放行。

### HTTP 和 SOCKS 监听器

HTTP 和 SOCKS 监听器终止本地代理协议，并将显式主机名、地址候选和端口交给策略求值。由于请求
携带主机名，它们可以按主机名路由。协议握手失败、请求头或目标格式错误、未支持命令或监听器认证
失败必须返回适配器的正常本地错误，且不得为被拒绝的请求创建 Session 或目标连接。无效 body framing
可能在目标 flow 打开之后才被发现；此时必须使受影响的 flow 失败并关闭受影响的连接，不得要求在
打开前完整缓冲 body。来源身份必须是已接受 socket 的对端；`X-Forwarded-For` 及其他由客户端编写的
转发头不得替换该身份。

普通 HTTP 转发、HTTP CONNECT 和 SOCKS4/4a/5 CONNECT 使用 TCP Stream 契约。SOCKS5 UDP ASSOCIATE
使用 UDP Association 契约并保留数据报边界。监听器必须保留原始主机名，即使同时解析了本地候选
地址；不得仅为绕过配置的 DNS 路由而解析名称。

#### HTTP 请求路由与 framing

HTTP 监听器接受 HTTP/1.0 和 HTTP/1.1 请求。CONNECT 使用带显式非零端口的 authority target。
普通转发必须使用包含有效主机名或 IP 字面量的 absolute-form `http://` URI；省略端口时使用 80。
目标不得包含用户信息或 fragment。必须拒绝 origin-form target 和 absolute-form `https://` URI；
HTTPS 使用 CONNECT。适配器必须从同一个 URI authority 派生策略目标和转发的 `Host`，将 target
转换为保留 path 和 query 的 origin-form，并独立地将每个普通请求交给 TCP flow opener 和策略求值。
客户端持久连接不得将后续请求绑定到第一个请求的目标、Session 或 Egress。

包括请求行在内的每个请求头部块上限为 16 KiB。普通请求最多接受 128 个头字段。必须拒绝无效
framing、冲突的 `Content-Length` 值、格式错误的目标和超出头部限制的请求。普通请求同时携带
`Content-Length` 和有效 `Transfer-Encoding` 时必须使用 transfer coding；适配器必须移除
`Content-Length`，不得原样转发两个字段。该响应之后必须关闭客户端连接，不得再接受该连接中的
另一个流水线请求。维护中的 HTTP 消息 codec 必须解析并重新编码请求和响应的
framing（包括 chunked body），而不是将客户端连接的剩余字节当作一个无界请求。body 必须通过背压
进行流式传输；上传和响应不得要求完整缓冲 body。上游提前响应不得导致未完成的上传死锁，也不得把
未读请求字节当作后续请求。

HTTP/1.1 连接支持顺序请求，除非连接 token 或消息 framing 要求关闭。HTTP/1.0 请求在响应后关闭。
必须识别 `Proxy-Connection` token 以兼容客户端；token 名称不区分大小写，`close` 禁止复用。
每个响应必须完成消息 body，之后才能分发下一个请求。重定向响应必须保持其语义并返回客户端；
代理不得主动跟随重定向。

#### HTTP 认证与头字段处理

要求认证的 HTTP 监听器对每个请求只接受一个 `Proxy-Authorization: Basic` 头，包括持久连接上的
每个请求。解码值必须是非空的 `username:password` 对，并由 `credentialsRef` 解析出的监听器专属
verifier 校验；成功后，已验证 username 成为该请求的认证身份。凭据缺失、重复、格式错误或被拒绝时，
必须返回带 Basic `Proxy-Authenticate` challenge 的 `407 Proxy Authentication Required`，并关闭
受影响的连接。

转发的普通请求头和响应头必须移除代理凭据和逐跳字段，包括 `Proxy-Authorization`、
`Proxy-Authenticate`、`Proxy-Connection`、`Connection`、由 `Connection` token 指定的字段、
`Keep-Alive`、`TE`、`Trailer`、`Transfer-Encoding` 和 `Upgrade`。下一跳所需的消息 framing 头必须
由 HTTP codec 生成。原始 `Trailer` 声明必须替换为只包含允许 trailer 字段名称的声明；该集合为空时
必须移除声明。trailer 声明和 trailer frame 都必须剥除代理凭据、认证、framing、逐跳字段和由
`Connection` 指定的字段。`Digest`、`X-Checksum` 等安全的端到端 trailer 必须保留。在普通头部块中，
源服务器的 `Authorization` 等端到端字段应当保留，除非被显式指定为逐跳字段。两个适配器都不得
记录、列入清单或返回凭据值。

Upgrade 请求在移除代理凭据和其他逐跳字段后，只保留已验证升级握手所需的字段。适配器必须转发
真实的上游响应。客户端可以提供升级协议列表；上游 `101` 选择其中一个已提供的协议属于有效选择。
只有收到有效上游 `101 Switching Protocols` 后，才能切换到双向字节隧道，并保留
两个方向中已经缓冲的字节。被拒绝的升级保持为 HTTP 响应。CONNECT 同样只能在选定 TCP flow 打开
成功后返回成功；目标或策略失败不得产生成功响应。

格式错误请求返回 `400 Bad Request`；头部超限可以返回 `400 Bad Request` 或
`431 Request Header Fields Too Large`。策略拒绝返回 `403 Forbidden`；认证失败返回
`407 Proxy Authentication Required`；目标或传输失败返回 `502 Bad Gateway`；路由、Session 或
资源预算不可用时返回 `503 Service Unavailable`。响应头已经发送后，适配器不得再发出第二个响应；
后续 framing 或传输失败必须关闭受影响的连接。

#### SOCKS 版本与认证

规范名称为 `socks5` 的监听器在配置的 TCP socket 上接受 SOCKS4、SOCKS4a 和 SOCKS5。SOCKS4/4a
只支持 CONNECT。SOCKS4 地址为 IPv4；非零 `X` 的 `0.0.0.X` 选择 SOCKS4a，并要求后续域名。
user ID 和域名均以 NUL 终止，且各自最多 255 字节。空域名或零目标端口无效。未验证的 user ID
不得成为已认证身份。SOCKS4/4a 不携带密码；监听器要求认证时，必须以 reply code 91 拒绝，
不得降级或绕过配置的 verifier。只有选定目标 flow 打开成功后才能以 reply code 90 返回成功。
BIND 和其他不支持的命令使用 reply code 91。

SOCKS5 支持使用 IPv4、IPv6 或域名目标的 CONNECT 和 UDP ASSOCIATE。要求认证的监听器必须选择
username/password 方法；只有同一个监听器专属 verifier 同时接受两个字段时协商才能成功。客户端
没有可接受的方法时返回 `0xff`；BIND 和其他不支持的命令返回 reply code `0x07`。SOCKS5 认证失败
必须关闭连接，且不得打开目标 flow。

#### SOCKS5 UDP 生命周期

SOCKS5 UDP relay 只接受来自 TCP 控制连接对端 IP 地址的数据报。UDP ASSOCIATE 请求中有效的非零
客户端端口会立即固定精确来源端点；否则，第一个被接受的数据报会为该 Association 的剩余生命周期
固定来源端点。来自任何其他端点的数据报都必须拒绝。RFC 1928 的 reserved 字段和 `FRAG` 字段都
必须为零。非零 `FRAG` 必须被明确拒绝；PathChord 不重组 SOCKS5 UDP 分片。

并发客户端数量、每客户端目标 Association 数量、每目标队列和 Association 空闲时间都必须有界。
目标 UDP flow 完成或失败时必须移除该目标 Association，使后续数据报可以为同一目标打开新 flow。
关闭 TCP 控制连接必须取消其 UDP Association。关停操作必须在配置的关停超时内取消并 join 控制
任务和目标任务。

#### Mixed 监听器分流

`mixed` 监听器绑定一个 TCP 端点，并对每条接收的连接独立识别协议。首字节为 `0x04` 或
`0x05` 时选择 SOCKS，其他字节进入 HTTP parser。识别不得消耗该字节，也不得丢失已缓冲的
请求或应用数据。选中的 parser 遵循前述 HTTP 和 SOCKS 契约。非法输入不得回退为直接目标连接。
等待某客户端的首字节或握手不得阻塞其他客户端准入；取消操作必须关闭等待中的客户端。

`protocols` 默认值为 `[tcp, udp]`。TCP 必须启用；`[tcp]` 禁用 SOCKS5 UDP ASSOCIATE。
HTTP 和所有 SOCKS 版本共用配置的 Listener ID、凭据、来源限制、flow tags 和进程元数据策略。
要求认证时，按识别的协议使用 HTTP Basic 或 SOCKS5 username/password；SOCKS4/4a 必须继续拒绝。
协议选择不得绕过认证或创建不同的 Listener 身份。SOCKS5 UDP 使用 UDP ASSOCIATE 协商的 relay
端点；TCP 端口不接收原始 UDP 数据报，也不进行 UDP 协议识别。

```yaml
apiVersion: pathchord.io/v1
kind: Listener
metadata:
  name: local-mixed
spec:
  type: mixed
  platform: any
  bind: 127.0.0.1:7890
  protocols: [tcp, udp]
  authentication: disabled
```

Windows 系统代理选择可以引用 mixed 监听器，并为共享端点应用 HTTP 代理设置；SOCKS 客户端
可以显式使用同一个 TCP 地址。

#### 兼容性参考

参考行为基于稳定版 sing-box 的
[HTTP 选项](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/docs/configuration/inbound/http.md)
和 [SOCKS 选项](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/docs/configuration/inbound/socks.md)，
以及其固定 sing 依赖中的
[HTTP handler](https://github.com/SagerNet/sing/blob/5dc452e537bf75c5c51c54c8c4a4be1d19d85c4f/protocol/http/handshake.go)
和 [SOCKS handler](https://github.com/SagerNet/sing/blob/5dc452e537bf75c5c51c54c8c4a4be1d19d85c4f/protocol/socks/handshake.go)。
PathChord 的认证、来源身份、framing 和失败行为以本节要求为准。
[mixed 入站](https://github.com/SagerNet/sing-box/blob/c005f35300ce76427dc285481ec5695f5b179cd2/docs/configuration/inbound/mixed.md)
是同端口 HTTP/SOCKS 准入的参考。TLS 终止属于独立监听器功能，不改变本契约。

### Linux 透明监听器

#### TPROXY

```yaml
apiVersion: pathchord.io/v1
kind: Listener
metadata:
  name: lan-tproxy
spec:
  type: tproxy
  platform: linux
  bind: 0.0.0.0:15001
  allowedSources: [192.168.1.0/24]
  mark: 0x1
  routeTable: 100
  protocols: [tcp, udp]
```

`mark` 是无符号 32 位包标记，`routeTable` 是 `1..=4294967295` 的整数；两者对 `tproxy` 都必填。
适配器保留原始目标地址和端口，并使用内核透明套接字元数据。TCP 和 UDP 按 `protocols` 独立准入，
默认值为 `[tcp, udp]`。

启用 `spec.kernelRouting` 时，TC 仅标记来源与协议候选。nftables 在重组和目的地址转换后复核接管范围和有序策略。临时标记不得授予 Direct 权限，路由前必须清除或替换。UDP 53 必须交由 DNS 策略处理。监听器列表的 `kernel_routing.direct_packets` 和 `kernel_routing.intercepted_packets` 统计当前表的报文数。以下打标说明适用于默认未托管模式。

可选的 `spec.backend: ebpf` 选择 Linux TC classifier 后端。它要求 `platform: linux`、ingress
`spec.interface` 和非空的 `allowedSources`。classifier 为该接口进入的 TCP/UDP 数据包设置标记，
再由现有策略路由和透明 listener 负责交付。它不会替代原目标提取、UDP association 管理、受保护
端点检查或用户态 Path/Session runtime。该后端是显式开关；嵌入的 BPF 对象、`bpftool`、`tc` 或
所需内核特权不可用时必须返回类型化平台诊断。普通 `tproxy` 仍是回退配置。

当 PathChord 管理策略路由时，IPv4 和 IPv6 必须使用专用的规则优先级、路由协议和路由表所有权组合。
添加规则或路由之前，必须对四个目标槽位制作快照并原子写入恢复 journal。恢复时只能删除仍与 journal
中的 mark、路由表、优先级、协议、地址族、本地路由和 loopback 设备完全一致的对象；已变化或预先存在的
对象属于所有权冲突，绝不能删除。

#### REDIRECT

```yaml
apiVersion: pathchord.io/v1
kind: Listener
metadata:
  name: lan-redirect
spec:
  type: redirect
  platform: linux
  bind: 0.0.0.0:15002
  allowedSources: [192.168.1.0/24]
  protocols: [tcp]
```

`redirect` 仅支持 TCP，必须从平台套接字元数据取得原始目标。如果原始目标不可用，连接以
`LOCAL_POLICY` 失败；适配器不得把监听器地址当作目标。

透明监听器不执行域名路由。仅含 IP 的流按照地址、端口、协议和可用进程元数据匹配。如果策略
要求缺失的主机名，则条件不匹配。

### Windows TUN 和系统代理控制面开关

系统代理是 Windows 的控制面开关，不是 Listener 类型。启用时必须按 ID 指定现有 HTTP 或 SOCKS Listener：

```text
POST /api/v1/system-proxy/enable
{"listener_id":"local-http"}
```

Linux 和 FreeBSD 对启用和关闭都必须返回 `UNSUPPORTED_OPERATION`。Windows 必须拒绝缺失、未知、TUN、TPROXY、REDIRECT 或其他
不兼容的 Listener 引用。关闭时不得修改环境变量或操作系统代理设置。Windows 必须将引用的 Listener
应用到 `HTTP_PROXY`、`HTTPS_PROXY` 和 `ALL_PROXY` 环境变量（在支持时也设置对应的小写别名）以及 Windows
操作系统代理配置，并在关闭或退出时恢复之前的精确值。所选 Listener 和当前效果必须
可通过控制面 status 和结构化事件查看。Linux 和 FreeBSD 用户必须通过普通 Listener 资源和控制面查询查看可用监听器；
在修改任何值之前，适配器必须以原子方式持久化恢复 journal，记录旧值是否存在、注册表类型和原始字节。
正常关闭只有在所有值恢复完成后才能删除 journal。启动时必须先恢复遗留 journal，之后才能接受下一次
系统代理修改，从而避免进程在应用与关闭之间退出时永久改变代理状态。
应用或恢复后，适配器必须触发 WinINet 设置变更和刷新通知。只写入注册表但未成功通知时，必须报告
类型化平台失败并回滚修改。
Windows 本地控制 Named Pipe 必须拒绝远程客户端。其 DACL 只能向创建对象的所有者、本机
Administrators 和 SYSTEM 授予完全访问权限；不得依赖权限过宽的默认 Named Pipe 安全描述符。
Linux 和 FreeBSD 的 `system_proxy.get` 响应必须返回 `enabled: false` 和 `platform_effect: unsupported`，
两个平台均不得暴露系统代理激活状态。Linux 和 FreeBSD 的本地控制使用 Unix domain socket。

```yaml
apiVersion: pathchord.io/v1
kind: Listener
metadata:
  name: windows-tun
spec:
  type: tun
  platform: windows
  interface: PathChord
  address: 198.18.0.1/30
  mtu: 1500
  protocols: [tcp, udp]
```

`tun.interface` 是适配器名称，`tun.address` 是 IPv4 或 IPv6 前缀，`tun.mtu` 在 `576..=65535`
范围内（默认 `1500`）。TUN 监听器接收 IP 包，并通过相同策略上下文暴露 TCP/UDP 流；不支持的
IP 协议被拒绝，因为任意 IP 隧道不在协议范围内。

一个 reactor 独占用户态 TCP/IP `Interface`、socket 集合和计时器。TCP Listener 在接受连接后立即
补充；每条已接受 Stream 通过普通 TCP flow opener 连接，使用有界缓冲，并保持正确的 FIN、半关闭、
reset 和空闲超时语义。UDP Association 逐个保留 datagram 边界并使用普通 UDP flow opener。包队列、
socket 缓冲、flow 数量和 Association 数量均有界。受保护目标在创建 socket 前被拒绝，关闭时会关闭
flow channel 并 join 所有受监督任务。

Windows 代理设置恢复失败必须作为类型化平台健康错误出现在结构化状态中，不得只写入日志。

### Android VPN 与物理网络

Android 选择矩阵中的 Android 列，使用 `spec.platform: any`。应用要求一个
`tun` 监听器，`protocols` 包含 `tcp` 和 `udp`。接口名仅为逻辑标识。
`address` 必须为 `198.18.0.1/30`，`mtu` 为 `1500`。
宿主同时配置 `fd00:7063::1/126`、两族默认路由以及虚拟 DNS 地址
`198.18.0.2` 和 `fd00:7063::2`。接管的 UDP 53 流量适用下文的 DNS 策略。
宿主自身始终排除，其他应用仅按一种接管范围接入。应用列表变更需要替换 VPN，
仅切换物理网络时 MUST 保留 VPN、TUN 和 Session 所有者。Android 不提供系统代理开关。

网络请求只接受符合策略的非 VPN 网络。出站套接字在连接或发送首个数据报前
MUST 成功调用 `VpnService.protect` 并绑定所选 `Network`。系统解析必须限定到同一网络。
网络丢失、重新出现或计费属性变化时，必须废弃无效的网络代次。
延迟到达的回调、绑定操作和解析结果 MUST 重新检查代次。
禁止把存活的套接字改绑到另一网络。宿主 MUST 将所用的底层网络集合通知系统。

| 模式 | 有合规 Wi-Fi 时 | Wi-Fi 丢失时 |
|---|---|---|
| `system` | 仅跟随系统选出的合规默认网络 | 跟随合规的新默认网络，可能是蜂窝网络 |
| `cold` | 不为蜂窝网络发起额外请求、连接、DNS、探测或保活 | 此时才可请求允许的蜂窝回退 |
| `hot` | 默认每个 Egress Session 最多一条受限的蜂窝备用 Path，仅承载必要维护 | 须显式提升备用 Path 才可承载业务 |
| `aggregate` | 在策略允许的 Wi-Fi 和蜂窝 Path 间调度业务 | 经仍合规的存活 Path 继续业务 |

两种备用模式都须在 Wi-Fi 恢复稳定后回切。条件允许时先建立就绪替换 Path，
再退役临时蜂窝业务 Path。已撤销的权限或已耗尽的额度优先于连接连续性。
若无合规网络则等待，不进行隐式直连回退。禁止对直连或普通 Proxy 保证原套接字连续性。

### 环路防护和受保护目标

每个平台适配器必须绕过自身透明拦截，至少包括：

- Ingress Unix socket 或 Named Pipe 以及 Web Gateway 监听器；
- 配置的 Transit Proxy 端点；
- 配置的 Egress 端点；
- 配置的 DNS 上游端点；
- 维护这些连接所需的平台控制流量。

绕过集合由已发布的静态和动态快照派生，并与快照原子替换。规则不能把受保护的控制流量重新
路由回同一 Ingress。如果无法排除端点而不形成环路，受影响监听器进入 `degraded`，新流以
`LOCAL_POLICY` 失败；现有控制连接不得静默改道。

### DNS 配置

DNS 是独立策略，不创建 Fake-IP 映射。schema 如下：

```yaml
apiVersion: pathchord.io/v1
kind: DNSPolicy
metadata:
  name: default-dns
spec:
  defaultRoute: local # local | transit | egress | blocked
  local:
    servers: [192.168.1.1:53, "[2001:db8::53]:53"]
  transit:
    proxySelector: {tags: [dns]}
    servers: [1.1.1.1:53]
  egress:
    egressSelector: {labels: {region: jp}}
    servers: ["[2606:4700:4700::1111]:53"]
  blockedResponse: refused # nxdomain | refused | servfail
  timeoutSeconds: 5
  maxInflight: 1024
  cache:
    enabled: true
    maxEntries: 100000
    maxTtlSeconds: 86400
```

`defaultRoute` 默认 `local`。路由为 `local` 时必须提供 `local.servers`；每个端点在未指定端口
时使用 53。路由为 `transit` 时必须提供 `transit.proxySelector` 和 `transit.servers`；路由为
`egress` 时必须提供 `egress.egressSelector` 和 `egress.servers`。这些 server endpoint 始终是
DNS 目标，选定路由只决定如何到达它们。`blockedResponse` 默认 `refused`。`timeoutSeconds` 范围 `1..=60`，
默认 `5`；`maxInflight` 范围 `1..=100000`，默认 `1024`；缓存 `maxEntries` 范围 `0..=1000000`，
默认 `100000`，`maxTtlSeconds` 范围 `1..=604800`，默认 `86400`。缓存仅作参考，不能覆盖硬性
阻止路由。

local adapter 先发送 UDP；有效响应带 `TC=1` 时，MUST 对同一个 upstream 使用 DNS TCP 重试，
并且重试期间 MUST NOT 改变路由。正缓存生存期取 answer 的最小 TTL。只有包含 SOA 时才缓存
`NXDOMAIN` 和空 `NOERROR` 负响应，生存期取 SOA 记录 TTL 与 SOA MINIMUM 的较小值。所有缓存
生存期受 `maxTtlSeconds` 限制；零 TTL 和带签名响应不得复用。

四种路由语义如下：

| 路由 | 行为 |
|---|---|
| `local` | 将 DNS 查询发送给配置的本地解析器 |
| `transit` | 通过一个准入的 Transit Proxy 发送查询；不创建 Egress Session |
| `egress` | 通过选定的 Egress Session 及其 DNS 策略发送查询 |
| `blocked` | 不发送查询；返回 `blockedResponse` |

在任何普通流规则之前先按 DNS 策略匹配查询。路由失败返回类型化 DNS 失败（`timeout`、
`unavailable` 或 `blocked`），不得静默回退到另一条路由。Schema 版本 1 没有隐式 DNS 回退；
只尝试已配置的路由。

目标端口为 53 的每个 UDP flow 都必须先进入 DNS runtime，再进入普通 UDP flow opener；无论该 flow
来自 SOCKS5 UDP ASSOCIATE、TPROXY 还是 TUN 都相同。阻止策略响应必须按配置原样返回。语法有效的
查询被接受后，解析器超时、不可用、容量耗尽或协议失败必须生成保留请求标识符的 DNS `SERVFAIL`
响应。格式错误的 DNS 查询以类型化协议错误终止受影响的 UDP flow。端口 53 的 flow 在任何 DNS
结果之后都不得委托给普通 UDP opener；非 53 端口 flow 正常通过该 opener。

### 主机名和地址候选

对于 HTTP/SOCKS 请求以及 `STREAM_OPEN`/`UDP_OPEN`，如果提供原始主机名必须保留。解析出的地址
候选是可选的，并按照选定 Egress 的 DNS 策略尝试；要求远程解析的策略不会被候选地址覆盖。既无
主机名也无地址候选的请求无效。端口 0 无效。

DNS 响应绝不生成 Fake-IP 地址。需要字面 IP 的调用方必须显式提供，否则得到类型化解析失败。
IPv4/IPv6 选择考虑能力：选定监听器、Transit Proxy 或 Egress 不支持的地址族会被跳过，所有候选
耗尽时返回 `TARGET_FAILURE`。

### 重载和失败行为

监听器绑定/路由设置和 DNS 路由拓扑属于启动字段，变更需要重启。解析器健康、缓存内容、订阅节点
和运行时路由可用性属于动态观测，可以在不替换静态监听器配置的情况下更新。

监听器失去平台资源时停止接受新连接并报告 `degraded`；现有 Session 按正常故障规则继续。DNS
路由或解析器不可用不会改变已配置路由。所有限制必须在分配前执行；资源耗尽返回类型化本地/资源
错误，而不是静默丢弃 TCP 字节或创建未跟踪流。

应用到 `HTTP_PROXY`、`HTTPS_PROXY` 和 `ALL_PROXY` 环境变量（在支持时也设置对应的小写别名）以及 Windows
操作系统代理配置，并在关闭或退出时恢复之前的精确值。

### Android 归属识别限制

应用归属条件要求 Android API 29 或更高版本。DNS 证据最多保留 4096 个 IP 地址，每个地址最多四个名称，有效期不超过 DNS TTL 和 300 秒。

### 交互用户代理核验

显式本地 `system_proxy.get` 核验调用者和服务所有者。`activation_available` 要求
交互用户匹配、具有 `system_proxy:write` 且没有恢复失败。激活还需要符合条件的监听器。
`effect_verified` 要求所有者匹配且已验证实际生效的设置。监听器就绪或早先写入成功
均不能证明当前效果。后台轮询不能代替所有者核验。日志缺少所有者或所有者不匹配时，
禁止写入恢复设置和重新激活，保留日志供原所有者恢复。
