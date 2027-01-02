# PathChord 部署与本地操作

[English](spec.md) | **简体中文**

## Purpose

定义 Ingress 和 Egress 的服务启动、配置选择、平台前提条件、显式身份登记、私有凭据、受保护管理接口及关停行为。

设置命令和示例见[部署使用指南](../../../docs/guides/deployment.zh-CN.md)。

下文中的守护进程包、文件系统布局、服务账号、独立管理端点和 CLI 启动规则适用于独立部署。
Android 应用使用前台 VPN 服务的所有权规则，并遵守相同的显式信任和登记要求。

## Requirements

### Requirement: Independent service processes and explicit proxy operation

独立部署的 Ingress 和 Egress SHALL 通过独立服务调用运行，各自使用角色专用可执行文件，拥有独立进程和本地管理端点。`pathchordctl` SHALL 是两者的管理客户端。普通显式 HTTP/SOCKS 代理操作 SHALL NOT 要求流量拦截或 TUN 权限。监听器协议行为 SHALL 遵循[平台契约](../platform-and-dns/spec.zh-CN.md#http-和-socks-监听器)。

#### Scenario: Dedicated service executable selection

- **WHEN** 软件包启动 Ingress 或 Egress 服务
- **THEN** 它直接调用对应的 `pathchord-ingressd` 或 `pathchord-egressd`，不通过共享服务子命令选择角色。

#### Scenario: Ordinary local proxy setup

- **WHEN** 使用随项目提供的直接路由 Mixed 监听器示例
- **THEN** 监听器在 `127.0.0.1:7890` 提供 HTTP 和 SOCKS，限制为回环访问，且不需要流量拦截或 TUN 权限。

#### Scenario: Unix local control endpoint defaults

- **WHEN** 普通 Unix 账号启动 Ingress，且没有显式指定控制 socket
- **THEN** 运行目录可用时端点为 `$XDG_RUNTIME_DIR/pathchord/ingress.sock`，否则为 `~/.config/pathchord/ingress.sock`；root 和软件包服务账号使用 `/run/pathchord/ingress.sock`，并在启动前创建运行目录。Ingress 配置默认位于对应的 `ingress` 目录。

#### Scenario: Explicit enrollment socket selection

- **WHEN** 登记客户端选择控制端点
- **THEN** `pathchordctl enroll` 默认使用对应的本地 `egress.sock` 端点，显式指定的 socket 优先；该端点属于 Egress 服务所在机器。Egress 配置默认位于对应的 `egress` 目录。

### Requirement: Role-specific service artifact boundaries

Ingress 服务可执行文件 SHALL 包含其声明的本地监听器、Transit Proxy、订阅、DNS 和透明/TUN 平台行为。Egress 服务可执行文件 SHALL 提供认证的 Path/Session 转发、TCP/UDP 目标连接、授权和全局资源保护，且不要求 Ingress listener、Transit Proxy、订阅、TUN 或 eBPF 运行时组件。

#### Scenario: Egress starts without Ingress platform privileges

- **WHEN** Egress 在没有 TUN 访问权且没有 `CAP_NET_ADMIN` 或 `CAP_NET_RAW` 的主机上启动
- **THEN** 它可以绑定配置的 Path listener、打开授权库，并在普通目标转发前提满足时接受已显式登记的 Ingress Session。

#### Scenario: Dedicated management client

- **WHEN** 操作者使用 `pathchordctl` 查询状态或执行登记
- **THEN** 客户端连接选定的本地控制端点而不启动任一服务，并保留版本化 control envelope 和代次检查。

### Requirement: Single-role package deployment

原生软件包 SHALL 只选择一个角色。Unix 服务包 SHALL 使用本机不可登录的 `pathchord` 账号。相反角色的服务包 SHALL 互斥。角色替换 SHALL 显式执行，软件包生命周期操作 SHALL 保留操作者的配置、身份和授权数据。

#### Scenario: Selected role package payload

- **WHEN** 操作者安装原生角色软件包
- **THEN** 软件包提供所选守护进程和 CLI，不含相反角色，支持桌面的 Windows 和 Linux Ingress 目标随包提供 GUI，无需另装桌面包。

#### Scenario: Optional Windows service

- **WHEN** 操作者按默认选项安装 Windows Ingress
- **THEN** 仅为当前用户安装，不提权也不注册系统服务。显式选择服务时需要提权，并注册手动启动的服务。

#### Scenario: Portable archive selection

- **WHEN** 针对一种操作系统和 CPU 架构发布便携压缩包
- **THEN** 包含两个对应的守护进程、一个共享 CLI、许可证以及受支持的 GUI。解压不会将任何角色注册为服务。

#### Scenario: Opposite role package conflict

- **WHEN** 一个角色的软件包已经安装，操作者尝试安装相反角色
- **THEN** 安装在修改服务注册、配置、私有状态或控制端点前被拒绝；切换角色需要显式移除并替换。

#### Scenario: Single-role Unix service identity

- **WHEN** Unix 角色软件包准备服务身份和私有路径
- **THEN** 所选服务以本机不可登录的 `pathchord` 账号运行，只创建其角色目录，私有文件和控制端点拒绝未授权本地访问。

#### Scenario: Role package lifecycle preserves private state

- **WHEN** 所选角色软件包升级、回滚或移除
- **THEN** 保留操作者配置、身份和授权数据，不隐式启用另一个角色，也不把保留的身份数据自动用作另一个角色的身份。

### Requirement: Single-role container operation

每个官方 Linux 镜像 SHALL 提供所选角色的守护进程和 `pathchordctl`，默认启动该守护进程，且不包含另一角色的守护进程或操作者的机密信息。标准 Egress 配置和显式代理 Ingress 配置 SHALL 使用不可登录的 `pathchord` 账号运行，移除全部 Linux capabilities，不挂载宿主机设备，也不启用特权模式。

#### Scenario: Separate roles share a Docker host

- **WHEN** 两个角色使用各自独立的存储，在同一宿主机上按标准配置运行
- **THEN** 这两个角色分别通过 `/run/pathchord` 下各自的 Unix socket 接受本地管理，默认均不对外发布管理端点。

#### Scenario: Egress serves both target transports

- **WHEN** 已登记的 Ingress 通过已发布的 TCP Path 监听器连接
- **THEN** Egress 无需发布 UDP Path 端口即可转发面向目标的 TCP 和 UDP 流量。

### Requirement: Persistent container identity and state

官方配置 SHALL 支持从 `/etc/pathchord/<role>` 读取只读资源，将角色的私有状态持久化到 `/var/lib/pathchord/<role>`，并在启动时重新创建临时控制 socket。创建身份 SHALL 要求操作者显式执行操作。私密材料 SHALL 保存在资源图之外。

#### Scenario: Replace a container with retained mounts

- **WHEN** 操作者使用兼容的资源和保留的状态重建任一角色的容器
- **THEN** 该角色的身份指纹保持不变，Egress 保留授权和撤销记录，Ingress 能复用凭据和已持久化的订阅数据。

#### Scenario: Required key is unavailable

- **WHEN** 配置的身份缺失、不可读或无效
- **THEN** 启动失败并给出不含私密材料的诊断信息，守护进程既不生成替代密钥，也不信任未知对端。

### Requirement: Container network profiles

官方 Ingress 配置 SHALL 区分桥接网络的 TCP 端口发布、用于 SOCKS5 UDP 的 Linux 宿主机网络和显式启用的透明接管。各配置 SHALL 保留监听器访问控制和受保护端点绕行机制，包过滤规则仍由管理员管理。

#### Scenario: Explicit proxy over a bridge

- **WHEN** 客户端使用默认发布的 HTTP、SOCKS5 或 mixed TCP 监听器
- **THEN** 宿主机只绑定回环地址，容器内的监听器限制允许的来源或要求认证。

#### Scenario: Reachable SOCKS5 datagram relay

- **WHEN** 获准的本地客户端在 Linux 宿主机网络模式下协商 UDP ASSOCIATE
- **THEN** 返回的中继端点在关联存续期间接受该客户端的数据报，无需固定的 UDP 端口映射。

#### Scenario: Selected application shares the Ingress network namespace

- **WHEN** 选定的应用使用 TUN 配置
- **THEN** 接管范围仅限于该网络命名空间，受保护的连接绕过拦截，其他容器和宿主机的路由保持不变。

#### Scenario: Gateway setup or cleanup

- **WHEN** 宿主机网关配置缺少必要权限，或网关安装自有路由后停止
- **THEN** 缺少前提条件时初始化明确失败，清理时仅移除仍与所有权日志匹配的对象，保留管理员的规则和路由。

### Requirement: Multi-platform image release channels

每个角色 SHALL 有可独立拉取的 GHCR 镜像，支持 `linux/amd64` 和 `linux/arm64`。已发布的精确版本标签 SHALL 始终指向原始内容。滚动标签 SHALL 仅指向通过验证的构建。

#### Scenario: Stable release promotion

- **WHEN** 稳定版本的两个角色在两个平台上均通过发布检查
- **THEN** 各精确版本标签指向对应的多平台镜像，次版本标签指向该系列最新的稳定补丁版本，`latest` 指向所有系列中最新的稳定版本。

#### Scenario: Development or failed build

- **WHEN** 发布流程处理主分支构建、预发布版本或不完整的发布
- **THEN** 稳定版别名保持不变，只有成功的主分支构建才能推进 `edge`。

### Requirement: Explicit configuration-source precedence

独立部署的 Ingress SHALL 遵循[配置来源契约](../configuration-schema/spec.zh-CN.md#配置来源)，优先选择命令行，其次环境变量，最后账号默认值。递归载入的 YAML/YML/JSON 文件 SHALL 组成一张资源图统一验证；重载 SHALL 原子替换完整有效资源图，并在失败时保留旧图。私有凭据、密钥 JSON 和服务数据 SHALL 保持在该资源树之外。

#### Scenario: Command line overrides the environment

- **WHEN** 已设置 `PATHCHORD_CONFIG_DIR`，且 Ingress 通过显式 `--config` 文件启动
- **THEN** 选择命令行文件作为配置来源。

#### Scenario: Account configuration defaults

- **WHEN** 既没有选择命令行来源，也没有选择配置环境变量
- **THEN** Ingress 为普通账号加载 `~/.config/pathchord/ingress`，为软件包服务账号加载 `/etc/pathchord/ingress`；Egress 使用对应的 `egress` 目录。

#### Scenario: Source options conflict

- **WHEN** 同时提供 `--config`/`-c` 和 `--config-dir`/`-C`，或在没有命令行来源时设置多个非空配置环境变量
- **THEN** 来源选择失败，不合并相互竞争的配置来源。

#### Scenario: Reload candidate is invalid

- **WHEN** 变化后的资源树不能组成有效的完整资源图
- **THEN** 运行中的服务保留先前资源图。

### Requirement: Privileged setup preserves routing ownership

独立部署的透明和 TUN 操作 SHALL 遵循[平台契约](../platform-and-dns/spec.zh-CN.md)，要求创建 socket/设备及管理自身路由所需的权限。管理员的 packet-filter 规则和主机路由 SHALL 与 PathChord 记录在 journal 中的策略路由区分；清理 SHALL 仅删除仍与 journal 匹配的对象。受保护端点 SHALL 旁路接管，FreeBSD SHALL 拒绝透明和 TUN 监听器。

#### Scenario: Transparent route no longer matches its journal

- **WHEN** 清理时策略路由对象不再与 PathChord 所有权 journal 匹配
- **THEN** PathChord 不删除该对象。

#### Scenario: Administrator configures transparent packet delivery

- **WHEN** 管理员拥有的 packet-filter 规则把流量发送到 Linux TPROXY 监听器
- **THEN** 这些规则使用该监听器的 bind 地址、mark 和策略路由表；服务要求 root 或等效的透明 socket 与网络管理能力，例如 `CAP_NET_ADMIN` 和 `CAP_NET_RAW`。

#### Scenario: Optional eBPF backend prerequisites

- **WHEN** Linux 监听器选择 `backend: ebpf`
- **THEN** 构建要求 `clang`，运行要求 `bpftool`、`tc`、BPF/BTF 内核支持、网络管理权限、显式选定的 ingress 接口及 `allowedSources`；普通 TPROXY 后端是缺少这些能力的主机可显式选择的替代方案。

### Requirement: Explicit identities and Egress enrollment

每个服务 SHALL 在本地保留其私有身份，密钥生成 SHALL 只打印公钥指纹。Egress 登记 SHALL 绑定 Ingress 公钥指纹、规范 Egress 身份和期望授权代次。跨机器操作 SHALL 使用可达 Egress 地址，并保留显式核验的密钥与规范 Egress ID。更改 Transit 传输 SHALL 保留端到端 TLS 和登记语义。

#### Scenario: Enrollment after the initial authorization generation

- **WHEN** 操作者在授权数据库初始代次之后修改授权
- **THEN** 登记使用观测到的代次，不假定代次为 0。

#### Scenario: UDP capability follows the selected route

- **WHEN** UDP 使用经过认证的 Egress 路由
- **THEN** 它要求 Egress UDP 能力及 TCP Transit Path；普通第三方 UDP 路由还要求所选节点具有原生 UDP 支持，具体由[Transit 适配器契约](../transit-proxies/spec.zh-CN.md#udp-路由边界)定义。

### Requirement: Private credentials and protected service lifecycle

监听器和节点秘密 SHALL 是 `IngressService.spec.credentialsDir` 下以不透明 `credentialsRef` 值命名的私有 JSON 文档，且 SHALL NOT 提交到仓库。本地控制 SHALL 使用 Unix 所有权/权限或 Windows Named Pipe ACL。显式启用的 Web Gateway SHALL 共用[控制服务](../ingress-control-plane/spec.zh-CN.md)的认证和 capability 边界。服务 SHALL 负责清理任务/连接，并在重载时报告仅启动时配置变更所需的重启。

#### Scenario: Required listener credentials meet SOCKS4

- **WHEN** 监听器要求包含 `username` 和 `password` 的 Basic 或 SOCKS5 凭据文档，且客户端尝试 SOCKS4 或 SOCKS4a
- **THEN** 监听器拒绝连接，不绕过必需凭据。

#### Scenario: Prometheus retains management authorization

- **WHEN** 通过显式启用的 Web Gateway 请求 `/metrics`
- **THEN** 请求与管理指标查询使用相同的 bearer 认证、Origin 检查和 `metrics:read` capability；配置的 `spec.web.tokenFile` 提供 bearer token。

#### Scenario: Service shutdown

- **WHEN** 服务收到 Ctrl-C 或 Unix 上的 SIGTERM
- **THEN** 它关停自己拥有的任务和连接。

#### Scenario: Startup-only configuration change

- **WHEN** 重载报告身份、监听器拓扑或其他仅启动时配置变更需要重启
- **THEN** 必须重启服务才能应用该变更；其他持久配置变更遵循重载契约。

### Requirement: Dedicated management client

`pathchordctl` 必须为 Ingress 和 Egress 提供面向资源的本地管理界面。标准查询使用
`get` 和 `describe`，授权变更归入 `enroll`。过渡期间继续接受已有状态和授权命令。
客户端保留版本化的控制信封、操作者能力和代次检查。

#### Scenario: Canonical status command

- **WHEN** 操作者运行 `pathchordctl get status`，未指定角色或 socket 覆写
- **THEN** 客户端向自动发现的 Ingress 端点发送状态请求，并按所选格式输出

#### Scenario: Compatibility status command

- **WHEN** 操作者运行 `pathchordctl status`
- **THEN** 客户端执行与 `pathchordctl get status` 相同的操作和端点选择

#### Scenario: Enrollment resource commands

- **WHEN** 操作者查询授权或执行 `enroll` 变更
- **THEN** 客户端使用本地 Egress 授权端点，保留已有授权操作和代次前置条件，并按所选格式输出

#### Scenario: Enrollment resolves omitted arguments

- **WHEN** Egress 授权变更省略预期代次，或 `enroll add` 省略 Egress ID
- **THEN** 客户端从所选 Egress 端点读取省略值并向同一端点发送变更。代次冲突会报告当前代次，由操作者重新发起

#### Scenario: Confirm destructive authorization changes

- **WHEN** 操作者撤销或删除授权
- **THEN** 客户端在发送请求前要求交互确认或显式传入 `--yes`

#### Scenario: Configure an enrolled peer on Ingress

- **WHEN** Ingress 操作者使用 `config create` 或 `config patch` 配置已核验的 Egress ID、公钥指纹和可达端点
- **THEN** 客户端校验完整 Ingress 资源图，更新本地受管 `Egress` YAML，并在拓扑变化时提示重启。通过 Egress 管理接口写入授权

#### Scenario: Select the other local service

- **WHEN** 操作者在状态、诊断或诊断导出命令前后指定全局 `--role egress`
- **THEN** 客户端发现 Egress 端点，所有状态别名使用相同的选择。显式指定 socket 仍跳过发现，若端点与显式指定的角色不符则失败。

### Requirement: Actionable terminal views

客户端必须按用途组织帮助，说明命令、选项、默认值和适用角色，提供示例，并支持离线运行
`version` 和 `completion bash|zsh|fish|powershell`。终端视图必须以长度受限、对终端安全的文本呈现已授权字段，
区分缺失、过期和已脱敏的数据。JSON 和 YAML 必须保留现有响应信封。

#### Scenario: Inspect a degraded service

- **WHEN** 正在运行的服务报告观测降级且重载失败
- **THEN** 状态摘要分别显示可用的进程状态、数据通路连通性、运行时长、代次、Session 和 Path 数量。详细状态展开嵌套的健康状态、新鲜度和重载原因，不以占位符代替对象。

#### Scenario: Inspect diagnostics and enrollment

- **WHEN** 用户读取诊断或授权数据
- **THEN** 诊断显示最近一次 Path 终止和原因计数，无记录时明确说明。授权列表按列对齐标识、状态、代次和标签，详情包含已授权的嵌套字段和截断提示。

#### Scenario: Recover from failure

- **WHEN** socket 缺失、访问被拒绝或超时，校验失败，资源不存在或代次冲突
- **THEN** stderr 标明相关端点或来源、角色，以及可用的资源、字段或代次上下文，并给出安全的纠正命令或操作建议。敏感值保持隐藏，结构化 stdout 输出可解析。

### Requirement: Consistent targeting and diagnostic export

客户端必须接受全局 `--role ingress|egress`，保留现有配置角色及初始化规则。
普通运行时发现默认选择 Ingress，授权默认选择 Egress。共享查询可通过显式 socket 访问任一角色。
两个 daemon 必须接受 `--socket`，Egress 必须保留 `--control-socket` 别名。目标冲突必须在变更前失败。

#### Scenario: Reject incompatible operations

- **WHEN** 授权变更指定 Ingress，或仅适用于 Ingress 的查询指定 Egress
- **THEN** 命令报告支持的角色，不发送该操作。

#### Scenario: Export with independent destination and format

- **WHEN** `export-diagnostics --file FILE` 使用 `-o json` 或 `--output yaml`
- **THEN** 成功时文件包含有界的 JSON 快照，stdout 包含一个按所选格式表示目标路径的文档。

#### Scenario: Preserve existing file arguments

- **WHEN** 旧版导出命令在子命令后使用 `--output FILE` 且省略 `--file`
- **THEN** 即使参数值为 `json` 也按文件名处理。路径输出和错误格式保持兼容，stderr 建议改用 `--file`。缺少目标或格式冲突时必须在写入前失败。

### Requirement: Predictable resource selection

针对 Egress 授权及 Ingress 的 Session、Path、Stream、监听器和订阅，客户端必须支持
`get TYPE`、`get TYPE NAME`、`get TYPE/NAME` 和指定名称的 `describe`。
`config get` 必须为配置资源提供相同的列表和按名称查询语法。资源类型接受已登记的单复数别名，
忽略大小写。资源名称保留精确拼写。

#### Scenario: Resolve a named resource

- **WHEN** 操作者选择 `enrollment foo`、`enrollments/foo` 或 `enroll get --ingress-id foo`
- **THEN** 各形式读取同一条 Egress 记录，并区分记录缺失与空列表。

#### Scenario: Inspect runtime resources

- **WHEN** 用户列举运行时资源或查看详情
- **THEN** 各行显示稳定且可用于查询的标识和状态，详情包含已授权的观测及新鲜度。Path 和 Stream 标识分别使用 `SESSION_ID:PATH_ID` 和 `SESSION_ID:STREAM_ID`。选择器含义不清或对端不支持操作时，错误应指明解决办法。

#### Scenario: Select authored resources

- **WHEN** 用户在 `config get egress` 中使用 `-A` 或 `--all-namespaces`
- **THEN** 各行显示跨命名空间的资源及其命名空间和来源。省略时使用默认命名空间或 `-n`。同时指定全部命名空间和名称或显式命名空间时，在查找前失败。

### Requirement: Scriptable service checks

客户端必须提供 `is-active` 检查角色是否运行，`is-ready` 检查运行中的角色是否具备数据新鲜且正常工作的必要监听器和控制服务，
以及 `is-connected` 检查运行中的角色是否有新鲜观测表明活动 Session 中存在就绪的 Ingress Path 或活跃的 Egress Path。
空闲服务可以就绪。这些检查不得改变准入策略。

#### Scenario: Check an idle service

- **WHEN** 正常监听的服务没有 Session
- **THEN** 运行和就绪检查退出码为 0，连通性检查退出码为 1。每项检查都接受 `--quiet` 以抑制正常输出。用法错误退出码为 2，必要观测不可用、过期或查询失败时退出码为 3 并提供诊断。

#### Scenario: Extract a property

- **WHEN** 在 Ingress 上用 `show` 选择 `--property=ReadyPaths --value`
- **THEN** stdout 只包含十进制计数和换行。未过滤的人类可读输出采用稳定的属性名和值，未知或不可用的属性必须报错，不得虚构零值。

#### Scenario: Wait for an observed condition

- **WHEN** `wait --for=active|ready|connected` 按正时长 `--timeout`（默认 30 秒）轮询
- **THEN** 新鲜观测满足条件时退出码为 0，到期未满足为 1，用法错误为 2，查询失败为 3。时限包括发现和进行中的读取，取消后停止轮询。

### Requirement: Extended resource views and discovery

客户端必须为列表提供 `-o wide`、`-o name` 和仅适用于表格的 `--no-headers`，
为人类可读的运行时 get 和 status 提供 `-w` 或 `--watch`，并基于支持的类型和模式字段离线提供
`api-resources` 和 `explain`。

#### Scenario: Select output and follow changes

- **WHEN** 用户选择 wide、name 或 watch 输出
- **THEN** wide 增加角色相关列，name 为每行输出一个在其命名空间内可复用的选择器，watch 显示初始快照后依次进行有界刷新，直到取消或出错。watch 与 JSON 或 YAML 同用时在读取前失败，保证单文档输出。

#### Scenario: Discover a field offline

- **WHEN** 用户在没有 daemon 时运行 `api-resources` 或 `explain egress.spec`
- **THEN** 资源发现列出类型、别名、范围、角色和操作，字段说明报告模式类型、必填字段和默认值，无需读取凭据。未知字段查询失败并给出有效选项。

### Requirement: Transactional declarative configuration

`config diff` 和 `config apply` 必须通过 `-f FILE` 或 `-f -` 接受有界的 YAML 文档，
按类型、命名空间和名称比较完整的期望资源。apply 只能创建或替换指定的受管文档，保留未提及的资源，
并要求显式接管手写资源标识。两者均须执行现有的完整资源图、来源和角色约束。

#### Scenario: Preview and repeat a change

- **WHEN** 有效的期望资源集与现有配置不同
- **THEN** diff 显示脱敏预览并以 1 退出，带 `--dry-run` 的 apply 仅预览。apply 原子提交并单独报告激活状态。重复应用不改动文件，此时 diff 以 0 退出。diff 出错时以 2 退出。

#### Scenario: Reject unsafe publication

- **WHEN** 输入包含重复标识、目标为非受管文档或单文件来源、违反 EgressService 边界、校验失败，或来源发生并发变化
- **THEN** 不得发生部分编辑、隐式接管、授权变更或服务重启。错误须指明纠正操作。

### Requirement: Local control endpoint discovery

省略 `--socket` 时，客户端必须按角色依次尝试已配置的 `controlSocket` 和标准端点，
对候选去重，并在发送变更前选定端点。Windows 继续使用默认命名管道。
显式 `--socket` 跳过发现。

#### Scenario: Packaged runtime socket is found automatically

- **WHEN** 已安装的 daemon 监听 `/run/pathchord/ingress.sock`，且未显式指定 socket
- **THEN** `pathchordctl get status` 连接到该端点

#### Scenario: Standard Unix candidates are searched

- **WHEN** 在 Unix 上省略 `--socket`
- **THEN** 客户端依次检查适用的 `$XDG_RUNTIME_DIR/pathchord/<role>.sock`、`$HOME/.config/pathchord/<role>.sock`、`/run/pathchord/<role>.sock` 和 `/var/run/pathchord/<role>.sock`，并去重

#### Scenario: FreeBSD runtime alias is found automatically

- **WHEN** daemon 监听 `/var/run/pathchord/egress.sock`，且未显式指定 socket
- **THEN** 授权命令在前序候选后尝试该端点并连接

#### Scenario: Candidate failure continues discovery

- **WHEN** 候选无法连接或未通过只读探测
- **THEN** 客户端记录失败并尝试下一个候选

#### Scenario: Mutation response is lost

- **WHEN** 变更请求可能已发送，但响应无法读取
- **THEN** 客户端报告结果未知，不向其他候选重发

#### Scenario: Discovery failure is actionable

- **WHEN** 全部候选均不可用
- **THEN** 客户端以非零状态退出，并在 stderr 报告角色、检查过的候选及相关传输错误

### Requirement: Human and structured output modes

`pathchordctl` 必须支持全局 `--output` 和 `-o`，取值为 `human`、`json` 和
`yaml`。默认 `human` 展示主要状态或授权字段。显式选择 JSON 或 YAML 时，
stdout 必须包含表达相同响应数据的一个机器可读文档。

#### Scenario: Status defaults to human output

- **WHEN** 操作者运行 `pathchordctl get status` 且省略 `-o`
- **THEN** stdout 显示人类可读的状态

#### Scenario: JSON output is explicit

- **WHEN** 操作者运行 `pathchordctl get status -o json`
- **THEN** stdout 输出一个格式化的有效 JSON 文档，诊断写入 stderr

#### Scenario: YAML output is explicit

- **WHEN** 操作者运行 `pathchordctl get enrollments --output yaml`
- **THEN** stdout 输出表达响应的一个有效 YAML 文档

#### Scenario: Structured response error

- **WHEN** 已选择结构化输出，且本地服务返回类型化错误
- **THEN** 客户端以非零状态退出，并在 stdout 输出所选格式的稳定错误文档

### Requirement: Unified role configuration layout

Ingress、Egress 和 `pathchordctl` 必须对配置资源、运行 socket、状态及私有凭据使用统一的角色路径模型。

#### Scenario: Regular-user paths

- **WHEN** 普通 Unix 账号使用默认值
- **THEN** 资源位于 `~/.config/pathchord/{ingress,egress}`，socket 位于
  `$XDG_RUNTIME_DIR/pathchord`，状态位于 `~/.local/state/pathchord/{ingress,egress}`

#### Scenario: Packaged service paths

- **WHEN** 软件包服务账号使用默认值
- **THEN** 资源位于 `/etc/pathchord/{ingress,egress}`，socket 位于
  `/run/pathchord`，状态位于 `/var/lib/pathchord/{ingress,egress}`

#### Scenario: No working-directory state fallback

- **WHEN** 省略显式状态路径
- **THEN** daemon 从角色路径模型解析状态路径，当前工作目录不参与默认路径选择

### Requirement: Configuration lifecycle commands

`pathchordctl` 必须提供按角色操作的 `config init`、`validate`、`paths` 和 `view`。

#### Scenario: Role initialization

- **WHEN** 操作者运行 `config init --role ingress` 或 `--role egress`
- **THEN** 客户端创建缺失目录和模板，询问是否生成缺失身份，并保持现有远端授权

#### Scenario: Development initialization

- **WHEN** 操作者运行 `config init --both`
- **THEN** 客户端创建两套角色目录并标明同机开发用途

#### Scenario: Configuration validation

- **WHEN** 操作者运行 `config validate`
- **THEN** 客户端校验所选完整资源图并报告来源、资源、路径和字段诊断，整个流程可离线执行

#### Scenario: Effective paths are inspectable

- **WHEN** 操作者运行 `config paths`
- **THEN** 客户端报告有效路径、路径来源或优先级、角色及相关文件权限

### Requirement: Configuration-first startup overrides

资源必须作为启动配置主来源。CLI 覆写只用于来源、socket、日志或调试，以及显式临时身份。

#### Scenario: Resource values are effective defaults

- **WHEN** 资源值和对应默认值同时存在
- **THEN** 使用资源值，并在有效视图中标明来源

#### Scenario: Temporary identity override

- **WHEN** 操作者显式提供临时身份覆写
- **THEN** 临时身份在该次调用中优先，原有资源文件保持原值

### Requirement: Effective configuration secret handling

`config view` 必须默认脱敏，仅允许在交互式终端中显式显示敏感值。

#### Scenario: Default configuration view is redacted

- **WHEN** 操作者运行 `config view` 且省略显示敏感值的选项
- **THEN** 省略或遮盖敏感值和私有身份材料

#### Scenario: Secret reveal requires an interactive terminal

- **WHEN** 操作者运行 `config view --reveal-secrets`
- **THEN** 客户端只接受交互式终端中的人类可读输出，拒绝重定向和 JSON/YAML，始终排除私有身份材料

### Requirement: Declarative resource editing

资源编辑命令写入前必须解析所有权并验证完整对象图。本地文件托管编辑须更新托管 YAML，同步所有的编辑须使用同步工作区，不隐式签名或发布。本地数据库编辑须使用所属本地事务，无需接管。任何编辑不得直接改变运行时状态。

#### Scenario: Create a managed resource

- **WHEN** 操作者针对目录来源执行 `config create` 创建有效资源
- **THEN** 客户端验证完整候选，原子更新 `managed.yaml`，报告文件变化及重启或重载要求。

#### Scenario: Patch or delete a resource

- **WHEN** 操作者对本地 YAML 托管资源执行 `config patch` 或 `config delete`
- **THEN** 客户端按身份修改 `managed.yaml`，拒绝未解析引用或重复项，验证失败时所有文件不变。

#### Scenario: Edit a sync-owned resource

- **WHEN** 操作者修改同步所有的资源或明确确认删除
- **THEN** 客户端在所属工作区暂存未提交变更，单独报告激活情况，不在 `managed.yaml` 中创建副本。

#### Scenario: Single-file source is read-only for resource editing

- **WHEN** 操作者请求编辑选定单一配置文件中的声明
- **THEN** 客户端拒绝并提示先迁移到目录来源。

#### Scenario: Database resource beside a single user file

- **WHEN** 同步所有的资源位于所选单一用户文件旁的托管存储中
- **THEN** 仍允许经验证的工作区编辑，不改变该文件或重复创建托管 YAML 声明。

#### Scenario: Editing after localization

- **WHEN** 操作者修改已本地化的数据库资源或确认删除
- **THEN** 本地事务保留解除关联决定，一致更新物化副本，不写入选定单一用户文件，不要求接管或将同步加入队列。

### Requirement: User-resource adoption

客户端须支持显式接管用户编写的资源到托管 YAML 文件，保留无关源内容。显式 `sync localize` 转移所有权前，须拒绝直接接管同步所有的条目。

#### Scenario: File contains a sync-owned resource

- **WHEN** 单项或批量接管包含同步所有的声明
- **THEN** 任何文件变化前停止整个接管并指明需要本地化的资源。

#### Scenario: User-owned declaration with sync associations

- **WHEN** 其他条件合格的用户文件也包含与远程来源共享的内容
- **THEN** 按普通本地文件流程接管，保留关联，不生成第二份声明。

#### Scenario: Adopt one resource

- **WHEN** 操作者对合格本地声明执行 `config adopt <kind>/<name>`
- **THEN** 客户端预览托管新增和来源移除，要求二次确认，完整验证后才提交双方变化。

#### Scenario: Adopt all resources from one file

- **WHEN** 操作者对合格本地声明执行 `config adopt --all-from <file>`
- **THEN** 客户端预览所有选中资源，明确确认后才移入 `managed.yaml`。

#### Scenario: Adoption preserves source organization

- **WHEN** 从用户编写的文件接管所选资源
- **THEN** 仅移除相应资源文档，保留无关文档、注释及空源文件。

#### Scenario: Adoption failure is atomic

- **WHEN** 验证、权限、指纹或替换检查失败
- **THEN** 托管文件和源文件均不变化，客户端报告失败的检查。

#### Scenario: Interrupted adoption is recovered

- **WHEN** 替换文件时接管中断
- **THEN** 下一次 PathChord 配置加载或编辑在使用前恢复完整的接管前或接管后集合。

### Requirement: Static configuration activation reporting

配置编辑必须分别报告期望文件的变更和运行时生效要求。重启由操作者发起。

#### Scenario: Static Egress edit

- **WHEN** 通过受管资源编辑 Egress 启动字段
- **THEN** 校验后更新文件，保留当前运行配置并报告 `restart required`

#### Scenario: Ingress dynamic edit

- **WHEN** 修改可动态生效的 Ingress 资源
- **THEN** Ingress 可通过现有重载流程发布候选。静态修改仍需重启

#### Scenario: Egress watcher observes an edit

- **WHEN** 运行中的 Egress 检测到来源变化
- **THEN** Egress 标记需要重启，并继续使用当前运行配置

### Requirement: Egress resource editing boundary

Egress 配置编辑必须只操作唯一的 `EgressService`。Egress 授权由控制接口管理。

#### Scenario: Minimal EgressService edit

- **WHEN** 操作者创建或编辑含一个 `EgressService` 且声明 `bind` 或 `binds` 的配置
- **THEN** 客户端接受有效资源图，从角色默认值解析省略的服务身份和私有文件路径，并报告重启状态

#### Scenario: Second EgressService is rejected

- **WHEN** 所选来源已包含一个 `EgressService`，操作者尝试添加第二个
- **THEN** 客户端拒绝编辑并保留受管文件

#### Scenario: Last EgressService cannot be deleted

- **WHEN** 操作者尝试删除来源中唯一的 `EgressService`
- **THEN** 客户端拒绝会导致配置失效的删除

#### Scenario: Egress edit does not use control protocol

- **WHEN** 操作者编辑 Egress 监听、身份路径、资源上限、DNS 设置或 Web 配置
- **THEN** 客户端在本地更新 YAML，整个操作可离线执行，并报告 `restart required`

#### Scenario: Authorization remains a control operation

- **WHEN** 操作者登记、启用、禁用、撤销或删除 Ingress 授权
- **THEN** `pathchordctl` 使用现有 Egress 控制操作。授权记录由数据库持有

### Requirement: Retained package state paths

软件包升级时，若旧资源文件没有启动目录字段，Ingress SHALL 继续使用软件包的状态和凭据路径。资源中的显式字段 SHALL 优先。

#### Scenario: An operator retains a customized package configuration

- **WHEN** 软件包升级移除了旧守护进程的目录参数，且保留的资源未指定这些路径
- **THEN** 守护进程和本地路径查询都解析到原有的软件包目录

### Requirement: TLS identity provisioning

密钥生成 SHALL 创建私有的 PATHCHORD-IDENTITY-V2 文件，其中包含 ML-DSA-65 证书和匹配的 PKCS#8 密钥，仅输出公钥指纹。守护进程 SHALL 拒绝其他身份格式。

#### Scenario: Initialization creates a missing identity

- **WHEN** `config init` 为角色生成缺失的身份
- **THEN** 该角色的结果通过 `public_key` 返回对应的指纹，复用已有文件时则省略该字段

#### Scenario: A service receives an obsolete identity

- **WHEN** 配置的身份缺少规定的 v2 标记
- **THEN** 启动失败，不生成或信任替代身份

### Requirement: Android foreground VPN ownership

Android 应用 SHALL 支持 Android API 28 及以上版本的 arm64-v8a 和 x86_64。前台 VPN 服务 SHALL 仅托管 Ingress，使用应用私有的进程内管理接口，无需 root、单独安装守护进程、CLI 或手动修改主机路由。只有获得系统授权的服务才能建立流量接管。应用 SHALL 在界面生命周期之外提供活动状态和停止操作。

#### Scenario: Consent is unavailable

- **WHEN** 未获得 VPN 授权或无法建立 VPN
- **THEN** 应用报告未接管流量，释放已申请的资源，不启动替代监听器。

#### Scenario: Activity recreation during forwarding

- **WHEN** 转发期间 Activity 被重新创建
- **THEN** 它重新连接已有服务，不启动第二个 reactor，也不替换 Session。

#### Scenario: Revocation races with stop

- **WHEN** 用户停止服务的同时 Android 撤销 VPN 授权
- **THEN** 服务停止准入、取消待处理 I/O、对每个自有描述符只关闭一次并终止工作任务。过期回调不能重新开启接管。

### Requirement: Portable public pairing documents

Ingress 与 Egress SHALL 通过文件和二维码交换版本化的设备请求和连接卡，两者解码后的字节一致。版本 1 SHALL 使用不超过 16 KiB 的 UTF-8 JSON 对象，包含值为 1 的整数 `v`、`kind` 和 `publicKey`。其中 `publicKey` 为原始 ML-DSA-65 公钥的 SHA-256 摘要，采用区分大小写的无填充 base64url 编码。

#### Scenario: Transfer a public identity

- **WHEN** 用户以相同输入导出配对文件和二维码
- **THEN** 两者解码后得到相同的公开文档，且均不泄露私钥材料

### Requirement: Strict pairing fields

`request` 的附加字段 SHALL 仅为 `ingressId`。`connection` 的附加字段 SHALL 仅为 `egressId` 和由主机与端口对象组成的非空有序数组 `endpoints`。ID 与端点 SHALL 通过现有的角色校验。重复或未知字段、错误值和不支持的版本 SHALL 在任何更改前被拒绝。

#### Scenario: Headless enrollment

- **WHEN** 管理员使用 `pathchordctl enroll add --request-file` 导入请求
- **THEN** 管理员先对照选定的 Egress 核对确切设备 ID 和独立验证的指纹，再执行已有的显式登记事务

#### Scenario: Untrusted connection card

- **WHEN** 连接卡为已有的 Egress ID 提供了新指纹
- **THEN** 导入报告冲突，保留已保存的指纹和运行中的策略

### Requirement: Printable CLI QR generation

`pathchordctl identity request` 和 `pathchordctl enroll export` SHALL 分别依据本地身份和所选运行中 Egress 生成公开文档。两者 SHALL 支持显式指定 `--file PATH` 或 `--qr`。二维码输出 SHALL 直接在标准输出上呈现完整可扫描的符号，四边各留四个浅色模块的静区。

#### Scenario: Export without a gateway

- **WHEN** Web Gateway 已禁用，用户选择公开导出命令
- **THEN** 只需本地身份或本地控制数据即可生成文件或二维码，无需浏览器

### Requirement: Printable QR terminal modes

紧凑模式 SHALL 使用可打印的 Unicode 块字符与空格。`--ascii` SHALL 只使用井号和空格，每个模块占两列。两种模式都 SHALL 支持 `--invert` 和换行分隔，符号流中不得含 ANSI 序列、图像协议、标签或诊断信息。

#### Scenario: SSH session without graphical support

- **WHEN** 用户在足够大的终端中使用 `--qr --ascii` 请求任一种公开文档
- **THEN** 矩形输出可离线扫描，解码内容与文件导出一致

#### Scenario: Narrow terminal or excessive payload

- **WHEN** 已知终端尺寸容不下所选模式，或单个符号无法容纳文档
- **THEN** 命令失败，标准输出为空，标准错误给出文件导出建议和可计算时的所需尺寸

#### Scenario: Redirected public QR

- **WHEN** 显式选择二维码并重定向标准输出
- **THEN** 输出保留静区和固定行宽，冲突的结构化输出或文件选项在写入前导致失败

### Requirement: Guided client enrollment

Android 和桌面客户端 SHALL 支持展示请求、文件交换、二维码导入和手动输入。客户端 SHALL 保留已有 ID，为新引导配置生成稳定的唯一 ID，并在信任新对端前要求独立验证。任何配对材料都不得包含私有身份材料。

#### Scenario: Server card arrives first

- **WHEN** 用户在 Egress 批准设备前验证了服务端连接卡
- **THEN** 客户端可保存候选配置、展示自身请求，并区分认证与 Path 就绪状态，不暗示已获批准

#### Scenario: Network timeout

- **WHEN** 连接测试超时且没有经认证的结果
- **THEN** 客户端报告连接状态不确定，不断言授权被拒

### Requirement: Optional desktop ownership

Windows 和 Linux SHALL 提供可选的共享 Ingress 桌面客户端。客户端 SHALL 区分独立服务与自己管理的每用户进程，保留操作系统的端点保护，并能在未启用 Web Gateway 时工作。Linux 和 FreeBSD 无头部署 SHALL 独立于桌面软件包。

#### Scenario: Existing service

- **WHEN** 桌面用户连接独立服务后退出客户端
- **THEN** 服务继续运行，客户端告知用户该状态

#### Scenario: Endpoint access denied

- **WHEN** 所选端点拒绝访问
- **THEN** 客户端提供恢复建议，不启动竞争进程，也不改用其他端点

#### Scenario: First launch

- **WHEN** 不存在服务且用户选择本地设置
- **THEN** 客户端在启动每用户 Ingress 前校验配置，随后展示实际监听器和路由模式

#### Scenario: No tray available

- **WHEN** 桌面环境没有托盘
- **THEN** 窗口提供全部托盘操作，关闭窗口不会留下无法访问的隐藏窗口

### Requirement: Desktop profile editing

桌面客户端必须在表单和 YAML 视图中共享同一份配置草稿，保护托管身份与凭据，在保存前核对变更并校验配置。

#### Scenario: Stale draft

- **WHEN** 所选配置或其版本发生变化
- **THEN** 保存旧草稿必须失败，并保留当前配置

#### Scenario: Failed application

- **WHEN** 桌面端自管配置更新后启动失败
- **THEN** 客户端尝试恢复原配置和进程，并报告未完成的恢复

### Requirement: Desktop process lifetime

Ingress 守护进程 SHALL 接受用于受监督启动的 `--exit-on-stdin-close`。从继承的私有标准输入管道读到 EOF 时 SHALL 请求与服务停止信号相同的协调关停。未指定该标志时，关闭标准输入 SHALL 不产生影响。连接已有服务的客户端 SHALL NOT 获得这一所有权通道。

#### Scenario: Desktop owner exits unexpectedly

- **WHEN** 受监督启动后，守护进程失去私有标准输入管道的最后一个写入端
- **THEN** 守护进程开始正常关停，包括恢复代理设置并清理控制端点

### Requirement: Accessible navigation and status

图形客户端 SHALL 支持英文和简体中文、浅色和深色主题、不依赖颜色的状态提示以及可访问的操作名称。桌面客户端和 Console SHALL 支持键盘导航。面向用户的 CLI 视图 SHALL 区分过期、缺失和当前证据，保持结构化封装与自动化退出码不变。

#### Scenario: Narrow Console

- **WHEN** 操作员使用宽度为 390 CSS 像素的视口
- **THEN** 无需页面横向滚动即可发现全部获准的页面和行操作

#### Scenario: Tablet reflow

- **WHEN** 平板因文字放大从双栏切换到单栏
- **THEN** 所选资源和草稿仍可用，操作文字可读

### Requirement: Best-effort macOS support

macOS 采用尽力支持策略。发行版 MAY 省略 macOS 软件包和桌面功能。缺失或失败的 macOS 构建或测试 SHALL NOT 阻止其他平台验收或发布。

#### Scenario: Optional macOS validation

- **WHEN** macOS 无法验证或验证失败，且所有必需目标均已通过
- **THEN** 无需 macOS 产物或测试证据即可发布

### Requirement: Owned transparent delivery

Ingress 必须为托管监听器自动安装 nftables TPROXY 规则和策略路由。eBPF 后端使用内置 TC 程序和托管映射。两种模式均要求 nftables TPROXY 支持和网络管理权限。缺少依赖或出现所有权冲突时，Ingress 必须在就绪前报告，禁止静默切换后端。

#### Scenario: Resource cleanup

- **WHEN** Ingress 安装托管对象
- **THEN** 必须在修改前记录所有权，回滚、重启恢复及关停时只能移除仍匹配的自有资源。

#### Scenario: Plain gateway

- **WHEN** 普通托管 TPROXY 监听器在支持的网关上启动
- **THEN** 无需管理员编写包过滤脚本或安装 BPF 工具即可投递接管的 TCP 和 UDP。

#### Scenario: Failed replacement

- **WHEN** 暂存更新在激活前失败
- **THEN** 上一完整版本继续生效，回收暂存对象。

#### Scenario: Foreign modification

- **WHEN** 记录在日志中的表或 TC 挂载被外部替换
- **THEN** 恢复时保留替换对象并报告冲突。

### Requirement: Client feature alignment

客户端必须遵守平台所有权约束，显示实测流量并支持通过校验的本机配置编辑。

#### Scenario: External service

- **WHEN** 桌面端连接独立服务
- **THEN** 不允许执行节点管理操作

### Requirement: Opt-in desktop TUN routes

桌面 Ingress 安装主机接管路由前必须获得单独、明确的选择。Windows 上的提权设备处理必须与界面和配置所有者分离。

#### Scenario: Capture owner exits

- **WHEN** 已选择接管的桌面客户端停止或失去控制进程
- **THEN** 释放临时网卡及其路由，保留管理员路由

### Requirement: Optional desktop MCP integration

Windows 与 Linux 桌面包必须同时提供本地 stdio 启动器和可选装为操作系统服务的远程 MCP 主机。两种传输默认关闭，分别由本地用户显式启用。

#### Scenario: Fresh installation

- **WHEN** 安装完成
- **THEN** 两种 MCP 传输均不接受请求

### Requirement: Local client administration

桌面设置必须展示实际监听地址、端口、证书健康状态、访问要求、连接的客户端、授权和审计历史。
本地管理员必须能签发、轮换和撤销预共享密钥，配置权限并导出不含凭据的连接设置。无图形界面软件包保持独立。

#### Scenario: Loopback access boundary

- **WHEN** 所有者在回环地址上启动桌面监听器
- **THEN** 设置界面说明本机客户端无需密钥即可读取状态
- **AND** 获取更多权限需要密钥

#### Scenario: Configure only local access

- **WHEN** 所有者启用 stdio 并复制启动配置
- **THEN** 配置使用绝对可执行文件路径且不含凭据
- **AND** 不启动 MCP 网络监听器

#### Scenario: Unsafe remote configuration

- **WHEN** 没有指定绑定地址或端口，或 TLS 或鉴权配置失败
- **THEN** 远程服务保持不可用并在本地报告原因
- **AND** 不得回退到明文、匿名访问或更宽的绑定范围

### Requirement: Desktop management lifetime and ownership

关闭窗口和重启托管 Ingress 时，远程管理和待处理恢复必须继续工作。独立的本地恢复监督器必须跨管理进程重启保留待确认期限。MCP 必须遵守操作系统权限、显式注册和现有桌面所有权限制。

#### Scenario: Quit a desktop session

- **WHEN** 用户显式退出未安装系统服务的桌面会话
- **THEN** MCP 停止接收调用，退出前回滚待确认变更并停止桌面端托管的 Ingress
- **AND** 隐藏到托盘不触发此流程

#### Scenario: Installed service

- **WHEN** 用户退出时已有操作系统安装的服务正在运行
- **THEN** 只有系统服务管理器托管的组件可以继续在后台运行
- **AND** 登录启动项或已启用的 MCP 偏好设置不能赋予服务所有权

#### Scenario: Independent attachment

- **WHEN** 具备服务控制权限的客户端只读连接独立服务
- **THEN** 不得替换其配置、停止进程或获得其监督通道

#### Scenario: Disable during pending commit

- **WHEN** 所有者在等待确认时禁用远程 MCP
- **THEN** 远程访问立即终止，本地恢复仍有效

### Requirement: Desktop geodata imports

桌面端必须支持用户显式从本地文件或公共 HTTPS 地址导入 GeoSite 和 GeoIP，并提供 GitHub 和 CDN 选项。暂存私有本地副本前必须校验所选的 V2Fly 格式，配置中不得保存 URL。下载不得自动应用配置。

#### Scenario: User downloads a database

- **WHEN** 用户为当前配置版本请求有效的数据库
- **THEN** 草稿引用本地副本供审核，已保存的配置保持不变

#### Scenario: Import fails

- **WHEN** 目标或重定向不安全、下载超过 64 MiB 或 90 秒、所选解码器失败，或配置版本发生变化
- **THEN** 操作失败，保留之前的数据库引用，错误信息中不得暴露 URL

### Requirement: Single desktop graph

桌面端 SHALL 管理一份本地资源图，初始使用直连兜底和回环监听。桌面端 SHALL 取消方案选择，区分整图替换和设备登记，并保留设备身份。

#### Scenario: Save an Egress

- **WHEN** 保存已核验的连接卡或已获批的邀请
- **THEN** 已有订阅、路由规则和监听器保持不变，且不添加匹配所有流量的规则

#### Scenario: Independent desktop directories

- **WHEN** 操作员使用 --config-dir 或 -C 打开桌面端
- **THEN** 指定的私有目录拥有独立的设备 ID、密钥、订阅与运行状态，未指定时使用上次在界面中成功选择的目录或应用默认目录

#### Scenario: Switch directories

- **WHEN** 用户在显示当前目录和已保存资源数量的配置页确认切换目录
- **THEN** 客户端校验目标目录，仅重启正在运行的自管服务，启动失败时尝试恢复原服务

#### Scenario: Target changes during confirmation

- **WHEN** 完成目录核对后，目标目录中保存的设置、偏好或设备密钥发生变化
- **THEN** 桌面端在停止当前服务前拒绝已过期的选择

### Requirement: Desktop subscription details and routing

桌面端 SHALL 默认将新订阅的私有缓存保存在当前目录下，最长有效期为 86400 秒，保留显式缓存设置，并使用规范订阅标识关联运行中的节点。本地路由 SHALL 默认使用可视化编辑器，并提供可选的 YAML 视图。

#### Scenario: Subscription inventory

- **WHEN** 不同命名空间中的同名订阅提供节点
- **THEN** 每份列表只展示所属节点，并标明观测结果是否完整

#### Scenario: Open routing

- **WHEN** 桌面端所有者打开路由页
- **THEN** 直接显示可视化规则编辑器，无须先进入 YAML 页面

### Requirement: Desktop remote MCP certificate lifecycle

桌面端 SHALL 支持为指定监听 IP 生成自签名证书，无须启动监听。显式启动远程 MCP 时，如两个文件均不存在，桌面端 SHALL 生成证书和密钥。已有凭据 SHALL NOT 被覆盖。本地 MCP SHALL 保持默认只读访问。

#### Scenario: Export the public certificate

- **WHEN** 操作员查看、复制或导出证书
- **THEN** 只展示解析得到的公开叶证书，不包含任何私钥材料

#### Scenario: Incomplete credentials

- **WHEN** 已有证书和密钥中缺少任一文件
- **THEN** 启动失败并保留剩余文件

### Requirement: Stopped desktop subscription management

桌面端 SHALL 允许在服务停止时刷新已保存、已启用且带有私有缓存的远程订阅，并在用户在订阅表单中添加订阅后立即拉取。**订阅**和**节点**视图 SHALL 显示已验证且未过期的缓存节点，期间不得打开监听器、启用接管或宣称实时健康状态。仅可使用当前活动的本地目录。

#### Scenario: Reopen without service

- **WHEN** 用户重新打开包含有效已提交快照的目录
- **THEN** 节点显示在对应订阅下且健康状态为未知，不发起网络访问，也不泄露凭据

#### Scenario: Failed refresh

- **WHEN** 停止状态下的刷新失败，或拉取期间来源发生变化
- **THEN** 客户端报告失败，且不得用失败或过期结果替换已提交的快照

### Requirement: Actionable enrollment guidance

Ingress 客户端 SHALL 展示当前公开设备请求以及可独立核验的 Web 和 CLI 登记指引，且不泄露私有凭据。Egress 控制台 SHALL 在手动登记后提供连接卡片交接入口。

#### Scenario: Missing connection evidence

- **WHEN** 已保存的 Egress 缺少新鲜的活动 Session 和就绪 Path
- **THEN** 桌面端区分缺失观测证据与被拒绝的邀请，并根据可用观测提供相应检查项

#### Scenario: Copy enrollment instructions

- **WHEN** 用户复制登记命令
- **THEN** 该命令使用当前 Ingress ID 和完整公钥指纹，且不执行或提交授权

### Requirement: Localized subscription names

桌面订阅表单 SHALL 支持非空、不含控制字符且长度不超过 256 个 UTF-8 字节的 Unicode 显示名。用户重命名已有订阅时，桌面端 SHALL 保留其资源 ID。

#### Scenario: Rename a subscription with a hidden URL

- **WHEN** 用户仅修改显示名并保存
- **THEN** 订阅视图显示新名称，且已保存的 URL、缓存路径和节点关联保持不变

### Requirement: Resource display names

桌面表单 SHALL 为所有可编辑资源类型将 Unicode 展示名与资源标识符分开管理。编辑显示名期间现有 ID SHALL 保持稳定。命名引用 SHALL 存储 ID 并显示对应的显示名。

#### Scenario: Egress alias

- **WHEN** 操作员为 Egress 指定本地名称
- **THEN** 已认证的 ID 和已保存的指纹保持不变，路由继续引用该 ID

### Requirement: Optional synchronization and independent delivery

PathChord 必须支持角色独立运行，无需依赖或发现 Sync Server，也无强制租约。独立版本化的 TypeScript 和 Hono 服务 `pathchord-sync` 须在 Docker 内的 Node.js 与 SQLite 以及 Cloudflare Workers 与 D1 上提供相同 API 行为和 Web 资源。Rust 守护进程构建须独立于服务端工具链。发布须提供 linux/amd64 和 linux/arm64 的 GHCR 镜像、Workers 包和一键部署入口、迁移及 OpenAPI。

#### Scenario: No reachable Sync Server

- **WHEN** 设备启动或重启时各来源离线
- **THEN** 独立有效的本地配置及授权仍允许转发、新建 Path 和 Session，无需续期或在线管理检查。

#### Scenario: Equivalent deployments

- **WHEN** 相同授权客户端使用任一受支持部署
- **THEN** 邀请登记、增量读取、冲突结果及恢复采用相同协议，无需特定部署的客户端设置。

### Requirement: Per-source reachability and scheduling

每个来源默认 HTTPS 直连并允许手动检查。自动来源默认每五分钟轮询，启动和网络恢复时立即检查，按带抖动的指数退避重试。客户端须支持系统代理和显式 HTTP 或 SOCKS5 代理，Ingress 还须支持活动路由策略。须防止环路、禁止静默回退直连，连接设置仅保存在本地。

#### Scenario: Configured proxy unavailable

- **WHEN** 来源需要不可用的代理或递归依赖同一同步请求的路由
- **THEN** 客户端报告该来源不可用，退避重试，不发送直连回退请求。

#### Scenario: Multiple sources after reconnection

- **WHEN** 网络恢复时有两个已启用的自动来源及离线队列
- **THEN** 各来源处理队列前独立检查当前状态，一个失败不阻塞另一个。

### Requirement: Single active binding and portable migration

客户端须将每个稳定 Namespace UUID 绑定到唯一活动服务器，支持平台无关的导出、导入及从多个设备副本重建。迁移须保留可验证历史、签名、信任连续性和永久撤销，要求新 Token 及本地明确确认端点，报告证据缺失或冲突。禁止自动故障切换和隐式信任恢复状态。

#### Scenario: Divergent old server

- **WHEN** 手动切换后旧实例提供更晚的独立变化
- **THEN** 客户端进入恢复审核，不静默改变活动端点或接受分叉。

#### Scenario: Partial device reconstruction

- **WHEN** 恢复的设备持有不同的 Namespace 子集
- **THEN** 不得因缺失删除资源，不可验证内容等待审核，不确定的身份权限保持禁用。

### Requirement: Local recovery mode

客户端须独立于普通同步数据持久化并备份信任决定。数据库损坏时须保留原文件，暂停自动同步和签名，保留可独立验证配置，拒绝不确定授权，并提供待处理工作恢复。不得自动初始化信任或清除撤销。

#### Scenario: Corruption at restart

- **WHEN** 工作区数据库不可读但部分本地配置独立有效
- **THEN** 角色在对象图验证通过时保留该配置，报告恢复模式，拒绝从远程快照推断缺失信任。

### Requirement: Destination-specific migration consent

经验证迁移须保留 Namespace 信任历史、授权、拒绝、资源映射、本地策略和待处理工作。客户端必须暂停投递，在本地确认端点、联网模式、敏感上传权限、自动提交、推送和签名。须使用新 Token，不得静默复用代理凭据。

#### Scenario: Same Namespace on a different host

- **WHEN** 客户端确认新服务器具有相同 Namespace 和可信历史
- **THEN** 原授权、本地信任及过滤器继续有效，目标审核前不发送包括草稿和重试在内的任何客户端内容，先前归档传输许可不改变此限制。

#### Scenario: Sensitive uploads declined after migration

- **WHEN** 用户恢复普通投递但拒绝订阅共享或自动签名
- **THEN** 发送前按当前访问权和许可检查队列，禁止内容保持待处理，拒绝的自动化不运行。

#### Scenario: Unrelated target still reachable

- **WHEN** 多目标待处理变更含迁移中的 Namespace
- **THEN** 仅该目标暂停，已确认投递保持确认，其他目标保留独立设置。

### Requirement: Complete transfer and independent device approval

正常迁移须保留完整留存的 Namespace、Epoch 和最高已分配 Revision。备份导出前以及向导入目标传输任何数据前操作者须分别确认敏感数据警告。客户端须独立处理后续设备发布许可。过滤导出不得用于迁移。证据不完整的重建须与普通归档导入隔离。

#### Scenario: Archive includes a former credential

- **WHEN** 当前配置没有凭据但留存的历史或待处理变更中含凭据
- **THEN** 操作者仍收到两次警告，拒绝导入即不向目标传输任何归档内容。

#### Scenario: Publication after migration

- **WHEN** 完整归档已接受，本地投递仍暂停
- **THEN** 服务端保留既有 Revision 下限，目标审核及协调完成前设备不发送队列内容。

### Requirement: Original Genesis restoration

只有可信留存副本中完全相同的原始已签名初始化 Commit 和 Genesis Checkpoint 才能修复损坏的 Genesis 存储。客户端须独立核验首任 Owner 的两项批准及原发布身份。修复须保留证据、审计、权限、Epoch、Revision 和后续历史，拒绝重新签名的替代品。

#### Scenario: Verified original recovered

- **WHEN** 独立备份提供完全相同的原签名声明和发布引用
- **THEN** 存储修复不消耗 Revision，客户端恢复前验证连续性及本地根确认。

#### Scenario: Same Owner submits a replacement

- **WHEN** 全范围 Admin 提供由原 Owner 签署的重新生成的 Genesis
- **THEN** 即使密钥和拟议设置相同也拒绝替换。

### Requirement: Recovery without an original trust root

审核后无法恢复完全相同且有效的 Genesis 时须冻结旧 Namespace。恢复须使用新 Namespace UUID、全新初始化、各设备独立确认并重新审核抢救数据。客户端须保留有效本地配置、永久拒绝及显式解除关联决定。Token、Epoch 切换或恢复均不得重置原根。

#### Scenario: Reconstruct under a fresh identity

- **WHEN** 任何可信副本都无法验证原签名初始化
- **THEN** 旧历史保持冻结，新 Namespace 不继承信任或排队上传，恢复资源仍受审核及本地排除约束。

### Requirement: Recovery Epoch confirmation

只有历史不完整的恢复可替换已有 Epoch。签名恢复须有可验证的原根。每台设备恢复来源前须明确确认变更。客户端须保留 Namespace UUID、信任决定、授权、永久拒绝、资源映射、解除关联标记及待处理工作。旧 Epoch 写入不得自动转移。

#### Scenario: Complete migration

- **WHEN** 操作者将已静止且历史经验证完整的 Namespace 移至另一主机
- **THEN** Epoch 不变，下一次成功发布继续高于保留的头部。

#### Scenario: Missing final history

- **WHEN** 恢复设备持有所选历史但无法确定旧最终 Revision
- **THEN** 即使恢复签名有效也须本地明确批准新 Epoch，暂停时维持当前有效运行。

### Requirement: Epoch-aware reconstruction

重建须通过 Namespace UUID、Epoch 和 Revision 区分正式发布，另加资源 UUID 区分资源记录。摘要相同可复用载荷，但不得合并不同历史、祖先、回执、签名或 Checkpoint。同一身份的冲突证据须保留供审核。

#### Scenario: Same content in different Epochs

- **WHEN** 两台设备为同一 Namespace 在 A/101 和 B/101 提供相同资源 UUID 和摘要
- **THEN** 两条历史各自保留父项、回执和验证证据。

#### Scenario: Competing evidence under one version

- **WHEN** 两份副本对同一 Namespace、Epoch、Revision 及资源 UUID 提供不同载荷或冲突祖先
- **THEN** 重建保留双方供审核，不按到达次序选择。

### Requirement: Operator-controlled recovery cutover

操作工具须分别确认传输与激活，每台设备仅保留唯一活动来源，拒绝未验证的延续。任一服务器不得接收对方凭据。普通切换须有原写入者已封存的证明。

#### Scenario: Destination unavailable after seal

- **WHEN** 封存来源后操作者失去与目标的联系
- **THEN** 工具保持来源封存，直到可以核验结果。

#### Scenario: Lost old writer

- **WHEN** 工具无法确定最终历史
- **THEN** 阻止普通切换，要求灾难恢复及各设备独立确认。

#### Scenario: Destination activation succeeds

- **WHEN** 客户端已许可归档传输
- **THEN** 目标审核和协调完成前，客户端仍暂停队列。

## Detailed contract

### MCP 进程边界

stdio 适配器为 `pathchordctl mcp-stdio <endpoint>`，必须只使用显式指定的桌面端点。
每个桌面会话拥有自己的监听器、预共享密钥授权和子进程。禁用或退出时本地扩展权限失效。
操作系统服务入口为 `--mcp-service <root> <address>`。每个主机必须独占锁定独立的私有
状态目录。服务不得继承交互式授权、请求提权或接管独立启动的 Ingress。
服务关闭时先停止接收请求并恢复待确认变更。登录启动不赋予服务权限。

桌面远程 MCP 使用私有目录下的 `mcp-cert.pem` 和 `mcp-key.pem`。生成的证书覆盖所选 IP，有效期一年。
启动时 MUST 校验证书有效期、IP 和密钥配对关系。独立服务要求预先部署凭据。
监听期间导出 MUST 使用正在生效的叶证书，且 MUST NOT 覆盖已有目标文件。

### Linux 托管投递

启用 `kernelRouting` 时，主机必须支持 nftables、TPROXY、FIB、连接跟踪和 UDP 超时对象。Ingress 必须先登记并检查停用的表，再以原子事务启用接管。转发、NAT 和常规防火墙规则仍由管理员管理。

### Android 服务所有权

Android 的 `VpnService` MUST 在获得系统授权并校验资源图后再建立系统接口。
每代服务仅拥有一个 TUN reactor。存在活动代时，重复启动相同配置不能创建第二个所有者。
系统描述符在交接期间由宿主持有，由原生运行时拥有独立的非阻塞副本。
交接返回后宿主关闭原件。只有运行时就绪才能发布接管成功。
任何失败路径都 MUST 关闭本次尝试获得的描述符并结束其工作任务。

停止或撤销授权优先于待处理的启动和切网回调。接管状态由服务维护，
Activity 重建时读取活动代。进程死亡后，仅凭持久化的配置选择不能报告 VPN 已激活。
物理网络切换遵循[平台规则](../platform-and-dns/spec.zh-CN.md#android-vpn-与物理网络)。

### 配对载荷与终端尺寸

公开 JSON 只能包含 `v`、`kind`、`publicKey` 及对应类型的字段。`request` 的
`ingressId` 标识设备。`connection` 的 `egressId` 标识服务端，`endpoints` 含
1 至 32 个有序对象，每个对象只有 `host` 和整数 `port`（1 至 65535）。
拒绝未指定 IP 地址、规范化后重复的主机与端口组合以及全零指纹。
43 字符的指纹绑定所声明的身份。导入不能替换已保存的指纹，也不能分配标签、权限或路由策略。

引导创建的设备持久保存平台前缀和以小写十六进制编码的 128 个随机位。
重新打开请求或重命名配置 MUST 保留该身份。相机失败后仍可使用文件和手动输入。
仅保存已审核的候选配置 MUST NOT 自动激活。显式选择保存并重启可将其应用到正在运行的桌面自管 Ingress。离线连接卡可先于批准到达，邀请必须获批后才能保存。

使用 QR Model 2 字节模式、纠错等级 M 及最小可用版本编码文件原始字节。
设符号宽度为 N，含静区的宽度 S = N + 8。ASCII 模式占 2S 列、S 行。
紧凑模式占 S 列、ceil(S/2) 行，未使用的半格为浅色。保留行尾空格。反色交换深浅模块。
终端尺寸已知时须另留一列和一行。输出任何字节前先检查容量和尺寸。
符号容纳不下时公开文档可改用文件导出，邀请不得使用此公开回退方式。

### 同步部署边界

可选服务独立版本化，稳定标签 `sync-vX.Y.Z` 须匹配包版本。精确版本、次版本及 latest 稳定镜像标签与 `nightly` 及其含提交标识的标签分开发布。Docker 在镜像外持久化 SQLite，Worker 将 D1 绑定为 `DB`。两者应用相同有序迁移并提供相同[归档契约](../sync-server/spec.zh-CN.md#detailed-contract)。升级不得替换新存储。兼容代码和状态须一起恢复，验证连续性后再恢复写入。

### 切换顺序

准备两端、封存来源、暂存已确认归档、核验双方预留，再显式激活一次。目标的持久取消允许解除匹配来源的封存。网络分区或激活成功均不得解除封存。
