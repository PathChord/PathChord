# PathChord 部署与本地操作

[English](deployment.md) | **简体中文**

从[本地显式代理示例](#本地显式代理)开始，无需特殊权限即可在回环地址试用 HTTP 或 SOCKS。
请参阅[配置指南](configuration.zh-CN.md)选择资源和路由。服务行为由[部署规范](../../openspec/specs/deployment/spec.zh-CN.md)定义。

发布包提供两个独立的守护进程 `pathchord-ingressd` 和 `pathchord-egressd`，共用命令行工具 `pathchordctl`。

macOS 仅提供尽力支持。发布版本可能没有 macOS 安装包或原生测试结果，也不保证桌面功能可用。

## 按场景选择指南

- [在 Linux 上使用 Docker](docker.zh-CN.md)
- [Windows 与 Linux 桌面客户端](desktop.zh-CN.md)
- [MCP 访问与权限](mcp.zh-CN.md)
- [Android Ingress 客户端](android.zh-CN.md)
- [Linux 透明代理与 TUN 监听器](transparent-proxy.zh-CN.md)
- [Ingress 与 Egress 登记](enrollment.zh-CN.md)

## 本地显式代理

分两次调用 Cargo 构建守护进程和 CLI，避免将 Web Gateway 编入 CLI。随后使用直接路由示例启动 Ingress。

```sh
cargo build --locked --release -p pathchord-ingressd -p pathchord-egressd --bins
cargo build --locked --release -p pathchordctl --bin pathchordctl
./target/release/pathchord-ingressd --config examples/ingress-direct.yaml
```

普通 Unix 用户从 `~/.config/pathchord/<role>` 读取资源，默认状态位于
`~/.local/state/pathchord/<role>`。socket 默认位于 `$XDG_RUNTIME_DIR/pathchord`，
缺少运行目录时使用 `~/.config/pathchord`。服务账号默认使用 `/etc/pathchord/<role>`、
`/run/pathchord` 和 `/var/lib/pathchord/<role>`，FreeBSD 的运行和状态目录分别位于
`/var/run` 和 `/var/db`。软件包还可在服务定义中显式指定现有路径。

`pathchordctl` 优先使用显式 `--socket`，随后尝试角色配置中的 `controlSocket`，
再依次搜索适用的 XDG 运行目录、用户配置目录、`/run/pathchord` 和 `/var/run/pathchord`。
`get status` 默认查询 Ingress，`enroll` 查询或修改 Egress 授权。
终端默认显示人类可读结果，脚本可用 `-o json` 或 `-o yaml`。

Mixed 监听器绑定 `127.0.0.1:7890`。无认证示例限制在回环地址。应用可以对同一个地址选择
HTTP 或 SOCKS：

```sh
curl -x http://127.0.0.1:7890 https://example.com
curl -x socks5h://127.0.0.1:7890 https://example.com
```

直接路由示例把流量直接发送到目标。订阅示例使用普通第三方 Proxy 路由，并明确拒绝没有可用
匹配节点的 flow。使用前必须替换其 provider URL：

```sh
pathchord-ingressd --config examples/ingress-subscriptions.yaml
```

未实现的 Transit 协议和参数会保持为类型化节点诊断，直到对应的 PathChord 原生适配器完成。
PathChord 不启动或嵌入外部代理进程作为兼容后端。见
[Transit Proxy 契约](../../openspec/specs/transit-proxies/spec.zh-CN.md)。

## 配置目录与覆写

没有显式配置选项时，Ingress 为普通账号加载 `~/.config/pathchord/ingress`，为软件包服务账号加载
`/etc/pathchord/ingress`。Egress 使用独立的 `~/.config/pathchord/egress` 或
`/etc/pathchord/egress`。显式命令行来源覆盖环境变量，环境变量覆盖角色默认值。例如：

```sh
pathchord-ingressd
PATHCHORD_CONFIG_DIR=/opt/pathchord/ingress pathchord-ingressd
pathchord-ingressd --config-dir /opt/pathchord/ingress
pathchord-ingressd --config /opt/pathchord/single.yaml
```

`PATHCHORD_CONFIG` 也接受文件或目录。未指定命令行来源时，只能设置一个非空配置环境变量。
`--config`/`-c` 与 `--config-dir`/`-C` 互斥。精确的账号分类和优先级由
[配置来源契约](../../openspec/specs/configuration-schema/spec.zh-CN.md#配置来源)定义。

可以把资源拆到所选树中的 `.yaml`、`.yml` 或 `.json` 文件，子目录也会载入。所有资源组成一张
经过统一验证的资源图，因此 Listener、DNSPolicy、FallbackPolicy、节点和路由规则可以放在
不同文件中。私钥/凭据 JSON 和 `IngressService.spec.dataDir` 应放在该树外。文件新增、修改、删除和重命名后，
只在完整资源图有效时原子替换；候选失败时保留原配置。

## 服务状态和脚本检查

两个 daemon 都支持用 `--socket` 覆写控制端点。Egress 也接受旧的 `--control-socket`。
在 Egress 主机上用 `pathchordctl status --role egress` 查看状态。
连接失败时先用同一账号运行 `pathchordctl config paths`，确认角色、端点和权限。
服务的启动和重启仍由系统服务管理器负责。

在 Ingress 主机上检查运行状态、就绪状态和连通性。

```sh
pathchordctl status
pathchordctl describe status
pathchordctl is-active --quiet
pathchordctl is-ready --quiet
pathchordctl is-connected --quiet
pathchordctl show --property=ReadyPaths --value
pathchordctl wait --for=ready --timeout=30s
```

`is-active` 检查服务是否运行，`is-ready` 检查控制服务和必要监听器，
`is-connected` 检查活动 Session 中是否有就绪的 Path。空闲的服务可以就绪但尚未连接。
`wait` 每秒检查一次 `active`、`ready` 或 `connected`，超时从开始发现端点时计算。
检查和等待的退出码为 0（满足）、1（未满足或超时）、2（用法错误）或
3（查询失败、必要数据缺失或过期）。`--quiet` 保留错误提示。
用 `show` 列出可用属性，Egress 的 Path 计数属性为 `ActivePaths`。

`pathchordctl help get` 提供示例。用 `pathchordctl completion bash` 生成补全脚本，
也支持 `zsh`、`fish` 和 `powershell`。运行时资源查询见[可观测性指南](observability.zh-CN.md)。

## 软件包服务账号与权限

每台机器只安装一个角色：Ingress 客户端使用 `pathchord-ingressd`，Egress 落地机使用
`pathchord-egressd`。Unix 软件包安装所选角色的守护进程、`pathchordctl`、配置模板和对应服务。
安装相反角色时，会在更改现有服务或私有状态之前拒绝操作。更换角色应显式卸载当前包后
再安装另一角色；升级、回滚和卸载保留用户配置及私钥。

构建原生软件包时，默认从当前源码根目录的 `Cargo.toml` 读取版本。CI 可以设置
`PATHCHORD_VERSION` 覆盖软件包版本。用法见[打包说明](../../packaging/README.md#package-version)。

两个 Unix 安装配置都使用本机非登录账号 `pathchord`，只创建所选角色的私有根。
状态目录权限为 `0700`，控制锁权限为 `0600`。配置目录由 `root:pathchord` 拥有，
权限为 `0750`。运行目录和控制 socket 由 `pathchord:pathchord` 拥有，权限分别为
`0750` 和 `0660`。`pathchord` 组成员获得本机服务管理权限。Linux 上执行
`sudo usermod -aG pathchord USER`，FreeBSD 上执行 `sudo pw groupmod pathchord -m USER`。
加入组的用户需要重新登录，再运行 `pathchordctl`。
Ingress 凭据位于资源树外的 `/var/lib/pathchord-ingress/credentials`；FreeBSD 使用
`/var/db/pathchord-ingress/credentials`。

systemd 服务限制设备访问。Ingress 默认不授予 capability。Linux Egress 软件包授予
`CAP_NET_BIND_SERVICE`，使服务可以绑定 TCP 443 等特权 Path 监听端口。
仅在配置透明/TUN listener 时，才把
`/usr/share/pathchord/systemd/transparent.conf` 安装为
`/etc/systemd/system/pathchord-ingressd.service.d/transparent.conf` 并重启 Ingress。
使用 eBPF 时另加相邻的 `ebpf.conf`，预先挂载 bpffs 并准备所需内核与工具。
[软件包说明](../../packaging/README.md#service-isolation-and-optional-ingress-privileges)
介绍了 Alpine OpenRC 的 capability 配置。Egress 使用普通 socket 转发流量，无需 TUN
设备或网络管理 capability。

Windows Ingress 安装程序默认只为当前用户安装桌面客户端、CLI 和私有守护进程。
如需注册系统服务，请勾选可选的服务组件并批准 UAC 提示。该服务需手动启动。
Egress 需按 [Windows 安装说明](../../packaging/windows/README.md)使用 WinSW 单独注册服务。

注册服务时，所选角色的配置、数据、凭据和日志访问权限仅授予其虚拟服务
账号、SYSTEM 和 Administrators。使用 Windows TUN 前，应为所选 Ingress 账号准备原生
设备权限。普通显式代理 listener 不需要管理员服务账号。

## 迁移守护进程启动参数

升级前，先将原有启动参数迁入所选配置中的 `IngressService` 或 `EgressService`。
保留原来的数据和凭据。TLS 部署沿用身份和授权库路径，Noise 部署请在重启前
按照 [TLS 登记流程](enrollment.zh-CN.md#tls-13-v2-登记)更换身份。已有安装请检查软件包保留的本地配置，
将新模板中的服务字段合并到同一角色资源。使用 `pathchordctl config paths` 检查生效路径。
命令行可选择配置源、控制端点或临时身份。Egress 启动需要一份 `EgressService`。

保留的 Ingress 资源位于标准软件包配置目录时，守护进程与 CLI 对未指定的目录字段
使用已有的软件包状态目录及其 `credentials` 子目录。Linux 软件包使用
`/var/lib/pathchord-ingress`，FreeBSD 软件包使用 `/var/db/pathchord-ingress`。
自定义目录请在升级前显式设置 `dataDir` 和 `credentialsDir`。重启前，用与服务相同的
配置源执行 `pathchordctl config paths --role ingress`，核对这两个目录。

## 凭据、管理与关停

监听器和节点秘密存储在 `IngressService.spec.credentialsDir` 指定目录的私有 JSON 文件中，文件以不透明的
`credentialsRef` 值命名。Basic 或 SOCKS5 凭据文档包含 `username` 和 `password`，不得提交到
仓库。要求监听器认证时必须拒绝 SOCKS4/4a。

Unix socket 的所有权/权限和 Windows Named Pipe ACL 保护本地管理接口。Socket 路径位于服务
所在机器。Windows 对应控制端点使用 Named Pipe 名称。Web Gateway 通过 `spec.web.bind` 显式
启用，并共用本地 dispatcher；配置的 `spec.web.tokenFile` 提供 bearer token。Prometheus 在
`/metrics` 抓取，使用相同的认证、Origin 检查和 `metrics:read` 能力。
Path pool gauge 汇总 live Session 的请求/有效空闲基线、当前需求目标和基线缺口。具体字段和
指标语义见[可观测性契约](../../openspec/specs/observability/spec.zh-CN.md)。

每个服务接受 Ctrl-C 关停，在 Unix 上也接受 SIGTERM，并拥有任务和连接清理责任。持久配置变更遵循重载契约；身份、
监听器拓扑和其他只在启动时加载的设置，在重载响应明确要求时需要重启服务。
