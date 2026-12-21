# PathChord 部署与本地操作

[English](deployment.md) | **简体中文**

本指南介绍本地代理设置、Linux 特权监听器，以及 Ingress/Egress 的显式登记。请先阅读[配置指南](configuration.zh-CN.md)以选择资源和路由。服务行为要求由[部署规范](../../openspec/specs/deployment/spec.zh-CN.md)定义。

发布提供 `pathchord-ingressd`、`pathchord-egressd` 和 `pathchordctl`。每个服务可执行文件
拥有独立进程。普通示例使用显式代理监听器，不需要流量拦截或 TUN 权限。Linux 透明代理和 TUN 示例
单独提供，需要下面描述的平台权限和路由设置。

macOS 仅提供尽力支持。发布版本可能没有 macOS 安装包或原生测试结果，也不保证桌面功能可用。

## 在 Linux 上使用 Docker

在与镜像匹配的仓库检出目录中使用 Docker Compose v2 或更高版本，按需选择角色。
Compose 默认使用 `pathchord-egress:local` 和 `pathchord-ingress:local`。
普通配置以 UID/GID `10001:10001` 运行，移除所有 Linux 能力，并在
`/run/pathchord` 下使用私有套接字。配置目录应允许该账号读取且以只读方式挂载。
私有状态须放在资源目录之外。

### 选择镜像

使用 GHCR 前先确认可用的镜像和标签。两个仓库分别为
`ghcr.io/pathchord/pathchord-egress` 和 `ghcr.io/pathchord/pathchord-ingress`。
运行 Compose 前，将 `PATHCHORD_EGRESS_IMAGE` 和 `PATHCHORD_INGRESS_IMAGE`
设为完整镜像引用。需要可复现部署时，用 `@sha256:<digest>` 分别固定已核验的多架构镜像摘要。
版本标签 `X.Y.Z` 标识一个发行版本，`X.Y` 跟随该次版本系列的最新稳定版，
`latest` 跟随所有系列中的最新稳定版，`edge` 跟随开发构建。

本地构建时，在 [Release packages](../../.github/workflows/release.yml) 中选择与当前检出提交
一致、来源可信且成功的运行记录，下载 `pathchord-<target>` 构建产物。amd64 使用
`x86_64-unknown-linux-musl`，arm64 使用 `aarch64-unknown-linux-musl`。
将其中的两个角色压缩包和 `SHA256SUMS-<target>` 直接解压到 `dist/`，保留两个
`.tar.gz` 文件。发布页的便携包合并了两个角色，无法用于此脚本。请按下载的产物调整下方的 `target`。

```sh
(
  set -e
  target=x86_64-unknown-linux-musl
  (cd dist && sha256sum -c "SHA256SUMS-$target")
  for role in egress ingress; do
    scripts/build-container.sh "$role" "dist/pathchord-$role-$target.tar.gz" "dist/SHA256SUMS-$target"
  done
)
```

离线部署时，在相同架构的机器上执行
`docker image save -o pathchord-images.tar pathchord-egress:local pathchord-ingress:local`
保存本地镜像。通过可信渠道传输归档，核对校验和后再加载。

```sh
docker image load -i pathchord-images.tar
```

### 初始化 Egress

如需修改默认的宿主机 TCP 监听地址 `127.0.0.1:7443`，启动前设置
`PATHCHORD_EGRESS_BIND` 和 `PATHCHORD_EGRESS_PORT`。远程连接时选择可达接口，
在宿主机防火墙限制访问。UDP 目标也使用同一条 TCP Path。
每个新卷只生成一次密钥，记录公开指纹并在 Ingress 端独立核验。恢复状态时跳过密钥生成。

```sh
docker compose -f packaging/docker/compose.egress.yaml run --rm --entrypoint pathchordctl egress keygen \
  --identity-file /var/lib/pathchord/egress/identity.json
docker compose -f packaging/docker/compose.egress.yaml up -d --wait
docker compose -f packaging/docker/compose.egress.yaml exec egress pathchordctl --role egress status
```

### 运行 Ingress 显式代理

两个示例默认直连。桥接模式在 `127.0.0.1:7890` 为本地客户端提供 HTTP 和 SOCKS5 TCP 代理。
若 `172.30.253.0/28` 与现有路由冲突，请同步调整子网、网关和 `allowedSources`。

```sh
docker compose -f packaging/docker/compose.ingress.yaml up -d --wait
docker compose -f packaging/docker/compose.ingress.yaml exec ingress pathchordctl status
```

在 Linux 上使用 SOCKS5 UDP 时切换到宿主机网络。中继返回动态端口，
仅发布 UDP 7890 无法使其可达。此配置共享宿主机网络命名空间，监听地址请保持为回环地址。

```sh
docker compose -f packaging/docker/compose.ingress.yaml down
docker compose -f packaging/docker/compose.ingress-host.yaml up -d --wait
```

### 登记新 Ingress

需要使用 Egress 时，在 Ingress 主机上为新配置生成一次独立身份。
两种显式代理配置共用同一个命名卷。

```sh
docker compose -f packaging/docker/compose.ingress-host.yaml run --rm --entrypoint pathchordctl ingress keygen \
  --identity-file /var/lib/pathchord/ingress/identity.json
```

在 Egress 主机上，将 `INGRESS_FINGERPRINT` 替换为独立核验的公开指纹，
将 `local-ingress` 替换为实际配置的 Ingress ID。

```sh
docker compose -f packaging/docker/compose.egress.yaml exec egress pathchordctl enroll add \
  --ingress-id local-ingress --public-key INGRESS_FINGERPRINT
```

将 `PATHCHORD_INGRESS_CONFIG` 设为完整资源目录的绝对路径。配置上述身份路径、
已核验的 Egress 指纹、可达端点和路由规则。桥接模式的回环地址指向容器自身。
重建所选配置并发送流量后，用 `pathchordctl is-connected` 检查连接。
空闲且健康的守护进程可以没有活跃 Session。

### 按需启用 Linux 透明接入

使用前请检查[透明接入配置](../../packaging/docker/transparent/)。这些示例默认直连，每个 Compose 项目选择一种模式。

- `compose.tun.yaml` 让应用与 Ingress 共享网络命名空间。请一起替换占位应用的镜像和命令，
  保持应用 UID 为 10002。示例仅接管该用户的非本地 IPv4 流量，本地 DNS 存根和 IPv6 可以绕过此路由。
  Ingress 需要 `/dev/net/tun`，路由初始化服务和 Ingress 均以 root 运行且只保留 `NET_ADMIN`。
  计划维护前先停应用，网络命名空间丢失后重建整个项目。TUN 消失时流量可能直连。
- `compose.tproxy.yaml` 使用宿主机网络，以 root 运行且只保留 `NET_ADMIN`。
  `compose.redirect.yaml` 仅处理 TCP，无需额外能力。请替换示例中的客户端网段和 DNS 地址。
  接入客户端前由管理员在网关配置流量投递和上游绕行，TPROXY 的监听地址、标记和路由表须与配置一致。
  保留网关状态卷以便根据路由日志恢复。

### 升级时保留状态

1. 记录原镜像摘要、Compose 文件、项目名、覆盖配置和角色指纹。
   停止各写入进程后，备份资源树和**整个**状态卷，包括数据库附属文件、凭据和订阅缓存。
   备份须限制访问。需要保留数据时不要执行 `down -v`。
2. 从原生包迁移时，将绝对路径改为 `/var/lib/pathchord/<role>` 下的路径。
   保留现有密钥文件名或同步调整引用。恢复到新卷，普通角色状态归 `10001:10001` 所有，
   TUN 和 TPROXY 示例的状态归 root 所有。身份文件权限保持为 `0600`，私有状态目录为 `0700`。
3. 将角色镜像变量设为新镜像摘要，保持项目名和挂载不变，以
   `up -d --wait --force-recreate` 重建服务。核对指纹、准入及撤销记录、
   订阅缓存和新 Session。守护进程重启后已有 Session 需重新建立。
4. 回滚时先停止新的写入进程，在空存储中恢复配套配置和完整快照，避免混合不同版本的数据库附属文件。
   恢复原镜像摘要或原生包，只启动一个写入进程，再次执行上述检查。

## 可选桌面客户端

Windows 或 Linux 桌面选择 **Ingress**，落地主机选择 **Egress**。
Windows 安装程序默认只为当前用户安装 PathChord。普通桌面使用时保持系统服务选项未勾选。
只有可选的系统组件需要 UAC 确认，注册后为手动启动。
打开 **PathChord**，创建直连配置并启动本地服务。

Linux Ingress 包包含应用菜单入口。使用 GUI 时安装 GTK 3 和 WebKitGTK 4.1，
使用托盘时安装 AppIndicator 实现。守护进程和 CLI 无需这些库或桌面会话。
若包管理器提示冲突，先移除旧版独立桌面包，再安装合并后的 Ingress 包。

便携版按操作系统和 CPU 架构选择一个压缩包，例如
`pathchord-<version>-windows-x86_64.zip` 或
`pathchord-<version>-linux-aarch64.tar.gz`。解压整个目录后，按需启动其中一个角色。
两个守护进程共用一个 `pathchordctl`。Windows 和 Linux 的 x86_64、aarch64 版本还包含
GUI，请将它与上述程序保留在同一目录。Linux 便携版 GUI 需要 glibc，Alpine 请使用原生 APK。
解压不会注册服务或创建快捷方式。

### 从源码构建

Windows 和 Linux 桌面客户端使用本机控制端点。使用前安装当前平台的
Tauri 2 构建依赖、Node.js 和 npm。在仓库根目录构建当前平台的两个配套程序和桌面包。
Linux 需要 WebKitGTK 4.1、GTK 3 和 AppIndicator 开发库。无界面部署可跳过这一步。

```sh
cargo build --locked --release -p pathchord-ingressd -p pathchordctl
cd desktop
npm ci
npm run bundle
```

如果使用自定义 Cargo 输出目录，将 `PATHCHORD_BIN_DIR` 设为包含这两个程序的绝对路径。
桌面包内使用 `pathchord-desktop-ingressd` 和 `pathchord-desktop-ctl`，可与独立服务包共存。
在同一份仓库中构建这三个程序，让 MSVC 使用相同的静态运行库。Windows 仍需 WebView2。
Linux 上通过 HTTPS 获取订阅前，请安装发行版提供的 CA 证书包。
启动失败时先检查监听地址和服务归属。解决问题后选择 **刷新** 查询当前状态。

- 发现独立 Ingress 时，核对端点和所选配置来源，再选择 **只读连接**。
  关闭客户端不会停止独立服务。访问被拒时，检查账户和端点权限。
- 选择 **创建直连配置**，核对并保存，随后启动本地服务。把显示的监听地址填入应用。
  即使尚无 Session，显式监听也可就绪。登录启动只打开客户端。
- 在 **配置** 中导入自包含的 YAML 或公开连接卡，独立核验 Egress 指纹和地址。
  仅使用绑定回环地址的显式监听器。客户端管理服务路径和身份，请省略 IngressService、
  外部凭据引用和地理数据库。带订阅的配置可在 **节点** 中刷新。
- 在 **配置** 中选择 **复制登记请求 JSON**，将公开设备请求发送给管理员。
  收到 JSON 后选择 **粘贴连接卡或邀请**，收到连接文件则选择 **导入 YAML 或 JSON**。
  保存前通过独立渠道核对完整指纹，随后单独启动所选配置。
- 收到公开连接卡图片时，在 **配置** 页按 Ctrl+V 粘贴截图，或选择 **二维码选项** →
  **打开二维码图片**。使用不超过 8 MiB 的 PNG 或 JPEG，单边不超过 4096 像素，
  总像素不超过 4096 × 2160。裁剪时保留一个完整二维码和周围留白。识别在本机完成。
  只有 **使用相机扫码** 依赖 WebView 的相机支持，文件导入和粘贴均无需摄像头。
- 在 **配置** 中选用本机配置，再点 **编辑配置**。在 **准备资源** 中添加 Egress 或订阅。
  如果默认命名空间中没有路径调度策略，添加 Egress 时会创建默认策略。
  通过 **其他资源** 配置监听器、DNS、中转节点和地理数据库。
  点 **下一步 · 配置路由**，按名称选择 Egress，或通过包括订阅节点在内的可用代理分流。
  用 **添加条件** 限制匹配范围。两步共用同一份草稿，无需保存即可返回 **准备资源**。
  **高级 YAML** 可编辑同一份草稿中的资源文档。格式化和保存会移除注释。
  保留 `<keep-private>` 可沿用已有的订阅地址、注解或受保护的中转选项。
  更改受保护资源的名称或中转目标时，按提示重新填写相关字段。新输入的地址在 YAML 中可见。
- 点 **校验**，再点 **核对修改**。独立核对 Egress 地址和指纹。运行时选择 **保存并重启**
  会中断连接，启动失败时客户端尝试恢复原配置并重新启动。若恢复不完整，检查配置、
  端口占用和服务状态。已停止时选择 **保存配置**，下次启动生效。独立服务保持只读。
- **概览** 与 **流量** 显示本次运行的应用有效载荷和最近 30 秒速率。
  **流量** 还列出活动出口和路由决策数。计数包括匹配后连接失败的决策。
- 在 **节点** 中按名称、协议或来源搜索，筛选健康状态，按延迟排序。
  **设为偏好** 只影响当前进程今后符合策略的普通代理连接。要主动探测，
  在配置编辑器中添加 **节点探测**，填写自己信任的目标，保存后选择 **探测节点**。
- 在 **路由 → 可视化分流编辑** 中拖动同类规则或用上下移动按钮排序。
  复制的规则默认停用。停用规则保存在托管文件的保留注释中，外部格式化可能移除它们。
  按进程分流时，先为监听器启用 **进程路径**，再选择可执行文件。
  Windows 使用映像文件名，Linux 使用绝对路径。无法识别归属时不会匹配。
- 在 **准备资源 → 其他资源** 中选择 **导入或更新 GeoSite** 或 **导入或更新 GeoIP**。
  选择 GitHub 或 jsDelivr 上的 V2Fly 镜像，也可输入可信的未压缩 .dat 文件的公开 HTTPS 直链。
  点击 **下载**。下载会绕过系统代理，直连失败时可切换镜像或使用 **选择本地文件**。
  在规则条件中选择集合，核对并保存。分流使用本地副本，更新时需重新导入。
- 停止本地服务后，在 **设置 → Egress 网卡选择** 选择主、备用网卡和模式。
  冷备用在主网卡失去可用地址后切换，热备用会维持备用 Path，聚合需多个可用 Path。
  两张网卡都可能产生费用。源地址绑定受主机路由约束，解析仍使用系统 DNS。
  选择 **系统默认** 可取消绑定。
- 在 **配置 → 编辑配置** 中添加 TUN，保留网卡名 PathChord、地址 198.18.0.1/30、
  MTU 1500、TCP 和 UDP。保留 DNS 策略，不设置 TUN 来源限制。启动时默认只创建网卡。
  需要系统接管时勾选 **本次运行通过 TUN 接管系统流量**，选择有可用地址的物理网卡。
  已配置主备网卡时使用所选主网卡。Windows 通过 UAC 启动独立的网卡辅助进程，
  请核对请求来自本次安装的 Ingress。Linux 原生包通过 systemd 请求网络能力，
  需要支持 --expand-environment=no 的 systemd、iproute2 和网络管理授权。
- 接管在临时网卡上添加 IPv4 和 IPv6 各两条 /1 路由。已有的更具体路由继续优先，
  同前缀冲突时启动失败。仅转发 TCP 和 UDP。主机 DNS 与本地网络可能绕行，
  接管不是断网保护。停止后临时路由随网卡释放，系统会继续使用原有路由。
  若授权取消或驱动校验失败，检查安装目录中的 wintun.dll 和启动账户。
  Linux TPROXY 和 REDIRECT 仍需管理员配置透明转发及受保护端点绕行。
- **路由** 仅编辑本机配置的规则。版本冲突时先复制草稿，再重新加载。保存后查看重载状态。
  **退出** 会提示停止自管服务。有可用托盘时关闭窗口会隐藏客户端。
- Windows 仅在交互用户与控制管道的调用者匹配时提供系统代理激活。
  选择 **核验设置** 检查所属账户和生效状态，再确认监听器。后台刷新不会核验 Windows 账户。
  恢复日志缺少所有者信息时，系统保留日志并阻止再次激活。
  请在原账户下核对环境变量和系统代理状态。其他平台使用手动代理地址。

### 本地 MCP 访问

打开 **设置**，选择 **启用只读 MCP**，再选择 **复制 MCP 配置**。
将生成的 `mcpServers.pathchord` 条目合并到本地 Agent 配置中并重新连接。
随桌面端安装的 CLI 通过专用桌面端点运行 `mcp-stdio`，不会打开网络端口。
同一操作系统账户下的其他进程也可以使用该授权。

调用 `get_status` 时无需参数。缺失的观测值返回 `null`。
选择 **禁用 MCP** 可撤销访问。隐藏到托盘会保留连接。
**退出** 会结束桌面 MCP 访问并停止桌面端托管的 Ingress。
独立安装的系统服务保持自身的运行周期。若 Agent 提示桌面端不可用，
请重新打开桌面端，检查设置并重新连接。

### 远程 MCP 访问

在 **设置 → 远程 MCP** 查看客户端私有目录。将 PEM 证书链保存为
`mcp-cert.pem`，将未加密的 PKCS#8 私钥保存为同目录的 `mcp-key.pem`。
仅允许桌面账户访问。指定本机 IP 和端口，例如 `192.168.1.100:9843`。
证书必须覆盖该 IP，且 Agent 必须信任签发机构。通过防火墙限制可访问的客户端。
启动监听后，用原生 Streamable HTTP 客户端连接界面显示的 URL。禁止浏览器跨源访问，
任何携带 Origin 的请求均会被拒绝。

- 自动化接入时，选择 **新建只读令牌** 或 **新建节点管理令牌**。将仅显示一次的值
  保存到 Agent 的凭据存储。每次请求都发送 `Authorization: Bearer <token>`。
  令牌有效期为一小时。轮换后旧令牌立即失效。停止监听或退出会清除所有桌面签发的
  令牌。重启后需重新启动监听。
- 节点管理令牌授予 `status:read` 和 `nodes:write`，无需逐次确认。桌面端托管
  Ingress 时，先用 `get_status` 获取配置版本。调用 `probe_nodes` 或
  `set_node_preference` 时提供 `generation` 和唯一的 `request_key`。
  重试同一操作时复用该键。测速需要已配置的策略。偏好设置接受符合条件的
  `node_id`，传入 `null` 可清除。偏好仅对当前运行进程生效。
- 交互式授权要求签发方强制使用授权码与 PKCE S256，以界面显示的 HTTPS URL
  作为受众，并仅允许内省访问令牌。启动监听前在同一目录创建私有的
  `mcp-oauth.json`，替换示例中的占位值。

```json
{
  "issuer": "https://accounts.example",
  "introspection_endpoint": "https://accounts.example/introspect",
  "resource_client_id": "pathchord-desktop",
  "resource_secret": "<resource-client-secret>",
  "grants": [
    {"client_id": "agent", "subject": "operator", "nodes_write": false}
  ]
}
```

签发方必须发布授权服务器元数据，并支持经过认证的令牌内省。客户端标识和主体
必须完全匹配，且需要 `status:read`。更改节点还需要同时满足 `nodes_write`
和 `nodes:write`。在签发方撤销令牌。修改本地授权后重启监听。

遇到 HTTP 401 时检查令牌有效期、受众和签发方。遇到 HTTP 403 时检查权限和
进程归属。遇到 HTTP 503 时检查私有日志 `mcp-audit.jsonl`。若文件超过 8 MiB，
停止监听，将文件归档到私有位置后重启监听。

### MCP 权限和恢复

使用 **本地权限** 或 **自定义令牌** 逐项授权，只开放 Agent 所需的操作。
选择 **执行前确认** 后，写入会进入一次性审批队列。在 **MCP 审批与恢复** 中选择
**刷新请求**。批准后五分钟内使用原请求键重试完全相同的调用。拒绝或提案改变后
需要重新审批。Agent 不能自行授权。不要把令牌粘贴到提示词中。使用 **审计记录**
查看近期结果。参见[权限矩阵](../../openspec/specs/ingress-control-plane/spec.zh-CN.md#requirement-mcp-scope-mapping)。

1. 切换配置或启动 Ingress 后调用 `get_capabilities`。使用 `explain_route`
   模拟路由时，按静态配置中的候选均已就绪进行计算。实际连通性请查看 Session 和 Path 观测。
2. 调用 `begin_transaction` 并保存草稿 ID。使用 `stage_resource`，传入从零开始的
   索引和 `insert`、`replace` 或 `delete`。提供单个完整资源，删除时提供 `null`。
   此操作支持 Listener、DNSPolicy、有序规则、Transit Proxy、Subscription、GeoData
   和 Egress 变更。先下载 GeoData 再使用返回的引用。在本地通过独立渠道核对 Egress
   密钥，禁止首次使用即信任。
3. 调用 `validate_config` 和 `preview_changes`。草稿在 15 分钟后过期。使用
   `discard_transaction` 放弃草稿。调用 `create_snapshot` 创建私有备份，保留
   不透明 ID，以便通过 `restore_snapshot` 恢复。恢复必须使用相同客户端和配置。
4. 使用唯一的 `request_key` 调用 `commit_transaction`。如果返回 `pending`，
   检查连通性后用准确的 `transaction` 和 `generation` 调用 `confirm_transaction`。
   服务控制和系统代理变更同样适用。120 秒期限从应用前开始。可调用
   `rollback_transaction` 或选择 **立即回滚** 提前撤销。连接中断时保持本地监督器运行，
   它会自动恢复先前状态。退出时先回滚，再停止自管的 Ingress。

结果不确定时不要更换请求键重试。先检查实际状态和审计记录。如果其他编辑器修改了
配置，请保留相关工作，在本地处理冲突后重试恢复。私有恢复日志和回执应一同保管。
需要提权接管或无法获得交互审批的操作会被拒绝。删除配置仅移除目录条目，
私有文件保留供本地清理。

### 安装独立 MCP 服务

独立服务拥有自己的目录、监听器、授权和 Ingress。按上文准备服务目录中的证书和
私钥，使用与桌面端不同的端口。独立服务无法显示审批提示。

- Linux 桌面包提供 systemd 用户服务单元。创建权限为 `0700` 的
  `~/.local/share/pathchord-mcp`。默认监听 `127.0.0.1:9843`。
  如需覆盖启动命令，使用 `systemctl --user edit pathchord-mcp`。
  执行 `systemctl --user daemon-reload` 和
  `systemctl --user enable --now pathchord-mcp`。停止和禁用时执行
  `systemctl --user disable --now pathchord-mcp`。
- Windows 使用受保护的安装目录，包含桌面程序和两个随附的辅助程序。
  准备仅供管理员、SYSTEM 和 LocalService 访问的专用状态目录。
  授予 LocalService 该目录的修改权限和程序的读取与执行权限。
  在仓库根目录以管理员身份运行以下 PowerShell 命令。

```powershell
.\packaging\windows\install-mcp.ps1 -Executable 'C:\PathChord\pathchord-desktop.exe' -StateDirectory 'C:\ProgramData\PathChordMcp' -Listen '127.0.0.1:9843'
```

使用 `Stop-Service PathChordMcp` 和 `sc.exe delete PathChordMcp` 移除 Windows
服务。启用桌面 MCP 不会自动安装系统服务。服务目录中存在可选的 `start-ingress`
标记文件时，启动服务会同时启动已选择的配置。

为服务客户端授权时，以服务账户或能访问私有目录的管理员身份运行以下示例。
Windows 上请替换为状态目录绝对路径并使用随附的 CLI。标准输出含有 Bearer 凭据，
请妥善保护。

```sh
pathchordctl mcp-grant "$HOME/.local/share/pathchord-mcp" --scope profiles:read --scope diagnostics:run
```

授权文件保存令牌验证值。删除私有目录中的 `mcp-grant-<id>.json` 即可立即撤销。
轮换时先签发新授权，更新 Agent 后撤销旧授权。使用 OAuth 时，客户端授权可通过
含有 `scopes` 和 `review` 数组的 `access` 对象替代节点快捷选项。
仅令牌同时具备的权限生效。独立服务拒绝需要审批的变更。请通过桌面端完成注册。

### 控制台连接状态

使用认证面板连接目标服务。控制台按角色和权限显示入口。旧服务不支持能力查询时，
控制台仅显示状态。面板失败时检查最后成功时间，按需重试。实时事件中断会显示提示，
恢复连接后等待新的快照。只有目标连接观测能说明单条流量的路由。

## 构建 Android 调试宿主

使用 JDK 21、仓库指定的 Rust 工具链和 Android SDK，将命令行工具和平台工具加入 PATH。
将 `ANDROID_HOME` 指向该 SDK。在仓库根目录执行以下命令，先构建原生库，再组装 APK。

```sh
sdkmanager 'platforms;android-37.2' 'build-tools;37.0.0' 'ndk;30.0.16248370'
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk --locked --version 4.1.2
scripts/build-android.sh
android/gradlew -p android :app:assembleDebug :app:assembleDebugAndroidTest
python3 android/check-apk.py
```

在可丢弃的 Android 9 或更高版本 x86_64 模拟器上运行
`android/smoke-test.sh emulator-5554`，按实际情况替换序列号。脚本会安装调试和测试 APK，
切换测试应用的 VPN 授权，并在退出时将授权恢复为系统默认值。

如需手动检查，可在专用测试设备上安装 `android/app/build/outputs/apk/debug/app-debug.apk`。
打开 PathChord Debug，启动并确认系统 VPN 授权。VPN 会接管其他应用的 IPv4 和 IPv6 流量。
首次启动使用[公开 TUN 示例](../../examples/ingress-tun.yaml)，默认直连并将 DNS 查询发送至
`9.9.9.9:53`。该配置不提供 Egress 加密隧道。可从通知停止服务，卸载
`org.pathchord.android.debug` 会清除本地调试数据。

### 使用 Android 客户端

在配置列表选中一项，点击 **编辑配置**。在 **可视化编辑** 和 **YAML** 间切换，
也可添加订阅。YAML 可能显示私密地址，格式化会移除注释。保留固定的 TUN 设置，
选择 **校验并核对**，核验 Egress 指纹后 **另存为副本**。副本保留本机分流规则和
地理数据，原配置和运行中的 VPN 保持不变。单独应用副本或切回原配置。

界面跟随系统深浅色主题，支持简体中文和英文。手机上使用底部导航，宽屏上使用侧栏。
宽屏下，**概览** 左栏显示 VPN 控制、配置和连接概况，右栏显示实时流量和活跃连接。
连接列表可独立滚动。缩小窗口或放大字体后，空间不足时会自动切回单栏。
宽屏图表的峰值取当前时间窗口内上传和下载速率的最大值。
点按配置或应用范围即可前往对应页面。右上角的网络模式入口可直接打开 **流量** 页面。

1. 打开 **设置 → 配置**，选择 **导入 YAML 文件**，导入一个自包含的多文档 YAML 文件，
   大小上限为 4 MiB。可以从 [TUN 示例](../../examples/ingress-tun.yaml)开始。
   保留单个同时支持 TCP 和 UDP 的监听器、地址和 MTU，并包含 DNS 策略。
   应用拒绝宿主路径、Web Gateway 设置、地理数据库文件、订阅磁盘缓存和外部凭据引用。
2. 使用 Egress 时，在配置中指定唯一的 `IngressService.spec.ingressId`。
   选择一次 **生成身份**，使用 **复制指纹** 获取公钥指纹。使用此 ID 和指纹在各 Egress 上
   [登记](#ingress-与-egress-登记)。使用配置前独立核验 Egress ID 和公钥。
   直连及普通 Proxy 配置无需 Egress 身份。
3. 在 **设置 → 应用** 选择所有应用、仅所选应用或排除所选应用。PathChord 始终排除自身。
   启动 VPN 或应用更改，确认系统授权。重启前核对目标配置、应用范围和有序规则变更。替换 VPN 会短暂中断接管。
4. 在 **概览** 查看运行中的配置、网络、Session、就绪 Path、流量和活动连接。
   在 **节点** 刷新已有订阅。节点偏好只影响符合策略的新建普通 Proxy 流量。
   延迟测试需启用节点探测策略。服务重启时会重置偏好和已获取的节点。
   切换物理网络时，VPN 和 TUN 继续运行。

激活失败时，在 **概览** 确认正在运行的配置。即使 VPN 未能恢复，
应用也可能仍保留上次选择。请先处理缺失的应用再重试。
Keystore 密钥丢失需要显式恢复或重新登记。卸载会清除应用身份和配置。
替换安装前请先停止 VPN。使用相同应用 ID 和签名密钥原地升级可保留私有数据。

VPN 运行时，**概览** 根据相邻两次的应用流量计数计算上传和下载速率，展示最近 30 秒内的变化。
返回概览时，曲线从新采样开始，累计流量仍按本次 VPN 运行期间统计。
**节点** 支持按节点名称或协议筛选。

切换标签页会改变应用读取的统计数据。**概览** 和 **节点** 请求管理快照，
**流量** 读取各网络的计数器，**配置** 和 **应用** 跳过这两类读取。
离开界面后停止 UI 采样。VPN 运行期间，配置的订阅刷新仍按计划执行。
没有可用网络时，定时探测暂停，恢复后不会补跑积压的批次。

### 在 Android 按应用和目标选择出口

选择配置后打开**分流**。VPN 应用列表决定哪些应用会被接管。每份配置可为接管的流量添加最多 128 条本机规则。将具体规则放在前面。例如，选择应用和 TCP 端口 443，再指定 Egress。其 Session 仍会自动选择 Path。选择普通代理节点或节点组时，直接使用该代理作为出口。也可选择直连或拒绝。

按顺序匹配启用的规则，不同字段需同时满足，同一字段内任选其一。首条命中即停止，即使出口失败也不继续匹配。未命中时使用原配置。Android 10 及以上的应用条件要求能识别连接归属，且需包含共享该 UID 的所有可见包。Android 9 只支持目标规则。域名和 GeoSite 匹配依赖本次 VPN 中仍有效且无歧义的 DNS 记录。缓存或加密 DNS 可能使域名未知。使用 GeoIP 和 GeoSite 集合前请先在本机导入数据库。若要阻止未知流量，可在最后添加拒绝规则。

重启 VPN 后已保存的改动才会生效。命中次数统计本次运行，也包括连接失败的尝试。本机规则和导入的数据库独立于可移植 YAML。

### 选择 Android 网络模式

打开 **流量**。所选模式保存在本机，所有配置共用。选择模式并阅读费用提示。
如果使用可选模式，请打开 **我允许此模式使用蜂窝数据**，再选择
**应用网络设置**。VPN 运行时，对比 **已选模式** 和 **实际模式**，
并检查各 Egress 的状态。选择 **恢复系统默认** 会释放额外的蜂窝网络请求。
Android 仍有可能把蜂窝网络选为默认网络。

| 模式 | 适用场景 | 蜂窝流量成本 |
|---|---|---|
| System default（系统默认） | 跟随 Android，不额外请求第二个网络。这是初始设置。 | Android 可能将全部流量切换至蜂窝网络。 |
| Cold standby（冷备用） | 优先使用 Wi-Fi，Wi-Fi 不可用时再请求蜂窝网络。 | 有可用 Wi-Fi 时不主动维护蜂窝连接。断网后，本次传输的剩余流量可能全部转到蜂窝网络。 |
| Hot standby（热备用） | 为兼容的 Egress Session 保持受限的蜂窝备用 Path。 | 即使空闲，认证和保活也会消耗流量和电量。启用备用 Path 后可双向传输业务数据。 |
| Aggregation（双网聚合） | 允许符合条件的 Path 同时使用两个网络传输业务。 | 即使 Wi-Fi 可用，也可能消耗大量蜂窝上下行流量。 |

两种备用模式都会在 Wi-Fi 恢复稳定后优先切回。Android 或运营商可能不允许双网同时连接。
对端不支持、Path 数量已达上限或网络受限时，可能无法创建备用 Path。依赖备用能力前，
请先检查 **流量**。存活的 Path、已启用的备用 Path 或及时完成的
[Session 恢复](observability.zh-CN.md#排查短时传输中断)可以维持现有 Egress Stream。
应用自身可能更早超时。直连和普通 Proxy 连接在切网后可能需要重试。

### 控制 Android 流量费用

保持 **允许漫游** 关闭，可排除系统报告为漫游的网络。
**蜂窝网络上禁用可选的重复传输** 默认开启。主传输、正常重传和必要控制
仍会消耗流量。对端无法按 Path 执行限制时，可能需要对整个 Session 禁用额外复制，
或排除该 Path。

在 **计费流量上限（字节）** 输入正整数并应用设置。例如，`1000000000`
表示十进制 1 GB。留空表示不设上限。所有被 Android 标记为按流量计费的网络共用额度，
包括按流量计费的 Wi-Fi。额度覆盖观测到的上传、下载、重试和后台流量，重启或切换配置
不会清零。用尽额度后，可切换到允许使用的非计费网络、提高上限，或确认
**重置**。重置影响所有配置，计费网络可能立即恢复传输。

**概览** 显示应用有效载荷，**流量** 按网络代次显示传输流量，两者在不同层级计量。
在途数据可能超过阈值，崩溃时已预留的字节可能继续计入用量，无线链路开销或系统流量
也会影响账单。判断剩余额度时请核对运营商用量。若计量不可用，请先检查设备存储空间，
再查看 **流量** 后重试。

## 迁移守护进程启动参数

升级前，先将原有启动参数迁入所选配置中的 `IngressService` 或 `EgressService`。
保留原来的数据和凭据。TLS 部署沿用身份和授权库路径，Noise 部署请在重启前
按照 [TLS 登记流程](#tls-13-v2-登记)更换身份。已有安装请检查软件包保留的本地配置，
将新模板中的服务字段合并到同一角色资源。使用 `pathchordctl config paths` 检查生效路径。
命令行可选择配置源、控制端点或临时身份。Egress 启动需要一份 `EgressService`。

保留的 Ingress 资源位于标准软件包配置目录时，守护进程与 CLI 对未指定的目录字段
使用已有的软件包状态目录及其 `credentials` 子目录。Linux 软件包使用
`/var/lib/pathchord-ingress`，FreeBSD 软件包使用 `/var/db/pathchord-ingress`。
自定义目录请在升级前显式设置 `dataDir` 和 `credentialsDir`。重启前，用与服务相同的
配置源执行 `pathchordctl config paths --role ingress`，核对这两个目录。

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

## 本地显式代理

构建可执行文件并运行直接路由示例：

```sh
cargo build --locked --release --bin pathchord-ingressd --bin pathchord-egressd --bin pathchordctl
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

## Linux 透明代理与 TUN 监听器

[`ingress-tproxy.yaml`](../../examples/ingress-tproxy.yaml) 示例在 Linux 上启动
`0.0.0.0:15001` 的 TPROXY TCP/UDP 接管，使用包标记 `1` 和策略路由表 `100`。把流量发送到
监听器并设置标记的主机 packet-filter 规则仍由管理员负责，必须使用相同的 bind 地址、标记和
路由表。PathChord 只拥有匹配的策略路由对象，并且只删除仍与其 journal 匹配的对象。服务需要
创建透明 socket 和管理路由所需的权限，例如 root 或等效的 `CAP_NET_ADMIN` 与 `CAP_NET_RAW`。

[`ingress-tproxy-ebpf.yaml`](../../examples/ingress-tproxy-ebpf.yaml) 示例选择
`backend: ebpf`，并把一个 Linux TC classifier 挂载到管理员指定的 `lan0` ingress 接口。它只为
TCP/UDP 数据包设置现有 TPROXY 策略路由所需的标记；透明 listener、原目标处理、UDP association
以及 Path/Session 策略仍在用户态完成。eBPF 后端构建时需要 `clang`，运行时需要 `bpftool`、`tc`、
BPF/BTF 内核支持和网络管理特权。该后端刻意绑定单个接口并要求 `allowedSources`；主机无法提供这些
能力时应使用普通 TPROXY 后端。

启用自动接管时，从[网关示例](../../examples/ingress-kernel-routing.yaml)开始。
设置 LAN 接口、来源网段、固定端口、未占用的标记和路由表。示例仅允许向文档地址发送 NTP，
其他普通流量默认拒绝。部署前请替换地址并配置代理策略。`allowedSources`、`sourceNetworks`、
`targetNetworks` 和 `targetHosts` 中的裸 IP 都表示单台主机（`/32` 或 `/128`）。
域名与 IP 二选一时请写在同一个 `targetHosts` 列表里，不同匹配字段必须同时满足。

开启 `kernelRouting: true` 后，两个后端都需要 nftables 以及内核的 TPROXY、FIB、
conntrack 和 UDP 超时支持。默认后端无需 BPF 工具。使用 `backend: ebpf` 可启用内置 TC 分类器。
请配置转发、回程路由或 NAT，并用防火墙保护监听端口。从控制台移除重叠的投递规则后再启动 Ingress。
测试连接后，在监听器列表中检查 `kernel_routing.direct_packets` 和
`kernel_routing.intercepted_packets`。替换表时计数器会重置。回滚时先停止 Ingress，再恢复管理员规则。
如果清理时报告冲突，请先对照私有平台日志和 `nft -a list ruleset` 核实归属，再手动清理。

[`ingress-tun.yaml`](../../examples/ingress-tun.yaml) 示例创建名为 `PathChord`、地址为
`198.18.0.1/30`、MTU 为 1500 的 TUN 接口，并通过相同的策略和 fallback 路由承载 TCP 与 UDP
数据包。运行 Ingress 的账号必须有权限创建和配置 TUN 设备。把所需的主机路由添加到该接口，
并在把主机流量导入之前保留规范中描述的受保护端点旁路。FreeBSD 拒绝透明监听器和 TUN；
Windows 通过原生适配器提供 TUN 支持。

显式指定任一示例启动，避免特权配置被账号默认配置意外加载：

```sh
sudo ./target/release/pathchord-ingressd --config examples/ingress-tproxy.yaml
sudo ./target/release/pathchord-ingressd --config examples/ingress-tun.yaml
```

TPROXY 和 TUN 监听器接收 IP flow，因此路由匹配原始 IP 地址、端口、协议和可用的进程元数据。
原始数据包不包含 hostname 时，要求域名的策略条件不会匹配。

未实现的 Transit 协议和参数会保持为类型化节点诊断，直到对应的 PathChord 原生适配器完成。
PathChord 不启动或嵌入外部代理进程作为兼容后端。见
[Transit Proxy 契约](../../openspec/specs/transit-proxies/spec.zh-CN.md)。

## Ingress 与 Egress 登记

在各自对应的机器上生成私有身份。私有文件必须保留在其所有者本地。
通过可信渠道交换命令打印的公钥指纹，保留原有大小写。

```sh
pathchordctl keygen --identity-file ingress.key.json
pathchordctl keygen --identity-file egress.key.json
```

将以下资源保存为 `egress.yaml`，在独立终端中启动 Egress。
Unix 控制 socket 位于 Egress 本机。多地址监听可使用 `spec.binds`。

```yaml
# pathchord-check: egress
apiVersion: pathchord.io/v1
kind: EgressService
metadata: {name: exit}
spec:
  bind: 127.0.0.1:9443
  identity: egress.key.json
  authorizationDb: authorizations.db
  controlSocket: /tmp/pathchord-egress.sock
```

```sh
pathchord-egressd --config egress.yaml
```

Ingress 使用一份 Egress 资源及有序的 `spec.endpoints` 列表，
表达不同的 IPv4、IPv6、域名或端口候选。所有项都使用相同、已经核验的 Egress ID 和公钥指纹。
部署单个端点时，在 Egress 上指定一个 `spec.bind`，在 Ingress 的 `Egress` 资源中使用
`spec.host` 和 `spec.port`。

在 Egress 主机上登记独立核验过的 Ingress 公钥指纹。CLI 从所选服务读取 Egress ID 和当前授权代次。
也可以显式传入 `--egress-id` 和 `--expected-generation`。代次冲突后请先检查再重试。
如果响应结果未知，可以查询资源，或用原参数、提示中的 socket 和
`--retry-request REQUEST_ID:GENERATION` 重试。重试沿用原请求的幂等键和代次前置条件。
撤销和删除会要求确认。无人值守时可传入 `--yes`。

```sh
pathchordctl --socket /tmp/pathchord-egress.sock enroll add \
  --ingress-id local-ingress --public-key INGRESS_FINGERPRINT
```

在 Ingress 主机上，把 [ingress-egress.yaml](../../examples/ingress-egress.yaml) 复制为
`ingress.yaml`，将 `REPLACE_WITH_EGRESS_PUBLIC_KEY` 替换为独立核验过的 Egress 公钥指纹。
上面的回环部署只需保留 `127.0.0.1:9443` 端点。跨机器部署时，设置可达的 Egress 监听地址和
对应端点，并保留相同的 Egress ID 和已核验的公钥指纹。在独立终端中验证完整配置文件并启动 Ingress。

```sh
pathchordctl --config ingress.yaml config validate
pathchord-ingressd --socket /tmp/pathchord-ingress.sock \
  --identity ingress.key.json \
  --config ingress.yaml
```

另开终端，在 Ingress 主机上查看服务状态，在 Egress 主机上查看登记列表。

```sh
pathchordctl --socket /tmp/pathchord-ingress.sock get status
pathchordctl --socket /tmp/pathchord-egress.sock get enrollments
pathchordctl --socket /tmp/pathchord-egress.sock describe enrollment local-ingress
```

示例的 `direct-path` 是到经过认证的 Egress 的直接传输。将它替换为 HTTP、HTTPS、SOCKS5、
Shadowsocks Transit 时，只改变传输，端到端 TLS 和显式登记契约保持一致。
经由 Egress 的 UDP flow 要求 Egress 具有 UDP 能力，并具有 TCP Transit Path；普通第三方 UDP
路由还要求所选节点自身支持原生 UDP。

### 用文件或终端二维码登记

在 Ingress 上用已有私有身份和实际的 Ingress ID 生成公开登记请求。
以下示例沿用上文身份和本机控制端点。每次文件导出都需要新路径。

```sh
pathchordctl identity request --ingress-id local-ingress --identity-file ingress.key.json --file request.json
pathchordctl identity request --ingress-id local-ingress --identity-file ingress.key.json --qr
```

仅把 `request.json` 传给 Egress 管理员。核对终端显示的目标 Egress、设备 ID
和完整指纹，独立核验后在交互式终端确认。将示例域名和端口换成客户端可达的
地址。可重复指定 `--endpoint`，IPv6 使用 `[地址]:端口`。

```sh
pathchordctl --socket /tmp/pathchord-egress.sock enroll add --request-file request.json
pathchordctl --socket /tmp/pathchord-egress.sock enroll export --endpoint exit.example.org:7443 --qr
pathchordctl --socket /tmp/pathchord-egress.sock enroll export --endpoint exit.example.org:7443 --file connection.json
```

默认二维码使用 Unicode 方块。终端不支持时加 `--ascii`，深色背景加
`--invert`。保持等宽字体，避免折行。窗口太小时放大终端或改用文件。
可先导出连接卡再登记。扫码不会批准设备。连接卡不包含私钥。

Android 的配置页可以显示设备请求、读取二维码图片或导入连接卡。
独立核对服务器指纹与地址，确认新配置的路由范围后保存，另行启动 VPN。
已保存配置或已登记设备不代表已经连通。使用上文状态命令验证。

相机无法打开或照片无法识别时，请继续使用同一份设备请求。
已有图片时选择 **从图片识别二维码**，已有公开 JSON 时选择 **导入连接配置文件**，
也可以选择 **手动填写**，输入 ID、指纹、主机和端口。通过另一条可信渠道核对完整指纹。
若指纹冲突，请取消导入并向管理员核实变更。保存连接卡或运行 VPN 均不能证明已获授权。
请检查选定的 Egress 上是否已有活动 Session 和就绪的 Path。

轮换时先执行下文的预置操作。通过 `describe enrollment local-ingress`
检查待提升指纹对应的活跃 Session。新身份未连接时，强制提升会中断旧连接。
如需放弃轮换，执行以下命令，它也会关闭待提升身份的连接。

```sh
pathchordctl --socket /tmp/pathchord-egress.sock enroll cancel-key --ingress-id local-ingress
```

### 可选的远程邀请

在 EgressService 的 `spec.web` 中配置 `bind`、`tokenFile`、`protectedTransport: true`
和 `pairingExchangeUrl`（例如 `https://pair.example.org`）。令牌至少 32 字节。
先配置可信 HTTPS 反向代理，保护传输的声明本身不会启用 TLS。仅对外发布
`POST /api/v1/pairing/submit` 与 `POST /api/v1/pairing/receipt`，管理接口保持私有。
不要记录请求或响应正文。重启 Egress 后在私有终端执行以下命令。

```sh
pathchordctl --socket /tmp/pathchord-egress.sock enroll invite --endpoint exit.example.org:7443 --qr
```

邀请码含有单次凭据。关闭终端录制，避免截图、重定向和共享回滚缓冲区。
在 Android 核对 HTTPS 来源并提交。在 Egress 控制台独立核验待审批设备指纹，
再批准或拒绝。邀请自签发起十分钟有效。过期或取消后需要重新签发。

### 从桌面端提交邀请

1. 停止桌面端自管的服务或断开对独立服务的管理连接。打开 **配置**，
   选择 **粘贴连接卡或邀请**。若已有私密二维码图片，选择 **二维码选项** →
   **打开二维码图片**。避免保存或分享邀请截图。
   邀请属于私密凭据，粘贴后请清除剪贴板历史。审批期间保持窗口打开。打开核对界面不会发送请求。
2. 分别核对 HTTPS 来源、Egress ID、数据端点和完整 Egress 指纹。
   与管理员核对本机设备 ID 和指纹，勾选确认后选择 **提交申请**。
3. 管理员在 Egress 控制台的设备管理页核对设备 ID 和指纹，批准待处理请求。
   在桌面端选择 **查询审批结果**。查询失败时在原对话框重试。
   如果提交过程本身中断，请先与管理员确认结果，再申请新邀请。
4. 批准后选择 **保存并选用**，另行启动配置。关闭核对窗口会丢弃本机回执，
   管理员仍可在 Egress 查看并取消未决申请。已拒绝、取消或过期的邀请无法保存为配置。

### TLS 1.3 v2 登记

`pathchordctl keygen` 写入 `PATHCHORD-IDENTITY-V2` 文件头、自签名 ML-DSA-65 PEM
证书及对应的 PKCS#8 PEM 私钥。软件包中以 `.key.json` 结尾的路径也使用这一格式。
身份文件须保密，Unix 权限设为 `0600`。
命令输出和 JSON 的 `public_key` 字段是 1,952 字节原始公钥的 SHA-256 摘要，
采用无填充 base64url 编码。

两端须一起升级。替换 Noise 测试部署时，停止两个服务，另选未使用的路径生成新身份，
指定新的 `authorizationDb`，更新两端身份路径和 Egress 的 `publicKey`，
移除过时的 `nextPublicKey` 和 `previousIdentityFingerprint`，
启动 Egress 并登记新的 Ingress 指纹后再启动 Ingress。单独保留旧文件。
已有的 TLS v2 身份可继续使用。缺少匹配持久回执的订阅缓存需成功刷新后才能参与转发。

[轮换凭据](../../openspec/specs/configuration/spec.zh-CN.md#tls-v2-身份与凭据轮换)时，
先在未使用的路径生成新身份，再独立核验新指纹。

- **Ingress** — 在 Egress 上运行 `pathchordctl --socket /tmp/pathchord-egress.sock enroll stage-key --ingress-id local-ingress --public-key NEXT_FINGERPRINT`。
  使用新身份重启 Ingress，验证连接后，在 Egress 上运行
  `pathchordctl --socket /tmp/pathchord-egress.sock enroll promote-key --ingress-id local-ingress`。
  提升操作会撤销旧指纹并关闭用它认证的 Session。
- **Egress** — 在 Ingress 的 `Egress` 资源中设置 `nextPublicKey` 并重启 Ingress。
  将原指纹写入 `EgressService.spec.previousIdentityFingerprint`，使用新身份重启 Egress。
  验证连接并移除原指纹字段后，将新指纹移到 `publicKey`，删除 `nextPublicKey` 并重启 Ingress。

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
