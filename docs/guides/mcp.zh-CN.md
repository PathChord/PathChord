# MCP 访问与权限

[English](mcp.md) | **简体中文**

[部署与本地操作](deployment.zh-CN.md) · [Windows 与 Linux 桌面客户端](desktop.zh-CN.md)

## 本地 MCP 访问

打开 **设置**，选择 **启用 MCP**，再选择 **复制 MCP 配置**。
将生成的 `mcpServers.pathchord` 条目合并到本地 Agent 配置中并重新连接。
随桌面端安装的 CLI 通过专用桌面端点运行 `mcp-stdio`，不会打开网络端口。
同一操作系统账户下的其他进程也可以使用该授权。

调用 `get_status` 时无需参数。缺失的观测值返回 `null`。
选择 **禁用 MCP** 可撤销访问。隐藏到托盘会保留连接。
**退出** 会结束桌面 MCP 访问并停止桌面端托管的 Ingress。
独立安装的系统服务保持自身的运行周期。若 Agent 提示桌面端不可用，
请重新打开桌面端，检查设置并重新连接。

## 远程 MCP 访问

在 **设置 → 远程 MCP** 输入本机 IP 和端口，例如 `192.168.1.100:9843`。回环地址仅限本机访问。
选择 **生成证书** 可在不启动监听的情况下创建自签名证书。若两个文件均不存在，
**启动远程 MCP** 也会生成证书。证书覆盖所填 IP，有效期一年。
选择 **查看证书** 可检查或复制证书，选择 **下载证书** 可将公开证书保存为新的 PEM 文件。
在 Agent 中配置信任前请通过独立渠道核验该证书。

私有目录下的 `mcp-cert.pem` 保存 PEM 证书链，`mcp-key.pem` 保存未加密的 PKCS#8 私钥。
请妥善保管私钥。客户端会复用已有证书和密钥。如更换 IP 或证书过期，请先停止监听并部署匹配的可信证书和密钥。
如缺失其中一个文件，须手动修复。通过防火墙限制可访问的客户端。
用原生 Streamable HTTP 客户端连接界面显示的 URL。携带 Origin 的请求会被拒绝。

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

## MCP 权限和恢复

使用 **本地权限** 或 **自定义令牌** 逐项授权，只开放 Agent 所需的操作。
选择 **执行前确认** 后，写入会进入一次性审批队列。在 **MCP 审批与恢复** 中选择
**刷新请求**。批准后五分钟内使用原请求键重试完全相同的调用。拒绝或提案改变后
需要重新审批。Agent 不能自行授权。不要把令牌粘贴到提示词中。使用 **审计记录**
查看近期结果。参见[权限矩阵](../../openspec/specs/ingress-control-plane/spec.zh-CN.md#requirement-mcp-scope-mapping)。

1. 切换目录或启动 Ingress 后调用 `get_capabilities`。使用 `explain_route`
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
需要提权接管或无法获得交互审批的操作会被拒绝。仅桌面界面可以切换目录。监听器编辑还需要 `listeners:write`。

## 安装独立 MCP 服务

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
标记文件时，启动服务会同时启动当前目录的 Ingress。

为服务客户端授权时，以服务账户或能访问私有目录的管理员身份运行以下示例。
Windows 上请替换为状态目录绝对路径并使用随附的 CLI。标准输出含有 Bearer 凭据，
请妥善保护。

```sh
pathchordctl mcp-grant "$HOME/.local/share/pathchord-mcp" --scope config:read --scope diagnostics:run
```

授权文件保存令牌验证值。删除私有目录中的 `mcp-grant-<id>.json` 即可立即撤销。
轮换时先签发新授权，更新 Agent 后撤销旧授权。使用 OAuth 时，客户端授权可通过
含有 `scopes` 和 `review` 数组的 `access` 对象替代节点快捷选项。
仅令牌同时具备的权限生效。独立服务拒绝需要审批的变更。请通过桌面端完成注册。
