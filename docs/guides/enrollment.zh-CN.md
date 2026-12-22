# Ingress 与 Egress 登记

[English](enrollment.md) | **简体中文**

[部署与本地操作](deployment.zh-CN.md) · [服务状态检查](deployment.zh-CN.md#服务状态和脚本检查)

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

## 桌面端登记指引

打开 **Egress → 我的设备 → 如何在 Egress 上授权本设备？**，首先会看到命令行步骤。
在 Egress 主机上使用 `pathchordctl` 即可完成登记，无需开启 Web 控制台。
替换示例中的 ID、指纹和端点，通过独立可信渠道核对目标服务、设备 ID 和完整指纹。
`enroll add` 会立即授权。使用自定义控制端点时，在 `pathchordctl` 后加 `--socket PATH`。

```sh
pathchordctl enroll add --egress-id exit \
  --ingress-id local-ingress --public-key INGRESS_FINGERPRINT
pathchordctl describe enrollment local-ingress
pathchordctl enroll export --endpoint exit.example.org:7443 \
  --file connection.json
```

展开 **Web 控制台（可选）** 可查看另一种登记方式。

Egress 默认不开启 Web 控制台。如果管理员已启用，请打开 **设备 → 添加设备**，
导入登记请求 JSON 或二维码图片，独立核验 ID 和完整指纹后点击 **登记**。
选择 **连接卡**，填写客户端可达的端点，将生成的 JSON 或二维码发回 Ingress。

桌面端会为每个已保存的 Egress 显示 **连接诊断**。新鲜 Session 且存在就绪 Path
才是正向连通证据。观测过期或缺失时，授权状态保持未知。路径准入拒绝、握手失败、
端点超时和没有可用 Transit Proxy 会分别提示。界面不会根据缺少 Session 推断授权状态。

## 用文件或终端二维码登记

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

## 可选的远程邀请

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

## 从桌面端提交邀请

1. 如已连接独立服务，请先断开管理连接。打开 **Egress**，
   选择 **粘贴连接卡或邀请**。若已有私密二维码图片，选择 **二维码选项** →
   **打开二维码图片**。避免保存或分享邀请截图。
   邀请属于私密凭据，粘贴后请清除剪贴板历史。审批期间保持窗口打开。打开核对界面不会发送请求。
2. 分别核对 HTTPS 来源、Egress ID、数据端点和完整 Egress 指纹。
   与管理员核对本机设备 ID 和指纹，勾选确认后选择 **提交申请**。
3. 管理员在 Egress 控制台的设备管理页核对设备 ID 和指纹，批准待处理请求。
   在桌面端选择 **查询审批结果**。查询失败时在原对话框重试。
   如果提交过程本身中断，请先与管理员确认结果，再申请新邀请。
4. 批准后选择 **添加 Egress** 或 **保存并重启**。核对 **路由**，如服务已停止则另行启动。关闭核对窗口会丢弃本机回执，
   管理员仍可在 Egress 查看并取消未决申请。已拒绝、取消或过期的邀请无法用于添加 Egress。

## TLS 1.3 v2 登记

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
