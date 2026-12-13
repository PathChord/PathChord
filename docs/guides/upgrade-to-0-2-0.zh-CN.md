# 从 PathChord v0.1.2 升级到 v0.2.0

[English](upgrade-to-0-2-0.md) | **简体中文**

**配对部署存在破坏性变更。** v0.2.0 已移除 Noise v1，每条 Path 都要求 TLS 1.3
和第 2 版线协议。v0.1.2 节点无法加入 v0.2.0 的 Session。请为 Egress 和所有连接它的
Ingress 安排同一维护窗口。切换期间现有连接会断开。

配置资源继续使用 `apiVersion: pathchord.io/v1`，请保留原值。如果 Ingress 仅使用
本地直连或普通代理路由，可以跳过身份更换和登记步骤。仍需检查下文的启动参数、
订阅和自动化脚本变更。

## 安装前检查

1. 保存旧安装包、服务定义和覆盖配置。查明各角色实际使用的配置、私有身份文件、
   凭据、状态目录和数据库。记录已授权的 Ingress ID、标签和访问状态。妥善保护备份。
2. 检查自定义服务单元、容器命令和脚本是否使用了下表中已移除的参数。软件包升级
   可能自动重启运行中的服务。替换软件包或状态前先停服，再备份数据库及其配套的
   SQLite 文件。
3. 确认升级期间能够刷新订阅。使用 Alpine 时，安装前通过可信渠道核对新的 APK
   签名公钥。验签方法见[打包指南](../../packaging/README.md#package-version)。

## 将启动参数迁入配置资源

使用 `--config` 或 `--config-dir` 为 `pathchord-ingressd` 和 `pathchord-egressd`
选择配置源。Egress 必须有且仅有一个 `EgressService`，已有资源时将设置合并进去。
Ingress 最多允许一个 `IngressService`。下表中的字段都相对于对应资源的 `spec`。

| 需要移除的 v0.1.2 参数 | v0.2.0 配置字段 |
| --- | --- |
| Ingress `--ingress-id`、`--data-dir`、`--credentials-dir` | `ingressId`、`dataDir`、`credentialsDir` |
| Egress `--egress-id`、`--authorization-db` | `egressId`、`authorizationDb` |
| Egress `--bind` | 单地址用 `bind`，地址列表用 `binds`，两者互斥 |
| Egress `--max-wire-bandwidth-bps`、`--max-inbound-target-connections` | `maxWireBandwidthBps`、`maxInboundTargetConnections` |
| Egress `--quota-remaining`、`--traffic-multiplier-basis-points` | `quotaRemaining`、`trafficMultiplierBasisPoints` |
| 两端 `--web-bind`、`--web-token-file` | `web.bind`、`web.tokenFile` |
| 两端 `--web-origin`、`--web-protected-transport` | `web.allowedOrigins` 为列表，`web.protectedTransport` 为布尔值 |

两端都保留 `--identity` 和 `--socket` 作为本次启动的覆盖参数。Egress 也接受
`--control-socket`。使用自定义 Ingress 目录时，显式设置两个存储路径。按
[启动参数迁移指南](deployment.zh-CN.md#迁移守护进程启动参数)核对服务实际使用的状态目录。

## 更换 Noise 身份并重新登记

以 `PATHCHORD-IDENTITY-V1` 开头的文件不能复用。仅凭扩展名无法判断身份格式。
已经使用 `PATHCHORD-IDENTITY-V2` 的部署可以保留现有 TLS 身份和匹配的数据库。

1. 在两端各自使用 v0.2.0 的 `pathchordctl keygen`，在未使用的路径生成新身份。
   为两端服务设置 `spec.identity`，确保对应服务账号能读取文件。Unix 文件权限设为
   `0600`。两端仅交换经过独立核验的公钥指纹。
2. 在 Egress 将 `spec.authorizationDb` 指向**新数据库**。在 Ingress 将每个
   `Egress.spec.publicKey` 更新为对应的 Egress 指纹。`public_key` 输出现在表示
   ML-DSA-65 公钥的 SHA-256 指纹。旧 Noise 公钥即使编码长度相同也不能使用。
   在本次迁移中清除过时的 `nextPublicKey` 和 `previousIdentityFingerprint` 设置。
3. 验证两端配置，先启动 Egress。为获准接入的每个 Ingress ID 登记新指纹和所需标签。
   不要重新启用已撤销或禁用的客户端。登记完成后再启动 Ingress。具体命令见
   [两端登记示例](deployment.zh-CN.md#ingress-与-egress-登记)。

## 检查订阅和脚本

- **缓存刷新。** v0.1.2 的规范化缓存使用版本 3。升级到版本 4 后，旧缓存中的节点
  必须成功刷新才能承载流量。离线冷启动可能导致订阅不可用。每个订阅都要使用独立的
  `cache.path`，包括通过管理接口覆盖的配置。相对路径以 `dataDir/subscriptions` 为基准。
- **Transit 兼容性。** 将 Meek 换成服务端支持的传输方式。导入的 `direct` 节点会被拒绝。
  对于 `proxy: direct` 规则，移除非空的 `require`，或改选符合条件的代理。Clash 导入的
  SOCKS5、SS、VLESS、VMess、Trojan 和 AnyTLS 节点，省略 `udp` 时默认关闭 UDP。
  启用前请核对[适配器契约](../../openspec/specs/transit-proxies/spec.zh-CN.md)。
- **自动化脚本。** 将 `pathchordctl export-diagnostics --output FILE` 改为
  `pathchordctl export-diagnostics --file FILE`，指定尚不存在的文件。机器可读输出使用
  `-o json`，检查依赖终端表格格式的脚本。源码构建请指定角色守护进程和
  `pathchordctl`。工作区已移除 `pathchord-cli` 和 `pathchord-noise` 两个包。

## 验证和回滚

使用 Linux 软件包时，请在各自主机上**以服务账号身份**校验对应角色的配置，再启动服务。
能访问控制套接字的用户不一定有权读取私有状态目录。请按实际情况替换配置目录。

```sh
pathchordctl -C /etc/pathchord/egress config validate --role egress
pathchordctl -C /etc/pathchord/ingress config validate --role ingress
```

在 Egress 执行 `pathchordctl enroll list` 核对授权。在 Ingress 执行
`pathchordctl is-ready --quiet` 和 `pathchordctl get subscriptions`。
配对部署还需执行 `pathchordctl is-connected --quiet` 和 `pathchordctl get sessions`，
逐一核对**每个**预期的 Egress，并通过各个目标监听器发出实际请求。只要一个 Session
满足连接条件，连通性检查就可能成功，其他 Egress 仍可能不可用。

如果切换失败，停止两端服务，单独保留新状态，成套恢复旧二进制、启动参数、配置、
身份和匹配的数据库快照。先启动旧版 Egress，再启动对应的 Ingress。仅降级软件包
无法恢复 Noise 信任关系。
