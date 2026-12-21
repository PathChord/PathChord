# 在 Linux 上使用 Docker

[English](docker.md) | **简体中文**

[部署与本地操作](deployment.zh-CN.md) · [Ingress 与 Egress 登记](enrollment.zh-CN.md)

在与镜像匹配的仓库检出目录中使用 Docker Compose v2 或更高版本，按需选择角色。
Compose 默认使用 `pathchord-egress:local` 和 `pathchord-ingress:local`。
普通配置以 UID/GID `10001:10001` 运行，移除所有 Linux 能力，并在
`/run/pathchord` 下使用私有套接字。配置目录应允许该账号读取且以只读方式挂载。
私有状态须放在资源目录之外。

## 选择镜像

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

## 初始化 Egress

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

## 运行 Ingress 显式代理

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

## 登记新 Ingress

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

## 按需启用 Linux 透明接入

使用前请检查[透明接入配置](../../packaging/docker/transparent/)。这些示例默认直连，每个 Compose 项目选择一种模式。

- `compose.tun.yaml` 让应用与 Ingress 共享网络命名空间。请一起替换占位应用的镜像和命令，
  保持应用 UID 为 10002。示例仅接管该用户的非本地 IPv4 流量，本地 DNS 存根和 IPv6 可以绕过此路由。
  Ingress 需要 `/dev/net/tun`，路由初始化服务和 Ingress 均以 root 运行且只保留 `NET_ADMIN`。
  计划维护前先停应用，网络命名空间丢失后重建整个项目。TUN 消失时流量可能直连。
- `compose.tproxy.yaml` 使用宿主机网络，以 root 运行且只保留 `NET_ADMIN`。
  `compose.redirect.yaml` 仅处理 TCP，无需额外能力。请替换示例中的客户端网段和 DNS 地址。
  接入客户端前由管理员在网关配置流量投递和上游绕行，TPROXY 的监听地址、标记和路由表须与配置一致。
  保留网关状态卷以便根据路由日志恢复。

## 升级时保留状态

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
