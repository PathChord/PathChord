# Linux 透明代理与 TUN 监听器

[English](transparent-proxy.md) | **简体中文**

[部署与本地操作](deployment.zh-CN.md) · [服务权限](deployment.zh-CN.md#软件包服务账号与权限)

## TPROXY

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

## 网关自动接管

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

## TUN 设备与路由

[`ingress-tun.yaml`](../../examples/ingress-tun.yaml) 示例创建名为 `PathChord`、地址为
`198.18.0.1/30`、MTU 为 1500 的 TUN 接口，并通过相同的策略和 fallback 路由承载 TCP 与 UDP
数据包。运行 Ingress 的账号必须有权限创建和配置 TUN 设备。把所需的主机路由添加到该接口，
并在把主机流量导入之前保留规范中描述的受保护端点旁路。FreeBSD 拒绝透明监听器和 TUN；
Windows 通过原生适配器提供 TUN 支持。

## 启动 Ingress 与检查路由

显式指定任一示例启动，避免特权配置被账号默认配置意外加载：

```sh
sudo ./target/release/pathchord-ingressd --config examples/ingress-tproxy.yaml
sudo ./target/release/pathchord-ingressd --config examples/ingress-tun.yaml
```

TPROXY 和 TUN 监听器接收 IP flow，因此路由匹配原始 IP 地址、端口、协议和可用的进程元数据。
原始数据包不包含 hostname 时，要求域名的策略条件不会匹配。
