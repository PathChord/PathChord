# Linux transparent and TUN listeners

**English** | [简体中文](transparent-proxy.zh-CN.md)

[Deployment and local operation](deployment.md) · [Service privileges](deployment.md#packaged-service-identities-and-privileges)

## TPROXY

The [`ingress-tproxy.yaml`](../../examples/ingress-tproxy.yaml) example starts
Linux TPROXY TCP/UDP interception on `0.0.0.0:15001`, using packet mark `1` and
policy-routing table `100`. The host packet-filter rules that send traffic to
the listener and apply the mark remain administrator-owned; they MUST use the
same bind address, mark, and route table. PathChord owns only the matching
policy-routing objects and removes only objects that still match its journal.
The service requires the privileges needed to create transparent sockets and
manage those routes, such as root or the equivalent `CAP_NET_ADMIN` and
`CAP_NET_RAW` capability set.

The [`ingress-tproxy-ebpf.yaml`](../../examples/ingress-tproxy-ebpf.yaml)
example selects `backend: ebpf` and attaches a small Linux TC classifier to the
administrator-selected `lan0` ingress interface. It marks only TCP/UDP packets
for the existing TPROXY policy route; the transparent listener, original-target
handling, UDP associations, and Path/Session policy remain in userspace. The
eBPF backend requires `clang` at build time and `bpftool`, `tc`, BPF/BTF kernel
support, and privileged network administration at runtime. It is intentionally
interface-bound and requires `allowedSources`; use the ordinary TPROXY backend
when the host cannot provide those capabilities.

## Managed gateway routing

For managed delivery, start with [the gateway example](../../examples/ingress-kernel-routing.yaml).
Set the LAN interface, source ranges, fixed port, unused mark and route table.
The example permits NTP to documentation addresses and rejects other ordinary
flows. Replace those addresses and configure your proxy policy before deployment.
A bare address in `allowedSources`, `sourceNetworks`, `targetNetworks` or
`targetHosts` denotes a single host (`/32` or `/128`). Keep domain and IP
alternatives in one `targetHosts` list. Separate match fields must all match.

With `kernelRouting: true`, both backends require nftables with TPROXY, FIB,
conntrack and UDP timeout support. The default backend requires no BPF tools.
Use `backend: ebpf` for the bundled TC classifier. Provide forwarding,
return routes or NAT and firewall protection for the listener port. From a
console, remove overlapping delivery rules before starting Ingress. Inspect
`kernel_routing.direct_packets` and `kernel_routing.intercepted_packets` in
the listener list after a test connection. Counters reset on table replacement.
Stop Ingress before reverting to administrator rules. If cleanup reports a
conflict, compare the private platform journal with `nft -a list ruleset`
before removing any objects manually.

## TUN device and routes

The [`ingress-tun.yaml`](../../examples/ingress-tun.yaml) example creates a
`PathChord` TUN interface at `198.18.0.1/30` with MTU 1500 and carries TCP and
UDP packets through the same policy and fallback route. The account running
Ingress needs permission to create and configure the TUN device. Add the
desired host routes to the interface and preserve the documented protected
endpoint bypasses before directing host traffic into it. FreeBSD rejects both
transparent and TUN listeners; TUN support is available on Windows through its
native adapter.

## Start Ingress and check routing

Start either example explicitly so a privileged configuration is never picked
up accidentally from the account default:

```sh
sudo ./target/release/pathchord-ingressd --config examples/ingress-tproxy.yaml
sudo ./target/release/pathchord-ingressd --config examples/ingress-tun.yaml
```

TPROXY and TUN listeners accept IP flows, so routing matches the original IP
address, port, protocol, and available process metadata. Domain-only policy
conditions do not match a flow whose original packet contains no hostname.
