#!/bin/bash
# Boot an isolated x86_64 Linux guest from a matching host kernel/module tree.
# Pass the pathchord-ingress lib test executable and optionally bpftool.
set -euo pipefail
test_binary=${1:?expected path to the Ingress Rust lib test executable}
bpftool=${2:-}
service_test=${3:-}
work=$(mktemp -d /tmp/pc-nft-lab.XXXXXXXX)
echo "Guest log at $work.log"
trap 'rm -rf -- "$work" "$work.cpio"' EXIT
kernel=${KERNEL:-/boot/vmlinuz-linux-zen}
version=$(file "$kernel"|sed -E 's/.*version ([^ ]+) .*/\1/')
mkdir -p "$work"/{proc,sys,dev,tmp,run,var/run,usr/bin,etc}
ln -s usr/bin "$work/bin"
strip -o "$work/test" "$test_binary"
if [ -n "$service_test" ]; then
    strip -o "$work/service-test" "$service_test"
    ldd "$work/service-test" | awk '/=> \// {print $3}' | xargs -r cp -L --parents -t "$work"
fi
if [ -n "$bpftool" ]; then
    cp "$bpftool" "$work/bin/bpftool"
    ldd "$work/bin/bpftool" | awk '/=> \// {print $3}' | xargs -r cp -L --parents -t "$work"
fi
for cmd in /usr/bin/{bash,mount,nft,kmod,ip,tc,cat,uname,sleep,timeout} "$work/test";do
 if [ "$cmd" != "$work/test" ];then cp -L --parents "$cmd" "$work";fi
 ldd "$cmd" |awk '/=> \// {print $3} /^\s*\// {print $1}' | xargs -r cp -L --parents -t "$work"
done
cp -L --parents /lib64/ld-linux-x86-64.so.2 "$work"
ln -s kmod "$work/bin/modprobe"
mkdir -p "$work/lib/modules/$version"
cp /lib/modules/"$version"/modules.* "$work/lib/modules/$version/"
for mod in tun nft_tproxy nft_fib_inet nft_ct nf_conntrack nft_chain_nat nft_nat nf_tables veth sch_ingress cls_bpf;do
 modprobe -S "$version" --show-depends "$mod" |awk '/^insmod/{print $2}'|xargs -r cp --parents -t "$work"
done
cat >"$work/init" <<'INIT'
#!/bin/bash
export PATH=/usr/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
uname -a
for mod in tun nft_tproxy nft_fib_inet nft_ct nf_conntrack nft_chain_nat nft_nat nf_tables veth sch_ingress cls_bpf;do modprobe "$mod";done
ip link set lo up
if [ -x /service-test ]; then
    PATHCHORD_CAPTURE_LAB=guest /service-test capture_owns_only_fresh_adapter_routes --ignored --nocapture
    echo "CAPTURE_EXIT=$?"
fi
/test desktop_tun_create_and_release --ignored --nocapture
echo "TUN_EXIT=$?"
if [ -x /usr/bin/bpftool ];then mount -t bpf bpf /sys/fs/bpf; export PATHCHORD_TEST_TC=1; bpftool version;fi
ip netns add client
ip link add lan0 type veth peer name eth0 netns client
ip addr add 192.0.2.1/24 dev lan0
ip link set lan0 up
ip -6 addr add 2001:db8:1::1/64 dev lan0 nodad
ip -6 route add 2001:db8:2::/64 dev lan0
ip route add 198.51.100.0/24 dev lan0
ip -n client addr add 192.0.2.2/24 dev eth0
ip -n client link set eth0 up
ip -n client -6 addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n client -6 route add default via 2001:db8:1::1
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
ip -n client route add default via 192.0.2.1
echo 1 >/proc/sys/net/ipv4/ip_forward
nft 'add table inet observe'
nft 'add chain inet observe trace_in { type filter hook prerouting priority -301; }'
nft 'add rule inet observe trace_in iifname "lan0" meta nftrace set 1'
nft monitor trace > /tmp/trace &
monitor=$!
sleep 0.2
/test managed_nft_real --ignored --nocapture --test-threads=1
echo "TEST_EXIT=$?"
kill "$monitor"
cat /tmp/trace
nft delete table inet observe
if [ -x /usr/bin/bpftool ]; then
    ip netns add sink
    ip link add wan0 type veth peer name eth0 netns sink
    ip addr add 198.18.0.1/24 dev wan0
    ip link set wan0 up
    ip -n sink addr add 198.18.0.2/24 dev eth0
    ip -n sink link set eth0 up
    ip -n sink route add default via 198.18.0.1
    /test gateway_comparison --ignored --nocapture
    echo "BENCH_EXIT=$?"
fi
nft list ruleset
if [ -x /service-test ]; then
    export PATHCHORD_CAPTURE_LAB=guest
    ip link add lan1 type veth peer name eth1 netns client
    ip addr add 192.0.3.1/24 dev lan1
    ip link set lan1 up
    ip -n client link set eth1 up
    ip -n client addr add 192.0.3.2/24 dev eth1
    ip -n client addr add 203.0.113.1/32 dev lo
    ip -n client link set lo up
    ip route add default via 192.0.3.2 dev lan1 metric 200
    ip netns exec client timeout 55 /service-test desktop_capture_sink --ignored --nocapture &
    sink_pid=$!
    for n in {1..50}; do if [ -f /tmp/sink-ready ]; then break; fi; sleep 0.1; done
    PATHCHORD_DESKTOP_LINKS='{"primary":"lan0","secondary":"lan1","mode":"cold"}' timeout 50 /service-test desktop_capture_switches_live_flows --ignored --nocapture
    echo "LINK_EXIT=$?"
    wait "$sink_pid"
    echo "SINK_EXIT=$?"
fi
echo o >/proc/sysrq-trigger
sleep 15
INIT
chmod +x "$work/init"
(cd "$work" && find . -print0|cpio --null -o -H newc) > "$work.cpio"
timeout 240 qemu-system-x86_64 -accel tcg -cpu max -m 1024 -smp 2 -display none -serial stdio -nodefaults -no-reboot -kernel "$kernel" -initrd "$work.cpio" -append 'console=ttyS0 quiet panic=1 nokaslr' > "$work.log" 2>&1
grep -v "^trace id" "$work.log"
grep -q "trace id" "$work.log"
if [ -n "$service_test" ]; then
    for phase in CAPTURE LINK SINK; do grep -q "^${phase}_EXIT=0" "$work.log"; done
fi
grep -q '^TUN_EXIT=0' "$work.log"
grep -q '^TEST_EXIT=0' "$work.log"
grep -q 'test result: ok. [1-9]' "$work.log"

if [ -n "$bpftool" ]; then
    grep -q '^BENCH_EXIT=0' "$work.log"
    test "$(grep -c '^HITS mode=' "$work.log")" -eq 3
fi
