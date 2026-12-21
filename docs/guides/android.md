# Android Ingress client

**English** | [简体中文](android.zh-CN.md)

[Deployment and local operation](deployment.md) · [Ingress and Egress enrollment](enrollment.md)

## Build the Android debug host

Use JDK 21, the repository Rust toolchain and an Android SDK with command-line
tools and platform tools on PATH. Set `ANDROID_HOME` to that SDK. Run from the
repository root. The native build must precede APK assembly.

```sh
sdkmanager 'platforms;android-37.2' 'build-tools;37.0.0' 'ndk;30.0.16248370'
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk --locked --version 4.1.2
scripts/build-android.sh
android/gradlew -p android :app:assembleDebug :app:assembleDebugAndroidTest
python3 android/check-apk.py
```

Run `android/smoke-test.sh emulator-5554` on a disposable Android 9 or newer
x86_64 emulator, substituting its serial. The script installs the debug and test
APKs, changes test VPN consent and resets consent to the system default on exit.

For manual checks, install `android/app/build/outputs/apk/debug/app-debug.apk`
on a dedicated test device. Open PathChord Debug, start it and approve Android
VPN consent. The VPN captures IPv4 and IPv6 traffic from other apps. First launch
uses the [public TUN example](../../examples/ingress-tun.yaml), with direct
forwarding and DNS sent to `9.9.9.9:53`. This profile provides no encrypted
Egress tunnel. Stop from the notification. Uninstalling
`org.pathchord.android.debug` removes local debug state.

## Use the Android client

Select a profile and tap **Edit profile**. Switch between **Fields** and
**YAML** or add a subscription. YAML may display private URLs and formatting
removes comments. Keep the fixed TUN settings, choose **Validate and review**,
verify the Egress fingerprints and **Save a copy**. The copy keeps local rules
and geographic data. The original and running VPN remain unchanged.
Apply the copy separately or switch back to the original.

The interface follows the system theme and supports English and Simplified
Chinese. Navigation moves from the bottom to the side on wide screens.
On wide screens **Overview** keeps the VPN controls, profile and connection
counts in one column and traffic and active connections in the other.
Scroll the connection list independently. Narrow windows and larger font
settings can switch the layout back to one column. The peak label in the
wide chart shows the highest upload or download rate in the visible window.
Tap the profile or app coverage row to change that selection.
The top-right shortcut opens **Data** for the requested network mode.

1. Open **Settings → Profiles** and select **Import YAML file**. Choose one self-contained
   multi-document YAML file up to 4 MiB. Start from the [TUN example](../../examples/ingress-tun.yaml).
   Keep its single TCP and UDP listener, address and MTU. Include a DNS policy.
   Omit host paths, Web Gateway settings, geodata files, subscription disk caches
   and external credential references. The app rejects those resources.
2. For an Egress route, set a unique `IngressService.spec.ingressId` in the
   profile. Choose **Generate identity** once and use **Copy fingerprint** to copy the public fingerprint.
   Follow [enrollment](enrollment.md) on each Egress using this
   ID and fingerprint. Verify the Egress ID and public key independently before
   using the profile. Direct and ordinary Proxy profiles need no Egress identity.
3. In **Settings → Apps**, choose all apps, only selected apps, or all except selected apps.
   PathChord always excludes itself. Start the VPN or apply the change and
   approve Android consent. Review the target profile, app scope and ordered rule changes before a restart. A replacement briefly interrupts capture.
4. Check **Overview** for the running profile, network, Sessions, ready Paths,
   traffic and active connections. **Nodes** refreshes configured subscriptions.
   A preference affects eligible new ordinary Proxy flows. Latency checks
   require an enabled node probe policy. Preferences and fetched nodes reset
   when the service restarts. A change of physical network keeps the VPN
   and TUN running.

If activation fails, check the running profile on **Overview**. A previous
selection can remain saved even if the VPN could not be restored. Resolve
missing apps before retrying. Loss of a Keystore key requires explicit
recovery or re-enrollment. Uninstalling clears the app identity and profiles.
Stop the VPN before replacing an installation. A signed in-place upgrade with
the same app ID and key preserves private data.

While the VPN is active, **Overview** plots upload and download rates from
successive application payload counters for up to 30 seconds. Returning to
the page starts a new sample window. The totals remain cumulative for
the running VPN. **Nodes** lets you filter by node name or protocol.

Switching tabs changes which statistics the app reads. **Overview** and
**Nodes** request a management snapshot. **Data** reads per-network counters.
**Profiles** and **Apps** skip both reads. Leaving the screen stops UI
sampling. Configured subscription refreshes still run while the VPN is
active. If no eligible network is available, scheduled probes pause and
resume without replaying missed batches.

## Choose Android exits by app and destination

Select the profile and open **Routes**. VPN application lists decide which apps are captured. For captured traffic, add up to 128 local rules per profile. Put specific rules first. For example, select an app and TCP port 443 and choose an Egress. Its Session still selects Paths automatically. Selecting an ordinary proxy node or group uses that proxy as the exit. Direct and Reject are also available.

Enabled rules match in order. Conditions across fields must all match and alternatives within a field are interchangeable. The first match wins even if its exit fails. Unmatched flows use the profile. On Android 10 or newer an app condition needs a known owner and must include every visible package sharing that UID. Android 9 supports destination rules only. Hostname and GeoSite matching require an unambiguous live DNS observation in this VPN. Cached or encrypted DNS can leave the name unknown. Import GeoIP and GeoSite files locally before using their sets. Add a final Reject rule if unknown traffic must be blocked.

Restart the VPN to activate saved changes. Match counters cover this run and include failed attempts. Device rules and imported databases stay outside the portable YAML.

## Choose an Android network mode

Open **Data**. The requested mode is saved on this device for all profiles.
Choose a mode, review the cost warning and switch on **I allow cellular use
for this mode** for any optional mode. Select **Apply network settings**.
With the VPN running, compare **Requested** and **Effective** and check the
state of each Egress. **Return to system default** releases additional cellular
requests. Android can still select cellular as its default network.

| Mode | When to use it | Cellular cost |
|---|---|---|
| System default | Follow Android and avoid a second network request. This is the initial setting. | Android can route all traffic over cellular. |
| Cold standby | Prefer Wi-Fi and request cellular after Wi-Fi becomes unavailable. | No proactive cellular maintenance while Wi-Fi is eligible. An outage can move the rest of a transfer to cellular. |
| Hot standby | Keep a restricted cellular reserve for compatible Egress Sessions. | Authentication and liveness consume data and power even when idle. Promotion enables payload in both directions. |
| Aggregation | Let eligible Paths use both networks for ordinary traffic. | Cellular may carry substantial uploads and downloads even with Wi-Fi available. |

Both standby modes prefer stable Wi-Fi again on its return. Android or the
carrier may deny simultaneous connectivity. An unsupported peer, a Path ceiling
or a network restriction can prevent creation of a reserve. Check **Data**
before relying on standby. A surviving Path, promoted reserve or timely
[Session recovery](observability.md#diagnose-a-temporary-transport-gap) can
preserve existing Egress Streams. Applications can time out sooner. Direct and
ordinary Proxy connections may require a retry after handoff.

## Control Android data charges

Leave **Allow roaming** off to exclude networks reported as roaming.
**Suppress optional copies on cellular** is on by default. Primary traffic,
ordinary retransmissions and necessary control still consume data. When a
peer cannot enforce a per-Path restriction, the Session may have to disable
copies entirely or exclude that Path.

Enter a positive whole number under **Metered allowance in bytes** and apply
the settings. For example, `1000000000` sets a decimal 1 GB limit. An empty
field removes the limit. The allowance includes observed uploads, downloads,
retries and background traffic on all networks Android marks metered,
including metered Wi-Fi. It survives a restart and profile change. When the
allowance runs out, choose an eligible unmetered network, increase the limit
or confirm **Reset**. A reset affects every profile and can
resume metered traffic immediately.

**Overview** shows application payload. **Data** shows transport traffic by
network generation. These values measure different layers. Bytes already in
flight can cross the threshold, a crash can leave reserved bytes charged, and
radio overhead or system traffic can change your bill. Check your carrier's
usage records before relying on the remaining balance. If accounting is
unavailable, check device storage and recheck **Data** before retrying.
