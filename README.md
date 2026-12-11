<p align="center"><img src="ios/App/Assets.xcassets/AppIcon.appiconset/icon-1024.png" width="88" alt="maski"></p>

# maski

[Русская версия](README.ru.md) · [Protocol and design](PROTOCOL.md) · [Quick start](#quick-start) · [iPhone](ios/README.md) · [Mac](ios/Mac/README.md) · [Measurements](#measurements)

**maski is a self-hosted IPv4 VPN built for changing networks.** The Rust core carries packets from a TUN interface in QUIC DATAGRAMs using MASQUE [CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484) over HTTP/3. When the path changes, the client tries to move the existing connection to a fresh socket. If the connection has expired, it reconnects.

| Component | Platform | Features |
|---|---|---|
| Server | Linux | Multiple users, fixed or pooled tunnel addresses, certificate pinning or a PEM chain |
| CLI | Linux, macOS | Interface selection, fallback interfaces, a connection probe that runs without TUN privileges |
| [iPhone app](ios/README.md) | iOS 26+ | On Demand, cellular fallback, QR import, local and custom route exclusions |
| [Mac app](ios/Mac/README.md) | macOS 26+, Apple silicon | Menu bar controls, ordered network interfaces, per-app and subnet exclusions |

Both apps have a Russian interface, Keychain profiles, a session journal and a latency chart. The outer connection requires UDP. Full-tunnel mode on Apple devices routes IPv6 into the tunnel and drops it unless an exclusion applies. This personal project has had no independent security audit.

## Quick start

Use a current stable Rust toolchain. Build on each host from the repository root. The same binary provides the server, client and probe.

```bash
cargo build --release --locked
./target/release/maski --help
```

### 1. Start a Linux server

Run in a root shell with TUN access. Allow inbound UDP 443. The first command block creates a **new** private directory outside the checkout and one user with a random password. Run it once.

```bash
umask 077
mkdir -m 700 /etc/maski && secret=$(openssl rand -hex 24) && \
  printf 'alice %s 10.90.0.2\n' "$secret" > /etc/maski/users
unset secret
```

Each line contains a username, password and optional fixed IPv4 address. Replace `vpn.example.com` with your server name.

```bash
./target/release/maski server --listen 0.0.0.0:443 --tun maski0 \
  --addr 10.90.0.1/24 --users /etc/maski/users \
  --cert-dir /etc/maski/cert --cert-name vpn.example.com
```

The first start creates a self-signed certificate. Send Alice her password and the 64-digit hexadecimal fingerprint from the `certificate sha256` log line through a trusted channel. Preserve the certificate directory, including `quic-keys`, across restarts. For an existing certificate use `--cert fullchain.pem --key privkey.pem`. The CLI supports `--pin webpki` with a trusted chain and matching SNI.

**Internet access needs host configuration.** Enable IPv4 forwarding, allow forwarding in the firewall and configure a return route or masquerading for `10.90.0.0/24`. Apple clients use the advertised tunnel address for DNS. Run a DNS resolver reachable by VPN clients at `10.90.0.1` in this example. The server binary does not provide one.

### 2. Connect from the CLI

In Bash, replace the example IP and name, then enter the fingerprint and password. Run the client with permission to create a TUN interface and install routes.

```bash
read -r -p 'Server SHA-256: ' PIN
read -r -s -p 'Password: ' MASKI_PASS
printf '\n'
MASKI_PASS="$MASKI_PASS" ./target/release/maski client \
  --server 203.0.113.10:443 --sni vpn.example.com --pin "$PIN" --user alice
unset MASKI_PASS
```

The default CLI route covers `10.90.0.0/24`. Try `ping 10.90.0.1` in another terminal. Configure additional routes separately. For a connection test without changing routes, see `./target/release/maski probe --help`.

## Apple apps

Use Xcode with the iOS and macOS 26 SDKs, [XcodeGen](https://github.com/yonaskolb/XcodeGen) and an Apple development team with Network Extensions, App Groups and Keychain sharing. In the public checkout replace `YOURTEAMID` and the `org.example` prefix throughout `ios/`, including Swift constants and build scripts. Keep the bundle, extension, group and Keychain identifiers consistent.

```bash
rustup target add aarch64-apple-ios aarch64-apple-darwin
./tools/build-apple.sh
./ios/build-mac.sh
./ios/build.sh
```

The last two commands build the apps separately. Install with `./ios/build.sh "$DEVICE_UDID"` or `./ios/build-mac.sh --install`. The latter replaces the installed Mac app and can interrupt an active VPN. The iOS library targets physical devices. Import a [profile link or QR code](ios/README.md#profiles-and-the-link-format) with a certificate fingerprint. Anyone with the link can read its password.

## Recovery and latency

- **Adaptive ACK timing** is enabled by the Apple build script. The client allows more time for acknowledgements on a slow path. This can prevent an unnecessary move during a latency spike and delay detection of a genuine outage. Use `MASKI_ADAPTIVE_ACK=0 ./tools/build-apple.sh` for comparison. The CLI opts in with `cargo build --release --locked --features adaptive-ack`.
- **Loss recovery** is optional. Enable `--arq` on the server and client, or enable «Повторная отправка» in the Apple profile with an ARQ-enabled server. Retransmissions have a byte budget. Leave this off for the first run.
- **The chart shows observed QUIC RTT.** Each accepted sample appears once. After five seconds without a fresh reading the app shows its age and leaves a gap. On an idle connection the foreground iPhone chart can request a PING every two seconds. The Mac chart and background iPhone app use existing traffic. A Wi-Fi delay can raise RTT even when the server is healthy.

## Measurements

December 2026 Linux lab tests used short, paired runs. The recovery tests compared the earlier client with a build containing the recovery fixes and adaptive ACK timing. Other changes were included in that build.

| Scenario | Earlier client | Updated client |
|---|---:|---:|
| Unnecessary migrations as RTT rose from 700 to 3300 ms and returned | 3/3 runs | 0/3 runs |
| Time to complete a GET after cutting outbound traffic on the old port at 250 ms RTT | 5.90–7.93 s | 4.05–4.30 s |

A separate four-pair test used one TCP stream, a 500 Mbit/s limit, 25 ms RTT and adaptive timing off. Median download changed from 416 to 429 Mbit/s and upload from 422 to 428 Mbit/s. One updated download fell to 287 Mbit/s. The sample is too small to establish a speedup. See [November field measurements](BENCHMARKS.md) for Wi-Fi, LTE and handover results on earlier builds.

## Development

```bash
cargo test --locked --all-features
cargo test --locked --no-default-features --features ffi,adaptive-ack --lib
```

The [client](src/client.rs), [server](src/server.rs) and [transport](src/net.rs) share the [CONNECT-IP implementation](src/proto.rs). [ARQ](src/arq.rs) handles optional retransmission. The [C API](include/maski.h) connects the core to the Apple extensions. Swift checks include [latency sampling](ios/Tests/LatencyTests.swift) and [tunnel address changes](ios/Tests/TunnelAddressTests.swift). Each file starts with its test command.

## License

[GNU AGPL v3](LICENSE). Vendored dependencies include [h3](vendor/h3/LICENSE) under MIT and [quinn-proto](vendor/quinn-proto/MASKI-PATCH.md) under [MIT](vendor/quinn-proto/LICENSE-MIT) or [Apache 2.0](vendor/quinn-proto/LICENSE-APACHE).
