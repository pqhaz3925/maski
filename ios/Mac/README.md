# maski for macOS (app + packet tunnel + bypass proxy)

macOS 26+, Apple silicon. Same xcodegen project as iOS (`../project.yml`): targets `MaskiMac`
(`maski.app`, `org.example.maski`), `MaskiMacTunnel` (packet tunnel app extension,
`org.example.maski.tunnel`) and `MaskiMacProxy` (transparent proxy app extension,
`org.example.maski.proxy`). Sources here plus shared files referenced in place:
`../Shared/*`, `../Tunnel/Tracker.swift`, `../Tunnel/Metrics.swift`, `../Tunnel/tunfd.c`,
`../Tunnel/ru4.txt`, `../App/UI/Mark.swift`, `../App/Net.swift` (small `#if os(iOS)` guards there;
the iOS targets build as before).

## Build, install, run

Start in `ios/Mac/` after [configuring the signing team and identifiers](../../README.md#apple-apps).
Run `../build-mac.sh` alone to build. The optional `--install` step quits the running app and
replaces `/Applications/maski.app`, which can interrupt an active VPN.

```bash
../../tools/build-apple.sh       # target/aarch64-apple-darwin/apple/libmaski.a (and the iOS one)
../build-mac.sh --install        # xcodegen + xcodebuild (automatic signing, team YOURTEAMID) -> /Applications/maski.app
open /Applications/maski.app
```

Both providers are **app extensions** (sandboxed, run as the user): TN3134 allows packet tunnel and
transparent proxy app extensions on macOS for App Store and development signing, so no system
extension, no root, no `systemextensionsctl`. The extension shares the App Group container
(`~/Library/Group Containers/group.org.example.maski/Library/maski/`: `events.jsonl`, `tunnel.log`,
`session.json`, `session-prev.json`, as on iOS) and the Keychain access group (profiles, iOS-style
data-protection keychain) with the app. A development build runs only on Macs in the team's
provisioning profile; giving it to friends needs either their Macs in the profile or Developer ID
(which for these providers means repackaging them as a system extension; not done).

## What is where

| | |
|---|---|
| `App/AppDelegate.swift` | window (sidebar Обзор / Профиль / Маршруты / Автоматика / Журнал), menu bar item + popover (⌥-click toggles without the popover), Dock icon per state, main menu, `maski://` links |
| `App/Controller.swift` | NETunnelProviderManager, NETransparentProxyManager, settings, channels, live session |
| `App/Channels.swift` | read-only list of physical network services (SystemConfiguration), order merge / reorder |
| `App/UI/*` | panes, popover, mark switch, menu bar / Dock art, latency chart |
| `App/Driver.swift` | `maski://test/<cmd>` test drivers (test mode only) |
| `App/SelfTest.swift`, `App/Snapshots.swift` | `--selftest`, `--logwriter FILE`, `--snap DIR` |
| `Common/MacShared.swift` | channel choice, «Мимо маски» entries, Mac setting keys |
| `Tunnel/PacketTunnelProvider.swift` | the provider (iOS twin: `../Tunnel/PacketTunnelProvider.swift`) |
| `Proxy/BypassProxyProvider.swift` | «Мимо маски» for programs |

## Channels («Каналы по порядку»)

The list shows every physical service with an `en*` interface (Ethernet, Wi-Fi, USB modems,
iPhone), status from the OS: «сейчас» / «запасной» / «нет ответа» / «нет связи» / «выключен в
системе». Drag a row to reorder. The order goes to the extension (`channels`, `labels` in the
provider configuration and live through the `channels` message); the extension pins the outer
sockets to the first usable channel in that order (`maski_network_changed`) and passes the next
usable ones, in order, to `maski_set_alternates` (when «Запасной канал при сбое» is on). Nothing
changes the system's service order, routes or DNS. An unplugged interface keeps its slot.

## «Мимо маски»

One list, each row with its own switch:

- networks / addresses: excluded routes of the tunnel (as on iOS);
- programs: `MaskiMacProxy`, an `NETransparentProxyProvider` (adapted from personalvpn's
  `BypassProxyProvider`): every new outbound flow is offered with the source app's signing
  identifier; flows of a listed app (bundle id, dotted children, or an executable inside its .app)
  are relayed over sockets on the first usable channel, everything else is declined and goes on as
  usual. The proxy configuration exists only while at least one program is on, and runs while
  maski is on. DNS of a bypassed program still goes through the system resolver.
- the proxy logs to `~/Library/Group Containers/YOURTEAMID.org.example.maski/Library/maski/bypass.log`,
  a macOS-style (team-prefixed) group of its own: the App ID `org.example.maski.proxy` has no App
  Groups capability, so its profile does not authorise `group.org.example.maski`, and macOS 27
  denies the extension that container (TCC `kTCCServiceSystemPolicyAppDataDetailed`, silently: no
  file). A team-prefixed group needs no profile entry on macOS.

## Checks without a tunnel

```bash
B=../build-mac/Build/Products/Debug/maski.app/Contents/MacOS/maski   # ../build-mac.sh --debug (its extensions are unregistered)
$B --selftest            # channel choice, drag reorder, bypass model, provider config, settings, links, log reader
$B --snap /tmp/maski-snap   # PNG of every pane / state, light and dark, real popovers, icons
```

`--snap` draws real windows on screen behind all others and captures them with
`screencapture -l` (needs Screen Recording for the terminal; otherwise it falls back to
`cacheDisplay`, which misses the sidebar). Settings go to a throw-away suite.
