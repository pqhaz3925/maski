# Field measurements · November 2026

[Back to the project](README.md) · [Русская версия](BENCHMARKS.ru.md)

These field notes describe earlier builds. The transport defaults and recovery logic have since changed. See the [December lab results](README.md#measurements) for a separate experiment.

Everything below is our own measurement from November 2026: the client is in Russia, the server is a VPS in Frankfurt. Operators are anonymized. Most rows have few runs (the count is given), so treat the numbers as an order of magnitude, not a benchmark.

## Throughput

One TCP stream inside the tunnel against the same stream without it, Mbit/s:

| Line | Down, tunnel / bare | Up, tunnel / bare | Runs |
|---|---|---|---|
| Home wired line, Mac | 216–244 / 270–301 | 229–308 / — | 3 × 8 s |
| LTE, operator A, modem | 53.5 / 58.8 | 16.5 / 13.3 | 1 |
| LTE, operator B (roaming SIM, traffic exits through the operator's home network), modem | 37.6 / 47.5 | 10.9 / 13.3 | 1 |
| LTE, operator C, modem | 52.9 / 53.3 | 15.0 / 15.0 | median of 3 pairs |
| LTE, operator A, iPhone, upload only | — | ratio 1.16 | median of 5 pairs |

- On iPhone Wi-Fi, download reaches about 200–250 Mbit/s. Upload through the tunnel tops out at 76–144 Mbit/s against 165–169 without it; the cause is not found yet.
- One connection on operator C moved 1.92 GB in 9 minutes with no cut and no slowdown by volume.

## Network changes and outages

| What | Result | Runs |
|---|---|---|
| Modem: 25 switches LTE ↔ 3G and between bands, a new address every time | the tunnel came back together with the radio; an extra pause happened once, 1.1 s; a long TCP connection inside survived everything | 5 passes |
| iPhone: Wi-Fi stopped answering, move to cellular | ping gap 1.5–1.9 s; iOS on its own took 6–8 s | 5 |
| iPhone: cellular → Wi-Fi | no gap | 1 pass |
| iPhone: 35 s without network, connection dead | back 0.78–0.84 s after the network returned | 2 |
| Modem: radio off for 4 s | back 2.6–3.4 s after the radio returned | 6 |
| Forced reconnect, three operators | 0.23–0.29 s | 3 each |
| iPhone: connect | 0.42–0.54 s; with the Russian route list, first traffic after 1.4–1.5 s | 3–6 |
| iPhone: screen locked for 5 minutes, cellular | the connection survived, about 15 KiB per minute each way | 2 |

## The first-packet filter

On all three operators a new UDP flow is cut after 2–3 packets if its first datagram has many one-bits in the first 16 bytes and, at the same time, its size falls into one of two ranges. In QUIC the first bytes are the header and a random connection ID, and quinn's first packet is 1400 bytes, so without a workaround part of the connections never come up.

| First QUIC packet | Connections established |
|---|---|
| random connection ID, as in stock quinn | 8 of 12 (two operators) |
| connection ID with many one-bits | 0 of 18 |
| the same, with a short dummy datagram before it | 15 of 18 |
| connection ID with few one-bits (default in that build) | 36 of 36 |

The rest is the same on the three operators: the address is behind CGNAT, an idle NAT binding is alive at 120 s and gone by 240 s, and a long flow is not cut.

## Comparison with xray MASQUE

Xray-core 26.11.9, `masque` inbound and outbound, the same server and the same lines, 10 November 2026. The comparison is not rigorous: xray is a proxy, not an L3 tunnel; the runs were at different hours and mostly single; maski here is an early build from the same day.

| | xray MASQUE | maski |
|---|---|---|
| Home line, one TCP stream | 26–31 Mbit/s | 216–244 Mbit/s |
| The same through the server's second address (behind GRE) | 4–52 Mbit/s | 267–290 Mbit/s |
| Home line, four streams in total | 120 Mbit/s | not measured |
| LTE, operator A, one stream | 16.1 Mbit/s | 26.2 Mbit/s |
| Network change on the modem: extra pause after the radio is back | 30.7–33.9 s in 5 of 7 cases | 0 s in 24 of 25, once 1.1 s |
| The same with `quicParams` (`maxIdleTimeout` 4, `keepAlivePeriod` 2) | 0–1.4 s in 8 of 8 | — |
| New connections under the first-packet filter, operator A | 20 of 20 | 36 of 36 on three operators |

- In xray, per-stream speed is limited by the window of its userspace TCP stack and grows with the number of streams; in maski, TCP stays with the application.
- By default an xray connection does not survive an address change and waits for its idle timeout; two client parameters fix that, as the table shows.
- quic-go's first packet is 1350 bytes and falls outside the filter's size ranges, so xray gets through with no special measures.
- **Interoperability:** the maski client connected to xray's `masque` inbound, and xray's `masque` outbound connected to the maski server. This was checked on an early build and not re-checked on the current one.
