# How maski carries IP packets

[Русская версия](PROTOCOL.ru.md) · [Setup and builds](README.md)

## The idea

A phone switches from Wi-Fi to cellular during a download. The phone gets a new public address, but the application can keep its TCP connection if the addresses it sees stay the same and the pause is short enough. **maski separates the IPv4 address inside the tunnel from the network path used to reach the server.**

The operating system routes selected packets to a virtual interface (TUN). The client reads each packet, wraps it in an HTTP Datagram and sends it over QUIC. The Linux server extracts the packet and writes it to its own TUN. Linux handles forwarding, firewall rules and any NAT. Replies follow the reverse path.

```text
Application      Client                   Server                 Destination
    │               │                        │                         │
    └─ IPv4 ──► TUN ├── QUIC over UDP ─────► TUN ── Linux routing ───► │
    ◄───────────────┤ ◄──────────────────────┤ ◄───────────────────────┘
                    └── encrypted segment ───┘
```

The inner TCP endpoints retain their own sequence numbers and congestion control. One reliable HTTP/3 request stream carries the tunnel configuration. Separate QUIC DATAGRAM frames carry the IP packets, so losing one packet does not block every later packet behind a retransmission. Optional loss recovery can briefly delay packets in the same bucket.

## Opening a tunnel

The client opens a QUIC v1 connection, authenticates the server certificate and negotiates HTTP/3 (`h3`). Both endpoints enable Extended CONNECT and HTTP Datagrams. The client sends its address request **before** waiting for the HTTP response.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: QUIC handshake and HTTP/3 settings
    S-->>C: Handshake and settings
    C->>S: CONNECT with protocol connect-ip
    C->>S: DATA carrying ADDRESS_REQUEST
    S->>S: Authenticate and select an IPv4 address
    S-->>C: 200 and negotiated headers
    S-->>C: DATA carrying ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT
    loop While the request stream is open
        C->>S: DATAGRAM carrying an IPv4 packet
        S-->>C: DATAGRAM carrying a return packet
    end
```

The arrows show a typical exchange. Either endpoint can send packets independently. The following example shows decoded HTTP fields. The path is the client default. The authority comes from the configured SNI. Omit `maski-arq` for the default mode.

```text
:method: CONNECT
:protocol: connect-ip
:scheme: https
:authority: vpn.example.com
:path: /.well-known/masque/ip/*/*/
capsule-protocol: ?1
authorization: Basic <base64(user:password)>
maski-arq: 1
```

```text
:status: 200
capsule-protocol: ?1
maski-dns: 10.90.0.1
maski-arq: 1
```

- The server checks the method, protocol and credentials. A rejected CONNECT normally returns `405`. A second tunnel on the same connection can get `503` if the previous stream is still active.
- **maski extensions** are the two `maski-*` headers. The server advertises its own tunnel IPv4 address in `maski-dns`. Apple clients use it for DNS unless overridden. The operator runs the resolver separately. The optional `maski-arq` header negotiates numbered datagrams.
- The server binds the assignment to the authenticated session and request stream. Closing the stream releases its lease if the session still owns it.

## Control schema

[CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484.html) defines the address and route capsules. They travel in the request stream's HTTP DATA bytes using the [Capsule Protocol](https://www.rfc-editor.org/rfc/rfc9297.html). A capsule can span reads, and one read can contain several capsules.

Here `v` denotes a [QUIC variable-length integer](https://www.rfc-editor.org/rfc/rfc9000.html#section-16) of 1, 2, 4 or 8 bytes. `u8` is one byte. IPv4 addresses use four octets in network order. The length counts only the body. The reader skips bodies larger than 16 KiB.

```text
capsule = type:v | length:v | body[length]
address = request_id:v | version:u8 | address[4] | prefix_bits:u8
route   = version:u8 | first[4] | last[4] | ip_protocol:u8
```

| Type | Direction | Body in the IPv4 tunnel |
|---|---|---|
| `0x02 ADDRESS_REQUEST` | Client → server | Address entries. The client uses ID 1 and requests `0.0.0.0/32` for any address or its previous address on reconnect. |
| `0x01 ADDRESS_ASSIGN` | Server → client | Assigned address and prefix, normally with the matching request ID. ID 0 means an unsolicited assignment. |
| `0x03 ROUTE_ADVERTISEMENT` | Server → client | Route entries. The server advertises the full IPv4 range with protocol 0 for all protocols. |

**Example bytes** for a client assigned `10.90.0.2/32`. Each line starts at the capsule type. The labels and whitespace are annotations.

```text
ADDRESS_REQUEST      02 07 01 04 00 00 00 00 20
ADDRESS_ASSIGN       01 07 01 04 0a 5a 00 02 20
ROUTE_ADVERTISEMENT  03 0a 04 00 00 00 00 ff ff ff ff 00
```

The server prefers a configured fixed address, then an eligible requested address, then a free pool address. It waits up to 300 ms for the initial request. If the request arrives later, the server can update the lease and send another assignment. A reconnect can reclaim an address held by an older session of the same user. The older connection then closes.

The advertised range describes what the server can forward. The client chooses which traffic enters the tunnel. For example, the CLI initially routes only the tunnel subnet. The forwarding path currently supports IPv4 even though the capsule codec also understands IPv6 addresses.

## Packet schema

The following layouts start at the **payload of a QUIC DATAGRAM frame**. [HTTP/3 datagram framing](https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1) identifies the request by its stream ID divided by four. The context ID selects the payload format for that request.

```text
plain    = quarter_stream_id:v | 0:v | IPv4 packet
numbered = quarter_stream_id:v | 2:v | bucket:u8 | sequence:u24be | IPv4 packet
```

The sequence number is an unsigned 24-bit integer in big-endian order (`u24be`). For request stream 4 the first byte would be `01` instead of `00`.

| Example prefix on stream 0 | Interpretation |
|---|---|
| `00 00` | Context 0. The complete IPv4 packet begins immediately after these two bytes. |
| `00 02 07 00 00 2a` | Context 2. Bucket 7, sequence 42. The IPv4 packet follows the six-byte prefix. |

The receivers discard datagrams for the wrong stream or an unsupported context. On upload the server also checks the minimum header size, IPv4 version, header length field and assigned source address. On download it finds the session by the inner destination address.

### Optional loss recovery (ARQ)

Context 2 is a maski convention for this request. It requires `maski-arq: 1` in both directions and enough room for the header. Context 0 stays valid, including for buffered downlink packets and packets that fit only without the four extra bytes.

1. Each sender hashes the inner protocol and addresses into one of 256 buckets. For unfragmented TCP and UDP it includes the ports. Each bucket has an independent counter starting at zero and wrapping modulo 2²⁴.
2. When QUIC detects a loss, the patched transport can resend a numbered datagram with its original number. Defaults allow up to two retries, an age limit of the smaller of 500 ms and four smoothed RTTs, and a retransmission budget of 5% of recent numbered bytes.
3. The receiver suppresses duplicates and briefly holds later packets in the affected bucket. When the wait expires it releases them even if a packet is missing. Flows can share a bucket. Delivery remains best effort.

## When the path changes

**Migration** changes the outer socket while retaining the QUIC connection, request stream and leased address. The client can try a fallback interface and probe the preferred one for recovery. With `--hold-ms` enabled, the server temporarily queues up to 256 downlink packets during silence, dropping the oldest when full.

**Reconnection** starts a new QUIC connection and repeats CONNECT-IP. The client requests its previous IPv4 address. A different assignment or a long enough outage can still break an application's TCP connection.

**Adaptive ACK timing** changes when the client decides the outbound path may have failed while inbound packets still arrive. It adds no wire fields. On a slow path a longer wait reduces false migrations at the cost of slower detection of some outages. The latency chart displays individual accepted RTT samples. It can show gaps even while the tunnel is healthy.

## Implementation and checks

| Source | What to follow |
|---|---|
| [Client](src/client.rs) · [Server](src/server.rs) | `open_session`, `handle`, `allocate`, `repoint`, `uplink_ok` |
| [Codec](src/proto.rs) | `CapsuleReader`, `datagram_header`, `parse_datagram` |
| [Recovery](src/arq.rs) · [QUIC changes](vendor/quinn-proto/MASKI-PATCH.md) | Bucket selection, numbering, retransmission and reordering |

Run `cargo test --locked --all-features` for the codec, loopback session and recovery tests. See [measurements](README.md#measurements) for the limits of the timing results.
