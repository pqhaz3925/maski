# Local changes to quinn-proto 0.11.19

Compare this directory with upstream quinn-proto 0.11.19. The first two patches
control the size of the first datagram when connecting or changing paths.
Later patches cover pacing, loss recovery, migration and RTT reporting.

1. `TransportConfig::initial_padding(Option<u16>)` — a client pads every UDP datagram that carries
   an Initial packet to exactly this size (at least 1200) instead of `min_mtu`. quinn ties the
   Initial's padding to `min_mtu`, which maski keeps at 1400-1440 for its data path (after a loss
   burst quinn's black-hole detection falls back to `min_mtu`, and 1200 choked 1400-byte inner
   packets). With this the first flight can be 1350 bytes while the data path keeps its MTU.
   Code: `poll_transmit` (`datagram_has_initial`, the two `pad_to` calls), `config/transport.rs`.

2. `TransportConfig::lone_ping_on_rebind(bool)` — after `Connection::local_address_changed` (a
   client moving to a new socket) the next transmit is a 1-RTT packet with only PING (and
   IMMEDIATE_ACK when the peer supports it): about 30 bytes, not padded, not congestion-blocked,
   tracked like an MTU probe. Upstream sends whatever is due first, which after an outage is a
   large packet of queued datagrams. Code: `send_lone_ping`, `lone_ping_pending`.

3. `TransportConfig::keep_alive_jitter(f32)` — each keep-alive interval is shortened by a random
   fraction of up to this much (0-0.5, default 0). Only ever shorter than the configured
   interval, so dead-path detection is never slower; the exact period goes. Code:
   `reset_keep_alive`.

4. Version negotiation greases with a random reserved version (`0x?a?a?a?a`) instead of the
   fixed `0x0a1a2a3a` that marks quinn. Code: `Endpoint::handle`, "Grease with a reserved
   version". Always on (it is still a reserved version, which clients ignore).

5. `TransportConfig::datagram_retransmit(Option<DatagramRetransmit>)` — DATAGRAM frames are
   kept (a `Bytes` clone) in the `SentPacket` that carried them (`SentPacket::datagrams`), and
   when that packet is declared lost (`detect_lost_packets`: packet/time threshold, so PTO and tail
   loss are covered as for stream data) they are queued again in a separate retransmit queue
   (`DatagramState::retx`) that `DatagramState::write` drains before the normal queue. Only
   datagrams for which `select(payload)` is true are kept, each at most `max_tries` more times, and
   only while younger than `min(max_age, rtt_factor x SRTT)` since the first send (checked on loss
   and again when written). The retransmit queue is outside the datagram send buffer
   (`send_buffer_space` unchanged), capped at `max_queue` bytes (oldest dropped). Counters:
   `ConnectionStats::datagram_retx` (written again), `datagram_retx_skipped` (lost but not sent
   again). Default `None` = upstream behaviour. maski uses it for `--arq` (src/arq.rs) and selects
   only numbered datagrams (context id `arq::CTX`), which exist only when both ends agreed.
   Retransmit budget `DatagramRetransmit::max_share` (0 = none): a token bucket in
   `DatagramState::retx_tokens` gains `max_share x len` per first send of a selected datagram
   (capacity `max_share x 4 x cwnd`, at least 64 KB) and loses `len` per requeue on loss; a lost
   datagram that finds too few tokens is not sent again (`datagram_retx_skipped` and
   `datagram_retx_budget`). Tests: `tests::datagram_retransmit_unlimited`, `..._budget`.

6. `Controller::pacing_rate() -> Option<u64>` (bytes/s, default `None`) — when a controller
   returns a rate, the pacer refills its token bucket at that rate (bursts of 2 ms worth, 10-256
   packets) instead of 1.25 x window per smoothed RTT. maski's `Rate` keeps its window at 2 x the
   delivery rate x min RTT, so quinn's pacer ran at 2.5 x the estimate and passed every burst of
   the inner flows straight to the path (a policer behind the home line cut them). Code:
   `Pacer::delay` (`rate` argument, `delay_at_rate`), the call in `poll_transmit`,
   `congestion.rs`. `None` keeps upstream pacing.

7. `TransportConfig::datagram_small_first(usize)` (default 0 = off) — `Datagrams::send` puts a
   datagram of at most that many bytes ahead of the larger ones already queued, behind the
   earlier small ones (`DatagramBuffer::push_prio`, the `prio` count of priority entries at the
   head, kept by `pop_front` and by the push-back in `DatagramState::write`). A ping or a TCP ACK
   then does not wait behind a bulk backlog in the send queue. maski enables it (256 bytes) only
   with `--arq`, whose per-bucket reordering at the receiver restores the order within a flow.
   This applies to every small datagram, including those to a peer that declined arq. Restricting
   it to the numbered ones was tried on 2026-11-27 (b747057) and reverted. With a client without
   arq it raised the ping under an 8-stream download from p95 61 ms to 190 ms (realbench
   noarq-1127, 3 rounds, steady). The reordering it was meant to avoid is a small segment
   overtaking its flow's full-size ones. That gives the inner TCP at most one duplicate ACK, not
   a fast retransmit.

8. `TransportConfig::keep_alive_after_datagram(bool)` (default off) — the keep-alive timer is not
   armed until this side has sent a DATAGRAM frame (`Connection::datagram_sent`, set in the
   DATAGRAM loop of `populate_packet`; checked in `reset_keep_alive`). The maski server turns it
   on: its datagrams are tunnel traffic, sent only after an authenticated CONNECT-IP, so a
   scanner's idle connection gets no PINGs (it got one every ~0.1 s until the idle timeout).

9. `Controller::replaces(&mut self, prev: &dyn Controller)` (default no-op) — `migrate` calls it
   on the controller it builds fresh for a peer that moved to another IP (`PathData::new`; an
   IPv4 port-only rebind clones the old one instead, IPv6 always builds anew), with the old one.
   maski's `Rate` takes over the old one's `RateShared`: the server's datagram reader and send
   gate hold that handle from the session's start, and fed a dead controller after every
   Wi-Fi/cellular handoff. Test: maski's `net::tests::rate_shared_survives_migration`.

10. `ConnectionStats::datagram_send_dropped` / `datagram_send_queued` — datagrams the send queue
   evicted unsent (`DatagramState::make_space_for`, `drop_oversized`; counted in
   `DatagramState::send_dropped`, only on those cold paths) and the datagrams queued now
   (`DatagramBuffer::len`), both filled in by `Connection::stats`. maski reports them as
   `qsilent` / `qlen` (`TxGate::queue_state`); inferring them from `frame_tx.datagram` failed with
   `datagram_retransmit`, whose retransmissions are counted there too. Test:
   `tests::datagram_send_queue_drops_counted_with_retransmit`.

11. `Controller::allow_rtt_sample` defaults to true. Maski's Rate excludes sends
    before the latest local wake from the path RTT estimator. The check is on the
    largest acknowledged packet, after normal ACK and delivery accounting.

12. The experimental one-way detector reads the application packet space's
    last ACK-eliciting send time and the conservative RTT in the same stats
    snapshot. Both values are already maintained by Quinn.

13. For the Apple latency display, keep the time and delay-adjusted value of
    the latest accepted RTT observation. Clear it on local address change.
    The transport and recovery code still use the original estimators.

14. A visible iPhone chart can request one PING on the next peer PING.
    Only an established client with no ACK-eliciting packets in flight and
    no recent sample can send it. By default the hook returns false.

To update quinn-proto: copy the new release over this directory and re-apply the changes
(search for "maski patch").
