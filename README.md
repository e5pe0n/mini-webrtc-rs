# mini-webrtc-rs

A from-scratch WebRTC implementation in Rust. The Rust node is the **offerer**
and plays the **server** role on every transport it terminates: it answers STUN
connectivity checks, acts as the DTLS server, the SCTP server, and the SRTP
receiver. A browser is the remote peer (answerer / DTLS client / SCTP client).

## Architecture

### Repository layout

| Path | What it is |
| --- | --- |
| [`src/`](src) | The `mini_webrtc_rs` library plus a demo binary ([`main.rs`](src/main.rs)). |
| [`mini-webrtc-derive/`](mini-webrtc-derive) | Proc-macro crate providing `#[derive(TryFromPrimitive)]`, used to map wire integers to protocol enums. |
| [`browser-app/`](browser-app) | Vite + React app that acts as the remote browser peer (answerer). |
| [`tests/`](tests) | Integration tests: headless Chrome drives [`tests/e2e/peer.html`](tests/e2e/peer.html) against `RtcPeerConnection` ([`e2e.rs`](tests/e2e.rs)), and `openssl s_client` handshakes with `DtlsManager` while the first ServerHello flight is dropped ([`dtls_retransmission.rs`](tests/dtls_retransmission.rs)). |
| [`lab/`](lab) | Experiments and fixtures: Python scripts and pcap captures for verifying SRTP, a reference WebRTC app. |

### Layers

```
┌──────────────────────────────────────────────────────────────────────┐
│ Public API   RtcPeerConnection · RtcEvent · MediaStreamTrack ·       │
│              DataChannel / DataChannelEvent                          │
├──────────────────────────────────────────────────────────────────────┤
│ I/O driver   rtc_peer_connection.rs — the only task that does I/O:   │
│              UDP socket · Command channel · timers                   │
├──────────────────────────────────────────────────────────────────────┤
│ Sans-IO core rtc_core.rs — RtcCore stacks the layers, demuxes        │
│              datagrams by first byte, moves messages between layers  │
├────────────┬───────────────┬──────────────┬──────────────┬───────────┤
│ Signaling  │ ICE / STUN    │ DTLS 1.2     │ SRTP         │ SCTP+DCEP │
│ signaling_ │ ice.rs        │ dtls/        │ srtp/        │ sctp/     │
│ server.rs  │ stun.rs       │  manager.rs  │  manager.rs  │ data_     │
│ sdp.rs     │               │  handshake/  │  crypto.rs   │ channel/  │
│ (axum)     │               │  extensions/ │              │ rtc_sctp  │
├────────────┴───────────────┴──────────────┴──────────────┴───────────┤
│ Common      common/protocol.rs (Protocol trait) ·                    │
│             common/buffer.rs (BufReader/BufWriter) · common/error.rs │
└──────────────────────────────────────────────────────────────────────┘
```

### Sans-IO protocol layers

Every protocol layer is a plain synchronous state machine implementing the
[`Protocol`](src/common/protocol.rs) trait. A layer never touches a socket, a
channel or the clock: input goes in through `handle_read` (from the layer
below), `handle_write` (from the layer above) and `handle_timeout(now)`; output
comes out through `poll_read`, `poll_write`, `poll_event`, and `poll_timeout`
reports the layer's next deadline.

| Layer | Reads | Delivers up | Writes down | Events | Timers |
| --- | --- | --- | --- | --- | --- |
| [`IceAgent`](src/ice.rs) | STUN datagrams | — | STUN responses, consent checks | `Selected`, `ConsentExpired` | consent check every ~5 s, expiry after 30 s |
| [`DtlsManager`](src/dtls/manager.rs) | DTLS datagrams | decrypted application data | DTLS records | `Connected(srtp keys)`, `Failed` | flight retransmission, 1 s doubling to 60 s |
| [`SctpManager`](src/sctp/manager.rs) | SCTP packets | `DataChannelEvent`s | SCTP packets | `Connected`, `Closed` | T3-rtx, RTO from measured RTT |
| [`SrtpManager`](src/srtp/manager.rs) | SRTP datagrams | decrypted `RtpPacket`s | — | — | — |

[`RtcCore`](src/rtc_core.rs) owns all four. It classifies each datagram by its
first byte (RFC 7983), feeds it to the right layer, then moves output along the
data path: DTLS application data → SCTP, SCTP packets → DTLS, DTLS `Connected`
→ SRTP keys. What remains is exposed as `poll_transmit` (datagrams to send) and
`poll_output` (tracks, RTP, data channel events, connection state). Because the
core is synchronous and takes `now` as an argument, the unit tests drive it
with a fake clock: no sockets, no sleeping.

### Modules

- **`rtc_peer_connection`** — the entry point and the I/O driver.
  `RtcPeerConnection::with_config` ([`RtcConfig`](src/rtc_peer_connection.rs)
  sets ports, CORS origin and STUN server) gathers candidates, builds the
  `RtcCore`, and spawns the driver and the signaling server. It exposes
  `recv()` for `RtcEvent`s, `create_data_channel()` and `close()`.
- **`rtc_core`** — `RtcCore` (above) and the datagram classifier.
- **`signaling_server`** + **`sdp`** — HTTP server (axum) serving the SDP offer
  and forwarding the SDP answer to the driver; `sdp` defines the session
  description as serde structs (`SdpMessage` / `SdpMedia`), exchanged as JSON
  rather than raw SDP text.
- **`ice`** + **`stun`** — `IceAgent` holds local/remote ufrag, pwd,
  fingerprint and candidates, generates the offer, answers connectivity checks,
  selects the candidate pair and runs consent freshness (RFC 7675); `stun` is
  the STUN message codec and a `StunClient` for server-reflexive gathering.
- **`dtls`** — DTLS 1.2 server. `manager.rs` is the handshake state machine,
  record encryption and flight retransmission; `handshake/` has one file per
  handshake message; `extensions/` covers `use_srtp`, extended master secret,
  supported groups and renegotiation info; `crypto.rs` does the PRF, key
  derivation and AES-128-GCM.
- **`srtp`** — RTP/RTCP header and packet codecs, AES-128-GCM SRTP decryption
  with rollover-counter tracking, and `SrtpManager`.
- **`sctp`** + **`rtc_sctp`** — SCTP packet/chunk codecs (`INIT`, `INIT_ACK`,
  `COOKIE_ECHO`, `COOKIE_ACK`, `DATA`, `SACK`, `HEARTBEAT`, `ABORT`) and
  `SctpManager`, the association state machine with SACK processing and
  retransmission; `RtcSctpTransport` tracks its state.
- **`data_channel`** — DCEP messages (`dcep.rs`) and the user-facing
  `DataChannel` (`send_text`, `send_binary`, `recv`).
- **`media_stream_track`** / **`rtc_event`** — user-facing media track (a
  receiver of decrypted `RtpPacket`s) and the events emitted to the app
  (`RtcTrack`, `ConnectionStateChange`).

### Concurrency model

Everything runs on Tokio, in two library tasks plus the application:

1. **Driver** (spawned in `RtcPeerConnection::with_config`) — owns the UDP
   socket and the `RtcCore`, and `select!`s over three wake-up sources:

   ```rust
   select! {
       datagram = socket.recv_from(..) => core.handle_datagram(..),
       command  = cmd_rx.recv()        => handle_command(command), // SDP answer, data channel send
       _        = sleep_until(core.poll_timeout()) => core.handle_timeout(now),
   }
   // then: send every core.poll_transmit(), dispatch every core.poll_output()
   ```

2. **Signaling server** — sends `Command::SdpAnswer` to the driver.
3. **Application** — sends `Command`s through `DataChannel` (each send waits
   for a reply saying whether SCTP accepted the message) and receives
   `RtcEvent`s, `DataChannelEvent`s and `RtpPacket`s over mpsc channels.

No state is shared behind a mutex: the driver is the sole owner of the protocol
stack, and every other task talks to it through channels, so any input wakes it
immediately.

### Wire codecs

Every protocol message implements decode/encode on top of `BufReader` /
`BufWriter` in [`common/buffer.rs`](src/common/buffer.rs), so parsing and
serialization share one style across STUN, DTLS, SCTP and SRTP. Integer-valued
protocol fields are mapped to enums with `#[derive(TryFromPrimitive)]` from
`mini-webrtc-derive`.

## How a connection is established

The whole flow is driven from [`RtcPeerConnection::new`](src/rtc_peer_connection.rs),
which gathers candidates and starts the driver. Incoming UDP datagrams are
demultiplexed by their first byte in [`rtc_core.rs`](src/rtc_core.rs) (STUN
vs. DTLS vs. RTP), and SCTP rides inside the encrypted DTLS channel.

### 1. Bootstrap & ICE gathering — `RtcPeerConnection::new`

- Generate a self-signed certificate and its SHA-256 **fingerprint**
  (`rcgen` + [`Fingerprint`](src/dtls/mod.rs)).
- Gather ICE candidates: the **host** candidate (local IP : `4433`) plus a
  **server-reflexive** candidate obtained by sending a STUN Binding request to
  `stun.l.google.com:19302` ([`StunClient`](src/stun.rs)). If STUN fails the
  host candidate alone is used.
- Build the [`IceAgent`](src/ice.rs) with a random ICE `ufrag`/`pwd`.
- Bind the UDP socket on `0.0.0.0:4433` and start the two long-lived tasks:
  the **driver** and the **signaling HTTP server** on `127.0.0.1:3001`.

### 2. Signaling (offer / answer) — `signaling_server.rs`

- The browser does `GET /` and receives the **SDP offer** generated by
  `IceAgent::generate_sdp_offer`. It advertises two m-lines: a `recvonly`
  **video** track (VP8, payload 96) and an **application** `webrtc-datachannel`
  line (`UDP/DTLS/SCTP`, sctp-port 4433), each carrying the ufrag, pwd,
  fingerprint and candidates.
- The browser replies with `POST /` carrying its **SDP answer**, which is sent
  to the driver as `Command::SdpAnswer`.
- Handling the answer, the core records the remote peer's
  `ufrag`/`pwd`/`fingerprint` on the `IceAgent` and, for the video m-line, the
  driver creates the track channel and emits an `RtcEvent::RtcTrack`.

### 3. ICE connectivity checks and consent (STUN over UDP) — `ice.rs`

- The browser sends STUN **Binding requests** to port 4433. The `IceAgent`
  verifies the `USERNAME` (`<local-ufrag>:<remote-ufrag>`) and the
  `MESSAGE-INTEGRITY` (keyed with the local pwd), then replies with a Binding
  **success response** containing the `XOR-MAPPED-ADDRESS`. The first address
  to pass a check (or the one nominated with `USE-CANDIDATE`) becomes the
  selected pair, and the connection state becomes `Connecting`.
- From then on the agent sends its own Binding request to the browser every
  ~5 s (**consent freshness**, RFC 7675). Each response extends consent by
  30 s; if consent expires the connection state becomes `Failed`.

### 4. DTLS handshake (Rust = server) — `dtls/manager.rs`

DTLS datagrams are forwarded to [`DtlsManager`](src/dtls/manager.rs):

1. `ClientHello` (no cookie) → **`HelloVerifyRequest`** with a cookie.
2. `ClientHello` (with cookie) → **`ServerHello`**, **`Certificate`**,
   **`ServerKeyExchange`** (ECDHE over X25519, signed with the cert key),
   **`CertificateRequest`**, **`ServerHelloDone`**.
3. Browser → `Certificate`, `ClientKeyExchange`, `CertificateVerify`,
   `ChangeCipherSpec`, `Finished`.
4. The server derives the (extended) **master secret**, verifies the client's
   `Finished`, then sends its own **`ChangeCipherSpec`** + encrypted
   **`Finished`** under AES-128-GCM.
5. State becomes `Connected` and a `DtlsEvent::Connected` is emitted carrying
   the **SRTP keying material** exported from the DTLS secrets
   (`export_sctp_encryption_keys`); the connection state becomes `Connected`.
   Session secrets are also logged in NSS key-log format when `SSLKEYLOGFILE`
   is set, for Wireshark.

Lost datagrams are recovered by retransmitting whole flights: flight 4 is
re-sent when its timer expires (1 s, doubling, up to 6 times, after which the
handshake fails); `HelloVerifyRequest` and the final flight are re-sent when
the browser retransmits the flight they answer.

### 5. Media path (SRTP) — `srtp/manager.rs`

- On `DtlsEvent::Connected`, [`SrtpManager`](src/srtp/manager.rs) installs
  the client key/salt.
- Inbound **RTP** datagrams are decrypted (AES-128-GCM) and pushed onto a
  [`MediaStreamTrack`](src/media_stream_track.rs).
- [`main.rs`](src/main.rs) consumes the track and (optionally) forwards the
  decrypted VP8 RTP to a local GStreamer viewer at `127.0.0.1:5004`
  (see [DEV.md](DEV.md)).

### 6. Data channel (SCTP over DTLS) — `sctp/manager.rs`

Once DTLS is up, encrypted **ApplicationData** records are decrypted and
handed to [`SctpManager`](src/sctp/manager.rs), which processes every chunk
bundled in each packet:

1. SCTP 4-way handshake: `INIT` → **`INIT_ACK`** (with a state cookie) →
   `COOKIE_ECHO` → **`COOKIE_ACK`**. The
   [`RtcSctpTransport`](src/rtc_sctp.rs) state becomes `Connected`.
2. Data-channel setup over **DCEP**: a `DATA_CHANNEL_OPEN` is acknowledged, and a
   `DATA_CHANNEL_ACK` surfaces as `DataChannelEvent::Open`.
3. Inbound `DATA` chunks are accepted in TSN order and acknowledged with one
   `SACK` per packet (duplicates are re-acked and reported); their payloads are
   delivered as text/binary [`DataChannelMessage`](src/data_channel/mod.rs)s.
   `HEARTBEAT`s are answered with `HEARTBEAT ACK`.
4. Outbound `DATA` is kept until a `SACK` acknowledges it (cumulatively or by
   gap ack block). The T3-rtx timer retransmits whatever is unacknowledged,
   doubling the RTO each time; after 10 consecutive expiries the association
   closes and `DataChannelEvent::Close` is delivered. Outbound SCTP packets are
   encrypted by the DTLS layer.

### Summary

```
browser GET/POST  ─ signaling (HTTP 3001) ─▶  SDP offer / answer
        │
        ▼  (UDP 4433, demuxed by first byte)
  STUN  ─▶ ICE connectivity check  ─▶ candidate pair validated
  DTLS  ─▶ DTLS 1.2 handshake      ─▶ keys exported
        ├─ RTP  ─▶ SRTP decrypt    ─▶ MediaStreamTrack ─▶ GStreamer
        └─ DTLS ApplicationData    ─▶ SCTP (INIT/COOKIE) ─▶ DCEP ─▶ DataChannel
```
