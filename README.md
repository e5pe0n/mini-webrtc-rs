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
| [`tests/`](tests) | Browser end-to-end tests: headless Chrome drives [`tests/e2e/peer.html`](tests/e2e/peer.html) against `RtcPeerConnection`. |
| [`lab/`](lab) | Experiments and fixtures: Python scripts and pcap captures for verifying SRTP, a reference WebRTC app. |

### Layers

```
┌──────────────────────────────────────────────────────────────────────┐
│ Public API   RtcPeerConnection · RtcEvent · MediaStreamTrack ·       │
│              DataChannel / DataChannelEvent                          │
├──────────────────────────────────────────────────────────────────────┤
│ Orchestration  event loop (rtc_peer_connection.rs)                   │
│                ⇅ InternalEvent queue (internal_event.rs)             │
├────────────┬───────────────┬──────────────┬──────────────┬───────────┤
│ Signaling  │ ICE / STUN    │ DTLS 1.2     │ SRTP         │ SCTP+DCEP │
│ signaling_ │ ice.rs        │ dtls/        │ srtp/        │ sctp/     │
│ server.rs  │ stun.rs       │  manager.rs  │  manager.rs  │ data_     │
│ sdp.rs     │               │  handshake/  │  crypto.rs   │ channel/  │
│ (axum)     │               │  extensions/ │              │ rtc_sctp  │
├────────────┴───────────────┴──────────────┴──────────────┴───────────┤
│ Transport   udp_server.rs — one UDP socket, demux by first byte      │
├──────────────────────────────────────────────────────────────────────┤
│ Common      common/buffer.rs (BufReader/BufWriter) · common/error.rs │
└──────────────────────────────────────────────────────────────────────┘
```

### Modules

- **`rtc_peer_connection`** — the entry point. `RtcPeerConnection::with_config`
  ([`RtcConfig`](src/rtc_peer_connection.rs) sets ports, CORS origin and STUN
  server) builds every component, spawns the event loop and the signaling
  server, and exposes `recv()` for `RtcEvent`s, `create_data_channel()` and
  `close()`.
- **`internal_event`** — the `InternalEvent` enum (`SdpAnswer`,
  `Inbound/OutboundDtlsPacket`, `Inbound/OutboundSctpPacket`,
  `InboundRtpPacket`, `DtlsConnected`) and the shared `EventQueue`.
- **`udp_server`** — owns the single UDP socket. Answers STUN Binding requests
  itself (using `IceAgent` credentials) and pushes DTLS / RTP datagrams onto the
  event queue.
- **`signaling_server`** + **`sdp`** — HTTP server (axum) serving the SDP offer
  and accepting the SDP answer; `sdp` defines the session description as
  serde structs (`SdpMessage` / `SdpMedia`), exchanged as JSON rather than raw
  SDP text.
- **`ice`** + **`stun`** — `IceAgent` holds local/remote ufrag, pwd,
  fingerprint and candidates and generates the offer; `stun` is the STUN
  message codec and a `StunClient` for server-reflexive gathering.
- **`dtls`** — DTLS 1.2 server. `manager.rs` is the handshake state machine and
  record encryption; `handshake/` has one file per handshake message;
  `extensions/` covers `use_srtp`, extended master secret, supported groups and
  renegotiation info; `crypto.rs` does the PRF, key derivation and AES-128-GCM.
  `dtls/main.rs` is a standalone DTLS server for OpenSSL interop testing.
- **`srtp`** — RTP/RTCP header and packet codecs, AES-128-GCM SRTP decryption
  with rollover-counter tracking, and `SrtpManager`, which feeds decrypted
  packets to a `MediaStreamTrack`.
- **`sctp`** + **`rtc_sctp`** — SCTP packet/chunk codecs (`INIT`, `INIT_ACK`,
  `COOKIE_ECHO`, `COOKIE_ACK`, `DATA`, `SACK`) and `SctpManager`, the
  association state machine; `RtcSctpTransport` tracks its state.
- **`data_channel`** — DCEP messages (`dcep.rs`) and the user-facing
  `DataChannel` (`send_text`, `send_binary`, `recv`).
- **`media_stream_track`** / **`rtc_event`** — user-facing media track (a
  receiver of decrypted `RtpPacket`s) and the events emitted to the app.

### Concurrency model

Everything runs on Tokio, in a few tasks:

1. **Event loop** (spawned in `RtcPeerConnection::with_config`) — owns
   `UdpServer`, `DtlsManager` and `SrtpManager`, and pops `InternalEvent`s off
   the shared `Arc<Mutex<VecDeque<InternalEvent>>>`, dispatching each to the
   right manager. When the queue is empty it awaits the next UDP datagram.
2. **Signaling server** — pushes `SdpAnswer` onto the same queue.
3. **Application** — receives `RtcEvent`s over an mpsc channel; `DataChannel`
   and `MediaStreamTrack` each wrap their own mpsc receiver.

Managers never call each other directly: they communicate by pushing events
onto the queue (e.g. `SctpManager` emits `OutboundSctpPacket`, which the loop
hands to `DtlsManager::send_application_data`, which emits
`OutboundDtlsPacket`, which the loop sends through `UdpServer`). The exception
is `SctpManager`, which is shared behind `Arc<Mutex<_>>` so that
`DataChannel` can send directly from the application task.

### Wire codecs

Every protocol message implements decode/encode on top of `BufReader` /
`BufWriter` in [`common/buffer.rs`](src/common/buffer.rs), so parsing and
serialization share one style across STUN, DTLS, SCTP and SRTP. Integer-valued
protocol fields are mapped to enums with `#[derive(TryFromPrimitive)]` from
`mini-webrtc-derive`.

## How a connection is established

The whole flow is driven from [`RtcPeerConnection::new`](src/rtc_peer_connection.rs),
which gathers candidates, starts the transports, and runs a single event loop
that routes [`InternalEvent`](src/internal_event.rs)s between the protocol
managers. Incoming UDP datagrams are demultiplexed by their first byte in
[`udp_server.rs`](src/udp_server.rs) (STUN vs. DTLS vs. RTP), and SCTP rides
inside the encrypted DTLS channel.

### 1. Bootstrap & ICE gathering — `RtcPeerConnection::new`

- Generate a self-signed certificate and its SHA-256 **fingerprint**
  (`rcgen` + [`Fingerprint`](src/dtls/mod.rs)).
- Gather ICE candidates: the **host** candidate (local IP : `4433`) plus a
  **server-reflexive** candidate obtained by sending a STUN Binding request to
  `stun.l.google.com:19302` ([`StunClient`](src/stun.rs)). If STUN fails the
  host candidate alone is used.
- Build the [`IceAgent`](src/ice.rs) with a random ICE `ufrag`/`pwd`.
- Start the three long-lived tasks: the **UDP server** on `0.0.0.0:4433`, the
  **event loop**, and the **signaling HTTP server** on `127.0.0.1:3001`.

### 2. Signaling (offer / answer) — `signaling_server.rs`

- The browser does `GET /` and receives the **SDP offer** generated by
  `IceAgent::generate_sdp_offer`. It advertises two m-lines: a `recvonly`
  **video** track (VP8, payload 96) and an **application** `webrtc-datachannel`
  line (`UDP/DTLS/SCTP`, sctp-port 4433), each carrying the ufrag, pwd,
  fingerprint and candidates.
- The browser replies with `POST /` carrying its **SDP answer**, which is queued
  as `InternalEvent::SdpAnswer`.
- Handling the answer, the event loop records the remote peer's
  `ufrag`/`pwd`/`fingerprint` on the UDP server and, for the video m-line, wires
  up the SRTP → track plumbing and emits an `RtcEvent::RtcTrack`.

### 3. ICE connectivity checks (STUN over UDP) — `udp_server.rs`

- The browser sends STUN **Binding requests** to port 4433. The server verifies
  the `USERNAME` (`<local-ufrag>:<remote-ufrag>`) and the `MESSAGE-INTEGRITY`
  (keyed with the local pwd), then replies with a Binding **success response**
  containing the `XOR-MAPPED-ADDRESS`. This validates the candidate pair.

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
5. State becomes `Connected` and an `InternalEvent::DtlsConnected` is emitted
   carrying the **SRTP keying material** exported from the DTLS secrets
   (`export_sctp_encryption_keys`). Session secrets are also logged in NSS
   key-log format when `SSLKEYLOGFILE` is set, for Wireshark.

### 5. Media path (SRTP) — `srtp/manager.rs`

- On `DtlsConnected`, [`SrtpManager`](src/srtp/manager.rs) installs the client
  key/salt.
- Inbound **RTP** datagrams are decrypted (AES-128-GCM) and pushed onto a
  [`MediaStreamTrack`](src/media_stream_track.rs).
- [`main.rs`](src/main.rs) consumes the track and (optionally) forwards the
  decrypted VP8 RTP to a local GStreamer viewer at `127.0.0.1:5004`
  (see [DEV.md](DEV.md)).

### 6. Data channel (SCTP over DTLS) — `sctp/manager.rs`

Once DTLS is up, encrypted **ApplicationData** records are decrypted into
`InternalEvent::InboundSctpPacket` and handed to
[`SctpManager`](src/sctp/manager.rs):

1. SCTP 4-way handshake: `INIT` → **`INIT_ACK`** (with a state cookie) →
   `COOKIE_ECHO` → **`COOKIE_ACK`**. The
   [`RtcSctpTransport`](src/rtc_sctp.rs) state becomes `Connected`.
2. Data-channel setup over **DCEP**: a `DATA_CHANNEL_OPEN` is acknowledged, and a
   `DATA_CHANNEL_ACK` surfaces as `DataChannelEvent::Open`.
3. Application `DATA` chunks are acknowledged with `SACK`; their payloads are
   delivered as text/binary [`DataChannelMessage`](src/data_channel/mod.rs)s.
   Outbound SCTP is re-encrypted by the DTLS layer via
   `DtlsManager::send_application_data`.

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
