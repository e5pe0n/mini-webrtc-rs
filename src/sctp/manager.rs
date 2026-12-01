//! SCTP association (server side) carrying WebRTC data channels, as a sans-IO
//! state machine. See [`crate::common::protocol::Protocol`].
//!
//! - Reads: plaintext SCTP packets (decrypted DTLS application data).
//! - Read outputs: [`DataChannelEvent`]s (DCEP is handled here too).
//! - Writes: [`SctpWrite`] (user messages from the data channel).
//! - Write outputs: SCTP packets to be encrypted by DTLS.
//!
//! Reliability: outbound DATA chunks stay queued until a SACK acknowledges
//! them (cumulative TSN or gap ack blocks). A single T3-rtx timer
//! (RFC 9260 §6.3) retransmits everything still unacknowledged, with RTO
//! estimated from SACK round trips (Karn's rule) and doubled on every expiry.
//! After [`MAX_RETRANSMISSIONS`] consecutive expiries the association is
//! considered dead and [`SctpEvent::Closed`] is emitted.
//!
//! Inbound DATA is accepted strictly in TSN order: duplicates are re-acked and
//! reported as duplicate TSNs, out-of-order chunks are dropped (the peer
//! retransmits them). Fragmented user messages and flow control are not
//! implemented.

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow};
use rand::{RngExt, random};
use tracing::{debug, info, warn};

use crate::{
    common::{buffer::BufReader, protocol::Protocol},
    data_channel::{
        DataChannelEvent, DataChannelMessage,
        dcep::{DataChannelOpenMessage, MessageType},
    },
    rtc_sctp::{RtcSctpTransport, RtcSctpTransportState},
    sctp::{
        chunk::{
            COOKIE_LENGTH_IN_BYTES, Chunk, ChunkParam,
            cookie_ack::CookieAckChunk,
            data::{DataChunk, DataChunkValue, PayloadProtocol},
            encode_heartbeat_ack,
            init_ack::{InitAckChunk, InitAckChunkValue},
            sack::{SackChunk, SackChunkValue},
        },
        packet::SctpPacket,
    },
};

/// RFC 9260 §16 protocol parameters.
pub const RTO_INITIAL: Duration = Duration::from_secs(1);
pub const RTO_MIN: Duration = Duration::from_secs(1);
pub const RTO_MAX: Duration = Duration::from_secs(60);
/// Association.Max.Retrans.
pub const MAX_RETRANSMISSIONS: u32 = 10;

/// A user message to send on a stream.
#[derive(Debug, Clone)]
pub struct SctpWrite {
    pub stream_id: u16,
    pub payload_protocol: PayloadProtocol,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SctpEvent {
    /// COOKIE_ECHO accepted; the association can carry data.
    Connected,
    /// The association was aborted by the peer or gave up retransmitting.
    Closed,
}

/// An outbound DATA chunk waiting for acknowledgement.
struct Outstanding {
    tsn: u32,
    chunk_raw: Vec<u8>,
    sent_at: Instant,
    retransmitted: bool,
    /// Acknowledged by a gap ack block; still held until the cumulative ack
    /// passes it (a gap ack may be revoked).
    gap_acked: bool,
}

pub struct SctpManager {
    transport: RtcSctpTransport,
    local_a_rwnd: u32,
    remote_a_rwnd: u32,
    max_num_outbound_streams: u16,
    max_num_inbound_streams: u16,
    /// TSN assigned to the next outbound DATA chunk.
    next_tsn: u32,
    /// Highest inbound TSN received in sequence (the cumulative TSN ack).
    remote_cumulative_tsn: Option<u32>,
    cookie: Option<Vec<u8>>,
    peer_verification_tag: Option<u32>,
    local_port: Option<u16>,
    remote_port: Option<u16>,
    stream_seq_nums: HashMap<u16, u16>,

    outstanding: VecDeque<Outstanding>,
    rto: Duration,
    srtt: Option<Duration>,
    rttvar: Duration,
    t3_rtx: Option<Instant>,
    consecutive_timeouts: u32,

    reads: VecDeque<DataChannelEvent>,
    writes: VecDeque<Vec<u8>>,
    events: VecDeque<SctpEvent>,
}

impl Default for SctpManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SctpManager {
    pub fn new() -> Self {
        Self {
            transport: RtcSctpTransport::new(),
            local_a_rwnd: 1024 * 1024,
            remote_a_rwnd: 0,
            max_num_outbound_streams: u16::MAX,
            max_num_inbound_streams: u16::MAX,
            next_tsn: random::<u32>(),
            remote_cumulative_tsn: None,
            cookie: None,
            peer_verification_tag: None,
            local_port: None,
            remote_port: None,
            stream_seq_nums: HashMap::new(),
            outstanding: VecDeque::new(),
            rto: RTO_INITIAL,
            srtt: None,
            rttvar: Duration::ZERO,
            t3_rtx: None,
            consecutive_timeouts: 0,
            reads: VecDeque::new(),
            writes: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    pub fn state(&self) -> &RtcSctpTransportState {
        &self.transport.state
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.transport.state, RtcSctpTransportState::Connected)
    }

    /// Current retransmission timeout.
    pub fn rto(&self) -> Duration {
        self.rto
    }

    /// Number of DATA chunks sent but not yet cumulatively acknowledged.
    pub fn outstanding_len(&self) -> usize {
        self.outstanding.len()
    }

    fn send_data(&mut self, write: SctpWrite, now: Instant) -> Result<()> {
        if !self.is_connected() {
            anyhow::bail!("data channel not established.");
        }
        let stream_seq_num = self.stream_seq_nums.entry(write.stream_id).or_insert(0);
        let tsn = self.next_tsn;
        let data_chunk = DataChunk::new(
            None,
            DataChunkValue {
                tsn,
                stream_id: write.stream_id,
                stream_seq_num: *stream_seq_num,
                payload_protocol: write.payload_protocol,
                user_data: write.data,
            },
        );
        *stream_seq_num = stream_seq_num.wrapping_add(1);
        self.next_tsn = self.next_tsn.wrapping_add(1);

        self.send_chunk(&data_chunk.raw, None)?;
        self.outstanding.push_back(Outstanding {
            tsn,
            chunk_raw: data_chunk.raw,
            sent_at: now,
            retransmitted: false,
            gap_acked: false,
        });
        if self.t3_rtx.is_none() {
            self.t3_rtx = Some(now + self.rto);
        }
        Ok(())
    }

    fn send_chunk(&mut self, chunk_raw: &[u8], verification_tag: Option<u32>) -> Result<()> {
        let src_port = self
            .local_port
            .ok_or(anyhow!("sctp local port is not initialized yet."))?;
        let dst_port = self
            .remote_port
            .ok_or(anyhow!("sctp remote port is not initialized yet."))?;
        let verification_tag = verification_tag
            .or(self.peer_verification_tag)
            .ok_or(anyhow!("sctp verification tag is not initialized yet."))?;

        self.writes.push_back(SctpPacket::encode_single_chunk(
            src_port,
            dst_port,
            verification_tag,
            chunk_raw,
        ));
        Ok(())
    }

    fn handle_init(&mut self, chunk: &crate::sctp::chunk::init::InitChunk) -> Result<()> {
        // TODO: https://datatracker.ietf.org/doc/html/rfc9260#sec_generating_state_cookie
        let mut cookie = vec![0u8; COOKIE_LENGTH_IN_BYTES as usize];
        rand::rng().fill(&mut cookie);

        self.peer_verification_tag = Some(chunk.value.init_tag);
        self.remote_a_rwnd = chunk.value.a_rwnd;

        let init_ack = InitAckChunk::new(InitAckChunkValue {
            init_tag: random::<u32>(),
            a_rwnd: self.local_a_rwnd,
            num_outbound_streams: u16::min(
                self.max_num_outbound_streams,
                chunk.value.num_outbound_streams,
            ),
            num_inbound_streams: u16::min(
                self.max_num_inbound_streams,
                chunk.value.num_inbound_streams,
            ),
            init_tsn: self.next_tsn,
            params: vec![
                ChunkParam::StateCookie(cookie.clone()),
                ChunkParam::ForwardTsn,
            ],
        });

        self.send_chunk(&init_ack.raw, Some(chunk.value.init_tag))?;
        self.cookie = Some(cookie);
        self.remote_cumulative_tsn = Some(chunk.value.init_tsn.wrapping_sub(1));
        Ok(())
    }

    fn handle_cookie_echo(&mut self, cookie: &[u8]) -> Result<()> {
        match &self.cookie {
            None => anyhow::bail!("cookie not created."),
            Some(expected) if expected.as_slice() != cookie => anyhow::bail!("invalid cookie."),
            Some(_) => {}
        }
        // A retransmitted COOKIE_ECHO (our COOKIE_ACK was lost) is answered
        // again without re-announcing the association.
        self.send_chunk(&CookieAckChunk::new().raw, None)?;
        if !self.is_connected() {
            self.transport.state = RtcSctpTransportState::Connected;
            self.events.push_back(SctpEvent::Connected);
            info!("sctp association established");
        }
        Ok(())
    }

    fn handle_data(
        &mut self,
        value: &DataChunkValue,
        dup_tsns: &mut Vec<u32>,
        now: Instant,
    ) -> Result<()> {
        let cumulative = self
            .remote_cumulative_tsn
            .ok_or(anyhow!("remote tsn none."))?;
        if tsn_lte(value.tsn, cumulative) {
            debug!("duplicate sctp DATA; tsn={}", value.tsn);
            dup_tsns.push(value.tsn);
            return Ok(());
        }
        if value.tsn != cumulative.wrapping_add(1) {
            debug!(
                "out-of-order sctp DATA dropped; tsn={}, expected={}",
                value.tsn,
                cumulative.wrapping_add(1)
            );
            return Ok(());
        }
        self.remote_cumulative_tsn = Some(value.tsn);
        self.deliver(value, now)
    }

    fn deliver(&mut self, value: &DataChunkValue, now: Instant) -> Result<()> {
        let event = match value.payload_protocol {
            PayloadProtocol::WebrtcDcep => {
                let mut reader = BufReader::new(&value.user_data);
                match MessageType::try_from(reader.read_u8()?)? {
                    MessageType::DataChannelOpen => {
                        let open = DataChannelOpenMessage::decode(&mut reader)?;
                        debug!("received data channel open message: {open:?}");
                        // DATA_CHANNEL_ACK
                        self.send_data(
                            SctpWrite {
                                stream_id: value.stream_id,
                                payload_protocol: PayloadProtocol::WebrtcDcep,
                                data: vec![MessageType::DataChannelAck as u8],
                            },
                            now,
                        )?;
                        return Ok(());
                    }
                    MessageType::DataChannelAck => DataChannelEvent::Open,
                }
            }
            PayloadProtocol::WebrtcBinary => {
                DataChannelEvent::Message(DataChannelMessage::Binary(value.user_data.clone()))
            }
            // RFC 8831 §6.6: an empty message is sent as a single 0x00 byte
            // with the "empty" PPID; deliver it as empty.
            PayloadProtocol::WebrtcBinaryEmpty => {
                DataChannelEvent::Message(DataChannelMessage::Binary(vec![]))
            }
            PayloadProtocol::WebrtcString => DataChannelEvent::Message(DataChannelMessage::Text(
                String::from_utf8(value.user_data.clone())?,
            )),
            PayloadProtocol::WebrtcStringEmpty => {
                DataChannelEvent::Message(DataChannelMessage::Text(String::new()))
            }
            PayloadProtocol::Unsupported => {
                warn!("ignore unsupported payload protocol.");
                return Ok(());
            }
        };
        self.reads.push_back(event);
        Ok(())
    }

    fn handle_sack(&mut self, sack: &SackChunkValue, now: Instant) {
        let cumulative = sack.cumulative_tsn_ack;
        self.remote_a_rwnd = sack.a_rwnd;

        let mut newly_acked = false;
        let mut rtt_sample = None;
        while let Some(front) = self.outstanding.front() {
            if !tsn_lte(front.tsn, cumulative) {
                break;
            }
            let acked = self.outstanding.pop_front().expect("front exists");
            newly_acked = true;
            // Karn's rule: only chunks sent exactly once give an RTT sample.
            if !acked.retransmitted {
                rtt_sample = Some(now.saturating_duration_since(acked.sent_at));
            }
        }
        for (start, end) in &sack.gap_ack_blocks {
            let first = cumulative.wrapping_add(u32::from(*start));
            let last = cumulative.wrapping_add(u32::from(*end));
            for chunk in self.outstanding.iter_mut() {
                if tsn_lte(first, chunk.tsn) && tsn_lte(chunk.tsn, last) && !chunk.gap_acked {
                    chunk.gap_acked = true;
                    newly_acked = true;
                }
            }
        }

        if let Some(rtt) = rtt_sample {
            self.update_rto(rtt);
        }
        if newly_acked {
            self.consecutive_timeouts = 0;
            // RFC 9260 §6.3.2 R2/R3: stop the timer when everything is acked,
            // otherwise restart it for the earliest outstanding chunk.
            self.t3_rtx = if self.outstanding.iter().all(|c| c.gap_acked) {
                None
            } else {
                Some(now + self.rto)
            };
        }
    }

    /// RFC 9260 §6.3.1.
    fn update_rto(&mut self, rtt: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2;
            }
            Some(srtt) => {
                let diff = srtt.abs_diff(rtt);
                self.rttvar = self.rttvar * 3 / 4 + diff / 4;
                self.srtt = Some(srtt * 7 / 8 + rtt / 8);
            }
        }
        let rto = self.srtt.expect("set above") + self.rttvar * 4;
        self.rto = rto.clamp(RTO_MIN, RTO_MAX);
    }

    fn close(&mut self) {
        if !matches!(self.transport.state, RtcSctpTransportState::Closed) {
            self.transport.state = RtcSctpTransportState::Closed;
            self.events.push_back(SctpEvent::Closed);
        }
        self.outstanding.clear();
        self.t3_rtx = None;
    }
}

impl Protocol for SctpManager {
    type Rin = Vec<u8>;
    type Rout = DataChannelEvent;
    type Win = SctpWrite;
    type Wout = Vec<u8>;
    type Event = SctpEvent;

    fn handle_read(&mut self, data: Vec<u8>, now: Instant) -> Result<()> {
        let mut reader = BufReader::new(&data);
        let packet = SctpPacket::decode(&mut reader)?;
        debug!("received sctp packet: {:?}", packet);

        if packet.chunks.is_empty() {
            warn!("no chunks in packet");
            return Ok(());
        }

        self.local_port = Some(packet.header.dst_port);
        self.remote_port = Some(packet.header.src_port);

        let mut received_data = false;
        let mut dup_tsns = vec![];
        for chunk in &packet.chunks {
            let result = match chunk {
                Chunk::Init(chunk) => self.handle_init(chunk),
                Chunk::CookieEcho(chunk) => self.handle_cookie_echo(&chunk.value.cookie),
                Chunk::Data(chunk) => {
                    received_data = true;
                    self.handle_data(&chunk.value, &mut dup_tsns, now)
                }
                Chunk::Sack(chunk) => {
                    self.handle_sack(&chunk.value, now);
                    Ok(())
                }
                Chunk::Heartbeat(value) => self.send_chunk(&encode_heartbeat_ack(value), None),
                Chunk::Abort => {
                    info!("sctp association aborted by peer");
                    self.close();
                    Ok(())
                }
                Chunk::NotImplemented(chunk_type) => {
                    debug!("ignore unimplemented sctp chunk type {chunk_type}");
                    Ok(())
                }
            };
            if let Err(err) = result {
                warn!("sctp chunk handling failed: {err:#}");
            }
        }

        // One SACK per packet acknowledging everything received in order.
        // TODO: delayed SACK (RFC 9260 §6.2).
        if received_data && let Some(cumulative) = self.remote_cumulative_tsn {
            let sack = SackChunk::new(
                None,
                SackChunkValue {
                    cumulative_tsn_ack: cumulative,
                    a_rwnd: self.local_a_rwnd,
                    gap_ack_blocks: vec![],
                    dup_tsns,
                },
            );
            self.send_chunk(&sack.raw, None)?;
        }
        Ok(())
    }

    fn poll_read(&mut self) -> Option<DataChannelEvent> {
        self.reads.pop_front()
    }

    fn handle_write(&mut self, write: SctpWrite, now: Instant) -> Result<()> {
        self.send_data(write, now)
    }

    fn poll_write(&mut self) -> Option<Vec<u8>> {
        self.writes.pop_front()
    }

    fn poll_event(&mut self) -> Option<SctpEvent> {
        self.events.pop_front()
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        let Some(deadline) = self.t3_rtx else {
            return Ok(());
        };
        if now < deadline {
            return Ok(());
        }

        self.consecutive_timeouts += 1;
        if self.consecutive_timeouts > MAX_RETRANSMISSIONS {
            warn!("sctp: no acknowledgement after {MAX_RETRANSMISSIONS} retransmissions; closing");
            self.close();
            return Ok(());
        }

        // RFC 9260 §6.3.3 E1/E2: back off, then retransmit what is unacked.
        self.rto = (self.rto * 2).min(RTO_MAX);
        let unacked: Vec<Vec<u8>> = self
            .outstanding
            .iter_mut()
            .filter(|c| !c.gap_acked)
            .map(|c| {
                c.retransmitted = true;
                c.chunk_raw.clone()
            })
            .collect();
        debug!(
            "sctp T3-rtx expired; retransmitting {} chunk(s), rto={:?}",
            unacked.len(),
            self.rto
        );
        for chunk_raw in unacked {
            self.send_chunk(&chunk_raw, None)?;
        }
        self.t3_rtx = Some(now + self.rto);
        Ok(())
    }

    fn poll_timeout(&self) -> Option<Instant> {
        self.t3_rtx
    }
}

/// Serial number arithmetic (RFC 1982): `a <= b` for 32-bit TSNs.
fn tsn_lte(a: u32, b: u32) -> bool {
    b.wrapping_sub(a) < (1 << 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::buffer::BufWriter;
    use crate::sctp::chunk::{ChunkHeader, ChunkType};

    const PEER_TAG: u32 = 0x1111_2222;
    const PEER_INIT_TSN: u32 = 1000;

    fn chunk(chunk_type: ChunkType, flags: u8, value: &[u8]) -> Vec<u8> {
        let length = (4 + value.len()) as u16;
        let header = ChunkHeader::new(chunk_type, flags, length);
        let mut w = BufWriter::new();
        w.write_bytes(&header.raw);
        w.write_bytes(value);
        while !w.len().is_multiple_of(4) {
            w.write_u8(0);
        }
        w.buf()
    }

    fn packet(tag: u32, chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut w = BufWriter::new();
        w.write_u16(5000); // src port
        w.write_u16(5000); // dst port
        w.write_u32(tag);
        w.write_u32(0); // checksum is not verified on receive
        for c in chunks {
            w.write_bytes(c);
        }
        w.buf()
    }

    fn init_chunk() -> Vec<u8> {
        let mut v = BufWriter::new();
        v.write_u32(PEER_TAG);
        v.write_u32(1024 * 1024);
        v.write_u16(16);
        v.write_u16(16);
        v.write_u32(PEER_INIT_TSN);
        // A parameter after the fixed part (Forward-TSN-Supported) must be
        // skipped rather than parsed as the next chunk.
        v.write_u16(49152);
        v.write_u16(4);
        chunk(ChunkType::Init, 0, &v.buf())
    }

    fn data_chunk(tsn: u32, text: &str) -> Vec<u8> {
        DataChunk::new(
            None,
            DataChunkValue {
                tsn,
                stream_id: 1,
                stream_seq_num: 0,
                payload_protocol: PayloadProtocol::WebrtcString,
                user_data: text.as_bytes().to_vec(),
            },
        )
        .raw
    }

    fn sack_chunk(cumulative: u32, gaps: Vec<(u16, u16)>) -> Vec<u8> {
        SackChunk::new(
            None,
            SackChunkValue {
                cumulative_tsn_ack: cumulative,
                a_rwnd: 1024 * 1024,
                gap_ack_blocks: gaps,
                dup_tsns: vec![],
            },
        )
        .raw
    }

    fn drain_writes(sctp: &mut SctpManager) -> Vec<SctpPacket> {
        let mut packets = vec![];
        while let Some(raw) = sctp.poll_write() {
            packets.push(SctpPacket::decode(&mut BufReader::new(&raw)).unwrap());
        }
        packets
    }

    /// Runs INIT / COOKIE_ECHO and returns the established association.
    fn established(now: Instant) -> SctpManager {
        let mut sctp = SctpManager::new();
        sctp.handle_read(packet(0, &[init_chunk()]), now).unwrap();
        let init_ack = sctp.poll_write().expect("INIT_ACK");
        // The state cookie is the first parameter of INIT_ACK.
        let cookie_param = &init_ack[12 + 4 + 16..];
        let cookie_len = u16::from_be_bytes([cookie_param[2], cookie_param[3]]) as usize - 4;
        let cookie = cookie_param[4..4 + cookie_len].to_vec();

        sctp.handle_read(
            packet(PEER_TAG, &[chunk(ChunkType::CookieEcho, 0, &cookie)]),
            now,
        )
        .unwrap();
        assert!(sctp.poll_write().is_some(), "COOKIE_ACK");
        assert_eq!(sctp.poll_event(), Some(SctpEvent::Connected));
        sctp
    }

    fn send_text(sctp: &mut SctpManager, text: &str, now: Instant) {
        sctp.handle_write(
            SctpWrite {
                stream_id: 1,
                payload_protocol: PayloadProtocol::WebrtcString,
                data: text.as_bytes().to_vec(),
            },
            now,
        )
        .unwrap();
    }

    fn sent_tsns(packets: &[SctpPacket]) -> Vec<u32> {
        packets
            .iter()
            .flat_map(|p| &p.chunks)
            .filter_map(|c| match c {
                Chunk::Data(d) => Some(d.value.tsn),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn write_before_association_fails() {
        let mut sctp = SctpManager::new();
        assert!(
            sctp.handle_write(
                SctpWrite {
                    stream_id: 0,
                    payload_protocol: PayloadProtocol::WebrtcString,
                    data: b"x".to_vec(),
                },
                Instant::now(),
            )
            .is_err()
        );
    }

    #[test]
    fn unacked_data_is_retransmitted_with_backoff_until_sacked() {
        let t0 = Instant::now();
        let mut sctp = established(t0);
        send_text(&mut sctp, "hello", t0);
        let first = sent_tsns(&drain_writes(&mut sctp));
        assert_eq!(first.len(), 1);
        assert_eq!(sctp.poll_timeout(), Some(t0 + RTO_INITIAL));

        // Nothing happens before the deadline.
        sctp.handle_timeout(t0 + RTO_INITIAL / 2).unwrap();
        assert!(sctp.poll_write().is_none());

        // T3-rtx fires: same TSN again, RTO doubled.
        let t1 = t0 + RTO_INITIAL;
        sctp.handle_timeout(t1).unwrap();
        assert_eq!(sent_tsns(&drain_writes(&mut sctp)), first);
        assert_eq!(sctp.rto(), RTO_INITIAL * 2);
        assert_eq!(sctp.poll_timeout(), Some(t1 + RTO_INITIAL * 2));

        // The SACK clears it and stops the timer.
        sctp.handle_read(packet(PEER_TAG, &[sack_chunk(first[0], vec![])]), t1)
            .unwrap();
        assert_eq!(sctp.outstanding_len(), 0);
        assert_eq!(sctp.poll_timeout(), None);
    }

    #[test]
    fn gap_acked_chunks_are_not_retransmitted() {
        let t0 = Instant::now();
        let mut sctp = established(t0);
        for text in ["a", "b", "c"] {
            send_text(&mut sctp, text, t0);
        }
        let tsns = sent_tsns(&drain_writes(&mut sctp));
        // First chunk lost; the peer reports the other two in a gap block.
        let cumulative = tsns[0].wrapping_sub(1);
        sctp.handle_read(
            packet(PEER_TAG, &[sack_chunk(cumulative, vec![(2, 3)])]),
            t0,
        )
        .unwrap();

        sctp.handle_timeout(t0 + RTO_INITIAL).unwrap();
        assert_eq!(sent_tsns(&drain_writes(&mut sctp)), vec![tsns[0]]);
    }

    #[test]
    fn association_closes_after_max_retransmissions() {
        let mut now = Instant::now();
        let mut sctp = established(now);
        send_text(&mut sctp, "lost", now);
        drain_writes(&mut sctp);
        for _ in 0..=MAX_RETRANSMISSIONS {
            now = sctp.poll_timeout().expect("timer armed");
            sctp.handle_timeout(now).unwrap();
            drain_writes(&mut sctp);
        }
        assert_eq!(sctp.poll_event(), Some(SctpEvent::Closed));
        assert_eq!(sctp.poll_timeout(), None);
    }

    #[test]
    fn duplicate_and_out_of_order_data_are_delivered_once_in_order() {
        let now = Instant::now();
        let mut sctp = established(now);
        let tsn1 = PEER_INIT_TSN;
        let tsn2 = PEER_INIT_TSN + 1;

        // tsn2 arrives first and is dropped; tsn1 then tsn2 deliver in order;
        // a retransmitted tsn1 is reported as a duplicate.
        for tsn in [tsn2, tsn1, tsn2, tsn1] {
            sctp.handle_read(packet(PEER_TAG, &[data_chunk(tsn, &tsn.to_string())]), now)
                .unwrap();
        }
        let mut delivered = vec![];
        while let Some(DataChannelEvent::Message(DataChannelMessage::Text(t))) = sctp.poll_read() {
            delivered.push(t);
        }
        assert_eq!(delivered, vec![tsn1.to_string(), tsn2.to_string()]);

        let last_sack = drain_writes(&mut sctp)
            .into_iter()
            .flat_map(|p| p.chunks)
            .filter_map(|c| match c {
                Chunk::Sack(s) => Some(s.value),
                _ => None,
            })
            .next_back()
            .unwrap();
        assert_eq!(last_sack.cumulative_tsn_ack, tsn2);
        assert_eq!(last_sack.dup_tsns, vec![tsn1]);
    }

    #[test]
    fn bundled_chunks_are_all_processed_and_heartbeat_is_echoed() {
        let now = Instant::now();
        let mut sctp = established(now);
        let heartbeat_info = [0u8, 1, 0, 7, 0xaa, 0xbb, 0xcc]; // padded on the wire
        sctp.handle_read(
            packet(
                PEER_TAG,
                &[
                    chunk(ChunkType::Heartbeat, 0, &heartbeat_info),
                    data_chunk(PEER_INIT_TSN, "bundled"),
                ],
            ),
            now,
        )
        .unwrap();

        assert!(matches!(
            sctp.poll_read(),
            Some(DataChannelEvent::Message(DataChannelMessage::Text(t))) if t == "bundled"
        ));
        let raw = sctp.poll_write().expect("HEARTBEAT ACK");
        assert_eq!(raw[12], u8::from(ChunkType::HeartbeatAck));
        assert_eq!(&raw[16..16 + heartbeat_info.len()], &heartbeat_info);
    }
}
