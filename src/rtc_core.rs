//! The whole protocol stack as one sans-IO state machine.
//!
//! [`RtcCore`] owns every layer and moves messages between them; it never
//! touches a socket, a channel or the clock. The driver in
//! [`crate::rtc_peer_connection`] feeds it datagrams, commands and timer
//! expiries, then drains [`RtcCore::poll_transmit`] (datagrams to send) and
//! [`RtcCore::poll_output`] (things for the application).
//!
//! ```text
//!                      ┌──────────── UDP datagram ────────────┐
//!                      ▼              (demux)                 │
//!        ┌──────── STUN ─────────┬─────── DTLS ───────┬──── RTP
//!        ▼                       ▼                    │       ▼
//!   IceAgent                DtlsManager               │  SrtpManager
//!   (checks, consent)          │  ▲  app data         │       │ RtpPacket
//!                              ▼  │                   │       ▼
//!                          SctpManager (+DCEP)        │   Output::Rtp
//!                              │                      │
//!                              ▼ DataChannelEvent     │
//!                       Output::DataChannel           │
//! ```

use std::{collections::VecDeque, net::SocketAddr, time::Instant};

use anyhow::Result;
use tracing::{debug, info, warn};

use crate::{
    common::{TransportMessage, earliest, protocol::Protocol},
    data_channel::DataChannelEvent,
    dtls::{
        Fingerprint, is_dtls_packet,
        manager::{DtlsEvent, DtlsManager},
    },
    ice::{IceAgent, IceEvent, Peer},
    media_stream_track::MediaStreamTrackKind,
    rtc_event::RtcPeerConnectionState,
    sctp::manager::{SctpEvent, SctpManager, SctpWrite},
    sdp::{MediaType, SdpMessage},
    srtp::{SrtpManager, is_rtcp_packet, is_rtp_packet, packet::RtpPacket},
    stun::StunMessage,
};
use rcgen::{CertifiedKey, KeyPair};

/// What the core hands to the application side.
#[derive(Debug)]
pub enum Output {
    /// The remote description announced a media track.
    Track {
        id: String,
        kind: MediaStreamTrackKind,
        label: String,
    },
    /// A decrypted RTP packet of the (single) inbound track.
    Rtp(RtpPacket),
    DataChannel(DataChannelEvent),
    ConnectionState(RtcPeerConnectionState),
}

/// How the first byte of a datagram classifies it (RFC 7983).
#[derive(Debug, PartialEq, Eq)]
pub enum PacketKind {
    Stun,
    Dtls,
    Rtp,
    Rtcp,
    Unknown,
}

pub fn classify(data: &[u8]) -> PacketKind {
    if StunMessage::is_stun_message(data) {
        PacketKind::Stun
    } else if is_dtls_packet(data) {
        PacketKind::Dtls
    } else if is_rtp_packet(data) {
        PacketKind::Rtp
    } else if is_rtcp_packet(data) {
        PacketKind::Rtcp
    } else {
        PacketKind::Unknown
    }
}

pub struct RtcCore {
    ice: IceAgent,
    dtls: DtlsManager,
    sctp: SctpManager,
    srtp: SrtpManager,
    state: RtcPeerConnectionState,
    transmits: VecDeque<TransportMessage>,
    outputs: VecDeque<Output>,
}

impl RtcCore {
    pub fn new(
        ice: IceAgent,
        certified_key: CertifiedKey<KeyPair>,
        fingerprint: Fingerprint,
    ) -> Self {
        Self {
            ice,
            dtls: DtlsManager::new(certified_key, fingerprint),
            sctp: SctpManager::new(),
            srtp: SrtpManager::new(),
            state: RtcPeerConnectionState::New,
            transmits: VecDeque::new(),
            outputs: VecDeque::new(),
        }
    }

    pub fn state(&self) -> RtcPeerConnectionState {
        self.state
    }

    pub fn sdp_offer(&self) -> SdpMessage {
        self.ice.generate_sdp_offer()
    }

    /// Applies the browser's answer: remote ICE credentials and its tracks.
    pub fn handle_sdp_answer(&mut self, answer: SdpMessage) {
        let remote_peers = answer
            .medias
            .iter()
            .map(|media| Peer {
                ufrag: media.ufrag.clone(),
                pwd: media.pwd.clone(),
                fingerprint: media.fingerprint_hash.clone(),
            })
            .collect::<Vec<_>>();
        self.ice.set_remote_peers(remote_peers);

        for media in answer.medias {
            match media.media_type {
                MediaType::Video => match MediaStreamTrackKind::try_from(media.media_type) {
                    Ok(kind) => self.outputs.push_back(Output::Track {
                        id: media.track_id.clone(),
                        kind,
                        label: media.track_id,
                    }),
                    Err(err) => warn!("{err}"),
                },
                _ => debug!("ignore media type: {:?}", media.media_type),
            }
        }
    }

    pub fn handle_datagram(&mut self, peer_addr: SocketAddr, data: &[u8], now: Instant) {
        let msg = TransportMessage {
            peer_addr,
            data: data.to_vec(),
        };
        let result = match classify(data) {
            PacketKind::Stun => self.ice.handle_read(msg, now),
            PacketKind::Dtls => self.dtls.handle_read(msg, now),
            PacketKind::Rtp => self.srtp.handle_read(msg.data, now),
            PacketKind::Rtcp => {
                debug!("rtcp packet ignored; peer={peer_addr}, len={}", data.len());
                Ok(())
            }
            PacketKind::Unknown => {
                debug!(
                    "ignored unknown data; peer={peer_addr}, len={}, first_byte=0x{:02x}",
                    data.len(),
                    data.first().copied().unwrap_or_default()
                );
                Ok(())
            }
        };
        if let Err(err) = result {
            warn!("{err:#}");
        }
        self.pump(now);
    }

    /// Sends a data channel message. Fails if the association is not up.
    pub fn send_data(&mut self, write: SctpWrite, now: Instant) -> Result<()> {
        let result = self.sctp.handle_write(write, now);
        self.pump(now);
        result
    }

    /// Fires every expired timer of every layer.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.ice.poll_timeout().is_some_and(|t| t <= now)
            && let Err(err) = self.ice.handle_timeout(now)
        {
            warn!("ice timeout: {err:#}");
        }
        if self.dtls.poll_timeout().is_some_and(|t| t <= now)
            && let Err(err) = self.dtls.handle_timeout(now)
        {
            warn!("dtls timeout: {err:#}");
        }
        if self.sctp.poll_timeout().is_some_and(|t| t <= now)
            && let Err(err) = self.sctp.handle_timeout(now)
        {
            warn!("sctp timeout: {err:#}");
        }
        self.pump(now);
    }

    /// The earliest deadline across all layers.
    pub fn poll_timeout(&self) -> Option<Instant> {
        [
            self.ice.poll_timeout(),
            self.dtls.poll_timeout(),
            self.sctp.poll_timeout(),
        ]
        .into_iter()
        .fold(None, earliest)
    }

    pub fn poll_transmit(&mut self) -> Option<TransportMessage> {
        self.transmits.pop_front()
    }

    pub fn poll_output(&mut self) -> Option<Output> {
        self.outputs.pop_front()
    }

    fn set_state(&mut self, state: RtcPeerConnectionState) {
        if self.state != state {
            info!("connection state: {:?} -> {state:?}", self.state);
            self.state = state;
            self.outputs.push_back(Output::ConnectionState(state));
        }
    }

    fn fail(&mut self) {
        if self.sctp.is_connected() {
            self.outputs
                .push_back(Output::DataChannel(DataChannelEvent::Close));
        }
        self.set_state(RtcPeerConnectionState::Failed);
    }

    /// Moves everything the layers produced to where it goes next. The order
    /// follows the data flow (ICE, DTLS → SCTP → DTLS, SRTP), so one pass
    /// settles all of it.
    fn pump(&mut self, now: Instant) {
        while let Some(msg) = self.ice.poll_write() {
            self.transmits.push_back(msg);
        }
        while let Some(event) = self.ice.poll_event() {
            match event {
                IceEvent::Selected(addr) => {
                    debug!("ice selected {addr}");
                    if self.state == RtcPeerConnectionState::New {
                        self.set_state(RtcPeerConnectionState::Connecting);
                    }
                }
                IceEvent::ConsentExpired => self.fail(),
            }
        }

        while let Some(event) = self.dtls.poll_event() {
            match event {
                DtlsEvent::Connected(keys) => {
                    self.srtp.set_encryption_keys(keys);
                    self.set_state(RtcPeerConnectionState::Connected);
                }
                DtlsEvent::Failed => self.fail(),
            }
        }
        while let Some(packet) = self.dtls.poll_read() {
            if let Err(err) = self.sctp.handle_read(packet, now) {
                warn!("sctp: {err:#}");
            }
        }

        while let Some(packet) = self.sctp.poll_write() {
            if let Err(err) = self.dtls.handle_write(packet, now) {
                warn!("dtls: {err:#}");
            }
        }
        while let Some(event) = self.sctp.poll_read() {
            self.outputs.push_back(Output::DataChannel(event));
        }
        while let Some(event) = self.sctp.poll_event() {
            match event {
                SctpEvent::Connected => {}
                SctpEvent::Closed => self
                    .outputs
                    .push_back(Output::DataChannel(DataChannelEvent::Close)),
            }
        }

        while let Some(msg) = self.dtls.poll_write() {
            self.transmits.push_back(msg);
        }
        while let Some(packet) = self.srtp.poll_read() {
            self.outputs.push_back(Output::Rtp(packet));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_by_first_byte() {
        let mut stun = vec![0u8; 20];
        stun[4..8].copy_from_slice(&crate::stun::MAGIC_COOKIE.to_be_bytes());
        assert_eq!(classify(&stun), PacketKind::Stun);
        assert_eq!(classify(&[22, 254, 253]), PacketKind::Dtls);
        let mut rtp = vec![0u8; 12];
        rtp[..2].copy_from_slice(&[0x80, 96]);
        assert_eq!(classify(&rtp), PacketKind::Rtp);
        let mut rtcp = vec![0u8; 8];
        rtcp[..2].copy_from_slice(&[0x80, 200]);
        assert_eq!(classify(&rtcp), PacketKind::Rtcp);
        assert_eq!(classify(&[0xff]), PacketKind::Unknown);
    }
}
