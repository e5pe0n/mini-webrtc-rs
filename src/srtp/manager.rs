//! Inbound SRTP (AES-128-GCM) as a sans-IO layer: encrypted RTP datagrams in,
//! decrypted [`RtpPacket`]s out. See [`crate::common::protocol::Protocol`].

use std::{collections::HashMap, convert::Infallible, time::Instant};

use anyhow::{Result, anyhow};
use std::collections::VecDeque;
use tracing::debug;

use crate::{
    common::{buffer::BufReader, protocol::Protocol},
    srtp::{
        SrtpSsrcState,
        crypto::{SrtpEncryptionKeys, SrtpGcm},
        packet::{RtpPacket, SrtpPacketIndex},
    },
};

#[derive(Default)]
pub struct SrtpManager {
    gcm: Option<SrtpGcm>,
    ssrc_states: HashMap<u32, SrtpSsrcState>,
    reads: VecDeque<RtpPacket>,
}

impl SrtpManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_encryption_keys(&mut self, srtp_encryption_keys: SrtpEncryptionKeys) {
        // use client key and salt to decrypt data from client
        self.gcm = Some(SrtpGcm::new(
            &srtp_encryption_keys.client_master_key,
            &srtp_encryption_keys.client_master_salt,
        ));
    }

    fn decrypt(&mut self, packet: RtpPacket) -> Result<RtpPacket> {
        let ssrc = packet.header.ssrc;
        let sequence_number = packet.header.sequence_number;
        let packet_index = {
            let ssrc_state = self.ssrc_states.entry(ssrc).or_insert(SrtpSsrcState {
                ssrc,
                index: SrtpPacketIndex {
                    roc: 0,
                    seq: sequence_number,
                },
                rollover_has_processed: false,
            });
            ssrc_state.estimate_packet_index(sequence_number)
        };

        let decrypted_packet = self
            .gcm
            .as_ref()
            .ok_or(anyhow!("failed to decrypt srtp packet; srtp gcm is none."))?
            .clone()
            .decrypt(packet, packet_index.roc)?;

        let ssrc_state = self
            .ssrc_states
            .get_mut(&ssrc)
            .ok_or(anyhow!("ssrc state not found; ssrc={ssrc}"))?;
        ssrc_state.commit_packet_index(packet_index);

        Ok(decrypted_packet)
    }
}

impl Protocol for SrtpManager {
    type Rin = Vec<u8>;
    type Rout = RtpPacket;
    type Win = Infallible;
    type Wout = Infallible;
    type Event = Infallible;

    fn handle_read(&mut self, data: Vec<u8>, _now: Instant) -> Result<()> {
        if self.gcm.is_none() {
            debug!("ignore rtp packet; srtp keys not installed yet.");
            return Ok(());
        }
        let packet = RtpPacket::decode(&mut BufReader::new(&data))?;
        let decrypted_packet = self.decrypt(packet)?;
        self.reads.push_back(decrypted_packet);
        Ok(())
    }

    fn poll_read(&mut self) -> Option<RtpPacket> {
        self.reads.pop_front()
    }

    fn handle_write(&mut self, msg: Infallible, _now: Instant) -> Result<()> {
        match msg {}
    }
}
