pub mod dcep;

use anyhow::{Result, anyhow};
use tokio::sync::{mpsc, oneshot};

use crate::{
    rtc_peer_connection::Command,
    sctp::{chunk::data::PayloadProtocol, manager::SctpWrite},
};

#[derive(Debug)]
pub enum DataChannelEvent {
    Open,
    Message(DataChannelMessage),
    Close,
}

#[derive(Debug, Clone)]
pub enum DataChannelMessage {
    Text(String),
    Binary(Vec<u8>),
}

/// Application handle of a data channel. Sending goes through the peer
/// connection's driver task, which answers once the message is queued in
/// SCTP (or fails if the association is not established yet).
pub struct DataChannel {
    pub stream_id: u16,
    inbound_dc_rx: mpsc::UnboundedReceiver<DataChannelEvent>,
    cmd_tx: mpsc::UnboundedSender<Command>,
}

impl DataChannel {
    pub(crate) fn new(
        stream_id: u16,
        inbound_dc_rx: mpsc::UnboundedReceiver<DataChannelEvent>,
        cmd_tx: mpsc::UnboundedSender<Command>,
    ) -> Self {
        Self {
            stream_id,
            inbound_dc_rx,
            cmd_tx,
        }
    }

    pub async fn send_text(&self, text: &str) -> Result<()> {
        let payload_protocol = if text.is_empty() {
            PayloadProtocol::WebrtcStringEmpty
        } else {
            PayloadProtocol::WebrtcString
        };
        self.send(payload_protocol, text.as_bytes().to_vec()).await
    }

    pub async fn send_binary(&self, data: &[u8]) -> Result<()> {
        let payload_protocol = if data.is_empty() {
            PayloadProtocol::WebrtcBinaryEmpty
        } else {
            PayloadProtocol::WebrtcBinary
        };
        self.send(payload_protocol, data.to_vec()).await
    }

    async fn send(&self, payload_protocol: PayloadProtocol, data: Vec<u8>) -> Result<()> {
        let (reply, result) = oneshot::channel();
        self.cmd_tx
            .send(Command::SendData {
                write: SctpWrite {
                    stream_id: self.stream_id,
                    payload_protocol,
                    data,
                },
                reply,
            })
            .map_err(|_| anyhow!("peer connection is closed"))?;
        result
            .await
            .map_err(|_| anyhow!("peer connection is closed"))?
    }

    pub async fn recv(&mut self) -> Option<DataChannelEvent> {
        self.inbound_dc_rx.recv().await
    }
}
