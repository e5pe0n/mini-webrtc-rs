//! Public entry point and the I/O driver.
//!
//! [`RtcPeerConnection::with_config`] gathers candidates, then spawns two
//! tasks:
//!
//! - the **driver**, the only task that does network I/O. It owns the UDP
//!   socket and the sans-IO [`RtcCore`], and `select!`s over three wake-up
//!   sources: an inbound datagram, a [`Command`] from the application or the
//!   signaling server, and the core's next timer deadline. After each wake-up
//!   it flushes the datagrams the core wants sent and dispatches its outputs
//!   to the application channels.
//! - the **signaling server**, which serves the offer and forwards the answer
//!   to the driver as a [`Command`].
//!
//! Nothing is shared behind a mutex: the application talks to the driver only
//! through the command channel, and receives events through mpsc channels.

use crate::data_channel::{DataChannel, DataChannelEvent};
use crate::dtls::Fingerprint;
use crate::media_stream_track::{MediaStreamTrack, MediaStreamTrackReadyState};
use crate::rtc_core::{Output, RtcCore};
use crate::rtc_event::{RtcEvent, RtcTrackEvent};
use crate::sctp::manager::SctpWrite;
use crate::sdp::SdpMessage;
use crate::srtp::packet::RtpPacket;
use crate::{
    ice::{IceAgent, IceCandidate},
    signaling_server::SignalingServer,
    stun::StunClient,
};
use anyhow::{Context, Result, anyhow};
use local_ip_address::local_ip;
use rcgen::generate_simple_self_signed;
use std::future::pending;
use std::net::ToSocketAddrs;
use std::time::Instant;
use tokio::net::UdpSocket;
use tokio::select;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{info, warn};

const DEFAULT_UDP_SERVER_PORT: u16 = 4433;
const DEFAULT_SIGNALING_ADDR: &str = "127.0.0.1:3001";
const DEFAULT_SIGNALING_ALLOWED_ORIGIN: &str = "http://localhost:5173";
const DEFAULT_STUN_SERVER_ADDRESS: &str = "stun.l.google.com:19302";
const MAX_DATAGRAM_SIZE: usize = 65_535;

/// Network settings of an [`RtcPeerConnection`]. The defaults match the
/// browser-app setup (UDP 4433, signaling on 127.0.0.1:3001, CORS origin
/// http://localhost:5173, Google STUN).
#[derive(Debug, Clone)]
pub struct RtcConfig {
    /// UDP port for STUN / DTLS / SRTP; advertised in every ICE candidate.
    pub udp_port: u16,
    /// Bind address of the signaling HTTP server.
    pub signaling_addr: String,
    /// Origin allowed by the signaling server's CORS policy.
    pub signaling_allowed_origin: String,
    /// STUN server used to gather a server-reflexive candidate.
    /// `None` gathers the host candidate only.
    pub stun_server: Option<String>,
}

impl Default for RtcConfig {
    fn default() -> Self {
        Self {
            udp_port: DEFAULT_UDP_SERVER_PORT,
            signaling_addr: DEFAULT_SIGNALING_ADDR.to_string(),
            signaling_allowed_origin: DEFAULT_SIGNALING_ALLOWED_ORIGIN.to_string(),
            stun_server: Some(DEFAULT_STUN_SERVER_ADDRESS.to_string()),
        }
    }
}

/// Requests to the driver task.
pub(crate) enum Command {
    SdpAnswer(SdpMessage),
    RegisterDataChannel(mpsc::UnboundedSender<DataChannelEvent>),
    SendData {
        write: SctpWrite,
        reply: oneshot::Sender<Result<()>>,
    },
}

pub struct RtcPeerConnection {
    cmd_tx: mpsc::UnboundedSender<Command>,
    rtc_event_rx: mpsc::UnboundedReceiver<RtcEvent>,
    driver_handle: JoinHandle<()>,
    signaling_server_handle: JoinHandle<Result<()>>,
}

impl RtcPeerConnection {
    pub async fn new() -> Result<Self> {
        Self::with_config(RtcConfig::default()).await
    }

    pub async fn with_config(config: RtcConfig) -> Result<Self> {
        // try_init: the binary or a test harness may already have installed one.
        let _ = tracing_subscriber::fmt::try_init();

        // Generate self-signed certificate
        let certified_key = generate_simple_self_signed(vec!["localhost".to_string()])?;
        let fingerprint = Fingerprint::new(certified_key.cert.der());

        let local_ip = local_ip().context("detect local ip")?;
        info!("local_ip={local_ip:?}");

        let udp_port = u64::from(config.udp_port);
        let mut ice_candidates = vec![IceCandidate {
            ip: local_ip,
            port: udp_port,
        }];

        if let Some(stun_server) = &config.stun_server {
            let mut stun_addrs = stun_server
                .to_socket_addrs()
                .context("resolve STUN server address")?;
            let stun_addr = stun_addrs
                .find(|addr| addr.is_ipv4())
                .or_else(|| stun_addrs.next())
                .ok_or(anyhow!("resolved STUN server address list is empty"))?;
            let stun_client = StunClient::new(stun_addr);

            match stun_client.binding_request().await {
                Ok(mapped_address) => {
                    info!("mapped_address={mapped_address:?}");
                    ice_candidates.push(IceCandidate {
                        ip: mapped_address.ip(),
                        port: udp_port,
                    });
                }
                Err(err) => {
                    warn!("stun mapping failed; continue with host candidate only: {err}");
                }
            }
        }

        let ice_agent = IceAgent::new(ice_candidates, fingerprint.clone());
        let core = RtcCore::new(ice_agent, certified_key, fingerprint);
        let offer = core.sdp_offer();

        let udp_addr = format!("0.0.0.0:{}", config.udp_port);
        let socket = UdpSocket::bind(&udp_addr)
            .await
            .with_context(|| format!("bind udp socket {udp_addr}"))?;
        info!("udp socket listening on {udp_addr}");

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<Command>();
        let (rtc_event_tx, rtc_event_rx) = mpsc::unbounded_channel::<RtcEvent>();

        let signaling_server = SignalingServer::new(
            offer,
            cmd_tx.clone(),
            &config.signaling_addr,
            &config.signaling_allowed_origin,
        )
        .await
        .context("init signaling server")?;

        let driver = Driver {
            core,
            socket,
            cmd_rx,
            rtc_event_tx,
            data_channel_tx: None,
            rtp_tx: None,
        };
        let driver_handle = tokio::spawn(driver.run());
        let signaling_server_handle = tokio::spawn(async move { signaling_server.run().await });

        Ok(Self {
            cmd_tx,
            rtc_event_rx,
            driver_handle,
            signaling_server_handle,
        })
    }

    pub async fn recv(&mut self) -> Option<RtcEvent> {
        self.rtc_event_rx.recv().await
    }

    pub fn close(self) {
        self.driver_handle.abort();
        self.signaling_server_handle.abort();
    }

    /// Returns the handle for the data channel the browser opens. Incoming
    /// messages on any stream are delivered to the most recently created
    /// channel; outgoing messages use stream 0.
    pub async fn create_data_channel(&self) -> Result<DataChannel> {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        self.cmd_tx
            .send(Command::RegisterDataChannel(inbound_tx))
            .map_err(|_| anyhow!("peer connection is closed"))?;
        Ok(DataChannel::new(0, inbound_rx, self.cmd_tx.clone()))
    }
}

struct Driver {
    core: RtcCore,
    socket: UdpSocket,
    cmd_rx: mpsc::UnboundedReceiver<Command>,
    rtc_event_tx: mpsc::UnboundedSender<RtcEvent>,
    data_channel_tx: Option<mpsc::UnboundedSender<DataChannelEvent>>,
    rtp_tx: Option<mpsc::UnboundedSender<RtpPacket>>,
}

impl Driver {
    async fn run(mut self) {
        let mut buf = vec![0u8; MAX_DATAGRAM_SIZE];
        loop {
            let deadline = self.core.poll_timeout();
            let timer = async {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                    None => pending().await,
                }
            };

            select! {
                received = self.socket.recv_from(&mut buf) => match received {
                    Ok((len, peer_addr)) => {
                        self.core.handle_datagram(peer_addr, &buf[..len], Instant::now());
                    }
                    // e.g. ICMP port unreachable surfacing as ECONNRESET.
                    Err(err) => warn!("udp recv failed: {err}"),
                },
                command = self.cmd_rx.recv() => match command {
                    Some(command) => self.handle_command(command),
                    // Every sender is gone: nobody can talk to us any more.
                    None => break,
                },
                _ = timer => self.core.handle_timeout(Instant::now()),
            }

            self.flush().await;
        }
    }

    fn handle_command(&mut self, command: Command) {
        match command {
            Command::SdpAnswer(answer) => self.core.handle_sdp_answer(answer),
            Command::RegisterDataChannel(tx) => self.data_channel_tx = Some(tx),
            Command::SendData { write, reply } => {
                let result = self.core.send_data(write, Instant::now());
                let _ = reply.send(result);
            }
        }
    }

    async fn flush(&mut self) {
        while let Some(msg) = self.core.poll_transmit() {
            if let Err(err) = self.socket.send_to(&msg.data, msg.peer_addr).await {
                warn!("udp send to {} failed: {err}", msg.peer_addr);
            }
        }
        while let Some(output) = self.core.poll_output() {
            self.dispatch(output);
        }
    }

    fn dispatch(&mut self, output: Output) {
        match output {
            Output::Track { id, kind, label } => {
                let (rtp_tx, inbound_rtp_rx) = mpsc::unbounded_channel();
                self.rtp_tx = Some(rtp_tx);
                let track = MediaStreamTrack {
                    id,
                    kind,
                    label,
                    ready_state: MediaStreamTrackReadyState::Live,
                    inbound_rtp_rx,
                };
                self.emit(RtcEvent::RtcTrack(RtcTrackEvent { track }));
            }
            Output::Rtp(packet) => {
                if let Some(tx) = &self.rtp_tx {
                    // The application may have dropped the track; that is fine.
                    let _ = tx.send(packet);
                }
            }
            Output::DataChannel(event) => match &self.data_channel_tx {
                Some(tx) => {
                    let _ = tx.send(event);
                }
                None => warn!("no data channel registered; dropped {event:?}"),
            },
            Output::ConnectionState(state) => self.emit(RtcEvent::ConnectionStateChange(state)),
        }
    }

    fn emit(&self, event: RtcEvent) {
        if self.rtc_event_tx.send(event).is_err() {
            warn!("rtc event dropped; RtcPeerConnection is gone");
        }
    }
}
