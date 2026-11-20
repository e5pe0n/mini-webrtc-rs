use crate::common::TransportMessage;
use crate::data_channel::DataChannel;
use crate::dtls::Fingerprint;
use crate::dtls::manager::DtlsManager;
use crate::ice::Peer;
use crate::internal_event::InternalEvent;
use crate::media_stream_track::{
    MediaStreamTrack, MediaStreamTrackKind, MediaStreamTrackReadyState,
};
use crate::rtc_event::{RtcEvent, RtcTrackEvent};
use crate::rtc_sctp::RtcSctpTransport;
use crate::sctp::manager::SctpManager;
use crate::sdp::MediaType;
use crate::srtp::SrtpManager;
use crate::srtp::packet::RtpPacket;
use crate::{
    ice::{IceAgent, IceCandidate},
    signaling_server::SignalingServer,
    stun::StunClient,
    udp_server::UdpServer,
};
use anyhow::{Context, Result, anyhow};
use local_ip_address::local_ip;
use rcgen::generate_simple_self_signed;
use std::collections::VecDeque;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use tokio::select;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

const DEFAULT_UDP_SERVER_PORT: u16 = 4433;
const DEFAULT_SIGNALING_ADDR: &str = "127.0.0.1:3001";
const DEFAULT_SIGNALING_ALLOWED_ORIGIN: &str = "http://localhost:5173";
const DEFAULT_STUN_SERVER_ADDRESS: &str = "stun.l.google.com:19302";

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

pub struct PeerConnection {
    pub sctp: Option<RtcSctpTransport>,
}

pub struct RtcPeerConnection {
    sctp_manager: Arc<Mutex<SctpManager>>,
    rtc_event_rx: mpsc::UnboundedReceiver<RtcEvent>,
    event_loop_handle: JoinHandle<Result<()>>,
    signaling_server_handle: JoinHandle<Result<()>>,
    pc: Arc<Mutex<PeerConnection>>,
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

        let local_ip = local_ip().unwrap();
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

        let ice_agent = Arc::new(Mutex::new(IceAgent::new(
            ice_candidates,
            fingerprint.clone(),
        )));

        let internal_event_queue = Arc::new(Mutex::new(VecDeque::new()));
        let (rtc_event_tx, rtc_event_rx) = mpsc::unbounded_channel::<RtcEvent>();

        let pc = PeerConnection { sctp: None };
        let pc = Arc::new(Mutex::new(pc));

        let mut dtls_manager =
            DtlsManager::new(certified_key, fingerprint, internal_event_queue.clone());
        let mut srtp_manager = SrtpManager::new(internal_event_queue.clone());
        let sctp_manager = SctpManager::new(internal_event_queue.clone(), pc.clone());
        let sctp_manager = Arc::new(Mutex::new(sctp_manager));
        let sctp_manager_clone = sctp_manager.clone();

        let mut udp_server = UdpServer::new(
            &format!("0.0.0.0:{}", config.udp_port),
            ice_agent.clone(),
            internal_event_queue.clone(),
        )
        .await
        .context("init udp server")?;

        let internal_event_queue_clone = internal_event_queue.clone();

        let event_loop_handle = tokio::spawn(async move {
            let sctp_manager = sctp_manager_clone;
            loop {
                let next_event = internal_event_queue_clone.lock().await.pop_front();
                if let Some(event) = next_event {
                    match event {
                        InternalEvent::SdpAnswer(answer) => {
                            let remote_peers = answer
                                .medias
                                .iter()
                                .map(|media| Peer {
                                    ufrag: media.ufrag.clone(),
                                    pwd: media.pwd.clone(),
                                    fingerprint: media.fingerprint_hash.clone(),
                                })
                                .collect::<Vec<_>>();
                            udp_server.set_remote_peers(remote_peers).await;

                            for media in answer.medias {
                                match media.media_type {
                                    MediaType::Video => {
                                        let (inbound_rtp_tx, inbound_rtp_rx) =
                                            mpsc::unbounded_channel::<RtpPacket>();

                                        srtp_manager.set_media_track_transport(inbound_rtp_tx);
                                        let media_stream_tack = MediaStreamTrack {
                                            id: media.track_id.clone(),
                                            kind: MediaStreamTrackKind::try_from(media.media_type)?,
                                            label: media.track_id,
                                            ready_state: MediaStreamTrackReadyState::Live,
                                            inbound_rtp_rx,
                                        };

                                        if let Err(err) =
                                            rtc_event_tx.send(RtcEvent::RtcTrack(RtcTrackEvent {
                                                track: media_stream_tack,
                                            }))
                                        {
                                            warn!("failed to emit rtc track event: {err}");
                                        }
                                    }
                                    _ => {
                                        debug!("ignore media type: {:?}", media.media_type);
                                    }
                                }
                            }
                        }
                        InternalEvent::InboundDtlsPacket(TransportMessage { peer_addr, data }) => {
                            let _ = dtls_manager
                                .handle_inbound_packet(&data, peer_addr)
                                .await
                                .inspect_err(|err| warn!("{err:?}"));
                        }
                        InternalEvent::DtlsConnected(encryption_keys) => {
                            srtp_manager.set_encryption_keys(encryption_keys);
                        }
                        InternalEvent::InboundRtpPacket(TransportMessage { peer_addr, data }) => {
                            let _ = srtp_manager
                                .handle_inbound_packet(&data, peer_addr)
                                .inspect_err(|err| warn!("{err:?}"));
                        }
                        InternalEvent::InboundSctpPacket(TransportMessage { peer_addr, data }) => {
                            let _ = sctp_manager
                                .lock()
                                .await
                                .handle_inbound_packet(&data, peer_addr)
                                .await
                                .inspect_err(|err| warn!("{err:?}"));
                        }
                        InternalEvent::OutboundSctpPacket(TransportMessage {
                            peer_addr: _,
                            data,
                        }) => {
                            let _ = dtls_manager
                                .send_application_data(&data)
                                .await
                                .inspect_err(|err| warn!("{err:?}"));
                        }
                        InternalEvent::OutboundDtlsPacket(TransportMessage { peer_addr, data }) => {
                            let _ = udp_server
                                .send(&data, peer_addr)
                                .await
                                .inspect_err(|err| warn!("{err:?}"));
                        }
                    }
                } else {
                    select! {
                        _ = udp_server.recv() => {}
                    }
                }
            }
        });

        let signaling_server = SignalingServer::new(
            ice_agent,
            internal_event_queue,
            &config.signaling_addr,
            &config.signaling_allowed_origin,
        )
        .await
        .context("init signaling server")?;
        let signaling_server_handle = tokio::spawn(async move { signaling_server.run().await });

        Ok(Self {
            event_loop_handle,
            signaling_server_handle,
            sctp_manager,
            rtc_event_rx,
            pc,
        })
    }

    pub async fn recv(&mut self) -> Option<RtcEvent> {
        self.rtc_event_rx.recv().await
    }

    pub fn close(self) {
        self.event_loop_handle.abort();
        self.signaling_server_handle.abort();
        drop(self);
    }

    pub async fn create_data_channel(&self) -> Result<DataChannel> {
        Ok(DataChannel::new(0, self.sctp_manager.clone()).await)
    }
}
