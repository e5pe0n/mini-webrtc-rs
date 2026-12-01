//! ICE agent as a sans-IO layer. See [`crate::common::protocol::Protocol`].
//!
//! - Reads: STUN datagrams from the shared UDP socket.
//! - Write outputs: STUN datagrams (Binding responses and consent checks).
//! - Events: [`IceEvent`].
//!
//! The agent answers the browser's connectivity checks (RFC 8445 §7.3) and
//! selects the first remote address that passes one (or the one the browser
//! nominates with USE-CANDIDATE). Once a pair is selected it runs consent
//! freshness (RFC 7675): a Binding request every ~5 s, and consent expires 30 s
//! after the last successful response.

use crate::common::TransportMessage;
use crate::common::buffer::{BufReader, BufWriter};
use crate::common::protocol::Protocol;
use crate::stun::{
    AttributeType, IpFamily, MAGIC_COOKIE, StunMessage, StunMessageBuilder, StunMessageClass,
    StunMessageMethod, StunMessageType, generate_transaction_id,
};
use crate::{dtls::Fingerprint, sdp::Rtp};
use anyhow::{Result, anyhow};
use rand::RngExt;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

use crate::sdp::{
    CandidateType, FingerprintType, MediaDirection, MediaType, SdpMedia, SdpMediaCandidate,
    SdpMessage, TransportType,
};

/// RFC 7675 §5.1: consent checks are sent every 5 s, randomised by ±20%.
pub const CONSENT_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// RFC 7675 §5.1: consent expires 30 s after the last successful check.
pub const CONSENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Priority advertised in our own checks (a peer-reflexive host candidate).
const CHECK_PRIORITY: u32 = (110 << 24) | (65535 << 8) | 255;

pub fn generate_ice_ufrag() -> String {
    let mut rng = rand::rng();
    let u_frag: String = (0..13)
        .map(|_| rng.sample(rand::distr::Alphabetic).to_string())
        .collect();
    u_frag + "mini"
}

pub fn generate_ice_pwd() -> String {
    let mut rng = rand::rng();
    (0..32)
        .map(|_| rng.sample(rand::distr::Alphabetic).to_string())
        .collect()
}

#[derive(Debug, Clone, Copy)]
pub struct IceCandidate {
    pub ip: IpAddr,
    pub port: u64,
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub ufrag: String,
    pub pwd: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IceEvent {
    /// A candidate pair was selected; media and DTLS flow to this address.
    Selected(SocketAddr),
    /// No consent response for [`CONSENT_TIMEOUT`]; the peer is gone.
    ConsentExpired,
}

#[derive(Debug)]
struct Consent {
    remote: Peer,
    remote_addr: SocketAddr,
    next_check: Instant,
    expires_at: Instant,
    /// Transaction ids of checks still waiting for a response.
    pending: VecDeque<Vec<u8>>,
    refreshed_once: bool,
}

#[derive(Debug)]
pub struct IceAgent {
    pub ice_candidates: Vec<IceCandidate>,
    pub local_peer: Peer,
    pub remote_peers: Vec<Peer>,
    tie_breaker: u64,
    /// Whether the remote agent has claimed the controlling role (learned from
    /// its checks); our own checks claim the opposite role.
    remote_is_controlling: Option<bool>,
    selected: Option<SocketAddr>,
    consent: Option<Consent>,
    writes: VecDeque<TransportMessage>,
    events: VecDeque<IceEvent>,
}

impl IceAgent {
    pub fn new(ice_candidates: Vec<IceCandidate>, fingerprint: Fingerprint) -> Self {
        Self {
            ice_candidates,
            local_peer: Peer {
                ufrag: generate_ice_ufrag(),
                pwd: generate_ice_pwd(),
                fingerprint: fingerprint.to_string(),
            },
            remote_peers: vec![],
            tie_breaker: rand::random(),
            remote_is_controlling: None,
            selected: None,
            consent: None,
            writes: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    pub fn set_remote_peers(&mut self, peers: Vec<Peer>) {
        self.remote_peers = peers;
    }

    /// The remote address of the selected candidate pair.
    pub fn selected(&self) -> Option<SocketAddr> {
        self.selected
    }

    fn handle_request(
        &mut self,
        message: StunMessage,
        peer_addr: SocketAddr,
        now: Instant,
    ) -> Result<()> {
        let username_attr = message
            .attributes
            .get(&AttributeType::Username)
            .ok_or(anyhow!("username attribute does not exists."))?;

        if self.remote_peers.is_empty() {
            // Checks can race the SDP answer; the browser retries them.
            debug!("remote ufrags not configured; ignore the message.");
            return Ok(()); // ignore message
        }

        // https://datatracker.ietf.org/doc/html/rfc8445#section-7.2.2
        // - verify username in the message
        let username = String::from_utf8_lossy(&username_attr.value).to_string();
        let local_ufrag = &self.local_peer.ufrag;
        let Some(remote) = self
            .remote_peers
            .iter()
            .find(|peer| username == format!("{local_ufrag}:{}", peer.ufrag))
            .cloned()
        else {
            warn!("username attribute mismatch: actual={username}; ignore the message.");
            return Ok(()); // ignore message
        };

        // - verify message integrity
        if !message.verify_message_integrity(self.local_peer.pwd.clone())? {
            warn!("stun binding request with invalid message integrity; ignore the message.");
            return Ok(());
        }

        if message
            .attributes
            .contains_key(&AttributeType::IceControlling)
        {
            self.remote_is_controlling = Some(true);
        } else if message
            .attributes
            .contains_key(&AttributeType::IceControlled)
        {
            self.remote_is_controlling = Some(false);
        }

        // - send stun binding response
        let response_message = StunMessageBuilder::new(
            StunMessageType {
                method: StunMessageMethod::Binding,
                class: StunMessageClass::SuccessResponse,
            },
            message.transaction_id.clone(),
        )
        .add_attr(
            AttributeType::XorMappedAddress,
            &xor_mapped_address(peer_addr)?,
        )
        .add_attr(AttributeType::Username, &username_attr.value[..])
        .build(self.local_peer.pwd.clone());
        self.writes.push_back(TransportMessage {
            peer_addr,
            data: response_message.raw,
        });

        let nominated = message
            .attributes
            .contains_key(&AttributeType::UseCandidate);
        if self.selected.is_none() || (nominated && self.selected != Some(peer_addr)) {
            self.select(remote, peer_addr, now);
        }
        Ok(())
    }

    fn select(&mut self, remote: Peer, remote_addr: SocketAddr, now: Instant) {
        info!("ice: selected remote candidate {remote_addr}");
        self.selected = Some(remote_addr);
        self.events.push_back(IceEvent::Selected(remote_addr));
        // The first consent check goes out right away; consent itself is
        // granted by the connectivity check that just succeeded.
        self.consent = Some(Consent {
            remote,
            remote_addr,
            next_check: now,
            expires_at: now + CONSENT_TIMEOUT,
            pending: VecDeque::new(),
            refreshed_once: false,
        });
    }

    fn handle_success_response(&mut self, message: StunMessage, now: Instant) -> Result<()> {
        let Some(consent) = self.consent.as_mut() else {
            return Ok(());
        };
        let Some(index) = consent
            .pending
            .iter()
            .position(|id| *id == message.transaction_id)
        else {
            debug!("ice: ignore stun response for an unknown transaction");
            return Ok(());
        };
        if !message.verify_message_integrity(consent.remote.pwd.clone())? {
            warn!("ice: consent response with invalid message integrity; ignore it.");
            return Ok(());
        }
        consent.pending.remove(index);
        consent.expires_at = now + CONSENT_TIMEOUT;
        if !consent.refreshed_once {
            consent.refreshed_once = true;
            info!("ice: consent confirmed by {}", consent.remote_addr);
        } else {
            debug!("ice: consent refreshed by {}", consent.remote_addr);
        }
        Ok(())
    }

    fn send_consent_check(&mut self, now: Instant) {
        let we_are_controlling = !self.remote_is_controlling.unwrap_or(false);
        let tie_breaker = self.tie_breaker.to_be_bytes();
        let Some(consent) = self.consent.as_mut() else {
            return;
        };
        let transaction_id = generate_transaction_id();
        let username = format!("{}:{}", consent.remote.ufrag, self.local_peer.ufrag);
        let role = if we_are_controlling {
            AttributeType::IceControlling
        } else {
            AttributeType::IceControlled
        };
        let request = StunMessageBuilder::new(
            StunMessageType {
                method: StunMessageMethod::Binding,
                class: StunMessageClass::Request,
            },
            transaction_id.clone(),
        )
        .add_attr(AttributeType::Username, username.as_bytes())
        .add_attr(AttributeType::Priority, &CHECK_PRIORITY.to_be_bytes())
        .add_attr(role, &tie_breaker)
        .build(consent.remote.pwd.clone());

        // Only the last few transactions can still be answered in time.
        if consent.pending.len() >= 8 {
            consent.pending.pop_front();
        }
        consent.pending.push_back(transaction_id);
        let jitter = rand::rng().random_range(0.8..1.2);
        consent.next_check = now + CONSENT_CHECK_INTERVAL.mul_f64(jitter);
        self.writes.push_back(TransportMessage {
            peer_addr: consent.remote_addr,
            data: request.raw,
        });
    }

    pub fn generate_sdp_offer(&self) -> SdpMessage {
        SdpMessage {
            session_id: "123456789".to_string(),
            medias: vec![
                SdpMedia {
                    media_id: "0".to_string(),
                    media_type: MediaType::Video,
                    stream_id: "stream0".to_string(),
                    track_id: "track0".to_string(),
                    direction: MediaDirection::Recvonly,
                    payloads: "96".to_string(), // VP8
                    rtp: vec![Rtp {
                        payload: 96,
                        codec: "VP8".to_string(),
                        rate: 90000,
                    }],
                    ufrag: self.local_peer.ufrag.clone(),
                    pwd: self.local_peer.pwd.clone(),
                    fingerprint_type: FingerprintType::Sha256,
                    fingerprint_hash: self.local_peer.fingerprint.clone(),
                    candidates: self.sdp_candidates(),
                    rtcp_mux: Some("rtcp-mux".to_string()),
                    protocol: "UDP/TLS/RTP/SAVPF".to_string(),
                    sctp_port: None,
                    max_message_size: None,
                },
                SdpMedia {
                    media_id: "1".to_string(),
                    media_type: MediaType::Application,
                    stream_id: "stream0".to_string(),
                    track_id: "track0".to_string(),
                    direction: MediaDirection::Recvonly,
                    payloads: "webrtc-datachannel".to_string(),
                    rtp: vec![],
                    ufrag: self.local_peer.ufrag.clone(),
                    pwd: self.local_peer.pwd.clone(),
                    fingerprint_type: FingerprintType::Sha256,
                    fingerprint_hash: self.local_peer.fingerprint.clone(),
                    candidates: self.sdp_candidates(),
                    rtcp_mux: None,
                    protocol: "UDP/DTLS/SCTP".to_string(),
                    sctp_port: Some(4433),
                    max_message_size: None,
                },
            ],
        }
    }

    fn sdp_candidates(&self) -> Vec<SdpMediaCandidate> {
        self.ice_candidates
            .iter()
            .map(|c| SdpMediaCandidate {
                ip: c.ip,
                port: c.port,
                candidate_type: CandidateType::Host,
                transport_type: TransportType::Udp,
            })
            .collect()
    }
}

impl Protocol for IceAgent {
    type Rin = TransportMessage;
    type Rout = Infallible;
    type Win = Infallible;
    type Wout = TransportMessage;
    type Event = IceEvent;

    fn handle_read(&mut self, msg: TransportMessage, now: Instant) -> Result<()> {
        let message = StunMessage::decode(&mut BufReader::new(&msg.data))?;
        match message.message_type.class {
            StunMessageClass::Request => self.handle_request(message, msg.peer_addr, now),
            StunMessageClass::SuccessResponse => self.handle_success_response(message, now),
            StunMessageClass::ErrorResponse => {
                warn!("ice: stun error response from {}", msg.peer_addr);
                Ok(())
            }
            StunMessageClass::Indication => Ok(()),
        }
    }

    fn handle_write(&mut self, msg: Infallible, _now: Instant) -> Result<()> {
        match msg {}
    }

    fn poll_write(&mut self) -> Option<TransportMessage> {
        self.writes.pop_front()
    }

    fn poll_event(&mut self) -> Option<IceEvent> {
        self.events.pop_front()
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<()> {
        let Some(consent) = &self.consent else {
            return Ok(());
        };
        if now >= consent.expires_at {
            warn!("ice: consent to send to {} expired", consent.remote_addr);
            self.consent = None;
            self.selected = None;
            self.events.push_back(IceEvent::ConsentExpired);
        } else if now >= consent.next_check {
            self.send_consent_check(now);
        }
        Ok(())
    }

    fn poll_timeout(&self) -> Option<Instant> {
        self.consent
            .as_ref()
            .map(|c| c.next_check.min(c.expires_at))
    }
}

fn xor_mapped_address(peer_addr: SocketAddr) -> Result<Vec<u8>> {
    let mut value_buf = BufWriter::new();
    value_buf.write_u8(0);
    value_buf.write_u8(IpFamily::V4 as u8);
    let x_port = peer_addr.port() ^ ((MAGIC_COOKIE >> 16) as u16);
    value_buf.write_u16(x_port);
    let ip_addr_bytes = match peer_addr.ip() {
        IpAddr::V4(addr) => addr.octets(),
        IpAddr::V6(addr) => {
            return Err(anyhow!("ip address is not ipv4; {addr}"));
        }
    };
    for (i, octet) in ip_addr_bytes.iter().enumerate() {
        value_buf.write_u8(octet ^ (MAGIC_COOKIE >> (8 * (3 - i))) as u8);
    }
    Ok(value_buf.buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_with_remote() -> (IceAgent, Peer) {
        let mut agent = IceAgent::new(vec![], Fingerprint::new(b"cert"));
        let remote = Peer {
            ufrag: "remoteufrag".to_string(),
            pwd: "remotepasswordremotepassword".to_string(),
            fingerprint: String::new(),
        };
        agent.set_remote_peers(vec![remote.clone()]);
        (agent, remote)
    }

    fn binding_request(agent: &IceAgent, remote: &Peer) -> Vec<u8> {
        StunMessageBuilder::new(
            StunMessageType {
                method: StunMessageMethod::Binding,
                class: StunMessageClass::Request,
            },
            generate_transaction_id(),
        )
        .add_attr(
            AttributeType::Username,
            format!("{}:{}", agent.local_peer.ufrag, remote.ufrag).as_bytes(),
        )
        .add_attr(AttributeType::IceControlled, &7u64.to_be_bytes())
        .build(agent.local_peer.pwd.clone())
        .raw
    }

    fn decode(raw: &[u8]) -> StunMessage {
        StunMessage::decode(&mut BufReader::new(raw)).unwrap()
    }

    const PEER: &str = "192.0.2.1:5000";

    #[test]
    fn answers_check_selects_pair_and_starts_consent() {
        let (mut agent, remote) = agent_with_remote();
        let now = Instant::now();
        let request = binding_request(&agent, &remote);
        agent
            .handle_read(
                TransportMessage {
                    peer_addr: PEER.parse().unwrap(),
                    data: request,
                },
                now,
            )
            .unwrap();

        let response = agent.poll_write().expect("binding response");
        assert!(matches!(
            decode(&response.data).message_type.class,
            StunMessageClass::SuccessResponse
        ));
        assert_eq!(
            agent.poll_event(),
            Some(IceEvent::Selected(PEER.parse().unwrap()))
        );
        assert_eq!(agent.poll_timeout(), Some(now));

        // First consent check: we claim CONTROLLING because the peer is
        // controlled, and sign it with the remote password.
        agent.handle_timeout(now).unwrap();
        let check = decode(&agent.poll_write().expect("consent check").data);
        assert!(matches!(
            check.message_type.class,
            StunMessageClass::Request
        ));
        assert!(
            check
                .attributes
                .contains_key(&AttributeType::IceControlling)
        );
        assert!(check.verify_message_integrity(remote.pwd.clone()).unwrap());
        let next = agent.poll_timeout().unwrap();
        assert!(next >= now + CONSENT_CHECK_INTERVAL.mul_f64(0.8));
        assert!(next <= now + CONSENT_CHECK_INTERVAL.mul_f64(1.2));
    }

    #[test]
    fn consent_is_refreshed_by_responses_and_expires_without_them() {
        let (mut agent, remote) = agent_with_remote();
        let t0 = Instant::now();
        let request = binding_request(&agent, &remote);
        agent
            .handle_read(
                TransportMessage {
                    peer_addr: PEER.parse().unwrap(),
                    data: request,
                },
                t0,
            )
            .unwrap();
        agent.poll_write();
        agent.poll_event();

        agent.handle_timeout(t0).unwrap();
        let check = decode(&agent.poll_write().unwrap().data);

        // The browser answers at t0 + 20 s: consent now lasts until t0 + 50 s.
        let t1 = t0 + Duration::from_secs(20);
        let response = StunMessageBuilder::new(
            StunMessageType {
                method: StunMessageMethod::Binding,
                class: StunMessageClass::SuccessResponse,
            },
            check.transaction_id.clone(),
        )
        .build(remote.pwd.clone());
        agent
            .handle_read(
                TransportMessage {
                    peer_addr: PEER.parse().unwrap(),
                    data: response.raw,
                },
                t1,
            )
            .unwrap();

        // Keep firing timers without answering any further check.
        let mut now = t1;
        while agent.poll_event().is_none() {
            now = agent.poll_timeout().expect("consent timer armed");
            agent.handle_timeout(now).unwrap();
            while agent.poll_write().is_some() {}
            if let Some(event) = agent.poll_event() {
                assert_eq!(event, IceEvent::ConsentExpired);
                break;
            }
        }
        assert_eq!(now, t1 + CONSENT_TIMEOUT);
        assert_eq!(agent.selected(), None);
        assert_eq!(agent.poll_timeout(), None);
    }

    #[test]
    fn check_with_wrong_password_is_ignored() {
        let (mut agent, remote) = agent_with_remote();
        let request = StunMessageBuilder::new(
            StunMessageType {
                method: StunMessageMethod::Binding,
                class: StunMessageClass::Request,
            },
            generate_transaction_id(),
        )
        .add_attr(
            AttributeType::Username,
            format!("{}:{}", agent.local_peer.ufrag, remote.ufrag).as_bytes(),
        )
        .build("wrong".to_string());
        agent
            .handle_read(
                TransportMessage {
                    peer_addr: PEER.parse().unwrap(),
                    data: request.raw,
                },
                Instant::now(),
            )
            .unwrap();
        assert!(agent.poll_write().is_none());
        assert!(agent.poll_event().is_none());
    }
}
