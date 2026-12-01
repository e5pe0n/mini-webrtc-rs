use crate::media_stream_track::MediaStreamTrack;

#[derive(Debug)]
pub enum RtcEvent {
    RtcTrack(RtcTrackEvent),
    ConnectionStateChange(RtcPeerConnectionState),
}

#[derive(Debug)]
pub struct RtcTrackEvent {
    pub track: MediaStreamTrack,
}

/// https://developer.mozilla.org/en-US/docs/Web/API/RTCPeerConnection/connectionState
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtcPeerConnectionState {
    New,
    /// ICE selected a candidate pair; DTLS is handshaking.
    Connecting,
    /// DTLS is up: media and data channels can flow.
    Connected,
    /// Consent expired, the DTLS handshake timed out, or SCTP gave up.
    Failed,
}
