//! End-to-end tests: a real (headless) Chrome connects to `RtcPeerConnection`
//! and exchanges media and data-channel messages with it.
//!
//! One shared session runs per test binary (`RtcPeerConnection` installs a
//! global tracing subscriber and Chrome is slow to start): the Rust peer is
//! started on free ports without STUN, the browser page (`tests/e2e/peer.html`)
//! is served on another free port, headless Chrome is launched against it, and
//! everything observed on the Rust side is recorded into an [`E2eReport`].
//! Each `#[test]` then asserts one aspect of that report.
//!
//! Requirements: Google Chrome or Chromium (override the binary with
//! `MINI_WEBRTC_E2E_CHROME=/path/to/chrome`) and a non-loopback local IP (the
//! host candidate). No network access is needed. When no browser is found the
//! tests are skipped with a message, like the OpenSSL interop test.
//!
//! Run only these tests with: `cargo test --test e2e`

use std::{
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use axum::{Router, extract::State, response::Html, routing::get};
use mini_webrtc_rs::{
    data_channel::{DataChannelEvent, DataChannelMessage},
    media_stream_track::MediaStreamTrackKind,
    rtc_event::{RtcEvent, RtcPeerConnectionState, RtcTrackEvent},
    rtc_peer_connection::{RtcConfig, RtcPeerConnection},
    srtp::header::PayloadType,
};
use tokio::{net::TcpListener, process::Command, select, time::interval};

const PEER_HTML: &str = include_str!("e2e/peer.html");

/// Upper bound for the whole session; it ends earlier once every
/// expectation below has been observed.
const SESSION_TIMEOUT: Duration = Duration::from_secs(25);
/// Rust starts sending once the browser's first message arrives, or after
/// this delay (with retries) if that message never shows up.
const OUTBOUND_FALLBACK_DELAY: Duration = Duration::from_secs(10);
const MIN_RTP_PACKETS: usize = 60;

// Must match tests/e2e/peer.html.
const BROWSER_TEXT: &str = "hello from browser";
const BROWSER_BINARY: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
const RUST_TEXT: &str = "ping from rust";
const RUST_BINARY: [u8; 3] = [0x01, 0x02, 0xff];

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn media_video_track_event_is_emitted() {
    let Some(report) = report() else { return };
    let track = report
        .track
        .as_ref()
        .unwrap_or_else(|| report.fail("no RtcEvent::RtcTrack was emitted"));
    assert!(
        matches!(track.kind, MediaStreamTrackKind::Video),
        "expected a video track, got {:?}\n{}",
        track.kind,
        report.context()
    );
}

#[test]
fn media_rtp_packets_are_received_and_decrypted() {
    let Some(report) = report() else { return };
    let rtp = &report.rtp;
    if rtp.len() < MIN_RTP_PACKETS {
        report.fail(&format!(
            "expected at least {MIN_RTP_PACKETS} RTP packets on the track, got {}",
            rtp.len()
        ));
    }

    let non_vp8: Vec<_> = rtp.iter().filter(|p| !p.is_vp8).collect();
    if !non_vp8.is_empty() {
        report.fail(&format!(
            "{} of {} packets on the track are not VP8/PT 96 (e.g. RTCP leaking into the RTP path?): first={:?}",
            non_vp8.len(),
            rtp.len(),
            non_vp8[0]
        ));
    }

    let ssrcs: std::collections::BTreeSet<u32> = rtp.iter().map(|p| p.ssrc).collect();
    if ssrcs.len() != 1 {
        report.fail(&format!("expected a single SSRC, got {ssrcs:x?}"));
    }

    // A VP8 key frame carries the start code 9d 01 2a in plaintext; finding it
    // proves SRTP decryption produced real media, not ciphertext.
    if !rtp.iter().any(|p| p.vp8_keyframe) {
        report.fail("no decrypted VP8 key frame found (SRTP decryption likely wrong)");
    }
}

#[test]
fn connection_state_reaches_connected_without_failure() {
    let Some(report) = report() else { return };
    if !report.states.contains(&RtcPeerConnectionState::Connected) {
        report.fail("connection state never became Connected");
    }
    if report.states.contains(&RtcPeerConnectionState::Failed) {
        report.fail("connection state became Failed");
    }
}

#[test]
fn data_channel_receives_text_from_browser() {
    let Some(report) = report() else { return };
    report.expect_received(&Received::Text(BROWSER_TEXT.to_string()));
}

#[test]
fn data_channel_receives_binary_from_browser() {
    let Some(report) = report() else { return };
    report.expect_received(&Received::Binary(BROWSER_BINARY.to_vec()));
}

#[test]
fn data_channel_sends_text_to_browser() {
    let Some(report) = report() else { return };
    // The browser echoes every text message it receives as `echo-text:<msg>`.
    report.expect_received(&Received::Text(format!("echo-text:{RUST_TEXT}")));
}

#[test]
fn data_channel_sends_binary_to_browser() {
    let Some(report) = report() else { return };
    // The browser echoes every binary message it receives as `echo-binary:<hex>`.
    report.expect_received(&Received::Text(format!(
        "echo-binary:{}",
        hex(&RUST_BINARY)
    )));
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Received {
    Open,
    Close,
    Text(String),
    Binary(Vec<u8>),
}

#[derive(Debug)]
struct TrackInfo {
    kind: MediaStreamTrackKind,
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // fields are read through Debug in failure messages
struct RtpSummary {
    is_vp8: bool,
    payload_type: String,
    ssrc: u32,
    seq: u16,
    payload_len: usize,
    vp8_keyframe: bool,
}

#[derive(Debug, Default)]
struct E2eReport {
    setup_error: Option<String>,
    track: Option<TrackInfo>,
    states: Vec<RtcPeerConnectionState>,
    rtp: Vec<RtpSummary>,
    received: Vec<Received>,
    outbound_errors: Vec<String>,
    browser_log: Vec<String>,
    elapsed: Duration,
}

impl E2eReport {
    fn context(&self) -> String {
        let received: Vec<String> = self
            .received
            .iter()
            .map(|r| match r {
                Received::Binary(b) => format!("Binary({})", hex(b)),
                other => format!("{other:?}"),
            })
            .collect();
        format!(
            "--- e2e session ({:.1}s) ---\nsetup error: {:?}\ntrack: {:?}\nconnection states: {:?}\nrtp packets: {} (keyframes: {})\n\
             data channel received: {received:?}\noutbound send errors: {:?}\n--- browser log ---\n{}",
            self.elapsed.as_secs_f64(),
            self.setup_error,
            self.track,
            self.states,
            self.rtp.len(),
            self.rtp.iter().filter(|p| p.vp8_keyframe).count(),
            self.outbound_errors,
            self.browser_log.join("\n"),
        )
    }

    fn fail(&self, msg: &str) -> ! {
        panic!("{msg}\n{}", self.context())
    }

    fn expect_received(&self, expected: &Received) {
        if !self.received.contains(expected) {
            self.fail(&format!("data channel never delivered {expected:?}"));
        }
    }
}

/// Runs the shared browser session once and returns its report, or `None`
/// when no browser is available (the test is then skipped).
fn report() -> Option<&'static E2eReport> {
    static REPORT: OnceLock<Option<E2eReport>> = OnceLock::new();
    REPORT
        .get_or_init(|| {
            let Some(chrome) = find_chrome() else {
                eprintln!(
                    "Chrome/Chromium not found; skipping e2e tests (set MINI_WEBRTC_E2E_CHROME)"
                );
                return None;
            };
            let _ = tracing_subscriber::fmt().with_test_writer().try_init();
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("build tokio runtime");
            // A panic inside the library must not poison the OnceLock and
            // make every test re-run the session; report it instead.
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                runtime.block_on(run_session(chrome))
            }));
            Some(outcome.unwrap_or_else(|panic| E2eReport {
                setup_error: Some(format!("session panicked: {}", panic_message(&panic))),
                ..Default::default()
            }))
        })
        .as_ref()
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

async fn run_session(chrome: PathBuf) -> E2eReport {
    let started = Instant::now();
    let browser_log = Arc::new(Mutex::new(Vec::new()));
    let mut report = E2eReport::default();

    if let Err(err) = drive_session(chrome, browser_log.clone(), &mut report).await {
        report.setup_error = Some(format!("{err:#}"));
    }

    report.browser_log = browser_log.lock().unwrap().clone();
    report.elapsed = started.elapsed();
    report
}

async fn drive_session(
    chrome: PathBuf,
    browser_log: Arc<Mutex<Vec<String>>>,
    report: &mut E2eReport,
) -> Result<()> {
    // The page server binds first so its origin can be allowed by CORS.
    let page_listener = TcpListener::bind("127.0.0.1:0").await?;
    let page_port = page_listener.local_addr()?.port();
    let signaling_port = free_tcp_port()?;
    let config = RtcConfig {
        udp_port: free_udp_port()?,
        signaling_addr: format!("127.0.0.1:{signaling_port}"),
        signaling_allowed_origin: format!("http://localhost:{page_port}"),
        stun_server: None,
    };
    let mut pc = RtcPeerConnection::with_config(config.clone())
        .await
        .with_context(|| format!("RtcPeerConnection::with_config({config:?})"))?;
    let mut dc = pc.create_data_channel().await?;

    let page_server = serve_peer_page(page_listener, browser_log);
    let page_url = format!(
        "http://localhost:{page_port}/?signaling=http://localhost:{signaling_port}"
    );
    let mut browser = launch_chrome(&chrome, &page_url)?;

    let rtp = Arc::new(Mutex::new(Vec::<RtpSummary>::new()));
    let deadline = tokio::time::sleep(SESSION_TIMEOUT);
    tokio::pin!(deadline);
    let mut tick = interval(Duration::from_millis(250));
    let started = Instant::now();
    let mut sent_text = false;
    let mut sent_binary = false;

    loop {
        select! {
            _ = &mut deadline => break,
            event = pc.recv() => match event {
                Some(RtcEvent::RtcTrack(RtcTrackEvent { mut track })) => {
                    report.track = Some(TrackInfo { kind: track.kind.clone() });
                    let rtp = rtp.clone();
                    tokio::spawn(async move {
                        while let Some(packet) = track.recv().await {
                            rtp.lock().unwrap().push(summarize_rtp(&packet));
                        }
                    });
                }
                Some(RtcEvent::ConnectionStateChange(state)) => report.states.push(state),
                None => return Err(anyhow!("peer connection event stream closed")),
            },
            event = dc.recv() => match event {
                Some(event) => report.received.push(match event {
                    DataChannelEvent::Open => Received::Open,
                    DataChannelEvent::Close => Received::Close,
                    DataChannelEvent::Message(DataChannelMessage::Text(t)) => Received::Text(t),
                    DataChannelEvent::Message(DataChannelMessage::Binary(b)) => Received::Binary(b),
                }),
                None => return Err(anyhow!("data channel event stream closed")),
            },
            _ = tick.tick() => {}
        }

        // Send from Rust once the browser has proven the channel works, or
        // after a fallback delay so the outbound path is still exercised.
        let browser_spoke = report
            .received
            .iter()
            .any(|r| matches!(r, Received::Text(_) | Received::Binary(_)));
        if browser_spoke || started.elapsed() >= OUTBOUND_FALLBACK_DELAY {
            if !sent_text {
                match dc.send_text(RUST_TEXT).await {
                    Ok(()) => sent_text = true,
                    Err(err) => report.outbound_errors.push(format!("send_text: {err:#}")),
                }
            }
            if !sent_binary {
                match dc.send_binary(&RUST_BINARY).await {
                    Ok(()) => sent_binary = true,
                    Err(err) => report.outbound_errors.push(format!("send_binary: {err:#}")),
                }
            }
        }

        if is_complete(report, &rtp.lock().unwrap()) {
            break;
        }
    }

    report.rtp = rtp.lock().unwrap().clone();
    let _ = browser.kill().await;
    page_server.abort();
    pc.close();
    Ok(())
}

fn is_complete(report: &E2eReport, rtp: &[RtpSummary]) -> bool {
    let expected = [
        Received::Text(BROWSER_TEXT.to_string()),
        Received::Binary(BROWSER_BINARY.to_vec()),
        Received::Text(format!("echo-text:{RUST_TEXT}")),
        Received::Text(format!("echo-binary:{}", hex(&RUST_BINARY))),
    ];
    report.track.is_some()
        && report.states.contains(&RtcPeerConnectionState::Connected)
        && rtp.len() >= MIN_RTP_PACKETS
        && rtp.iter().any(|p| p.vp8_keyframe)
        && expected.iter().all(|e| report.received.contains(e))
}

/// Serves the browser peer page (whose origin the signaling server's CORS
/// policy allows) and collects its `/log` posts.
fn serve_peer_page(
    listener: TcpListener,
    browser_log: Arc<Mutex<Vec<String>>>,
) -> tokio::task::JoinHandle<()> {
    let app = Router::new()
        .route("/", get(|| async { Html(PEER_HTML) }))
        .route(
            "/log",
            axum::routing::post(
                |State(log): State<Arc<Mutex<Vec<String>>>>, body: String| async move {
                    log.lock().unwrap().push(body);
                },
            ),
        )
        .with_state(browser_log);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    })
}

/// Asks the OS for a currently free port. There is a small race until the
/// library binds it, which is acceptable for a test.
fn free_tcp_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

fn free_udp_port() -> Result<u16> {
    Ok(std::net::UdpSocket::bind("0.0.0.0:0")?.local_addr()?.port())
}

fn panic_message(panic: &Box<dyn std::any::Any + Send>) -> String {
    panic
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "<non-string panic>".to_string())
}

fn launch_chrome(chrome: &PathBuf, page_url: &str) -> Result<tokio::process::Child> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let profile_dir = std::env::temp_dir().join(format!(
        "mini-webrtc-e2e-chrome-{}-{nanos}",
        std::process::id()
    ));
    Command::new(chrome)
        .args([
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-gpu",
            "--disable-extensions",
            "--mute-audio",
            // Fake camera, no permission prompt.
            "--use-fake-device-for-media-stream",
            "--use-fake-ui-for-media-stream",
            // Keep real host IPs in candidates instead of mDNS names.
            "--disable-features=WebRtcHideLocalIpsWithMdns",
        ])
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg(page_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("launch {}", chrome.display()))
}

fn find_chrome() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("MINI_WEBRTC_E2E_CHROME") {
        return Some(PathBuf::from(path));
    }
    let candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ];
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| path.exists())
}

// ---------------------------------------------------------------------------
// RTP / VP8 inspection
// ---------------------------------------------------------------------------

fn summarize_rtp(packet: &mini_webrtc_rs::srtp::packet::RtpPacket) -> RtpSummary {
    RtpSummary {
        is_vp8: matches!(packet.header.payload_type, PayloadType::VP8),
        payload_type: format!("{:?}", packet.header.payload_type),
        ssrc: packet.header.ssrc,
        seq: packet.header.sequence_number,
        payload_len: packet.payload.len(),
        vp8_keyframe: is_vp8_keyframe_start(&packet.payload),
    }
}

/// True when the RTP payload is the first packet of a VP8 key frame
/// (RFC 7741 payload descriptor + RFC 6386 key frame start code).
fn is_vp8_keyframe_start(payload: &[u8]) -> bool {
    let Some(&b0) = payload.first() else {
        return false;
    };
    let extended = b0 & 0x80 != 0;
    let start_of_partition = b0 & 0x10 != 0;
    let partition_id = b0 & 0x07;
    if !start_of_partition || partition_id != 0 {
        return false;
    }

    let mut offset = 1;
    if extended {
        let Some(&ext) = payload.get(1) else {
            return false;
        };
        offset = 2;
        if ext & 0x80 != 0 {
            // PictureID: 7 or 15 bits.
            let Some(&pid) = payload.get(offset) else {
                return false;
            };
            offset += if pid & 0x80 != 0 { 2 } else { 1 };
        }
        if ext & 0x40 != 0 {
            offset += 1; // TL0PICIDX
        }
        if ext & 0x30 != 0 {
            offset += 1; // TID / KEYIDX
        }
    }

    let Some(vp8) = payload.get(offset..) else {
        return false;
    };
    vp8.len() >= 6 && vp8[0] & 0x01 == 0 && vp8[3..6] == [0x9d, 0x01, 0x2a]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
