//! DTLS handshake against a real `openssl s_client`, with the server's first
//! ServerHello flight dropped on the wire. The sans-IO `DtlsManager` must
//! retransmit it (on its flight timer, or when the client retransmits its
//! ClientHello) and still complete the handshake.
//!
//! Skipped when `openssl` is not on PATH. Run with:
//! `cargo test --test dtls_retransmission`

use std::{
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow};
use mini_webrtc_rs::{
    common::{TransportMessage, protocol::Protocol},
    dtls::{
        Fingerprint,
        manager::{DtlsEvent, DtlsManager},
    },
};
use rcgen::generate_simple_self_signed;
use tokio::{net::UdpSocket, process::Command, select};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// DTLS handshake record, ServerHello message.
fn is_server_hello(datagram: &[u8]) -> bool {
    datagram.len() > 13 && datagram[0] == 22 && datagram[13] == 2
}

#[tokio::test]
async fn handshake_survives_lost_server_hello_flight() -> Result<()> {
    if Command::new("openssl")
        .arg("version")
        .output()
        .await
        .is_err()
    {
        eprintln!("openssl not found; skipping DTLS retransmission test");
        return Ok(());
    }

    let dir = temp_dir();
    let key = dir.join("client.key");
    let cert = dir.join("client.crt");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ])
        .args([
            "-sha256",
            "-nodes",
            "-subj",
            "/CN=retransmit-test",
            "-days",
            "1",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await?;
    anyhow::ensure!(status.success(), "openssl req failed");

    let server_key = generate_simple_self_signed(vec!["localhost".to_string()])?;
    let fingerprint = Fingerprint::new(server_key.cert.der());
    let mut dtls = DtlsManager::new(server_key, fingerprint);

    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let server_addr = socket.local_addr()?;

    let mut client = Command::new("openssl")
        .args(["s_client", "-dtls1_2", "-connect", &server_addr.to_string()])
        .arg("-cert")
        .arg(&cert)
        .arg("-key")
        .arg(&key)
        .args(["-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256"])
        .args(["-use_srtp", "SRTP_AEAD_AES_128_GCM", "-brief"])
        .stdin(Stdio::piped()) // kept open so the client does not quit early
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("spawn openssl s_client")?;

    let started = Instant::now();
    let deadline = tokio::time::sleep(HANDSHAKE_TIMEOUT);
    tokio::pin!(deadline);
    let mut buf = vec![0u8; 65_535];
    let mut server_hellos_sent = 0;
    let mut dropping_flight = false;
    let mut connected = false;

    while !connected {
        let timer = async {
            match dtls.poll_timeout() {
                Some(t) => tokio::time::sleep_until(t.into()).await,
                None => std::future::pending().await,
            }
        };
        select! {
            _ = &mut deadline => break,
            received = socket.recv_from(&mut buf) => {
                let (len, peer_addr) = received?;
                if let Err(err) = dtls.handle_read(
                    TransportMessage { peer_addr, data: buf[..len].to_vec() },
                    Instant::now(),
                ) {
                    eprintln!("dtls: {err:#}");
                }
            }
            _ = timer => dtls.handle_timeout(Instant::now())?,
        }

        while let Some(msg) = dtls.poll_write() {
            // Drop every datagram of the first ServerHello flight.
            if is_server_hello(&msg.data) {
                server_hellos_sent += 1;
                dropping_flight = server_hellos_sent == 1;
            }
            if dropping_flight {
                continue;
            }
            socket.send_to(&msg.data, msg.peer_addr).await?;
        }
        while let Some(event) = dtls.poll_event() {
            match event {
                DtlsEvent::Connected(_) => connected = true,
                DtlsEvent::Failed => return Err(anyhow!("handshake failed")),
            }
        }
    }

    let _ = client.start_kill();
    let output = client.wait_with_output().await?;
    let client_log = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        connected,
        "handshake did not complete in {:?} (ServerHello sent {server_hellos_sent}x)\n{client_log}",
        started.elapsed()
    );
    assert!(
        server_hellos_sent >= 2,
        "expected the dropped flight to be retransmitted, ServerHello sent {server_hellos_sent}x"
    );
    Ok(())
}

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dtls-retransmit-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}
