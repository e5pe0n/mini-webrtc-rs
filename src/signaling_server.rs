use std::sync::Arc;

use anyhow::Result;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderValue, Method, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpListener, sync::mpsc};
use tower_http::cors::{Any, CorsLayer};
use tracing::{info, warn};

use crate::{rtc_peer_connection::Command, sdp::SdpMessage};

pub struct SignalingServer {
    app: Router,
    listener: TcpListener,
}

struct AppState {
    /// The offer never changes after candidate gathering, so it is computed
    /// once and served as-is.
    offer: SdpMessage,
    cmd_tx: mpsc::UnboundedSender<Command>,
}

#[derive(Deserialize, Serialize)]
struct SimpleResponse {
    message: String,
}

impl SignalingServer {
    pub(crate) async fn new(
        offer: SdpMessage,
        cmd_tx: mpsc::UnboundedSender<Command>,
        addr: &str,
        allowed_origin: &str,
    ) -> Result<Self> {
        let shared_state = Arc::new(AppState { offer, cmd_tx });

        let cors = CorsLayer::new()
            .allow_origin(HeaderValue::from_str(allowed_origin)?)
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers(Any);

        let app = Router::new()
            .route("/", get(handle_get_offer))
            .route("/", post(handle_post_answer))
            .layer(cors)
            .with_state(shared_state);

        let listener = tokio::net::TcpListener::bind(addr).await?;
        info!("signaling server listening on {}", listener.local_addr()?);

        Ok(Self { app, listener })
    }

    pub async fn run(self) -> Result<()> {
        Ok(axum::serve(self.listener, self.app).await?)
    }
}

async fn handle_get_offer(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let sdp_offer = state.offer.clone();
    info!(
        "GET / signaling: served offer; medias={}",
        sdp_offer.medias.len()
    );
    Json(sdp_offer)
}

async fn handle_post_answer(
    State(state): State<Arc<AppState>>,
    Json(answer): Json<SdpMessage>,
) -> (StatusCode, Json<SimpleResponse>) {
    for media in &answer.medias {
        info!("POST / signaling: media answer; {media:?}");
    }

    info!(
        "POST / signaling: received answer; session_id={}, medias={}",
        answer.session_id,
        answer.medias.len()
    );

    if state.cmd_tx.send(Command::SdpAnswer(answer)).is_err() {
        warn!("POST / signaling: peer connection is closed");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(SimpleResponse {
                message: "peer connection is closed.".to_string(),
            }),
        );
    }

    (
        StatusCode::OK,
        Json(SimpleResponse {
            message: "post answer succeeded.".to_string(),
        }),
    )
}
