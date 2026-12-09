//! Relay par WebSocket pour la console web (`GET /api/v1/relay`).
//!
//! Premier message (binaire, 48 octets) : identifiant de session (16) puis
//! jeton relay (32), obtenus par `POST …/sessions`. Ensuite chaque message
//! binaire porte des octets du flux, recopiés tels quels vers le host : ce
//! sont des messages Noise chiffrés de bout en bout, que le serveur ne peut
//! pas lire. Le jeton, aléatoire et à usage unique, tient lieu
//! d'authentification (un navigateur ne peut pas poser d'en-tête
//! `Authorization` sur une WebSocket).

use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{ApiError, AppState};

/// Délai pour présenter le jeton.
const JOIN_TIMEOUT: Duration = Duration::from_secs(10);
/// Taille des messages envoyés au navigateur.
const CHUNK: usize = 64 * 1024;
/// Tampon entre la WebSocket et le relay.
const BUFFER: usize = 256 * 1024;

pub async fn websocket(State(st): State<AppState>, ws: WebSocketUpgrade) -> Response {
    let Some(gateway) = st.gateway.clone() else {
        return ApiError::NotFound.into_response();
    };
    ws.max_message_size(1 << 20)
        .on_upgrade(move |socket| async move {
            if let Err(e) = bridge(socket, gateway).await {
                tracing::debug!("relay WebSocket terminé : {e}");
            }
        })
        .into_response()
}

async fn bridge(
    mut socket: WebSocket,
    gateway: std::sync::Arc<dyn super::Gateway>,
) -> anyhow::Result<()> {
    let first = tokio::time::timeout(JOIN_TIMEOUT, socket.recv()).await;
    let join = match first {
        Ok(Some(Ok(Message::Binary(b)))) if b.len() == 48 => b,
        _ => anyhow::bail!("jeton relay attendu"),
    };
    let (ours, theirs) = tokio::io::duplex(BUFFER);
    let (read, write) = tokio::io::split(theirs);
    if !gateway.join(&join[..16], &join[16..], Box::new(read), Box::new(write)) {
        let _ = socket.send(Message::Close(None)).await;
        anyhow::bail!("session relay inconnue ou expirée");
    }
    let (mut ours_read, mut ours_write) = tokio::io::split(ours);
    let (mut sink, mut stream) = socket.split();

    let upstream = async {
        while let Some(msg) = stream.next().await {
            match msg? {
                Message::Binary(b) => ours_write.write_all(&b).await?,
                Message::Close(_) => break,
                _ => {}
            }
        }
        ours_write.shutdown().await?;
        anyhow::Ok(())
    };
    let downstream = async {
        let mut buf = vec![0u8; CHUNK];
        loop {
            let n = ours_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            sink.send(Message::Binary(buf[..n].to_vec().into())).await?;
        }
        let _ = sink.send(Message::Close(None)).await;
        anyhow::Ok(())
    };
    // Le premier côté qui se ferme termine la session.
    tokio::select! {
        r = upstream => r,
        r = downstream => r,
    }
}
