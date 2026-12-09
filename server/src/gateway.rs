//! Sessions ouvertes depuis la console web.
//!
//! Le navigateur n'a ni QUIC ni flux de contrôle : l'API demande la session
//! au host à sa place ([`Browser::connect`]), avec l'identité éphémère que le
//! navigateur a générée et un ticket émis pour elle. La session passe
//! toujours par le relay ; le navigateur le rejoint par une WebSocket
//! ([`Browser::join`]) et y mène lui-même le handshake Noise avec le host :
//! le serveur ne recopie que des octets chiffrés, comme pour un viewer natif.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use creamote_crypto::PublicIdentity;
use creamote_net::{RejectReason, ident};
use creamote_proto::rendezvous::v1::{ConnectRequest, rendezvous_message::Kind};
use tokio::sync::mpsc;

use crate::api::{BrowserGrant, BrowserRequest, Gateway, GatewayFuture};
use crate::{BoxRead, BoxWrite, State, handle_request, join_relay};

/// Délai de réponse du host à l'offre (il répond avant tout consentement).
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) struct Browser(pub(crate) Arc<State>);

impl Gateway for Browser {
    fn connect(&self, req: BrowserRequest) -> GatewayFuture<'_> {
        Box::pin(connect(self.0.clone(), req))
    }

    fn join(&self, session_id: &[u8], token: &[u8], read: BoxRead, write: BoxWrite) -> bool {
        join_relay(self.0.clone(), session_id, token, (read, write))
    }
}

async fn connect(state: Arc<State>, req: BrowserRequest) -> Result<BrowserGrant, RejectReason> {
    let viewer: PublicIdentity =
        ident::from_proto(&req.viewer).map_err(|_| RejectReason::InvalidRequest)?;
    let (tx, mut rx) = mpsc::channel(4);
    let request = ConnectRequest {
        target_device_id: req.target_device_id,
        requester: Some(req.viewer),
        session_ticket: req.ticket,
        request_id: 1,
    };
    let ip = req.client_ip.unwrap_or(IpAddr::from([0, 0, 0, 0]));
    // Pas d'adresse candidate : le navigateur ne passe que par le relay.
    handle_request(&state, &viewer, ip, &[], &tx, request);
    let answer = tokio::time::timeout(ANSWER_TIMEOUT, rx.recv()).await;
    match answer {
        Ok(Some(m)) => match m.kind {
            Some(Kind::RelayGrant(g)) if !g.relay_token.is_empty() => Ok(BrowserGrant {
                session_id: g.session_id,
                relay_token: g.relay_token,
                expires_in_seconds: g.expires_in_seconds,
            }),
            Some(Kind::RelayGrant(g)) => Err(g.relay_unavailable()),
            Some(Kind::ConnectRejected(r)) => Err(r.reason()),
            _ => Err(RejectReason::Unspecified),
        },
        Ok(None) | Err(_) => Err(RejectReason::TargetOffline),
    }
}
