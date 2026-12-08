//! Transport réseau de Creamote.
//!
//! - [`tls`] : QUIC/TLS 1.3 avec épinglage du certificat du serveur (pas d'AC :
//!   un serveur auto-hébergé est identifié par son empreinte).
//! - [`frame`] : lecture/écriture de trames sur un flux.
//! - [`rendezvous`] : client du serveur de rendezvous (enregistrement prouvé,
//!   demande de session, offres entrantes).
//! - [`p2p`] : connexion directe entre pairs (LAN, hole punching UDP) avec
//!   repli sur le relay ; [`stream::PeerStream`] est le flux obtenu.
//! - [`relay`] : connexion au relay avec le jeton délivré par le rendezvous.
//! - [`ticket`] : tickets de session signés par le serveur de gestion, et
//!   décision d'accepter une offre côté host.
//! - [`secure`] : canal chiffré de bout en bout (Noise XX) au-dessus de
//!   n'importe quel flux, typiquement un flux relay.

pub mod frame;
pub mod ident;
pub mod p2p;
pub mod relay;
pub mod rendezvous;
pub mod secure;
pub mod stream;
pub mod ticket;
pub mod tls;

pub use creamote_proto::rendezvous::v1::connect_rejected::Reason as RejectReason;
pub use creamote_proto::rendezvous::v1::enroll_response::Status as EnrollStatus;
pub use creamote_proto::rendezvous::v1::register_peer_response::Status as RegisterStatus;
pub use creamote_proto::rendezvous::v1::support_response::Status as SupportStatus;

/// Nom de serveur TLS utilisé par tous les pairs (le certificat est épinglé,
/// le nom n'a donc pas de rôle de sécurité).
pub const SERVER_NAME: &str = "creamote";

/// Port par défaut du serveur (rendezvous et relay, UDP).
pub const DEFAULT_PORT: u16 = 21_400;

/// Ajoute [`DEFAULT_PORT`] à une adresse de serveur qui n'en donne pas
/// (`relay.example.org`, `192.0.2.1`, `[2001:db8::1]`, `2001:db8::1`).
pub fn with_default_port(address: &str) -> String {
    let a = address.trim();
    let has_port = match a.strip_prefix('[') {
        Some(rest) => rest.contains("]:"),
        // Plus d'un « : » sans crochets : IPv6 nue, sans port.
        None => a.matches(':').count() == 1,
    };
    if has_port {
        a.to_owned()
    } else if a.contains(':') && !a.starts_with('[') {
        format!("[{a}]:{DEFAULT_PORT}")
    } else {
        format!("{a}:{DEFAULT_PORT}")
    }
}

/// Résout l'adresse UDP d'un serveur, port par défaut compris.
pub async fn resolve_server(address: &str) -> std::io::Result<std::net::SocketAddr> {
    let a = with_default_port(address);
    tokio::net::lookup_host(&a).await?.next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("adresse introuvable : {a}"),
        )
    })
}

#[cfg(test)]
mod address_tests {
    use super::with_default_port as d;

    #[test]
    fn default_port() {
        assert_eq!(d("relay.example.org"), "relay.example.org:21400");
        assert_eq!(d(" relay.example.org:9000 "), "relay.example.org:9000");
        assert_eq!(d("192.0.2.1"), "192.0.2.1:21400");
        assert_eq!(d("[2001:db8::1]"), "[2001:db8::1]:21400");
        assert_eq!(d("[2001:db8::1]:9000"), "[2001:db8::1]:9000");
        assert_eq!(d("2001:db8::1"), "[2001:db8::1]:21400");
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("entrée/sortie : {0}")]
    Io(#[from] std::io::Error),
    #[error("connexion QUIC impossible : {0}")]
    Connect(#[from] quinn::ConnectError),
    #[error("connexion QUIC perdue : {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("configuration TLS : {0}")]
    Tls(#[from] rustls::Error),
    #[error("trame invalide : {0}")]
    Frame(#[from] creamote_proto::framing::FrameError),
    #[error("cryptographie : {0}")]
    Crypto(#[from] creamote_crypto::CryptoError),
    #[error("enregistrement refusé par le serveur : {0:?}")]
    Registration(RegisterStatus),
    #[error("enrôlement refusé : {0:?}")]
    Enrollment(EnrollStatus),
    #[error("Quick Support refusé par le serveur : {0:?}")]
    Support(SupportStatus),
    #[error("session refusée : {0:?}")]
    Rejected(RejectReason),
    #[error("protocole : {0}")]
    Protocol(&'static str),
    #[error("le flux a été fermé")]
    Closed,
}

pub type Result<T, E = NetError> = std::result::Result<T, E>;
