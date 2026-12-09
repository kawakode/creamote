//! Console web d'administration : application monopage sans dépendance,
//! embarquée dans le binaire et servie par l'API (même origine).
//!
//! Les fichiers sont dans `server/console/`. La politique de sécurité du
//! contenu n'autorise que les ressources de la même origine. Bibliothèques
//! tierces, copiées dans `server/console/vendor/` : xterm.js (terminal). Le
//! viewer WebAssembly (`crates/creamote-web`) est compilé par `build.rs`.
//!
//! Exceptions à la politique stricte, pour les sessions vers les machines :
//! `'wasm-unsafe-eval'` (instancier le module WebAssembly, sans autoriser
//! `eval`) et `style-src 'unsafe-inline'` (xterm.js crée ses feuilles de style
//! à l'exécution ; aucun script en ligne n'est autorisé).

use axum::Router;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use super::AppState;

const INDEX: &str = include_str!("../../console/index.html");
const APP_JS: &str = include_str!("../../console/app.js");
const APP_CSS: &str = include_str!("../../console/app.css");
const ICON: &str = include_str!("../../console/icon.svg");
const SESSION_JS: &str = include_str!("../../console/session.js");
const REMOTE_JS: &str = include_str!("../../console/remote.js");
/// Table KeyboardEvent.code → usage HID, partagée avec le client Tauri.
const KEYMAP_JS: &str = include_str!("../../../client/ui/keymap.js");
const XTERM_JS: &str = include_str!("../../console/vendor/xterm.mjs");
const XTERM_CSS: &str = include_str!("../../console/vendor/xterm.css");
const XTERM_FIT_JS: &str = include_str!("../../console/vendor/addon-fit.mjs");
const WEB_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/creamote_web.wasm"));

const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self' 'unsafe-inline'; img-src 'self' blob:; connect-src 'self'; \
    base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const JS: &str = "text/javascript; charset=utf-8";

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/",
            get(|| async { file("text/html; charset=utf-8", INDEX) }),
        )
        .route(
            "/app.js",
            get(|| async { file("text/javascript; charset=utf-8", APP_JS) }),
        )
        .route(
            "/app.css",
            get(|| async { file("text/css; charset=utf-8", APP_CSS) }),
        )
        .route("/icon.svg", get(|| async { file("image/svg+xml", ICON) }))
        .route("/session.js", get(|| async { file(JS, SESSION_JS) }))
        .route("/remote.js", get(|| async { file(JS, REMOTE_JS) }))
        .route("/keymap.js", get(|| async { file(JS, KEYMAP_JS) }))
        .route("/vendor/xterm.mjs", get(|| async { file(JS, XTERM_JS) }))
        .route(
            "/vendor/addon-fit.mjs",
            get(|| async { file(JS, XTERM_FIT_JS) }),
        )
        .route(
            "/vendor/xterm.css",
            get(|| async { file("text/css; charset=utf-8", XTERM_CSS) }),
        )
        .route(
            "/creamote_web.wasm",
            get(|| async { file("application/wasm", WEB_WASM) }),
        )
}

fn file<B>(content_type: &'static str, body: B) -> Response
where
    B: IntoResponse,
{
    let mut resp = body.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // La console change avec le binaire : on revalide à chaque chargement.
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}
