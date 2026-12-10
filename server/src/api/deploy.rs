//! Packages de déploiement : installeurs du host préconfigurés pour un parc,
//! publiés par un lien public (`/dl/<secret>`). Voir
//! `docs/adr/0006-packages-generes.md`.

use std::net::IpAddr;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

use super::{ApiError, ApiResult, AppState, ClientIp, CurrentUser, non_empty};
use crate::auth::{hex, new_enrollment_token};
use crate::db::{new_id, now};
use crate::packages::{self, BaseFile, Deployment, Kind, LINUX_SCRIPT};
use crate::rbac::{Permissions, Target};

/// Jeton d'un package : sans expiration propre (an 3000), usages illimités
/// en pratique. Révoquer le package le supprime.
const FAR_FUTURE: i64 = 32_503_680_000;
const UNLIMITED_USES: i64 = 1_000_000_000;

#[derive(Deserialize)]
pub struct CreatePackage {
    fleet_id: String,
    name: String,
    /// Validité en jours ; absent = jusqu'à la révocation.
    expires_days: Option<i64>,
}

#[derive(Serialize)]
pub struct PackageOut {
    id: String,
    fleet_id: String,
    name: String,
    /// Chemin du lien public (`/dl/…`).
    path: String,
    /// Lien public complet, si l'URL publique de la console est configurée.
    url: Option<String>,
    created_by: Option<String>,
    created_at: i64,
    expires_at: Option<i64>,
    downloads: i64,
}

fn random_link() -> String {
    let mut raw = [0u8; 20];
    OsRng.fill_bytes(&mut raw);
    hex(&raw)
}

pub(super) fn public_link(st: &AppState, link: &str) -> (String, Option<String>) {
    let path = format!("/dl/{link}");
    let url = st
        .public_url
        .as_deref()
        .map(|base| format!("{}{path}", base.trim_end_matches('/')));
    (path, url)
}

fn package_out(st: &AppState, r: &sqlx::any::AnyRow) -> PackageOut {
    let (path, url) = public_link(st, &r.get::<String, _>("link"));
    PackageOut {
        id: r.get("id"),
        fleet_id: r.get("fleet_id"),
        name: r.get("name"),
        path,
        url,
        created_by: r.get("created_by"),
        created_at: r.get("created_at"),
        expires_at: r.get("expires_at"),
        downloads: r.get("downloads"),
    }
}

fn available_files(st: &AppState) -> ApiResult<Vec<BaseFile>> {
    match &st.packages_dir {
        Some(dir) => packages::list(dir)
            .map(|v| v.into_iter().filter(|f| f.kind.is_host()).collect())
            .map_err(|e| ApiError::Internal(e.to_string())),
        None => Ok(Vec::new()),
    }
}

/// Packages des parcs que l'utilisateur gère, fichiers disponibles et état
/// de la configuration du serveur.
pub async fn list(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(eid): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let access = st.access(&user, &eid).await?;
    let rows = sqlx::query(
        "SELECT id, fleet_id, name, link, created_by, created_at, expires_at, downloads \
         FROM deploy_packages WHERE entity_id = $1 ORDER BY created_at",
    )
    .bind(&eid)
    .fetch_all(st.db.pool())
    .await?;
    let packages: Vec<PackageOut> = rows
        .iter()
        .filter(|r| {
            access
                .on(Target::Fleet(&r.get::<String, _>("fleet_id")))
                .contains(Permissions::MANAGE_DEVICES)
        })
        .map(|r| package_out(&st, r))
        .collect();
    Ok(Json(json!({
        "packages": packages,
        "files": available_files(&st)?,
        "server_address": st.server_address,
        "public_url": st.public_url,
    })))
}

pub async fn create(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(eid): Path<String>,
    Json(req): Json<CreatePackage>,
) -> ApiResult<(StatusCode, Json<PackageOut>)> {
    let access = st.access(&user, &eid).await?;
    if !access.tree().contains(&req.fleet_id) {
        return Err(ApiError::BadRequest("parc inconnu".into()));
    }
    if !access
        .on(Target::Fleet(&req.fleet_id))
        .contains(Permissions::MANAGE_DEVICES)
    {
        return Err(ApiError::Forbidden);
    }
    if st.server_address.is_none() {
        return Err(ApiError::BadRequest(
            "adresse du serveur inconnue : lancez creamote-server avec --relay-addr \
             (ou CREAMOTE_RELAY_ADDR)"
                .into(),
        ));
    }
    let name = non_empty("name", &req.name)?;
    let at = now();
    let expires_at = match req.expires_days {
        None => None,
        Some(d) if (1..=3650).contains(&d) => Some(at + d * 86_400),
        Some(_) => return Err(ApiError::BadRequest("expires_days : 1 à 3650".into())),
    };
    let (token, hash) = new_enrollment_token();
    let token_id = new_id();
    let id = new_id();
    let link = random_link();
    let mut tx = st.db.pool().begin().await?;
    sqlx::query(
        "INSERT INTO enrollment_tokens (id, token_hash, entity_id, fleet_id, created_by, created_at, expires_at, uses_left) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&token_id)
    .bind(&hash)
    .bind(&eid)
    .bind(&req.fleet_id)
    .bind(&user.id)
    .bind(at)
    .bind(expires_at.unwrap_or(FAR_FUTURE))
    .bind(UNLIMITED_USES)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO deploy_packages (id, entity_id, fleet_id, name, token_id, enroll_token, link, created_by, created_at, expires_at, downloads) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 0)",
    )
    .bind(&id)
    .bind(&eid)
    .bind(&req.fleet_id)
    .bind(&name)
    .bind(&token_id)
    .bind(&token)
    .bind(&link)
    .bind(&user.id)
    .bind(at)
    .bind(expires_at)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    st.audit(
        Some(&eid),
        &user,
        "deploy_package.create",
        &id,
        json!({ "fleet_id": req.fleet_id, "name": name, "expires_at": expires_at }),
    )
    .await?;
    let (path, url) = public_link(&st, &link);
    Ok((
        StatusCode::CREATED,
        Json(PackageOut {
            id,
            fleet_id: req.fleet_id,
            name,
            path,
            url,
            created_by: Some(user.id),
            created_at: at,
            expires_at,
            downloads: 0,
        }),
    ))
}

/// Révoque un package : son lien et son jeton cessent de fonctionner. Les
/// machines déjà enrôlées ne sont pas touchées.
pub async fn remove(
    State(st): State<AppState>,
    user: CurrentUser,
    Path((eid, pid)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let access = st.access(&user, &eid).await?;
    let row = sqlx::query(
        "SELECT fleet_id, token_id FROM deploy_packages WHERE entity_id = $1 AND id = $2",
    )
    .bind(&eid)
    .bind(&pid)
    .fetch_optional(st.db.pool())
    .await?
    .ok_or(ApiError::NotFound)?;
    let fleet: String = row.get("fleet_id");
    if !access
        .on(Target::Fleet(&fleet))
        .contains(Permissions::MANAGE_DEVICES)
    {
        return Err(ApiError::Forbidden);
    }
    let mut tx = st.db.pool().begin().await?;
    sqlx::query("DELETE FROM deploy_packages WHERE id = $1")
        .bind(&pid)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM enrollment_tokens WHERE id = $1")
        .bind(row.get::<String, _>("token_id"))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    st.audit(
        Some(&eid),
        &user,
        "deploy_package.delete",
        &pid,
        json!({ "fleet_id": fleet }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------ liens publics

struct PublicPackage {
    id: String,
    entity_id: String,
    entity_name: String,
    fleet_name: String,
    name: String,
    deployment: Deployment,
}

/// Package encore valable désigné par le secret `link`.
async fn find_public(st: &AppState, link: &str) -> Result<PublicPackage, Box<Response>> {
    let not_found = || {
        Box::new(page(
            StatusCode::NOT_FOUND,
            "Lien invalide",
            &[p(
                "Ce lien de téléchargement n'existe pas, a expiré ou a été révoqué.",
            )],
        ))
    };
    if link.len() != 40 || !link.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(not_found());
    }
    let Some(server) = st.server_address.clone() else {
        return Err(not_found());
    };
    let row = sqlx::query(
        "SELECT p.id, p.entity_id, p.name, p.enroll_token, e.name AS entity_name, f.name AS fleet_name \
         FROM deploy_packages p JOIN entities e ON e.id = p.entity_id \
         JOIN fleets f ON f.id = p.fleet_id \
         JOIN enrollment_tokens t ON t.id = p.token_id \
         WHERE p.link = $1 AND (p.expires_at IS NULL OR p.expires_at > $2) AND t.uses_left > 0",
    )
    .bind(link)
    .bind(now())
    .fetch_optional(st.db.pool())
    .await;
    let row = match row {
        Ok(Some(r)) => r,
        Ok(None) => return Err(not_found()),
        Err(e) => {
            tracing::error!("package de déploiement : {e}");
            return Err(Box::new(page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erreur",
                &[p("Erreur interne du serveur.")],
            )));
        }
    };
    let entity_name: String = row.get("entity_name");
    let fleet_name: String = row.get("fleet_name");
    Ok(PublicPackage {
        id: row.get("id"),
        entity_id: row.get("entity_id"),
        name: row.get("name"),
        deployment: Deployment {
            server,
            server_pin: st.server_pin.clone(),
            enroll_token: row.get("enroll_token"),
            label: format!("{entity_name} / {fleet_name}"),
        },
        entity_name,
        fleet_name,
    })
}

pub(super) fn rate_limited(st: &AppState, ip: Option<IpAddr>) -> Option<Response> {
    let ip = ip?;
    (!st.download_limiter.allow(crate::ratelimit::ip_key(ip))).then(|| {
        page(
            StatusCode::TOO_MANY_REQUESTS,
            "Trop de demandes",
            &[p(
                "Trop de téléchargements depuis votre adresse : réessayez dans une minute.",
            )],
        )
    })
}

fn os_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Msi => "Windows (64 bits) : installeur MSI",
        Kind::Pkg => "macOS (Apple Silicon et Intel) : paquet d'installation",
        Kind::Deb => "Linux : paquet .deb",
        Kind::Rpm => "Linux : paquet .rpm",
        Kind::QsWindows | Kind::QsLinux | Kind::QsMac => "Quick Support",
    }
}

/// Page publique du lien : fichiers proposés par système.
pub async fn public_page(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(link): Path<String>,
) -> Response {
    if let Some(r) = rate_limited(&st, ip) {
        return r;
    }
    let pkg = match find_public(&st, &link).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let files = match &st.packages_dir {
        Some(dir) => packages::list(dir).unwrap_or_default(),
        None => Vec::new(),
    };
    let mut body = vec![p(&format!(
        "Ces installeurs ajoutent la machine au parc « {} » de l'organisation « {} ». \
         Installez-les avec un compte administrateur.",
        pkg.fleet_name, pkg.entity_name
    ))];
    if files.is_empty() {
        body.push(p(
            "Aucun installeur n'est disponible sur ce serveur pour le moment.",
        ));
    } else {
        let mut items = String::new();
        for f in files
            .iter()
            .filter(|f| matches!(f.kind, Kind::Msi | Kind::Pkg))
        {
            items.push_str(&format!(
                "<li><a href=\"/dl/{link}/{name}\">{label}</a> <small>{name}</small></li>",
                link = esc(&link),
                name = esc(&f.name),
                label = os_label(f.kind),
            ));
        }
        if files
            .iter()
            .any(|f| matches!(f.kind, Kind::Deb | Kind::Rpm))
        {
            items.push_str(&format!(
                "<li><a href=\"/dl/{link}/{LINUX_SCRIPT}\">Linux (Debian, Ubuntu, Fedora, RHEL, openSUSE) : script d'installation</a> \
                 <small>sudo sh {LINUX_SCRIPT}</small></li>",
                link = esc(&link),
            ));
        }
        body.push(format!("<ul>{items}</ul>"));
        if files.iter().any(|f| f.kind == Kind::Pkg) {
            body.push(p(
                "macOS : si le paquet n'est pas signé, ouvrez-le par clic droit puis « Ouvrir » \
                 (ou Réglages Système › Confidentialité et sécurité › « Ouvrir quand même »).",
            ));
        }
    }
    page(
        StatusCode::OK,
        &format!("Installer Creamote : {}", pkg.name),
        &body,
    )
}

/// Fichier personnalisé du package.
pub async fn public_file(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path((link, file)): Path<(String, String)>,
) -> Response {
    if let Some(r) = rate_limited(&st, ip) {
        return r;
    }
    let pkg = match find_public(&st, &link).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let missing = || {
        page(
            StatusCode::NOT_FOUND,
            "Fichier introuvable",
            &[p("Ce fichier n'est pas disponible sur ce serveur.")],
        )
    };
    let files = match &st.packages_dir {
        Some(dir) => packages::list(dir).unwrap_or_default(),
        None => Vec::new(),
    };
    let (bytes, content_type) = if file == LINUX_SCRIPT {
        let name = |k: Kind| files.iter().find(|f| f.kind == k).map(|f| f.name.as_str());
        if name(Kind::Deb).is_none() && name(Kind::Rpm).is_none() {
            return missing();
        }
        let base = format!("{}/dl/{link}", base_url(&st, &headers));
        let script =
            packages::linux_script(&base, name(Kind::Deb), name(Kind::Rpm), &pkg.deployment);
        (script.into_bytes(), "text/x-shellscript; charset=utf-8")
    } else {
        let Some(base) = files
            .into_iter()
            .find(|f| f.name == file && f.kind.is_host())
        else {
            return missing();
        };
        let deployment = pkg.deployment.clone();
        let kind = base.kind;
        let generated =
            tokio::task::spawn_blocking(move || packages::generate(&base, &deployment)).await;
        match generated {
            Ok(Ok(g)) => {
                if g.signature_removed {
                    tracing::warn!("{file} : signature retirée par la personnalisation");
                }
                let ct = match kind {
                    Kind::Msi => "application/x-msi",
                    Kind::Pkg => "application/octet-stream",
                    Kind::Deb => "application/vnd.debian.binary-package",
                    Kind::Rpm => "application/x-rpm",
                    Kind::QsWindows | Kind::QsLinux | Kind::QsMac => "application/octet-stream",
                };
                (g.bytes, ct)
            }
            Ok(Err(e)) => {
                tracing::error!("{file} : génération impossible : {e:#}");
                return page(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Erreur",
                    &[p("Le fichier n'a pas pu être généré.")],
                );
            }
            Err(e) => {
                tracing::error!("{file} : {e}");
                return page(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Erreur",
                    &[p("Le fichier n'a pas pu être généré.")],
                );
            }
        }
    };
    // Les .deb et .rpm sont téléchargés par le script : seuls les fichiers
    // demandés par une personne sont comptés et audités.
    if !file.ends_with(".deb") && !file.ends_with(".rpm") {
        let _ = sqlx::query("UPDATE deploy_packages SET downloads = downloads + 1 WHERE id = $1")
            .bind(&pkg.id)
            .execute(st.db.pool())
            .await;
        let detail = json!({ "file": file, "ip": ip.map(|i| i.to_string()) });
        if let Err(e) = st
            .db
            .audit(
                Some(&pkg.entity_id),
                None,
                "deploy_package.download",
                &pkg.id,
                detail,
            )
            .await
        {
            tracing::warn!("audit impossible : {e}");
        }
    }
    let mut resp = Response::new(Body::from(bytes));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{file}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

/// URL de base de la console : `--public-url`, sinon l'hôte de la requête.
pub(super) fn base_url(st: &AppState, headers: &HeaderMap) -> String {
    if let Some(url) = &st.public_url {
        return url.trim_end_matches('/').to_owned();
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| {
            h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        })
        .unwrap_or("localhost");
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .filter(|p| st.trust_forwarded_for && (*p == "https" || *p == "http"))
        .unwrap_or("http");
    format!("{proto}://{host}")
}

pub(super) fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub(super) fn p(text: &str) -> String {
    format!("<p>{}</p>", esc(text))
}

const PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; \
    form-action 'none'; frame-ancestors 'none'";

/// Page HTML autonome (sans script), `body` déjà échappé.
pub(super) fn page(status: StatusCode, title: &str, body: &[String]) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><title>{title}</title>\
         <style>body{{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#1d2433}}\
         h1{{font-size:1.4rem}}li{{margin:.6rem 0}}small{{display:block;color:#667}}a{{color:#3654d1}}\
         @media (prefers-color-scheme:dark){{body{{background:#14171f;color:#e6e8ee}}a{{color:#8fa6ff}}small{{color:#99a}}}}</style>\
         </head><body><h1>{title}</h1>{body}<p><small>Creamote</small></p></body></html>",
        title = esc(title),
        body = body.concat(),
    );
    let mut resp = (status, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PAGE_CSP),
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
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}
