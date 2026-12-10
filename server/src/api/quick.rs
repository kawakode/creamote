//! Packages Quick Support : exécutable sans installation propre à une
//! organisation, publié par un lien public (`/qs/<code>`), et sessions
//! Quick Support en cours. Voir `docs/adr/0006-packages-generes.md`.

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;

use super::deploy::{esc, p, page, rate_limited};
use super::{ApiError, ApiResult, AppState, ClientIp, CurrentUser, non_empty};
use crate::auth::hex;
use crate::db::{new_id, now};
use crate::packages::{self, BaseFile, Kind, Support};
use crate::rbac::{Permissions, Target};

#[derive(Deserialize)]
pub struct CreatePackage {
    /// Parc dont les permissions s'appliquent aux sessions.
    fleet_id: String,
    name: String,
    expires_days: Option<i64>,
}

#[derive(Serialize)]
pub struct PackageOut {
    id: String,
    fleet_id: String,
    name: String,
    path: String,
    url: Option<String>,
    created_by: Option<String>,
    created_at: i64,
    expires_at: Option<i64>,
    downloads: i64,
}

fn link(st: &AppState, code: &str) -> (String, Option<String>) {
    let path = format!("/qs/{code}");
    let url = st
        .public_url
        .as_deref()
        .map(|base| format!("{}{path}", base.trim_end_matches('/')));
    (path, url)
}

fn public_host(st: &AppState) -> Option<String> {
    st.public_url.as_deref().and_then(packages::https_host)
}

/// Exécutables Quick Support disponibles. Celui de macOS lit sa
/// configuration sur l'URL publique HTTPS de la console : sans elle, il
/// n'est pas proposé.
fn quick_support_files(st: &AppState) -> Vec<BaseFile> {
    let mac = public_host(st).is_some();
    match &st.packages_dir {
        Some(dir) => packages::list(dir)
            .unwrap_or_default()
            .into_iter()
            .filter(|f| f.kind.is_quick_support() && (mac || f.kind != Kind::QsMac))
            .collect(),
        None => Vec::new(),
    }
}

/// Le parc de `fleet` est-il géré par l'utilisateur ?
fn manages(access: &super::Access, fleet: &str) -> bool {
    access
        .on(Target::Fleet(fleet))
        .contains(Permissions::MANAGE_DEVICES)
}

pub async fn list(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(eid): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let access = st.access(&user, &eid).await?;
    let rows = sqlx::query(
        "SELECT id, fleet_id, name, code, created_by, created_at, expires_at, downloads \
         FROM support_packages WHERE entity_id = $1 ORDER BY created_at",
    )
    .bind(&eid)
    .fetch_all(st.db.pool())
    .await?;
    let packages: Vec<PackageOut> = rows
        .iter()
        .filter(|r| manages(&access, &r.get::<String, _>("fleet_id")))
        .map(|r| {
            let (path, url) = link(&st, &r.get::<String, _>("code"));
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
        })
        .collect();
    Ok(Json(json!({
        "packages": packages,
        "files": quick_support_files(&st),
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
    if !manages(&access, &req.fleet_id) {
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
    let mut raw = [0u8; 20];
    OsRng.fill_bytes(&mut raw);
    let code = hex(&raw);
    let id = new_id();
    sqlx::query(
        "INSERT INTO support_packages (id, entity_id, fleet_id, name, code, created_by, created_at, expires_at, downloads) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0)",
    )
    .bind(&id)
    .bind(&eid)
    .bind(&req.fleet_id)
    .bind(&name)
    .bind(&code)
    .bind(&user.id)
    .bind(at)
    .bind(expires_at)
    .execute(st.db.pool())
    .await?;
    st.audit(
        Some(&eid),
        &user,
        "support_package.create",
        &id,
        json!({ "fleet_id": req.fleet_id, "name": name, "expires_at": expires_at }),
    )
    .await?;
    let (path, url) = link(&st, &code);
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

/// Révoque un package : son lien ne sert plus, les exécutables déjà
/// téléchargés sont refusés par le serveur, et ses sessions en cours
/// n'obtiennent plus de ticket.
pub async fn remove(
    State(st): State<AppState>,
    user: CurrentUser,
    Path((eid, pid)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let access = st.access(&user, &eid).await?;
    let fleet: String =
        sqlx::query("SELECT fleet_id FROM support_packages WHERE entity_id = $1 AND id = $2")
            .bind(&eid)
            .bind(&pid)
            .fetch_optional(st.db.pool())
            .await?
            .ok_or(ApiError::NotFound)?
            .get("fleet_id");
    if !manages(&access, &fleet) {
        return Err(ApiError::Forbidden);
    }
    sqlx::query("DELETE FROM support_packages WHERE id = $1")
        .bind(&pid)
        .execute(st.db.pool())
        .await?;
    st.support.remove_package(&pid);
    st.audit(
        Some(&eid),
        &user,
        "support_package.delete",
        &pid,
        json!({ "fleet_id": fleet }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct SessionOut {
    #[serde(flatten)]
    session: crate::support::SupportSession,
    /// Permissions de l'utilisateur courant (celles de son parc).
    permissions: Permissions,
}

/// Quick Support connectés que l'utilisateur peut voir (`view_screen` sur
/// le parc du package).
pub async fn sessions(
    State(st): State<AppState>,
    user: CurrentUser,
    Path(eid): Path<String>,
) -> ApiResult<Json<Vec<SessionOut>>> {
    let access = st.access(&user, &eid).await?;
    Ok(Json(
        st.support
            .by_entity(&eid)
            .into_iter()
            .filter_map(|s| {
                let permissions = access.on(Target::Fleet(&s.fleet_id));
                permissions
                    .contains(Permissions::VIEW)
                    .then_some(SessionOut {
                        session: s,
                        permissions,
                    })
            })
            .collect(),
    ))
}

// ------------------------------------------------------------ liens publics

struct PublicPackage {
    id: String,
    entity_id: String,
    name: String,
    support: Support,
}

async fn find_public(st: &AppState, code: &str) -> Result<PublicPackage, Box<Response>> {
    let not_found = || {
        Box::new(page(
            StatusCode::NOT_FOUND,
            "Lien invalide",
            &[p(
                "Ce lien de téléchargement n'existe pas, a expiré ou a été révoqué.",
            )],
        ))
    };
    let Some(server) = st.server_address.clone() else {
        return Err(not_found());
    };
    match st.db.support_package(code).await {
        Ok(Some(pkg)) => Ok(PublicPackage {
            id: pkg.id,
            entity_id: pkg.entity_id,
            name: pkg.name,
            support: Support {
                server,
                server_pin: st.server_pin.clone(),
                code: code.to_owned(),
                org: pkg.entity_name,
                public_host: public_host(st),
            },
        }),
        Ok(None) => Err(not_found()),
        Err(e) => {
            tracing::error!("package Quick Support : {e}");
            Err(Box::new(page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Erreur",
                &[p("Erreur interne du serveur.")],
            )))
        }
    }
}

fn label(kind: Kind) -> &'static str {
    match kind {
        Kind::QsWindows => "Windows (64 bits)",
        Kind::QsLinux => "Linux (x86_64)",
        Kind::QsMac => "macOS (Apple Silicon et Intel)",
        _ => "",
    }
}

/// Page publique : téléchargement du Quick Support de l'organisation.
pub async fn public_page(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(code): Path<String>,
) -> Response {
    if let Some(r) = rate_limited(&st, ip) {
        return r;
    }
    let pkg = match find_public(&st, &code).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let files = quick_support_files(&st);
    let mut body = vec![p(&format!(
        "Téléchargez et lancez ce programme pour qu'un technicien de « {} » puisse vous aider. \
         Il ne s'installe pas. Communiquez l'ID affiché au technicien : vous accepterez ou refuserez \
         chacune de ses demandes de connexion. Fermez la fenêtre pour arrêter.",
        pkg.support.org
    ))];
    if files.is_empty() {
        body.push(p(
            "Aucun programme n'est disponible sur ce serveur pour le moment.",
        ));
    } else {
        let items: String = files
            .iter()
            .map(|f| {
                format!(
                    "<li><a href=\"/qs/{code}/{name}\">{label}</a> <small>{name}</small></li>",
                    code = esc(&code),
                    name = esc(&f.name),
                    label = label(f.kind),
                )
            })
            .collect();
        body.push(format!("<ul>{items}</ul>"));
        if files.iter().any(|f| f.kind == Kind::QsLinux) {
            body.push(p(&format!(
                "Linux : rendez le fichier exécutable puis lancez-le (chmod +x {0} && ./{0}).",
                files
                    .iter()
                    .find(|f| f.kind == Kind::QsLinux)
                    .map(|f| f.name.as_str())
                    .unwrap_or_default()
            )));
        }
    }
    if files.iter().any(|f| f.kind == Kind::QsMac) {
        body.push(p(
            "macOS : ouvrez l'archive, puis l'application par clic droit › « Ouvrir » si elle \
             n'est pas signée (ou Réglages Système › Confidentialité et sécurité › « Ouvrir quand \
             même »). Autorisez ensuite l'enregistrement de l'écran (et l'accessibilité pour le \
             contrôle) dans Réglages Système › Confidentialité et sécurité, puis relancez-la.",
        ));
    }
    page(
        StatusCode::OK,
        &format!("Assistance à distance : {}", pkg.support.org),
        &body,
    )
}

/// Exécutable Quick Support étiqueté pour l'organisation.
pub async fn public_file(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path((code, file)): Path<(String, String)>,
) -> Response {
    if let Some(r) = rate_limited(&st, ip) {
        return r;
    }
    let pkg = match find_public(&st, &code).await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(base) = quick_support_files(&st)
        .into_iter()
        .find(|f| f.name == file)
    else {
        return page(
            StatusCode::NOT_FOUND,
            "Fichier introuvable",
            &[p("Ce fichier n'est pas disponible sur ce serveur.")],
        );
    };
    let support = pkg.support.clone();
    let bytes = match tokio::task::spawn_blocking(move || packages::support_binary(&base, &support))
        .await
    {
        Ok(Ok(b)) => b,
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
    };
    let _ = sqlx::query("UPDATE support_packages SET downloads = downloads + 1 WHERE id = $1")
        .bind(&pkg.id)
        .execute(st.db.pool())
        .await;
    let detail = json!({ "file": file, "ip": ip.map(|i| i.to_string()), "package": pkg.name });
    if let Err(e) = st
        .db
        .audit(
            Some(&pkg.entity_id),
            None,
            "support_package.download",
            &pkg.id,
            detail,
        )
        .await
    {
        tracing::warn!("audit impossible : {e}");
    }
    let mut resp = Response::new(Body::from(bytes));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(if file.ends_with(".zip") {
            "application/zip"
        } else {
            "application/octet-stream"
        }),
    );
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

/// Configuration d'un Quick Support macOS, qui ne connaît que l'hôte de la
/// console et son code (nom du bundle) : `GET /api/v1/public/qs/{code}`.
pub async fn public_config(
    State(st): State<AppState>,
    ClientIp(ip): ClientIp,
    Path(code): Path<String>,
) -> Response {
    use axum::response::IntoResponse;
    if let Some(r) = rate_limited(&st, ip) {
        return r;
    }
    match find_public(&st, &code).await {
        Ok(pkg) => Json(json!({
            "server": pkg.support.server,
            "server_pin": pkg.support.server_pin,
            "org": pkg.support.org,
        }))
        .into_response(),
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "not_found", "message": "Quick Support inconnu ou révoqué" })),
        )
            .into_response(),
    }
}
