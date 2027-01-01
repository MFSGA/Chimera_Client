// Adapted from clash-rs (624b4265), Apache-2.0.
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use super::{
    McpShared,
    store::{Claims, Grant, Rotation, SCOPE_READ, TokenKind, now, random_token},
};
use axum::{
    Form, Json,
    extract::{ConnectInfo, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const OPERATE: &str = "chimera:operate";
const WITH_OPERATE: &str = "chimera:read chimera:operate";
const BOTH: &str = "chimera:read chimera:probe chimera:operate";
const PROBE: &str = "chimera:probe";
const WITH_PROBE: &str = "chimera:read chimera:probe";
const ACCESS_TTL: i64 = 3600;
const REFRESH_TTL: i64 = 30 * 24 * 3600;
const CODE_TTL: Duration = Duration::from_secs(60);
const REQUEST_TTL: Duration = Duration::from_secs(600);
#[derive(Clone)]
struct ClientMeta {
    client_id: String,
    name: String,
    host: String,
}

struct AuthRequest {
    operate: bool,
    probe: bool,
    client: ClientMeta,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    resource: String,
    issuer: String,
    expires: Instant,
}

struct AuthCode {
    services: bool,
    labels: bool,
    client: ClientMeta,
    redirect_uri: String,
    code_challenge: String,
    scope: String,
    resource: String,
    expires: Instant,
}

#[derive(Default)]
pub struct Pending {
    clients: Mutex<HashMap<String, (String, Instant)>>,
    requests: Mutex<HashMap<String, AuthRequest>>,
    codes: Mutex<HashMap<String, AuthCode>>,
    /// Times of recent wrong secrets, to slow down guessing.
    bad_secrets: Mutex<Vec<Instant>>,
}

const MAX_BAD_SECRETS: usize = 5;
const MAX_PENDING: usize = 32;
const BAD_SECRET_WINDOW: Duration = Duration::from_secs(60);

impl Pending {
    pub(super) fn secret_locked(&self) -> bool {
        let mut bad = self.bad_secrets.lock().unwrap();
        bad.retain(|t| t.elapsed() < BAD_SECRET_WINDOW);
        bad.len() >= MAX_BAD_SECRETS
    }

    pub(super) fn record_bad_secret(&self) {
        self.bad_secrets.lock().unwrap().push(Instant::now());
    }
}

impl Pending {
    fn prune(&self) {
        let now = Instant::now();
        self.clients
            .lock()
            .unwrap()
            .retain(|_, (_, expiry)| *expiry > now);
        self.requests.lock().unwrap().retain(|_, r| r.expires > now);
        self.codes.lock().unwrap().retain(|_, c| c.expires > now);
    }
}

/// Base URL as the client sees it. Only loopback hosts are served for now.
pub(super) fn base_url(headers: &HeaderMap) -> Option<String> {
    let host = headers.get(header::HOST)?.to_str().ok()?;
    let name = match host.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.parse::<u16>().is_ok() => h,
        Some(_) if !host.ends_with(']') => return None,
        _ => host,
    };
    is_loopback_host(name).then(|| format!("http://{host}"))
}

/// The TCP peer is this machine. IPC listeners carry no peer address and
/// are local by construction.
fn local_peer(req: &Request) -> bool {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_some_and(|ConnectInfo(addr)| addr.ip().to_canonical().is_loopback())
}

fn resource_of(base: &str) -> String {
    format!("{base}/mcp")
}

fn bad_host() -> Response {
    (StatusCode::BAD_REQUEST, "unsupported Host").into_response()
}

pub async fn protected_resource(headers: HeaderMap) -> Response {
    let Some(base) = base_url(&headers) else {
        return bad_host();
    };
    Json(json!({
        "resource": resource_of(&base),
        "authorization_servers": [base],
        "scopes_supported": [SCOPE_READ,PROBE,OPERATE],
        "bearer_methods_supported": ["header"],
        "resource_name": "Chimera",
    }))
    .into_response()
}

pub async fn authorization_server(headers: HeaderMap) -> Response {
    let Some(base) = base_url(&headers) else {
        return bad_host();
    };
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [SCOPE_READ,PROBE,OPERATE],
        "registration_endpoint": format!("{base}/oauth/register"),
        "authorization_response_iss_parameter_supported": true,
    }))
    .into_response()
}

fn www_authenticate(base: &str, scope: &str, error: Option<&str>) -> HeaderValue {
    let mut v = format!(
        "Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource/\
         mcp\", scope=\"{scope}\""
    );
    if let Some(e) = error {
        v.push_str(&format!(", error=\"{e}\""));
    }
    HeaderValue::from_str(&v).expect("ascii header")
}

/// Every route on the agent listener answers only to loopback Host names.
pub async fn require_loopback_host(req: Request, next: Next) -> Response {
    let Some(base) = base_url(req.headers()).filter(|_| local_peer(&req)) else {
        return bad_host();
    };
    if !loopback_origin(req.headers()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    // Only the consent page itself may read or submit consent.
    let origin = req.headers().get(header::ORIGIN);
    if (req.uri().path() == "/oauth/authorize"
        || req.uri().path().starts_with("/mcp/actions/"))
        && origin.is_some_and(|o| o.as_bytes() != base.as_bytes())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(req).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub async fn require_token(
    State(shared): State<Arc<McpShared>>,
    mut req: Request,
    next: Next,
) -> Response {
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned);
    let Some(base) = base_url(req.headers()) else {
        return bad_host();
    };
    let unauthorized = |error: Option<&str>| {
        let mut res = StatusCode::UNAUTHORIZED.into_response();
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            www_authenticate(&base, SCOPE_READ, error),
        );
        res
    };
    let Some(token) = bearer else {
        return unauthorized(None);
    };
    let Some(claims) = shared.store.verify(&token, TokenKind::Access) else {
        return unauthorized(Some("invalid_token"));
    };
    let Some(grant) = shared.store.grant(&claims.gid) else {
        return unauthorized(Some("invalid_token"));
    };
    if claims.aud != resource_of(&base) || grant.scope != claims.scope {
        return unauthorized(Some("invalid_token"));
    }
    shared.store.touch(&claims.gid);
    if !matches!(
        claims.scope.as_str(),
        SCOPE_READ | WITH_PROBE | WITH_OPERATE | BOTH
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    req.extensions_mut().insert(super::monitor::Reader::new(
        shared.clone(),
        claims.gid.clone(),
        claims.exp,
    ));
    if matches!(claims.scope.as_str(), WITH_PROBE | BOTH) {
        req.extensions_mut().insert(super::active::Access::new(
            shared.clone(),
            claims.gid.clone(),
        ));
    }
    if matches!(claims.scope.as_str(), WITH_OPERATE | BOTH) {
        req.extensions_mut().insert(super::actions::Operator::new(
            shared,
            claims.gid,
            base,
            claims.scope == BOTH,
        ));
    }
    next.run(req).await
}

#[derive(Deserialize)]
pub struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
}

fn error_page(msg: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Html(page(&format!(
            "<h1>Authorization failed</h1><p>{}</p>",
            escape(msg)
        ))),
    )
        .into_response()
}

pub async fn authorize_get(
    State(shared): State<Arc<McpShared>>,
    headers: HeaderMap,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let Some(base) = base_url(&headers) else {
        return bad_host();
    };
    if q.response_type.as_deref() != Some("code") {
        return error_page("response_type must be code");
    }
    let (Some(client_id), Some(redirect_uri), Some(challenge)) =
        (q.client_id, q.redirect_uri, q.code_challenge)
    else {
        return error_page(
            "client_id, redirect_uri and code_challenge are required",
        );
    };
    if q.code_challenge_method.as_deref() != Some("S256") {
        return error_page("code_challenge_method must be S256");
    }
    if !(challenge.len() == 43 && is_pkce_chars(&challenge)) {
        return error_page("invalid code_challenge");
    }
    if !redirect_transport_ok(&redirect_uri) {
        return error_page("expected loopback HTTP callback with port");
    }
    let resource = resource_of(&base);
    if q.resource.as_deref().is_some_and(|r| r != resource) {
        return error_page("unknown resource");
    }
    shared.pending.prune();
    if q.scope.as_deref().is_some_and(|scope| {
        scope
            .split_whitespace()
            .any(|s| !matches!(s, SCOPE_READ | PROBE | OPERATE))
    }) {
        return error_page("unsupported MCP scope");
    }
    if !shared
        .pending
        .clients
        .lock()
        .unwrap()
        .get(&client_id)
        .is_some_and(|(uri, _)| uri == &redirect_uri)
    {
        return error_page("unregistered local client or callback");
    }
    let client = ClientMeta {
        client_id,
        name: "Local agent".into(),
        host: "this computer".into(),
    };
    let rid = random_token(16);
    let probe = q
        .scope
        .as_deref()
        .is_some_and(|s| s.split_whitespace().any(|v| v == PROBE));
    let operate = q
        .scope
        .as_deref()
        .is_some_and(|s| s.split_whitespace().any(|v| v == OPERATE));
    let html = consent_page(
        &rid,
        &client,
        &redirect_uri,
        shared.secret.is_some(),
        probe,
        operate,
    );
    let mut requests = shared.pending.requests.lock().unwrap();
    if requests.len() >= MAX_PENDING {
        return error_page("too many pending authorization requests, try later");
    }
    requests.insert(
        rid,
        AuthRequest {
            operate,
            probe,
            client,
            redirect_uri,
            code_challenge: challenge,
            state: q.state,
            resource,
            issuer: base,
            expires: Instant::now() + REQUEST_TTL,
        },
    );
    let mut res = Html(html).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    res
}

#[derive(Deserialize)]
pub struct ConsentForm {
    services: Option<String>,
    labels: Option<String>,
    operate: Option<String>,
    probe: Option<String>,
    request_id: String,
    action: String,
    secret: Option<String>,
}

pub async fn authorize_post(
    State(shared): State<Arc<McpShared>>,
    Form(f): Form<ConsentForm>,
) -> Response {
    shared.pending.prune();
    // Unknown ids must not count against the secret lockout.
    if !shared
        .pending
        .requests
        .lock()
        .unwrap()
        .contains_key(&f.request_id)
    {
        return error_page("authorization request expired, start again");
    }
    if f.action == "approve"
        && let Some(secret) = &shared.secret
    {
        if shared.pending.secret_locked() {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Html(page(
                    "<h1>Too many attempts</h1><p>Wait a minute and try again.</p>",
                )),
            )
                .into_response();
        }
        let given = f.secret.as_deref().unwrap_or_default();
        if !bool::from(given.as_bytes().ct_eq(secret.as_bytes())) {
            shared.pending.record_bad_secret();
            return (
                StatusCode::UNAUTHORIZED,
                Html(page("<h1>Wrong secret</h1><p>Go back and try again.</p>")),
            )
                .into_response();
        }
    }
    let Some(req) = shared
        .pending
        .requests
        .lock()
        .unwrap()
        .remove(&f.request_id)
    else {
        return error_page("authorization request expired, start again");
    };

    let mut redirect = match url::Url::parse(&req.redirect_uri) {
        Ok(u) => u,
        Err(_) => return error_page("invalid redirect_uri"),
    };
    {
        let mut qp = redirect.query_pairs_mut();
        if f.action == "approve" {
            if shared.pending.codes.lock().unwrap().len() >= MAX_PENDING {
                return error_page("Too many outstanding codes");
            }
            let code = random_token(32);
            let scope = match (
                req.probe && f.probe.as_deref() == Some("yes"),
                req.operate && f.operate.as_deref() == Some("yes"),
            ) {
                (true, true) => BOTH,
                (true, false) => WITH_PROBE,
                (false, true) => WITH_OPERATE,
                _ => SCOPE_READ,
            }
            .to_owned();
            shared.pending.codes.lock().unwrap().insert(
                code.clone(),
                AuthCode {
                    labels: f.labels.as_deref() == Some("yes"),
                    services: req.probe
                        && f.probe.as_deref() == Some("yes")
                        && f.services.as_deref() == Some("yes"),
                    client: req.client,
                    redirect_uri: req.redirect_uri.clone(),
                    code_challenge: req.code_challenge,
                    scope,
                    resource: req.resource,
                    expires: Instant::now() + CODE_TTL,
                },
            );
            qp.append_pair("code", &code);
        } else {
            qp.append_pair("error", "access_denied");
        }
        if let Some(state) = &req.state {
            qp.append_pair("state", state);
        }
        qp.append_pair("iss", &req.issuer);
    }
    Redirect::to(redirect.as_str()).into_response()
}

#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

fn server_error(e: std::io::Error) -> Response {
    tracing::error!("failed to save MCP grant: {e}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "server_error" })),
    )
        .into_response()
}

fn token_error(error: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response()
}

pub async fn token(
    State(shared): State<Arc<McpShared>>,
    Form(f): Form<TokenForm>,
) -> Response {
    shared.pending.prune();
    let (gid, grant, aud) = match f.grant_type.as_str() {
        "authorization_code" => {
            let Some(code) = f
                .code
                .and_then(|c| shared.pending.codes.lock().unwrap().remove(&c))
            else {
                return token_error("invalid_grant");
            };
            let Some(verifier) = f
                .code_verifier
                .filter(|v| (43..=128).contains(&v.len()) && is_pkce_chars(v))
            else {
                return token_error("invalid_grant");
            };
            let challenge =
                URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if f.client_id.as_deref() != Some(code.client.client_id.as_str())
                || f.redirect_uri
                    .as_deref()
                    .is_some_and(|r| r != code.redirect_uri)
                || challenge != code.code_challenge
                || f.resource.as_deref().is_some_and(|r| r != code.resource)
            {
                return token_error("invalid_grant");
            }
            let grant = Grant {
                services: code.services,
                labels: code.labels,
                client_id: code.client.client_id,
                client_name: code.client.name,
                scope: code.scope,
                generation: 0,
                created_at: now(),
                last_used: None,
            };
            let gid = match shared.store.insert_grant(grant.clone()) {
                Ok(gid) => gid,
                Err(e) => return server_error(e),
            };
            (gid, grant, code.resource)
        }
        "refresh_token" => {
            let Some(rt) = f
                .refresh_token
                .and_then(|t| shared.store.verify(&t, TokenKind::Refresh))
            else {
                return token_error("invalid_grant");
            };
            if f.resource.as_deref().is_some_and(|r| r != rt.aud) {
                return token_error("invalid_target");
            }
            let grant = match shared.store.rotate(
                &rt.gid,
                rt.generation,
                f.client_id.as_deref(),
            ) {
                Ok(Rotation::Rotated(grant)) => grant,
                Ok(Rotation::Rejected) => return token_error("invalid_grant"),
                Err(e) => return server_error(e),
            };
            (rt.gid, grant, rt.aud)
        }
        _ => return token_error("unsupported_grant_type"),
    };

    let claims = |kind, ttl| Claims {
        kind,
        gid: gid.clone(),
        generation: grant.generation,
        scope: grant.scope.clone(),
        aud: aud.clone(),
        exp: now() + ttl,
    };
    let mut res = Json(json!({
        "access_token": shared.store.sign(&claims(TokenKind::Access, ACCESS_TTL)),
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL,
        "refresh_token": shared.store.sign(&claims(TokenKind::Refresh, REFRESH_TTL)),
        "scope": grant.scope,
    }))
    .into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

#[derive(Deserialize)]
pub struct Registration {
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: Option<String>,
}

/// Short-lived public client registrations. No external metadata fetches.
pub async fn register(
    State(shared): State<Arc<McpShared>>,
    Json(r): Json<Registration>,
) -> Response {
    let [uri] = r.redirect_uris.as_slice() else {
        return token_error("invalid_redirect_uri");
    };
    if !redirect_transport_ok(uri)
        || r.token_endpoint_auth_method
            .as_deref()
            .is_some_and(|m| m != "none")
    {
        return token_error("invalid_client_metadata");
    }
    shared.pending.prune();
    let mut clients = shared.pending.clients.lock().unwrap();
    if clients.len() >= MAX_PENDING {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let id = random_token(24);
    clients.insert(id.clone(), (uri.clone(), Instant::now() + REQUEST_TTL));
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": id,
            "redirect_uris": [uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code","refresh_token"],
            "response_types": ["code"],
            "scope": SCOPE_READ,
        })),
    )
        .into_response()
}

/// RFC 7636 unreserved characters.
fn is_pkce_chars(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn redirect_transport_ok(uri: &str) -> bool {
    url::Url::parse(uri).is_ok_and(|u| {
        u.scheme() == "http"
            && u.host_str().is_some_and(is_loopback_host)
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.port().is_some()
    })
}
fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// True when there is no `Origin` (native clients, navigation) or it is a
/// loopback page.
fn loopback_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    origin
        .to_str()
        .ok()
        .and_then(|o| url::Url::parse(o).ok())
        .is_some_and(|u| u.host_str().is_some_and(is_loopback_host))
}

pub(super) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub(super) fn page(body: &str) -> String {
    format!(
        r#"<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Chimera</title><style>
body{{font-family:system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem;color:#222}}
.box{{border:1px solid #ddd;border-radius:8px;padding:1.25rem}}
.warn{{background:#fff4e5;border-radius:6px;padding:.5rem .75rem;font-size:.9rem}}
code{{word-break:break-all}} label{{display:block;margin:.5rem 0}}
input[type=password]{{width:100%;padding:.4rem;box-sizing:border-box}}
button{{padding:.5rem 1rem;margin-right:.5rem}}
</style></head><body><div class="box">{body}</div></body></html>"#
    )
}

fn consent_page(
    rid: &str,
    client: &ClientMeta,
    redirect_uri: &str,
    need_secret: bool,
    probe: bool,
    operate: bool,
) -> String {
    let loopback = url::Url::parse(redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .is_some_and(|h| is_loopback_host(&h));
    let mut b = format!(
        "<h1>Connect to Chimera</h1><p><b>{}</b> from <b>{}</b> wants to use this \
         proxy through MCP.</p><p>Redirects to <code>{}</code></p>",
        escape(&client.name),
        escape(&client.host),
        escape(redirect_uri)
    );
    if loopback {
        b.push_str(
            "<p class=\"warn\">This redirects to an app on this computer. Approve \
             only if you just started this connection.</p>",
        );
    }
    b.push_str(&format!(
        "<form method=\"post\"><input type=\"hidden\" name=\"request_id\" \
         value=\"{}\"><label><input type=\"checkbox\" checked disabled> Read \
         network health and redacted connection summaries</label>",
        escape(rid)
    ));
    b.push_str(r#"<label><input type="checkbox" name="labels" value="yes"> Allow this client to request local application names and network interface names for individual connections. These names may identify apps or networks. No executable paths or process IDs.</label>"#);
    if probe {
        b.push_str(r#"<label><input type="checkbox" name="probe" value="yes"> Allow repeated active DNS, TCP and TLS checks to www.gstatic.com or www.cloudflare.com, including a direct connection that can reveal your public IP and up to three configured proxies. No node switching.</label><label><input type="checkbox" name="services" value="yes"> With active checks, also allow repeated HTTPS HEAD requests to configured diagnostic services via eligible proxies and chains, including direct requests where configured. These can reveal your IP. No redirects or credentials.</label>"#);
    }
    if operate {
        b.push_str(r#"<label><input type="checkbox" name="operate" value="yes"> Allow action proposals. Changes, DNS queries, and public exit comparisons require separate local confirmation for each operation.</label>"#);
    }
    if need_secret {
        b.push_str(
            "<label>Controller secret<input type=\"password\" name=\"secret\" \
             autocomplete=\"current-password\" required></label>",
        );
    }
    b.push_str(
        "<p><button name=\"action\" value=\"approve\">Approve</button><button \
         name=\"action\" value=\"deny\" formnovalidate>Deny</button></p></form>",
    );
    page(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_needs_loopback_host_and_valid_port() {
        let base = |host: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::HOST, HeaderValue::from_str(host).unwrap());
            base_url(&h)
        };
        for ok in ["localhost", "127.0.0.1:9090", "[::1]", "[::1]:9090"] {
            assert_eq!(base(ok), Some(format!("http://{ok}")), "{ok}");
        }
        for bad in [
            "localhost:",
            "127.0.0.1:99999",
            "evil.example",
            "10.0.0.1:9090",
        ] {
            assert_eq!(base(bad), None, "{bad}");
        }
    }

    #[test]
    fn origin_must_be_loopback() {
        let check = |origin: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(o) = origin {
                h.insert(header::ORIGIN, HeaderValue::from_str(o).unwrap());
            }
            loopback_origin(&h)
        };
        assert!(check(None));
        assert!(check(Some("http://127.0.0.1:9090")));
        assert!(check(Some("http://localhost:5173")));
        assert!(check(Some("http://[::1]:9090")));
        assert!(!check(Some("https://evil.example")));
        assert!(!check(Some("http://127.0.0.1.evil.example")));
        assert!(!check(Some("null")));
    }

    #[test]
    fn base_url_accepts_only_loopback() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:9091"));
        assert_eq!(base_url(&h).as_deref(), Some("http://127.0.0.1:9091"));
        h.insert(header::HOST, HeaderValue::from_static("[::1]:9091"));
        assert_eq!(base_url(&h).as_deref(), Some("http://[::1]:9091"));
        h.insert(header::HOST, HeaderValue::from_static("evil.example:9091"));
        assert!(base_url(&h).is_none());
    }

    #[test]
    fn pkce_and_redirect_transport() {
        assert!(is_pkce_chars("abc-._~XYZ019"));
        assert!(!is_pkce_chars("a+b/c="));
        assert!(!redirect_transport_ok("https://app.example/cb"));
        assert!(redirect_transport_ok("http://127.0.0.1:5000/cb"));
        assert!(!redirect_transport_ok("http://app.example/cb"));
        assert!(!redirect_transport_ok("myapp://cb"));
    }

    #[test]
    fn consent_page_escapes_client_fields() {
        let html = consent_page(
            "rid",
            &ClientMeta {
                client_id: "https://x/y".into(),
                name: "<script>".into(),
                host: "x".into(),
            },
            "http://localhost:1/cb",
            true,
            false,
            false,
        );
        assert!(!html.contains("<script>"));
        assert!(html.contains("class=\"warn\""));
    }
}
