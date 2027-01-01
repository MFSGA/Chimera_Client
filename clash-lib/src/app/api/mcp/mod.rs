// Adapted from clash-rs (624b4265), Apache-2.0.
//! Opt-in MCP with separate consent for fixed-target probes. Only merged into the authenticated TCP controller.
mod actions;
mod active;
pub(super) mod context;
pub(super) mod history;
mod insight;
pub(crate) mod intelligence;
pub(super) mod inventory;
mod logs;
mod monitor;
mod oauth;
pub(super) mod operations;
mod playbook;
pub(super) mod privacy;
mod providers;
mod repair;
mod rule_plan;
mod store;
mod tools;
pub(super) mod versions;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, Weak},
};
use tools::ChimeraMcp;

use axum::{
    Json, Router,
    extract::{Path as UrlPath, State},
    http::StatusCode,
    middleware,
    response::IntoResponse,
    routing::get,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService,
    session::local::LocalSessionManager,
};
use tokio_util::sync::CancellationToken;

const STATE_FILE: &str = "chimera-mcp.yaml";

pub struct McpShared {
    store: Arc<store::Store>,
    pending: oauth::Pending,
    reports: active::Reports,
    repairs: repair::Memory,
    monitor: Arc<monitor::Monitor>,
    services: active::Reports,
    actions: actions::Queue,
    cancel: CancellationToken,
    secret: Option<String>,
}
pub fn attach(
    router: Router,
    api: Router,
    cwd: &str,
    secret: Option<String>,
    cancel: CancellationToken,
    source: Option<&tokio::sync::broadcast::Sender<crate::app::logging::LogEvent>>,
) -> std::io::Result<Router> {
    let secret = secret
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| std::io::Error::other("missing MCP controller secret"))?;
    let shared = Arc::new(McpShared {
        store: shared_store(&Path::new(cwd).join(STATE_FILE))?,
        pending: Default::default(),
        reports: Default::default(),
        repairs: Default::default(),
        monitor: Default::default(),
        services: Default::default(),
        actions: Default::default(),
        cancel: cancel.clone(),
        secret: Some(secret.clone()),
    });
    let admin = Router::new()
        .route("/mcp/clients", get(list_clients))
        .route("/mcp/clients/{id}", axum::routing::delete(revoke_client))
        .with_state(shared.clone())
        .route_layer(super::middlewares::auth::AuthMiddlewareLayer::new(secret));
    let api = match source {
        Some(logs) => api.merge(logs::routes(
            logs,
            cancel.child_token(),
            shared.monitor.clone(),
        )),
        None => api,
    };
    let approvals = actions::routes(shared.clone(), api.clone());
    let service = mcp_service(
        ChimeraMcp { api },
        StreamableHttpServerConfig::default().with_cancellation_token(cancel),
    );
    let agent = Router::new().route_service("/mcp", service).route_layer(
        middleware::from_fn_with_state(shared.clone(), oauth::require_token),
    );
    let oauth = Router::new()
        .route("/oauth/register", axum::routing::post(oauth::register))
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::authorization_server),
        )
        .route(
            "/.well-known/openid-configuration",
            get(oauth::authorization_server),
        )
        .route(
            "/oauth/authorize",
            get(oauth::authorize_get).post(oauth::authorize_post),
        )
        .route("/oauth/token", axum::routing::post(oauth::token))
        .with_state(shared);
    Ok(router.merge(
        admin
            .merge(approvals)
            .merge(agent)
            .merge(oauth)
            .layer(middleware::from_fn(oauth::require_loopback_host)),
    ))
}
/// One store per state file, so a controller reload never has two copies of
/// the grants racing each other.
fn shared_store(path: &Path) -> std::io::Result<Arc<store::Store>> {
    static STORES: LazyLock<Mutex<HashMap<PathBuf, Weak<store::Store>>>> =
        LazyLock::new(Default::default);
    let mut stores = STORES.lock().unwrap();
    stores.retain(|_, w| w.strong_count() > 0);
    if let Some(store) = stores.get(path).and_then(Weak::upgrade) {
        return Ok(store);
    }
    let store = Arc::new(store::Store::load(path)?);
    stores.insert(path.to_owned(), Arc::downgrade(&store));
    Ok(store)
}

fn mcp_service(
    tools: ChimeraMcp,
    config: StreamableHttpServerConfig,
) -> StreamableHttpService<ChimeraMcp, LocalSessionManager> {
    StreamableHttpService::new(
        move || Ok(tools.clone()),
        LocalSessionManager::default().into(),
        config
            .with_legacy_session_mode(false)
            .with_json_response(true),
    )
}

async fn list_clients(State(shared): State<Arc<McpShared>>) -> impl IntoResponse {
    let clients: Vec<_> = shared
        .store
        .grants()
        .into_iter()
        .map(|(id, g)| {
            serde_json::json!({
                "id": id,
                "clientId": g.client_id,
                "clientName": g.client_name,
                "scope": g.scope,
                "labels": g.labels,
                "createdAt": g.created_at,
                "lastUsed": g.last_used,
            })
        })
        .collect();
    Json(serde_json::json!({ "clients": clients }))
}

async fn revoke_client(
    State(shared): State<Arc<McpShared>>,
    UrlPath(id): UrlPath<String>,
) -> impl IntoResponse {
    match shared.store.revoke(&id) {
        Ok(true) => StatusCode::NO_CONTENT,
        Ok(false) => StatusCode::NOT_FOUND,
        Err(e) => {
            tracing::error!("revoked MCP client {id} in memory only: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        extract::ConnectInfo,
        http::Request,
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;

    pub(super) async fn send(
        app: &Router,
        method: &str,
        path: &str,
        token: &str,
        body: String,
    ) -> (StatusCode, http::HeaderMap, String) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", "http://127.0.0.1:9090")
            .header("host", "127.0.0.1:9090")
            .header("authorization", format!("Bearer {token}"))
            .header(
                "content-type",
                if body.starts_with('{') {
                    "application/json"
                } else {
                    "application/x-www-form-urlencoded"
                },
            )
            .header("accept", "application/json, text/event-stream")
            .extension(ConnectInfo(
                "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
            ))
            .body(Body::from(body))
            .unwrap();
        let (parts, body) = app.clone().oneshot(req).await.unwrap().into_parts();
        (
            parts.status,
            parts.headers,
            String::from_utf8(to_bytes(body, 65536).await.unwrap().to_vec())
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn shared_tools_keep_instances_and_probe_grants_separate() {
        async fn exercise(phase: &'static str, probe: bool) -> Vec<String> {
            let dir = tempfile::tempdir().unwrap();
            // Missing instanceId deliberately stops authorized probes before any I/O.
            let api = Router::new().route(
                "/diagnostics",
                get(move || async move { Json(json!({"phase":phase})) }),
            );
            let app = attach(
                Router::new(),
                api,
                dir.path().to_str().unwrap(),
                Some("fixture".into()),
                CancellationToken::new(),
                None,
            )
            .unwrap();
            let token = connect(&app, probe, probe).await;
            let rpc = async |method: &str, params: Value| {
                let body =
                    json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
                let (status, _, data) =
                    send(&app, "POST", "/mcp", &token, body.to_string()).await;
                assert_eq!(status, 200);
                data
            };
            let list = rpc("tools/list", json!({})).await;
            let data = list
                .lines()
                .find_map(|line| line.strip_prefix("data:"))
                .unwrap_or(&list);
            let value: Value = serde_json::from_str(data).unwrap();
            let mut names = value["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>();
            names.sort();
            assert!(names.iter().any(|n| n == "list_probe_options"));
            for _ in 0..2 {
                let status =
                    rpc("tools/call", json!({"name":"get_status","arguments":{}}))
                        .await;
                assert!(status.contains(phase));
                let result = rpc(
                    "tools/call",
                    json!({"name":"list_probe_options","arguments":{}}),
                )
                .await;
                assert!(result.contains(if probe {
                    "Diagnostic unavailable"
                } else {
                    "chimera:probe"
                }));
            }
            names
        }
        let (read, probe) = tokio::join!(
            exercise("read-instance", false),
            exercise("probe-instance", true)
        );
        assert_eq!(read, probe);
    }

    pub(super) async fn connect(
        app: &Router,
        request_probe: bool,
        allow_probe: bool,
    ) -> String {
        connect_scoped(app, request_probe, allow_probe, false).await
    }
    pub(super) async fn connect_scoped(
        app: &Router,
        request_probe: bool,
        allow_probe: bool,
        operate: bool,
    ) -> String {
        connect_services(app, request_probe, allow_probe, operate, false).await
    }
    pub(super) async fn connect_services(
        app: &Router,
        request_probe: bool,
        allow_probe: bool,
        operate: bool,
        services: bool,
    ) -> String {
        let callback = "http://127.0.0.1:12345/cb";
        let (status, _, data) = send(
            app,
            "POST",
            "/oauth/register",
            "",
            json!({"redirect_uris":[callback]}).to_string(),
        )
        .await;
        assert_eq!(status, 201);
        let client = serde_json::from_str::<Value>(&data).unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let verifier = "v".repeat(43);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let path = format!(
            "/oauth/authorize?response_type=code&client_id={client}&redirect_uri={callback}&code_challenge_method=S256&code_challenge={challenge}"
        );
        let path = if operate && request_probe {
            format!(
                "{path}&scope=chimera%3Aread%20chimera%3Aprobe%20chimera%3Aoperate"
            )
        } else if operate {
            format!("{path}&scope=chimera%3Aread%20chimera%3Aoperate")
        } else if request_probe {
            format!("{path}&scope=chimera%3Aread%20chimera%3Aprobe")
        } else {
            path
        };
        let (_, _, html) = send(app, "GET", &path, "", String::new()).await;
        assert_eq!(html.contains("name=\"probe\""), request_probe);
        let id = html
            .split("name=\"request_id\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let consent = format!("request_id={id}&action=approve&secret=fixture");
        let consent = if services {
            format!("{consent}&services=yes")
        } else {
            consent
        };
        let consent = format!("{consent}&operate=yes");
        let consent = if allow_probe {
            format!("{consent}&probe=yes")
        } else {
            consent
        };
        let (_, headers, _) =
            send(app, "POST", "/oauth/authorize", "", consent).await;
        let url = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
        let code = url.query_pairs().find(|(k, _)| k == "code").unwrap().1;
        let form = format!(
            "grant_type=authorization_code&code={code}&client_id={client}&redirect_uri={callback}&code_verifier={verifier}"
        );
        let (status, _, tokens) =
            send(app, "POST", "/oauth/token", "", form.clone()).await;
        assert_eq!(status, 200);
        assert_eq!(send(app, "POST", "/oauth/token", "", form).await.0, 400);
        let tokens: Value = serde_json::from_str(&tokens).unwrap();
        assert_eq!(
            tokens["scope"],
            if operate && request_probe && allow_probe {
                "chimera:read chimera:probe chimera:operate"
            } else if operate {
                "chimera:read chimera:operate"
            } else if request_probe && allow_probe {
                "chimera:read chimera:probe"
            } else {
                "chimera:read"
            }
        );
        tokens["access_token"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn local_consent_tool_discovery_and_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let config = || async {
            Json(json!({
                "mode":"rule","allow-lan":true,"bind-address":"private-fixture",
                "tun":{"enable":true,"auto-route":false,"device":"private-fixture"}
            }))
        };
        let fallback = || async { Json(json!({"total":2,"firstMatchIndex":1})) };
        let rules = || async { Json(json!({"rules":[],"total":0})) };
        let diagnostics =
            || async { Json(json!({"phase":"ready","secret":"private-fixture"})) };
        let flow = || async {
            Json(json!({
                "attribution":{"cause":"dnsTimeout","certainty":"observed","current":true},
                "lifecycle":{"host":"private-fixture"}
            }))
        };
        let api = super::providers::fixture(dir.path())
            .await
            .route("/flows/{id}", get(flow))
            .route("/configs", get(config))
            .route("/__mcp/fallback", get(fallback))
            .route("/__mcp/rules", get(rules))
            .route("/diagnostics", get(diagnostics));
        let app = attach(
            Router::new(),
            api,
            dir.path().to_str().unwrap(),
            Some("fixture".into()),
            CancellationToken::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            send(&app, "POST", "/mcp", "fixture", "{}".into()).await.0,
            401
        );
        let token = &connect(&app, false, true).await;
        let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})
            .to_string();
        let (status, _, data) =
            send(&app, "POST", "/mcp", token, list.clone()).await;
        assert_eq!(status, 200, "{data}");
        assert!(data.contains("explain_connection"), "{data}");
        for name in [
            "validate_config",
            "prepare_action",
            "action_status",
            "get_config",
            "audit_config",
            "list_rules",
            "list_connections",
            "list_proxies",
            "list_proxy_providers",
            "list_rule_providers",
            "match_rule_provider",
            "explain_route",
            "get_flow_context",
            "diagnose_failure",
            "recommend_backup",
            "list_probe_options",
            "check_node_health",
            "get_diagnostic_report",
            "plan_node_switch",
            "verify_node_switch",
            "get_recent_logs",
            "get_incident_timeline",
            "analyze_app_impact",
            "compare_repair_effect",
            "watch_network",
            "plan_rule",
            "check_leaks",
            "suggest_rules",
        ] {
            assert!(data.contains(name), "{data}");
        }
        for (name, args, expected) in [
            (
                "explain_route",
                json!({"target":"example.test"}),
                "DomainSuffix",
            ),
            (
                "explain_route",
                json!({"target":"other.test","network":"tcp"}),
                "ip_required",
            ),
            (
                "explain_route",
                json!({"target":"example.test","network":"bad"}),
                "Expected tcp",
            ),
            (
                "get_flow_context",
                json!({"instance_id":uuid::Uuid::nil(),"flow_id":uuid::Uuid::nil(),"include_labels":true}),
                "require separate consent",
            ),
            (
                "get_flow_context",
                json!({"instance_id":uuid::Uuid::nil(),"flow_id":uuid::Uuid::nil()}),
                "dnsTimeout",
            ),
            (
                "diagnose_failure",
                json!({"instance_id":uuid::Uuid::nil(),"flow_id":uuid::Uuid::nil()}),
                "inspect_dns_health",
            ),
            (
                "recommend_backup",
                json!({"group_id":super::providers::id("GLOBAL")}),
                "insufficient_evidence",
            ),
            (
                "explain_route",
                json!({"target":"other.test","resolved_ip":"192.0.2.8"}),
                "IPCIDR",
            ),
            (
                "explain_route",
                json!({"target":"192.0.2.1","resolved_ip":"192.0.2.8"}),
                "requires a domain",
            ),
            ("list_proxies", json!({"limit":1}), "lastDelay"),
            ("list_proxy_providers", json!({}), "vehicleType"),
            ("list_rule_providers", json!({}), "behavior"),
            (
                "match_rule_provider",
                json!({"provider_id":uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID,b"private-fixture"),"target":"example.test"}),
                "matched",
            ),
            ("list_probe_options", json!({}), "chimera:probe"),
            ("check_node_health", json!({"node_ids":[]}), "chimera:probe"),
            ("get_diagnostic_report", json!({}), "ready"),
            ("check_leaks", json!({}), "publicIpChecked"),
            (
                "suggest_rules",
                json!({"instance_id":uuid::Uuid::nil(),"flow_id":uuid::Uuid::nil()}),
                "keep_current_rules",
            ),
            (
                "prepare_action",
                json!({"action":{"kind":"close_all_connections"}}),
                "chimera:operate",
            ),
            ("get_config", json!({}), "auto-route"),
            ("audit_config", json!({}), "manual_tun_routing"),
            ("list_rules", json!({}), "total"),
            ("list_rules", json!({"limit":0}), "limit must"),
            ("list_connections", json!({"limit":101}), "limit must"),
        ] {
            let request = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":name,"arguments":args}});
            let (_, _, result) =
                send(&app, "POST", "/mcp", token, request.to_string()).await;
            assert!(
                result.contains(expected) && !result.contains("private-fixture"),
                "{result}"
            );
        }
        let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_status","arguments":{}}});
        let (_, _, data) = send(&app, "POST", "/mcp", token, call.to_string()).await;
        assert!(
            data.contains("ready") && !data.contains("private-fixture"),
            "{data}"
        );
        assert_eq!(
            send(&app, "GET", "/mcp/clients", token, String::new())
                .await
                .0,
            401
        );
        let (_, _, clients) =
            send(&app, "GET", "/mcp/clients", "fixture", String::new()).await;
        let clients: Value = serde_json::from_str(&clients).unwrap();
        let gid = clients["clients"][0]["id"].as_str().unwrap();
        assert_eq!(
            send(
                &app,
                "DELETE",
                &format!("/mcp/clients/{gid}"),
                "fixture",
                String::new()
            )
            .await
            .0,
            204
        );
        assert_eq!(send(&app, "POST", "/mcp", token, list).await.0, 401);
    }

    #[tokio::test]
    async fn local_action_requires_confirmation_and_is_single_use() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let writes = Arc::new(AtomicUsize::new(0));
        let read = writes.clone();
        let write = writes.clone();
        let diagnostics = || async {
            Json(
                json!({"instanceId":"test","configVersion":1,"networkVersion":1,"policyVersion":1}),
            )
        };
        let get_mode = move || async move {
            let mode = if read.load(Ordering::SeqCst) == 0 {
                "rule"
            } else {
                "direct"
            };
            Json(
                json!({"configuredMode":"rule","effectiveMode":mode,"overrideMode":if mode=="rule"{None}else{Some(mode)}}),
            )
        };
        let update = move || async move {
            write.fetch_add(1, Ordering::SeqCst);
            StatusCode::NO_CONTENT
        };
        let validate = || async {
            Json(
                json!({"valid":false,"errors":[{"code":"invalid_proxy","message":"hidden-value"}]}),
            )
        };
        let dns = || async {
            Json(
                json!({"Status":0,"Answer":[{"type":1,"TTL":123,"data":"hidden-value"}]}),
            )
        };
        let api = Router::new()
            .route("/diagnostics", get(diagnostics))
            .route("/configs/validate", axum::routing::post(validate))
            .route("/dns/query", get(dns))
            .route("/configs/mode", get(get_mode).put(update));
        let app = attach(
            Router::new(),
            api,
            dir.path().to_str().unwrap(),
            Some("fixture".into()),
            CancellationToken::new(),
            None,
        )
        .unwrap();
        let token = connect_scoped(&app, false, false, true).await;
        let call = |name: &str, args: serde_json::Value| {
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string()
        };
        let validate = call("validate_config", json!({"payload":"port: 7890"}));
        let result = send(&app, "POST", "/mcp", &token, validate).await.2;
        assert!(
            result.contains("invalid_proxy") && !result.contains("hidden-value")
        );
        let dns = call(
            "prepare_action",
            json!({"action":{"kind":"dns_query","domain":"example.test","record_type":"A"}}),
        );
        let result = send(&app, "POST", "/mcp", &token, dns).await.2;
        let data: serde_json::Value = serde_json::from_str(&result).unwrap();
        let id = data["result"]["structuredContent"]["actionId"]
            .as_str()
            .unwrap();
        let path = format!("/mcp/actions/{id}");
        let result = send(&app, "POST", &path, "", "secret=fixture".into())
            .await
            .2;
        assert!(result.contains("123") && !result.contains("hidden-value"));
        let prepare = call(
            "prepare_action",
            json!({"action":{"kind":"set_mode","mode":"direct"}}),
        );
        let (_, _, data) = send(&app, "POST", "/mcp", &token, prepare).await;
        let data: serde_json::Value = serde_json::from_str(&data).unwrap();
        let id = &data["result"]["structuredContent"]["actionId"];
        let path = format!("/mcp/actions/{}", id.as_str().unwrap());
        assert!(
            send(&app, "GET", &path, "", String::new())
                .await
                .2
                .contains("direct")
        );
        assert_eq!(
            send(&app, "POST", &path, "", "secret=wrong".into()).await.0,
            401
        );
        assert_eq!(writes.load(Ordering::SeqCst), 0);
        assert!(
            send(&app, "POST", &path, "", "secret=fixture".into())
                .await
                .2
                .contains("verified")
        );
        assert_eq!(
            send(&app, "POST", &path, "", "secret=fixture".into())
                .await
                .0,
            409
        );
        let status = call("action_status", json!({"action_id":id}));
        assert!(
            send(&app, "POST", "/mcp", &token, status.clone())
                .await
                .2
                .contains("verified")
        );
        let other = connect_scoped(&app, true, true, true).await;
        assert!(
            !send(&app, "POST", "/mcp", &other, status)
                .await
                .2
                .contains("verified")
        );
        assert_eq!(writes.load(Ordering::SeqCst), 1);
    }
}
