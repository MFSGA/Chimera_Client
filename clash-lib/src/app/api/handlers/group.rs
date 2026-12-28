use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{Extension, Path, Query, Request, State},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use http::{StatusCode, header::CACHE_CONTROL};
use serde::{Deserialize, Serialize};
use tracing::instrument;
use uuid::Uuid;

use crate::{
    app::{
        api::{
            AppState,
            handlers::utils::{DelayRequest, group_url_test},
        },
        outbound::manager::ThreadSafeOutboundManager,
    },
    proxy::{AnyOutboundHandler, group::smart::SmartDecision},
    session::{Network, Session, SocksAddr},
};

#[derive(Clone)]
struct GroupState {
    outbound_manager: ThreadSafeOutboundManager,
    instance_id: Uuid,
}

pub fn routes(
    outbound_manager: ThreadSafeOutboundManager,
    instance_id: Uuid,
) -> Router<Arc<AppState>> {
    let state = GroupState {
        outbound_manager,
        instance_id,
    };
    Router::new()
        .route("/", get(get_groups))
        .route("/smart/list", get(smart_list))
        .nest(
            "/{name}",
            Router::new()
                .route("/", get(get_group))
                .route("/delay", get(get_group_delay))
                .route("/decision", get(get_smart_decision))
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    find_group_by_name,
                ))
                .with_state(state.clone()),
        )
        .with_state(state)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListQuery {
    instance_id: Uuid,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SmartGroups {
    schema_version: u8,
    instance_id: Uuid,
    groups: Vec<String>,
    truncated: bool,
}

// Read only registry names. Building /group would inspect unrelated groups
// and return every provider member and configured latency URL.
async fn smart_list(
    State(state): State<GroupState>,
    Query(query): Query<ListQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    if query.instance_id != state.instance_id {
        return Err(StatusCode::CONFLICT);
    }
    let (groups, truncated) = state
        .outbound_manager
        .probe_names(128, |name, proxy| {
            super::probes::valid_name(name)
                && !matches!(name, "." | "..")
                && name == proxy.name()
                && proxy
                    .try_as_group_handler()
                    .and_then(|g| g.as_smart())
                    .is_some()
        })
        .await;
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(SmartGroups {
            schema_version: 1,
            instance_id: state.instance_id,
            groups,
            truncated,
        }),
    ))
}

// Adapted from clash-rs 624b4265 TargetQuery and get_smart_decision.
// Without a host, report the generic lane. Never resolve or echo the host.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TargetQuery {
    host: Option<String>,
    port: Option<u16>,
    network: Option<String>,
    instance_id: Option<Uuid>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecisionResponse {
    schema_version: u8,
    instance_id: Uuid,
    #[serde(flatten)]
    decision: SmartDecision,
}

async fn get_smart_decision(
    State(state): State<GroupState>,
    Extension(proxy): Extension<AnyOutboundHandler>,
    query: Result<Query<TargetQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<impl IntoResponse, StatusCode> {
    let Query(query) = query.map_err(|_| StatusCode::BAD_REQUEST)?;
    if query.instance_id.is_some_and(|id| id != state.instance_id) {
        return Err(StatusCode::CONFLICT);
    }
    let smart = proxy
        .try_as_group_handler()
        .and_then(|g| g.as_smart())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let network = match query.network.as_deref() {
        None | Some("tcp") => Network::Tcp,
        Some("udp") => Network::Udp,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let target = match query.host {
        None if query.port.is_none() => None,
        Some(host)
            if query.port != Some(0)
                && rustls::pki_types::ServerName::try_from(host.as_str())
                    .is_ok() =>
        {
            Some(Session {
                network,
                destination: SocksAddr::try_from((host, query.port.unwrap_or(443)))
                    .map_err(|_| StatusCode::BAD_REQUEST)?,
                ..Session::default()
            })
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(DecisionResponse {
            schema_version: 1,
            instance_id: state.instance_id,
            decision: smart.decision(network, target.as_ref()).await,
        }),
    ))
}

async fn get_groups(State(state): State<GroupState>) -> impl IntoResponse {
    let groups = state.outbound_manager.get_groups().await;
    Json(HashMap::from([("proxies", groups)]))
}

async fn get_group(
    State(state): State<GroupState>,
    Extension(proxy): Extension<AnyOutboundHandler>,
) -> impl IntoResponse {
    Json(state.outbound_manager.get_proxy(&proxy).await)
}

async fn find_group_by_name(
    State(state): State<GroupState>,
    Path(name): Path<String>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    match state.outbound_manager.get_outbound(&name).await {
        Some(proxy) if proxy.try_as_group_handler().is_some() => {
            req.extensions_mut().insert(proxy);
            next.run(req).await
        }
        _ => (StatusCode::NOT_FOUND, format!("group {name} not found"))
            .into_response(),
    }
}

#[instrument(skip_all, fields(name = %proxy.name()))]
async fn get_group_delay(
    State(state): State<GroupState>,
    Extension(proxy): Extension<AnyOutboundHandler>,
    Query(q): Query<DelayRequest>,
) -> impl IntoResponse {
    let timeout = Duration::from_millis(q.timeout.into());
    let name = proxy.name().to_owned();

    if proxy.try_as_group_handler().is_some() {
        let (actual, _) =
            match group_url_test(&state.outbound_manager, proxy, &q.url, timeout)
                .await
            {
                Ok(result) => result,
                Err(err) => {
                    return (StatusCode::BAD_REQUEST, err.to_string())
                        .into_response();
                }
            };
        let mut res = HashMap::new();
        res.insert(name, actual.as_millis());
        Json(res).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            format!("proxy {} is not a group", proxy.name()),
        )
            .into_response()
    }
}
