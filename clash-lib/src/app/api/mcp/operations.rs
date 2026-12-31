//! In-process operations only. No route in this module is registered on TCP or IPC.
use axum::{
    Json, Router,
    extract::Path,
    http::StatusCode,
    routing::{post, put},
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::providers::id;
use crate::app::{
    outbound::manager::ThreadSafeOutboundManager, profile::ThreadSafeCacheFile,
    router::ThreadSafeRouter,
};

#[derive(serde::Deserialize)]
struct Change {
    group: Uuid,
    from: Uuid,
    to: Uuid,
    revision: String,
}

pub(in crate::app::api) fn routes(
    manager: ThreadSafeOutboundManager,
    router: ThreadSafeRouter,
    cache: ThreadSafeCacheFile,
) -> Router {
    let groups = manager.clone();
    let select = move |Json(change): Json<Change>| async move {
        let group = groups
            .diagnostic_group(change.group)
            .await
            .ok_or(StatusCode::NOT_FOUND)?;
        let control = groups
            .get_selector_control(group.name())
            .ok_or(StatusCode::CONFLICT)?;
        let snapshot = control.inspect(64).await.ok_or(StatusCode::CONFLICT)?;
        let revision = std::iter::once(snapshot.revision)
            .chain(snapshot.provider_revisions.iter().copied())
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join(".");
        if revision != change.revision
            || snapshot.members.get(snapshot.current).map(|p| id(p.name()))
                != Some(change.from)
        {
            return Err(StatusCode::CONFLICT);
        }
        let mut matches = snapshot
            .members
            .iter()
            .enumerate()
            .filter(|(_, m)| id(m.name()) == change.to);
        let (index, node) = matches.next().ok_or(StatusCode::CONFLICT)?;
        if matches.next().is_some()
            || !control.select_if_revision(snapshot.revision, index)
        {
            return Err(StatusCode::CONFLICT);
        }
        let after = control.inspect(64).await.ok_or(StatusCode::CONFLICT)?;
        if after.revision != snapshot.revision + 1
            || after.provider_revisions != snapshot.provider_revisions
            || after.current != index
            || after.members.get(index).map(|p| id(p.name())) != Some(change.to)
        {
            return Err(StatusCode::CONFLICT);
        }
        cache.set_selected(group.name(), node.name()).await;
        Ok::<_, StatusCode>(Json(json!({"selected":change.to})))
    };
    let provider = move |Path((kind, key)): Path<(String, Uuid)>| async move {
        match kind.as_str() {
            "rules" => {
                let (_, p) = router
                    .get_rule_providers()
                    .iter()
                    .find(|(name, _)| id(name) == key)
                    .ok_or(StatusCode::NOT_FOUND)?;
                p.update().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
            }
            "proxies" | "health" => {
                let (_, p) = manager
                    .get_proxy_providers()
                    .into_iter()
                    .find(|(name, _)| id(name) == key)
                    .ok_or(StatusCode::NOT_FOUND)?;
                let p = p.read().await;
                if kind == "health" {
                    p.healthcheck().await;
                } else {
                    p.update().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
                }
            }
            _ => return Err(StatusCode::NOT_FOUND),
        }
        Ok::<Json<Value>, StatusCode>(Json(json!({"status":"completed"})))
    };
    Router::new()
        .route("/__mcp/select", put(select))
        .route("/__mcp/provider/{kind}/{id}", post(provider))
}
