//! Private to the in-process MCP router. Never mounted on HTTP or IPC.
use std::sync::{Arc, atomic::Ordering};

use axum::{Json, Router, extract::Query, routing::get};
use serde_json::{Value, json};

use crate::app::{dispatcher::StatisticsManager, router::ThreadSafeRouter};

#[derive(serde::Deserialize)]
struct Window {
    offset: usize,
    limit: usize,
}

fn fallback<'a>(mut types: impl ExactSizeIterator<Item = &'a str>) -> Value {
    let total = types.len();
    let first = types.position(|kind| kind.eq_ignore_ascii_case("match"));
    json!({"total":total,"firstMatchIndex":first,"rulesAfterMatch":first.map(|index|total-index-1)})
}

pub(in crate::app::api) fn routes(
    outbound: crate::app::outbound::manager::ThreadSafeOutboundManager,
    router: ThreadSafeRouter,
    stats: Arc<StatisticsManager>,
    instance: uuid::Uuid,
) -> Router {
    let providers = super::providers::routes(outbound, router.clone());
    let audit = router.clone();
    let rules = move |Query(page): Query<Window>| async move {
        Json(rule_page(router.rule_types(), page))
    };
    let connections = move |Query(page): Query<Window>| async move {
        let mut active = stats.active_connections_snapshot().await;
        let total = active.len();
        active.sort_unstable_by_key(|info| info.uuid);
        let connections: Vec<_> = active
            .iter()
            .skip(page.offset)
            .take(page.limit)
            .map(|info| {
                let network = match info.session_holder.network {
                    crate::session::Network::Tcp => "tcp",
                    crate::session::Network::Udp => "udp",
                };
                // Active trackers may outlive the decision ring. Keep their
                // opening metadata distinguishable from current reachability.
                let app = info.session_holder.process_name.as_deref()
                    .and_then(crate::app::flow::evidence::basename)
                    .map(|name|super::context::application_key(instance,name));
                let paths = info.network_paths.iter().take(4).map(|p|json!({
                    "interfaceKey":super::context::interface_key(instance,&p.interface),
                    "networkVersion":p.network_generation,"family":p.family
                })).collect::<Vec<_>>();
                json!({
                    "id": info.uuid,"processKey":app,"inbound":info.session_holder.typ,
                    "openingPaths":paths,"pathsTruncated":info.network_paths.len()>4,
                    "network": network,
                    "upload": info.upload_total.load(Ordering::Relaxed),
                    "download": info.download_total.load(Ordering::Relaxed)
                })
            })
            .collect();
        Json(json!({"instanceId":instance,"total":total,"connections":connections}))
    };
    providers
        .route(
            "/__mcp/fallback",
            get(move || async move { Json(fallback(audit.rule_types())) }),
        )
        .route("/__mcp/rules", get(rules))
        .route("/__mcp/connections", get(connections))
}

fn rule_page<'a>(
    types: impl ExactSizeIterator<Item = &'a str>,
    page: Window,
) -> Value {
    let total = types.len();
    let rules: Vec<_> = types
        .enumerate()
        .skip(page.offset)
        .take(page.limit)
        .map(|(index, kind)| json!({"index":index,"type":kind}))
        .collect();
    json!({"total":total,"rules":rules})
}

#[test]
fn mcp_rule_page_preserves_positions() {
    let types = ["Domain", "Domain", "Match"];
    assert_eq!(
        rule_page(
            types.into_iter(),
            Window {
                offset: 1,
                limit: 1
            }
        ),
        json!({"total":3,"rules":[{"index":1,"type":"Domain"}]})
    );
    assert_eq!(
        rule_page(
            types.into_iter(),
            Window {
                offset: 4,
                limit: 1
            }
        ),
        json!({"total":3,"rules":[]})
    );
}

#[test]
fn mcp_fallback_keeps_duplicates_and_missing_match() {
    assert_eq!(
        fallback(["Domain", "Match", "Match"].into_iter()),
        json!({"total":3,"firstMatchIndex":1,"rulesAfterMatch":1})
    );
    assert_eq!(
        fallback(["Domain"].into_iter()),
        json!({"total":1,"firstMatchIndex":null,"rulesAfterMatch":null})
    );
}
