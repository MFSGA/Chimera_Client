// Adapted from clash-rs 54577e31 MCP provider tools (Apache-2.0).
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
};

use axum::{
    Json, Router,
    extract::{Path, Query},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    app::{
        api::handlers::provider::match_session,
        outbound::manager::ThreadSafeOutboundManager,
        remote_content_manager::providers::rule_provider::ThreadSafeRuleProvider,
        router::ThreadSafeRouter,
    },
    session::SocksAddr,
};

#[derive(serde::Deserialize)]
struct Window {
    offset: usize,
    limit: usize,
    provider_id: Option<Uuid>,
}

#[derive(serde::Deserialize)]
struct Target {
    target: String,
}

pub(super) fn id(name: &str) -> Uuid {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, name.as_bytes())
}

// As in upstream, bare IPs (including IPv6) must be parsed before splitting ports.
pub(super) fn destination(raw: &str) -> Option<SocksAddr> {
    if raw.len() > 260 || !raw.is_ascii() {
        return None;
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(SocksAddr::Ip(SocketAddr::new(ip, 443)));
    }
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return (addr.port() != 0 && !raw.contains('%'))
            .then_some(SocksAddr::Ip(addr));
    }
    let (host, port) = match raw.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|c| c.is_ascii_digit()) => {
            (host, port.parse::<u16>().ok()?)
        }
        Some(_) => return None,
        None => (raw, 443),
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if port == 0
        || host.len() > 253
        || host.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    format!("{}:{port}", host.to_ascii_lowercase()).parse().ok()
}

fn sorted_page<T>(
    map: &HashMap<String, T>,
    page: Window,
) -> impl Iterator<Item = (&String, &T)> {
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_unstable_by_key(|(name, _)| *name);
    entries.into_iter().skip(page.offset).take(page.limit)
}

fn metadata(name: &str, info: &Value) -> Value {
    let mut row = super::tools::summary(
        info,
        &["type", "vehicleType", "updatedAt", "behavior", "format"],
    );
    row["id"] = json!(id(name));
    row
}

fn explain(provider: &ThreadSafeRuleProvider, target: SocksAddr) -> Value {
    let session = match_session(target);
    // Ask the existing evaluator whether resolution is required, never resolve here.
    let matched = provider.evaluate_for_session(&session, true);
    let reason = match matched {
        None => "ip_required",
        Some(true) => "matched",
        Some(false) => "not_matched",
    };
    json!({"match":matched,"reason":reason,"behavior":provider.behavior().to_string(),"port":session.destination.port(),"context":"synthetic_tcp_http"})
}

pub(super) fn routes(
    outbound: ThreadSafeOutboundManager,
    router: ThreadSafeRouter,
) -> Router {
    let insight = super::insight::routes(outbound.clone(), router.clone())
        .merge(super::rule_plan::routes(outbound.clone(), router.clone()));
    let inventory = outbound.clone();
    let members = move || async move { Json(inventory.cached_provider_members()) };
    let nodes = outbound.clone();
    let proxies = move |Query(page): Query<Window>| async move {
        let (total, entries) = if let Some(key) = page.provider_id {
            let map = nodes.get_proxy_providers();
            let (_, provider) = map
                .iter()
                .find(|(name, _)| id(name) == key)
                .ok_or(StatusCode::NOT_FOUND)?;
            let members = provider.read().await.proxies().await;
            let total = members.len();
            let entries = members
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|handler| (handler.name().to_owned(), handler))
                .collect();
            (total, entries)
        } else {
            nodes.proxy_page(page.offset, page.limit).await
        };
        let mut proxies = Vec::new();
        for (name, handler) in entries {
            let (alive, delay) = nodes.cached_health(&name).await;
            proxies.push(json!({
                "id":id(&name),"type":handler.proto().to_string(),
                "group":handler.try_as_group_handler().is_some(),
                "lastDelay":delay.map(|d|d.as_millis()),"alive":delay.map(|_|alive)
            }));
        }
        Ok::<_, StatusCode>(Json(json!({"total":total,"proxies":proxies})))
    };
    let proxy_providers = move |Query(page): Query<Window>| async move {
        let map = outbound.get_proxy_providers();
        let mut providers = Vec::new();
        for (name, provider) in sorted_page(&map, page) {
            let provider = provider.read().await;
            let mut row = metadata(name, &json!(provider.as_map().await));
            let count = provider.proxies().await.len();
            row["proxies"] = json!(count);
            row["empty"] = json!(count == 0);
            providers.push(row);
        }
        Json(json!({"total":map.len(),"providers":providers}))
    };
    let rules = router.clone();
    let rule_providers = move |Query(page): Query<Window>| async move {
        let map = rules.get_rule_providers();
        let mut providers = Vec::new();
        for (name, provider) in sorted_page(map, page) {
            providers.push(metadata(name, &json!(provider.as_map().await)));
        }
        Json(json!({"total":map.len(),"providers":providers}))
    };
    let lookup = move |Path(key): Path<Uuid>, Query(input): Query<Target>| async move {
        let target = destination(&input.target).ok_or(StatusCode::BAD_REQUEST)?;
        let (_, provider) = router
            .get_rule_providers()
            .iter()
            .find(|(name, _)| id(name) == key)
            .ok_or(StatusCode::NOT_FOUND)?;
        Ok::<_, StatusCode>(Json(explain(provider, target)))
    };
    insight
        .route("/__mcp/provider-members", get(members))
        .route("/__mcp/proxies", get(proxies))
        .route("/__mcp/proxy-providers", get(proxy_providers))
        .route("/__mcp/rule-providers", get(rule_providers))
        .route("/__mcp/match/{id}", get(lookup))
}

#[cfg(test)]
pub(super) async fn fixture(dir: &std::path::Path) -> Router {
    use crate::{
        app::{
            outbound::manager::OutboundManager, profile::ThreadSafeCacheFile,
            remote_content_manager::providers::rule_provider::RuleSetBehavior,
            router,
        },
        config::internal::config::{InlineRuleProvider, RuleProviderDef},
        proxy::{direct, utils::test_utils::noop::NoopResolver},
    };
    use std::sync::Arc;
    let dns = Arc::new(NoopResolver);
    let cwd = dir.to_string_lossy().into_owned();
    let outbound = OutboundManager::new(
        vec![Arc::new(direct::Handler::new("private-fixture"))],
        vec![],
        HashMap::new(),
        vec![],
        dns.clone(),
        ThreadSafeCacheFile::new(dir.join("cache").to_str().unwrap(), false),
        cwd.clone(),
        None,
        Default::default(),
    )
    .await
    .unwrap();
    let map = HashMap::from([(
        "private-fixture".to_owned(),
        RuleProviderDef::Inline(InlineRuleProvider {
            path: "unused".to_owned(),
            behavior: RuleSetBehavior::Domain,
            inline_rules: vec!["+.example.test".to_owned()],
        }),
    )]);
    let rules = [
        "DOMAIN-SUFFIX,example.test,GLOBAL",
        "NETWORK,UDP,DIRECT",
        "IP-CIDR,192.0.2.0/24,DIRECT",
        "PROCESS-NAME,browser,DIRECT",
        "MATCH,REJECT",
    ]
    .into_iter()
    .map(|line| {
        crate::config::internal::rule::RuleType::try_from(line.to_owned()).unwrap()
    })
    .collect();
    let router = router::Router::new_with_dns_rule_sets(
        rules,
        map,
        dns,
        None,
        None,
        None,
        cwd,
        &["private-fixture".to_owned()],
    )
    .await
    .unwrap();
    routes(Arc::new(outbound), Arc::new(router))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::api::mcp::tools::ChimeraMcp;
    use crate::app::remote_content_manager::providers::rule_provider::{
        RuleProviderImpl, RuleSetBehavior, RuleSetFormat,
    };

    #[test]
    fn target_parsing() {
        for (input, expected) in [
            ("Example.TEST.", "example.test:443"),
            ("example.test:8080", "example.test:8080"),
            ("192.0.2.1", "192.0.2.1:443"),
            ("2001:db8::1", "[2001:db8::1]:443"),
            ("[::1]:80", "[::1]:80"),
        ] {
            assert_eq!(destination(input).unwrap().to_string(), expected);
        }
        for bad in [
            "",
            ":443",
            "x:0",
            "x:65536",
            "x/a",
            "user@host",
            "x&y",
            "x..test",
            "x:abc",
            "x?fake",
            "https://host",
            "[::1]:0",
        ] {
            assert!(destination(bad).is_none(), "{bad}");
        }
    }

    #[tokio::test]
    async fn ip_match_requires_evidence() {
        let provider: ThreadSafeRuleProvider =
            std::sync::Arc::new(RuleProviderImpl::new(
                "test".into(),
                RuleSetBehavior::Ipcidr,
                RuleSetFormat::Text,
                None,
                None,
                None,
                None,
                Some(vec!["192.0.2.0/24".into()]),
            ));
        provider.initialize().await.unwrap();
        for (target, expected) in [
            ("example.test", Value::Null),
            ("192.0.2.2", json!(true)),
            ("198.51.100.1", json!(false)),
        ] {
            let result = explain(&provider, destination(target).unwrap());
            assert_eq!(result["match"], expected);
            assert!(!result.to_string().contains(target));
        }
    }

    #[tokio::test]
    async fn provider_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mcp = ChimeraMcp {
            api: fixture(dir.path()).await,
        };
        let page = mcp.read("/__mcp/proxies?limit=1&offset=1").await.unwrap();
        assert_eq!(page["total"], 2);
        assert_eq!(page["proxies"].as_array().unwrap().len(), 1);
        assert_eq!(page["proxies"][0]["id"], json!(id("GLOBAL")));
        assert!(page["proxies"][0]["alive"].is_null());
        assert!(!page.to_string().contains("private-fixture"));
        let providers = mcp
            .read("/__mcp/proxy-providers?limit=1&offset=0")
            .await
            .unwrap();
        let entry = &providers["providers"][0];
        assert_eq!(entry["proxies"], 1);
        assert_eq!(entry["empty"], false);
        let provider = entry["id"].as_str().unwrap();
        let members = mcp
            .read(&format!(
                "/__mcp/proxies?limit=1&offset=0&provider_id={provider}"
            ))
            .await
            .unwrap();
        assert_eq!(members["total"], 1);
        assert_eq!(members["proxies"][0]["id"], json!(id("DIRECT")));
        let missing = format!(
            "/__mcp/proxies?limit=1&offset=0&provider_id={}",
            Uuid::nil()
        );
        assert!(mcp.read(&missing).await.is_err());
        let rules = mcp
            .read("/__mcp/rule-providers?limit=1&offset=0")
            .await
            .unwrap();
        let key = rules["providers"][0]["id"].as_str().unwrap();
        for (host, expected) in [("sub.example.test", true), ("other.test", false)] {
            let result = mcp
                .read(&format!("/__mcp/match/{key}?target={host}"))
                .await
                .unwrap();
            assert_eq!(result["match"], expected);
            assert!(!result.to_string().contains(host));
        }
        assert!(
            mcp.read(&format!("/__mcp/match/{}?target=example.test", Uuid::nil()))
                .await
                .is_err()
        );
    }
}
