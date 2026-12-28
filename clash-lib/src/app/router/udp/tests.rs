// TTL and capacity tests adapted from clash-rs 624b4265 (Apache-2.0).
use std::sync::Arc;

use super::*;
use crate::app::dns::MockClashResolver;

fn rule_list(rules: &[&str]) -> Vec<RuleType> {
    rules.iter().map(|line| line.parse().unwrap()).collect()
}

async fn router(rules: &[&str], mut resolver: MockClashResolver) -> Router {
    resolver.expect_fake_ip_enabled().return_const(false);
    Router::new(
        rule_list(rules),
        HashMap::default(),
        Arc::new(resolver),
        None,
        None,
        None,
        String::new(),
    )
    .await
    .unwrap()
}

fn session(domain: &str) -> Session {
    Session {
        source: "192.0.2.1:4040".parse().unwrap(),
        destination: SocksAddr::Domain(domain.to_owned(), 443),
        network: Network::Udp,
        ..Default::default()
    }
}

fn route_key(port: u16) -> RouteKey {
    RouteKey {
        src_addr: "192.0.2.1:4040".parse().unwrap(),
        dst_addr: SocketAddr::new([198, 18, 0, 1].into(), port).into(),
        inbound_user: None,
    }
}

fn cached_route() -> CachedRoute {
    CachedRoute {
        versions: RouteVersions::default(),
        dest: session("mapped.test").destination,
        resolved_ip: None,
        rule: 1,
        created: Instant::now(),
    }
}

#[tokio::test(start_paused = true)]
async fn cache_expires_from_creation_and_bounds_even_new_flows() {
    let sess = session("mapped.test");
    let mut cache = RouteCache::default();
    let key = route_key(443);
    cache.insert(key.clone(), cached_route());
    for _ in 0..2 {
        assert_eq!(cache.get(&key, RouteVersions::default(), &sess), Some(1));
        tokio::time::advance(ROUTE_CACHE_TTL / 2).await;
    }
    assert_eq!(cache.get(&key, RouteVersions::default(), &sess), None);
    for port in 0..(ROUTE_CACHE_MAX as u16 + 10) {
        cache.insert(route_key(port), cached_route());
    }
    assert!(cache.0.len() <= ROUTE_CACHE_MAX);
    let newest = route_key(ROUTE_CACHE_MAX as u16 + 9);
    assert_eq!(cache.get(&newest, RouteVersions::default(), &sess), Some(1));
}

#[test]
fn cache_separates_clients_credentials_destinations_and_all_epochs() {
    let key = route_key(443);
    let sess = session("mapped.test");
    let versions = RouteVersions::default();
    let mut cache = RouteCache::default();
    cache.insert(key.clone(), cached_route());
    let mut user = key.clone();
    user.inbound_user = Some("other".to_owned());
    let mut source = key.clone();
    source.src_addr.set_port(4041);
    for other in [user, source, route_key(8443)] {
        assert!(cache.get(&other, versions, &sess).is_none());
    }
    assert_eq!(cache.get(&key, versions, &sess), Some(1));
    for changed in [
        RouteVersions {
            mode: 1,
            ..versions
        },
        RouteVersions {
            sockets: 1,
            ..versions
        },
        RouteVersions {
            decision: (1, 0, 0, 0),
            ..versions
        },
        RouteVersions {
            decision: (0, 1, 0, 0),
            ..versions
        },
        RouteVersions {
            decision: (0, 0, 1, 0),
            ..versions
        },
        RouteVersions {
            decision: (0, 0, 0, 1),
            ..versions
        },
    ] {
        cache.insert(key.clone(), cached_route());
        assert!(cache.get(&key, changed, &sess).is_none());
        assert!(cache.0.is_empty());
    }
    cache.insert(key.clone(), cached_route());
    let mut with_ip = sess.clone();
    with_ip.resolved_ip = Some("192.0.2.3".parse().unwrap());
    assert!(cache.get(&key, versions, &with_ip).is_none());
}

#[tokio::test(start_paused = true)]
async fn only_rule_index_is_reused_and_fake_ip_reassignment_rechecks_rules() {
    let router = router(
        &[
            "DOMAIN,unrelated.test,REJECT",
            "DOMAIN,mapped.test,Smart,interface=uplink",
            "MATCH,other",
        ],
        MockClashResolver::new(),
    )
    .await;
    let routes = UdpRoutes::new(&router);
    let original = route_key(443).dst_addr;
    let created = Instant::now();
    for domain in ["mapped.test", "mapped.test", "new.test"] {
        let mut sess = session(domain);
        let (name, rule, index) = routes
            .match_route(
                &mut sess,
                &original,
                RouteVersions::default(),
                &mut |_| panic!(),
            )
            .await;
        let rule = rule.unwrap();
        if domain == "mapped.test" {
            assert_eq!(name, "Smart");
            assert_eq!(index, Some(1));
            assert_eq!(rule.interface(), Some("uplink"));
            assert_eq!(rule.payload(), domain);
            // A second packet must hit the same entry, not renew it.
            assert_eq!(
                routes.cache.lock().unwrap().0[&route_key(443)].created,
                created
            );
        } else {
            assert_eq!(name, "other");
            assert_eq!(index, Some(2));
            assert_eq!(rule.interface(), None);
        }
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    assert_eq!(routes.cache.lock().unwrap().0.len(), 1);
}

#[tokio::test]
async fn a_dns_failure_must_not_pin_a_later_fallback() {
    let mut resolver = MockClashResolver::new();
    resolver.expect_resolve().once().returning(|_, _| Ok(None));
    resolver
        .expect_resolve()
        .once()
        .returning(|_, _| Ok(Some("203.0.113.3".parse().unwrap())));
    let router = router(
        &[
            "DOMAIN,unrelated.test,REJECT",
            "SRC-PORT,1234,other",
            "IP-CIDR,203.0.113.0/24,PROXY",
            "MATCH,DIRECT",
        ],
        resolver,
    )
    .await;
    let routes = UdpRoutes::new(&router);
    for expected in ["DIRECT", "PROXY"] {
        let mut sess = session("example.test");
        let original = sess.destination.clone();
        assert_eq!(
            routes
                .match_route(
                    &mut sess,
                    &original,
                    RouteVersions::default(),
                    &mut |_| panic!()
                )
                .await
                .0,
            expected
        );
        assert!(routes.cache.lock().unwrap().0.is_empty());
    }
}

#[tokio::test]
async fn process_misses_are_not_reused_and_dynamic_rules_stop_the_prefix() {
    for dynamic in [
        "PROCESS-PATH,/bin/app,PROXY",
        "RULE-SET,live,PROXY,no-resolve",
        "GEOIP,US,PROXY",
        "GEOSITE,site,PROXY",
        "AND,((DOMAIN,example.test),(NETWORK,UDP)),PROXY",
        "PROCESS-NAME,app,PROXY,interface=uplink",
    ] {
        let rules = rule_list(&["NETWORK,TCP,REJECT", dynamic, "MATCH,DIRECT"]);
        assert_eq!(StaticPrefix::compile(&rules).with_ip, 1);
    }
    let router = router(
        &[
            "SRC-PORT,1234,REJECT",
            "DST-PORT,80,other",
            "PROCESS-NAME,app,PROXY",
            "MATCH,DIRECT",
        ],
        MockClashResolver::new(),
    )
    .await;
    let routes = UdpRoutes::new(&router);
    for (process, expected) in [("other", "DIRECT"), ("app", "PROXY")] {
        let mut sess = session("example.test");
        let original = sess.destination.clone();
        let (name, _, _) = routes
            .match_route(&mut sess, &original, RouteVersions::default(), &mut |s| {
                s.process_name = Some(process.to_owned())
            })
            .await;
        assert_eq!(name, expected);
        assert!(routes.cache.lock().unwrap().0.is_empty());
    }
}

#[tokio::test]
async fn stable_prefix_survives_a_dynamic_tail_but_never_crosses_routers() {
    let addr = "203.0.113.4:443".parse().unwrap();
    let mut sess = Session {
        network: Network::Udp,
        destination: SocksAddr::Ip(addr),
        resolved_ip: Some(addr.ip()),
        ..Default::default()
    };
    for target in ["Smart", "DIRECT"] {
        let rules = [
            "SRC-PORT,1234,REJECT",
            &format!("IP-CIDR,203.0.113.0/24,{target}"),
            "PROCESS-NAME,app,REJECT",
        ];
        let router = router(&rules, MockClashResolver::new()).await;
        let routes = UdpRoutes::new(&router);
        assert!(routes.cache.lock().unwrap().0.is_empty());
        for _ in 0..2 {
            let (name, rule, index) = routes
                .match_route(
                    &mut sess,
                    &SocksAddr::Ip(addr),
                    RouteVersions::default(),
                    &mut |_| panic!(),
                )
                .await;
            assert_eq!(name, target);
            assert_eq!(index, Some(1));
            assert_eq!(rule.unwrap().payload(), "203.0.113.0/24");
        }
        assert_eq!(routes.cache.lock().unwrap().0.len(), 1);
    }
}
