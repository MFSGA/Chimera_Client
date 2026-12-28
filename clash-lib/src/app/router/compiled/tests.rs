// Trie and first-match cases adapted from meow-rs 058db74f.
// See domain_index.rs for the MIT notice.
use std::sync::Arc;

use super::{domain_index::Builder, *};
use crate::{
    app::{
        dns::MockClashResolver,
        router::{Router, map_rule_type},
    },
    session::SocksAddr,
};

#[test]
fn first_rule_wins_across_duplicate_exact_suffix_and_ancestor_entries() {
    let mut builder = Builder::new();
    for (i, (key, suffix)) in [
        ("X.edge.test", false),
        ("edge.test", false),
        ("edge.test", true),
        ("edge.test", true),
        ("edge.test", false),
        ("other.edge.test", false),
        ("branch.edge.test", true),
        ("only.test", false),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(builder.insert_rule(i, key, suffix));
    }
    let index = builder.into_sealed().unwrap();
    for (host, expected) in [
        ("X.edge.test", Some(0)),
        ("edge.test", Some(1)),
        ("x.edge.test", Some(2)),
        ("other.edge.test", Some(2)),
        ("nested.branch.edge.test", Some(2)),
        ("前缀.edge.test", Some(2)),
        ("..edge.test", Some(2)),
        ("only.test", Some(7)),
        ("api.only.test", None),
        ("Edge.test", None),
        ("edge.test.", None),
        ("badedge.test", None),
        ("", None),
    ] {
        assert_eq!(index.search(host), expected, "{host}");
    }
}

#[test]
fn unsupported_patterns_stay_out_of_the_index() {
    let mut builder = Builder::new();
    for key in [
        "",
        ".",
        ".test",
        "*.test",
        "+.test",
        "a..test",
        "a.test.",
        "网.test",
        &"a".repeat(256),
    ] {
        assert!(!builder.insert_rule(0, key, true), "{key}");
    }
    if usize::BITS > 32 {
        assert!(!builder.insert_rule(usize::MAX, "oversize.test", false));
    }
    assert!(builder.into_sealed().is_none());
}

#[test]
fn compact_value_offsets_survive_wide_and_deep_shared_branches() {
    let mut builder = Builder::new();
    for n in 0..10_000 {
        assert!(builder.insert_rule(n, &format!("item{n}.test"), n % 2 == 0));
    }
    let deep = "x.".repeat(120) + "test";
    assert!(builder.insert_rule(10_000, &deep, true));
    let index = builder.into_sealed().unwrap();
    for n in 0..10_000 {
        assert_eq!(index.search(&format!("item{n}.test")), Some(n));
        assert_eq!(
            index.search(&format!("sub.item{n}.test")),
            (n % 2 == 0).then_some(n)
        );
    }
    assert_eq!(index.search(&deep), Some(10_000));
    assert_eq!(index.search(&format!("sub.{deep}")), Some(10_000));
    assert_eq!(index.search("item10000.test"), None);
}

fn rules_with_padding(prefix: &[&str], len: usize) -> Vec<RuleType> {
    prefix
        .iter()
        .map(|line| line.parse().unwrap())
        .chain(
            (prefix.len()..len)
                .map(|i| format!("DOMAIN,unused{i}.test,X").parse().unwrap()),
        )
        .collect()
}

async fn make_router(
    rules: Vec<RuleType>,
    mut resolver: MockClashResolver,
) -> Result<Router, crate::Error> {
    resolver.expect_fake_ip_enabled().return_const(false);
    Router::new(
        rules,
        Default::default(),
        Arc::new(resolver),
        None,
        None,
        None,
        String::new(),
    )
    .await
}

fn domain_session(host: &str) -> Session {
    Session {
        source: "192.0.2.1:52000".parse().unwrap(),
        destination: SocksAddr::Domain(host.to_owned(), 443),
        network: Network::Tcp,
        ..Default::default()
    }
}

#[tokio::test]
async fn compiled_plans_match_an_independent_linear_scan_across_threshold() {
    // The oracle walks the original matchers directly. None of these rules
    // need external DNS or process state.
    let mixed = [
        "DOMAIN,key.test,D",
        "DOMAIN-SUFFIX,scope.test,S",
        "DOMAIN,child.scope.test,late",
        "DOMAIN,*.test,literal",
        "DOMAIN-SUFFIX,网.test,raw",
        "DOMAIN,Case.test,upper,interface=en1",
        "DOMAIN-KEYWORD,token,K",
        "AND,((DOMAIN,both.test),(NETWORK,TCP)),and",
        "DOMAIN-REGEX,^exp[0-9]+,R",
        "SRC-PORT,1000,P",
        "DST-PORT,8443,Q",
        "IP-CIDR,203.0.113.0/24,V4,no-resolve",
        "IP-CIDR6,2001:db8::/32,V6,no-resolve",
        "SRC-IP-CIDR,198.51.100.0/24,src",
        "NETWORK,UDP,U",
        "DOMAIN-SUFFIX,test.,trailing",
    ];
    for n in [0, 1, 3, 30, 63, 64, 65, 80, 150, 512] {
        let rules = || rules_with_padding(&mixed[..n.min(mixed.len())], n);
        let expected: Vec<_> = rules()
            .into_iter()
            .map(|rule| map_rule_type(rule, None, None, None).unwrap())
            .collect();
        let router = make_router(rules(), MockClashResolver::new())
            .await
            .unwrap();
        let summary = router.rule_plan_summary();
        assert_eq!(summary.rule_count, n);
        assert_eq!(summary.indexed_domain_rules > 0, n > 64);
        assert_eq!(
            router.execution.compiled.slots.len(),
            n - summary.indexed_domain_rules
        );
        for host in [
            "key.test",
            "scope.test",
            "child.scope.test",
            "noscope.test",
            "Case.test",
            "case.test",
            "child.网.test",
            "*.test",
            "trailing.test.",
            "token.test",
            "both.test",
            "exp7.test",
            "unused64.test",
            "unused511.test",
            "miss",
        ] {
            for scenario in 0..10 {
                let mut session = domain_session(host);
                match scenario {
                    0 => {}
                    1 => session.source.set_port(1000),
                    2 => {
                        session.destination =
                            SocksAddr::Domain(host.to_owned(), 8443)
                    }
                    3 => session.resolved_ip = Some("203.0.113.4".parse().unwrap()),
                    4 => session.resolved_ip = Some("2001:db8::1".parse().unwrap()),
                    5 => session.source = "198.51.100.3:1234".parse().unwrap(),
                    6 => session.network = Network::Udp,
                    7 => {
                        session.destination =
                            SocksAddr::Ip("203.0.113.3:443".parse().unwrap())
                    }
                    8 => {
                        session.destination =
                            SocksAddr::Ip("[2001:db8::1]:443".parse().unwrap())
                    }
                    _ => {
                        session.destination =
                            SocksAddr::Ip("203.0.113.3:443".parse().unwrap());
                        session.resolved_ip = Some("192.0.2.4".parse().unwrap());
                    }
                }
                let first = expected.iter().position(|rule| rule.apply(&session));
                let result = router
                    .execution
                    .match_index_with_process(&mut session, &mut |_| {
                        panic!("unexpected process lookup")
                    })
                    .await;
                assert_eq!(result, first, "{n} rules, {host}, scenario {scenario}");
            }
        }
    }
}

#[tokio::test]
async fn index_keeps_original_explanations_and_validates_tail_after_match() {
    let rules = || {
        rules_with_padding(
            &[
                "DOMAIN-SUFFIX,site.test,first,interface=uplink",
                "DOMAIN,api.site.test,second",
                "MATCH,catchall",
                "DOMAIN,tail.test,unused",
            ],
            65,
        )
    };
    let router = make_router(rules(), MockClashResolver::new())
        .await
        .unwrap();
    assert_eq!(
        router.rule_plan_summary(),
        RulePlanSummary {
            rule_count: 65,
            indexed_domain_rules: 2,
            inline_rules: 1,
            unreachable_rules: 62,
        }
    );
    let snapshots = router.get_all_rules();
    assert_eq!(snapshots.len(), 65);
    assert_eq!(snapshots[3].payload, "tail.test");
    let (target, rule) = router
        .match_route(&mut domain_session("api.site.test"))
        .await;
    let rule = rule.unwrap();
    assert_eq!(target, "first");
    assert_eq!(rule.type_name(), "DomainSuffix");
    assert_eq!(rule.payload(), "site.test");
    assert_eq!(rule.interface(), Some("uplink"));
    assert_eq!(
        router.match_route(&mut domain_session("tail.test")).await.0,
        "catchall"
    );
    let mut rules = rules();
    rules.push("RULE-SET,missing,target".parse().unwrap());
    assert!(make_router(rules, MockClashResolver::new()).await.is_err());
}

#[tokio::test]
async fn indexed_hit_respects_earlier_process_and_lazy_dns_only_once() {
    let rules = [
        "DOMAIN,early.test,first",
        "PROCESS-NAME,browser,process",
        "IP-CIDR,192.0.2.0/24,first-net,no-resolve",
        "IP-CIDR,203.0.113.0/24,second-net",
        "AND,((NETWORK,TCP),(IP-CIDR,192.0.2.0/24)),composite",
        "DOMAIN-SUFFIX,test,domain",
    ];
    for (answer, expected) in [
        (Some("203.0.113.1"), "second-net"),
        (Some("192.0.2.4"), "composite"),
        (None, "domain"),
    ] {
        let mut resolver = MockClashResolver::new();
        resolver
            .expect_resolve()
            .once()
            .returning(move |host, enhanced| {
                assert_eq!(host, "late.test");
                assert!(!enhanced);
                Ok(answer.map(|ip| ip.parse().unwrap()))
            });
        let router = make_router(rules_with_padding(&rules, 65), resolver)
            .await
            .unwrap();
        let early = router
            .match_route_with_process(
                &mut domain_session("early.test"),
                &mut |_| panic!(),
            )
            .await;
        assert_eq!(early.0, "first");
        let process = router
            .match_route_with_process(
                &mut domain_session("process.test"),
                &mut |s| s.process_name = Some("browser".into()),
            )
            .await;
        assert_eq!(process.0, "process");
        let mut late = domain_session("late.test");
        assert_eq!(router.match_route(&mut late).await.0, expected);
        assert_eq!(late.resolved_ip, answer.map(|ip| ip.parse().unwrap()));
    }
}

#[tokio::test]
async fn missing_geo_metadata_is_looked_up_once_per_address_not_per_rule() {
    use crate::common::mmdb::{MmdbLookupAsn, MockMmdbLookupTrait};
    for lazy in [false, true] {
        let addr = "192.0.2.4".parse().unwrap();
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(false);
        resolver
            .expect_resolve()
            .times(usize::from(lazy))
            .returning(move |_, _| Ok(Some(addr)));
        let mut country = MockMmdbLookupTrait::new();
        country
            .expect_lookup_country()
            .once()
            .with(mockall::predicate::eq(addr))
            .returning(|_| Err(std::io::ErrorKind::NotFound.into()));
        let mut asn = MockMmdbLookupTrait::new();
        asn.expect_lookup_country()
            .once()
            .returning(|_| Err(std::io::ErrorKind::NotFound.into()));
        asn.expect_lookup_asn()
            .once()
            .with(mockall::predicate::eq(addr))
            .returning(|_| {
                Ok(MmdbLookupAsn {
                    asn_name: "example".to_owned(),
                })
            });
        let rules = rules_with_padding(
            &[
                "IP-CIDR,203.0.113.0/24,no",
                "DOMAIN,miss.test,other",
                "DST-PORT,8443,no",
                "IP-CIDR,192.0.2.0/24,hit",
            ],
            65,
        );
        let router = Router::new(
            rules,
            Default::default(),
            Arc::new(resolver),
            Some(Arc::new(country)),
            Some(Arc::new(asn)),
            None,
            String::new(),
        )
        .await
        .unwrap();
        let mut session = domain_session("late.test");
        if !lazy {
            session.destination = SocksAddr::Ip((addr, 443).into());
        }
        assert_eq!(router.match_route(&mut session).await.0, "hit");
        assert!(session.country.is_none());
        assert_eq!(session.asn.as_deref(), Some("example"));
    }
}
