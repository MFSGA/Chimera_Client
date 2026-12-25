//! Offline coverage of address selection and dedicated proxy DNS validation.

use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use hickory_proto::{op, rr};
use hickory_resolver::{ResponseCache, TtlConfig};
use tokio::sync::RwLock;

use super::super::{
    ClashResolver, EnhancedResolver, IPNetFilter, ThreadSafeDNSClient,
};
use super::{
    CountingClient, DelayedClient, FailingClient, FixedClient,
    make_proxy_nameserver_config, response_with_a, test_query_with_type,
};

#[tokio::test]
async fn dedicated_node_unusable_response_is_not_cached_after_upstream_recovery() {
    let invalid_hits = Arc::new(AtomicUsize::new(0));
    let healthy_hits = Arc::new(AtomicUsize::new(0));
    let mut resolver = EnhancedResolver::from_clients(vec![], false);
    resolver.cache.lru_cache = Some(ResponseCache::new(16, TtlConfig::default()));
    resolver.proxy_resolver = Some(vec![Arc::new(CountingClient {
        response: response_with_a(Ipv4Addr::UNSPECIFIED),
        hits: invalid_hits.clone(),
        id: "node-broken",
    })]);
    let mut domains = crate::common::trie::StringTrie::new();
    domains.insert("proxy.example.com", Arc::new(true));
    resolver.proxy_server_domains = Some(domains);
    let first = resolver
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("invalid node IP must not enter the cache");
    assert!(
        first
            .to_string()
            .contains("unusable proxy node DNS address")
    );
    assert_eq!(invalid_hits.load(Ordering::SeqCst), 1);
    resolver.proxy_resolver = Some(vec![Arc::new(CountingClient {
        response: response_with_a(Ipv4Addr::new(192, 0, 2, 88)),
        hits: healthy_hits.clone(),
        id: "node-recovered",
    })]);
    for _ in 0..2 {
        assert_eq!(
            resolver
                .resolve_v4("proxy.example.com", false)
                .await
                .unwrap(),
            Some(Ipv4Addr::new(192, 0, 2, 88)),
        );
    }
    assert_eq!(
        healthy_hits.load(Ordering::SeqCst),
        2,
        "static node lookups must keep bypassing the shared DNS cache"
    );
}

#[tokio::test]
async fn strict_node_bootstrap_factory_rejects_unrelated_owner() {
    let mut response = op::Message::response(0, op::OpCode::Query);
    response.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 76))),
    ));
    let node = EnhancedResolver::node_bootstrap_from_clients(
        vec![Arc::new(FixedClient { response })],
        Arc::new(AtomicBool::new(false)),
        false,
    );
    assert!(node.proxy_node_resolver && node.strict_proxy_node_dns_answers);
    let error = node
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("production node bootstrap factory must be strict");
    assert!(
        error
            .to_string()
            .contains("proxy node DNS answer owner mismatch"),
        "{error}"
    );
}

#[tokio::test]
async fn strict_node_wire_roundtrip_cname_and_rogue_answer_is_sanitized() {
    // Exercise the actual Hickory DNS message wire encoder/decoder
    // instead of relying only on hand-built in-memory RR values.
    let request = test_query_with_type(rr::RecordType::A);
    let mut reply = op::Message::response(123, op::OpCode::Query);
    reply.add_query(request.queries[0].clone());
    reply.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("PrOxY.ExAmPlE.CoM.").unwrap(),
        120,
        rr::RData::CNAME(rr::rdata::CNAME(
            rr::Name::from_utf8("EDGE.example.net.").unwrap(),
        )),
    ));
    reply.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        120,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 87))),
    ));
    reply.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("edge.example.net.").unwrap(),
        120,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 88))),
    ));
    let bytes = reply.to_vec().expect("DNS message wire serialization");
    let parsed = op::Message::from_vec(&bytes).expect("DNS message wire parsing");
    let node = EnhancedResolver::node_bootstrap_from_clients(
        vec![Arc::new(FixedClient { response: parsed })],
        Arc::new(AtomicBool::new(false)),
        false,
    );
    let answer = node.ip_exchange(&request).await.unwrap();
    assert_eq!(
        EnhancedResolver::ip_list_of_message_for_type(&answer, rr::RecordType::A),
        vec![std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88))]
    );
    assert_eq!(
        answer.answers.len(),
        2,
        "one CNAME and its valid A must remain"
    );
}

#[tokio::test]
async fn strict_node_cname_records_permutations_keep_same_endpoint() {
    let cname = rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::CNAME(rr::rdata::CNAME(
            rr::Name::from_utf8("edge.example.net.").unwrap(),
        )),
    );
    let valid = rr::Record::from_rdata(
        rr::Name::from_utf8("edge.example.net.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 81))),
    );
    let unrelated = rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 82))),
    );
    let records = [cname, valid, unrelated];
    for a in 0..3 {
        for b in 0..3 {
            if a == b {
                continue;
            }
            for c in 0..3 {
                if c == a || c == b {
                    continue;
                }
                let mut response = op::Message::response(0, op::OpCode::Query);
                for index in [a, b, c] {
                    response.add_answer(records[index].clone());
                }
                let node = EnhancedResolver::node_bootstrap_from_clients(
                    vec![Arc::new(FixedClient { response })],
                    Arc::new(AtomicBool::new(false)),
                    false,
                );
                let resolved = node
                    .ip_exchange(&test_query_with_type(rr::RecordType::A))
                    .await
                    .unwrap();
                assert_eq!(
                    EnhancedResolver::ip_list_of_message_for_type(
                        &resolved,
                        rr::RecordType::A
                    ),
                    vec![std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 81))],
                    "RR ordering must not grant access to unrelated A"
                );
            }
        }
    }
}

#[tokio::test]
async fn strict_node_filtered_answers_bypass_the_public_cache() {
    let node_hits = Arc::new(AtomicUsize::new(0));
    let public_hits = Arc::new(AtomicUsize::new(0));
    let mut response = response_with_a(Ipv4Addr::new(192, 0, 2, 83));
    response.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 84))),
    ));
    let mut resolver = EnhancedResolver::from_clients(
        vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 83)),
            hits: public_hits.clone(),
            id: "public",
        })],
        false,
    );
    resolver.strict_proxy_node_dns_answers = true;
    resolver.cache.lru_cache = Some(ResponseCache::new(16, TtlConfig::default()));
    resolver.proxy_resolver = Some(vec![Arc::new(CountingClient {
        response,
        hits: node_hits.clone(),
        id: "dedicated-node",
    })]);
    let mut domains = crate::common::trie::StringTrie::new();
    domains.insert("proxy.example.com", Arc::new(true));
    resolver.proxy_server_domains = Some(domains);
    let mut query = test_query_with_type(rr::RecordType::A);
    query.metadata.recursion_desired = true; // cache_safe_request prerequisite
    for _ in 0..3 {
        let answer = resolver.exchange(&query).await.unwrap();
        assert_eq!(
            EnhancedResolver::ip_list_of_message_for_type(
                &answer,
                rr::RecordType::A
            ),
            vec![std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 83))],
            "repeated node lookups must never return the unrelated address"
        );
    }
    assert_eq!(node_hits.load(Ordering::SeqCst), 3);
    assert_eq!(public_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn strict_node_incomplete_cname_does_not_mask_late_healthy_peer() {
    let mut cname_only = op::Message::response(0, op::OpCode::Query);
    cname_only.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::CNAME(rr::rdata::CNAME(
            rr::Name::from_utf8("edge.example.net.").unwrap(),
        )),
    ));
    let node = EnhancedResolver::node_bootstrap_from_clients(
        vec![
            Arc::new(FixedClient {
                response: cname_only,
            }),
            Arc::new(DelayedClient {
                response: response_with_a(Ipv4Addr::new(192, 0, 2, 85)),
                delay: Duration::from_millis(240),
                name: "healthy-after-negative-grace",
            }),
        ],
        Arc::new(AtomicBool::new(false)),
        false,
    );
    assert_eq!(
        node.resolve_v4("proxy.example.com", false).await.unwrap(),
        Some(Ipv4Addr::new(192, 0, 2, 85)),
        "malformed CNAME must not start the NODATA grace timer"
    );
}

#[tokio::test]
async fn strict_node_matching_echoed_question_is_accepted() {
    let mut response = response_with_a(Ipv4Addr::new(192, 0, 2, 86));
    response.add_query(test_query_with_type(rr::RecordType::A).queries[0].clone());
    let node = EnhancedResolver::node_bootstrap_from_clients(
        vec![Arc::new(FixedClient { response })],
        Arc::new(AtomicBool::new(false)),
        false,
    );
    assert_eq!(
        node.resolve_v4("proxy.example.com", false).await.unwrap(),
        Some(Ipv4Addr::new(192, 0, 2, 86))
    );
}

#[tokio::test]
async fn strict_node_unresolved_cname_must_not_poison_node_cache() {
    let mut cname_only = op::Message::response(0, op::OpCode::Query);
    cname_only.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::CNAME(rr::rdata::CNAME(
            rr::Name::from_utf8("edge.example.net.").unwrap(),
        )),
    ));
    let mut resolver = EnhancedResolver::from_clients(vec![], false);
    resolver.strict_proxy_node_dns_answers = true;
    resolver.cache.lru_cache = Some(ResponseCache::new(16, TtlConfig::default()));
    resolver.proxy_resolver = Some(vec![Arc::new(FixedClient {
        response: cname_only,
    })]);
    let mut domains = crate::common::trie::StringTrie::new();
    domains.insert("proxy.example.com", Arc::new(true));
    resolver.proxy_server_domains = Some(domains);
    let error = resolver
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("a dangling CNAME is not a valid proxy node IP");
    assert!(
        error
            .to_string()
            .contains("proxy node DNS CNAME target unresolved"),
        "{error}"
    );
    resolver.proxy_resolver = Some(vec![Arc::new(FixedClient {
        response: response_with_a(Ipv4Addr::new(192, 0, 2, 77)),
    })]);
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(192, 0, 2, 77)),
        "a former dangling CNAME cannot poison private node cache"
    );
}

#[tokio::test]
async fn strict_node_wrong_dns_class_address_must_fail_closed() {
    let mut answer = op::Message::response(0, op::OpCode::Query);
    let mut record = rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 78))),
    );
    record.dns_class = rr::DNSClass::CH;
    answer.add_answer(record);
    let node = EnhancedResolver::node_bootstrap_from_clients(
        vec![Arc::new(FixedClient { response: answer })],
        Arc::new(AtomicBool::new(false)),
        false,
    );
    let error = node
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("CH class A record must not satisfy an IN A query");
    assert!(
        error
            .to_string()
            .contains("proxy node DNS answer owner mismatch"),
        "{error}"
    );
}

#[tokio::test]
async fn strict_node_mismatched_echoed_question_must_fail_closed() {
    let mut response = response_with_a(Ipv4Addr::new(192, 0, 2, 79));
    let mut q = op::Query::new();
    q.set_name(rr::Name::from_utf8("unrelated.example.net.").unwrap());
    q.set_query_type(rr::RecordType::A);
    response.add_query(q);
    let node = EnhancedResolver::node_bootstrap_from_clients(
        vec![Arc::new(FixedClient { response })],
        Arc::new(AtomicBool::new(false)),
        false,
    );
    let error = node
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("a response echoing a different question must not win");
    assert!(
        error
            .to_string()
            .contains("proxy node DNS response question mismatch"),
        "{error}"
    );
}

#[tokio::test]
async fn strict_node_cname_depth_is_bounded_to_sixteen_hops() {
    for count in [16usize, 17] {
        let mut response = op::Message::response(0, op::OpCode::Query);
        for index in 0..count {
            let name = if index == 0 {
                "proxy.example.com.".to_owned()
            } else {
                format!("hop{}.example.net.", index - 1)
            };
            let target = format!("hop{index}.example.net.");
            response.add_answer(rr::Record::from_rdata(
                rr::Name::from_utf8(&name).unwrap(),
                300,
                rr::RData::CNAME(rr::rdata::CNAME(
                    rr::Name::from_utf8(&target).unwrap(),
                )),
            ));
        }
        response.add_answer(rr::Record::from_rdata(
            rr::Name::from_utf8(format!("hop{}.example.net.", count - 1)).unwrap(),
            300,
            rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 80))),
        ));
        let node = EnhancedResolver::node_bootstrap_from_clients(
            vec![Arc::new(FixedClient { response })],
            Arc::new(AtomicBool::new(false)),
            false,
        );
        let outcome = node.resolve_v4("proxy.example.com", false).await;
        if count == 16 {
            assert_eq!(outcome.unwrap(), Some(Ipv4Addr::new(192, 0, 2, 80)));
        } else {
            let err = outcome.expect_err("unbounded CNAME recursion must fail");
            assert!(err.to_string().contains("CNAME chain too deep"), "{err}");
        }
    }
}

#[tokio::test]
async fn node_answer_owner_unrelated_a_must_fail_closed() {
    let mut unrelated = op::Message::response(0, op::OpCode::Query);
    unrelated.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 61))),
    ));
    let mut node = EnhancedResolver::from_clients(
        vec![Arc::new(FixedClient {
            response: unrelated,
        })],
        false,
    );
    node.proxy_node_resolver = true;
    node.strict_proxy_node_dns_answers = true;
    let err = node
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("proxy endpoint must not accept an unrelated Answer owner");
    assert!(
        err.to_string()
            .contains("proxy node DNS answer owner mismatch"),
        "{err}"
    );
}

#[tokio::test]
async fn node_answer_owner_cname_chain_retains_only_reachable_ip() {
    let mut answer = op::Message::response(0, op::OpCode::Query);
    answer.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::CNAME(rr::rdata::CNAME(
            rr::Name::from_utf8("edge.example.net.").unwrap(),
        )),
    ));
    answer.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 62))),
    ));
    answer.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("EDGE.example.NET.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 63))),
    ));
    let mut node = EnhancedResolver::from_clients(
        vec![Arc::new(FixedClient { response: answer })],
        false,
    );
    node.proxy_node_resolver = true;
    node.strict_proxy_node_dns_answers = true;
    let resolved = node
        .ip_exchange(&test_query_with_type(rr::RecordType::A))
        .await
        .expect("valid CNAME should resolve");
    assert_eq!(
        EnhancedResolver::ip_list_of_message_for_type(&resolved, rr::RecordType::A),
        vec![std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 63))],
        "unrelated A must be stripped before cache/dial"
    );
}

#[tokio::test]
async fn node_answer_owner_wrong_peer_does_not_mask_valid_delayed_peer() {
    let mut unrelated = op::Message::response(0, op::OpCode::Query);
    unrelated.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 64))),
    ));
    let mut node = EnhancedResolver::from_clients(
        vec![
            Arc::new(FixedClient {
                response: unrelated,
            }),
            Arc::new(DelayedClient {
                response: response_with_a(Ipv4Addr::new(192, 0, 2, 65)),
                delay: Duration::from_millis(25),
                name: "valid-node-peer",
            }),
        ],
        false,
    );
    node.proxy_node_resolver = true;
    node.strict_proxy_node_dns_answers = true;
    assert_eq!(
        node.resolve_v4("proxy.example.com", false).await.unwrap(),
        Some(Ipv4Addr::new(192, 0, 2, 65)),
        "invalid owner must not win upstream race"
    );
}

#[tokio::test]
async fn node_answer_owner_unspecified_peer_does_not_mask_valid_delayed_peer() {
    let mut node = EnhancedResolver::from_clients(
        vec![
            Arc::new(FixedClient {
                response: response_with_a(Ipv4Addr::UNSPECIFIED),
            }),
            Arc::new(DelayedClient {
                response: response_with_a(Ipv4Addr::new(192, 0, 2, 66)),
                delay: Duration::from_millis(25),
                name: "healthy-node-peer",
            }),
        ],
        false,
    );
    node.proxy_node_resolver = true;
    node.strict_proxy_node_dns_answers = true;
    assert_eq!(
        node.resolve_v4("proxy.example.com", false).await.unwrap(),
        Some(Ipv4Addr::new(192, 0, 2, 66)),
        "unusable proxy endpoint must not mask healthy dedicated DNS"
    );
}

#[tokio::test]
async fn strict_node_static_policy_wrong_owner_cannot_use_other_upstreams() {
    let main_hits = Arc::new(AtomicUsize::new(0));
    let default_hits = Arc::new(AtomicUsize::new(0));
    let mut unrelated = op::Message::response(0, op::OpCode::Query);
    unrelated.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 70))),
    ));
    let mut resolver = EnhancedResolver::from_clients(
        vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 70)),
            hits: main_hits.clone(),
            id: "public",
        })],
        false,
    );
    resolver.strict_proxy_node_dns_answers = true;
    resolver.proxy_resolver = Some(vec![Arc::new(CountingClient {
        response: response_with_a(Ipv4Addr::new(192, 0, 2, 71)),
        hits: default_hits.clone(),
        id: "node-default",
    })]);
    let mut domains = crate::common::trie::StringTrie::new();
    domains.insert("proxy.example.com", Arc::new(true));
    resolver.proxy_server_domains = Some(domains);
    let mut policy = crate::common::trie::StringTrie::new();
    policy.insert("proxy.example.com", Arc::new(true));
    resolver.proxy_server_nameserver_policy.push((
        "proxy.example.com".to_owned(),
        Arc::new(policy),
        vec![Arc::new(FixedClient {
            response: unrelated,
        })],
    ));
    let error = resolver
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("invalid node policy must fail closed");
    assert!(
        error
            .to_string()
            .contains("proxy node DNS answer owner mismatch"),
        "{error}"
    );
    assert_eq!(main_hits.load(Ordering::SeqCst), 0);
    assert_eq!(default_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn strict_node_provider_failure_cannot_reuse_public_cache() {
    let main_hits = Arc::new(AtomicUsize::new(0));
    let mut unrelated = op::Message::response(0, op::OpCode::Query);
    unrelated.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 72))),
    ));
    let mut resolver = EnhancedResolver::from_clients(
        vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 72)),
            hits: main_hits.clone(),
            id: "public",
        })],
        false,
    );
    resolver.strict_proxy_node_dns_answers = true;
    resolver.cache.lru_cache = Some(ResponseCache::new(16, TtlConfig::default()));
    resolver.proxy_resolver = Some(vec![Arc::new(FixedClient {
        response: unrelated,
    })]);
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(198, 51, 100, 72))
    );
    resolver
        .replace_proxy_provider_dns_domains(
            "provider",
            vec!["PrOxY.ExAmPlE.CoM".to_owned()],
        )
        .await
        .unwrap();
    let error = resolver
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("provider owner lookup must fail closed");
    assert!(
        error
            .to_string()
            .contains("proxy node DNS answer owner mismatch"),
        "{error}"
    );
    assert_eq!(main_hits.load(Ordering::SeqCst), 1);
    resolver
        .replace_proxy_provider_dns_domains("provider", vec![])
        .await
        .unwrap();
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(198, 51, 100, 72))
    );
}

#[tokio::test]
async fn strict_node_cname_two_hops_out_of_order_and_mixed_case() {
    let mut response = op::Message::response(0, op::OpCode::Query);
    response.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("FINAL.EXAMPLE.NET.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 73))),
    ));
    response.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("EDGE.EXAMPLE.NET.").unwrap(),
        300,
        rr::RData::CNAME(rr::rdata::CNAME(
            rr::Name::from_utf8("final.example.net.").unwrap(),
        )),
    ));
    response.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("PrOxY.ExAmPlE.CoM.").unwrap(),
        300,
        rr::RData::CNAME(rr::rdata::CNAME(
            rr::Name::from_utf8("edge.example.net.").unwrap(),
        )),
    ));
    let mut node = EnhancedResolver::from_clients(
        vec![Arc::new(FixedClient { response })],
        false,
    );
    node.proxy_node_resolver = true;
    node.strict_proxy_node_dns_answers = true;
    assert_eq!(
        node.resolve_v4("proxy.example.com", false).await.unwrap(),
        Some(Ipv4Addr::new(192, 0, 2, 73))
    );
}

#[tokio::test]
async fn strict_node_cname_to_dns_root_cannot_supply_proxy_ip() {
    let mut response = op::Message::response(0, op::OpCode::Query);
    response.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::CNAME(rr::rdata::CNAME(rr::Name::root())),
    ));
    response.add_answer(rr::Record::from_rdata(
        rr::Name::root(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 89))),
    ));
    let node = EnhancedResolver::node_bootstrap_from_clients(
        vec![Arc::new(FixedClient { response })],
        Arc::new(AtomicBool::new(false)),
        false,
    );
    let error = node
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("DNS root is not a usable proxy endpoint alias");
    assert!(
        error
            .to_string()
            .contains("invalid proxy node DNS CNAME target"),
        "{error}"
    );
}

#[tokio::test]
async fn strict_node_cname_loops_and_conflicts_fail_closed() {
    let cname = |source: &str, target: &str| {
        rr::Record::from_rdata(
            rr::Name::from_utf8(source).unwrap(),
            300,
            rr::RData::CNAME(rr::rdata::CNAME(rr::Name::from_utf8(target).unwrap())),
        )
    };
    for (records, expected) in [
        (
            vec![
                cname("proxy.example.com.", "edge.example.net."),
                cname("edge.example.net.", "proxy.example.com."),
            ],
            "CNAME loop",
        ),
        (
            vec![
                cname("proxy.example.com.", "edge.example.net."),
                cname("proxy.example.com.", "other.example.net."),
            ],
            "ambiguous",
        ),
    ] {
        let mut response = op::Message::response(0, op::OpCode::Query);
        for record in records {
            response.add_answer(record);
        }
        let mut node = EnhancedResolver::from_clients(
            vec![Arc::new(FixedClient { response })],
            false,
        );
        node.proxy_node_resolver = true;
        node.strict_proxy_node_dns_answers = true;
        let error = node
            .resolve_v4("proxy.example.com", false)
            .await
            .expect_err("CNAME invalid graph must fail closed");
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[tokio::test]
async fn strict_node_ipv6_unrelated_owner_must_fail_closed() {
    let mut reply = op::Message::response(0, op::OpCode::Query);
    reply.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.net.").unwrap(),
        300,
        rr::RData::AAAA(rr::rdata::AAAA("2001:db8::74".parse().unwrap())),
    ));
    let mut node = EnhancedResolver::from_clients(
        vec![Arc::new(FixedClient { response: reply })],
        true,
    );
    node.proxy_node_resolver = true;
    node.strict_proxy_node_dns_answers = true;
    let error = node
        .resolve_v6("proxy.example.com", false)
        .await
        .expect_err("unrelated AAAA must fail closed");
    assert!(
        error
            .to_string()
            .contains("proxy node DNS answer owner mismatch"),
        "{error}"
    );
}

#[tokio::test]
async fn static_node_dns_unspecified_ipv4_fails_closed_without_public_fallback() {
    let main_hits = Arc::new(AtomicUsize::new(0));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let node_hits = Arc::new(AtomicUsize::new(0));
    let mut resolver = EnhancedResolver::from_clients_with_fallback(
        vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 10)),
            hits: main_hits.clone(),
            id: "public-main",
        })],
        Some(vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 11)),
            hits: fallback_hits.clone(),
            id: "public-fallback",
        })]),
        false,
    );
    resolver.proxy_resolver = Some(vec![Arc::new(CountingClient {
        response: response_with_a(Ipv4Addr::UNSPECIFIED),
        hits: node_hits.clone(),
        id: "dedicated-node",
    })]);
    let mut domains = crate::common::trie::StringTrie::new();
    domains.insert("proxy.example.com", Arc::new(true));
    resolver.proxy_server_domains = Some(domains);
    let error = resolver
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("0.0.0.0 is not a usable proxy endpoint");
    assert!(
        error
            .to_string()
            .contains("unusable proxy node DNS address"),
        "{error}"
    );
    assert!(!error.to_string().contains("proxy.example.com"));
    assert_eq!(node_hits.load(Ordering::SeqCst), 1);
    assert_eq!(main_hits.load(Ordering::SeqCst), 0);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn provider_node_dns_transport_failure_never_uses_public_cache_or_fallback() {
    let main_hits = Arc::new(AtomicUsize::new(0));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let mut resolver = EnhancedResolver::from_clients_with_fallback(
        vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 15)),
            hits: main_hits.clone(),
            id: "public-main",
        })],
        Some(vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 16)),
            hits: fallback_hits.clone(),
            id: "public-fallback",
        })]),
        false,
    );
    resolver.cache.lru_cache = Some(ResponseCache::new(16, TtlConfig::default()));
    resolver.proxy_resolver = Some(vec![Arc::new(FailingClient {
        id: "private-node-ns",
        reason: "dedicated node upstream disconnected",
    })]);
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(198, 51, 100, 15)),
    );
    resolver
        .replace_proxy_provider_dns_domains(
            "remote-provider",
            vec!["proxy.example.com".into()],
        )
        .await
        .unwrap();
    let error = resolver
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("dedicated upstream failure must not reuse public cache");
    assert!(
        error
            .to_string()
            .contains("dedicated node upstream disconnected"),
        "{error}"
    );
    assert_eq!(main_hits.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
    resolver
        .replace_proxy_provider_dns_domains("remote-provider", vec![])
        .await
        .unwrap();
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(198, 51, 100, 15)),
    );
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn provider_node_invalid_address_never_uses_cached_public_or_fallback_dns() {
    let main_hits = Arc::new(AtomicUsize::new(0));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let node_hits = Arc::new(AtomicUsize::new(0));
    let mut resolver = EnhancedResolver::from_clients_with_fallback(
        vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 10)),
            hits: main_hits.clone(),
            id: "public-before-provider",
        })],
        Some(vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 11)),
            hits: fallback_hits.clone(),
            id: "public-fallback",
        })]),
        false,
    );
    resolver.cache.lru_cache = Some(ResponseCache::new(16, TtlConfig::default()));
    resolver.proxy_resolver = Some(vec![Arc::new(CountingClient {
        response: response_with_a(Ipv4Addr::UNSPECIFIED),
        hits: node_hits.clone(),
        id: "provider-node",
    })]);
    // Populate the normal DNS cache before this hostname becomes a proxy.
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(198, 51, 100, 10))
    );
    resolver
        .replace_proxy_provider_dns_domains(
            "remote-provider",
            vec!["proxy.example.com".to_owned()],
        )
        .await
        .unwrap();
    let err = resolver
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("provider's invalid node DNS answer must fail closed");
    assert!(
        err.to_string().contains("unusable proxy node DNS address"),
        "{err}"
    );
    assert!(!err.to_string().contains("proxy.example.com"));
    assert_eq!(main_hits.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
    assert_eq!(node_hits.load(Ordering::SeqCst), 1);
    // A failed provider bootstrap must not overwrite the old *public*
    // DNS answer; after removing provider ownership, generic DNS may
    // resume its own cache without ever receiving the invalid node IP.
    resolver
        .replace_proxy_provider_dns_domains("remote-provider", vec![])
        .await
        .unwrap();
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(198, 51, 100, 10))
    );
    assert_eq!(node_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn transport_only_node_unspecified_ipv6_fails_closed() {
    let mut response = op::Message::response(0, op::OpCode::Query);
    response.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::AAAA(rr::rdata::AAAA(std::net::Ipv6Addr::UNSPECIFIED)),
    ));
    let node_hits = Arc::new(AtomicUsize::new(0));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let mut resolver = EnhancedResolver::from_clients(
        vec![Arc::new(CountingClient {
            response,
            hits: node_hits.clone(),
            id: "transport-node",
        })],
        true,
    );
    resolver.proxy_node_resolver = true;
    resolver.fallback = Some(vec![Arc::new(CountingClient {
        response: response_with_a(Ipv4Addr::new(198, 51, 100, 20)),
        hits: fallback_hits.clone(),
        id: "public-fallback",
    })]);
    let error = resolver
        .resolve_v6("proxy.example.com", false)
        .await
        .expect_err(":: is not a usable IPv6 proxy endpoint");
    assert!(
        error
            .to_string()
            .contains("unusable proxy node DNS address"),
        "{error}"
    );
    assert_eq!(node_hits.load(Ordering::SeqCst), 1);
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ipv6_fallback_filter_checks_every_matching_aaaa_address() {
    let mut main = op::Message::response(0, op::OpCode::Query);
    for ip in ["2001:db8::10", "2001:db8:dead::55"] {
        main.add_answer(rr::Record::from_rdata(
            rr::Name::from_utf8("proxy.example.com.").unwrap(),
            300,
            rr::RData::AAAA(rr::rdata::AAAA(ip.parse().unwrap())),
        ));
    }
    let mut fallback = op::Message::response(0, op::OpCode::Query);
    fallback.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::AAAA(rr::rdata::AAAA("2001:db8:fade::77".parse().unwrap())),
    ));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let mut resolver = EnhancedResolver::from_clients_with_fallback(
        vec![Arc::new(FixedClient { response: main })],
        Some(vec![Arc::new(CountingClient {
            response: fallback,
            hits: fallback_hits.clone(),
            id: "ipv6-fallback",
        })]),
        true,
    );
    resolver.fallback_ip_filters = Some(vec![Box::new(IPNetFilter::new(
        "2001:db8:dead::/48".parse().unwrap(),
    ))]);
    assert_eq!(
        resolver
            .resolve_v6("proxy.example.com", false)
            .await
            .unwrap(),
        Some("2001:db8:fade::77".parse().unwrap()),
    );
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn ipv4_fallback_filter_ignores_unrelated_aaaa_rr() {
    let mut main = response_with_a(Ipv4Addr::new(198, 51, 100, 10));
    main.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::AAAA(rr::rdata::AAAA("2001:db8:dead::55".parse().unwrap())),
    ));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let mut resolver = EnhancedResolver::from_clients_with_fallback(
        vec![Arc::new(FixedClient { response: main })],
        Some(vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(192, 0, 2, 77)),
            hits: fallback_hits.clone(),
            id: "unneeded-ipv4-fallback",
        })]),
        true,
    );
    resolver.fallback_ip_filters = Some(vec![Box::new(IPNetFilter::new(
        "2001:db8:dead::/48".parse().unwrap(),
    ))]);
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(198, 51, 100, 10)),
    );
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn fallback_filter_keeps_main_response_when_every_ip_is_allowed() {
    let mut main = response_with_a(Ipv4Addr::new(198, 51, 100, 10));
    main.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(198, 51, 100, 11))),
    ));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let mut resolver = EnhancedResolver::from_clients_with_fallback(
        vec![Arc::new(FixedClient { response: main })],
        Some(vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(192, 0, 2, 77)),
            hits: fallback_hits.clone(),
            id: "unneeded-fallback",
        })]),
        false,
    );
    resolver.fallback_ip_filters = Some(vec![Box::new(IPNetFilter::new(
        "203.0.113.0/24".parse().unwrap(),
    ))]);
    let answer = resolver
        .resolve_v4("proxy.example.com", false)
        .await
        .unwrap();
    assert!(
        matches!(answer, Some(ip) if
        ip == Ipv4Addr::new(198, 51, 100, 10) ||
        ip == Ipv4Addr::new(198, 51, 100, 11)),
        "all acceptable main DNS answers should avoid fallback"
    );
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn fallback_filter_checks_all_main_dns_address_records_like_mihomo() {
    // Fixed Mihomo resolver.go uses EveryBy(all returned IPs) and falls
    // back whenever *any* main DNS IP matches the fallback-IP filter.
    // The first public IP alone is not sufficient to accept a response.
    for blocked_first in [false, true] {
        let allowed = Ipv4Addr::new(198, 51, 100, 10);
        let blocked = Ipv4Addr::new(203, 0, 113, 55);
        let (first, second) = if blocked_first {
            (blocked, allowed)
        } else {
            (allowed, blocked)
        };
        let mut main = response_with_a(first);
        main.add_answer(rr::Record::from_rdata(
            rr::Name::from_utf8("proxy.example.com.").unwrap(),
            300,
            rr::RData::A(rr::rdata::A(second)),
        ));
        let fallback_hits = Arc::new(AtomicUsize::new(0));
        let mut resolver = EnhancedResolver::from_clients_with_fallback(
            vec![Arc::new(FixedClient { response: main })],
            Some(vec![Arc::new(CountingClient {
                response: response_with_a(Ipv4Addr::new(192, 0, 2, 77)),
                hits: fallback_hits.clone(),
                id: "filtered-fallback",
            })]),
            false,
        );
        resolver.fallback_ip_filters = Some(vec![Box::new(IPNetFilter::new(
            "203.0.113.0/24".parse().unwrap(),
        ))]);
        assert_eq!(
            resolver
                .resolve_v4("proxy.example.com", false)
                .await
                .unwrap(),
            Some(Ipv4Addr::new(192, 0, 2, 77)),
            "blocked address in either position must trigger fallback"
        );
        assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn wrong_family_dns_answer_is_never_cached_as_positive_for_a_question() {
    // A malformed AAAA-only response to an A query must not persist in
    // either the public or dedicated node cache after upstream recovery.
    #[derive(Debug)]
    struct MutableResponseClient {
        answer: Arc<std::sync::Mutex<op::Message>>,
        hits: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl crate::app::dns::Client for MutableResponseClient {
        fn id(&self) -> String {
            "mutable-family-answer".to_owned()
        }
        async fn exchange(&self, _: &op::Message) -> anyhow::Result<op::Message> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            Ok(self.answer.lock().unwrap().clone())
        }
    }
    for dedicated in [false, true] {
        let mut wrong = op::Message::response(0, op::OpCode::Query);
        wrong.add_answer(rr::Record::from_rdata(
            rr::Name::from_utf8("proxy.example.com.").unwrap(),
            300,
            rr::RData::AAAA(rr::rdata::AAAA("2001:db8::44".parse().unwrap())),
        ));
        let answer = Arc::new(std::sync::Mutex::new(wrong));
        let hits = Arc::new(AtomicUsize::new(0));
        let client: ThreadSafeDNSClient = Arc::new(MutableResponseClient {
            answer: answer.clone(),
            hits: hits.clone(),
        });
        let mut resolver = EnhancedResolver::from_clients(
            if dedicated {
                vec![]
            } else {
                vec![client.clone()]
            },
            true,
        );
        resolver.cache.lru_cache =
            Some(ResponseCache::new(16, TtlConfig::default()));
        if dedicated {
            resolver.proxy_resolver = Some(vec![client]);
            let mut domains = crate::common::trie::StringTrie::new();
            domains.insert("proxy.example.com", Arc::new(true));
            resolver.proxy_server_domains = Some(domains);
        }
        let error = resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .expect_err("A query must reject AAAA-only answer");
        assert!(error.to_string().contains("NODATA"), "{error}");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        *answer.lock().unwrap() = response_with_a(Ipv4Addr::new(192, 0, 2, 45));
        assert_eq!(
            resolver
                .resolve_v4("proxy.example.com", false)
                .await
                .unwrap(),
            Some(Ipv4Addr::new(192, 0, 2, 45)),
            "wrong-family DNS answer must not poison positive cache"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "recovered upstream must be consulted after rejected response"
        );
    }
}

#[tokio::test]
async fn wrong_family_main_dns_does_not_hide_a_record_from_fallback() {
    let mut wrong = op::Message::response(0, op::OpCode::Query);
    wrong.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::AAAA(rr::rdata::AAAA("2001:db8::11".parse().unwrap())),
    ));
    let fallback_hits = Arc::new(AtomicUsize::new(0));
    let resolver = EnhancedResolver::from_clients_with_fallback(
        vec![Arc::new(FixedClient { response: wrong })],
        Some(vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 11)),
            hits: fallback_hits.clone(),
            id: "ordinary-fallback",
        })]),
        false,
    );
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(198, 51, 100, 11)),
        "IPv6-only answer cannot block an A query's configured fallback"
    );
    assert_eq!(fallback_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dedicated_node_dns_ignores_wrong_family_peer_and_never_uses_public_fallback()
 {
    let mut wrong = op::Message::response(0, op::OpCode::Query);
    wrong.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::AAAA(rr::rdata::AAAA("2001:db8::11".parse().unwrap())),
    ));
    let node_hits = Arc::new(AtomicUsize::new(0));
    let public_hits = Arc::new(AtomicUsize::new(0));
    let mut resolver = EnhancedResolver::from_clients_with_fallback(
        vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 12)),
            hits: public_hits.clone(),
            id: "public-main",
        })],
        Some(vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::new(198, 51, 100, 13)),
            hits: public_hits.clone(),
            id: "public-fallback",
        })]),
        false,
    );
    resolver.proxy_resolver = Some(vec![
        Arc::new(CountingClient {
            response: wrong,
            hits: node_hits.clone(),
            id: "wrong-family-node",
        }),
        Arc::new(DelayedClient {
            response: response_with_a(Ipv4Addr::new(192, 0, 2, 11)),
            delay: Duration::from_millis(25),
            name: "healthy-dedicated-node-peer",
        }),
    ]);
    let mut domains = crate::common::trie::StringTrie::new();
    domains.insert("proxy.example.com", Arc::new(true));
    resolver.proxy_server_domains = Some(domains);
    // The second, correct answer is available only from a dedicated node
    // DNS upstream; public main/fallback must never be queried.
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(192, 0, 2, 11)),
    );
    assert_eq!(node_hits.load(Ordering::SeqCst), 1);
    assert_eq!(public_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn node_a_query_with_only_aaaa_answer_is_rejected_not_panicked() {
    let mut wrong_family = op::Message::response(0, op::OpCode::Query);
    wrong_family.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::AAAA(rr::rdata::AAAA("2001:db8::55".parse().unwrap())),
    ));
    let mut resolver = EnhancedResolver::from_clients(
        vec![Arc::new(FixedClient {
            response: wrong_family,
        })],
        false,
    );
    resolver.proxy_node_resolver = true;
    let error = resolver
        .resolve_v4("proxy.example.com", false)
        .await
        .expect_err("IPv6-only answer must not satisfy an A query");
    assert!(error.to_string().contains("NODATA"), "{error}");
}

#[tokio::test]
async fn mixed_family_answers_keep_requested_a_or_aaaa_without_panicking() {
    let mut mixed = response_with_a(Ipv4Addr::new(192, 0, 2, 55));
    mixed.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("proxy.example.com.").unwrap(),
        300,
        rr::RData::AAAA(rr::rdata::AAAA("2001:db8::55".parse().unwrap())),
    ));
    let mut resolver = EnhancedResolver::from_clients(
        vec![Arc::new(FixedClient { response: mixed })],
        true,
    );
    resolver.proxy_node_resolver = true;
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::new(192, 0, 2, 55))
    );
    assert_eq!(
        resolver
            .resolve_v6("proxy.example.com", false)
            .await
            .unwrap(),
        Some("2001:db8::55".parse().unwrap())
    );
}

#[tokio::test]
async fn node_aaaa_query_with_only_a_answer_is_rejected_not_panicked() {
    let mut resolver = EnhancedResolver::from_clients(
        vec![Arc::new(FixedClient {
            response: response_with_a(Ipv4Addr::new(192, 0, 2, 55)),
        })],
        true,
    );
    resolver.proxy_node_resolver = true;
    let error = resolver
        .resolve_v6("proxy.example.com", false)
        .await
        .expect_err("IPv4-only answer must not satisfy an AAAA query");
    assert!(error.to_string().contains("NODATA"), "{error}");
}

#[tokio::test]
async fn ordinary_dns_unspecified_ipv4_keeps_legacy_blocking_response() {
    let hits = Arc::new(AtomicUsize::new(0));
    let resolver = EnhancedResolver::from_clients(
        vec![Arc::new(CountingClient {
            response: response_with_a(Ipv4Addr::UNSPECIFIED),
            hits: hits.clone(),
            id: "ordinary-dns-blocklist",
        })],
        false,
    );
    assert_eq!(
        resolver
            .resolve_v4("proxy.example.com", false)
            .await
            .unwrap(),
        Some(Ipv4Addr::UNSPECIFIED),
        "legacy hosts/adblocking behavior of ordinary DNS must not change"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn configured_production_resolver_enables_strict_node_answer_owners() {
    let temp = tempfile::tempdir().unwrap();
    let store = crate::app::profile::ThreadSafeCacheFile::new(
        temp.path().join("cache.db").to_str().unwrap(),
        false,
    );
    let resolver = EnhancedResolver::new(
        make_proxy_nameserver_config(),
        store,
        None,
        Arc::new(RwLock::new(std::collections::HashMap::new())),
        None,
    )
    .await
    .expect("configured proxy node resolver should initialize");
    assert!(resolver.proxy_resolver.is_some());
    assert!(
        resolver.strict_proxy_node_dns_answers,
        "live DNS resolver must validate proxy endpoint owner names"
    );
}

#[tokio::test]
async fn strict_node_rejects_negative_address_before_reverse_cache() {
    let request = test_query_with_type(rr::RecordType::A);
    let ip = Ipv4Addr::new(192, 0, 2, 71);
    let mut response = response_with_a(ip);
    response.metadata.response_code = op::ResponseCode::NXDomain;
    let mut node = EnhancedResolver::node_bootstrap_from_clients(
        vec![Arc::new(FixedClient {
            response: response.clone(),
        })],
        Arc::new(AtomicBool::new(false)),
        false,
    );
    node.reverse_lookup_cache = Some(Arc::new(RwLock::new(
        lru_time_cache::LruCache::with_capacity(16),
    )));
    let result = ClashResolver::exchange(&node, &request).await;
    assert_eq!(ClashResolver::cached_for(&node, ip.into()).await, None);
    assert!(result.is_err());

    response.answers.clear();
    response.add_answer(rr::Record::from_rdata(
        request.queries[0].name().clone(),
        60,
        rr::RData::CNAME(rr::rdata::CNAME(
            rr::Name::from_utf8("missing.example.").unwrap(),
        )),
    ));
    let original = response.clone();
    EnhancedResolver::sanitize_proxy_node_answer(&request, &mut response).unwrap();
    assert_eq!(response, original);
}

#[tokio::test]
async fn reverse_cache_requires_success_and_matching_address_family() {
    let ip = Ipv4Addr::new(192, 0, 2, 72);
    for (code, kind, should_cache) in [
        (op::ResponseCode::NXDomain, rr::RecordType::A, false),
        (op::ResponseCode::NoError, rr::RecordType::AAAA, false),
        (op::ResponseCode::NoError, rr::RecordType::A, true),
    ] {
        let mut response = response_with_a(ip);
        response.metadata.response_code = code;
        let mut resolver = EnhancedResolver::from_clients(
            vec![Arc::new(FixedClient { response })],
            true,
        );
        resolver.reverse_lookup_cache = Some(Arc::new(RwLock::new(
            lru_time_cache::LruCache::with_capacity(16),
        )));
        let request = test_query_with_type(kind);
        let result = ClashResolver::exchange(&resolver, &request).await.unwrap();
        assert_eq!(result.metadata.response_code, code);
        assert_eq!(
            ClashResolver::cached_for(&resolver, ip.into())
                .await
                .is_some(),
            should_cache,
            "{code:?} {kind:?}"
        );
    }
}

#[test]
fn strict_node_preserves_signed_answers_and_refuses_authenticated_rewrites() {
    let request = test_query_with_type(rr::RecordType::A);
    let mut response = response_with_a(Ipv4Addr::new(192, 0, 2, 73));
    let signature = rr::Record::from_rdata(
        request.queries[0].name().clone(),
        60,
        rr::RData::Unknown {
            code: rr::RecordType::RRSIG,
            rdata: rr::rdata::NULL::with(vec![1]),
        },
    );
    response.add_answer(signature.clone());
    let original = response.clone();
    EnhancedResolver::sanitize_proxy_node_answer(&request, &mut response).unwrap();
    assert_eq!(response, original);
    response.answers.pop();
    response.add_answer(rr::Record::from_rdata(
        rr::Name::from_utf8("unrelated.example.").unwrap(),
        60,
        rr::RData::A(rr::rdata::A(Ipv4Addr::new(192, 0, 2, 74))),
    ));
    for mode in ["rrsig", "ad", "cd", "do"] {
        let mut request = request.clone();
        let mut reply = response.clone();
        match mode {
            "rrsig" => {
                reply.add_answer(signature.clone());
            }
            "ad" => reply.metadata.authentic_data = true,
            "cd" => request.metadata.checking_disabled = true,
            _ => {
                request
                    .edns
                    .get_or_insert_with(op::Edns::new)
                    .set_dnssec_ok(true);
            }
        }
        let original = reply.clone();
        assert!(
            EnhancedResolver::sanitize_proxy_node_answer(&request, &mut reply)
                .is_err(),
            "{mode}"
        );
        assert_eq!(reply, original);
    }
}
