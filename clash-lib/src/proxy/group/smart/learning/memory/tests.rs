use std::{collections::HashMap, io::ErrorKind};

use serde_json::Value;
use tokio::{sync::RwLock, time::advance};

use super::*;
use crate::{
    app::{
        network::{NetworkPath, TunCandidateExclusion},
        remote_content_manager::{
            ProxyManager, healthcheck::HealthCheck,
            providers::proxy_provider::plain_provider::PlainProvider,
        },
    },
    proxy::{
        OutboundHandler,
        group::smart::{HandlerOptions, learning::Feedback},
        socks::outbound as socks,
        utils::test_utils::noop::NoopResolver,
    },
    session::{Session, SocksAddr},
};

const HOST: &str = "private-site.example";
const CACHE: &str = "smart-stats.json";

fn online(gateway: &str) -> NetworkSnapshot {
    NetworkSnapshot {
        ipv4: Some(NetworkPath {
            interface: "test-private0".into(),
            index: 2,
            gateway: gateway.to_owned(),
            addresses: vec!["192.0.2.17".into()],
        }),
        dns: "private-resolver".into(),
        ..Default::default()
    }
}

fn tcp() -> Session {
    Session {
        destination: SocksAddr::Domain(HOST.into(), 443),
        ..Default::default()
    }
}

fn udp() -> Session {
    Session {
        network: Network::Udp,
        ..tcp()
    }
}

struct Rig {
    memory: Arc<Memory>,
    smart: Arc<Handler>,
    manager: ProxyManager,
}

impl Rig {
    async fn new(dir: &Path, enabled: bool, port: u16) -> Self {
        let manager = ProxyManager::new(Arc::new(NoopResolver), None);
        let members: Vec<AnyOutboundHandler> =
            [("private-a", port), ("private-b", 4999)]
                .into_iter()
                .map(|(name, port)| {
                    Arc::new(socks::Handler::new(socks::HandlerOptions {
                        name: name.into(),
                        common_opts: Default::default(),
                        server: "private-node.example".into(),
                        port,
                        user: Some("private-user".into()),
                        password: Some("private-password".into()),
                        udp: true,
                        tls_client: None,
                    })) as AnyOutboundHandler
                })
                .collect();
        let hc = HealthCheck::new(
            members.clone(),
            "http://private-probe.example".into(),
            0,
            false,
            manager.clone(),
        );
        let provider = Arc::new(RwLock::new(
            PlainProvider::new("private-source".into(), members, hc).unwrap(),
        ));
        let smart = Arc::new(Handler::new(
            HandlerOptions {
                name: "private-group".into(),
                udp: true,
                ..Default::default()
            },
            0,
            vec![provider],
            manager.clone(),
        ));
        let registry: OutboundHandlerRegistry =
            Arc::new(RwLock::new(HashMap::from([(
                smart.name().to_owned(),
                smart.clone() as AnyOutboundHandler,
            )])));
        let memory =
            Memory::new(&registry, &[smart.name().to_owned()], dir, enabled)
                .await
                .unwrap();
        Self {
            memory,
            smart,
            manager,
        }
    }

    async fn enter(&self, network: &NetworkSnapshot) {
        self.memory.suspend().await;
        if let Some(prepared) = self.memory.prepare(network).await {
            prepared.install();
        }
    }

    async fn view(&self, session: &Session) -> Value {
        serde_json::to_value(
            self.smart.decision(session.network, Some(session)).await,
        )
        .unwrap()
    }

    async fn capture(&self, session: &Session, expected: &str) -> Feedback {
        let mut feedback = Feedback::default();
        let proxy = self
            .smart
            .capture(session, &mut feedback, None)
            .await
            .unwrap();
        assert_eq!(proxy.name(), expected);
        feedback
    }

    async fn penalize(&self, session: &Session) {
        for _ in 0..2 {
            self.capture(session, "private-a")
                .await
                .failure(&ErrorKind::ConnectionReset.into());
        }
        assert_eq!(self.view(session).await["selected"], "private-b");
    }
}

#[tokio::test(start_paused = true)]
async fn network_return_is_scoped_and_detaches_late_tcp_and_udp_feedback() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), false, 1000).await;
    let first = online("192.0.2.1");
    rig.enter(&first).await;
    let late_tcp = rig.capture(&tcp(), "private-a").await;
    let late_udp = rig.capture(&udp(), "private-a").await;
    rig.penalize(&tcp()).await;
    rig.capture(&udp(), "private-a")
        .await
        .success(Duration::from_millis(42));
    rig.enter(&online("192.0.2.2")).await;
    assert!(rig.view(&tcp()).await["candidates"][0]["recent"].is_null());
    assert!(rig.view(&udp()).await["candidates"][0]["recent"].is_null());
    rig.penalize(&udp()).await;
    late_tcp.success(Duration::from_millis(10));
    rig.enter(&first).await;
    late_udp.failure(&ErrorKind::ConnectionReset.into());
    let d = rig.view(&tcp()).await;
    assert_eq!(d["selected"], "private-b");
    assert_eq!(d["candidates"][1]["recent"]["failures"], 2);
    assert_eq!(
        d["candidates"][1]["recent"]["restoredFrom"],
        "networkReturn"
    );
    let d = rig.view(&udp()).await;
    assert_eq!(d["selected"], "private-a");
    assert_eq!(d["candidates"][0]["recent"]["outcomes"], 1);
    assert_eq!(d["candidates"][0]["recent"]["failures"], 0);
    rig.enter(&online("192.0.2.2")).await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
    assert_eq!(rig.view(&udp()).await["selected"], "private-b");
    rig.memory.checkpoint(true).await;
    assert!(!dir.path().join(CACHE).exists());
}

#[tokio::test(start_paused = true)]
async fn udp_during_startup_cannot_train_a_pending_network() {
    let dir = tempfile::tempdir().unwrap();
    let first = online("192.0.2.1");
    let rig = Rig::new(dir.path(), true, 1000).await;
    rig.enter(&first).await;
    rig.capture(&udp(), "private-a")
        .await
        .success(Duration::from_millis(34));
    rig.memory.checkpoint(true).await;
    drop(rig);

    let rig = Rig::new(dir.path(), true, 1000).await;
    rig.memory.suspend().await;
    let pending = rig.memory.prepare(&first).await.unwrap();
    // The sampler has identified a route, but recovery has not committed it.
    assert_eq!(
        rig.view(&udp()).await["learning"]["environment"],
        "temporary"
    );
    let late = rig.capture(&udp(), "private-a").await;
    rig.penalize(&udp()).await;
    pending.install();
    late.failure(&ErrorKind::ConnectionReset.into());

    let decision = rig.view(&udp()).await;
    assert_eq!(decision["learning"]["environment"], "identified");
    assert_eq!(decision["selected"], "private-a");
    let recent = &decision["candidates"][0]["recent"];
    assert_eq!(recent["outcomes"], 1);
    assert_eq!(recent["restoredFrom"], "cache");
    assert_eq!(recent["failures"], 0);
    rig.capture(&udp(), "private-a")
        .await
        .success(Duration::from_millis(42));
    let current = rig.view(&udp()).await;
    let recent = &current["candidates"][0]["recent"];
    assert_eq!(recent["outcomes"], 2);
    assert_eq!(recent["restoredOutcomes"], 1);
    assert_eq!(recent["delaySamples"], 2);
}

#[tokio::test(start_paused = true)]
async fn session_restart_matches_only_environment_endpoint_transport_and_target() {
    let dir = tempfile::tempdir().unwrap();
    let first = online("192.0.2.1");
    let rig = Rig::new(dir.path(), true, 1000).await;
    rig.enter(&first).await;
    rig.penalize(&tcp()).await;
    rig.memory.checkpoint(true).await;
    let saved = fs::read_to_string(dir.path().join(CACHE)).unwrap();
    assert!(!saved.contains("private"));
    assert!(!saved.contains("192.0.2."));
    assert!(!dir.path().join("cache.db").exists());
    drop(rig);
    for (enabled, port) in [(false, 1000), (true, 1001)] {
        let next = Rig::new(dir.path(), enabled, port).await;
        next.enter(&first).await;
        assert_eq!(next.view(&tcp()).await["selected"], "private-a");
        if !enabled {
            next.capture(&tcp(), "private-a")
                .await
                .success(Duration::ZERO);
        }
        next.memory.checkpoint(true).await;
        assert_eq!(saved, fs::read_to_string(dir.path().join(CACHE)).unwrap());
    }
    let next = Rig::new(dir.path(), true, 1000).await;
    next.enter(&first).await;
    let restored = next
        .view(&Session {
            destination: SocksAddr::Domain("Private-Site.Example.".into(), 8443),
            ..tcp()
        })
        .await;
    assert_eq!(restored["selected"], "private-b");
    assert_eq!(restored["candidates"][1]["recent"]["restoredFrom"], "cache");
    assert_eq!(next.view(&udp()).await["selected"], "private-a");
    let sibling = Session {
        destination: SocksAddr::Domain("other.example".into(), 443),
        ..tcp()
    };
    assert_eq!(next.view(&sibling).await["selected"], "private-a");
    next.manager.report_alive("private-b", false).await;
    assert_eq!(next.view(&tcp()).await["selected"], "private-a");
    next.manager.report_alive("private-a", false).await;
    assert!(next.view(&tcp()).await["selected"].is_null());
}

#[tokio::test(start_paused = true)]
async fn network_identity_requires_evidence_and_isolates_dns_tun_and_routes() {
    let first = online("192.0.2.1");
    let environment = |snapshot: &NetworkSnapshot, salt| {
        super::environment(snapshot).map(|e| e.key(salt))
    };
    let current = environment(&first, [3; 16]).unwrap();
    assert_ne!(environment(&first, [7; 16]), Some(current));
    let mut changed = first.clone();
    changed.dns = "next".into();
    assert_ne!(environment(&changed, [3; 16]), Some(current));
    changed = first.clone();
    changed.interfaces.push("secondary".into());
    assert_ne!(environment(&changed, [3; 16]), Some(current));
    changed = first.clone();
    changed.route_signatures.push("new primary".into());
    assert_ne!(environment(&changed, [3; 16]), Some(current));
    changed = first.clone();
    changed.tun_candidate_exclusion =
        TunCandidateExclusion::Named("test-tun".into());
    assert_ne!(environment(&changed, [3; 16]), Some(current));
    changed.tun_candidate_exclusion = TunCandidateExclusion::Unidentified;
    assert!(environment(&changed, [3; 16]).is_none());
    for snapshot in [
        NetworkSnapshot::default(),
        online(""),
        online("0.0.0.0"),
        NetworkSnapshot {
            dns: "unavailable:PermissionDenied".into(),
            ..first.clone()
        },
        NetworkSnapshot {
            path_candidates_truncated: 1,
            ..first.clone()
        },
    ] {
        assert!(environment(&snapshot, [3; 16]).is_none());
        let dir = tempfile::tempdir().unwrap();
        let rig = Rig::new(dir.path(), true, 1000).await;
        rig.enter(&snapshot).await;
        rig.penalize(&tcp()).await;
        rig.memory.checkpoint(true).await;
        assert!(!dir.path().join(CACHE).exists());
        rig.enter(&first).await;
        assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
    }
}

#[tokio::test(start_paused = true)]
async fn sampler_gap_and_manual_reset_do_not_leak_unscoped_feedback() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), true, 1000).await;
    let first = online("192.0.2.1");
    rig.enter(&first).await;
    rig.penalize(&tcp()).await;
    rig.memory.interrupt().await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
    rig.penalize(&udp()).await;
    rig.memory.observe_stable(&first).await;
    rig.smart.reset_connection_pool().await.unwrap();
    assert_eq!(rig.view(&tcp()).await["selected"], "private-b");
    assert_eq!(rig.view(&udp()).await["selected"], "private-a");
    rig.memory.reset(Some(&first)).await;
    rig.memory.prepare(&first).await.unwrap().install();
    assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
    rig.memory.checkpoint(true).await;
    let next = Rig::new(dir.path(), true, 1000).await;
    next.enter(&first).await;
    assert_eq!(next.view(&tcp()).await["selected"], "private-a");
}

#[tokio::test(start_paused = true)]
async fn parked_penalty_keeps_its_original_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), false, 1000).await;
    let first = online("192.0.2.1");
    rig.enter(&first).await;
    rig.penalize(&tcp()).await;
    advance(Duration::from_secs(12)).await;
    rig.enter(&online("192.0.2.2")).await;
    advance(Duration::from_secs(18)).await;
    rig.enter(&first).await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
}

#[tokio::test(start_paused = true)]
async fn mature_history_needs_two_fresh_confirmations_and_expires_within_a_day() {
    let first = online("192.0.2.1");
    for (age, samples, expected) in
        [(300, 3, None), (3600, 4, Some(30)), (86400, 4, None)]
    {
        let dir = tempfile::tempdir().unwrap();
        let rig = Rig::new(dir.path(), false, 1000).await;
        rig.enter(&first).await;
        for _ in 0..samples {
            rig.capture(&tcp(), "private-a")
                .await
                .success(Duration::from_millis(30));
        }
        rig.enter(&online("192.0.2.2")).await;
        advance(Duration::from_secs(age)).await;
        rig.enter(&first).await;
        let cold = rig.view(&tcp()).await;
        assert!(cold["previous"].is_null());
        assert!(cold["candidates"][0]["recent"].is_null());
        for i in 0..2 {
            rig.capture(&tcp(), "private-a")
                .await
                .success(Duration::from_millis(30));
            let recent = &rig.view(&tcp()).await["candidates"][0]["recent"];
            assert_eq!(recent["outcomes"], i + 1);
            if expected.is_some() {
                assert_eq!(recent["restoredFrom"], "networkReturn");
                assert_eq!(recent["restoredDelaySamples"], 2);
                assert_eq!(recent["restoredOutcomes"], 0);
            } else {
                assert!(recent.get("restoredFrom").is_none());
            }
            assert_eq!(
                recent["adjustedDialMs"],
                serde_json::json!(if i == 0 { None } else { expected })
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn checkpoints_coalesce_and_shutdown_includes_updates_after_the_write_started()
{
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), true, 1000).await;
    let first = online("192.0.2.1");
    rig.enter(&first).await;
    rig.view(&tcp()).await;
    rig.memory.checkpoint(false).await;
    assert!(!dir.path().join(CACHE).exists());
    rig.penalize(&tcp()).await;
    for _ in 0..20 {
        rig.memory.checkpoint(false).await;
    }
    assert!(rig.memory.bank.lock().await.writer.is_none());
    // Expire the writer's timer alone. Advancing the simulated runtime
    // would put the second batch in the future for a new wall-clock reader.
    rig.memory.bank.lock().await.last_check = Some(Instant::now() - CHECKPOINT);
    rig.memory.checkpoint(false).await;
    assert!(rig.memory.bank.lock().await.writer.is_some());
    rig.penalize(&udp()).await;
    rig.memory.checkpoint(true).await;
    let fresh = Rig::new(dir.path(), true, 1000).await;
    fresh.enter(&first).await;
    assert_eq!(fresh.view(&udp()).await["selected"], "private-b");
    fresh.memory.checkpoint(false).await;
    assert!(fresh.memory.bank.lock().await.writer.is_none());
}

#[tokio::test(start_paused = true)]
async fn failed_write_is_retried_and_does_not_break_live_selection() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), true, 1000).await;
    let first = online("192.0.2.1");
    rig.enter(&first).await;
    rig.penalize(&tcp()).await;
    let path = dir.path().join(CACHE);
    fs::create_dir(&path).unwrap();
    rig.memory.checkpoint(true).await;
    assert!(path.is_dir());
    assert!(rig.memory.bank.lock().await.dirty);
    assert_eq!(
        rig.view(&tcp()).await["learning"]["persistence"],
        "retryPending"
    );
    assert_eq!(rig.view(&tcp()).await["selected"], "private-b");
    fs::remove_dir(&path).unwrap();
    rig.memory.checkpoint(true).await;
    assert!(read(&path).is_ok());
    assert!(!rig.memory.bank.lock().await.dirty);
    assert_eq!(rig.view(&udp()).await["learning"]["persistence"], "enabled");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[tokio::test]
async fn unreadable_oversized_and_unknown_format_files_remain_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join(CACHE);
    let mut newer = serde_json::to_value(SmartStateData::default()).unwrap();
    newer["version"] = Value::from(2);
    for bytes in [
        vec![0; MAX_BYTES as usize + 1],
        b"malformed".to_vec(),
        serde_json::to_vec(&newer).unwrap(),
    ] {
        fs::write(&file, &bytes).unwrap();
        let rig = Rig::new(dir.path(), true, 1000).await;
        rig.enter(&online("192.0.2.1")).await;
        rig.penalize(&tcp()).await;
        rig.memory.checkpoint(true).await;
        assert_eq!(fs::read(&file).unwrap(), bytes);
        assert_eq!(
            rig.view(&tcp()).await["learning"]["persistence"],
            "unavailable"
        );
    }
    #[cfg(unix)]
    {
        let real = dir.path().join("elsewhere");
        fs::rename(&file, &real).unwrap();
        std::os::unix::fs::symlink(&real, &file).unwrap();
        assert!(read(&file).is_err());
        assert!(write(&file, &Default::default()).is_err());
        assert!(file.is_symlink());
    }
}

#[tokio::test]
async fn malformed_or_future_rows_cannot_change_the_route() {
    let dir = tempfile::tempdir().unwrap();
    let first = online("192.0.2.1");
    let rig = Rig::new(dir.path(), true, 1000).await;
    rig.enter(&first).await;
    rig.penalize(&tcp()).await;
    rig.memory.checkpoint(true).await;
    let path = dir.path().join(CACHE);
    let base: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for (key, value) in [
        ("updated", serde_json::json!(u64::MAX)),
        ("failure", serde_json::json!(u64::MAX)),
        ("outcomes", serde_json::json!(vec![false; 11])),
        ("penalty", serde_json::json!(-1)),
        ("penalty", serde_json::json!(1e40)),
        ("index", serde_json::json!(usize::MAX)),
    ] {
        let mut data = base.clone();
        for row in data["rows"].as_array_mut().unwrap() {
            row[key] = value.clone();
        }
        fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
        let next = Rig::new(dir.path(), true, 1000).await;
        next.enter(&first).await;
        assert_eq!(next.view(&tcp()).await["selected"], "private-a", "{key}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_four_most_recent_environments_survive() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), false, 1000).await;
    for octet in 1..=5 {
        rig.enter(&online(&format!("192.0.2.{octet}"))).await;
        rig.penalize(&tcp()).await;
        advance(Duration::from_secs(1)).await;
    }
    rig.enter(&online("192.0.2.1")).await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
    rig.enter(&online("192.0.2.2")).await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-b");
}

#[tokio::test]
async fn smart_does_not_rank_another_networks_probe_latency() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), false, 1000).await;
    rig.enter(&online("192.0.2.1")).await;
    rig.manager
        .report_delay("private-a", true, Some(Duration::from_millis(150)))
        .await;
    rig.manager
        .report_delay("private-b", true, Some(Duration::from_millis(5)))
        .await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-b");
    rig.enter(&online("192.0.2.2")).await;
    let d = rig.view(&tcp()).await;
    assert_eq!(d["selected"], "private-a");
    assert!(d["candidates"][0]["probeDelayMs"].is_null());
    assert_eq!(rig.manager.delay_history("private-a").await.len(), 1);
    rig.manager.report_delay("private-a", false, None).await;
    rig.manager.report_alive("private-b", false).await;
    rig.enter(&online("192.0.2.3")).await;
    assert!(rig.view(&tcp()).await["selected"].is_null());
}

#[tokio::test(start_paused = true)]
async fn busy_provider_cannot_block_network_recovery_or_erase_a_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), true, 1000).await;
    let first = online("192.0.2.1");
    rig.enter(&first).await;
    rig.penalize(&tcp()).await;
    rig.memory.checkpoint(true).await;
    let saved = fs::read(dir.path().join(CACHE)).unwrap();
    rig.enter(&online("192.0.2.2")).await;
    let busy = rig.smart.providers[0].write().await;
    tokio::time::timeout(Duration::from_secs(1), rig.enter(&first))
        .await
        .expect("history import must have one bounded lock budget");
    drop(busy);
    assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
    rig.memory.checkpoint(true).await;
    assert_eq!(fs::read(dir.path().join(CACHE)).unwrap(), saved);
    rig.enter(&first).await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-b");
}

#[tokio::test]
async fn uncertain_network_defers_reading_and_idle_reset_does_not_create_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), true, 1000).await;
    rig.enter(&NetworkSnapshot::default()).await;
    assert!(!rig.memory.bank.lock().await.loaded);
    rig.enter(&online("192.0.2.1")).await;
    rig.memory.reset(Some(&online("192.0.2.1"))).await;
    rig.memory.checkpoint(true).await;
    assert!(!dir.path().join(CACHE).exists());
}

#[tokio::test]
async fn newest_matching_history_wins_when_a_provider_reuses_an_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let first = online("192.0.2.1");
    let rig = Rig::new(dir.path(), true, 1000).await;
    rig.enter(&first).await;
    rig.penalize(&tcp()).await;
    rig.memory.checkpoint(true).await;
    let path = dir.path().join(CACHE);
    let mut data: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let rows = data["rows"].as_array_mut().unwrap();
    for mut row in rows.clone() {
        let earlier = row["updated"].as_u64().unwrap() - 10;
        row["updated"] = earlier.into();
        row["success"] = earlier.into();
        row["failure"] = Value::Null;
        row["outcomes"] = serde_json::json!([true]);
        row["delays"] = serde_json::json!([10]);
        row["penalized"] = false.into();
        row["penalty"] = 0.into();
        rows.push(row);
    }
    fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();
    let next = Rig::new(dir.path(), true, 1000).await;
    next.enter(&first).await;
    assert_eq!(next.view(&tcp()).await["selected"], "private-b");
}

#[tokio::test]
async fn reset_before_first_lane_or_during_a_sampler_gap_forgets_only_this_network()
{
    let dir = tempfile::tempdir().unwrap();
    let first = online("192.0.2.1");
    let other = online("192.0.2.2");
    let rig = Rig::new(dir.path(), true, 1000).await;
    for network in [&first, &other] {
        rig.enter(network).await;
        rig.penalize(&tcp()).await;
    }
    rig.memory.checkpoint(true).await;
    let next = Rig::new(dir.path(), true, 1000).await;
    next.memory.reset(Some(&first)).await;
    next.enter(&first).await;
    assert_eq!(next.view(&tcp()).await["selected"], "private-a");
    next.enter(&other).await;
    assert_eq!(next.view(&tcp()).await["selected"], "private-b");
    next.memory.interrupt().await;
    next.memory.reset(Some(&other)).await;
    next.enter(&other).await;
    assert_eq!(next.view(&tcp()).await["selected"], "private-a");
    next.memory.checkpoint(true).await;
    let last = Rig::new(dir.path(), true, 1000).await;
    for network in [&first, &other] {
        last.enter(network).await;
        assert_eq!(last.view(&tcp()).await["selected"], "private-a");
    }
}

#[tokio::test]
async fn restored_evidence_expires_as_business_samples_replace_it() {
    let dir = tempfile::tempdir().unwrap();
    let network = online("192.0.2.1");
    let rig = Rig::new(dir.path(), true, 1000).await;
    rig.enter(&network).await;
    for _ in 0..6 {
        rig.capture(&tcp(), "private-a")
            .await
            .success(Duration::from_millis(25));
    }
    rig.memory.checkpoint(true).await;
    let fresh = Rig::new(dir.path(), true, 1000).await;
    fresh.enter(&network).await;
    for live in 0..=10 {
        let view = fresh.view(&tcp()).await;
        let recent = &view["candidates"][0]["recent"];
        if live < 10 {
            let held = 6.min(10 - live);
            assert_eq!(recent["restoredFrom"], "cache");
            assert_eq!(recent["restoredOutcomes"], held);
            assert_eq!(recent["restoredDelaySamples"], held);
        } else {
            assert!(recent.get("restoredFrom").is_none());
            assert!(recent.get("restoredOutcomes").is_none());
        }
        fresh
            .capture(&tcp(), "private-a")
            .await
            .success(Duration::from_millis(20));
    }
}

#[tokio::test]
async fn preview_classifies_primary_links_without_exporting_identity() {
    use crate::app::{
        flow::{AddressFamily, InterfaceId, InterfaceKind},
        network::{BindingStatus, DefaultRouteEvidence, PathCandidateObservation},
    };
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), false, 1000).await;
    let mut snapshot = online("192.0.2.1");
    let temporary = serde_json::json!({"environment":"temporary","primaryInterfaceKind":"unknown","persistence":"memoryOnly"});
    assert_eq!(rig.view(&tcp()).await["learning"], temporary);
    let mut candidate = PathCandidateObservation {
        interface: InterfaceId {
            name: "test-private0".into(),
            index: 2,
        },
        interface_kind: InterfaceKind::Wifi,
        family: AddressFamily::Ipv4,
        source_address: "192.0.2.17".parse().unwrap(),
        scope_id: None,
        gateway: Some("192.0.2.1".parse().unwrap()),
        default_route: DefaultRouteEvidence::PrimaryDefaultRoute,
        binding: BindingStatus::Verified,
        binding_error: None,
    };
    snapshot.path_candidates.push(candidate.clone());
    rig.enter(&snapshot).await;
    assert_eq!(
        rig.view(&tcp()).await["learning"],
        serde_json::json!({
            "environment":"identified","primaryInterfaceKind":"wifi","persistence":"disabled"
        })
    );
    rig.penalize(&tcp()).await;
    let mut reclassified = snapshot.clone();
    reclassified.path_candidates[0].interface_kind = InterfaceKind::Unknown;
    assert_eq!(snapshot, reclassified);
    rig.memory.observe_stable(&reclassified).await;
    assert_eq!(
        rig.view(&udp()).await["learning"]["primaryInterfaceKind"],
        "unknown"
    );
    rig.memory.observe_stable(&snapshot).await;
    let current = rig.view(&tcp()).await;
    assert_eq!(current["learning"]["primaryInterfaceKind"], "wifi");
    assert_eq!(current["selected"], "private-b");
    assert!(
        current["candidates"][1]["recent"]
            .get("restoredFrom")
            .is_none()
    );
    candidate.interface_kind = InterfaceKind::Ethernet;
    snapshot.path_candidates.push(candidate);
    rig.enter(&snapshot).await;
    assert_eq!(
        rig.view(&udp()).await["learning"]["primaryInterfaceKind"],
        "unknown"
    );
    snapshot.path_candidates[0].default_route =
        DefaultRouteEvidence::AmbiguousDefaultRoute;
    rig.enter(&snapshot).await;
    assert_eq!(rig.view(&tcp()).await["learning"], temporary);
    assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
}

#[tokio::test]
async fn manual_sample_can_be_newer_than_the_current_lane() {
    let dir = tempfile::tempdir().unwrap();
    let a = online("192.0.2.1");
    let b = online("192.0.2.2");
    let rig = Rig::new(dir.path(), true, 1000).await;
    for network in [&b, &a] {
        rig.enter(network).await;
        rig.penalize(&tcp()).await;
    }
    // /network/reset samples B directly before the observer has left A.
    rig.memory.reset(Some(&b)).await;
    rig.memory.prepare(&b).await.unwrap().install();
    assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
    rig.enter(&a).await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-b");
    rig.memory.checkpoint(true).await;
    let restarted = Rig::new(dir.path(), true, 1000).await;
    restarted.enter(&a).await;
    assert_eq!(restarted.view(&tcp()).await["selected"], "private-b");
    restarted.enter(&b).await;
    assert_eq!(restarted.view(&tcp()).await["selected"], "private-a");
}

#[tokio::test]
async fn reset_without_a_reliable_sample_cannot_erase_other_networks() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), true, 1000).await;
    let first = online("192.0.2.1");
    rig.enter(&first).await;
    rig.penalize(&tcp()).await;
    rig.memory.reset(None).await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-a");
    rig.enter(&first).await;
    assert_eq!(rig.view(&tcp()).await["selected"], "private-b");
}

#[tokio::test(start_paused = true)]
async fn expiring_a_failure_and_resaving_another_site_keeps_the_success_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new(dir.path(), false, 1000).await;
    let a = online("192.0.2.1");
    let b = online("192.0.2.2");
    rig.enter(&a).await;
    for _ in 0..4 {
        rig.capture(&tcp(), "private-a")
            .await
            .success(Duration::from_millis(30));
    }
    advance(Duration::from_secs(1)).await;
    rig.capture(&tcp(), "private-a")
        .await
        .failure(&ErrorKind::ConnectionReset.into());
    rig.enter(&b).await;
    advance(Duration::from_secs(31)).await;
    let other = Session {
        destination: SocksAddr::Domain("other.example".into(), 443),
        ..tcp()
    };
    for _ in 0..2 {
        rig.enter(&a).await;
        let view = rig.view(&tcp()).await;
        let recent = &view["candidates"][0]["recent"];
        assert_eq!(view["previous"], "private-a");
        assert_eq!(recent["restoredDelaySamples"], 4);
        assert_eq!(recent["adjustedDialMs"], 30);
        assert_eq!(recent["failures"], 0);
        rig.capture(&other, "private-a")
            .await
            .success(Duration::from_millis(10));
        rig.enter(&b).await;
    }
    advance(Duration::from_secs(268)).await;
    rig.enter(&a).await;
    let expired = rig.view(&tcp()).await;
    assert!(expired["candidates"][0]["recent"].is_null());
    assert!(expired["previous"].is_null());
}
