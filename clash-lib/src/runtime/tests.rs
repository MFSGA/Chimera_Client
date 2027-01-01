use std::sync::Once;

static INIT: Once = Once::new();

fn fake_ip_startup_config(
    store_fake_ip: bool,
) -> crate::config::internal::InternalConfig {
    crate::Config::Str(format!(
        "ipv6: false\nmode: direct\nmmdb: null\ntun:\n  enable: false\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.0/16\n  nameserver: ['udp://127.0.0.1:9']\n  default-nameserver: ['udp://127.0.0.1:9']\nprofile:\n  store-selected: false\n  store-fake-ip: {store_fake_ip}\n"
    ))
    .try_parse()
    .unwrap()
}

fn normal_dns_startup_config(
    store_fake_ip: bool,
) -> crate::config::internal::InternalConfig {
    crate::Config::Str(format!(
        "ipv6: false\nmode: direct\nmmdb: null\ntun:\n  enable: false\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: normal\n  nameserver: ['udp://127.0.0.1:9']\n  default-nameserver: ['udp://127.0.0.1:9']\nprofile:\n  store-selected: false\n  store-fake-ip: {store_fake_ip}\n"
    ))
    .try_parse()
    .unwrap()
}

pub fn initialize() {
    INIT.call_once(crate::setup_default_crypto_provider);
}

#[tokio::test]
async fn control_task_completion_is_observed_without_a_shutdown_signal() {
    let token = tokio_util::sync::CancellationToken::new();
    let mut control = tokio::spawn(async { 7_u8 });
    let exit = super::wait_for_control_or_shutdown(
        &mut control,
        &token,
        std::future::pending(),
    )
    .await;

    assert!(matches!(exit, super::RuntimeExit::Control(Ok(7))));
    assert!(!token.is_cancelled());
}

#[tokio::test]
async fn panic_in_control_loop_becomes_a_cleanup_error() {
    let result = super::catch_control_panic(async {
        std::panic::panic_any("injected control task failure");
        #[allow(unreachable_code)]
        Ok(())
    })
    .await;

    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("control task panicked")
    );
}

#[tokio::test]
async fn cancellation_interrupts_control_task_supervision() {
    let token = tokio_util::sync::CancellationToken::new();
    let mut control = tokio::spawn(std::future::pending::<()>());
    token.cancel();
    let exit = super::wait_for_control_or_shutdown(
        &mut control,
        &token,
        std::future::pending(),
    )
    .await;

    assert!(matches!(exit, super::RuntimeExit::Cancelled));
    control.abort();
    let _ = control.await;
}

#[tokio::test]
async fn fake_ip_mapping_survives_reload_candidate_with_default_ephemeral_store() {
    use crate::app::dns::fakeip::{FileStore, IpFamily, Store};
    use std::time::Duration;

    initialize();
    let cwd = tempfile::tempdir().unwrap();
    std::fs::write(
        cwd.path().join("cache.db"),
        "ip_to_host:\n  198.18.0.2: stale.example\nhost_to_ip:\n  stale.example: 198.18.0.2\n",
    )
    .unwrap();
    let config = |store_fake_ip: bool| {
        crate::Config::Str(format!(
            "ipv6: false\nmode: direct\nmmdb: null\ntun:\n  enable: false\ndns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.0/16\n  nameserver: ['udp://127.0.0.1:9']\n  default-nameserver: ['udp://127.0.0.1:9']\nprofile:\n  store-fake-ip: {store_fake_ip}\n"
        ))
        .try_parse()
        .unwrap()
    };

    let active =
        super::create_components(cwd.path().to_path_buf(), config(false), false)
            .await
            .expect("active fake-IP runtime should initialize");
    assert!(!active.store_fake_ip);

    let ip = "198.18.0.2".parse().unwrap();
    let mut active_store =
        FileStore::with_persistence(active.cache_store.clone(), false);
    assert_eq!(
        active_store.get_by_ip(ip).await,
        None,
        "default store_fake_ip=false must not load persisted mappings"
    );
    assert!(
        active_store
            .try_assign(ip, "reload.example", IpFamily::V4, Duration::from_secs(60),)
            .await
    );
    assert_eq!(
        active.cache_store.get_fake_ip("198.18.0.2").await,
        None,
        "volatile reassignment must remove the stale persisted owner without persisting the new owner"
    );

    let candidate = super::factory::create_components_with_cache_store(
        cwd.path().to_path_buf(),
        config(true),
        false,
        Some(active.cache_store.clone()),
    )
    .await
    .expect("reload candidate should reuse the active cache state");
    assert!(candidate.store_fake_ip);
    let mut candidate_store =
        FileStore::with_persistence(candidate.cache_store.clone(), true);
    assert_eq!(
        candidate_store.get_by_ip(ip).await.as_deref(),
        Some("reload.example"),
        "candidate resolver must reverse-map an address allocated by the active runtime"
    );
    assert_eq!(
        candidate.cache_store.get_fake_ip("reload.example").await,
        None,
        "candidate must not change persisted state before commit"
    );

    candidate
        .cache_store
        .activate_fake_ip_persistence(candidate.store_fake_ip)
        .await;
    candidate.cache_store.activate_store_selected();
    candidate.cache_store.activate_reload_candidate();
    assert_eq!(
        candidate
            .cache_store
            .get_fake_ip("reload.example")
            .await
            .as_deref(),
        Some("198.18.0.2"),
        "commit should mirror the shared mappings when persistence is enabled"
    );
}

#[tokio::test]
async fn startup_rejects_unexpired_persisted_fake_ip_outside_current_pool() {
    initialize();
    let cwd = tempfile::tempdir().unwrap();
    std::fs::write(
        cwd.path().join("cache.db"),
        "ip_to_host:\n  198.19.0.2: old.example\nhost_to_ip:\n  old.example: 198.19.0.2\nfake_ip_lease_until_ms:\n  198.19.0.2: 4102444800000\n",
    )
    .unwrap();
    let error = match super::create_components(
        cwd.path().to_path_buf(),
        fake_ip_startup_config(true),
        false,
    )
    .await
    {
        Err(error) => error,
        Ok(_) => panic!(
            "startup must reject a live persisted mapping outside the configured pool"
        ),
    };
    assert!(
        error
            .to_string()
            .contains("unexpired or legacy mapping outside the current pool"),
        "unexpected startup error: {error}"
    );
}

#[tokio::test]
async fn startup_allows_expired_persisted_fake_ip_outside_current_pool() {
    initialize();
    let cwd = tempfile::tempdir().unwrap();
    std::fs::write(
        cwd.path().join("cache.db"),
        "ip_to_host:\n  198.19.0.2: expired.example\nhost_to_ip:\n  expired.example: 198.19.0.2\nfake_ip_lease_until_ms:\n  198.19.0.2: 1\n",
    )
    .unwrap();
    let components = super::create_components(
        cwd.path().to_path_buf(),
        fake_ip_startup_config(true),
        false,
    )
    .await
    .expect("an expired mapping should not prevent startup with a new pool");
    assert!(components.fake_ip_settings.is_some());
}

#[tokio::test]
async fn startup_rejects_legacy_fake_ip_without_lease_outside_pool() {
    initialize();
    let cwd = tempfile::tempdir().unwrap();
    std::fs::write(
        cwd.path().join("cache.db"),
        "ip_to_host:\n  198.19.0.2: legacy.example\nhost_to_ip:\n  legacy.example: 198.19.0.2\n",
    )
    .unwrap();

    let error = match super::create_components(
        cwd.path().to_path_buf(),
        fake_ip_startup_config(true),
        false,
    )
    .await
    {
        Err(error) => error.to_string(),
        Ok(_) => panic!(
            "a legacy mapping without a lease must be treated as potentially live"
        ),
    };
    assert!(error.contains("unexpired or legacy mapping outside the current pool"));
}

#[tokio::test]
async fn startup_ignores_persisted_fake_ip_when_persistence_is_disabled() {
    initialize();
    let cwd = tempfile::tempdir().unwrap();
    std::fs::write(
        cwd.path().join("cache.db"),
        "ip_to_host:\n  198.19.0.2: old.example\nhost_to_ip:\n  old.example: 198.19.0.2\nfake_ip_lease_until_ms:\n  198.19.0.2: 4102444800000\n",
    )
    .unwrap();

    let components = super::create_components(
        cwd.path().to_path_buf(),
        fake_ip_startup_config(false),
        false,
    )
    .await
    .expect("disabled persistence must ignore old on-disk Fake-IP mappings");
    assert!(components.fake_ip_settings.is_some());
    assert!(!components.store_fake_ip);
}

#[tokio::test]
async fn candidate_rejects_unloaded_legacy_fake_ip_outside_current_pool() {
    initialize();
    let cwd = tempfile::tempdir().unwrap();
    std::fs::write(
        cwd.path().join("cache.db"),
        "ip_to_host:\n  198.19.0.2: legacy.example\nhost_to_ip:\n  legacy.example: 198.19.0.2\n",
    )
    .unwrap();

    let active = super::create_components(
        cwd.path().to_path_buf(),
        fake_ip_startup_config(false),
        false,
    )
    .await
    .expect("non-persistent startup should ignore legacy disk mappings");
    assert!(!active.cache_store.fake_ip_persistence_enabled());

    let error = match super::factory::create_components_with_cache_store(
        cwd.path().to_path_buf(),
        fake_ip_startup_config(true),
        false,
        Some(active.cache_store.clone()),
    )
    .await
    {
        Err(error) => error.to_string(),
        Ok(_) => panic!(
            "enabling persistence must reject an incompatible legacy disk mapping"
        ),
    };
    assert!(error.contains("unexpired or legacy mapping outside the current pool"));
    assert!(
        !active.cache_store.fake_ip_persistence_enabled(),
        "rejected candidate must not change active persistence settings"
    );
}

#[tokio::test]
async fn candidate_keeps_unloaded_legacy_fake_ip_inside_current_pool() {
    initialize();
    let cwd = tempfile::tempdir().unwrap();
    std::fs::write(
        cwd.path().join("cache.db"),
        "ip_to_host:\n  198.18.0.20: legacy.example\nhost_to_ip:\n  legacy.example: 198.18.0.20\n",
    )
    .unwrap();

    let active = super::create_components(
        cwd.path().to_path_buf(),
        fake_ip_startup_config(false),
        false,
    )
    .await
    .expect("non-persistent startup should ignore legacy disk mappings");
    let candidate = super::factory::create_components_with_cache_store(
        cwd.path().to_path_buf(),
        fake_ip_startup_config(true),
        false,
        Some(active.cache_store.clone()),
    )
    .await
    .expect("a compatible legacy mapping should allow persistence to be enabled");
    assert!(!candidate.cache_store.fake_ip_persistence_enabled());

    candidate
        .cache_store
        .activate_fake_ip_persistence(true)
        .await;
    assert!(candidate.cache_store.fake_ip_persistence_enabled());
    assert_eq!(
        candidate
            .cache_store
            .get_fake_ip("legacy.example")
            .await
            .as_deref(),
        Some("198.18.0.20"),
        "an in-pool legacy mapping should remain available after persistence is enabled"
    );
}

#[tokio::test]
async fn non_fake_ip_reload_does_not_mark_unloaded_cache_as_validated() {
    initialize();
    let cwd = tempfile::tempdir().unwrap();
    std::fs::write(
        cwd.path().join("cache.db"),
        "ip_to_host:\n  198.19.0.2: legacy.example\nhost_to_ip:\n  legacy.example: 198.19.0.2\n",
    )
    .unwrap();

    let active = super::create_components(
        cwd.path().to_path_buf(),
        normal_dns_startup_config(false),
        false,
    )
    .await
    .expect("normal DNS startup must not load Fake-IP state");
    assert!(!active.cache_store.persisted_fake_ip_state_loaded());

    let persistence_candidate = super::factory::create_components_with_cache_store(
        cwd.path().to_path_buf(),
        normal_dns_startup_config(true),
        false,
        Some(active.cache_store.clone()),
    )
    .await
    .expect("enabling persistence without Fake-IP should not affect normal DNS");
    persistence_candidate
        .cache_store
        .activate_fake_ip_persistence(true)
        .await;
    persistence_candidate
        .cache_store
        .activate_reload_candidate();
    assert!(
        persistence_candidate
            .cache_store
            .fake_ip_persistence_enabled()
    );
    assert!(
        !persistence_candidate
            .cache_store
            .persisted_fake_ip_state_loaded(),
        "enabling disk writes must not mark ignored mappings as loaded or validated"
    );

    let fake_ip_candidate = super::factory::create_components_with_cache_store(
        cwd.path().to_path_buf(),
        fake_ip_startup_config(true),
        false,
        Some(persistence_candidate.cache_store.clone()),
    )
    .await;
    assert!(
        matches!(fake_ip_candidate, Err(crate::Error::InvalidConfig(message))
            if message.contains("unexpired or legacy mapping outside the current pool")),
        "a later Fake-IP candidate must validate the still-unloaded persisted mapping"
    );
}

#[test]
fn reload_rejects_fake_ip_settings_that_invalidate_active_ranges() {
    let mut disabled = fake_ip_startup_config(false).dns;
    disabled.enable = false;
    assert!(super::components::FakeIpRuntimeSettings::from_dns(&disabled).is_none());

    let current = super::components::FakeIpRuntimeSettings {
        range: "198.18.0.0/16".parse().unwrap(),
        range6: Some("fd00::/120".parse().unwrap()),
        reserved_ips: vec!["198.18.0.1".parse().unwrap()],
    };

    assert!(
        super::lifecycle::validate_fake_ip_reload_settings(
            Some(&current),
            Some(&current),
        )
        .is_ok()
    );

    let changed_range = super::components::FakeIpRuntimeSettings {
        range: "198.19.0.0/16".parse().unwrap(),
        ..current.clone()
    };
    let changed_range_error = super::lifecycle::validate_fake_ip_reload_settings(
        Some(&current),
        Some(&changed_range),
    )
    .unwrap_err()
    .to_string();
    assert!(
        changed_range_error
            .contains("wait for issued Fake-IP TTLs/leases to expire")
    );
    assert!(changed_range_error.contains("clear client DNS caches"));

    let changed_reservations = super::components::FakeIpRuntimeSettings {
        reserved_ips: vec!["198.18.0.2".parse().unwrap()],
        ..current
    };
    assert!(
        super::lifecycle::validate_fake_ip_reload_settings(
            Some(&current),
            Some(&changed_reservations),
        )
        .is_err()
    );
    assert!(
        super::lifecycle::validate_fake_ip_reload_settings(Some(&current), None)
            .is_err(),
        "disabling Fake-IP also invalidates mappings held by active clients"
    );
    assert!(
        super::lifecycle::validate_fake_ip_reload_settings(None, Some(&current))
            .is_ok()
    );
}

#[tokio::test]
async fn recovery_restarts_on_the_latest_network_sample_before_reporting_success() {
    use super::NetworkRecoveryRequest;
    use super::recover_to_latest_environment;
    use crate::app::{
        network::{NetworkPath, NetworkSample, NetworkSnapshot},
        runtime_state::{ComponentResult, Lifecycle, RecoveryCause, RecoveryReport},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::{Notify, watch};

    let path = |interface: &str, address: &str| NetworkSnapshot {
        ipv4: Some(NetworkPath {
            interface: interface.into(),
            index: if interface == "en0" { 1 } else { 2 },
            gateway: "192.0.2.1".into(),
            addresses: vec![address.into()],
        }),
        ..Default::default()
    };
    let old = path("en0", "192.0.2.2");
    let in_flight = path("en1", "192.0.2.3");
    let newest = path("en1", "192.0.2.4");
    let mut observer = crate::app::network::NetworkObserver::default();
    observer.applied(old);
    let mut state = crate::app::network::NetworkStatus::default();
    state.lifecycle(Lifecycle::Running, "testReady");
    let status = Arc::new(tokio::sync::RwLock::new(state));
    let (sample_tx, mut samples) = watch::channel(None);
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let recover = {
        let entered = entered.clone();
        let release = release.clone();
        let calls = calls.clone();
        move |_snapshot: Option<NetworkSnapshot>, _path_changed: bool| {
            let attempt = calls.fetch_add(1, Ordering::Relaxed);
            let entered = entered.clone();
            let release = release.clone();
            async move {
                if attempt == 0 {
                    entered.notify_one();
                    release.notified().await;
                }
                RecoveryReport {
                    interface: ComponentResult::refreshed(0),
                    dns: ComponentResult::refreshed(1),
                    pools: ComponentResult::refreshed(1),
                    observation_error: None,
                    offline: false,
                }
            }
        }
    };
    let worker_status = status.clone();
    let worker = tokio::spawn(async move {
        recover_to_latest_environment(
            &mut observer,
            &worker_status,
            NetworkRecoveryRequest {
                snapshot: Some(in_flight),
                path_changed: true,
                cause: RecoveryCause::NetworkChanged,
                observation_error: None,
            },
            Some(&mut samples),
            None,
            recover,
        )
        .await
    });

    tokio::time::timeout(std::time::Duration::from_secs(2), entered.notified())
        .await
        .expect("first recovery attempt did not start");
    sample_tx.send_replace(Some(NetworkSample {
        sequence: 7,
        sampled_at: tokio::time::Instant::now(),
        result: Ok(newest),
    }));
    release.notify_one();

    worker.await.unwrap().unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    let state = status.read().await;
    assert_eq!(
        state.phase(),
        crate::app::runtime_state::NetworkPhase::AwaitingTraffic
    );
    let json = serde_json::to_value(&*state).unwrap();
    assert_eq!(json["networkVersion"], 2);
    assert_eq!(json["lastSampleSequence"], 7);
    assert_eq!(json["operationHistory"][0]["outcome"], "superseded");
    assert_eq!(json["lastOperation"]["token"]["networkVersion"], 2);
}

#[tokio::test]
async fn repeated_network_changes_during_recovery_fail_with_a_bounded_retry() {
    use super::NetworkRecoveryRequest;
    use super::recover_to_latest_environment;
    use crate::app::{
        network::{NetworkPath, NetworkSample, NetworkSnapshot},
        runtime_state::{ComponentResult, Lifecycle, RecoveryCause, RecoveryReport},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::watch;

    let path = |interface: &str, index: u32, address: &str| NetworkSnapshot {
        ipv4: Some(NetworkPath {
            interface: interface.into(),
            index,
            gateway: "192.0.2.1".into(),
            addresses: vec![address.into()],
        }),
        ..Default::default()
    };
    let mut observer = crate::app::network::NetworkObserver::default();
    observer.applied(path("en0", 1, "192.0.2.2"));
    let mut state = crate::app::network::NetworkStatus::default();
    state.lifecycle(Lifecycle::Running, "testReady");
    let status = Arc::new(tokio::sync::RwLock::new(state));
    let (sample_tx, mut samples) = watch::channel(None);
    let attempts = Arc::new(AtomicUsize::new(0));
    let recover = {
        let attempts = attempts.clone();
        move |_snapshot: Option<NetworkSnapshot>, _path_changed: bool| {
            let attempt = attempts.fetch_add(1, Ordering::Relaxed);
            let tx = sample_tx.clone();
            async move {
                let next = if attempt == 0 {
                    path("en1", 2, "192.0.2.3")
                } else {
                    path("en2", 3, "192.0.2.4")
                };
                tx.send_replace(Some(NetworkSample {
                    sequence: attempt as u64 + 1,
                    sampled_at: tokio::time::Instant::now(),
                    result: Ok(next),
                }));
                RecoveryReport {
                    interface: ComponentResult::refreshed(0),
                    dns: ComponentResult::refreshed(1),
                    pools: ComponentResult::refreshed(1),
                    observation_error: None,
                    offline: false,
                }
            }
        }
    };
    let error = recover_to_latest_environment(
        &mut observer,
        &status,
        NetworkRecoveryRequest {
            snapshot: Some(path("en1", 4, "192.0.2.5")),
            path_changed: true,
            cause: RecoveryCause::NetworkChanged,
            observation_error: None,
        },
        Some(&mut samples),
        None,
        recover,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("changed repeatedly"));
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    let state = status.read().await;
    assert_eq!(
        state.phase(),
        crate::app::runtime_state::NetworkPhase::Degraded
    );
    let json = serde_json::to_value(&*state).unwrap();
    assert!(
        json["lastError"]
            .as_str()
            .unwrap()
            .contains("changed repeatedly")
    );
}

#[tokio::test]
async fn smart_history_follows_successfully_applied_networks_and_profile() {
    use crate::{
        app::{
            network::{
                NetworkObserver, NetworkPath, NetworkSnapshot, NetworkStatus,
            },
            runtime_state::Lifecycle,
        },
        proxy::group::selector::PinnedOutbound,
        session::{Session, SocksAddr},
    };

    initialize();
    let cwd = tempfile::tempdir().unwrap();
    let primary = NetworkSnapshot {
        ipv4: Some(NetworkPath {
            interface: "example0".into(),
            index: 2,
            gateway: "192.0.2.1".into(),
            addresses: vec!["192.0.2.2".into()],
        }),
        dns: "first".into(),
        ..Default::default()
    };
    let other = NetworkSnapshot {
        dns: "second".into(),
        ..primary.clone()
    };
    let session = Session {
        destination: SocksAddr::Domain("target.example".into(), 443),
        ..Default::default()
    };
    for (train, enabled) in [(true, true), (false, false), (false, true)] {
        let config = crate::Config::Str(format!(
            r#"
mmdb: null
profile:
  store-selected: false
  store-smart-stats: {enabled}
proxies:
  - {{name: A, type: socks5, server: 192.0.2.10, port: 1080}}
  - {{name: B, type: socks5, server: 192.0.2.11, port: 1080}}
proxy-groups:
  - {{name: SMART, type: smart, proxies: [A,B], interval: 0}}
rules:
  - MATCH,SMART
"#
        ))
        .try_parse()
        .unwrap();
        let mut components =
            super::create_components(cwd.path().to_path_buf(), config, false)
                .await
                .unwrap();
        let smart = components.smart.as_ref().unwrap();
        let root = components
            .dispatcher
            .routing
            .outbound_manager
            .get_outbound("SMART")
            .await
            .unwrap();
        let pin = || PinnedOutbound::capture(root.clone(), &session);
        let mut observer = NetworkObserver::default();
        let mut state = NetworkStatus::default();
        state.lifecycle(Lifecycle::Running, "testReady");
        let status = tokio::sync::RwLock::new(state);
        let (_sender, mut samples) = tokio::sync::watch::channel(None);
        assert_eq!(pin().await.unwrap().handler.name(), "A");
        components
            .apply_network_observation(
                &mut observer,
                &status,
                primary.clone(),
                None,
                &mut samples,
            )
            .await;
        assert!(observer.is_stable(&primary));
        if train {
            for _ in 0..2 {
                let selected = pin().await.unwrap();
                assert_eq!(selected.handler.name(), "A");
                selected
                    .feedback
                    .failure(&std::io::ErrorKind::ConnectionReset.into());
            }
        }
        let expected = if enabled { "B" } else { "A" };
        assert_eq!(pin().await.unwrap().handler.name(), expected);
        components
            .apply_network_observation(
                &mut observer,
                &status,
                other.clone(),
                None,
                &mut samples,
            )
            .await;
        assert!(observer.is_stable(&other));
        assert_eq!(pin().await.unwrap().handler.name(), "A");
        let mut failing = crate::app::dns::MockClashResolver::new();
        failing
            .expect_reset_transports()
            .returning(|| Err(anyhow::anyhow!("test DNS recovery failure")));
        let original = std::mem::replace(
            &mut components.dns_resolver,
            std::sync::Arc::new(failing),
        );
        components
            .apply_network_observation(
                &mut observer,
                &status,
                primary.clone(),
                None,
                &mut samples,
            )
            .await;
        assert!(!observer.is_stable(&primary));
        assert_eq!(pin().await.unwrap().handler.name(), "A");
        components.dns_resolver = original;
        // A new sample bypasses retry backoff. Install only after recovery.
        for snapshot in [other.clone(), primary.clone()] {
            components
                .apply_network_observation(
                    &mut observer,
                    &status,
                    snapshot,
                    None,
                    &mut samples,
                )
                .await;
        }
        assert!(observer.is_stable(&primary));
        assert_eq!(pin().await.unwrap().handler.name(), expected);
        smart.checkpoint(true).await;
        components.stop_all_and_join(true).await;
    }
}

#[tokio::test]
async fn unchanged_snapshot_does_not_clear_failed_manual_recovery() {
    initialize();
    let cwd = tempfile::tempdir().unwrap();
    let config = crate::Config::Str(
        "mode: direct\nmmdb: null\ntun:\n  enable: false\n".into(),
    )
    .try_parse()
    .unwrap();
    let mut components =
        super::create_components(cwd.path().to_path_buf(), config, false)
            .await
            .unwrap();
    let mut dns = crate::app::dns::MockClashResolver::new();
    dns.expect_reset_transports()
        .returning(|| Err(anyhow::anyhow!("injected DNS recovery failure")));
    components.dns_resolver = std::sync::Arc::new(dns);
    let snapshot = crate::app::network::NetworkSnapshot {
        ipv4: Some(crate::app::network::NetworkPath {
            interface: "test".into(),
            index: 1,
            gateway: "192.0.2.1".into(),
            addresses: vec!["192.0.2.2".into()],
        }),
        ..Default::default()
    };
    let mut observer = crate::app::network::NetworkObserver::default();
    observer.applied(snapshot.clone());
    let mut status = crate::app::network::NetworkStatus::default();
    status.lifecycle(crate::app::runtime_state::Lifecycle::Running, "testReady");
    let status = tokio::sync::RwLock::new(status);
    let error = components
        .perform_network_recovery(
            &mut observer,
            &status,
            super::NetworkRecoveryRequest {
                snapshot: Some(snapshot.clone()),
                path_changed: true,
                cause: crate::app::runtime_state::RecoveryCause::ManualReset,
                observation_error: None,
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("injected DNS recovery failure"));
    let (_samples_tx, mut samples) = tokio::sync::watch::channel(None);
    components
        .apply_network_observation(
            &mut observer,
            &status,
            snapshot,
            None,
            &mut samples,
        )
        .await;
    assert_eq!(
        status.read().await.phase(),
        crate::app::runtime_state::NetworkPhase::Degraded
    );
    assert!(
        serde_json::to_value(&*status.read().await).unwrap()["lastError"]
            .as_str()
            .unwrap()
            .contains("injected DNS recovery failure")
    );
}

fn cold_start_controller(
    components: &super::components::RuntimeComponents,
    status: &std::sync::Arc<tokio::sync::RwLock<crate::app::network::NetworkStatus>>,
    cwd: &std::path::Path,
    config: crate::config::internal::config::Controller,
    shutdown: &tokio_util::sync::CancellationToken,
) -> std::sync::Arc<crate::app::api::ApiRunner> {
    let state = crate::GlobalState {
        log_level: crate::config::def::LogLevel::Info,
        dns_listener: components.dns_listener.clone(),
        reload_tx: tokio::sync::mpsc::channel(1).0,
        network_reset_tx: tokio::sync::mpsc::channel(1).0,
        network_status: status.clone(),
        cwd: cwd.to_string_lossy().into_owned(),
        config_path: None,
    };
    components.api_listener(
        config,
        tokio::sync::broadcast::channel(1).0,
        std::sync::Arc::new(tokio::sync::Mutex::new(state)),
        cwd,
        shutdown.child_token(),
    )
}

#[tokio::test]
async fn cold_start_applies_first_network_sample_before_accepting_flows() {
    use crate::app::{
        network::{NetworkPath, NetworkSample, NetworkSnapshot, NetworkStatus},
        runtime_state::NetworkPhase,
    };
    use crate::runner::Runner;
    use std::{sync::Arc, time::Duration};

    initialize();
    let cwd = tempfile::tempdir().unwrap();
    // A listener started before sampling would try to bind this reserved port.
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reserved.local_addr().unwrap();
    let config = crate::Config::Str(format!(
        "socks-port: {}\nbind-address: 127.0.0.1\nmode: direct\nmmdb: null\n",
        addr.port()
    ))
    .try_parse()
    .unwrap();
    let components =
        super::create_components(cwd.path().to_path_buf(), config, false)
            .await
            .unwrap();
    let status = Arc::new(tokio::sync::RwLock::new(NetworkStatus::default()));
    let manager = &components.dispatcher.routing.outbound_manager;
    manager.attach_network_status(status.clone()).await;
    let shutdown = tokio_util::sync::CancellationToken::new();
    let api = cold_start_controller(
        &components,
        &status,
        cwd.path(),
        Default::default(),
        &shutdown,
    );
    let snapshot = NetworkSnapshot {
        ipv4: Some(NetworkPath {
            interface: "test".into(),
            index: 1,
            gateway: "192.0.2.1".into(),
            addresses: vec!["192.0.2.2".into()],
        }),
        ..Default::default()
    };
    let (tx, mut samples) = tokio::sync::watch::channel(None);
    let mut observer = {
        let startup =
            components.start_initial(&api, &status, Some(&mut samples), &shutdown);
        tokio::pin!(startup);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut startup)
                .await
                .is_err(),
            "listeners became ready before the first network observation"
        );
        drop(reserved);
        tx.send_replace(Some(NetworkSample {
            sequence: 1,
            sampled_at: tokio::time::Instant::now(),
            result: Ok(snapshot.clone()),
        }));
        tokio::time::timeout(Duration::from_secs(3), startup)
            .await
            .unwrap()
            .unwrap()
    };
    assert!(observer.is_stable(&snapshot));
    assert!(!samples.has_changed().unwrap());
    assert_eq!(status.read().await.phase(), NetworkPhase::AwaitingTraffic);
    assert_eq!(
        serde_json::to_value(&*status.read().await).unwrap()["application"]["phase"],
        "running"
    );
    let client = tokio::net::TcpStream::connect(addr).await.unwrap();
    assert!(
        manager
            .get_outbound_for_new_flow("DIRECT")
            .await
            .unwrap()
            .is_some()
    );
    for (sequence, expected_generation) in [(2, 1), (3, 2)] {
        let mut next = snapshot.clone();
        if sequence == 3 {
            next.ipv4.as_mut().unwrap().interface = "other".into();
        }
        tx.send_replace(Some(NetworkSample {
            sequence,
            sampled_at: tokio::time::Instant::now(),
            result: Ok(next),
        }));
        components
            .apply_pending_network_sample(&mut observer, &status, &mut samples)
            .await;
        let state = serde_json::to_value(&*status.read().await).unwrap();
        assert_eq!(state["generation"], expected_generation);
        assert_eq!(state["lastSampleSequence"], sequence);
    }
    drop(client);
    api.shutdown();
    api.join().await.unwrap();
    components.stop_all_and_join(true).await;
}

#[tokio::test]
async fn cold_start_defers_controller_patch_and_can_cancel_before_listeners() {
    use crate::{
        app::network::{NetworkSample, NetworkSnapshot, NetworkStatus},
        runner::Runner,
    };
    use std::{net::TcpListener, sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::timeout,
    };

    initialize();
    for cancel in [true, false] {
        let cwd = tempfile::tempdir().unwrap();
        let reserve = || TcpListener::bind("127.0.0.1:0").unwrap();
        let (api_port, original, replacement) = (reserve(), reserve(), reserve());
        let addr = api_port.local_addr().unwrap();
        let new_addr = replacement.local_addr().unwrap();
        let config = crate::Config::Str(format!(
            "bind-address: 127.0.0.1\nsocks-port: {}\nexternal-controller: {addr}\nmode: direct\nmmdb: null\n",
            original.local_addr().unwrap().port()
        )).try_parse().unwrap();
        let controller = config.general.controller.clone();
        let components =
            super::create_components(cwd.path().to_path_buf(), config, false)
                .await
                .unwrap();
        let status = Arc::new(tokio::sync::RwLock::new(NetworkStatus::default()));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let api = cold_start_controller(
            &components,
            &status,
            cwd.path(),
            controller,
            &shutdown,
        );
        let (tx, mut samples) = tokio::sync::watch::channel(None);
        drop((api_port, original, replacement));
        let startup =
            components.start_initial(&api, &status, Some(&mut samples), &shutdown);
        let patch = async {
            let mut stream = loop {
                match TcpStream::connect(addr).await {
                    Ok(stream) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        tokio::task::yield_now().await
                    }
                    Err(e) => panic!("controller connect failed: {e}"),
                }
            };
            let body = format!(r#"{{"socks-port":{}}}"#, new_addr.port());
            let request = format!(
                "PATCH /configs HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            assert!(
                timeout(
                    Duration::from_millis(50),
                    stream.read_to_string(&mut response)
                )
                .await
                .is_err()
            );
            assert!(response.is_empty());
            assert!(TcpStream::connect(new_addr).await.is_err());
            if cancel {
                shutdown.cancel();
            } else {
                tx.send_replace(Some(NetworkSample {
                    sequence: 1,
                    sampled_at: tokio::time::Instant::now(),
                    result: Ok(NetworkSnapshot::default()),
                }));
                stream.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 202"), "{response}");
                TcpStream::connect(new_addr).await.unwrap();
            }
        };
        let (started, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(startup, patch)
        })
        .await
        .expect("startup or pending PATCH hung");
        api.shutdown();
        api.join().await.unwrap();
        if cancel {
            assert!(
                matches!(started,Err(crate::Error::Operation(ref message)) if message=="runtime startup cancelled")
            );
            #[cfg(feature = "tun")]
            assert!(
                !components.tun_runner.runtime.is_stopped(),
                "unstarted TUN runner was shut down"
            );
        } else {
            started.unwrap();
            components.stop_all_and_join(true).await;
        }
    }
}

#[tokio::test]
async fn cold_start_tolerates_failed_offline_and_unsupported_observation() {
    use crate::app::{
        network::{NetworkSample, NetworkSnapshot, NetworkStatus},
        runtime_state::NetworkPhase,
    };
    use crate::runner::Runner;

    initialize();
    for (result, expected) in [
        (Some(Err("sample timeout".into())), NetworkPhase::Degraded),
        (
            Some(Ok(NetworkSnapshot::default())),
            NetworkPhase::WaitingForNetwork,
        ),
        (None, NetworkStatus::default().phase()),
    ] {
        let cwd = tempfile::tempdir().unwrap();
        let config = crate::Config::Str("mode: direct\nmmdb: null\n".into())
            .try_parse()
            .unwrap();
        let components =
            super::create_components(cwd.path().to_path_buf(), config, false)
                .await
                .unwrap();
        let status =
            std::sync::Arc::new(tokio::sync::RwLock::new(NetworkStatus::default()));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let api = cold_start_controller(
            &components,
            &status,
            cwd.path(),
            Default::default(),
            &shutdown,
        );
        let (tx, mut samples) = tokio::sync::watch::channel(None);
        let input = result.map(|result| {
            tx.send_replace(Some(NetworkSample {
                sequence: 1,
                sampled_at: tokio::time::Instant::now(),
                result,
            }));
            &mut samples
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            components.start_initial(&api, &status, input, &shutdown),
        )
        .await
        .expect("startup must not wait for connectivity")
        .unwrap();
        assert_eq!(status.read().await.phase(), expected);
        api.shutdown();
        api.join().await.unwrap();
        components.stop_all_and_join(true).await;
    }
}

#[tokio::test]
async fn automatic_network_observations_recover_and_deduplicate_without_reset_api() {
    initialize();
    let cwd = tempfile::tempdir().unwrap();
    let config = crate::Config::Str(
        "mode: direct\nmmdb: null\ntun:\n  enable: false\n".into(),
    )
    .try_parse()
    .unwrap();
    let mut components =
        super::create_components(cwd.path().to_path_buf(), config, false)
            .await
            .unwrap();
    let resets = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut dns = crate::app::dns::MockClashResolver::new();
    let count = resets.clone();
    dns.expect_reset_transports().returning(move || {
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(1)
    });
    components.dns_resolver = std::sync::Arc::new(dns);
    let mut observer = crate::app::network::NetworkObserver::default();
    let mut state = crate::app::network::NetworkStatus::default();
    state.lifecycle(crate::app::runtime_state::Lifecycle::Running, "testReady");
    let status = tokio::sync::RwLock::new(state);
    let (_samples_tx, mut samples) = tokio::sync::watch::channel(None);
    for round in 0..20 {
        let snapshot = crate::app::network::NetworkSnapshot {
            ipv4: Some(crate::app::network::NetworkPath {
                interface: format!("test{}", round % 2),
                index: round + 1,
                gateway: "192.0.2.1".into(),
                addresses: vec![format!("192.0.2.{}", round + 2)],
            }),
            ..Default::default()
        };
        components
            .apply_network_observation(
                &mut observer,
                &status,
                snapshot.clone(),
                None,
                &mut samples,
            )
            .await;
        {
            let mut status = status.write().await;
            status.observation_failed("temporary snapshot read failure");
        }
        components
            .apply_network_observation(
                &mut observer,
                &status,
                snapshot,
                None,
                &mut samples,
            )
            .await;
        assert_eq!(
            resets.load(std::sync::atomic::Ordering::Relaxed),
            round as usize + 1
        );
        assert_eq!(
            status.read().await.phase(),
            crate::app::runtime_state::NetworkPhase::AwaitingTraffic
        );
    }
    components
        .apply_network_observation(
            &mut observer,
            &status,
            Default::default(),
            None,
            &mut samples,
        )
        .await;
    assert_eq!(
        status.read().await.phase(),
        crate::app::runtime_state::NetworkPhase::WaitingForNetwork
    );
    assert!(
        !serde_json::to_value(&*status.read().await).unwrap()["lastError"].is_null()
    );
    let online = crate::app::network::NetworkSnapshot {
        ipv6: Some(crate::app::network::NetworkPath {
            interface: "test-v6".into(),
            index: 42,
            gateway: "fe80::1".into(),
            addresses: vec!["2001:db8::2".into()],
        }),
        ..Default::default()
    };
    components
        .apply_network_observation(
            &mut observer,
            &status,
            online,
            None,
            &mut samples,
        )
        .await;
    assert_eq!(
        status.read().await.phase(),
        crate::app::runtime_state::NetworkPhase::AwaitingTraffic
    );
    assert_eq!(
        serde_json::to_value(&*status.read().await).unwrap()["failures"],
        0
    );
    assert_eq!(resets.load(std::sync::atomic::Ordering::Relaxed), 22);
}

#[test]
#[serial_test::serial]
fn shutdown_registration_is_pruned_when_runtime_exits() {
    super::SHUTDOWN_TOKEN.lock().unwrap().clear();
    let token = tokio_util::sync::CancellationToken::new();
    let registration = super::ShutdownTokenRegistration::register(token.clone());

    assert_eq!(super::SHUTDOWN_TOKEN.lock().unwrap().len(), 1);
    drop(registration);

    assert!(token.is_cancelled());
    assert!(super::SHUTDOWN_TOKEN.lock().unwrap().is_empty());
    assert!(!crate::shutdown());
}

#[cfg(feature = "tun")]
#[test]
fn network_runtime_lease_rejects_concurrent_owner() {
    let first = super::NetworkRuntimeLease::acquire(true)
        .expect("the test should acquire the first network lease");
    let second = match super::NetworkRuntimeLease::acquire(true) {
        Ok(_) => {
            panic!("a second runtime must not overwrite global network state")
        }
        Err(err) => err,
    };
    assert!(
        second
            .to_string()
            .contains("process-global network configuration")
    );
    drop(first);
    super::NetworkRuntimeLease::acquire(true)
        .expect("the lease should be reusable after the owner exits");

    let first_neutral = super::NetworkRuntimeLease::acquire(false)
        .expect("a runtime without network state should be shareable");
    let second_neutral = super::NetworkRuntimeLease::acquire(false)
        .expect("neutral runtimes should be shareable");
    assert!(super::NetworkRuntimeLease::acquire(true).is_err());
    drop(second_neutral);
    drop(first_neutral);
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_http_provider_fetches_only_after_commit() {
    // Using an IP-literal loopback server guarantees no OS DNS or real NIC
    // traffic is required. Candidate construction must not fetch; publication
    // of its DNS owners enables deferred provider initialization.
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const FETCHED_PROVIDER: &[u8] =
        b"proxies:\n  - name: fetched-node\n    type: socks5\n    server: 127.0.0.1\n    port: 1881\n";

    initialize();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback provider listener");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_for_server = hits.clone();
    let provider_server = tokio::spawn(async move {
        if let Ok(Ok((mut conn, _))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            listener.accept(),
        )
        .await
        {
            hits_for_server.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0; 2048];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                conn.read(&mut buf),
            )
            .await;
            let body = FETCHED_PROVIDER;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(response.as_bytes()).await;
            let _ = conn.write_all(body).await;
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let invalid_cache = b"not a proxy provider document";
    std::fs::write(temp.path().join("provider-cache.yaml"), invalid_cache).unwrap();
    let config = crate::Config::Str(format!(
        r#"ipv6: false
mode: direct
mmdb: null
tun:
  enable: true
  dns-hijack: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: ['udp://127.0.0.1:9']
proxy-providers:
  candidate:
    type: http
    url: http://127.0.0.1:{port}/candidate.yaml
    path: provider-cache.yaml
    interval: 3600
    health-check:
      enable: false
proxy-groups:
  - name: provider-group
    type: select
    use: [candidate]
proxies: []
rules:
  - MATCH,provider-group
"#
    ))
    .try_parse()
    .expect("protected candidate fixture must parse");

    // false means we are *preparing* a candidate for reload rather than
    // starting a live runtime; it must be side-effect-free.
    let components =
        super::create_components(temp.path().to_path_buf(), config, false)
            .await
            .expect("protected candidate should defer HTTP provider initialization");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "uncommitted candidate contacted its HTTP provider before publication"
    );
    assert_eq!(
        std::fs::read(temp.path().join("provider-cache.yaml")).unwrap(),
        invalid_cache,
        "candidate must not replace an invalid cache before commit"
    );

    components.dns_resolver.publish();
    components.control_plane_dns_resolver.publish();
    components.dns_listener.publish();
    components
        .dispatcher
        .routing
        .outbound_manager
        .activate_deferred_providers_after_commit();
    tokio::time::timeout(std::time::Duration::from_secs(3), provider_server)
        .await
        .expect("deferred provider fetch did not start after commit")
        .expect("provider server task panicked");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let group = components
        .dispatcher
        .routing
        .outbound_manager
        .get_outbound("provider-group")
        .await
        .expect("provider-backed selector should remain registered");
    let group = group
        .try_as_group_handler()
        .expect("provider-backed outbound should be a group");
    let mut proxies = group.get_proxies().await;
    for _ in 0..20 {
        if !proxies.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        proxies = group.get_proxies().await;
    }
    assert_eq!(proxies.len(), 1);
    assert_eq!(proxies[0].name(), "fetched-node");
    assert_eq!(
        std::fs::read(temp.path().join("provider-cache.yaml")).unwrap(),
        FETCHED_PROVIDER
    );
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_http_proxy_provider_uses_cache_and_keeps_it_on_refresh_failure()
 {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    initialize();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let server = tokio::spawn(async move {
        if let Ok(Ok((mut conn, _))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            listener.accept(),
        )
        .await
        {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0; 2048];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                conn.read(&mut buf),
            )
            .await;
            let body = b"refresh unavailable";
            let response = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(response.as_bytes()).await;
            let _ = conn.write_all(body).await;
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let cached = b"proxies:\n  - name: cached-node\n    type: socks5\n    server: 127.0.0.1\n    port: 1880\n";
    std::fs::write(temp.path().join("provider-cache.yaml"), cached).unwrap();
    let config = crate::Config::Str(format!(
        r#"ipv6: false
mode: direct
mmdb: null
tun:
  enable: true
  dns-hijack: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: ['udp://127.0.0.1:9']
proxy-providers:
  candidate:
    type: http
    url: http://127.0.0.1:{port}/candidate.yaml
    path: provider-cache.yaml
    interval: 3600
    health-check:
      enable: true
      lazy: false
      url: http://127.0.0.1:{port}/health
proxy-groups:
  - name: provider-group
    type: select
    use: [candidate]
proxies: []
rules:
  - MATCH,provider-group
"#
    ))
    .try_parse()
    .unwrap();

    let components =
        super::create_components(temp.path().to_path_buf(), config, false)
            .await
            .expect(
                "cached protected provider should prepare without remote access",
            );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let provider = components
        .dispatcher
        .routing
        .outbound_manager
        .get_proxy_provider("candidate")
        .expect("candidate provider should remain registered");
    let cached_proxies = provider.read().await.proxies().await;
    assert_eq!(cached_proxies.len(), 1);
    assert_eq!(cached_proxies[0].name(), "cached-node");
    let group = components
        .dispatcher
        .routing
        .outbound_manager
        .get_outbound("provider-group")
        .await
        .expect("cached provider-backed selector should remain registered");
    let group = group
        .try_as_group_handler()
        .expect("cached provider-backed outbound should be a group");
    assert_eq!(group.get_proxies().await[0].name(), "cached-node");

    components.dns_resolver.publish();
    components.control_plane_dns_resolver.publish();
    components.dns_listener.publish();
    components
        .dispatcher
        .routing
        .outbound_manager
        .activate_deferred_providers_after_commit();
    tokio::time::timeout(std::time::Duration::from_secs(3), server)
        .await
        .expect("post-commit refresh did not start")
        .expect("provider server task panicked");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let retained = provider.read().await.proxies().await;
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].name(), "cached-node");
    assert_eq!(group.get_proxies().await[0].name(), "cached-node");
    assert_eq!(
        std::fs::read(temp.path().join("provider-cache.yaml")).unwrap(),
        cached
    );
}

fn provider_geosite() -> Vec<u8> {
    use crate::common::geodata::geodata_proto::{
        Domain, GeoSite, GeoSiteList, domain,
    };
    use prost::Message as _;

    GeoSiteList {
        entry: vec![GeoSite {
            country_code: "LOCAL".into(),
            domain: vec![Domain {
                r#type: domain::Type::Full as i32,
                value: "provider.example".into(),
                attribute: vec![],
            }],
        }],
    }
    .encode_to_vec()
}

async fn check_http_provider_dns_policy(
    selector: &str,
    download_site: bool,
    outbound: &str,
) {
    use hickory_proto::{
        op::Message,
        rr::{RData, Record, rdata::A},
    };
    use std::{net::Ipv4Addr, time::Duration};
    use tokio::net::UdpSocket;

    initialize();
    let temp = tempfile::tempdir().unwrap();
    if !download_site {
        std::fs::write(temp.path().join("site.dat"), provider_geosite()).unwrap();
    }
    std::fs::write(
        temp.path().join("cache.db"),
        "selected: {provider-group: saved-node}\n",
    )
    .unwrap();
    let download_suffix = if outbound.is_empty() {
        String::new()
    } else {
        format!("#_clash_outbound={outbound}")
    };

    let ordinary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let policy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = httpmock::MockServer::start_async().await;
    let site = server
        .mock_async(|when, then| {
            when.path("/site.dat");
            then.status(200).body(provider_geosite());
        })
        .await;
    let ip_subscription = server
        .mock_async(|when, then| {
            when.path("/bootstrap.yaml");
            then.status(200)
                .body("proxies: [{name: bootstrap, type: direct}]");
        })
        .await;
    let subscription = server
        .mock_async(|when, then| {
            when.path("/nodes.yaml");
            then.status(200).body(
                "proxies:
  - {name: local-node, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: saved-node, type: socks5, server: 127.0.0.1, port: 1081}
",
            );
        })
        .await;
    let config = crate::Config::Str(format!(
        r#"ipv6: false
mmdb: null
geosite: site.dat
geosite-download-url: 'http://127.0.0.1:{port}/site.dat{download_suffix}'
profile:
  store-selected: true
tun:
  enable: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: normal
  nameserver: ['udp://{ordinary}']
  default-nameserver: ['udp://{ordinary}']
  nameserver-policy:
    '{selector}': 'udp://{policy}'
rule-providers:
  Local:
    type: inline
    behavior: domain
    payload: [provider.example]
proxy-providers:
  unused:
    type: http
    url: http://127.0.0.1:{port}/unavailable.yaml
    path: unused.yaml
    interval: 0
    health-check:
      enable: false
  bootstrap:
    type: http
    url: http://127.0.0.1:{port}/bootstrap.yaml
    path: bootstrap.yaml
    interval: 3600
    health-check:
      enable: false
      url: http://127.0.0.1:{port}/health
  remote:
    type: http
    url: http://provider.example:{port}/nodes.yaml
    path: nodes.yaml
    interval: 3600
    health-check:
      enable: false
proxy-groups:
  - name: download
    type: select
    proxies: [DIRECT]
  - name: ip-download
    type: select
    use: [bootstrap]
  - name: deny
    type: select
    proxies: [REJECT]
  - name: provider-group
    type: select
    use: [remote]
rules:
  - MATCH,provider-group
"#,
        ordinary = ordinary.local_addr().unwrap(),
        policy = policy.local_addr().unwrap(),
        port = server.port(),
    ))
    .try_parse()
    .unwrap();

    let dns_rule_sets = config.dns.rule_set_policy_registry.clone();
    let answer = tokio::spawn(async move {
        let mut buf = [0; 4096];
        let (n, peer) = policy.recv_from(&mut buf).await.unwrap();
        let query = Message::from_vec(&buf[..n]).unwrap();
        let name = query.queries[0].name().clone();
        assert_eq!(name.to_string(), "provider.example.");
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.add_queries(query.queries);
        reply.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A(Ipv4Addr::LOCALHOST)),
        ));
        policy
            .send_to(&reply.to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    let components = tokio::time::timeout(
        Duration::from_secs(5),
        super::create_components(temp.path().to_path_buf(), config, true),
    )
    .await
    .expect("GeoSite and provider bootstrap should not deadlock");
    if matches!(outbound, "deny" | "provider-group") {
        assert!(
            matches!(components, Err(crate::Error::InvalidConfig(ref message)) if message.contains("geosite download failed"))
        );
        site.assert_calls_async(0).await;
        subscription.assert_calls_async(0).await;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                ordinary.recv_from(&mut [0; 4096])
            )
            .await
            .is_err()
        );
        assert!(
            !answer.is_finished(),
            "queried the subscription before GeoSite"
        );
        answer.abort();
        return;
    }
    let components = components
        .expect("an uncached HTTP provider should honor DNS policy at startup");
    tokio::time::timeout(Duration::from_secs(1), answer)
        .await
        .unwrap()
        .unwrap();
    assert!(
        components
            .dispatcher
            .routing
            .outbound_manager
            .get_proxy_provider("unused")
            .is_none()
    );
    ip_subscription.assert_async().await;
    site.assert_calls_async(usize::from(download_site)).await;
    subscription.assert_async().await;
    if selector == "rule-set:local" {
        assert!(std::sync::Arc::ptr_eq(
            &dns_rule_sets.get().unwrap()["local"],
            &components.dispatcher.routing.router.get_rule_providers()["Local"],
        ));
    }
    let group = components
        .dispatcher
        .routing
        .outbound_manager
        .get_outbound("provider-group")
        .await
        .unwrap();
    let proxies = group.try_as_group_handler().unwrap().get_proxies().await;
    assert_eq!(proxies[0].name(), "local-node");
    let selector = components
        .dispatcher
        .routing
        .outbound_manager
        .get_selector_control("provider-group")
        .unwrap();
    assert_eq!(selector.current().await, "saved-node");
    assert!(
        tokio::time::timeout(
            Duration::from_millis(30),
            ordinary.recv_from(&mut [0; 4096])
        )
        .await
        .is_err(),
        "subscription lookup leaked to ordinary DNS"
    );
}

#[tokio::test]
async fn http_provider_bootstraps_with_inline_dns_rule_set() {
    check_http_provider_dns_policy("rule-set:local", false, "").await;
}

#[tokio::test]
async fn http_provider_bootstraps_with_geosite_dns_policy() {
    check_http_provider_dns_policy("geosite:local", false, "").await;
    check_http_provider_dns_policy("geosite:local", true, "").await;
}

#[tokio::test]
async fn http_provider_bootstraps_with_geosite_download_group() {
    check_http_provider_dns_policy("geosite:local", true, "download").await;
    check_http_provider_dns_policy("geosite:local", true, "ip-download").await;
}

#[tokio::test]
async fn geosite_dns_policy_rejects_blocked_or_circular_downloads() {
    check_http_provider_dns_policy("geosite:local", true, "deny").await;
    check_http_provider_dns_policy("geosite:local", true, "provider-group").await;
}

#[tokio::test]
async fn geosite_dns_policy_download_respects_named_outbound() {
    initialize();
    for target in ["DIRECT", "REJECT"] {
        let temp = tempfile::tempdir().unwrap();
        let server = httpmock::MockServer::start_async().await;
        let site = server
            .mock_async(|when, then| {
                when.path("/site.dat");
                then.status(200).body(provider_geosite());
            })
            .await;
        let config = crate::Config::Str(format!(
            r#"ipv6: false
mmdb: null
geosite: site.dat
geosite-download-url: '{}#_clash_outbound=download'
tun:
  enable: false
dns:
  enable: true
  ipv6: false
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: ['udp://127.0.0.1:9']
  nameserver-policy:
    'geosite:local': 'udp://127.0.0.1:9'
proxy-groups:
  - name: download
    type: select
    proxies: [{target}]
"#,
            server.url("/site.dat"),
        ))
        .try_parse()
        .unwrap();
        let result =
            super::create_components(temp.path().to_path_buf(), config, true).await;
        assert_eq!(result.is_ok(), target == "DIRECT", "group target {target}");
        site.assert_calls_async(usize::from(target == "DIRECT"))
            .await;
    }
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn nonprotected_candidate_preserves_legacy_http_provider_bootstrap() {
    // Legacy non-TUN reloads must still fetch their HTTP provider normally.
    // This exercises only loopback HTTP, without a DNS lookup or TUN start.
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    initialize();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let server = tokio::spawn(async move {
        if let Ok(Ok((mut conn, _))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            listener.accept(),
        )
        .await
        {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0; 2048];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                conn.read(&mut buf),
            )
            .await;
            let body = b"proxies: []\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(response.as_bytes()).await;
            let _ = conn.write_all(body).await;
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let config = crate::Config::Str(format!(
        r#"ipv6: false
mode: direct
mmdb: null
tun:
  enable: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: ['udp://127.0.0.1:9']
proxy-providers:
  legacy:
    type: http
    url: http://127.0.0.1:{port}/legacy.yaml
    path: legacy-provider-cache.yaml
    interval: 3600
    health-check:
      enable: false
proxies: []
rules:
  - MATCH,DIRECT
"#
    ))
    .try_parse()
    .unwrap();
    let result =
        super::create_components(temp.path().to_path_buf(), config, false).await;
    server.abort();
    let _ = server.await;
    if let Err(err) = result {
        panic!("legacy candidate setup failed: {err}");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "nonprotected reload must preserve HTTP provider initialization"
    );
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_http_rule_provider_starts_only_after_commit() {
    // HTTP rule-provider initialization used to be spawned inside Router::new.
    // A protected candidate now retains the provider and starts it only after
    // its DNS owners are published.
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    initialize();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let server = tokio::spawn(async move {
        if let Ok(Ok((mut conn, _))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            listener.accept(),
        )
        .await
        {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0; 2048];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                conn.read(&mut buf),
            )
            .await;
            let body = b"payload:\n  - example.test\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(response.as_bytes()).await;
            let _ = conn.write_all(body).await;
        }
    });
    let temp = tempfile::tempdir().unwrap();
    let config = crate::Config::Str(format!(
        r#"ipv6: false
mode: direct
mmdb: null
tun:
  enable: true
  dns-hijack: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: ['udp://127.0.0.1:9']
rule-providers:
  candidate-rules:
    type: http
    url: http://127.0.0.1:{port}/candidate.rules
    path: candidate-rules.yaml
    interval: 3600
    behavior: domain
proxies: []
rules:
  - MATCH,DIRECT
"#
    ))
    .try_parse()
    .unwrap();
    let components =
        super::create_components(temp.path().to_path_buf(), config, false)
            .await
            .expect(
                "protected candidate should defer HTTP rule-provider initialization",
            );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    components.dns_resolver.publish();
    components.control_plane_dns_resolver.publish();
    components.dns_listener.publish();
    components
        .dispatcher
        .routing
        .router
        .activate_deferred_providers_after_commit();
    tokio::time::timeout(std::time::Duration::from_secs(3), server)
        .await
        .expect("deferred rule-provider fetch did not start after commit")
        .expect("rule-provider server task panicked");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    use crate::{Session, session::SocksAddr};
    let provider = components
        .dispatcher
        .routing
        .router
        .get_rule_providers()
        .get("candidate-rules")
        .expect("candidate rule provider should remain registered");
    let session = Session {
        destination: SocksAddr::Domain("example.test".to_owned(), 443),
        ..Default::default()
    };
    for _ in 0..20 {
        if provider.search(&session) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        provider.search(&session),
        "post-commit rule update not visible"
    );
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_http_rule_provider_retries_zero_interval_bootstrap() {
    use crate::{Session, session::SocksAddr};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    initialize();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let server = tokio::spawn(async move {
        for attempt in 0..2 {
            let Ok(Ok((mut conn, _))) = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                listener.accept(),
            )
            .await
            else {
                return;
            };
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0; 2048];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                conn.read(&mut buf),
            )
            .await;
            let (status, body) = if attempt == 0 {
                ("503 Service Unavailable", b"temporary failure".as_slice())
            } else {
                ("200 OK", b"payload:\n  - retry.example.test\n".as_slice())
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(response.as_bytes()).await;
            let _ = conn.write_all(body).await;
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let config = crate::Config::Str(format!(
        r#"ipv6: false
mode: direct
mmdb: null
tun:
  enable: true
  dns-hijack: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: ['udp://127.0.0.1:9']
rule-providers:
  candidate-rules:
    type: http
    url: http://127.0.0.1:{port}/candidate.rules
    path: candidate-rules.yaml
    behavior: domain
proxies: []
rules:
  - MATCH,DIRECT
"#
    ))
    .try_parse()
    .expect("zero-interval rule-provider fixture must parse");
    let components =
        super::create_components(temp.path().to_path_buf(), config, false)
            .await
            .expect("protected candidate should defer rule-provider initialization");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    components.dns_resolver.publish();
    components.control_plane_dns_resolver.publish();
    components.dns_listener.publish();
    components
        .dispatcher
        .routing
        .router
        .activate_deferred_providers_after_commit();
    tokio::time::timeout(std::time::Duration::from_secs(4), server)
        .await
        .expect("zero-interval bootstrap retry did not occur")
        .expect("rule-provider server task panicked");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let provider = components
        .dispatcher
        .routing
        .router
        .get_rule_providers()
        .get("candidate-rules")
        .expect("candidate rule provider should remain registered");
    let session = Session {
        destination: SocksAddr::Domain("retry.example.test".to_owned(), 443),
        ..Default::default()
    };
    for _ in 0..20 {
        if provider.search(&session) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        provider.search(&session),
        "retried rule content not visible"
    );
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_http_rule_provider_keeps_zero_interval_cache_after_commit()
 {
    use crate::{Session, session::SocksAddr};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    initialize();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let mut server = tokio::spawn(async move {
        if let Ok(Ok((_conn, _))) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            listener.accept(),
        )
        .await
        {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let cached = b"payload:\n  - cached.example.test\n";
    std::fs::write(temp.path().join("candidate-rules.yaml"), cached).unwrap();
    let config = crate::Config::Str(format!(
        r#"ipv6: false
mode: direct
mmdb: null
tun:
  enable: true
  dns-hijack: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: ['udp://127.0.0.1:9']
rule-providers:
  candidate-rules:
    type: http
    url: http://127.0.0.1:{port}/candidate.rules
    path: candidate-rules.yaml
    interval: 0
    behavior: domain
proxies: []
rules:
  - MATCH,DIRECT
"#
    ))
    .try_parse()
    .unwrap();
    let components = super::create_components(
        temp.path().to_path_buf(),
        config,
        false,
    )
    .await
    .expect("cached protected rule provider should prepare without remote access");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let provider = components
        .dispatcher
        .routing
        .router
        .get_rule_providers()
        .get("candidate-rules")
        .expect("candidate rule provider should remain registered");
    let session = Session {
        destination: SocksAddr::Domain("cached.example.test".to_owned(), 443),
        ..Default::default()
    };
    assert!(
        provider.search(&session),
        "cached rule content was not staged"
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut server)
            .await
            .is_err(),
        "candidate contacted the remote rule provider before commit"
    );
    components.dns_resolver.publish();
    components.control_plane_dns_resolver.publish();
    components.dns_listener.publish();
    components
        .dispatcher
        .routing
        .router
        .activate_deferred_providers_after_commit();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut server)
            .await
            .is_err(),
        "zero-interval cached provider unexpectedly refreshed after commit"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(
        provider.search(&session),
        "zero-interval provider should retain its cached rules"
    );
    server.abort();
    let _ = server.await;
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_missing_mmdb_must_not_download_before_commit() {
    // Candidate country MMDB downloads occur in create_components, before
    // the DNS owner can be paused. Observe via loopback-only HTTP; no public
    // host is used, even in the intentional red test.
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    initialize();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let server = tokio::spawn(async move {
        if let Ok(Ok((mut conn, _))) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            listener.accept(),
        )
        .await
        {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0; 2048];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                conn.read(&mut buf),
            )
            .await;
            let body = b"not an mmdb";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = conn.write_all(response.as_bytes()).await;
            let _ = conn.write_all(body).await;
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let config = crate::Config::Str(format!(
        r#"ipv6: false
mode: direct
mmdb: missing.mmdb
mmdb-download-url: http://127.0.0.1:{port}/missing.mmdb
tun:
  enable: true
  dns-hijack: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: ['udp://127.0.0.1:9']
proxies: []
rules:
  - MATCH,DIRECT
"#
    ))
    .try_parse()
    .unwrap();
    let result =
        super::create_components(temp.path().to_path_buf(), config, false).await;
    server.abort();
    let _ = server.await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "uncommitted candidate downloaded a country MMDB before DNS publication"
    );
    let err = match result {
        Ok(_) => panic!("protected candidate attempted missing country MMDB load"),
        Err(err) => err.to_string(),
    };
    assert!(
        err.contains("mmdb") && err.contains("before DNS publication"),
        "unexpected candidate MMDB error: {err}"
    );
}

#[cfg(all(target_os = "macos", feature = "tun"))]
fn protected_geo_candidate_config(extra: &str) -> crate::Config {
    crate::Config::Str(format!(
        r#"ipv6: false
mode: direct
{extra}
tun:
  enable: true
  dns-hijack: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ['udp://127.0.0.1:9']
  default-nameserver: ['udp://127.0.0.1:9']
proxies: []
rules:
  - MATCH,DIRECT
"#
    ))
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_corrupt_mmdb_remains_intact_without_refetch() {
    initialize();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("corrupt.mmdb");
    let original = b"invalid mmdb; must not be deleted during candidate build";
    std::fs::write(&path, original).unwrap();
    let config = protected_geo_candidate_config(
        "mmdb: corrupt.mmdb\nmmdb-download-url: http://127.0.0.1:9/refetch.mmdb",
    )
    .try_parse()
    .unwrap();
    let outcome =
        super::create_components(temp.path().to_path_buf(), config, false).await;
    let error = match outcome {
        Ok(_) => panic!("corrupt MMDB must not be removed and refetched precommit"),
        Err(err) => err.to_string(),
    };
    assert!(
        error.contains("mmdb") && error.contains("before DNS publication"),
        "{error}"
    );
    assert_eq!(
        std::fs::read(path).unwrap(),
        original,
        "preflight must not delete the user's local cached database"
    );
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_geosite_download_requires_published_dns() {
    initialize();
    for existing_forced in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        if existing_forced {
            std::fs::write(temp.path().join("site.dat"), []).unwrap();
        }
        let extra = if existing_forced {
            "mmdb: null\ngeosite: site.dat\ngeosite-download-url: http://127.0.0.1:9/geo?force=true"
        } else {
            "mmdb: null\ngeosite: site.dat\ngeosite-download-url: http://127.0.0.1:9/geo"
        };
        let config = protected_geo_candidate_config(extra).try_parse().unwrap();
        let outcome =
            super::create_components(temp.path().to_path_buf(), config, false).await;
        let error = match outcome {
            Ok(_) => panic!("missing or forced geosite was initialized precommit"),
            Err(err) => err.to_string(),
        };
        assert!(
            error.contains("geosite") && error.contains("before DNS publication"),
            "geosite case {existing_forced}: {error}"
        );
    }
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_asn_missing_or_forced_mmdb_rejected_before_download() {
    initialize();
    for (data, expected) in [
        (
            "mmdb: null\nasn-mmdb: missing-asn.mmdb\nasn-mmdb-download-url: http://127.0.0.1:9/asn",
            "asn-mmdb",
        ),
        (
            "mmdb: missing-country.mmdb\nmmdb-download-url: http://127.0.0.1:9/country?force=true",
            "mmdb",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let config = protected_geo_candidate_config(data).try_parse().unwrap();
        let error =
            match super::create_components(temp.path().to_path_buf(), config, false)
                .await
            {
                Ok(_) => panic!("uncommitted geo-data candidate was not rejected"),
                Err(error) => error.to_string(),
            };
        assert!(
            error.contains(expected) && error.contains("before DNS publication"),
            "bad {expected} candidate failure: {error}"
        );
    }
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_valid_cached_geosite_remains_supported() {
    initialize();
    let temp = tempfile::tempdir().unwrap();
    // A zero-length protobuf encodes an empty but valid GeoSiteList.
    std::fs::write(temp.path().join("cached.dat"), []).unwrap();
    let config = protected_geo_candidate_config(
        "mmdb: null\ngeosite: cached.dat\ngeosite-download-url: http://127.0.0.1:9/geo",
    )
    .try_parse()
    .unwrap();
    let outcome =
        super::create_components(temp.path().to_path_buf(), config, false).await;
    if let Err(error) = outcome {
        panic!(
            "cached local geosite must remain valid for protected reload: {error}"
        );
    }
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_resolvers_are_staged_before_factory_returns() {
    // No candidate owner should be addressable in the gap between factory
    // completion and the coordinator's subsequent pause. IP literals ensure
    // this test does not perform any DNS packet or system network changes.
    initialize();
    let temp = tempfile::tempdir().unwrap();
    let config = protected_geo_candidate_config("mmdb: null")
        .try_parse()
        .unwrap();
    let components =
        super::create_components(temp.path().to_path_buf(), config, false)
            .await
            .unwrap();

    let query = "127.0.0.1";
    assert!(
        components.dns_resolver.resolve(query, false).await.is_err(),
        "factory exposed candidate primary DNS before publication"
    );
    assert!(
        components
            .control_plane_dns_resolver
            .resolve(query, false)
            .await
            .is_err(),
        "factory exposed candidate control-plane DNS before publication"
    );
    components.dns_resolver.publish();
    components.control_plane_dns_resolver.publish();
    assert_eq!(
        components.dns_resolver.resolve(query, false).await.unwrap(),
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    );
    assert_eq!(
        components
            .control_plane_dns_resolver
            .resolve(query, false)
            .await
            .unwrap(),
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    );
}

#[cfg(all(target_os = "macos", feature = "tun"))]
#[tokio::test]
async fn protected_candidate_file_provider_health_check_has_no_precommit_egress() {
    // File-backed proxies are local inputs, but an eager health probe can
    // issue outbound HTTP before the candidate DNS owner is committed.
    // Observe any probe using a loopback socket and a bounded join.
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    initialize();
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(
        temp.path().join("local-proxies.yaml"),
        "proxies:\n  - name: LOCAL_DIRECT\n    type: direct\n",
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let mut probe = tokio::spawn(async move {
        if let Ok(Ok((_conn, _))) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            listener.accept(),
        )
        .await
        {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let config = protected_geo_candidate_config(&format!(
        r#"mmdb: null
proxy-providers:
  local:
    type: file
    path: local-proxies.yaml
    interval: 1
    health-check:
      enable: true
      lazy: false
      interval: 1
      url: http://127.0.0.1:{port}/health
"#
    ))
    .try_parse()
    .unwrap();
    let components =
        super::create_components(temp.path().to_path_buf(), config, false)
            .await
            .unwrap();
    assert!(
        components
            .dispatcher
            .routing
            .outbound_manager
            .get_proxy_provider("local")
            .is_some(),
        "file-backed provider was unexpectedly discarded"
    );
    let precommit_probe =
        tokio::time::timeout(std::time::Duration::from_millis(350), &mut probe)
            .await;
    assert!(
        precommit_probe.is_err(),
        "candidate probe reached local HTTP listener before publication"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "candidate file-provider health check contacted an upstream before DNS publication"
    );
    // The post-commit hook must restore the initial probe that was blocked
    // while the candidate was unpublished.
    components.dns_resolver.publish();
    components.control_plane_dns_resolver.publish();
    components
        .dispatcher
        .routing
        .outbound_manager
        .resume_provider_health_checks_after_commit();
    let resumed =
        tokio::time::timeout(std::time::Duration::from_secs(2), &mut probe).await;
    if resumed.is_err() {
        probe.abort();
        let _ = probe.await;
    }
    assert!(
        resumed.is_ok() && hits.load(Ordering::SeqCst) == 1,
        "committed candidate did not resume its provider health probe"
    );
}
