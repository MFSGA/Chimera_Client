use std::sync::{Arc, OnceLock};

use futures::{FutureExt, SinkExt, StreamExt, future::BoxFuture};
#[cfg(not(any(target_os = "ios", target_os = "android")))]
use network_interface::NetworkInterfaceConfig;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{debug, error, info, warn};
use url::Url;

use crate::{
    Error,
    app::{
        dispatcher::Dispatcher, dns::ThreadSafeDNSResolver, runtime_state::TunStatus,
    },
    config::internal::config::TunConfig,
    proxy::tun::{
        datagram::handle_inbound_datagram, routes, stream::handle_inbound_stream,
    },
    runner::Runner,
};

/// Maximum number of attempts to wait for a newly created TUN interface to
/// become visible via NetworkInterface::show().
#[cfg(not(any(target_os = "ios", target_os = "android")))]
const TUN_VISIBILITY_MAX_ATTEMPTS: u32 = 40;
/// Interval in milliseconds between each visibility poll attempt.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
const TUN_VISIBILITY_POLL_INTERVAL_MS: u64 = 50;

#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn tun_exists(name: &str) -> bool {
    use network_interface::NetworkInterfaceConfig;

    network_interface::NetworkInterface::show()
        .map(|ifs| ifs.into_iter().any(|x| x.name == name))
        .unwrap_or_default()
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
async fn wait_for_tun_state(name: &str, should_exist: bool) -> Result<(), Error> {
    let mut last_show_err: Option<String> = None;
    let mut attempt = 0u32;

    loop {
        match network_interface::NetworkInterface::show() {
            Ok(ifs) => {
                if ifs.into_iter().any(|x| x.name == name) == should_exist {
                    return Ok(());
                }
            }
            Err(e) => {
                last_show_err = Some(e.to_string());
            }
        }

        attempt += 1;
        if attempt >= TUN_VISIBILITY_MAX_ATTEMPTS {
            break;
        }

        tokio::time::sleep(std::time::Duration::from_millis(
            TUN_VISIBILITY_POLL_INTERVAL_MS,
        ))
        .await;
    }

    let total_ms =
        TUN_VISIBILITY_MAX_ATTEMPTS as u64 * TUN_VISIBILITY_POLL_INTERVAL_MS;
    let state = if should_exist { "visible" } else { "removed" };
    let err_msg = match last_show_err {
        Some(e) => format!(
            "tun device {} not {} after waiting {}ms (last error: {})",
            name, state, total_ms, e
        ),
        None => format!(
            "tun device {} not {} after waiting {}ms",
            name, state, total_ms
        ),
    };

    Err(Error::Operation(err_msg))
}

#[derive(Default)]
struct TunInitializationConfig {
    fd: Option<u32>,
    tun_name: Option<String>,
    #[cfg(target_os = "windows")]
    guid: Option<u128>,
}

/// Readiness is one-shot. Reload and rollback both create a fresh runner.
#[derive(Clone, Default)]
pub(crate) struct TunRuntime {
    ready: Arc<OnceLock<TunStatus>>,
    stopped: CancellationToken,
}

impl TunRuntime {
    fn new(parent: &CancellationToken) -> Self {
        Self {
            stopped: parent.child_token(),
            ..Default::default()
        }
    }

    fn live_status(&self) -> Option<&TunStatus> {
        self.ready.get().filter(|_| !self.stopped.is_cancelled())
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.live_status().is_some_and(|status| status.enable)
    }

    #[cfg(test)]
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.is_cancelled()
    }

    pub(crate) fn snapshot(&self) -> TunStatus {
        self.live_status().cloned().unwrap_or_default()
    }

    fn publish(&self, status: TunStatus) -> Option<DropGuard> {
        if self.stopped.is_cancelled() {
            return None;
        }
        self.ready.get_or_init(|| status);
        // Invalidate the view even on task abort or panic. This child token
        // cannot cancel the runner or its parent.
        Some(self.stopped.clone().drop_guard())
    }
}

fn ready_status(cfg: &TunConfig, device: String, managed: bool) -> TunStatus {
    // The desktop checks default routes for an empty list and individual
    // prefixes otherwise. The route-all branch skips explicit routes.
    let route_address = if managed && !cfg.route_all {
        cfg.routes
            .iter()
            .map(|net| net.trunc().to_string())
            .collect()
    } else {
        Vec::new()
    };
    TunStatus {
        enable: true,
        device,
        auto_route: managed && (cfg.route_all || !route_address.is_empty()),
        route_address,
    }
}

pub struct TunRunner {
    cfg: TunConfig,
    pub(crate) runtime: TunRuntime,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    cancellation_token: CancellationToken,
    task: std::sync::Mutex<Option<tokio::task::JoinHandle<Result<(), Error>>>>,
    ready_tx: std::sync::Mutex<Option<oneshot::Sender<Result<(), String>>>>,
    ready_rx: AsyncMutex<Option<oneshot::Receiver<Result<(), String>>>>,
}

impl TunRunner {
    pub fn new(
        cfg: TunConfig,
        dispatcher: Arc<Dispatcher>,
        resolver: ThreadSafeDNSResolver,
        cancellation_token: Option<CancellationToken>,
    ) -> Result<TunRunner, Error> {
        let (ready_tx, ready_rx) = oneshot::channel();
        let cancellation_token = cancellation_token.unwrap_or_default();
        Ok(Self {
            cfg,
            runtime: TunRuntime::new(&cancellation_token),
            dispatcher,
            resolver,
            cancellation_token,
            task: std::sync::Mutex::new(None),
            ready_tx: std::sync::Mutex::new(Some(ready_tx)),
            ready_rx: AsyncMutex::new(Some(ready_rx)),
        })
    }

    pub(crate) async fn wait_ready(&self) -> Result<(), Error> {
        let receiver = self.ready_rx.lock().await.take();
        match receiver {
            Some(receiver) => match tokio::time::timeout(
                crate::app::runtime_state::COMPONENT_READINESS_TIMEOUT,
                receiver,
            )
            .await
            {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(message))) => Err(Error::Operation(message)),
                Ok(Err(_)) => Err(Error::Operation(
                    "TUN runner exited before becoming ready".to_owned(),
                )),
                Err(_) => Err(Error::Operation(
                    "TUN readiness timed out after 30 seconds".to_owned(),
                )),
            },
            None => Err(Error::Operation(
                "TUN runner readiness was already consumed".to_owned(),
            )),
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.cfg.enable
    }

    /// Return the configured TUN interface name when its identity is explicit.
    /// File-descriptor TUNs have no name hint and must not be guessed by prefix.
    pub(crate) fn interface_name_hint(&self) -> Option<String> {
        if !self.cfg.enable {
            return None;
        }
        match Url::parse(&self.cfg.device_id) {
            Ok(url) if url.scheme() == "dev" => url.host_str().map(str::to_owned),
            Ok(_) => None,
            Err(_) => Some(self.cfg.device_id.clone()),
        }
    }

    pub(crate) fn task_finished(&self) -> bool {
        self.task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(tokio::task::JoinHandle::is_finished)
    }

    pub(crate) fn fresh(
        &self,
        cancellation_token: CancellationToken,
    ) -> Result<TunRunner, Error> {
        TunRunner::new(
            self.cfg.clone(),
            self.dispatcher.clone(),
            self.resolver.clone(),
            Some(cancellation_token),
        )
    }

    async fn new_internal(
        cfg: &TunConfig,
    ) -> Result<
        (
            tun_rs::AsyncDevice,
            TunStatus,
            watfaq_netstack::NetStack,
            watfaq_netstack::TcpListener,
            watfaq_netstack::UdpSocket,
        ),
        Error,
    > {
        let mut tun_init_config = TunInitializationConfig::default();
        match Url::parse(&cfg.device_id) {
            Ok(u) => match u.scheme() {
                "fd" => {
                    let fd = u
                        .host()
                        .ok_or_else(|| {
                            Error::InvalidConfig("tun fd must be provided".into())
                        })?
                        .to_string()
                        .parse()
                        .map_err(|x| Error::InvalidConfig(format!("tun fd {x}")))?;
                    tun_init_config.fd = Some(fd);
                }
                "dev" => {
                    let dev = u
                        .host()
                        .ok_or_else(|| {
                            Error::InvalidConfig("tun dev must be provided".into())
                        })?
                        .to_string();
                    if cfg!(target_os = "macos") && !dev.starts_with("utun") {
                        return Err(Error::InvalidConfig(format!(
                            "invalid device id: {}. tun name must be utunX",
                            cfg.device_id
                        )));
                    }
                    tun_init_config.tun_name = Some(dev);
                    #[cfg(target_os = "windows")]
                    {
                        let guid = u.query_pairs().find(|(k, _)| k == "guid");
                        if let Some((_, v)) = guid {
                            let guid = uuid::Uuid::parse_str(&v).map_err(|x| {
                                Error::InvalidConfig(format!("invalid guid: {x}"))
                            })?;
                            tun_init_config.guid = Some(guid.as_u128());
                        }
                    }
                }
                _ => {
                    return Err(Error::InvalidConfig(format!(
                        "invalid device id: {}",
                        cfg.device_id
                    )));
                }
            },
            Err(_) => {
                if cfg!(target_os = "macos") && !&cfg.device_id.starts_with("utun") {
                    return Err(Error::InvalidConfig(format!(
                        "invalid device id: {}. tun name must be utunX",
                        cfg.device_id
                    )));
                }
                tun_init_config.tun_name = Some(cfg.device_id.clone());
            }
        };

        let tun =
            if let Some(fd) = tun_init_config.fd {
                #[cfg(target_family = "unix")]
                {
                    info!("tun started with fd {}", fd);
                    unsafe { tun_rs::AsyncDevice::from_fd(fd as _)? }
                }

                #[cfg(not(target_family = "unix"))]
                {
                    return Err(Error::InvalidConfig(format!(
                        "tun fd({fd}) is only supported on Unix-like systems"
                    )));
                }
            } else {
                #[cfg(not(any(target_os = "ios", target_os = "android")))]
                {
                    use crate::proxy::tun::routes::maybe_add_routes;
                    use tun_rs::DeviceBuilder;

                    let tun_name =
                        tun_init_config.tun_name.expect("tun name must be provided");
                    #[allow(unused_mut)]
                    let mut tun_exist = tun_exists(&tun_name);
                    #[cfg(target_os = "linux")]
                    let mut removed_existing_tun = false;

                    #[cfg(target_os = "linux")]
                    if tun_exist {
                        if let Err(err) = routes::maybe_routes_clean_up(cfg) {
                            error!(
                                "failed to clean up stale tun routes for {}: {}",
                                tun_name, err
                            );
                        }
                        routes::delete_interface(&tun_name)?;
                        wait_for_tun_state(&tun_name, false).await?;
                        tun_exist = false;
                        removed_existing_tun = true;
                    }

                    #[cfg(target_os = "linux")]
                    if cfg.route_all
                        && !removed_existing_tun
                        && let Err(err) = routes::maybe_routes_clean_up(cfg)
                    {
                        error!(
                            "failed to clean up stale tun routes for {}: {}",
                            tun_name, err
                        );
                    }

                    if tun_exist {
                        info!("tun device {} already exists, using it.", &tun_name);
                    } else {
                        info!("tun device {} does not exist, creating.", &tun_name);
                    }

                    let mut tun_builder = DeviceBuilder::new();
                    tun_builder =
                        tun_builder.name(&tun_name).mtu(cfg.mtu.unwrap_or(
                            if cfg!(windows) { 65535u16 } else { 1500u16 },
                        ));

                    if !tun_exist {
                        debug!("setting tun ipv4 addr: {:?}", cfg.gateway);
                        tun_builder = tun_builder.ipv4(
                            cfg.gateway.addr(),
                            cfg.gateway.netmask(),
                            None,
                        );

                        if let Some(gateway_v6) = cfg.gateway_v6 {
                            debug!("setting tun ipv6 addr: {:?}", cfg.gateway_v6);
                            tun_builder = tun_builder
                                .ipv6(gateway_v6.addr(), gateway_v6.netmask());
                        }
                    }
                    #[cfg(target_os = "windows")]
                    {
                        // Use an explicit GUID when configured, otherwise derive
                        // a deterministic one from the device name so restarts
                        // reuse the same adapter instead of creating a new one.
                        let guid = tun_init_config.guid.unwrap_or_else(|| {
                            uuid::Uuid::new_v5(
                                &uuid::Uuid::NAMESPACE_DNS,
                                tun_name.as_bytes(),
                            )
                            .as_u128()
                        });
                        tun_builder = tun_builder.device_guid(guid);
                    }

                    let dev = tun_builder.build_async()?;

                    if !tun_exist {
                        wait_for_tun_state(&tun_name, true).await?;
                        info!("setting up routes for tun {}", &tun_name);
                    } else {
                        info!("reconciling routes for existing tun {}", &tun_name);
                    }

                    maybe_add_routes(cfg, &tun_name).await?;

                    dev
                }
                #[cfg(any(target_os = "ios", target_os = "android"))]
                {
                    return Err(Error::InvalidConfig(
                        "only fd is supported on mobile platforms".to_string(),
                    ));
                }
            };

        // Read the OS name, never the configured URL (which can contain a GUID
        // or a file descriptor). Externally supplied FDs skip route setup.
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        let status = if tun_init_config.fd.is_some() {
            ready_status(cfg, String::new(), false)
        } else {
            ready_status(cfg, tun.name().unwrap_or_default(), true)
        };
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        let status = ready_status(cfg, String::new(), false);
        let (stack, tcp_listener, udp_socket) = watfaq_netstack::NetStack::new();
        Ok((tun, status, stack, tcp_listener, udp_socket))
    }
}

impl Runner for TunRunner {
    fn run_async(&self) {
        let mut ready_tx = self.ready_tx.lock().unwrap().take();
        if !self.cfg.enable {
            info!("tun is disabled, skipping");
            if let Some(sender) = ready_tx.take() {
                let _ = sender.send(Ok(()));
            }
            return;
        }

        let cfg = self.cfg.clone();
        let so_mark = self.cfg.so_mark;
        let dispatcher = self.dispatcher.clone();
        let resolver = self.resolver.clone();
        let dns_hijack = self.cfg.dns_hijack;
        let dns_hijack_rules = self.cfg.dns_hijack_rules.clone();
        let cancellation_token = self.cancellation_token.clone();
        let runtime = self.runtime.clone();

        let handle = tokio::spawn(async move {
            let (tun, status, stack, mut tcp_listener, udp_socket) =
                match TunRunner::new_internal(&cfg).await {
                    Ok(components) => components,
                    Err(error) => {
                        match &error {
                            Error::Io(e) => {
                                if e.kind() == std::io::ErrorKind::PermissionDenied {
                                    error!(
                                        "tun initialization failed: permission denied. \
                                     Please make sure the program has the \
                                     necessary permissions to create and manage \
                                     TUN interfaces."
                                    );
                                } else {
                                    error!("tun initialization I/O error: {}", e);
                                }
                            }
                            _ => {
                                error!("tun initialization error: {}", error);
                            }
                        }
                        if let Some(sender) = ready_tx.take() {
                            let _ = sender.send(Err(error.to_string()));
                        }
                        return Err(error);
                    }
                };

            let framed = tun_rs::async_framed::DeviceFramed::new(
                tun,
                tun_rs::async_framed::BytesCodec::new(),
            );

            let (mut tun_sink, mut tun_stream) = framed.split::<bytes::Bytes>();
            let (mut stack_sink, mut stack_stream) = stack.split();

            // dispatcher -> stack -> tun

            let mut fut_dispatcher_tun = async || {
                while let Some(pkt) = stack_stream.next().await {
                    match pkt {
                        Ok(pkt) => {
                            if let Err(e) = tun_sink.send(pkt.into_bytes()).await {
                                if e.kind() == std::io::ErrorKind::TimedOut
                                    || e.kind() == std::io::ErrorKind::WouldBlock
                                {
                                    warn!(
                                        "tun send buffer full, dropping packet: {}",
                                        e
                                    );
                                    continue;
                                }
                                error!("failed to send pkt to tun: {}", e);
                                break;
                            }
                        }
                        Err(e) => {
                            error!("tun stack error: {}", e);
                            break;
                        }
                    }
                }

                Err(Error::Operation("tun stopped unexpectedly 0".to_string()))
            };

            // tun -> stack -> dispatcher
            let mut fut_tun_dispatcher = async || {
                while let Some(pkt) = tun_stream.next().await {
                    match pkt {
                        Ok(pkt) => {
                            if let Err(e) = stack_sink
                                .send(watfaq_netstack::Packet::new(pkt))
                                .await
                            {
                                error!("failed to send pkt to stack: {}", e);
                                break;
                            }
                        }
                        Err(e) => {
                            error!("tun stream error: {}", e);
                            break;
                        }
                    }
                }

                Err(Error::Operation("tun stopped unexpectedly 1".to_string()))
            };

            let dsp = dispatcher.clone();
            let mut fut_tcp_dispatch = async || {
                while let Some(stream) = tcp_listener.next().await {
                    debug!(
                        "new tun TCP connection: {} -> {}",
                        stream.local_addr(),
                        stream.remote_addr()
                    );

                    tokio::spawn(handle_inbound_stream(
                        stream,
                        dsp.clone(),
                        resolver.clone(),
                        so_mark,
                        dns_hijack,
                        dns_hijack_rules.clone(),
                    ));
                }

                Err(Error::Operation("tun stopped unexpectedly 2".to_string()))
            };
            let fut_udp_dispatch = async || {
                handle_inbound_datagram(
                    udp_socket,
                    dispatcher.clone(),
                    resolver.clone(),
                    so_mark,
                    dns_hijack,
                    dns_hijack_rules.clone(),
                )
                .await;
                Err(Error::Operation("tun stopped unexpectedly 3".to_string()))
            };

            // Report readiness consistently on every platform only after the
            // TUN device, routes, stack pumps, and TCP/UDP handlers are ready.
            let Some(_running) = runtime.publish(status) else {
                if let Some(sender) = ready_tx.take() {
                    let _ =
                        sender.send(Err("TUN stopped before becoming ready".into()));
                }
                return Ok(());
            };
            if let Some(sender) = ready_tx.take() {
                let _ = sender.send(Ok(()));
            }

            match tokio::select! {
                res = fut_dispatcher_tun() => res,
                res = fut_tun_dispatcher() => res,
                res = fut_tcp_dispatch() => res,
                res = fut_udp_dispatch() => res,
                _ = cancellation_token.cancelled() => {
                    info!("tun stop signal received");
                    Ok(())
                },
            } {
                Ok(_) => {
                    info!("tun runner exited");
                    Ok(())
                }
                Err(e) => {
                    error!("tun runner error: {}", e);
                    Err(e)
                }
            }
        });

        let mut task = self.task.lock().unwrap();
        *task = Some(handle);
    }

    fn shutdown(&self) {
        info!("shutting down tun runner");
        self.runtime.stopped.cancel();
        match routes::maybe_routes_clean_up(&self.cfg) {
            Ok(_) => {}
            Err(e) => {
                error!("failed to clean up routes: {}", e);
            }
        }
        self.cancellation_token.cancel();
    }

    fn join(&self) -> BoxFuture<'_, Result<(), Error>> {
        let handle = self.task.lock().unwrap().take();
        async move {
            match handle {
                Some(handle) => handle.await.map_err(|err| {
                    Error::Operation(format!("tun runner join error: {err}"))
                })?,
                None => Ok(()),
            }
        }
        .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::{TunConfig, TunRuntime, ready_status};
    use serde_json::json;

    #[tokio::test]
    async fn tun_status_is_instance_local_and_cleared_on_task_abort() {
        let runtime = TunRuntime::default();
        let runner = runtime.clone();
        let (ready, wait) = tokio::sync::oneshot::channel();
        assert!(!runtime.snapshot().enable);
        let task = tokio::spawn(async move {
            let cfg = TunConfig {
                enable: true,
                device_id: "dev://Chimera?guid=private".into(),
                route_all: true,
                routes: vec!["192.0.2.0/24".parse().unwrap()],
                ..Default::default()
            };
            let _running =
                runner.publish(ready_status(&cfg, "Chimera".into(), true));
            ready.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        wait.await.unwrap();
        assert_eq!(
            serde_json::to_value(runtime.snapshot()).unwrap(),
            json!({"enable": true, "device": "Chimera", "auto-route": true, "route-address": []})
        );
        assert!(!TunRuntime::default().snapshot().enable);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            serde_json::to_value(runtime.snapshot()).unwrap(),
            json!({"enable": false, "device": "", "auto-route": false, "route-address": []})
        );
    }

    #[test]
    fn tun_status_stays_disabled_when_shutdown_precedes_readiness() {
        let runtime = TunRuntime::default();
        runtime.stopped.cancel();
        let running = runtime.publish(ready_status(
            &TunConfig::default(),
            "tun0".into(),
            true,
        ));
        assert!(running.is_none());
        let status = runtime.snapshot();
        assert!(!status.enable);
        assert!(status.device.is_empty());
    }

    #[test]
    fn tun_status_follows_parent_cancellation_without_stopping_siblings() {
        let parent = super::CancellationToken::new();
        let first = TunRuntime::new(&parent);
        let second = TunRuntime::new(&parent);
        let status = ready_status(&TunConfig::default(), "tun0".into(), true);
        let guard = first.publish(status.clone()).unwrap();
        let _running = second.publish(status).unwrap();
        drop(guard);
        assert!(!first.snapshot().enable);
        assert!(!parent.is_cancelled());
        assert!(second.snapshot().enable);
        parent.cancel();
        assert!(!second.snapshot().enable);
    }

    #[tokio::test]
    async fn empty_tun_device_urls_are_rejected_before_device_creation() {
        for id in ["dev://", "fd://"] {
            let cfg = TunConfig {
                enable: true,
                device_id: id.into(),
                ..Default::default()
            };
            assert!(matches!(
                super::TunRunner::new_internal(&cfg).await,
                Err(super::Error::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn tun_status_reports_only_routes_managed_by_the_runner() {
        let mut cfg = TunConfig {
            enable: true,
            ..Default::default()
        };
        assert!(!ready_status(&cfg, "tun0".into(), true).auto_route);
        cfg.routes = vec![
            "192.0.2.42/24".parse().unwrap(),
            "2001:db8::1/64".parse().unwrap(),
        ];
        let status = ready_status(&cfg, "tun0".into(), true);
        assert!(status.auto_route);
        assert_eq!(status.route_address, ["192.0.2.0/24", "2001:db8::/64"]);
        let external = ready_status(&cfg, String::new(), false);
        assert!(!external.auto_route);
        assert!(external.route_address.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn tun_status_for_external_fd_does_not_claim_routes_or_expose_the_fd() {
        use std::os::{fd::IntoRawFd, unix::net::UnixDatagram};

        // Supply a real, owned descriptor without creating a system interface.
        let (device, _peer) = UnixDatagram::pair().unwrap();
        let cfg = TunConfig {
            enable: true,
            device_id: format!("fd://{}", device.into_raw_fd()),
            route_all: true,
            ..Default::default()
        };
        let (_device, status, ..) =
            super::TunRunner::new_internal(&cfg).await.unwrap();
        assert_eq!(
            serde_json::to_value(status).unwrap(),
            json!({"enable": true, "device": "", "auto-route": false, "route-address": []})
        );
    }
}
