use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex, RwLock, oneshot},
    task::JoinHandle,
};

use crate::{
    app::{
        dispatcher::Dispatcher, inbound::network_listener::build_network_listeners,
    },
    common::auth::ThreadSafeAuthenticator,
    config::internal::{config::BindAddress, listener::InboundOpts},
    proxy::inbound::AllowLanState,
    runner::Runner,
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use tracing::{debug, trace, warn};

struct ListenerState {
    allow_lan: AllowLanState,
    task: Option<JoinHandle<Result<(), crate::Error>>>,
}

type InboundHandlerMap = HashMap<InboundOpts, ListenerState>;

fn listener_states(options: HashSet<InboundOpts>) -> InboundHandlerMap {
    options
        .into_iter()
        .map(|opts| {
            let allow_lan = AllowLanState::new(opts.common_opts().allow_lan);
            (
                opts,
                ListenerState {
                    allow_lan,
                    task: None,
                },
            )
        })
        .collect()
}

type ThreadSafeInboundHandlers = Arc<RwLock<InboundHandlerMap>>;
type InboundListenerFuture = BoxFuture<'static, Result<(), crate::Error>>;

async fn run_listener_futures(
    listeners: Vec<InboundListenerFuture>,
    cancellation_token: tokio_util::sync::CancellationToken,
) -> Result<(), crate::Error> {
    tokio::select! {
        _ = cancellation_token.cancelled() => {
            trace!("Inbound listener task cancelled");
            Ok(())
        }
        result = futures::future::try_join_all(listeners) => result.map(|_| ()),
    }
}

/// Legacy ports configuration for inbounds.
/// Newer inbounds have their own port configuration.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Ports {
    pub port: Option<u16>,
    #[serde(rename = "socks-port")]
    pub socks_port: Option<u16>,
    #[serde(rename = "redir-port")]
    pub redir_port: Option<u16>,
    #[serde(rename = "tproxy-port")]
    pub tproxy_port: Option<u16>,
    #[serde(rename = "mixed-port")]
    pub mixed_port: Option<u16>,
}

pub struct InboundManager {
    dispatcher: Arc<Dispatcher>,
    authenticator: ThreadSafeAuthenticator,

    /// Inbound options for each inbound type -> listening Task
    inbound_handlers: ThreadSafeInboundHandlers,

    cancellation_token: tokio_util::sync::CancellationToken,
    task: std::sync::Mutex<Option<JoinHandle<()>>>,
    ready_tx: std::sync::Mutex<Option<oneshot::Sender<Result<(), crate::Error>>>>,
    ready_rx: Mutex<Option<oneshot::Receiver<Result<(), crate::Error>>>>,
}

impl Runner for InboundManager {
    fn run_async(&self) {
        let inbound_handlers = self.inbound_handlers.clone();
        let dispatcher = self.dispatcher.clone();
        let authenticator = self.authenticator.clone();
        let cancellation_token = self.cancellation_token.clone();

        let ready_tx = self.ready_tx.lock().unwrap().take();
        let task = tokio::spawn(async move {
            let result = Self::start_all_listeners(
                dispatcher,
                authenticator,
                inbound_handlers,
                cancellation_token,
            )
            .await;
            match ready_tx {
                Some(sender) => {
                    if let Err(Err(err)) = sender.send(result) {
                        warn!("failed to start inbound listeners: {err}");
                    }
                }
                None => {
                    if let Err(err) = result {
                        warn!("failed to start inbound listeners: {err}");
                    }
                }
            }
        });
        *self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(task);
    }

    fn shutdown(&self) {
        self.cancellation_token.cancel();
    }

    fn join(&self) -> BoxFuture<'_, Result<(), crate::Error>> {
        Box::pin(async move {
            let task = self
                .task
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if let Some(task) = task {
                task.await.map_err(|err| {
                    crate::Error::Operation(format!(
                        "inbound manager join error: {err}"
                    ))
                })?;
            }
            self.join_all_listeners().await
        })
    }
}

impl InboundManager {
    async fn take_all_listener_handles(
        inbound_handlers: ThreadSafeInboundHandlers,
    ) -> Vec<(String, JoinHandle<Result<(), crate::Error>>)> {
        inbound_handlers
            .write()
            .await
            .iter_mut()
            .filter_map(|(opt, listener)| {
                listener
                    .task
                    .take()
                    .map(|handle| (opt.common_opts().name.clone(), handle))
            })
            .collect()
    }

    async fn abort_and_join_listener_handles(
        handles: Vec<(String, JoinHandle<Result<(), crate::Error>>)>,
    ) -> Result<(), crate::Error> {
        let mut last_error = None;

        for (name, handler) in handles {
            warn!("Shutting down inbound handler: {}", name);
            handler.abort();
            match handler.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    warn!("Inbound handler {} exited with error: {}", name, err);
                    last_error = Some(err);
                }
                Err(err) if err.is_cancelled() => {
                    trace!("Inbound {} listener task aborted: {}", name, err);
                }
                Err(err) => {
                    warn!("Inbound handler {} shutdown with error: {}", name, err);
                    last_error = Some(crate::Error::Operation(format!(
                        "inbound handler {name} join error: {err}"
                    )));
                }
            }
        }

        last_error.map_or(Ok(()), Err)
    }

    async fn stop_all_listener_handles(
        inbound_handlers: ThreadSafeInboundHandlers,
    ) -> Result<(), crate::Error> {
        let handles = Self::take_all_listener_handles(inbound_handlers).await;
        Self::abort_and_join_listener_handles(handles).await
    }

    pub async fn new(
        dispatcher: Arc<Dispatcher>,
        authenticator: ThreadSafeAuthenticator,
        inbounds_opt: HashSet<InboundOpts>,
        cancellation_token: Option<tokio_util::sync::CancellationToken>,
    ) -> Self {
        let (ready_tx, ready_rx) = oneshot::channel();
        Self {
            inbound_handlers: Arc::new(RwLock::new(listener_states(inbounds_opt))),
            dispatcher,
            authenticator,
            cancellation_token: cancellation_token.unwrap_or_default(),
            task: std::sync::Mutex::new(None),
            ready_tx: std::sync::Mutex::new(Some(ready_tx)),
            ready_rx: Mutex::new(Some(ready_rx)),
        }
    }

    pub(crate) async fn fresh(
        &self,
        cancellation_token: tokio_util::sync::CancellationToken,
    ) -> Self {
        Self::new(
            self.dispatcher.clone(),
            self.authenticator.clone(),
            self.snapshot_options().await,
            Some(cancellation_token),
        )
        .await
    }

    pub async fn wait_ready(&self) -> Result<(), crate::Error> {
        let receiver = self.ready_rx.lock().await.take();
        match receiver {
            Some(receiver) => match tokio::time::timeout(
                crate::app::runtime_state::COMPONENT_READINESS_TIMEOUT,
                receiver,
            )
            .await
            {
                Ok(Ok(result)) => result,
                Ok(Err(_)) => Err(crate::Error::Operation(
                    "inbound manager exited before becoming ready".to_owned(),
                )),
                Err(_) => Err(crate::Error::Operation(
                    "inbound readiness timed out after 30 seconds".to_owned(),
                )),
            },
            None => Err(crate::Error::Operation(
                "inbound readiness was already consumed".to_owned(),
            )),
        }
    }

    /// Starts all inbounds listeners based on the provided options.
    /// If a listener is already running, it will be restarted.
    async fn start_all_listeners(
        dispatcher: Arc<Dispatcher>,
        authenticator: ThreadSafeAuthenticator,
        inbound_handlers: ThreadSafeInboundHandlers,
        cancellation_token: tokio_util::sync::CancellationToken,
    ) -> Result<(), crate::Error> {
        if let Err(err) =
            Self::stop_all_listener_handles(inbound_handlers.clone()).await
        {
            warn!("failed to stop inbound handlers before restart: {}", err);
        }

        let options = inbound_handlers
            .read()
            .await
            .iter()
            .map(|(opts, state)| (opts.clone(), state.allow_lan.clone()))
            .collect::<Vec<_>>();
        let mut readiness = Vec::new();

        for (opts, allow_lan) in options {
            let name = opts.common_opts().name.clone();
            let listeners = match build_network_listeners(
                &opts,
                dispatcher.clone(),
                authenticator.clone(),
                allow_lan,
            ) {
                Ok(listeners) => listeners,
                Err(err) => {
                    let _ =
                        Self::stop_all_listener_handles(inbound_handlers.clone())
                            .await;
                    return Err(err);
                }
            };
            readiness.extend(
                listeners
                    .ready
                    .into_iter()
                    .map(|receiver| (name.clone(), receiver)),
            );
            let listener_token = cancellation_token.clone();
            let handle = tokio::spawn(run_listener_futures(
                listeners.futures,
                listener_token,
            ));
            if let Some(slot) = inbound_handlers.write().await.get_mut(&opts) {
                slot.task = Some(handle);
            }
        }

        for (name, receiver) in readiness {
            let receiver_result = tokio::select! {
                _ = cancellation_token.cancelled() => {
                    let _ = Self::stop_all_listener_handles(inbound_handlers.clone()).await;
                    return Err(crate::Error::Operation(
                        "inbound startup cancelled before readiness".to_owned(),
                    ));
                }
                result = receiver => result,
            };
            let result = match receiver_result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(message)) => Err(crate::Error::Operation(format!(
                    "inbound {name} failed to become ready: {message}"
                ))),
                Err(_) => Err(crate::Error::Operation(format!(
                    "inbound {name} exited before becoming ready"
                ))),
            };
            if let Err(err) = result {
                let _ =
                    Self::stop_all_listener_handles(inbound_handlers.clone()).await;
                return Err(err);
            }
        }

        Ok(())
    }

    pub async fn shutdown(&self) {
        self.cancellation_token.cancel();
        if let Err(err) =
            Self::stop_all_listener_handles(self.inbound_handlers.clone()).await
        {
            warn!("failed to stop inbound handlers: {}", err);
        }
    }

    pub async fn restart(&self) -> Result<(), crate::Error> {
        self.stop_all_listeners().await;

        let inbound_handlers = self.inbound_handlers.clone();
        let dispatcher = self.dispatcher.clone();
        let authenticator = self.authenticator.clone();
        let cancellation_token = self.cancellation_token.clone();
        Self::start_all_listeners(
            dispatcher,
            authenticator,
            inbound_handlers,
            cancellation_token,
        )
        .await
    }

    // RESTFUL API handlers below
    pub async fn get_ports(&self) -> Ports {
        let mut ports = Ports::default();
        let guard = self.inbound_handlers.read().await;
        for opts in guard.keys() {
            match &opts {
                #[cfg(feature = "http_port")]
                InboundOpts::Http { common_opts } => {
                    ports.port = Some(common_opts.port)
                }
                InboundOpts::Socks { common_opts, .. } => {
                    ports.socks_port = Some(common_opts.port)
                }
                #[cfg(feature = "mixed_port")]
                InboundOpts::Mixed { common_opts, .. } => {
                    ports.mixed_port = Some(common_opts.port)
                }
                #[cfg(feature = "redir")]
                InboundOpts::Redir { common_opts } => {
                    ports.redir_port = Some(common_opts.port)
                }
                #[cfg(feature = "tproxy")]
                InboundOpts::Tproxy { common_opts } => {
                    ports.tproxy_port = Some(common_opts.port)
                }
                #[cfg(feature = "shadowsocks")]
                InboundOpts::Shadowsocks { .. } => {}
                #[cfg(feature = "anytls")]
                InboundOpts::Anytls { .. } => {}
                InboundOpts::Tunnel { .. } => {}
                #[cfg(feature = "hysteria")]
                InboundOpts::Hysteria2 { .. } => {}
            }
        }
        ports
    }

    /// Report LAN exposure if any configured listener permits remote clients.
    pub async fn get_allow_lan(&self) -> bool {
        self.inbound_handlers
            .read()
            .await
            .values()
            .any(|state| state.allow_lan.enabled())
    }

    pub async fn get_bind_address(&self) -> BindAddress {
        let guard = self.inbound_handlers.read().await;
        if let Some((opts, _)) = guard.iter().next() {
            opts.common_opts().listen
        } else {
            BindAddress::default()
        }
    }

    pub(crate) async fn snapshot_options(&self) -> HashSet<InboundOpts> {
        self.inbound_handlers.read().await.keys().cloned().collect()
    }

    pub(crate) async fn has_configured_listeners(&self) -> bool {
        !self.inbound_handlers.read().await.is_empty()
    }

    pub(crate) async fn has_finished_listener(&self) -> bool {
        self.inbound_handlers.read().await.values().any(|handler| {
            handler.task.as_ref().is_some_and(JoinHandle::is_finished)
        })
    }

    pub(crate) async fn restore_options(&self, options: HashSet<InboundOpts>) {
        *self.inbound_handlers.write().await = listener_states(options);
    }

    pub async fn set_allow_lan(&self, allow_lan: bool) {
        let mut guard = self.inbound_handlers.write().await;
        let new_map = guard
            .drain()
            .map(|(mut opts, handler)| {
                handler.allow_lan.set(allow_lan);
                opts.common_opts_mut().allow_lan = allow_lan;
                (opts, handler)
            })
            .collect::<HashMap<_, _>>();
        *guard = new_map;
    }

    pub async fn set_bind_address(&self, bind_address: BindAddress) {
        let mut guard = self.inbound_handlers.write().await;
        let new_map = guard
            .drain()
            .map(|(mut opts, handler)| {
                opts.common_opts_mut().listen = bind_address;
                (opts, handler)
            })
            .collect::<HashMap<_, _>>();
        *guard = new_map;
    }

    pub async fn change_ports(&self, ports: Ports) -> bool {
        let mut guard = self.inbound_handlers.write().await;

        let listeners: InboundHandlerMap = guard
            .extract_if(|opts, _| match &opts {
                #[cfg(feature = "http_port")]
                InboundOpts::Http { common_opts } => {
                    ports.port.is_some() && Some(common_opts.port) != ports.port
                }
                InboundOpts::Socks { common_opts, .. } => {
                    ports.socks_port.is_some()
                        && Some(common_opts.port) != ports.socks_port
                }
                #[cfg(feature = "mixed_port")]
                InboundOpts::Mixed { common_opts, .. } => {
                    ports.mixed_port.is_some()
                        && Some(common_opts.port) != ports.mixed_port
                }
                #[cfg(feature = "redir")]
                InboundOpts::Redir { common_opts } => {
                    ports.redir_port.is_some()
                        && Some(common_opts.port) == ports.redir_port
                }
                #[cfg(feature = "tproxy")]
                InboundOpts::Tproxy { common_opts } => {
                    ports.tproxy_port.is_some()
                        && Some(common_opts.port) == ports.tproxy_port
                }
                #[cfg(feature = "shadowsocks")]
                InboundOpts::Shadowsocks { .. } => false,
                #[cfg(feature = "anytls")]
                InboundOpts::Anytls { .. } => false,
                InboundOpts::Tunnel { .. } => false,
                #[cfg(feature = "hysteria")]
                InboundOpts::Hysteria2 { .. } => false,
            })
            .collect();

        let changed = !listeners.is_empty();

        for (mut opts, handle) in listeners {
            let new_port = match &opts {
                #[cfg(feature = "http_port")]
                InboundOpts::Http { .. } => ports.port,
                InboundOpts::Socks { .. } => ports.socks_port,
                #[cfg(feature = "mixed_port")]
                InboundOpts::Mixed { .. } => ports.mixed_port,
                #[cfg(feature = "redir")]
                InboundOpts::Redir { .. } => ports.redir_port,
                #[cfg(feature = "tproxy")]
                InboundOpts::Tproxy { .. } => ports.tproxy_port,
                #[cfg(feature = "shadowsocks")]
                InboundOpts::Shadowsocks { .. } => None,
                #[cfg(feature = "anytls")]
                InboundOpts::Anytls { .. } => None,
                InboundOpts::Tunnel { .. } => None,
                #[cfg(feature = "hysteria")]
                InboundOpts::Hysteria2 { .. } => None,
            };
            let Some(port) = new_port else {
                warn!(
                    "Port for listener '{}' is not changed",
                    opts.common_opts().name
                );
                continue;
            };
            opts.common_opts_mut().port = port;
            guard.insert(opts, handle);
        }

        changed
    }

    pub async fn get_listeners(&self) -> Vec<InboundEndpoint> {
        let guard = self.inbound_handlers.read().await;
        guard
            .iter()
            .map(|(opts, handler)| {
                let common = opts.common_opts();
                let active = handler.task.as_ref().is_some_and(|h| !h.is_finished());
                InboundEndpoint {
                    name: common.name.clone(),
                    inbound_type: opts.type_name().to_string(),
                    port: common.port,
                    active,
                }
            })
            .collect()
    }

    async fn stop_all_listeners(&self) {
        if let Err(err) =
            Self::stop_all_listener_handles(self.inbound_handlers.clone()).await
        {
            warn!("failed to stop inbound handlers: {}", err);
        }
        debug!("todo for provider");
        /* for handles in self.provider_handles.write().await.values_mut() {
            for (opt, handle) in handles.iter_mut() {
                if let Some(h) = handle.take() {
                    warn!(
                        "Shutting down provider inbound handler: {}",
                        opt.common_opts().name
                    );
                    h.abort();
                }
            }
        } */
    }

    #[allow(dead_code)]
    async fn join_all_listeners(&self) -> Result<(), crate::Error> {
        let handles =
            Self::take_all_listener_handles(self.inbound_handlers.clone()).await;
        Self::abort_and_join_listener_handles(handles).await?;
        debug!("todo join_all_listeners for provider");
        /* for handles in self.provider_handles.write().await.values_mut() {
            for (opt, handle) in handles.iter_mut() {
                if let Some(h) = handle.take() {
                    warn!(
                        "Shutting down provider inbound handler: {}",
                        opt.common_opts().name
                    );
                    h.await.unwrap_or_else(|e| {
                        warn!(
                            "Provider inbound handler {} shutdown with error: {}",
                            opt.common_opts().name,
                            e
                        );
                        last_join_error = Some(e);
                    });
                }
            }
        } */
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InboundEndpoint {
    pub name: String,
    #[serde(rename = "type")]
    pub inbound_type: String,
    pub port: u16,
    pub active: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn listener_error_is_returned_without_waiting_for_other_listeners() {
        let listeners: Vec<InboundListenerFuture> = vec![
            Box::pin(async {
                Err(crate::Error::Operation("listener bind failed".to_owned()))
            }),
            Box::pin(futures::future::pending()),
        ];

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            run_listener_futures(
                listeners,
                tokio_util::sync::CancellationToken::new(),
            ),
        )
        .await
        .expect("listener error should be returned promptly");

        assert!(
            matches!(result, Err(crate::Error::Operation(message)) if message == "listener bind failed")
        );
    }
}
