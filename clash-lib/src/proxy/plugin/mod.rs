//! Outbound protocols provided by WebAssembly component plugins.
//!
//! A plugin implements the `oxi-proxy:plugin` world in `wit/plugin.wit`. It
//! reaches the network only through the host dialer, so `dialer-proxy`,
//! interface binding and routing marks apply to its connections.

mod engine;
mod io;

use std::{collections::HashMap, fmt::Debug, path::Path, sync::Arc};

use async_trait::async_trait;
use tracing::{debug, info};

pub use self::engine::LoadedPlugin;
use self::engine::{DialerInner, Instance};
use crate::{
    Error,
    app::dns::ThreadSafeDNSResolver,
    config::{
        def::PluginDef,
        internal::proxy::{OutboundPlugin, builtin_types},
    },
    proxy::{
        BoxedChainedDatagram, BoxedChainedStream, ConnectorType, DialWithConnector,
        OutboundHandler, OutboundType, PlainProxyAPIResponse, Plugins, ProxyInfo,
        utils::{GLOBAL_DIRECT_CONNECTOR, RemoteConnector},
    },
    session::Session,
};

/// Compiles the plugins a configuration declares. Compiling a large component
/// takes seconds, so other tasks move off this worker meanwhile.
pub async fn load(
    defs: &HashMap<String, PluginDef>,
    cwd: &Path,
) -> Result<Plugins, Error> {
    // block_in_place where possible: compiling on a pool thread left ~40 MiB
    // more resident for a Python plugin, even after malloc_trim.
    let plugins = match tokio::runtime::Handle::current().runtime_flavor() {
        tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| load_blocking(defs, cwd))
        }
        _ => {
            let (defs, cwd) = (defs.clone(), cwd.to_owned());
            tokio::task::spawn_blocking(move || load_blocking(&defs, &cwd))
                .await
                .map_err(|e| Error::InvalidConfig(format!("loading plugins: {e}")))?
        }
    }?;
    // Compiling a large component (e.g. a Python one) leaves hundreds of MB
    // of freed heap that glibc keeps otherwise.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    if !plugins.by_type.is_empty() {
        unsafe { libc::malloc_trim(0) };
    }
    Ok(plugins)
}

fn load_blocking(
    defs: &HashMap<String, PluginDef>,
    cwd: &Path,
) -> Result<Plugins, Error> {
    let mut by_type = HashMap::with_capacity(defs.len());
    for (name, def) in defs {
        if builtin_types().contains(&name.as_str()) {
            return Err(Error::InvalidConfig(format!(
                "plugin `{name}` has the name of a built-in proxy type"
            )));
        }
        let path = cwd.join(&def.path);
        let plugin = LoadedPlugin::load(name, &path).map_err(|e| {
            Error::InvalidConfig(format!("failed to load plugin `{name}`: {e:#}"))
        })?;
        info!("loaded plugin `{name}` from {}", path.display());
        by_type.insert(name.clone(), Arc::new(plugin));
    }
    Ok(Plugins {
        by_type: Arc::new(by_type),
    })
}

impl Plugins {
    pub fn contains(&self, ty: &str) -> bool {
        self.by_type.contains_key(ty)
    }

    fn get(&self, ty: &str) -> Option<Arc<LoadedPlugin>> {
        self.by_type.get(ty).cloned()
    }
}

pub struct Handler {
    cfg: OutboundPlugin,
    plugin: Arc<LoadedPlugin>,
    options: String,
    connector: std::sync::OnceLock<Arc<dyn RemoteConnector>>,
    instance: tokio::sync::Mutex<Option<Arc<Instance>>>,
    /// What the plugin reported, once it has started.
    udp: std::sync::OnceLock<bool>,
}

impl Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plugin")
            .field("name", &self.cfg.name)
            .field("plugin", &self.plugin.name())
            .finish()
    }
}

impl Handler {
    pub fn new(cfg: OutboundPlugin, plugins: &Plugins) -> Result<Self, Error> {
        let plugin = plugins.get(&cfg.plugin).ok_or_else(|| {
            Error::InvalidConfig(format!(
                "proxy `{}`: unknown type `{}` (no built-in protocol or plugin by \
                 that name)",
                cfg.name, cfg.plugin
            ))
        })?;
        let options = serde_json::to_string(&cfg.raw)
            .map_err(|e| Error::InvalidConfig(e.to_string()))?;
        Ok(Self {
            cfg,
            plugin,
            options,
            connector: Default::default(),
            instance: Default::default(),
            udp: Default::default(),
        })
    }
}

impl Handler {
    // Starts the plugin on first use, and again if a trap stopped it.
    async fn instance(&self) -> std::io::Result<Arc<Instance>> {
        let mut guard = self.instance.lock().await;
        if let Some(i) = guard.as_ref().filter(|i| i.is_alive()) {
            return Ok(i.clone());
        }
        debug!(
            "starting plugin `{}` for {}",
            self.plugin.name(),
            self.cfg.name
        );
        let i = Arc::new(
            Instance::start(&self.plugin, self.options.clone())
                .await
                .map_err(std::io::Error::other)?,
        );
        let _ = self.udp.set(i.supports_udp());
        *guard = Some(i.clone());
        Ok(i)
    }

    async fn dialer(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<DialerInner> {
        let connector = match (self.connector.get().cloned(), &self.cfg.connect_via)
        {
            (Some(c), _) => c,
            (None, None) => GLOBAL_DIRECT_CONNECTOR.clone(),
            // Never dial direct in place of a configured upstream.
            (None, Some(via)) => {
                return Err(ProxyError::InvalidConfig(format!(
                    "{}: dialer-proxy `{via}` is not available",
                    self.cfg.name
                ))
                .into());
            }
        };
        Ok(DialerInner {
            connector,
            resolver,
            iface: sess.iface.clone(),
            #[cfg(target_os = "linux")]
            so_mark: sess.so_mark,
            via_proxy: self.cfg.connect_via.is_some(),
            closed: Default::default(),
        })
    }
}

#[async_trait]
impl DialWithConnector for Handler {
    fn support_dialer(&self) -> Option<&str> {
        self.cfg.connect_via.as_deref()
    }

    async fn register_connector(&self, connector: Arc<dyn RemoteConnector>) {
        let _ = self.connector.set(connector);
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.cfg.name
    }

    fn server_name(&self) -> Option<&str> {
        self.cfg.server.as_deref()
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Plugin
    }

    /// Doesn't start the plugin: before its first use, UDP is assumed.
    async fn support_udp(&self) -> bool {
        self.udp.get().copied().unwrap_or(true)
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<BoxedChainedStream> {
        let dialer = self.dialer(sess, resolver).await?;
        let s = self
            .instance()
            .await?
            .connect_stream(dialer, &sess.destination)
            .await?;
        Ok(super::chained_stream(s, self.name(), None).await)
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<BoxedChainedDatagram> {
        let dialer = self.dialer(sess, resolver).await?;
        let instance = self.instance().await?;
        if !instance.supports_udp() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!(
                    "{}: plugin `{}` does not support UDP",
                    self.cfg.name,
                    self.plugin.name()
                ),
            ));
        }
        let d = instance.connect_datagram(dialer).await?;
        Ok(super::chained_datagram(Box::new(d), self.name(), None).await)
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::None
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

impl PlainProxyAPIResponse for Handler {
    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            plugin: Some(self.plugin.name().into()),
            server: self.cfg.server.clone(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests;

use crate::common::errors::ProxyError;
