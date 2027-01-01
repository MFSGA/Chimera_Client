use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use erased_serde::Serialize;

use crate::{
    Error,
    app::remote_content_manager::{
        healthcheck::HealthCheck,
        providers::{Provider, ProviderType, ProviderVehicleType},
    },
    proxy::AnyOutboundHandler,
};

use super::{ProxyProvider, ProxyProviderContentSnapshot};

/// A plain provider that holds a list of outbound handlers (proxies).
/// No vehicle no background update.
/// Used in GroupOutbounds to manage proxy health checks.
pub struct PlainProvider {
    name: String,
    proxies: Vec<AnyOutboundHandler>,
    hc: Arc<HealthCheck>,
}

impl PlainProvider {
    pub fn new(
        name: String,
        proxies: Vec<AnyOutboundHandler>,
        hc: HealthCheck,
    ) -> anyhow::Result<Self> {
        let hc = Arc::new(hc);

        if proxies.is_empty() {
            return Err(
                Error::InvalidConfig(format!("{name}: proxies is empty")).into()
            );
        }

        hc.start();

        Ok(Self { name, proxies, hc })
    }
}

#[async_trait]
impl Provider for PlainProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn vehicle_type(&self) -> ProviderVehicleType {
        ProviderVehicleType::Compatible
    }

    fn typ(&self) -> ProviderType {
        ProviderType::Proxy
    }

    async fn initialize(&self) -> std::io::Result<()> {
        Ok(())
    }

    async fn update(&self) -> std::io::Result<()> {
        Ok(())
    }

    async fn as_map(&self) -> HashMap<String, Box<dyn Serialize + Send>> {
        let mut m: HashMap<String, Box<dyn Serialize + Send>> = HashMap::new();

        m.insert("name".to_owned(), Box::new(self.name().to_string()));
        m.insert("type".to_owned(), Box::new(self.typ().to_string()));
        m.insert(
            "vehicleType".to_owned(),
            Box::new(self.vehicle_type().to_string()),
        );

        m
    }
}

#[async_trait]
impl ProxyProvider for PlainProvider {
    async fn proxies(&self) -> Vec<AnyOutboundHandler> {
        self.proxies.clone()
    }

    #[cfg(feature = "mcp")]
    fn cached_member_count(&self) -> Option<usize> {
        Some(self.proxies.len())
    }

    async fn strict_content_snapshot(&self) -> Option<ProxyProviderContentSnapshot> {
        Some(ProxyProviderContentSnapshot {
            revision: 1, // The plain provider is immutable after construction.
            proxies: self.proxies.clone(),
        })
    }

    async fn touch(&self) {
        self.hc.touch().await;
    }

    fn request_smart_recovery(&self) {
        self.hc.request_smart_recovery();
    }

    async fn resume_healthcheck(&self) {
        self.hc.resume();
    }

    async fn healthcheck(&self) {
        self.hc.check().await;
    }
}
