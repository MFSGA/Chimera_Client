use super::{
    AnyStream, ConnectorType, DialWithConnector, HandlerCommonOptions,
    OutboundHandler, OutboundType, PlainProxyAPIResponse, ProxyInfo,
    transport::Transport, utils::RemoteConnector,
};
use crate::{
    app::{dns::ThreadSafeDNSResolver, flow::NetworkPathId},
    impl_default_connector,
    proxy::{BoxedChainedDatagram, BoxedChainedStream},
    session::Session,
};
use async_trait::async_trait;
use std::{io, sync::Arc};

mod vmess_impl;
pub(crate) use vmess_impl::Builder;

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub alter_id: u16,
    pub security: String,
    pub udp: bool,
    pub transport: Option<Box<dyn Transport>>,
    pub tls: Option<Box<dyn Transport>>,
}

pub struct Handler {
    opts: HandlerOptions,

    connector: tokio::sync::RwLock<Option<Arc<dyn RemoteConnector>>>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vmess")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl_default_connector!(Handler);

impl Handler {
    pub fn new(opts: HandlerOptions) -> Self {
        Self {
            opts,
            connector: Default::default(),
        }
    }

    async fn open_transport(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<(AnyStream, Vec<NetworkPathId>)> {
        let context = connector.connection_pool_context(sess.iface.as_ref()).await;
        if let Some(transport) = &self.opts.transport {
            transport.set_ipv6_resolver(resolver.clone());
            if let Some((stream, connected)) = transport
                .try_reuse_stream_with_pool_metadata(context.clone())
                .await?
            {
                // Routing may have changed while the logical stream was opening.
                let current =
                    connector.connection_pool_context(sess.iface.as_ref()).await;
                current.verify_reused_path(&connected)?;
                return Ok((stream, connected.path_id.into_iter().collect()));
            }
            if let Some(connected) = transport
                .connect_stream_with_connector_and_path_ids(
                    sess,
                    resolver.clone(),
                    connector,
                )
                .await?
            {
                return Ok(connected);
            }
        }

        let (mut stream, connected) = connector
            .connect_stream_with_pool_context(
                resolver,
                &self.opts.server,
                self.opts.port,
                sess.iface.as_ref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
                context,
            )
            .await?;
        if let Some(tls) = &self.opts.tls {
            stream = tls.proxy_stream(stream).await?;
        }
        let paths = connected.path_id.clone().into_iter().collect();
        if let Some(transport) = &self.opts.transport {
            stream = transport
                .proxy_stream_with_pool_context(stream, connected)
                .await?;
        }
        Ok((stream, paths))
    }

    fn builder(&self, sess: &Session) -> io::Result<vmess_impl::Builder> {
        vmess_impl::Builder::new(&vmess_impl::VmessOption {
            uuid: self.opts.uuid.to_owned(),
            alter_id: self.opts.alter_id,
            security: self.opts.security.to_owned(),
            dst: sess.destination.clone(),
        })
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    async fn reset_connection_pool(&self) -> io::Result<u32> {
        match &self.opts.transport {
            Some(transport) => transport.reset_connection_pool().await,
            None => Ok(0),
        }
    }

    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    /// The protocol of the outbound handler
    fn proto(&self) -> OutboundType {
        OutboundType::Vmess
    }

    /// whether the outbound handler support UDP
    async fn support_udp(&self) -> bool {
        self.opts.udp
    }

    fn single_udp_destination(&self) -> bool {
        true
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::All
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedStream> {
        let connector =
            self.connector.read().await.clone().unwrap_or_else(|| {
                crate::proxy::utils::GLOBAL_DIRECT_CONNECTOR.clone()
            });
        self.connect_stream_with_connector(sess, resolver, connector.as_ref())
            .await
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedChainedDatagram> {
        let connector =
            self.connector.read().await.clone().unwrap_or_else(|| {
                crate::proxy::utils::GLOBAL_DIRECT_CONNECTOR.clone()
            });
        self.connect_datagram_with_connector(sess, resolver, connector.as_ref())
            .await
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        let (stream, paths) = self.open_transport(sess, resolver, connector).await?;
        let s = self.builder(sess)?.proxy_stream(stream).await?;
        Ok(super::chained_stream(s, self.name(), paths).await)
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedDatagram> {
        let (stream, paths) = self.open_transport(sess, resolver, connector).await?;
        let d = self.builder(sess)?.proxy_datagram(stream).await?;
        Ok(super::chained_datagram(Box::new(d), self.name(), paths).await)
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

impl PlainProxyAPIResponse for Handler {
    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            server: Some(self.opts.server.clone()),
            port: Some(self.opts.port),
            alter_id: Some(self.opts.alter_id),
            cipher: Some(self.opts.security.clone()),
            tls: self.opts.tls.is_some().then_some(true),
            ..Default::default()
        }
    }
}

#[cfg(all(test, docker_test))]
mod tests {
    use std::{sync::Arc, time::Duration};

    use serde_json::json;

    use super::Handler;
    use crate::{
        config::internal::proxy::OutboundVmess,
        proxy::utils::test_utils::{
            Suite, alloc_docker_port,
            config_helper::test_config_base_dir,
            consts::{IMAGE_VMESS, LOCAL_ADDR},
            docker_runner::{DockerTestRunner, DockerTestRunnerBuilder},
            run_test_suites_and_cleanup,
        },
        tests::initialize,
    };

    async fn round_trip(network: &str) -> anyhow::Result<()> {
        initialize();
        let port = alloc_docker_port();
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let config: OutboundVmess = serde_yaml::from_str(&format!(
            r#"
name: test-vmess
server: {LOCAL_ADDR}
port: {port}
uuid: {uuid}
alterId: 0
tls: true
skip-cert-verify: true
servername: example.org
network: {network}
ws-opts:
  path: /
  headers:
    Host: example.org
grpc-opts:
  grpc-service-name: example!
h2-opts:
  host: [example.org]
  path: /test
"#
        ))?;
        let handler = Arc::new(Handler::try_from(config)?);
        let server_network = if network == "h2" { "http" } else { network };
        let server = json!({
            "inbounds": [{
                "port": 10002,
                "protocol": "vmess",
                "settings": {"clients": [{"id": uuid}]},
                "streamSettings": {
                    "network": server_network,
                    "security": "tls",
                    "tlsSettings": {"certificates": [{
                        "certificateFile": "/etc/ssl/v2ray/fullchain.pem",
                        "keyFile": "/etc/ssl/v2ray/privkey.pem"
                    }]},
                    "grpcSettings": {"serviceName": "example!"},
                    "httpSettings": {"host": ["example.org"], "path": "/test"}
                }
            }],
            "outbounds": [{"protocol": "freedom"}]
        });
        let mut file = tempfile::NamedTempFile::new()?;
        serde_json::to_writer(&mut file, &server)?;
        let certs = test_config_base_dir().join("certs");
        let cert = certs.join("example.org.pem");
        let key = certs.join("example.org-key.pem");
        let runner = DockerTestRunnerBuilder::new()
            .image(IMAGE_VMESS)
            .mounts(&[
                (file.path().to_str().unwrap(), "/etc/v2ray/config.json"),
                (cert.to_str().unwrap(), "/etc/ssl/v2ray/fullchain.pem"),
                (key.to_str().unwrap(), "/etc/ssl/v2ray/privkey.pem"),
            ])
            .loopback_tcp_port(port, 10002)
            .build()
            .await?;
        if let Err(err) = DockerTestRunner::wait_host_tcp_ready(
            LOCAL_ADDR,
            port,
            Duration::from_secs(20),
        )
        .await
        {
            runner.cleanup().await?;
            return Err(err);
        }
        run_test_suites_and_cleanup(handler, runner, &[Suite::PingPongTcp]).await
    }

    #[cfg(feature = "ws")]
    #[tokio::test]
    async fn test_vmess_ws() -> anyhow::Result<()> {
        round_trip("ws").await
    }

    #[tokio::test]
    async fn test_vmess_grpc() -> anyhow::Result<()> {
        round_trip("grpc").await
    }

    #[tokio::test]
    async fn test_vmess_h2() -> anyhow::Result<()> {
        round_trip("h2").await
    }
}
