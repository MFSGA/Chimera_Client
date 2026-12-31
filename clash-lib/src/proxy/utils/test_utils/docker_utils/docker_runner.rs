#![allow(dead_code)]

use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
    sync::atomic::{AtomicU16, Ordering},
};

use bollard::{
    API_DEFAULT_VERSION, Docker,
    config::ContainerInspectResponse,
    models::{ContainerCreateBody, HostConfig, Mount, MountType, PortBinding},
    query_parameters::{
        CreateContainerOptions, CreateImageOptionsBuilder, LogsOptionsBuilder,
        RemoveContainerOptions, StartContainerOptions,
    },
};
use futures::{StreamExt, TryStreamExt};
use tokio::net::TcpStream;

const FIRST_DOCKER_TEST_PORT: u16 = 30001;
const PORT: u16 = 10002;
const EXPOSED_PORTS: &[&str] = &["10002/tcp", "10002/udp"];
const TIMEOUT_DURATION: u64 = 120;

static PORT_COUNTER: AtomicU16 = AtomicU16::new(FIRST_DOCKER_TEST_PORT);

pub struct DockerTestRunner {
    instance: Docker,
    id: String,
    inspect: ContainerInspectResponse,
}

impl DockerTestRunner {
    pub async fn try_new(body: ContainerCreateBody) -> anyhow::Result<Self> {
        let docker = connect_docker()?;

        if let Some(image) = body.image.as_deref() {
            ensure_image_available(&docker, image).await?;
        }

        let container = docker
            .create_container(Some(CreateContainerOptions::default()), body)
            .await?;
        let id = container.id;

        if let Err(err) = docker
            .start_container(&id, Some(StartContainerOptions::default()))
            .await
        {
            let _ = docker
                .remove_container(
                    &id,
                    Some(RemoveContainerOptions {
                        force: true,
                        ..Default::default()
                    }),
                )
                .await;
            return Err(err.into());
        }

        let inspect = docker.inspect_container(&id, None).await?;
        Ok(Self {
            instance: docker,
            id,
            inspect,
        })
    }

    pub fn container_ip(&self) -> Option<String> {
        self.inspect
            .network_settings
            .as_ref()
            .and_then(|settings| settings.networks.as_ref())
            .and_then(|networks| {
                networks
                    .values()
                    .find_map(|network| network.ip_address.clone())
                    .filter(|ip| !ip.is_empty())
            })
    }

    pub fn gateway_ip(&self) -> Option<String> {
        self.inspect
            .network_settings
            .as_ref()
            .and_then(|settings| settings.networks.as_ref())
            .and_then(|networks| {
                networks
                    .values()
                    .find_map(|network| network.gateway.clone())
                    .filter(|ip| !ip.is_empty())
            })
    }

    pub async fn wait_host_tcp_ready(
        host: &str,
        port: u16,
        timeout: std::time::Duration,
    ) -> anyhow::Result<()> {
        let addr: SocketAddr = format!("{host}:{port}").parse()?;
        wait_tcp_ready(addr, timeout, TcpStream::connect).await
    }

    #[cfg(all(docker_test, throughput_test))]
    pub async fn apply_netem(
        &self,
        delay_ms: u32,
        loss_pct: f32,
    ) -> anyhow::Result<()> {
        use super::consts::IMAGE_NETEM;
        use bollard::query_parameters::WaitContainerOptionsBuilder;
        use futures::StreamExt as _;

        let tc_cmd = format!(
            "tc qdisc add dev eth0 root netem delay {}ms loss {}%",
            delay_ms, loss_pct
        );
        let network_mode = format!("container:{}", self.id);

        let body = ContainerCreateBody {
            image: Some(IMAGE_NETEM.to_owned()),
            cmd: Some(vec!["sh".to_owned(), "-c".to_owned(), tc_cmd]),
            host_config: Some(HostConfig {
                network_mode: Some(network_mode),
                cap_add: Some(vec!["NET_ADMIN".to_owned()]),
                auto_remove: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        };

        let sidecar = self
            .instance
            .create_container(Some(CreateContainerOptions::default()), body)
            .await?;

        self.instance
            .start_container(
                &sidecar.id,
                None::<bollard::query_parameters::StartContainerOptions>,
            )
            .await?;

        let mut wait_stream = self.instance.wait_container(
            &sidecar.id,
            Some(
                WaitContainerOptionsBuilder::new()
                    .condition("not-running")
                    .build(),
            ),
        );
        while let Some(result) = wait_stream.next().await {
            match result {
                Ok(status) => {
                    if status.status_code != 0 {
                        self.instance
                            .remove_container(
                                &sidecar.id,
                                Some(RemoveContainerOptions {
                                    force: true,
                                    ..Default::default()
                                }),
                            )
                            .await
                            .ok();
                        anyhow::bail!(
                            "netem sidecar exited with code {}: {:?}",
                            status.status_code,
                            status.error
                        );
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }

        self.instance
            .remove_container(
                &sidecar.id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await
            .ok();

        Ok(())
    }

    async fn print_recent_logs(&self) {
        let options = LogsOptionsBuilder::new()
            .stdout(true)
            .stderr(true)
            .tail("200")
            .build();
        let mut logs = self.instance.logs(&self.id, Some(options));
        let mut output = String::new();

        while let Some(item) = logs.next().await {
            match item {
                Ok(line) => output.push_str(&line.to_string()),
                Err(err) => {
                    eprintln!("failed to read docker logs for {}: {err}", self.id);
                    return;
                }
            }
        }

        if !output.trim().is_empty() {
            eprintln!(
                "\n--- docker logs for {} ---\n{}\n--- end docker logs ---",
                self.id, output
            );
        }
    }

    pub async fn cleanup(self) -> anyhow::Result<()> {
        self.instance
            .remove_container(
                &self.id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await?;
        Ok(())
    }
}

#[derive(Default)]
pub struct MultiDockerTestRunner {
    runners: Vec<DockerTestRunner>,
}

impl MultiDockerTestRunner {
    pub async fn add(
        &mut self,
        creator: impl Future<Output = anyhow::Result<DockerTestRunner>>,
    ) -> anyhow::Result<()> {
        match creator.await {
            Ok(runner) => {
                self.runners.push(runner);
                Ok(())
            }
            Err(err) => {
                tracing::warn!(
                    "cannot start container, please check the docker environment, \
                     error: {:?}",
                    err
                );
                for runner in std::mem::take(&mut self.runners) {
                    let _ = runner.cleanup().await;
                }
                Err(err)
            }
        }
    }

    pub fn add_with_runner(&mut self, runner: DockerTestRunner) {
        self.runners.push(runner);
    }
}

#[async_trait::async_trait]
pub trait RunAndCleanup {
    fn docker_gateway_ip(&self) -> Option<String>;

    async fn run_and_cleanup(
        self,
        f: impl Future<Output = anyhow::Result<()>> + Send + 'static,
    ) -> anyhow::Result<()>;
}

#[async_trait::async_trait]
impl RunAndCleanup for DockerTestRunner {
    fn docker_gateway_ip(&self) -> Option<String> {
        self.gateway_ip()
    }

    async fn run_and_cleanup(
        self,
        f: impl Future<Output = anyhow::Result<()>> + Send + 'static,
    ) -> anyhow::Result<()> {
        let result = run_with_timeout(f).await;
        if result.is_err() {
            self.print_recent_logs().await;
        }
        self.cleanup().await?;
        result
    }
}

#[async_trait::async_trait]
impl RunAndCleanup for MultiDockerTestRunner {
    fn docker_gateway_ip(&self) -> Option<String> {
        self.runners.iter().find_map(DockerTestRunner::gateway_ip)
    }

    async fn run_and_cleanup(
        self,
        f: impl Future<Output = anyhow::Result<()>> + Send + 'static,
    ) -> anyhow::Result<()> {
        let result = run_with_timeout(f).await;
        if result.is_err() {
            for runner in &self.runners {
                runner.print_recent_logs().await;
            }
        }
        for runner in self.runners {
            runner.cleanup().await?;
        }
        result
    }
}

async fn run_with_timeout(
    f: impl Future<Output = anyhow::Result<()>> + Send + 'static,
) -> anyhow::Result<()> {
    tokio::select! {
        result = f => result,
        _ = tokio::time::sleep(std::time::Duration::from_secs(TIMEOUT_DURATION)) => {
            tracing::warn!("docker test runner timed out");
            Err(anyhow::anyhow!("timeout"))
        }
    }
}

#[derive(Debug)]
pub struct DockerTestRunnerBuilder {
    image: String,
    host_config: HostConfig,
    exposed_ports: Vec<String>,
    cmd: Option<Vec<String>>,
    env: Option<Vec<String>>,
    entrypoint: Option<Vec<String>>,
}

impl Default for DockerTestRunnerBuilder {
    fn default() -> Self {
        Self {
            image: "hello-world".to_owned(),
            host_config: get_host_config(PORT),
            exposed_ports: EXPOSED_PORTS
                .iter()
                .map(|port| (*port).to_owned())
                .collect(),
            cmd: None,
            env: None,
            entrypoint: None,
        }
    }
}

impl DockerTestRunnerBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn image(mut self, image: &str) -> Self {
        self.image = image.to_owned();
        self
    }

    pub fn env(mut self, env: &[&str]) -> Self {
        self.env = Some(env.iter().map(|value| (*value).to_owned()).collect());
        self
    }

    pub fn cmd(mut self, cmd: &[&str]) -> Self {
        self.cmd = Some(cmd.iter().map(|value| (*value).to_owned()).collect());
        self
    }

    pub fn entrypoint(mut self, entrypoint: &[&str]) -> Self {
        self.entrypoint =
            Some(entrypoint.iter().map(|value| (*value).to_owned()).collect());
        self
    }

    pub fn host_port(mut self, host_port: u16, container_port: u16) -> Self {
        self.exposed_ports = vec![
            format!("{}/tcp", container_port),
            format!("{}/udp", container_port),
        ];
        self.host_config.port_bindings = Some(
            [
                (
                    format!("{}/tcp", container_port),
                    Some(vec![PortBinding {
                        host_ip: Some("0.0.0.0".to_owned()),
                        host_port: Some(host_port.to_string()),
                    }]),
                ),
                (
                    format!("{}/udp", container_port),
                    Some(vec![PortBinding {
                        host_ip: Some("0.0.0.0".to_owned()),
                        host_port: Some(host_port.to_string()),
                    }]),
                ),
            ]
            .into_iter()
            .collect(),
        );
        self
    }

    /// Keep QUIC on the host's loopback route without leaving the container's
    /// network namespace, where netem applies to eth0.
    pub fn loopback_udp_port(self, host_port: u16, container_port: u16) -> Self {
        self.loopback_port(host_port, format!("{container_port}/udp"))
    }

    #[cfg(feature = "vmess")]
    pub fn loopback_tcp_port(self, host_port: u16, container_port: u16) -> Self {
        self.loopback_port(host_port, format!("{container_port}/tcp"))
    }

    fn loopback_port(mut self, host_port: u16, port: String) -> Self {
        self.exposed_ports = vec![port.clone()];
        self.host_config.port_bindings = Some(HashMap::from([(
            port,
            Some(vec![PortBinding {
                host_ip: Some(super::consts::LOCAL_ADDR.to_owned()),
                host_port: Some(host_port.to_string()),
            }]),
        )]));
        self
    }

    pub fn host_network(mut self) -> Self {
        self.exposed_ports = Vec::new();
        self.host_config.network_mode = Some("host".to_owned());
        self.host_config.port_bindings = None;
        self
    }

    #[allow(dead_code)]
    pub fn no_port(mut self) -> Self {
        self.exposed_ports = vec![];
        self.host_config.port_bindings = Some(HashMap::new());
        self
    }

    pub fn mounts(mut self, pairs: &[(&str, &str)]) -> Self {
        self.host_config.mounts = Some(
            pairs
                .iter()
                .map(|(source, target)| Mount {
                    target: Some((*target).to_owned()),
                    source: Some((*source).to_owned()),
                    typ: Some(MountType::BIND),
                    read_only: Some(false),
                    ..Default::default()
                })
                .collect(),
        );
        self
    }

    #[allow(dead_code)]
    pub fn sysctls(mut self, sysctls: &[(&str, &str)]) -> Self {
        self.host_config.sysctls = Some(
            sysctls
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
        );

        self
    }

    #[allow(dead_code)]
    pub fn cap_add(mut self, caps: &[&str]) -> Self {
        self.host_config.cap_add =
            Some(caps.iter().map(|x| x.to_string()).collect());
        self
    }

    #[allow(dead_code)]
    pub fn net_mode(mut self, mode: &str) -> Self {
        self.host_config.network_mode = Some(mode.to_string());
        self
    }

    pub async fn build(self) -> anyhow::Result<DockerTestRunner> {
        DockerTestRunner::try_new(ContainerCreateBody {
            image: Some(self.image),
            tty: Some(true),
            cmd: self.cmd,
            env: self.env,
            entrypoint: self.entrypoint,
            exposed_ports: Some(self.exposed_ports),
            host_config: Some(self.host_config),
            ..Default::default()
        })
        .await
    }
}

pub fn alloc_docker_port() -> u16 {
    PORT_COUNTER.fetch_add(1, Ordering::Relaxed)
}

pub fn get_host_config(port: u16) -> HostConfig {
    HostConfig {
        port_bindings: Some(
            [
                (
                    format!("{}/tcp", port),
                    Some(vec![PortBinding {
                        host_ip: Some("0.0.0.0".to_owned()),
                        host_port: Some(port.to_string()),
                    }]),
                ),
                (
                    format!("{}/udp", port),
                    Some(vec![PortBinding {
                        host_ip: Some("0.0.0.0".to_owned()),
                        host_port: Some(port.to_string()),
                    }]),
                ),
            ]
            .into_iter()
            .collect::<HashMap<_, _>>(),
        ),
        ..Default::default()
    }
}

fn connect_docker() -> anyhow::Result<Docker> {
    match std::env::var("DOCKER_HOST").ok() {
        Some(url)
            if url.starts_with("http://")
                || url.starts_with("https://")
                || url.starts_with("tcp://") =>
        {
            Ok(Docker::connect_with_http(&url, 60, API_DEFAULT_VERSION)?)
        }
        Some(url) if url.starts_with("unix://") || url.starts_with("npipe://") => {
            Ok(Docker::connect_with_socket(&url, 60, API_DEFAULT_VERSION)?)
        }
        Some(url) => anyhow::bail!("invalid DOCKER_HOST url: {}", url),
        None => Ok(Docker::connect_with_socket_defaults()?),
    }
}

async fn ensure_image_available(docker: &Docker, image: &str) -> anyhow::Result<()> {
    match docker
        .inspect_image(
            image,
            None::<bollard::query_parameters::InspectImageOptions>,
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(error) if is_image_not_found(&error) => {
            docker
                .create_image(
                    Some(CreateImageOptionsBuilder::new().from_image(image).build()),
                    None,
                    None,
                )
                .try_collect::<Vec<_>>()
                .await?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn is_image_not_found(error: &bollard::errors::Error) -> bool {
    matches!(
        error,
        bollard::errors::Error::DockerResponseServerError {
            status_code: 404,
            ..
        }
    )
}

async fn wait_tcp_ready<F, Fut, T>(
    addr: SocketAddr,
    timeout: std::time::Duration,
    mut connect: F,
) -> anyhow::Result<()>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = std::io::Result<T>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match tokio::time::timeout_at(deadline, connect(addr)).await {
            Ok(Ok(_stream)) => return Ok(()),
            Ok(Err(err)) => {
                if tokio::time::Instant::now() >= deadline {
                    anyhow::bail!(
                        "host service {} was not ready in {:?}: {}",
                        addr,
                        timeout,
                        err
                    );
                }
                tokio::time::sleep_until(
                    (tokio::time::Instant::now()
                        + std::time::Duration::from_millis(100))
                    .min(deadline),
                )
                .await;
            }
            Err(_) => anyhow::bail!(
                "host service {} was not ready in {:?}: connect attempt timed out",
                addr,
                timeout
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use super::{DockerTestRunnerBuilder, is_image_not_found, wait_tcp_ready};

    #[test]
    fn loopback_udp_port_replaces_default_ports_without_host_networking() {
        let builder = DockerTestRunnerBuilder::new().loopback_udp_port(30123, 8443);
        assert_eq!(builder.exposed_ports, ["8443/udp"]);
        assert!(builder.host_config.network_mode.is_none());
        let bindings = builder.host_config.port_bindings.unwrap();
        assert_eq!(bindings.len(), 1);
        let published = bindings["8443/udp"].as_ref().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].host_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(published[0].host_port.as_deref(), Some("30123"));
    }

    #[test]
    fn only_missing_images_trigger_registry_pulls() {
        let not_found = bollard::errors::Error::DockerResponseServerError {
            status_code: 404,
            message: "No such image".to_owned(),
        };
        let server_error = bollard::errors::Error::DockerResponseServerError {
            status_code: 500,
            message: "daemon unavailable".to_owned(),
        };

        assert!(is_image_not_found(&not_found));
        assert!(!is_image_not_found(&server_error));
    }

    #[tokio::test]
    async fn tcp_readiness_deadline_cancels_a_pending_connect() {
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            wait_tcp_ready(
                "127.0.0.1:10002".parse::<SocketAddr>().unwrap(),
                Duration::from_millis(10),
                |_| std::future::pending::<std::io::Result<()>>(),
            ),
        )
        .await;

        assert!(matches!(result, Ok(Err(_))));
    }
}
