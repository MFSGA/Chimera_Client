#![allow(dead_code)]

pub mod config_helper;
pub mod consts;
pub mod docker_runner;

use std::{sync::Arc, time::Duration};

use network_interface::NetworkInterfaceConfig as _;
use sysinfo::Networks;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    net::TcpListener,
};

use crate::{
    app::dispatcher::BoxedChainedStream,
    proxy::OutboundHandler,
    session::{Session, SocksAddr},
};

use tracing::{debug, trace};

#[allow(unused_imports)]
pub use docker_runner::{RunAndCleanup, alloc_docker_port};

#[cfg(throughput_test)]
pub fn alloc_port() -> u16 {
    alloc_docker_port()
}

#[cfg(docker_test)]
pub fn use_ci_host_network() -> bool {
    cfg!(target_os = "linux")
        && std::env::var("CLASH_RS_CI")
            .is_ok_and(|value| value.eq_ignore_ascii_case("true"))
}

#[cfg(throughput_test)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct ThroughputResult {
    pub label: String,
    pub profile: String,
    pub destination_kind: String,
    pub upload_mbps: f64,
    pub download_mbps: f64,
    pub upload_stdev_mbps: f64,
    pub download_stdev_mbps: f64,
    pub upload_samples_mbps: Vec<f64>,
    pub download_samples_mbps: Vec<f64>,
    pub runs: usize,
    pub total_bytes: usize,
    pub netem: Option<String>,
}

#[cfg(all(docker_test, throughput_test))]
pub fn write_throughput_result(result: &ThroughputResult) {
    let Some(path) = std::env::var_os("THROUGHPUT_RESULTS_FILE") else {
        return;
    };

    use std::io::Write as _;

    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .expect("THROUGHPUT_RESULTS_FILE: cannot open for append");
    let mut line = serde_json::to_string(result)
        .expect("ThroughputResult serialization failed");
    line.push('\n');
    file.write_all(line.as_bytes())
        .expect("THROUGHPUT_RESULTS_FILE: write failed");
}

#[cfg(throughput_test)]
fn throughput_profile_dir(test_exe: &std::path::Path) -> Option<&std::path::Path> {
    let parent = test_exe.parent()?;
    if parent.file_name().and_then(|name| name.to_str()) == Some("deps") {
        return parent.parent();
    }

    test_exe
        .ancestors()
        .find(|ancestor| {
            ancestor.file_name().and_then(|name| name.to_str()) == Some("build")
        })?
        .parent()
}

#[cfg(throughput_test)]
fn throughput_profile_name(test_exe: &std::path::Path) -> Option<&str> {
    throughput_profile_dir(test_exe)?.file_name()?.to_str()
}

#[cfg(throughput_test)]
fn clash_rs_binary_path(test_exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let binary_name = if cfg!(windows) {
        "clash-rs.exe"
    } else {
        "clash-rs"
    };
    Some(throughput_profile_dir(test_exe)?.join(binary_name))
}

#[cfg(throughput_test)]
fn current_throughput_profile_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|test_exe| throughput_profile_name(&test_exe).map(str::to_owned))
        .unwrap_or_else(|| {
            if cfg!(debug_assertions) {
                "debug".to_owned()
            } else {
                "release".to_owned()
            }
        })
}

#[cfg(throughput_test)]
pub fn find_clash_rs_binary() -> std::path::PathBuf {
    let test_exe = std::env::current_exe().unwrap_or_else(|error| {
        panic!("cannot locate the current test executable: {error}")
    });
    let profile = throughput_profile_name(&test_exe).unwrap_or("unknown");
    let binary = clash_rs_binary_path(&test_exe).unwrap_or_else(|| {
        panic!(
            "cannot determine Cargo profile directory from {}",
            test_exe.display()
        )
    });
    if binary.is_file() {
        return binary;
    }

    let build_command = match profile {
        "debug" => "cargo build -p clash-rs".to_owned(),
        "release" => "cargo build --release -p clash-rs".to_owned(),
        profile => format!("cargo build --profile {profile} -p clash-rs"),
    };
    panic!(
        "clash-rs {profile} binary not found at {}; run `{build_command}` with the same Cargo target directory first",
        binary.display()
    )
}

#[cfg(all(docker_test, throughput_test))]
fn samples_mbps(samples: &[std::time::Duration], payload_bytes: usize) -> Vec<f64> {
    let megabits = payload_bytes as f64 * 8.0 / 1_000_000.0;
    samples.iter().map(|d| megabits / d.as_secs_f64()).collect()
}

#[cfg(all(docker_test, throughput_test))]
fn median_mbps(samples: &[f64]) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[sorted.len() / 2]
}

#[cfg(all(docker_test, throughput_test))]
fn stdev_mbps(mbps: &[f64]) -> f64 {
    if mbps.len() < 2 {
        return 0.0;
    }
    let mean = mbps.iter().sum::<f64>() / mbps.len() as f64;
    let var = mbps.iter().map(|x| (x - mean).powi(2)).sum::<f64>()
        / (mbps.len() - 1) as f64;
    var.sqrt()
}

#[cfg(all(docker_test, throughput_test))]
async fn socks5_connect(
    proxy_addr: std::net::SocketAddr,
    target_host: &str,
    target_port: u16,
) -> std::io::Result<tokio::net::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(proxy_addr).await?;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 || resp[1] != 0x00 {
        return Err(std::io::Error::other("SOCKS5 auth negotiation failed"));
    }

    let mut req = Vec::with_capacity(10 + target_host.len());
    if let Ok(ip) = target_host.parse::<std::net::Ipv4Addr>() {
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
        req.extend_from_slice(&ip.octets());
    } else {
        let host_bytes = target_host.as_bytes();
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        return Err(std::io::Error::other(format!(
            "SOCKS5 CONNECT failed: REP={}",
            hdr[1]
        )));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        _ => {}
    }
    Ok(stream)
}

#[cfg(all(docker_test, throughput_test))]
async fn wait_for_port(port: u16, timeout_secs: u64) -> anyhow::Result<()> {
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        if tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .is_ok()
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("port {} not ready after {}s", port, timeout_secs);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

#[cfg(all(docker_test, throughput_test))]
fn validate_throughput_route(config_yaml: &str) -> anyhow::Result<()> {
    // GLOBAL can select DIRECT without consulting MATCH. Never report such a
    // measurement as proxy throughput, even if the echo server is reachable.
    let config: serde_yaml::Value = serde_yaml::from_str(config_yaml)
        .map_err(|_| anyhow::anyhow!("invalid throughput YAML"))?;
    anyhow::ensure!(
        config["mode"].as_str() == Some("rule")
            && config["rules"].as_sequence().is_some_and(|rules| {
                rules.len() == 1 && rules[0].as_str() == Some("MATCH,proxy")
            })
            && config["proxies"].as_sequence().is_some_and(|proxies| {
                proxies
                    .iter()
                    .any(|proxy| proxy["name"].as_str() == Some("proxy"))
            }),
        "throughput requires rule mode with MATCH,proxy and a proxy named proxy"
    );
    Ok(())
}

#[cfg(all(docker_test, throughput_test))]
fn throughput_destinations(
    linux_ci: bool,
    client_ip: Option<&str>,
    gateway_ip: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    if linux_ci {
        // All throughput peers run on bridge networks. The echo listener
        // is on the host. Avoid probing unrelated interfaces and relying
        // on Docker Desktop's DNS name on the Linux runner.
        let address = client_ip.or(gateway_ip).ok_or_else(|| {
            anyhow::anyhow!("missing Docker bridge gateway for throughput echo")
        })?;
        return Ok(vec![address.to_owned()]);
    }
    Ok(destination_list(gateway_ip.map(str::to_owned)))
}

#[cfg(all(docker_test, throughput_test))]
async fn wait_upload_receipt(
    conn: &mut (impl AsyncRead + Unpin),
    deadline: Duration,
) -> anyhow::Result<()> {
    let mut sync = [0; 1];
    tokio::time::timeout(deadline, conn.read_exact(&mut sync))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "timed out waiting for echo upload receipt after {deadline:?}"
            )
        })??;
    anyhow::ensure!(sync == [0xAC], "invalid sync marker: {sync:?}");
    Ok(())
}

#[cfg(all(docker_test, throughput_test))]
pub async fn clash_process_e2e_throughput(
    binary: &std::path::Path,
    config_yaml: &str,
    label: &str,
    socks_port: u16,
    echo_port: u16,
    gateway_ip: Option<String>,
    payload_bytes: usize,
) -> anyhow::Result<ThroughputResult> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    validate_throughput_route(config_yaml)?;
    let client_ip = std::env::var("CLIENT_IP").ok().filter(|s| !s.is_empty());
    let destinations = throughput_destinations(
        use_ci_host_network(),
        client_ip.as_deref(),
        gateway_ip.as_deref(),
    )?;
    let work_dir = tempfile::tempdir()?;
    std::fs::write(work_dir.path().join("config.yaml"), config_yaml)?;

    let mut child = tokio::process::Command::new(binary)
        .arg("--directory")
        .arg(work_dir.path())
        .arg("-c")
        .arg("config.yaml")
        .arg("--compatibility=false")
        .kill_on_drop(true)
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .map_err(|e| anyhow::anyhow!("failed to spawn clash-rs: {e}"))?;

    let echo_listener = std::sync::Arc::new(
        tokio::net::TcpListener::bind(format!("0.0.0.0:{echo_port}")).await?,
    );
    let mut payload = vec![0; payload_bytes];
    let mut state = 0x9e37_79b9_u32;
    for byte in &mut payload {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = (state >> 24) as u8;
    }
    let payload = std::sync::Arc::new(payload);

    wait_for_port(socks_port, 90).await.inspect_err(|_| {
        match child.try_wait() {
            Ok(Some(status)) => {
                eprintln!(
                    "[clash-rs/{label}] exited early (status: {status}) before \
                     SOCKS port {socks_port} became ready"
                );
            }
            Ok(None) => {
                eprintln!(
                    "[clash-rs/{label}] still running after 90s but SOCKS port \
                     {socks_port} never became ready; killing"
                );
            }
            Err(ref err) => {
                eprintln!("[clash-rs/{label}] try_wait failed: {err}");
            }
        }
        child.start_kill().ok();
    })?;

    let mut last_err = anyhow::anyhow!("no destinations");
    const RUNS: usize = 3;

    for dest in &destinations {
        let mut upload_samples = Vec::with_capacity(RUNS);
        let mut download_samples = Vec::with_capacity(RUNS);
        let mut dest_ok = true;

        for run in 1..=RUNS {
            let listener_clone = echo_listener.clone();
            let pbe = payload_bytes;
            let expected_payload = payload.clone();
            let echo_task = tokio::spawn(async move {
                let chunk_size = 64 * 1024_usize;
                let mut buf = vec![0u8; chunk_size];
                let (mut stream, _) = listener_clone.accept().await?;
                let mut received = 0usize;
                let mut upload_matches = true;
                while received < pbe {
                    let read_len = chunk_size.min(pbe - received);
                    let n = stream.read(&mut buf[..read_len]).await?;
                    if n == 0 {
                        anyhow::bail!("echo: premature EOF on receive");
                    }
                    if buf[..n] != expected_payload[received..received + n] {
                        upload_matches = false;
                    }
                    received += n;
                }

                stream.write_all(&[0xACu8]).await?;
                stream.flush().await?;
                let mut ack = [0u8; 1];
                stream.read_exact(&mut ack).await?;
                if ack != [0xCAu8] {
                    anyhow::bail!("echo server: invalid barrier ACK {ack:?}");
                }

                let mut sent = 0usize;
                while sent < pbe {
                    let to_send = chunk_size.min(pbe - sent);
                    stream
                        .write_all(&expected_payload[sent..sent + to_send])
                        .await?;
                    sent += to_send;
                }
                stream.flush().await?;
                anyhow::ensure!(upload_matches, "echo: upload payload mismatch");
                anyhow::Ok(())
            });

            // The outer Docker deadline may cancel this whole future.
            let echo_task = tokio_util::task::AbortOnDropHandle::new(echo_task);
            let proxy_addr: std::net::SocketAddr =
                format!("127.0.0.1:{socks_port}").parse().unwrap();
            let mut conn = match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                socks5_connect(proxy_addr, dest, echo_port),
            )
            .await
            {
                Ok(Ok(conn)) => conn,
                Ok(Err(err)) => {
                    last_err = err.into();
                    dest_ok = false;
                    break;
                }
                Err(_) => {
                    last_err = anyhow::anyhow!("socks5_connect timeout");
                    dest_ok = false;
                    break;
                }
            };

            let upload_start = std::time::Instant::now();
            let chunk_size = 64 * 1024_usize;
            let mut sent = 0usize;
            while sent < payload_bytes {
                let to_send = chunk_size.min(payload_bytes - sent);
                if let Err(err) =
                    conn.write_all(&payload[sent..sent + to_send]).await
                {
                    last_err = err.into();
                    dest_ok = false;
                    break;
                }
                sent += to_send;
            }
            if !dest_ok {
                break;
            }
            if let Err(err) = conn.flush().await {
                last_err = err.into();
                dest_ok = false;
                break;
            }

            if let Err(err) =
                wait_upload_receipt(&mut conn, Duration::from_secs(30)).await
            {
                last_err = err.context(format!(
                    "{label} upload {run}/{RUNS} ({payload_bytes} bytes)"
                ));
                dest_ok = false;
                break;
            }
            let upload_elapsed = upload_start.elapsed();

            // Allocate before releasing the echo server. Otherwise data already
            // buffered during allocation inflates the reported download rate.
            let mut downloaded = vec![0u8; payload_bytes];
            let download_start = std::time::Instant::now();
            if let Err(err) = conn.write_all(&[0xCAu8]).await {
                last_err = err.into();
                dest_ok = false;
                break;
            }
            if let Err(err) = conn.flush().await {
                last_err = err.into();
                dest_ok = false;
                break;
            }

            let mut received = 0usize;
            while received < payload_bytes {
                let read_len = chunk_size.min(payload_bytes - received);
                match conn
                    .read(&mut downloaded[received..received + read_len])
                    .await
                {
                    Ok(0) => {
                        last_err = anyhow::anyhow!("premature EOF on download");
                        dest_ok = false;
                        break;
                    }
                    Ok(n) => {
                        received += n;
                    }
                    Err(err) => {
                        last_err = err.into();
                        dest_ok = false;
                        break;
                    }
                }
            }
            if !dest_ok {
                break;
            }
            let download_elapsed = download_start.elapsed();

            echo_task.await??;
            anyhow::ensure!(
                downloaded == *payload,
                "throughput download payload mismatch for {label}"
            );
            upload_samples.push(upload_elapsed);
            download_samples.push(download_elapsed);
        }

        if dest_ok {
            let upload_samples_mbps = samples_mbps(&upload_samples, payload_bytes);
            let download_samples_mbps =
                samples_mbps(&download_samples, payload_bytes);
            let result = ThroughputResult {
                label: label.to_owned(),
                profile: current_throughput_profile_name(),
                destination_kind: destination_kind(
                    dest,
                    client_ip.as_deref(),
                    gateway_ip.as_deref(),
                )
                .to_owned(),
                upload_mbps: median_mbps(&upload_samples_mbps),
                download_mbps: median_mbps(&download_samples_mbps),
                upload_stdev_mbps: stdev_mbps(&upload_samples_mbps),
                download_stdev_mbps: stdev_mbps(&download_samples_mbps),
                upload_samples_mbps,
                download_samples_mbps,
                runs: RUNS,
                total_bytes: payload_bytes,
                netem: None,
            };
            tracing::info!(
                "e2e throughput [{} via {}, profile={}] ({} MiB, {} runs): upload={:.1}+/-{:.1} Mbps \
                 download={:.1}+/-{:.1} Mbps",
                label,
                result.destination_kind,
                result.profile,
                payload_bytes / 1024 / 1024,
                RUNS,
                result.upload_mbps,
                result.upload_stdev_mbps,
                result.download_mbps,
                result.download_stdev_mbps,
            );
            child.kill().await?;
            write_throughput_result(&result);
            return Ok(result);
        }
    }

    let _ = child.kill().await;
    Err(last_err)
}

#[cfg(all(test, docker_test, throughput_test))]
mod throughput_metrics_tests {
    use super::{
        clash_rs_binary_path, destination_kind, median_mbps, samples_mbps,
        stdev_mbps, throughput_profile_name,
    };

    #[test]
    fn linux_throughput_selects_only_the_bridge_gateway_or_explicit_client() {
        let gateway = Some("172.17.0.1");
        assert_eq!(
            super::throughput_destinations(true, None, gateway).unwrap(),
            ["172.17.0.1"]
        );
        assert_eq!(
            super::throughput_destinations(true, Some("192.0.2.1"), gateway)
                .unwrap(),
            ["192.0.2.1"]
        );
        assert!(super::throughput_destinations(true, None, None).is_err());
    }

    #[tokio::test]
    async fn throughput_receipt_detects_stalls_and_wrong_markers() {
        use tokio::io::AsyncWriteExt;
        let (mut client, mut server) = tokio::io::duplex(2);
        let wait = std::time::Duration::from_millis(10);
        let stalled = super::wait_upload_receipt(&mut client, wait)
            .await
            .unwrap_err();
        assert!(stalled.to_string().contains("timed out"));
        server.write_all(&[0, 0xAC]).await.unwrap();
        assert!(super::wait_upload_receipt(&mut client, wait).await.is_err());
        super::wait_upload_receipt(&mut client, wait).await.unwrap();
    }

    #[test]
    fn throughput_requires_an_explicit_proxy_route() {
        let valid = "mode: rule\nproxies: [{name: proxy}]\nrules: ['MATCH,proxy']";
        super::validate_throughput_route(valid).unwrap();
        for invalid in [
            valid.replace("mode: rule", "mode: global"),
            valid.replace("name: proxy", "name: other"),
            valid.replace("MATCH,proxy", "MATCH,DIRECT"),
            valid.replace("['MATCH,proxy']", "['MATCH,DIRECT', 'MATCH,proxy']"),
            "mode: rule".to_owned(),
        ] {
            assert!(super::validate_throughput_route(&invalid).is_err());
        }
    }

    #[test]
    fn throughput_cli_binary_uses_test_target_dir_and_profile() {
        let target_dir = tempfile::tempdir().expect("temporary Cargo target dir");
        let deps_test_exe = target_dir
            .path()
            .join("custom-target")
            .join("ci-fast")
            .join("deps")
            .join("clash_lib-test");
        let build_test_exe = target_dir
            .path()
            .join("custom-target")
            .join("ci-fast")
            .join("build")
            .join("clash-lib")
            .join("hash")
            .join("out")
            .join("clash_lib-test");
        let binary_name = if cfg!(windows) {
            "clash-rs.exe"
        } else {
            "clash-rs"
        };
        let expected_binary = target_dir
            .path()
            .join("custom-target")
            .join("ci-fast")
            .join(binary_name);

        assert_eq!(throughput_profile_name(&deps_test_exe), Some("ci-fast"));
        assert_eq!(
            clash_rs_binary_path(&deps_test_exe),
            Some(expected_binary.clone())
        );
        assert_eq!(throughput_profile_name(&build_test_exe), Some("ci-fast"));
        assert_eq!(clash_rs_binary_path(&build_test_exe), Some(expected_binary));
    }

    #[test]
    fn throughput_metrics_use_decimal_megabits_per_second() {
        use std::time::Duration;
        let times = [1, 4, 2].map(Duration::from_secs);
        let rates = samples_mbps(&times, 1_000_000);
        assert_eq!(median_mbps(&rates), 4.0);
        assert_eq!(stdev_mbps(&rates[..1]), 0.0);
        assert!((stdev_mbps(&rates) - (28.0_f64 / 3.0).sqrt()).abs() < 1e-12);
        assert_eq!(rates, [8.0, 2.0, 4.0]);
    }

    #[test]
    fn throughput_destination_kind_records_fallback_without_ip_addresses() {
        assert_eq!(
            destination_kind("host.docker.internal", None, Some("172.18.0.1")),
            "host_docker_internal"
        );
        assert_eq!(
            destination_kind("172.18.0.1", None, Some("172.18.0.1")),
            "docker_gateway"
        );
        assert_eq!(
            destination_kind("10.1.2.3", Some("10.1.2.3"), Some("172.18.0.1")),
            "client_ip"
        );
        assert_eq!(
            destination_kind("192.0.2.5", None, Some("172.18.0.1")),
            "host_interface"
        );
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Suite {
    PingPongTcp,
    PingPongUdp,
    LatencyTcp,
    DnsUdp,
}

impl Suite {
    pub const fn all() -> &'static [Suite] {
        &[
            Suite::PingPongTcp,
            Suite::PingPongUdp,
            Suite::LatencyTcp,
            Suite::DnsUdp,
        ]
    }

    pub const fn tcp_tests() -> &'static [Suite] {
        &[Suite::PingPongTcp, Suite::LatencyTcp]
    }
}

pub async fn run_test_suites_and_cleanup(
    handler: Arc<dyn OutboundHandler>,
    docker_test_runner: impl RunAndCleanup,
    suites: &[Suite],
) -> anyhow::Result<()> {
    let gateway_ip = docker_test_runner.docker_gateway_ip();
    let suites = suites.to_vec();

    docker_test_runner
        .run_and_cleanup(async move {
            for suite in suites {
                match suite {
                    Suite::PingPongTcp => {
                        ping_pong_tcp_test(handler.clone(), gateway_ip.clone())
                            .await?;
                    }
                    Suite::PingPongUdp | Suite::LatencyTcp | Suite::DnsUdp => {
                        tracing::warn!(
                            "docker test suite is not migrated yet: {:?}",
                            suite
                        );
                    }
                }
            }
            Ok(())
        })
        .await
}

#[cfg(all(docker_test, throughput_test))]
fn destination_kind(
    destination: &str,
    client_ip: Option<&str>,
    gateway_ip: Option<&str>,
) -> &'static str {
    if client_ip == Some(destination) {
        "client_ip"
    } else if destination == "host.docker.internal" {
        "host_docker_internal"
    } else if gateway_ip == Some(destination) {
        "docker_gateway"
    } else {
        "host_interface"
    }
}

fn destination_list(gateway_ip: Option<String>) -> Vec<String> {
    let mut destination_list = vec!["host.docker.internal".to_owned()];
    if let Some(ip) = gateway_ip {
        debug!("gateway_ip Ip: {}", ip);
        destination_list.push(ip);
    }
    if let Ok(ip) = std::env::var("CLIENT_IP") {
        debug!("client Ip: {}", &ip);
        destination_list.insert(0, ip);
    } else {
        debug!("CLIENT_IP env not set, ");
        match Networks::new_with_refreshed_list() {
            Ok(mut networks) => {
                networks.refresh(true);

                trace!("networks: {:?}", networks);
                // 收集所有有流量的网卡的 IPv4 地址
                let mut active_interfaces = networks
                    .iter()
                    .filter(|(_, data)| {
                        data.mac_address().to_string() != "00:00:00:00:00:00"
                    })
                    .collect::<Vec<_>>();

                // 按流量排序：优先按发送流量降序，其次按接收流量降序
                active_interfaces.sort_by(|a, b| {
                    b.1.total_transmitted()
                        .cmp(&a.1.total_transmitted())
                        .then_with(|| {
                            b.1.total_received().cmp(&a.1.total_received())
                        })
                });
                for (iface_name, data) in active_interfaces {
                    trace!("Processing interface: {:?}, {:#?}", iface_name, data);

                    // 获取该网卡的所有 IP 地址
                    for ip_network in data.ip_networks() {
                        let addr = ip_network.addr;
                        // 只添加 IPv4 地址，排除 loopback
                        if addr.is_ipv4() && !addr.is_loopback() {
                            let ip_str = addr.to_string();
                            // 跳过已存在的 IP
                            if !destination_list.contains(&ip_str) {
                                debug!(
                                    "Found IPv4 address on {:?}: {}",
                                    iface_name, ip_str
                                );
                                destination_list.push(ip_str);
                            }
                        }
                    }
                }
            }
            Err(error) => debug!("failed to enumerate network interfaces: {error}"),
        }

        if let Ok(interfaces) = network_interface::NetworkInterface::show() {
            for iface in interfaces {
                for addr in iface.addr {
                    if let network_interface::Addr::V4(v4) = addr
                        && !v4.ip.is_loopback()
                        && !v4.ip.is_link_local()
                    {
                        let ip_str = v4.ip.to_string();
                        if !destination_list.contains(&ip_str) {
                            debug!(
                                "Found IPv4 address via network-interface on {}: {}",
                                iface.name, ip_str
                            );
                            destination_list.push(ip_str);
                        }
                    }
                }
            }
        }
    }
    destination_list
}

async fn ping_pong_tcp_test(
    handler: Arc<dyn OutboundHandler>,
    gateway_ip: Option<String>,
) -> anyhow::Result<()> {
    let resolver = config_helper::build_dns_resolver().await?;
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();

    async fn serve_connection<T>(incoming: T) -> anyhow::Result<()>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let (mut read_half, mut write_half) = split(incoming);
        let mut buf = [0u8; 5];

        for _ in 0..100 {
            read_half.read_exact(&mut buf).await?;
            anyhow::ensure!(&buf == b"hello", "unexpected tcp request payload");
        }

        for _ in 0..100 {
            write_half.write_all(b"world").await?;
            write_half.flush().await?;
        }

        Ok(())
    }

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    if let Err(err) = serve_connection(stream).await {
                        tracing::warn!("tcp ping-pong target connection failed: {err:?}");
                    }
                }
                _ = &mut shutdown_rx => return Ok::<_, anyhow::Error>(()),
            }
        }
    });

    async fn proxy_roundtrip(stream: BoxedChainedStream) -> anyhow::Result<()> {
        let (mut read_half, mut write_half) = split(stream);
        let mut buf = [0u8; 5];

        for _ in 0..100 {
            write_half.write_all(b"hello").await?;
        }
        write_half.flush().await?;

        for _ in 0..100 {
            read_half.read_exact(&mut buf).await?;
            anyhow::ensure!(&buf == b"world", "unexpected tcp response payload");
        }

        Ok(())
    }

    let mut first_error = None;
    for destination in destination_list(gateway_ip) {
        let dst: SocksAddr = (destination.clone(), port).try_into()?;
        let sess = Session {
            destination: dst.clone(),
            ..Default::default()
        };

        let stream = match tokio::time::timeout(
            Duration::from_secs(5),
            handler.connect_stream(&sess, resolver.clone()),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                tracing::warn!("tcp ping-pong connect failed for {dst:?}: {err:?}");
                first_error.get_or_insert_with(|| anyhow::Error::new(err));
                continue;
            }
            Err(_) => {
                tracing::warn!("tcp ping-pong connect timed out for {dst:?}");
                continue;
            }
        };

        match tokio::time::timeout(Duration::from_secs(5), proxy_roundtrip(stream))
            .await
        {
            Ok(Ok(())) => {
                let _ = shutdown_tx.send(());
                let _ = server_task.await?;
                return Ok(());
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    "tcp ping-pong roundtrip failed for {dst:?}: {err:?}"
                );
                first_error.get_or_insert(err);
            }
            Err(_) => {
                tracing::warn!("tcp ping-pong roundtrip timed out for {dst:?}");
            }
        }
    }

    let _ = shutdown_tx.send(());
    let _ = server_task.await?;

    Err(first_error
        .unwrap_or_else(|| anyhow::anyhow!("all tcp ping-pong destinations failed")))
}
