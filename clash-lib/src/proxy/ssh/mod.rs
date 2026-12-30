use std::{borrow::Cow, io, sync::Arc, time::Duration};

use async_trait::async_trait;

/// Read buffer in front of the SSH transport.
const SSH_READ_BUFFER: usize = 256 * 1024;
const SSH_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Bounds connect + auth.
const SSH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Keepalive replies keep the session alive, so a server that never confirms
/// the channel would otherwise hang setup.
const SSH_CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

mod auth;
mod closable;
mod connector;
use closable::{Closable, CloseGuard, Closer};
use connector::Client;
use russh::{
    Preferred,
    client::{self, Handle},
    kex::*,
    keys::Algorithm,
};

use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::errors::ProxyError,
    impl_default_connector,
    proxy::{BoxedChainedDatagram, BoxedChainedStream},
    session::Session,
};

use super::{
    ConnectorType, DialWithConnector, HandlerCommonOptions, OutboundHandler,
    OutboundType, PlainProxyAPIResponse, ProxyInfo, utils::RemoteConnector,
};

pub struct HandlerOptions {
    pub name: String,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub username: String,
    /// try public key first, then password
    pub password: Option<String>,
    /// TOTP secret, support full config and Rfc6238
    pub totp: Option<totp_rs::Totp>,
    /// key content or path
    /// if contains "PRIVATE KEY", it's raw content, otherwise it's a file path
    /// if so, it can start with "~" to represent home directory,
    pub private_key: Option<String>,
    /// password to protect private key file when `private_key` is a file path
    pub private_key_passphrase: Option<String>,
    /// if empty, will not verify host key
    pub host_key: Option<Vec<String>>,
    /// supported host key algorithms:
    ///   * `ssh-ed25519`
    ///   * `rsa-sha2-256`
    ///   * `rsa-sha2-512`
    ///   * `ssh-rsa` ✨
    ///   * `ecdsa-sha2-nistp256` ✨
    ///   * `ecdsa-sha2-nistp384` ✨
    ///   * `ecdsa-sha2-nistp521` ✨
    pub host_key_algorithms: Option<Vec<Algorithm>>,
}

pub struct Handler {
    opts: HandlerOptions,

    connector: tokio::sync::RwLock<Option<Arc<dyn RemoteConnector>>>,
}

impl_default_connector!(Handler);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ssh")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions) -> Self {
        Self {
            opts,
            connector: Default::default(),
        }
    }
}

/// default values defined in golang's crypto/ssh (used by mihomo)
/// https://github.com/golang/crypto/blob/9290511cd23ab9813a307b7f2615325e3ca98902/ssh/common.go#L65
const KEX_ALGORITHMS: &[Name] = &[
    CURVE25519,
    CURVE25519_PRE_RFC_8731,
    DH_GEX_SHA1,
    DH_GEX_SHA256,
    DH_G14_SHA1,
    DH_G14_SHA256,
    ECDH_SHA2_NISTP256,
    ECDH_SHA2_NISTP384,
    ECDH_SHA2_NISTP521,
    NONE,
    EXTENSION_SUPPORT_AS_CLIENT,
];

/// Cipher preference, following golang's crypto/ssh (used by mihomo): AES-GCM
/// first when the CPU has AES instructions, ChaCha20-Poly1305 first
/// otherwise. russh's own default always leads with ChaCha20-Poly1305, whose
/// OpenSSH variant runs ChaCha20 and Poly1305 as separate passes and costs
/// several times more CPU per byte than hardware AES-GCM. Every SSH channel
/// shares one session task, so that cost caps a connection's throughput.
/// https://github.com/golang/crypto/blob/9290511cd23ab9813a307b7f2615325e3ca98902/ssh/common.go#L37
fn cipher_preference() -> &'static [russh::cipher::Name] {
    use russh::cipher::{
        AES_128_CTR, AES_128_GCM, AES_192_CTR, AES_256_CTR, AES_256_GCM,
        CHACHA20_POLY1305,
    };
    // AES-256-GCM comes before AES-128-GCM, as in russh's defaults.
    const AES_FIRST: &[russh::cipher::Name] = &[
        AES_256_GCM,
        AES_128_GCM,
        CHACHA20_POLY1305,
        AES_128_CTR,
        AES_192_CTR,
        AES_256_CTR,
    ];
    const CHACHA_FIRST: &[russh::cipher::Name] = &[
        CHACHA20_POLY1305,
        AES_256_GCM,
        AES_128_GCM,
        AES_128_CTR,
        AES_192_CTR,
        AES_256_CTR,
    ];
    if has_hardware_aes() {
        AES_FIRST
    } else {
        CHACHA_FIRST
    }
}

fn has_hardware_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "aarch64"
    )))]
    {
        false
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Ssh
    }

    async fn support_udp(&self) -> bool {
        false
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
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

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedChainedStream> {
        let pool_context =
            connector.connection_pool_context(sess.iface.as_ref()).await;
        let (stream, pool_context) = connector
            .connect_stream_with_pool_context(
                resolver,
                self.opts.server.as_str(),
                self.opts.port,
                sess.iface.as_ref(),
                #[cfg(target_os = "linux")]
                sess.so_mark,
                pool_context,
            )
            .await?;

        // key exchange algorithms
        let kex = Cow::Borrowed(KEX_ALGORITHMS);
        // host key algorithms
        let key = match self.opts.host_key_algorithms.clone() {
            Some(host_key_algorithms) => Cow::Owned(host_key_algorithms),
            // An empty list would offer no host key algorithms at all and fail
            // every handshake, so fall back to russh's defaults.
            None => Preferred::DEFAULT.key,
        };
        // Keepalives keep idle tunnels open and detect a dead server in ~60s.
        let mut config = client::Config::default();
        config.inactivity_timeout = None;
        config.keepalive_interval = Some(SSH_KEEPALIVE_INTERVAL);
        config.keepalive_max = 3;
        config.preferred = Preferred {
            kex,
            key,
            cipher: Cow::Borrowed(cipher_preference()),
            ..Default::default()
        };

        let config = Arc::new(config);

        let server_public_key = self.opts.host_key.as_ref().map(|x| {
            x.iter()
                .filter_map(|x| {
                    russh::keys::ssh_key::PublicKey::from_openssh(x).ok()
                })
                .collect::<Vec<_>>()
        });
        let sh = connector::Client { server_public_key };

        // russh reads each packet's length and body with separate unbuffered
        // reads; buffer them so a 32 KiB packet costs well under one syscall.
        // BufReader passes writes straight through.
        let closer = Arc::new(Closer::default());
        let stream = tokio::io::BufReader::with_capacity(
            SSH_READ_BUFFER,
            Closable::new(stream, closer.clone()),
        );
        // Closes the transport unless authentication completes, including when
        // the caller drops this future.
        let close_guard = CloseGuard::new(closer);
        let handshake = async {
            let mut session = client::connect_stream(config, stream, sh)
                .await
                .map_err(io::Error::other)?;
            auth0(&mut session, &self.opts).await?;
            Ok::<_, io::Error>(session)
        };
        let session =
            match tokio::time::timeout(SSH_HANDSHAKE_TIMEOUT, handshake).await {
                Ok(session) => session?,
                Err(_) => return Err(ProxyError::Timeout("ssh handshake").into()),
            };
        // Authenticated: dropping the session handle now ends its task.
        close_guard.disarm();

        let dst = sess.destination.clone();
        let channel = tokio::time::timeout(
            SSH_CHANNEL_OPEN_TIMEOUT,
            session.channel_open_direct_tcpip(
                dst.host(),
                sess.destination.port() as _,
                "0.0.0.0",
                0,
            ),
        )
        .await
        .map_err(|_| ProxyError::Timeout("ssh channel open"))?
        .map_err(io::Error::other)?;
        Ok(super::chained_stream(
            Box::new(channel.into_stream()),
            self.name(),
            pool_context.path_id,
        )
        .await)
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<BoxedChainedDatagram> {
        Err(ProxyError::Unsupported("UDP over SSH".into()).into())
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
            username: Some(self.opts.username.clone()),
            password: self.opts.password.is_some().then_some(true),
            private_key: self.opts.private_key.is_some().then_some(true),
            ..Default::default()
        }
    }
}

async fn auth0(
    client: &mut Handle<Client>,
    opts: &HandlerOptions,
) -> io::Result<()> {
    // The russh error stays inside: it tells auth failures from I/O ones.
    auth::authenticate(client, opts)
        .await
        .map(drop)
        .map_err(|e| {
            tracing::error!("ssh auth failed: {:?}", e);
            io::Error::other(e)
        })
}

#[cfg(test)]
mod algorithm_tests {
    use russh::keys::{EcdsaCurve, PrivateKey};

    use super::*;

    /// russh compiles algorithms per crate feature but still advertises any
    /// name we list, so a missing feature only shows up in the handshake.
    #[test]
    fn preferred_algorithms_are_compiled_in() {
        for name in KEX_ALGORITHMS
            .iter()
            .filter(|name| ![NONE, EXTENSION_SUPPORT_AS_CLIENT].contains(name))
        {
            assert!(ALL_KEX_ALGORITHMS.contains(&name), "{name:?}");
        }
        for name in cipher_preference() {
            assert!(russh::cipher::ALL_CIPHERS.contains(&name), "{name:?}");
        }
        assert!(russh::mac::ALL_MAC_ALGORITHMS.contains(&&russh::mac::HMAC_SHA1));
        assert!(Preferred::DEFAULT.key.contains(&Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256
        }));
        assert!(
            Preferred::DEFAULT
                .key
                .contains(&Algorithm::Rsa { hash: None })
        );
    }

    #[test]
    fn encrypted_private_keys_are_supported() -> anyhow::Result<()> {
        use rand_chacha::rand_core::SeedableRng;

        let mut rng = rand_chacha::ChaCha12Rng::from_seed([7; 32]);
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
        let encrypted = key
            .encrypt(&mut rng, "passphrase")?
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)?;
        let decoded =
            russh::keys::decode_secret_key(&encrypted, Some("passphrase"))?;
        assert_eq!(decoded.public_key(), key.public_key());
        Ok(())
    }
}

#[cfg(all(test, docker_test))]
mod tests {
    use std::path::PathBuf;

    use rand_chacha::rand_core::SeedableRng;
    use russh::keys::HashAlg;
    use tempfile::tempdir;

    use super::{
        super::utils::test_utils::{consts::*, docker_runner::DockerTestRunner},
        *,
    };
    use crate::{
        proxy::utils::test_utils::{
            Suite,
            docker_runner::{DockerTestRunnerBuilder, alloc_docker_port},
            run_test_suites_and_cleanup,
        },
        tests::initialize,
    };

    const PASSWORD: &str = "123456789";

    async fn get_openssh_server_runner(
        ssh_config_path: PathBuf,
        public_key: &str,
        host_port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        let password = format!("USER_PASSWORD={}", PASSWORD);
        DockerTestRunnerBuilder::new()
            .image(IMAGE_OPENSSH)
            .env(&[
                "PUID=1000",
                "PGID=1000",
                "TZ=Etc/UTC",
                "SUDO_ACCESS=true",
                "PASSWORD_ACCESS=true",
                &password,
                &format!("PUBLIC_KEY={public_key}"),
            ])
            .mounts(&[(ssh_config_path.to_str().unwrap(), "/config")])
            .host_port(host_port, 2222)
            .build()
            .await
    }

    fn gen_ssh_key_pair(
        algo: russh::keys::Algorithm,
    ) -> anyhow::Result<(String, String)> {
        let mut rng = rand_chacha::ChaCha12Rng::from_seed(rand::random());
        let ssh_private_key = russh::keys::PrivateKey::random(&mut rng, algo)?;
        let ssh_public_key = ssh_private_key.public_key();

        let ssh_private_key_str = ssh_private_key
            .to_openssh(ssh_key::LineEnding::LF)?
            .to_string();
        let ssh_public_key_str = ssh_public_key.to_openssh()?;

        Ok((ssh_private_key_str, ssh_public_key_str))
    }

    #[derive(Debug)]
    struct TestOption {
        password: bool,                // password or private key
        rsa: bool,                     // rsa or ed25519
        host_key: Option<Vec<String>>, // host key
    }

    async fn test_ssh_inner(opt: TestOption, host_port: u16) -> anyhow::Result<()> {
        tracing::info!("testing ssh, using option: {:?}", opt);

        let temp_dir = tempdir()?;
        let config = temp_dir.path().join("sshd");
        tokio::fs::create_dir_all(&config).await?;
        tokio::fs::write(
            config.join("sshd_config"),
            "Port 2222\nAuthorizedKeysFile .ssh/authorized_keys\nPasswordAuthentication yes\nAllowTcpForwarding yes\nPidFile /config/sshd.pid\n",
        )
        .await?;

        let algorithm = if opt.rsa {
            Algorithm::Rsa { hash: None }
        } else {
            Algorithm::Ed25519
        };
        let (client_key, public_key) = gen_ssh_key_pair(algorithm)?;
        let container = get_openssh_server_runner(
            temp_dir.path().to_path_buf(),
            &public_key,
            host_port,
        )
        .await?;
        let port = if container.container_ip().is_some() {
            2222
        } else {
            host_port
        };
        let password = opt.password.then(|| PASSWORD.to_owned());
        let private_key = (!opt.password).then_some(client_key);

        let opts = HandlerOptions {
            name: "test-ssh".into(),
            common_opts: Default::default(),
            server: container.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port,
            password,
            private_key,
            private_key_passphrase: None,
            username: "linuxserver.io".to_owned(),
            host_key: opt.host_key.clone(),
            host_key_algorithms: Some(vec![
                Algorithm::Ed25519,
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
            ]),
            totp: None,
        };
        let handler: Arc<dyn OutboundHandler> = Arc::new(Handler::new(opts));

        run_test_suites_and_cleanup(handler, container, Suite::tcp_tests()).await
    }

    #[tokio::test]
    async fn test_ssh1() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        test_ssh_inner(
            TestOption {
                password: true,
                rsa: false,
                host_key: None,
            },
            host_port,
        )
        .await
    }

    #[tokio::test]
    async fn test_ssh2() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        test_ssh_inner(
            TestOption {
                password: false,
                rsa: true,
                host_key: None,
            },
            host_port,
        )
        .await
    }

    #[tokio::test]
    async fn test_ssh3() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        test_ssh_inner(
            TestOption {
                password: false,
                rsa: false,
                host_key: None,
            },
            host_port,
        )
        .await
    }

    #[tokio::test]
    async fn test_ssh4() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        // config wrong host key, expect failure
        let (_, wrong_host_key) = gen_ssh_key_pair(Algorithm::Ed25519)?;
        let host_key = Some(vec![wrong_host_key]);
        let res = test_ssh_inner(
            TestOption {
                password: false,
                rsa: false,
                host_key,
            },
            host_port,
        )
        .await;
        assert!(res.is_err());
        Ok(())
    }
}
