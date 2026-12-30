use std::time::Duration;

use tracing::warn;

use crate::{
    config::internal::proxy::OutboundAnytls,
    proxy::{
        HandlerCommonOptions,
        anytls::{Handler, HandlerOptions, PoolOptions},
        transport::TlsClient,
    },
};

const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

impl TryFrom<OutboundAnytls> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundAnytls) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundAnytls> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundAnytls) -> Result<Self, Self::Error> {
        let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
        if skip_cert_verify {
            warn!(
                "skipping TLS cert verification for {}",
                s.common_opts.server
            );
        }
        let mut client = TlsClient::new_with_client_auth(
            skip_cert_verify,
            s.sni
                .clone()
                .unwrap_or_else(|| s.common_opts.server.clone()),
            s.alpn
                .clone()
                .or_else(|| Some(DEFAULT_ALPN.map(str::to_owned).to_vec())),
            None,
            s.tls_cert.as_deref(),
            s.tls_key.as_deref(),
        )?;

        if let Some(pin) = &s.fingerprint {
            let pin = pin.replace(':', "").to_ascii_lowercase();
            if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(crate::Error::InvalidConfig(
                    "anytls fingerprint must be a SHA-256 certificate digest"
                        .to_owned(),
                ));
            }
            client.fingerprint = Some(pin);
        }

        let handler = Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
                ..Default::default()
            },
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            password: s.password.clone(),
            udp: s.udp.unwrap_or_default(),
            tls: Some(crate::proxy::transport::browser_tls::with_fingerprint(
                client,
                s.client_fingerprint.as_deref(),
            )?),
            transport: None,
        });
        if s.idle_session_check_interval.is_some()
            || s.idle_session_timeout.is_some()
            || s.min_idle_session.is_some()
        {
            return Ok(handler.with_pool(PoolOptions {
                check_interval: s
                    .idle_session_check_interval
                    .map(Duration::from_secs),
                idle_timeout: s.idle_session_timeout.map(Duration::from_secs),
                min_idle: usize::try_from(s.min_idle_session.unwrap_or_default())
                    .map_err(|_| {
                        crate::Error::InvalidConfig(
                            "invalid min-idle-session".into(),
                        )
                    })?,
            }));
        }
        Ok(handler)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_pin_and_unknown_client_fingerprint_fail_at_conversion() {
        let mut config = OutboundAnytls {
            fingerprint: Some("00:11".into()),
            skip_cert_verify: Some(true),
            ..Default::default()
        };
        assert!(Handler::try_from(&config).is_err());
        config.fingerprint = Some(["AB"; 32].join(":"));
        assert!(Handler::try_from(&config).is_ok());
        config.client_fingerprint = Some("unsupported".into());
        assert!(Handler::try_from(&config).is_err());
    }
}
