use tracing::warn;

use crate::{
    config::internal::proxy::{OutboundVless, OutboundVmess},
    proxy::{
        HandlerCommonOptions,
        converters::vless::{
            build_tls_transport, build_transport, validate_stream_transport,
            xhttp_upload_server_port,
        },
        vmess::{Handler, HandlerOptions},
    },
};

impl TryFrom<OutboundVmess> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundVmess) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundVmess> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundVmess) -> Result<Self, Self::Error> {
        let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
        if skip_cert_verify {
            warn!(
                "skipping TLS cert verification for {}",
                s.common_opts.server
            );
        }

        uuid::Uuid::parse_str(&s.uuid).map_err(|_| {
            crate::Error::InvalidConfig("invalid VMess UUID".to_owned())
        })?;
        let security = s.cipher.as_deref().unwrap_or("auto");
        crate::proxy::vmess::Builder::parse_security(security).map_err(|_| {
            crate::Error::InvalidConfig("invalid VMess cipher".into())
        })?;
        let network = s.network.as_deref();
        let transport = OutboundVless {
            common_opts: s.common_opts.clone(),
            network: s.network.clone(),
            alpn: s.alpn.clone(),
            server_name: s.server_name.clone(),
            tls: s.tls,
            skip_cert_verify: s.skip_cert_verify,
            fingerprint: s.fingerprint.clone(),
            certificate: s.tls_cert.clone(),
            private_key: s.tls_key.clone(),
            #[cfg(feature = "ws")]
            ws_opts: s.ws_opts.clone(),
            h2_opts: s.h2_opts.clone(),
            grpc_opts: s.grpc_opts.clone(),
            xhttp_opts: s.xhttp_opts.clone(),
            ..Default::default()
        };
        validate_stream_transport(&transport, "vmess")?;
        let (server, port) = xhttp_upload_server_port(&transport);
        let h = Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
                ..Default::default()
            },
            server,
            port,
            uuid: s.uuid.clone(),
            alter_id: s.alter_id,
            security: security.to_owned(),
            udp: s.udp.unwrap_or(true),
            transport: build_transport(network, &transport)?,
            tls: build_tls_transport(network, &transport, skip_cert_verify)?,
        });
        Ok(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::internal::proxy::{CommonConfigOptions, XhttpOpt};

    #[test]
    fn vmess_udp_associations_are_destination_bound() -> Result<(), crate::Error> {
        use crate::proxy::OutboundHandler;

        let handler = Handler::try_from(&OutboundVmess {
            uuid: uuid::Uuid::nil().to_string(),
            udp: Some(true),
            ..Default::default()
        })?;
        assert!(handler.single_udp_destination());
        Ok(())
    }

    #[test]
    fn tcp_is_the_same_as_no_network() -> Result<(), crate::Error> {
        for network in [None, Some("tcp".to_owned())] {
            Handler::try_from(&OutboundVmess {
                uuid: uuid::Uuid::nil().to_string(),
                network,
                tls: Some(true),
                ..Default::default()
            })?;
        }
        Ok(())
    }

    /// An ignored pin would leave the user with no check but the CA's.
    #[test]
    fn certificate_pins_are_read() -> Result<(), serde_yaml::Error> {
        use crate::config::internal::proxy::OutboundVless;
        let common = "name: p, server: example.com, port: 443, fingerprint: ab";
        let vmess: OutboundVmess =
            serde_yaml::from_str(&format!("{{{common}, uuid: u, alterId: 0}}"))?;
        let vless: OutboundVless =
            serde_yaml::from_str(&format!("{{{common}, uuid: u}}"))?;
        for pin in [vmess.fingerprint, vless.fingerprint] {
            assert_eq!(pin.as_deref(), Some("ab"));
        }
        Ok(())
    }

    #[test]
    fn invalid_cipher_and_incomplete_client_auth_fail_at_conversion() {
        let mut config = OutboundVmess {
            uuid: uuid::Uuid::nil().to_string(),
            cipher: Some("unrecognised".into()),
            ..Default::default()
        };
        assert!(
            Handler::try_from(&config)
                .unwrap_err()
                .to_string()
                .contains("cipher")
        );
        config.cipher = None;
        config.tls_cert = Some("missing-key".into());
        assert!(
            Handler::try_from(&config)
                .unwrap_err()
                .to_string()
                .contains("both")
        );
    }

    #[test]
    fn test_vmess_network_xhttp() {
        let config = OutboundVmess {
            common_opts: CommonConfigOptions {
                name: "test-vmess-xhttp".into(),
                server: "example.com".to_string(),
                port: 443,
                ..Default::default()
            },
            uuid: uuid::Uuid::nil().to_string(),
            alter_id: 0,
            cipher: Some("auto".to_string()),
            udp: Some(true),
            tls: Some(true),
            skip_cert_verify: Some(true),
            server_name: Some("example.com".to_string()),
            network: Some("xhttp".to_string()),
            xhttp_opts: Some(XhttpOpt {
                path: Some("/vmess-xhttp".to_string()),
                host: Some("example.com".to_string()),
                mode: Some("auto".to_string()),
                headers: None,
                ..Default::default()
            }),
            ..Default::default()
        };

        let handler = Handler::try_from(&config);
        assert!(
            handler.is_ok(),
            "VMess handler with xhttp network should parse successfully"
        );
    }
}
