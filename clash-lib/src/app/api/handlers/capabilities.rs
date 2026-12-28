use axum::Json;
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    platform: Platform,
    outbound_protocols: Vec<&'static str>,
    features: Vec<&'static str>,
    diagnostics: Diagnostics,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Diagnostics {
    schema_version: u8,
    instance_id: uuid::Uuid,
    features: &'static [&'static str],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Platform {
    os: &'static str,
    architecture: &'static str,
}

pub async fn get(instance_id: uuid::Uuid) -> Json<Capabilities> {
    use crate::config::internal::proxy::OPTIONAL_OUTBOUNDS;

    let mut outbound_protocols = vec!["direct", "reject", "socks5", "vless"];
    let mut features = Vec::new();
    macro_rules! add_feature {
        ($feature:literal, $name:literal) => {
            #[cfg(feature = $feature)]
            features.push($name);
        };
    }
    add_feature!("zero_copy", "zero_copy");
    add_feature!("tls", "tls");
    add_feature!("aws-lc-rs", "aws-lc-rs");
    add_feature!("ring", "ring");
    add_feature!("ws", "ws");
    for &(protocol, feature, enabled) in OPTIONAL_OUTBOUNDS {
        if enabled {
            outbound_protocols.push(protocol);
            features.push(feature);
        }
    }
    add_feature!("plugin", "plugin");

    add_feature!("tun", "tun");
    #[cfg(all(feature = "tproxy", target_os = "linux"))]
    features.push("tproxy");
    #[cfg(all(feature = "redir", target_os = "linux"))]
    features.push("redir");
    add_feature!("http_port", "http_port");
    add_feature!("mixed_port", "mixed_port");
    add_feature!("port", "port");
    add_feature!("xhttp-h3", "xhttp-h3");
    add_feature!("tracing", "tracing");
    add_feature!("reality", "reality");
    add_feature!("vless-encryption", "vless-encryption");
    add_feature!("extended-health-check", "extended-health-check");
    add_feature!("dashboard", "dashboard");

    Json(Capabilities {
        platform: Platform {
            os: std::env::consts::OS,
            architecture: std::env::consts::ARCH,
        },
        outbound_protocols,
        features,
        diagnostics: Diagnostics {
            schema_version: 1,
            instance_id,
            features: &[
                "pathDecision",
                "dnsHealth",
                "tunStatus",
                "flowDetail",
                "flowAttribution",
                "overview",
                "pathProbes",
                "smartDecision",
                "smartMemory",
                "smartChoice",
                "selectorProbes",
                "serviceChecks",
                "chainProbes",
            ],
        },
    })
}

#[cfg(test)]
mod tests {
    use super::get;

    #[tokio::test]
    async fn client_capability_reports_protocols_that_are_always_compiled() {
        let axum::Json(capabilities) = get(uuid::Uuid::new_v4()).await;
        for protocol in ["direct", "reject", "socks5", "vless"] {
            assert!(capabilities.outbound_protocols.contains(&protocol));
        }
    }
}
