use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use rmcp::{
    ErrorData, ServerHandler,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
};
use serde_json::{Value, json};
use tower::ServiceExt;

#[derive(Clone)]
pub struct ChimeraMcp {
    pub api: Router,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Connection {
    flow_id: String,
    instance_id: String,
}

type ResultData = Result<CallToolResult, ErrorData>;

fn summary(v: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|k| v.get(k).map(|val| (k.to_string(), val.clone())))
            .collect(),
    )
}

#[tool_router]
impl ChimeraMcp {
    async fn read(&self, path: &str) -> Result<Value, ErrorData> {
        let failed = || {
            ErrorData::internal_error(
                "Diagnostic unavailable or response too large",
                None,
            )
        };
        let request = Request::get(path)
            .body(Body::empty())
            .map_err(|_| failed())?;
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.api.clone().oneshot(request),
        )
        .await
        .map_err(|_| failed())?
        .map_err(|_| failed())?;
        if !response.status().is_success() {
            return Err(ErrorData::invalid_params(
                format!(
                    "Diagnostic unavailable ({}). Refresh the snapshot.",
                    response.status()
                ),
                None,
            ));
        }
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .map_err(|_| failed())?;
        serde_json::from_slice(&bytes).map_err(|_| failed())
    }

    #[tool(
        description = "Read the controller instance and current network phase.",
        annotations(read_only_hint = true)
    )]
    async fn get_status(&self) -> ResultData {
        Ok(CallToolResult::structured(summary(
            &self.read("/diagnostics").await?,
            &[
                "instanceId",
                "phase",
                "configVersion",
                "networkVersion",
                "policyVersion",
            ],
        )))
    }

    #[tool(
        description = "Inspect passive network health and recent failures without sending probes.",
        annotations(read_only_hint = true)
    )]
    async fn diagnose_network(&self) -> ResultData {
        Ok(CallToolResult::structured(summary(
            &self.read("/diagnostics").await?,
            &[
                "instanceId",
                "capturedAtMs",
                "phase",
                "dnsStatus",
                "tunStatus",
                "attempts",
            ],
        )))
    }

    #[tool(
        description = "Inspect passive DNS group health. Unknown is not evidence of failure.",
        annotations(read_only_hint = true)
    )]
    async fn get_dns_health(&self) -> ResultData {
        let v = self.read("/dns/health").await?;
        let mut result = summary(&v, &["enabled", "status", "passive"]);
        result["groups"] = Value::Array(
            v["groups"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|g| {
                    let group = match g["name"].as_str() {
                        Some("main") => "main",
                        Some("fallback") => "fallback",
                        _ => "auxiliary",
                    };
                    json!({"group":group,"status":g["status"]})
                })
                .collect(),
        );
        Ok(CallToolResult::structured(result))
    }

    #[tool(
        description = "Show TUN readiness. This does not verify OS routes.",
        annotations(read_only_hint = true)
    )]
    async fn get_tun_status(&self) -> ResultData {
        Ok(CallToolResult::structured(summary(
            &self.read("/diagnostics").await?,
            &["instanceId", "tunStatus"],
        )))
    }

    #[tool(
        description = "List up to 16 recent unsuccessful decisions, including stale attempts.",
        annotations(read_only_hint = true)
    )]
    async fn list_connection_failures(&self) -> ResultData {
        Ok(CallToolResult::structured(summary(
            &self.read("/diagnostics").await?,
            &["instanceId", "attempts"],
        )))
    }

    #[tool(
        description = "Read a historical flow decision using instance and flow UUIDs from list_connection_failures. Missing history is inconclusive.",
        annotations(read_only_hint = true)
    )]
    async fn explain_connection(
        &self,
        Parameters(input): Parameters<Connection>,
    ) -> ResultData {
        let parse = |s: &str| {
            uuid::Uuid::parse_str(s)
                .map_err(|_| ErrorData::invalid_params("Expected UUID", None))
        };
        let path = format!(
            "/flows/{}?instanceId={}",
            parse(&input.flow_id)?,
            parse(&input.instance_id)?
        );
        let v = self.read(&path).await?;
        Ok(CallToolResult::structured(summary(
            &v,
            &[
                "instanceId",
                "flowId",
                "decision",
                "networkVersion",
                "policyVersion",
                "configVersion",
            ],
        )))
    }

    #[tool(
        description = "Top 10 anonymized flow groups by cumulative bytes, including closed flows. Counts apply to groups.",
        annotations(read_only_hint = true)
    )]
    async fn get_flows(&self) -> ResultData {
        let v = self.read("/flows?top=10&include_closed=true").await?;
        let groups: Vec<_> = v
            .as_array()
            .into_iter()
            .flatten()
            .take(10)
            .map(|g| {
                summary(
                    g,
                    &[
                        "activeCount",
                        "closedCount",
                        "uploadTotal",
                        "downloadTotal",
                        "bytesTotal",
                        "endReasons",
                    ],
                )
            })
            .collect();
        Ok(CallToolResult::structured(json!({"groups":groups})))
    }
}

#[tool_handler]
impl ServerHandler for ChimeraMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "chimera",
                env!("CARGO_PKG_VERSION"),
            ))
    }
}
