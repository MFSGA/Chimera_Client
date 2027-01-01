use super::{
    actions::{Operator, Proposal, Receipt},
    active::Access,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    service::RequestContext,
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
struct ConfigInput {
    payload: String,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Connection {
    flow_id: String,
    instance_id: String,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct FlowQuery {
    flow_id: String,
    instance_id: String,
    /// Only request local app and interface names with explicit user consent.
    #[serde(default)]
    include_labels: bool,
}

type ResultData = Result<CallToolResult, ErrorData>;

pub(super) fn summary(v: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|k| v.get(k).map(|val| (k.to_string(), val.clone())))
            .collect(),
    )
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Page {
    #[serde(default)]
    offset: u32,
    /// Defaults to 25. Must be between 1 and 100.
    limit: Option<u32>,
}

impl Page {
    fn path(&self, resource: &str) -> Result<String, ErrorData> {
        let limit = self.limit.unwrap_or(25);
        if !(1..=100).contains(&limit) {
            return Err(ErrorData::invalid_params("limit must be 1 to 100", None));
        }
        Ok(format!(
            "/__mcp/{resource}?offset={}&limit={limit}",
            self.offset
        ))
    }
}

fn config_summary(config: &Value) -> Value {
    let mut result = summary(
        config,
        &[
            "mode",
            "log-level",
            "ipv6",
            "allow-lan",
            "port",
            "socks-port",
            "mixed-port",
            "redir-port",
            "tproxy-port",
        ],
    );
    result["tun"] = summary(&config["tun"], &["enable", "auto-route"]);
    result
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProxyPage {
    #[serde(default)]
    offset: u32,
    /// Defaults to 25. Must be between 1 and 100.
    limit: Option<u32>,
    /// Use an ID from list_proxy_providers to inspect subscription members.
    provider_id: Option<String>,
}

fn provider_key(raw: &str) -> Result<uuid::Uuid, ErrorData> {
    uuid::Uuid::parse_str(raw)
        .map_err(|_| ErrorData::invalid_params("Invalid provider ID", None))
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct MatchInput {
    /// ID returned by list_rule_providers.
    provider_id: String,
    /// ASCII hostname or IP, optionally with port. Default 443.
    target: String,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RouteInput {
    /// ASCII host or IP, with optional port. Defaults to 443.
    target: String,
    /// tcp (default) or udp.
    network: Option<String>,
    /// Optional known IP for a domain. Never resolved by this tool.
    resolved_ip: Option<String>,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct BackupInput {
    /// Optional configured service ID. Smart only. Run check_service without a chain first. Exclusive with target.
    service_id: Option<String>,
    /// Group UUID from list_proxies or explain_route.
    group_id: String,
    /// Optional TCP destination for Smart site learning.
    target: Option<String>,
}

pub(super) fn target_query(target: &str) -> Result<String, ErrorData> {
    let addr = super::providers::destination(target)
        .ok_or_else(|| ErrorData::invalid_params("Invalid host or port", None))?;
    Ok(url::form_urlencoded::Serializer::new(String::new())
        .append_pair("target", &addr.to_string())
        .finish())
}

impl Connection {
    fn path(&self) -> Result<String, ErrorData> {
        let parse = |s: &str| {
            uuid::Uuid::parse_str(s)
                .map_err(|_| ErrorData::invalid_params("Expected UUID", None))
        };
        Ok(format!(
            "/flows/{}?instanceId={}",
            parse(&self.flow_id)?,
            parse(&self.instance_id)?
        ))
    }
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ServiceInput {
    /// Configured ID from list_probe_options. Never supply a URL.
    service_id: String,
    /// Optional chain, with current front and at most one alternative.
    chain_id: Option<String>,
    node_ids: Vec<String>,
}
#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProbeOptions {
    chain_id: Option<String>,
    group_id: Option<String>,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProbeInput {
    /// Optional manual group ID. Its current path is included automatically.
    group_id: Option<String>,
    /// IDs from list_probe_options. At most three including the current node.
    node_ids: Vec<String>,
    /// www.gstatic.com (default) or www.cloudflare.com.
    target: Option<String>,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReportInput {
    report_id: Option<String>,
}

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SwitchInput {
    report_id: String,
    node_id: String,
}

fn key(value: &str) -> Result<uuid::Uuid, ErrorData> {
    uuid::Uuid::parse_str(value)
        .map_err(|_| ErrorData::invalid_params("Expected UUID", None))
}

#[tool_router]
impl ChimeraMcp {
    pub(super) async fn read(&self, path: &str) -> Result<Value, ErrorData> {
        self.read_with(path, None).await
    }

    async fn flow_evidence(
        &self,
        input: &Connection,
        labels: bool,
    ) -> Result<Value, ErrorData> {
        self.read_with(&input.path()?, Some(super::context::Request { labels }))
            .await
    }

    async fn read_with(
        &self,
        path: &str,
        context: Option<super::context::Request>,
    ) -> Result<Value, ErrorData> {
        let builder = if let Some(context) = context {
            Request::get(path).extension(context)
        } else if path == "/__mcp/incidents" {
            Request::get("/diagnostics")
                .extension(crate::app::api::handlers::diagnostics::GroupEvidence)
        } else {
            Request::get(path)
        };
        self.read_request(builder).await
    }

    pub(super) async fn read_request(
        &self,
        builder: http::request::Builder,
    ) -> Result<Value, ErrorData> {
        let failed = || {
            ErrorData::internal_error(
                "Diagnostic unavailable or response too large",
                None,
            )
        };
        let request = builder.body(Body::empty()).map_err(|_| failed())?;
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
        description = "Read passive network health, ranked recent failure clusters and bounded operation history. Confidence describes evidence for the observed stage, never proof of root cause.",
        annotations(read_only_hint = true)
    )]
    async fn diagnose_network(&self, ctx: RequestContext<RoleServer>) -> ResultData {
        let state = self.read("/__mcp/incidents").await?;
        let mut report = summary(
            &state,
            &[
                "instanceId",
                "capturedAtMs",
                "phase",
                "dnsStatus",
                "tunStatus",
                "attempts",
                "clusters",
                "configVersion",
                "policyVersion",
                "networkVersion",
            ],
        );
        if let Some(rows) = report["clusters"].as_array_mut() {
            for row in rows {
                row["rankedCauses"] = super::intelligence::rank(row);
            }
        }
        super::monitor::Reader::require(&ctx)?
            .enrich(self, &mut report)
            .await?;
        Ok(CallToolResult::structured(report))
    }

    #[tool(
        description = "Show recent failed attempts, closures, network changes, alerts and your unexpired operations. Give instance_id and optionally flow_id for all attempts to its target and protocol. Controller events are context only. No probes.",
        annotations(read_only_hint = true)
    )]
    async fn get_incident_timeline(
        &self,
        Parameters(input): Parameters<super::history::Timeline>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            super::monitor::Reader::require(&ctx)?
                .history(self, input.query()?)
                .await?,
        ))
    }

    #[tool(
        description = "Compare affected applications and responsive peers for one flow. Use instance_id and flow_id from recent failures. Process keys match get_flow_context. Other routes and unknown processes are separate. No probes.",
        annotations(read_only_hint = true)
    )]
    async fn analyze_app_impact(
        &self,
        Parameters(input): Parameters<super::history::Impact>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            super::monitor::Reader::require(&ctx)?
                .history(self, input.query()?)
                .await?,
        ))
    }

    #[tool(
        description = "Compare recent attempts for the same target, protocol and logical outbound. Give instance_id and before_flow_id with either an approved action_id or a later after_flow_id. No changes or probes. No retry means no evidence.",
        annotations(read_only_hint = true)
    )]
    async fn compare_repair_effect(
        &self,
        Parameters(input): Parameters<super::history::RepairCheck>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            super::monitor::Reader::require(&ctx)?
                .history(self, input.query()?)
                .await?,
        ))
    }

    #[tool(
        description = "Watch passive, redacted anomalies and get a prioritized advisory plan. Pass the previous cursor as after, wait_seconds 0..15 and policy observe, diagnose or assisted_repair. No probing or changes. On reset refresh diagnosis.",
        annotations(read_only_hint = true)
    )]
    async fn watch_network(
        &self,
        Parameters(input): Parameters<super::monitor::Watch>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            super::monitor::Reader::require(&ctx)?
                .watch(self, input)
                .await?,
        ))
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
        let path = input.path()?;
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

    #[tool(
        description = "Read current mode, inbound ports, LAN, logging, IPv6 and TUN flags without addresses.",
        annotations(read_only_hint = true)
    )]
    async fn get_config(&self) -> ResultData {
        Ok(CallToolResult::structured(config_summary(
            &self.read("/configs").await?,
        )))
    }

    #[tool(
        description = "Review LAN access, debug logging, manual TUN routing and rule fallback. Advisory only, not full validation.",
        annotations(read_only_hint = true)
    )]
    async fn audit_config(&self) -> ResultData {
        let config = self.read("/configs").await?;
        let rules = self.read("/__mcp/fallback").await?;
        let mut review = Vec::new();
        if config["allow-lan"] == true {
            review.push("lan_access_enabled");
        }
        if config["log-level"]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case("debug"))
        {
            review.push("debug_logging");
        }
        if config["tun"]["enable"] == true && config["tun"]["auto-route"] == false {
            review.push("manual_tun_routing");
        }
        Ok(CallToolResult::structured(
            json!({"review":review,"rules":rules,"mode":config["mode"]}),
        ))
    }

    #[tool(
        description = "Page through ordered rule types by zero-based offset, excluding payloads and targets.",
        annotations(read_only_hint = true)
    )]
    async fn list_rules(&self, Parameters(page): Parameters<Page>) -> ResultData {
        Ok(CallToolResult::structured(
            self.read(&page.path("rules")?).await?,
        ))
    }

    #[tool(
        description = "Page active connections, byte counts, anonymous application and opening interface keys. Pass id and instanceId to get_flow_context. UDP associations can include multiple destinations.",
        annotations(read_only_hint = true)
    )]
    async fn list_connections(
        &self,
        Parameters(page): Parameters<Page>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            self.read(&page.path("connections")?).await?,
        ))
    }

    #[tool(
        description = "List registered proxies and groups by ID with cached delay in ms. No probing. Missing samples are unknown.",
        annotations(read_only_hint = true)
    )]
    async fn list_proxies(
        &self,
        Parameters(input): Parameters<ProxyPage>,
    ) -> ResultData {
        let mut path = Page {
            offset: input.offset,
            limit: input.limit,
        }
        .path("proxies")?;
        if let Some(key) = input.provider_id {
            path.push_str(&format!("&provider_id={}", provider_key(&key)?));
        }
        Ok(CallToolResult::structured(self.read(&path).await?))
    }

    #[tool(
        description = "List proxy provider IDs, source types, last updates and loaded node counts. Empty is not proof of failure.",
        annotations(read_only_hint = true)
    )]
    async fn list_proxy_providers(
        &self,
        Parameters(page): Parameters<Page>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            self.read(&page.path("proxy-providers")?).await?,
        ))
    }

    #[tool(
        description = "List rule provider IDs, behaviors, formats and update times for offline matching.",
        annotations(read_only_hint = true)
    )]
    async fn list_rule_providers(
        &self,
        Parameters(page): Parameters<Page>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            self.read(&page.path("rule-providers")?).await?,
        ))
    }

    #[tool(
        description = "Explain one rule provider's match for a synthetic TCP/HTTP destination. No DNS. Null means IP needed. Does not predict final routing or real process/source matches.",
        annotations(read_only_hint = true)
    )]
    async fn match_rule_provider(
        &self,
        Parameters(input): Parameters<MatchInput>,
    ) -> ResultData {
        let id = provider_key(&input.provider_id)?;
        let query = target_query(&input.target)?;
        Ok(CallToolResult::structured(
            self.read(&format!("/__mcp/match/{id}?{query}")).await?,
        ))
    }

    #[tool(
        description = "Preview routing offline for a synthetic destination, without DNS, process lookup or real traffic. Source, inbound overrides and fake IP mappings are not reconstructed.",
        annotations(read_only_hint = true)
    )]
    async fn explain_route(
        &self,
        Parameters(input): Parameters<RouteInput>,
    ) -> ResultData {
        let network = input.network.as_deref().unwrap_or("tcp");
        if !matches!(network, "tcp" | "udp") {
            return Err(ErrorData::invalid_params("Expected tcp or udp", None));
        }
        let mut query = target_query(&input.target)?;
        if let Some(value) = input.resolved_ip {
            let ip = value.parse::<std::net::IpAddr>().map_err(|_| {
                ErrorData::invalid_params("Invalid resolved IP", None)
            })?;
            if !super::providers::destination(&input.target)
                .is_some_and(|addr| addr.is_domain())
            {
                return Err(ErrorData::invalid_params(
                    "resolved_ip requires a domain",
                    None,
                ));
            }
            query.push_str(&format!("&resolved_ip={ip}"));
        }
        let config = self.read("/configs").await?;
        let mode = config["mode"]
            .as_str()
            .filter(|s| matches!(*s, "direct" | "global" | "rule"))
            .ok_or_else(|| {
                ErrorData::internal_error("Routing mode unavailable", None)
            })?;
        Ok(CallToolResult::structured(
            self.read(&format!(
                "/__mcp/route?{query}&mode={mode}&network={network}"
            ))
            .await?,
        ))
    }

    #[tool(
        description = "Correlate a recorded flow with its local DNS A/AAAA results, response paths, interface, application and other attempts. Use instance and flow UUIDs. Passive only. Names require separate local consent. Unobserved means unknown.",
        annotations(read_only_hint = true)
    )]
    async fn get_flow_context(
        &self,
        Parameters(query): Parameters<FlowQuery>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        let reader = super::monitor::Reader::require(&ctx)?;
        let check = || {
            let grant = reader.grant()?;
            if query.include_labels && !grant.labels {
                return Err(ErrorData::invalid_request(
                    "Local app and interface names require separate consent. Omit include_labels for anonymous evidence.",
                    None,
                ));
            }
            Ok(())
        };
        check()?;
        let input = Connection {
            flow_id: query.flow_id,
            instance_id: query.instance_id,
        };
        let flow = self.flow_evidence(&input, query.include_labels).await?;
        check()?;
        let mut result = summary(
            &flow,
            &[
                "flowId",
                "instanceId",
                "networkVersion",
                "policyVersion",
                "configVersion",
                "decision",
                "attribution",
                "context",
            ],
        );
        if flow["lifecycle"].is_object() {
            result["lifecycle"] = summary(
                &flow["lifecycle"],
                &[
                    "protocol",
                    "state",
                    "startedAt",
                    "closedAt",
                    "endReason",
                    "upload",
                    "download",
                ],
            );
        }
        Ok(CallToolResult::structured(result))
    }

    #[tool(
        description = "Explain a recorded failure with typed evidence, DNS and app counterexamples, recovery and next diagnostic step. Use IDs from list_connection_failures. Use get_flow_context for details.",
        annotations(read_only_hint = true)
    )]
    async fn diagnose_failure(
        &self,
        Parameters(input): Parameters<Connection>,
    ) -> ResultData {
        let flow = self.flow_evidence(&input, false).await?;
        Ok(CallToolResult::structured(super::insight::diagnosis(&flow)))
    }

    #[tool(
        description = "Suggest a measured TCP alternative in a Smart or manual group. Never switches nodes. Smart excludes the predicted winner, manual excludes current selection. Group-wide evidence does not prove target reachability.",
        annotations(read_only_hint = true)
    )]
    async fn recommend_backup(
        &self,
        Parameters(input): Parameters<BackupInput>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        let key = provider_key(&input.group_id)?;
        if let Some(service) = input.service_id {
            if input.target.is_some() {
                return Err(ErrorData::invalid_params(
                    "Choose service_id or target",
                    None,
                ));
            }
            return Ok(CallToolResult::structured(
                Access::require(&ctx)?
                    .service_backup(self, &key.to_string(), &service)
                    .await?,
            ));
        }
        let query = input
            .target
            .as_deref()
            .map(target_query)
            .transpose()?
            .unwrap_or_default();
        Ok(CallToolResult::structured(
            self.read(&format!("/__mcp/backup/{key}?{query}")).await?,
        ))
    }

    #[tool(
        description = "Check a configured service over one to three nodes or up to two chain fronts. Requires explicit service consent. HEAD only, no login, no switching. Compare HTTP results separately from TLS.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn check_service(
        &self,
        Parameters(input): Parameters<ServiceInput>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        let access = Access::require(&ctx)?;
        if !(1..=3).contains(&input.node_ids.len()) {
            return Err(ErrorData::invalid_params("Select 1 to 3 nodes", None));
        }
        let keys = input
            .node_ids
            .iter()
            .map(|s| key(s))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(CallToolResult::structured(
            access
                .service(
                    self,
                    &input.service_id,
                    input.chain_id.as_deref().map(key).transpose()?,
                    &keys,
                )
                .await?,
        ))
    }
    #[tool(
        description = "List eligible nodes, groups, services and chains. Repeat with group_id or chain_id to see members. For chains the first node is the current front. Requires chimera:probe. No network check yet.",
        annotations(read_only_hint = true)
    )]
    async fn list_probe_options(
        &self,
        Parameters(input): Parameters<ProbeOptions>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        let access = Access::require(&ctx)?;
        Ok(CallToolResult::structured(
            access
                .list(
                    self,
                    input.group_id.as_deref().map(key).transpose()?,
                    input.chain_id.as_deref().map(key).transpose()?,
                )
                .await?,
        ))
    }

    #[tool(
        description = "Run a DNS, direct and proxy TCP/TLS latency comparison against a fixed public service. Exposes the direct public IP. Requires chimera:probe. repairAdvice uses approved rechecks in the same context. Not bandwidth or a switch.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn check_node_health(
        &self,
        Parameters(input): Parameters<ProbeInput>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        let access = Access::require(&ctx)?;
        if !(1..=3).contains(&input.node_ids.len()) {
            return Err(ErrorData::invalid_params("Select 1 to 3 nodes", None));
        }
        let nodes = input
            .node_ids
            .iter()
            .map(|s| key(s))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(CallToolResult::structured(
            access
                .run(
                    self,
                    input.group_id.as_deref().map(key).transpose()?,
                    &nodes,
                    input.target.as_deref().unwrap_or("www.gstatic.com"),
                )
                .await?,
        ))
    }

    #[tool(
        description = "Generate a redacted network report with passive DNS, TUN, failures and optional recent comparison from this grant. Does not send probes.",
        annotations(read_only_hint = true)
    )]
    async fn get_diagnostic_report(
        &self,
        Parameters(input): Parameters<ReportInput>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        let state = self.read("/diagnostics").await?;
        let mut report = summary(
            &state,
            &[
                "instanceId",
                "configVersion",
                "policyVersion",
                "networkVersion",
                "capturedAtMs",
                "phase",
                "dnsStatus",
                "tunStatus",
                "attempts",
                "closures",
            ],
        );
        if let Some(report_id) = input.report_id {
            let comparison = Access::require(&ctx)?.evidence(key(&report_id)?)?;
            let context = [
                "instanceId",
                "configVersion",
                "policyVersion",
                "networkVersion",
            ];
            report["comparisonCurrent"] =
                json!(summary(&comparison, &context) == summary(&state, &context));
            report["comparison"] = comparison;
        }
        Ok(CallToolResult::structured(report))
    }

    #[tool(
        description = "Precheck a verified manual-group candidate against the original comparison and live revisions. Return a manual switch and rollback plan. Never applies it.",
        annotations(read_only_hint = true)
    )]
    async fn plan_node_switch(
        &self,
        Parameters(input): Parameters<SwitchInput>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            Access::require(&ctx)?
                .switch(self, key(&input.report_id)?, key(&input.node_id)?, false)
                .await?,
        ))
    }

    #[tool(
        description = "After one manual switch, read back the group and repeat the same public DNS and direct/proxy TCP/TLS comparison. Requires chimera:probe. No selection changes.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn verify_node_switch(
        &self,
        Parameters(input): Parameters<SwitchInput>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            Access::require(&ctx)?
                .switch(self, key(&input.report_id)?, key(&input.node_id)?, true)
                .await?,
        ))
    }

    #[tool(
        description = "Get up to 128 recent warning/error categories and receipt times, without log text. Categories are heuristic.",
        annotations(read_only_hint = true)
    )]
    async fn get_recent_logs(&self) -> ResultData {
        Ok(CallToolResult::structured(self.read("/__mcp/logs").await?))
    }

    #[tool(
        description = "Generate and simulate an exact rule offline for a user-supplied host/IP and existing group name or DIRECT. Report current TCP/UDP winners and effects on controls. Never edits or probes. Use insert_rule only after reviewing a ready result.",
        annotations(read_only_hint = true)
    )]
    async fn plan_rule(
        &self,
        Parameters(input): Parameters<super::rule_plan::Simulation>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            super::rule_plan::simulate(self, input).await?,
        ))
    }

    #[tool(
        description = "Suggest whether to review a rule for a recorded flow. Uses correlated failures and recovery. Does not edit policy or infer domains.",
        annotations(read_only_hint = true)
    )]
    async fn suggest_rules(
        &self,
        Parameters(input): Parameters<Connection>,
    ) -> ResultData {
        let flow = self.flow_evidence(&input, false).await?;
        Ok(CallToolResult::structured(super::insight::rule_advice(
            &flow,
        )))
    }

    #[tool(
        description = "Inspect recent DNS socket evidence, transport and ECS without sending traffic. A local interface match does not identify the public resolver.",
        annotations(read_only_hint = true)
    )]
    async fn inspect_dns_privacy(&self) -> ResultData {
        Ok(CallToolResult::structured(
            self.read("/__mcp/dns-privacy").await?,
        ))
    }

    #[tool(
        description = "Review passive leak risks and DNS transport privacy. Does not run external queries.",
        annotations(read_only_hint = true)
    )]
    async fn check_leaks(&self) -> ResultData {
        let state = self.read("/diagnostics").await?;
        let config = self.read("/configs").await?;
        let mut review = super::insight::privacy_review(&state, &config);
        review["dnsPrivacy"] = self
            .read("/__mcp/dns-privacy")
            .await
            .unwrap_or_else(|_| json!({"status":"unavailable"}));
        review["dnsEgressChecked"] =
            json!(review["dnsPrivacy"]["dnsEgressChecked"] == true);
        Ok(CallToolResult::structured(review))
    }

    #[tool(
        description = "Validate a sanitized YAML snippet offline. Never supply secrets or subscription links.",
        annotations(read_only_hint = true)
    )]
    async fn validate_config(
        &self,
        Parameters(input): Parameters<ConfigInput>,
    ) -> ResultData {
        if input.payload.len() > 65536 {
            return Err(super::actions::error("Configuration too large"));
        }
        let result = super::actions::send(
            self,
            http::Method::POST,
            "/configs/validate",
            json!({"payload":input.payload}),
        )
        .await?;
        let mut safe = summary(&result, &["valid", "validationScope"]);
        safe["codes"] = json!(
            result["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|e| e["code"].as_str())
                .take(32)
                .collect::<Vec<_>>()
        );
        Ok(CallToolResult::structured(safe))
    }

    #[tool(
        description = "Prepare one action for explicit human approval in the local controller. Never submit the form or ask for the secret. Does not execute the action.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn prepare_action(
        &self,
        Parameters(input): Parameters<Proposal>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            Operator::require(&ctx)?.prepare(self, input).await?,
        ))
    }

    #[tool(
        description = "List the last 32 local mode, IPv6 and exact rule file edits. Requires chimera:operate. Use restore_version with a restorable version_id for an approved disk undo.",
        annotations(read_only_hint = true)
    )]
    async fn list_config_versions(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Operator::require(&ctx)?;
        let data = super::actions::send(
            self,
            http::Method::POST,
            "/__mcp/versions",
            json!({"action":{"kind":"list"}}),
        )
        .await?;
        Ok(CallToolResult::structured(data))
    }

    #[tool(
        description = "Prepare a locally confirmed undo of a verified mode or IPv6 change using its action_id within 120 seconds. Requires unchanged settings and the original grant.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn prepare_restore(
        &self,
        Parameters(input): Parameters<Receipt>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            Operator::require(&ctx)?.restore(self, input).await?,
        ))
    }

    #[tool(
        description = "Read the outcome of one locally approved action using its action_id. Do not retry uncertain changes.",
        annotations(read_only_hint = true)
    )]
    async fn action_status(
        &self,
        Parameters(input): Parameters<Receipt>,
        ctx: RequestContext<RoleServer>,
    ) -> ResultData {
        Ok(CallToolResult::structured(
            Operator::require(&ctx)?.status(input)?,
        ))
    }
}

// Share only tool definitions. The service and OAuth grant come from each request.
static SHARED_TOOLS: std::sync::LazyLock<
    rmcp::handler::server::router::tool::ToolRouter<ChimeraMcp>,
> = std::sync::LazyLock::new(ChimeraMcp::tool_router);

#[tool_handler(router = SHARED_TOOLS)]
impl ServerHandler for ChimeraMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "chimera",
                env!("CARGO_PKG_VERSION"),
            ))
    }
}
