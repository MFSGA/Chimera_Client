---
name: chimera-diagnostics
description: Diagnose routing, DNS, node health and failures on a running local Chimera Client through its MCP tools. Use for connection explanations, same-group comparisons, manual switch plans and verification.
---

# Chimera Client 诊断

先检查 MCP 客户端实际发现的工具。若未连接，仅引导用户在本机 Controller 的 `/mcp` 完成 OAuth。控制器 secret 只输入本机授权页，不要求用户发送到对话中。

## 被动检查

- 先用 `get_diagnostic_report`。对失败的 `flowId` 与同一份报告的 `instanceId`，分别作为 `flow_id` 和 `instance_id` 调用 `diagnose_failure`、`explain_connection` 或 `suggest_rules`。证据过期、冲突、后续成功时说明限制。日志类别仅是线索。
- 用 `explain_route` 预览指定目标。遇到 `ip_required` 仅在已有可信解析结果时提供 `resolved_ip`。实际连接和离线预测分开报告。用 `check_leaks` 只能发现待核查项，不能证明公网出口或 DNS 未泄漏。
- 用 `list_proxies` 和 `recommend_backup` 判断同组备选。健康缓存可能过期，同名节点共用记录。不要把未测样本当成故障。

## 按需检查和切换

仅在用户要求主动检查且允许直连对照时使用 `chimera:probe`。探测包含直接连接，会向选定公共站点暴露出口 IP。没有授权时保留被动诊断结果。

1. 调用 `list_probe_options`，再用其中的 `group_id` 查询手动组成员。选用本轮返回的节点 ID。不要把订阅链接、凭据或任意目标交给工具。
2. 调用 `check_node_health`，传 `group_id` 和 `node_ids`。工具自动加入当前代理，最多比较三条代理路径。默认目标为 www.gstatic.com，可选 www.cloudflare.com。区分 DNS、TCP 建联和 TLS 验证。最快成功样本只反映该次延迟。
3. 用相同授权和 `report_id` 调用 `get_diagnostic_report`。若 `comparisonCurrent` 为假，停止使用旧证据。用 `plan_node_switch` 提交该报告 ID 和通过验证的候选 `node_id`。向用户展示当前节点、候选、证据和回退 ID。切换须由用户在本机控制器执行，工具不会自动切换。
4. 用户确认已切换一次后，用原报告与节点 ID 调用 `verify_node_switch`。仅当读回一致且新路径 TLS 通过，才报告复测通过。若路径未验证，说明如何在本机恢复原选择。报告两分钟失效。冷却、版本变化或授权失效时停止，不自动重复探测。
