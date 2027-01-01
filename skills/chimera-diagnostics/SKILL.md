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

## 集中失败与服务实测

1. 先调用 `diagnose_network`，按 `clusters` 查看近期失败和 `rankedCauses`。使用 `sampleFlowId` 与同一份报告的 `instanceId` 查询单条证据。后缀分组可能包含不同服务。只有目标能与用户问题对应时，才把分组归因到具体服务。操作历史仅表示时间顺序，不能证明因果关系。
2. 用户同意后，用 `list_probe_options` 查询已配置服务。缺少服务列表时检查本机 OAuth 中的主动检测和服务检测授权。不要代替用户授权或拼接任意 URL。列表为空时说明缺少目标，通用测速不能证明目标可用。
3. 调用 `check_service`，传入 `service_id` 和最多三个 `node_ids`。对比 DNS、TLS 与 HTTP。403 表示本次请求被拒，429 应停止重试。不要断言登录成功、地区限制或账户状态。若需链路诊断，先给 `list_probe_options` 传 `chain_id`，再用相同链 ID 比较当前入口和至多一个替代入口。区分 `frontOnly` 与完整路径，一条路径失败不足以确定某一跳故障。
4. 对 Smart 组，使用非链式检测结果，两分钟内以同一授权调用 `recommend_backup`，传 `group_id` 和 `service_id`。只推荐 `backup` 返回的候选。说明与预测首选的区别、实测 HTTP 状态、历史惩罚和证据时效。缺少候选时明确说明证据不足。此结果不能作为切换授权。

## 按需检查和切换

仅在用户要求主动检查且允许直连对照时使用 `chimera:probe`。探测包含直接连接，会向选定公共站点暴露出口 IP。没有授权时保留被动诊断结果。

1. 调用 `list_probe_options`，再用其中的 `group_id` 查询手动组成员。选用本轮返回的节点 ID。不要把订阅链接、凭据或任意目标交给工具。
2. 调用 `check_node_health`，传 `group_id` 和 `node_ids`。工具自动加入当前代理，最多比较三条代理路径。默认目标为 www.gstatic.com，可选 www.cloudflare.com。区分 DNS、TCP 建联和 TLS 验证。最快成功样本只反映该次延迟。
3. 用相同授权和 `report_id` 调用 `get_diagnostic_report`。若 `comparisonCurrent` 为假，停止使用旧证据。用 `plan_node_switch` 提交该报告 ID 和通过验证的候选 `node_id`。向用户展示当前节点、候选、证据和回退 ID。切换须由用户在本机控制器执行，工具不会自动切换。
4. 用户确认已切换一次后，用原报告与节点 ID 调用 `verify_node_switch`。仅当读回一致且新路径 TLS 通过，才报告复测通过。若路径未验证，说明如何在本机恢复原选择。报告两分钟失效。冷却、版本变化或授权失效时停止，不自动重复探测。

## 逐项确认操作

只有用户要求执行时才申请 `chimera:operate`。用 `prepare_action` 提交单个 action，例如 `{"action":{"kind":"set_mode","mode":"configured"}}`。提示用户本人核对本机 Controller 地址、具体影响和参数，在两分钟内打开 approvalUrl 确认。不要代用户提交表单、索取 secret 或把批准链接交给第三方。用 `action_status` 和 action_id 查询结果。超时、断开或结果未知时先读取当前状态。

- 切换或修复还需 probe 授权。用上述报告和节点 ID 申请 select_proxy 或 repair_route。后者会复测并在失败时尝试回退。rollback_unverified 时请用户核对实际节点。
- check_egress 会让 Cloudflare 看到直连与代理出口。仅在用户同意后使用。结果仅代表该站点。
- dns_query、订阅刷新及健康检查可能外联。关闭连接和重置 DNS 无法撤销。执行前说明影响范围。
- validate_config 仅接受脱敏片段。update_config 仅影响运行时解析器的 IPv6 开关。reload_config 读取当前文件，重载后重新连接核验。

## DNS 隐私和恢复

- 用 inspect_dns_privacy 区分明文直连、加密传输、规则或指定出站、配置的 ECS。先说明哪些角色存在风险。unavailable 表示没有可用证据。不要把健康、加密、配置角色或出口对照当成 DNS 无泄漏的证明。
- 需要恢复刚确认的模式或 IPv6 修改时，在原计划生成后 120 秒内用同一授权调用 prepare_restore，传入原 action_id。展示恢复前后的值，由用户在本机再次确认。重新检查 action_status 与 get_config。过期、配置改变、重载或冲突后先核对当前值，不要用旧值强行重试。

## 出口证据与磁盘版本

- 先用 inspect_dns_privacy 核对各路径的 socket.status。observed 是本机最近响应的套接字证据，不能据此确定公网递归服务器或宣称无泄漏。明文配置与实际观测分开说明。
- 只有用户明确要求跨重启保存时才用 prepare_action 的 persist_config，每次只传 mode 或 ipv6。让用户核对文件变更并自行确认。saved 只代表写盘成功，重载要单独获得确认，生效后用 get_config 核实。
- 恢复磁盘配置时调用 list_config_versions，核对字段和前后值，只用 restorable 为真的 versionId 发起 restore_version，参数名为 version_id。命中手动修改冲突时停止，不强行重写。运行时的 prepare_restore 与磁盘版本分开使用。
