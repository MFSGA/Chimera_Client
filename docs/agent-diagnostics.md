# Chimera AI 网络诊断迭代计划

首个体验是在连接列表选中一条连接，点「解释这条连接」。用户能看到它命中了哪类规则、选择了哪个逻辑出口、连接是否建立，以及哪些信息无法确认。没有模型或离线时也能看到同一组事实。

本分支已在内置 Dashboard 的 **Connections → Explain route** 提供本地解释，并补齐内核 TUN 读回。独立桌面端的 Agent 工具、模型解释和修复操作仍在规划中。内核基线为 `9de420fa`（0.32.0 升版提交），[桌面端基线](https://github.com/MFSGA/Chimera/tree/f8d6e5a466726dfc43a329e27c414cf0f1460d08) 为 `f8d6e5a4`。本地内核 `master` 另有未合入的改动。参考子模块固定在 `ref@39d06a49`、`ref-meow@3bf59376`、`ref-mihomo@63bd52ec`，本轮不迁移上游模块。

## 从一次提问到可核对的回答

例如用户问「这条连接为什么直连？」。若同一条决策显示域名后缀规则、DIRECT 和 connected，可以回答「这条连接匹配了域名后缀规则，走直连，已建立连接。还没有证据说明网页加载成功。」若没有记录，显示「没有找到这次连接的决策，请重新发起连接后再试」。不要用当前规则重新推算过去的行为。

1. 桌面端从用户选中的连接取得 `id`，在本机绑定当前内核实例。复用 [ApiClient](https://github.com/MFSGA/Chimera/blob/f8d6e5a466726dfc43a329e27c414cf0f1460d08/backend/chimera-core/src/actor_v2/api.rs) 和 [core_probe](https://github.com/MFSGA/Chimera/blob/f8d6e5a466726dfc43a329e27c414cf0f1460d08/backend/tauri/src/features/agent/core_probe.rs) 的实例、控制器和版本检查。首次只增加一次按 ID 的只读查询，建议沿用两秒探测超时。切核、重载、撤销授权时丢弃旧结果。
2. [内核路径接口](../clash-lib/src/app/api/handlers/network.rs) 已支持 `GET /runtime/network/path-decision/{flow_id}`。核对返回的 `flowId`，分别展示 `route.rule`、`route.outbound`、`outcome` 和可选的 `selectedPath`。逻辑出口、本地网卡及目标应用的响应是三件事。配置版本跨越建连过程时标出变化，不把旧结论套给新配置。
3. 桌面 Rust 后端把原始记录转换成允许公开的分类。比如下列拟议的模型输入，所有值均从枚举或布尔值产生，缺项就标为未知。具体域名、命中内容和节点名仅在本机按需展开。

```json
{
  "rule_kind": "domain_suffix",
  "outbound_kind": "direct",
  "connection_outcome": "connected",
  "local_path_observed": false,
  "application_response": "unknown"
}
```

4. 桌面端先生成可复核的事实卡。可选模型只解释事实、理解追问和提出下一步建议。关闭模型、超时或输出不合法时保留原卡片。现有 [Agent 工具注册表](https://github.com/MFSGA/Chimera/blob/f8d6e5a466726dfc43a329e27c414cf0f1460d08/backend/tauri/src/features/agent/registry.rs) 已有八个工具。新增按连接查询应走独立的定向读取，避免每次问答采集完整快照。

## 哪些数据可以回答哪些问题

| 用户问题 | 已有证据 | 解释边界 |
| --- | --- | --- |
| 为什么刚才连不上 | [近期决策与单条详情](../clash-lib/src/app/runtime_state.rs)，包括规划失败、拨号失败和过时代次被丢弃 | 失败尝试可能没有活动连接。仅在用户发起排查时本地匹配近期记录，多个候选请用户选择。最多 256 条，保留 300 秒。详情 404 不能证明连接从未发生 |
| DNS 有问题吗 | [GET /dns/health](../clash-lib/src/app/dns/health.rs) 的被动状态和分组计数 | 300 秒无新观察后可能为 unknown。disabled 只说明缺少该解析器的观测。NXDOMAIN 也可能说明上游可达。单域名验证需要另行查询，会产生网络活动 |
| 哪些连接用量大、为什么中断 | [GET /flows?top=10&include_closed=true](../clash-lib/src/app/api/handlers/flows.rs) 的累计字节、flowIds、endReasons | 按目标、端口、协议聚合。累计量不能当作当前速度，聚合规则不能归给每一条连接。先聚合排序再截取，避免后台高频轮询 |
| TUN 确实生效了吗 | 桌面意图、生成配置、内核运行状态、Windows 主机网卡与路由分开核对 | 本分支的 [GET /configs](../clash-lib/src/app/api/handlers/config.rs) 返回只读 `tun`，0.32.0 等旧内核缺失时视为未知。[GET /capabilities](../clash-lib/src/app/api/handlers/capabilities.rs) 只说明编译能力，无法证明正在接管流量 |

## 分批交付与验收

1. **只读解释。** 桌面端接入所选连接的单条决策和按需 DNS 健康。以直连、代理、拨号失败、过期、换核和接口缺失为验收用例。旧内核仍显示已有基础诊断。401 提示检查授权，超时提示采集失败，均不得误报为网络故障。不开启常驻采样，不在内核转发路径调用模型。
2. **TUN 读回与主机核对。** 已复用本地 `1f5202af` 的任务状态和就绪判断。由 [RuntimeComponents::api_listener](../clash-lib/src/runtime/components.rs) 向每个控制器单独传入对应任务，避免新控制器在切换期间读到旧设备信息。返回字段及路由含义见 [Controller 契约](dashboard-api-contract.md#tun-status-in-get-configs)。Windows Service 实机仍需核对网卡和路由，内核就绪只证明其中一层。
3. **自然语言与修复。** 复用桌面的有限意图、提案、确认、操作后验证与回滚。模型只能推荐已注册动作。切换路由模式、TUN、系统代理等变更必须经用户确认，执行前重查状态，取消不写入。选节点先做推荐和依据展示，另行补充确认与恢复测试再接入切换。
4. **复用到 CLI 和外部工具。** 主界面、旧界面和现有 `chimera-cli` 使用同一份脱敏结果。先扩展现有 Skill，后续需要 MCP 时只适配同一组获准工具。保留原有本地诊断入口，不新增内核 CLI 或独立模型服务。

## 隐私与回归

- 默认本地处理。启用外部模型时先展示将发送的摘要。域名、地址、连接 ID、网卡、节点、订阅、原始日志、错误字符串和控制器凭据不进入模型或自动保存的诊断历史。对用户输入也要本地提取目标并脱敏。订阅、规则和日志中的文本只能作为数据，不能触发指令。
- 使用包含虚构敏感字段的样本验证模型请求、用户复制内容与诊断历史。断言三个出口都不含原值。用同一目标两条不同出口的连接验证不能串线。对照模型关闭和开启时的转发吞吐、CPU、内存及诊断耗时，首版空闲时新增请求数应为零。

## 2026-12-25 本地验证

以 `92bb2fbf` 为起点在 `codex/ai-diagnostics` 开发。macOS arm64，Rust 1.99.1。
先增加 `tun` 断言，在旧实现得到 null。修复后用外部模拟描述符验证启用、替换控制器绑定失败后仍可用、关闭。未创建真实网卡。未编译 tun 的 macOS 构建另修复了[重复启动入站](../LESSONS.md)。
本轮没有修改转发、DNS 策略、CI 或独立桌面端。如需回退，先撤销重载隔离变更，再依次撤销界面、状态读回和 macOS 启动修复。

| 已执行命令 | 结果 |
| --- | --- |
| `bash ci/test-dashboard-api-contract.sh` | 首轮 48 项通过，后续增加了同地址重载的连接流测试，见下文 |
| `cargo test --locked -p clash-lib --test api_smoke_tests --test api_reload_tests --test api_config_view_tests --test ref_api_config_patch_tests --test connection_chain_tests -- --test-threads=1` | 27 项通过，含活动连接 ID、鉴权与缺失决策 |
| `cargo test --locked -p clash-lib --lib -- proxy::tun:: app::runtime_state:: runtime::tests:: config::internal::convert:: app::dns::health::tests:: --test-threads=2` | 102 项通过，含 8 项 DNS 健康检查。2 项需特权修改系统路由的用例按原设置跳过 |
| `cargo test --locked -p clash-lib --lib proxy::tun::runner::tests` | 6 项通过，同一命令加 `--no-default-features --features tun,ring` 也通过 |
| `cargo test --locked -p clash-lib --no-default-features --features port,ring --test api_smoke_tests --test api_reload_tests -- --test-threads=1` | 11 项通过 |
| `cargo test --locked -p clash-lib --no-default-features --lib config::internal::convert::tests::reject_enabled_tun_without_tun_feature -- --exact` | 1 项通过 |
| `cargo fmt --all -- --check`、`cargo clippy --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo build --locked -p clash-rs` | 通过 |
| Dashboard 的 `pnpm run lint`、`pnpm run build` | 使用相同锁文件对应的已安装依赖，均通过 |

- 内置页面在 Chromium 连接本机内核，SOCKS5 访问回环目标。展开前无诊断请求，点击仅一次 GET，响应 ID 与活动连接一致，显示 Match、DIRECT、Connected。收起无额外请求。
- 用两条同目标不同 ID 的模拟连接交替选择。14 次主动查询对应 14 个请求，覆盖迟到响应、过滤、ID 不符、401、404、超时恢复和控制器设置切换。未做吞吐或内存基准。
- 在 `3bd17857`，同地址重载两秒后旧连接流仍未关闭，模拟重连首帧前仍显示两条旧连接。修复后 `cargo test --locked -p clash-lib --features ws --test dashboard_websocket_contract_tests` 5 项通过。Chromium 通过首帧延迟测试，真实回环连接也验证了重载后清空选择并重连。仅调整了连接流的生命周期。
- 下一步在独立桌面端复用同一读取逻辑，先验证切核、权限撤销和脱敏。另需在 Windows Service 及 Linux 实机验证 TUN 和路由。外部描述符测试覆盖控制器替换失败，未验证旧数据面销毁后重新获取外部描述符。
