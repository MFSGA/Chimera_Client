# Chimera AI 网络诊断迭代计划

首个体验是在连接列表选中一条连接，点「解释这条连接」。用户能看到它命中了哪类规则、选择了哪个逻辑出口、连接是否建立，以及哪些信息无法确认。没有模型或离线时也能看到同一组事实。

## 产品方向与分工

用户应该能问「刚才为什么直连」「为什么连上了还打不开」「切换节点以后好了吗」。每次回答都需要说明看到了什么、哪些问题仍无法确定，以及下一项最值得做的检查。优先缩短从发现异常到定位问题的时间，同时保持内核转发性能。

- **Chimera_Client** 记录网络事实，提供只读接口与可验证的运行状态。转发路径不等待模型，默认不增加后台采集。
- **内置 Dashboard** 让用户检查单条原始记录，在本机生成脱敏摘要。没有模型时仍能看到依据和下一步建议。
- **Chimera 桌面端** 负责提问、选择证据、模型调用、权限确认和修复验证。旧内核缺少扩展接口时仍可使用基础诊断，缺失的结论标为未知。

### 已经可以在此分支试用

在 **Connections → Explain route** 查看单条连接和本地检查建议。展开 **AI summary** 核对摘要，点 **Copy for AI** 后自行选择是否粘贴。此步骤不请求模型，不读取剪贴板，不保存问答历史。复制失败时可选中预览手动复制。连接列表和原始解释仍显示本机信息，分享时应只复制预览。

[摘要实现](../clash-dashboard/src/features/connections/routeSummary.ts) 只使用预设措辞。规则仅提取已知类型，忽略匹配值。具名出口不等于最终代理，`implicit MATCH` 也可能来自直连或全局模式。未记录本地路径不意味着断网。连接记录无法证明应用收到响应，UDP 也可能仅建立了关联。配置跨版本或旧决策被丢弃时应先查看新连接。

如果失败的尝试没有进入活动列表，到 **Network → Recent path decisions** 勾选 **Failed attempts only**，按时间和目标选择一条记录，展开 **AI summary**。拨号失败、规划失败分别处理。规则要求的网卡无法解析、出口不存在、连接池未就绪、分组无法选择成员都有单独的提示。缺少 Fake-IP 映射时可检查应用是否复用了旧地址。网络或配置切换后被丢弃的决策不计入失败数。

这里复用 Network 页每 5 秒更新的记录，不额外查询内核。当下一次刷新发现该记录已过期、刷新失败或切换控制器时，预览关闭。未看到历史记录时，不能断言用户未发起过连接。

在 **DNS → Resolver health → Check health** 手动读取本次被动观测。域名输入框只供原来的 Query 使用。主组、回退组分开显示，策略组和引导组不计入摘要。状态来自内核，客户端时钟只用于解释未知状态下的旧观测。上游返回 NXDOMAIN 也可以说明它正常应答，不能据此保证某个域名能解析。快照不自动刷新。

在 **Flows → AI summary** 选择一组流量。每组按目标、端口和协议区分，只说明累计量级、传输方向和已知结束类别。不能据此推断当前速率，或判定其中一条连接的断开原因。关闭 Include closed 时不分析历史结束类别。

在 **Overview → TUN AI summary** 读取本次内核报告的就绪状态和路由范围。未提供可用状态时显示未知。内核任务就绪仍需主机侧核对路由和实际流量，复制内容不含设备名和地址。

### 桌面网络助手的进度

桌面端和内核分别使用各自的 `codex/ai-evolution` 工作树。桌面端 `d6371e7c` 已把单条连接解释接入新旧连接详情。`a2ff7276` 增加两项按需读取，完整七批计划在桌面仓库 `docs/design/agent-diagnostics-plan.md`。

| 入口 | 内核提供的事实 | 回答的范围 |
| --- | --- | --- |
| 网络助手 → 查看 DNS 健康状态，或问「DNS 正常吗？」 | [GET /dns/health](../clash-lib/src/app/api/handlers/dns.rs) 的主组、回退组和观测时间 | 区分监测关闭、无样本、过期、网络切换后的未知状态和解析器故障。无法确认一个具体域名 |
| 网络助手 → 查看近期连接失败，或问「刚才为什么连接失败？」 | [GET /runtime/network/path-decisions](../clash-lib/src/app/api/handlers/network.rs) 的结果分类 | 只统计读取前五分钟内最多 256 条记录，分开显示拨号失败、规划失败和失效决策。无法定位某个网站 |

在网络助手中可以直接点击这两个按钮，也可以点「检查网络问题」后在提问框输入上述句子，选择「解析」。提问只做本地有限意图匹配。两项检查各自只发起一次本地读取，不向目标站发包或调用模型。发行包是否有该功能取决于桌面应用和内核各自的版本。

下一批先处理「哪些连接消耗流量」和「建立连接后为什么断开」。[FlowRecord](../clash-lib/src/app/api/handlers/flows.rs) 按目标、端口和协议汇总，`flowIds` 与 `endReasons` 没有逐条对应关系。先按组说明累计字节量级、活跃与关闭数量、结束类别。用两个同目标不同结局的连接验证，避免把整组计数当成某一条连接的断开原因。再继续 TUN 主机验证、节点建议、确认修复与模型接入。

### 接下来按用户问题推进

后续开发沿用 `codex/ai-evolution`。内核基线为 [整合分支](core-router-iteration-plan.md#15-本地功能整合与上游参考更新2026-12-25) 的 `b193b13f`，叠加本分支六笔摘要与预览改动。整合分支保留远端 v0.32.0，吸收原本地 `master` 的 DNS、路由、IPC 和传输改动。原本地分叉历史与实验草稿单独保留。

| 优先级 | 用户问题和交付 | 验收标准 |
| --- | --- | --- |
| P0 | 「这条连接为什么直连？」在桌面 Agent 增加单条只读路径解释 | 按当前实例与连接 ID 查询一次。对照桌面和 Dashboard 的同一组样本，区分规则、逻辑出口与实际路径。过期、换核或取消时丢弃旧结果 |
| P1 | 「网站刚才为什么打不开？」按需组合历史失败、DNS 健康、流量与 TUN 状态 | 只关联同一实例与时间范围的记录。区分解析、规划、拨号、传输与应用响应。缺少系统侧证据时标明 TUN 路由待核实，主动联网测试由用户发起 |
| P2 | 「换哪个节点更稳定？」先给出带依据的建议 | 按目标和时间窗展示成功率、样本数、最近观测及延迟分布。样本过少、测量条件不同或已过期时不排名。分别标明单节点与整条链路的观测 |
| P3 | 「帮我切换并验证」先支持可撤销的节点切换 | 展示方案与影响，用户确认后重查原状态，执行并读回，再验证目标。发生并发更改时停止，验证失败且原状态仍适用时恢复并报告结果。CLI、Skill 和 MCP 沿用同一权限边界 |

**上游参考与本地取舍。** [clash-rs 的诊断接口](https://github.com/oxi-proxy/clash-rs/blob/04a85af4e0dd3c972e1aa5895818a76d06713e07/clash-lib/src/app/api/handlers/diagnostic.rs) 提供阶段诊断与质量历史。[explain_route](https://github.com/oxi-proxy/clash-rs/blob/04a85af4e0dd3c972e1aa5895818a76d06713e07/clash-lib/src/app/api/mcp/tools.rs) 可用于当前配置的假设推演。历史问题仅采用该连接实际记录的决策。[meow-rs 的链路健康](https://github.com/meow-rs/meow-rs/blob/a69472d78e6057005467258e74a36ac0e50cc63d/crates/meow-common/src/chain_health.rs) 提供按目标记录故障和恢复的思路。对照源码已固定。P0 与 P1 中的两项独立读取已经接入桌面，跨记录归因和自动操作仍待验证。

**性能与隐私验收。** 首批只读查询按需发起，空闲新增请求为零，不为摘要重复订阅连接或流量。对照相同负载下关闭与开启诊断的吞吐、CPU、内存和查询 p95 耗时。发送模型前展示脱敏内容，敏感字段泄漏、证据串线和取消后写入均应阻止交付。无模型时保持本地事实视图。

## 从一次提问到可核对的回答

例如用户问「这条连接为什么直连？」。若同一条决策显示域名后缀规则、DIRECT 和 connected，可以回答「这条连接匹配了域名后缀规则，走直连，已建立连接。还没有证据说明网页加载成功。」若没有记录，显示「没有找到这次连接的决策，请重新发起连接后再试」。不要用当前规则重新推算过去的行为。

1. 桌面端从用户选中的连接取得 `id`，在本机绑定当前内核实例。复用 [ApiClient](https://github.com/MFSGA/Chimera/blob/48b4bab90e3f5004dc7686d848853af70cb715ea/backend/chimera-core/src/actor_v2/api.rs) 和 [core_probe](https://github.com/MFSGA/Chimera/blob/48b4bab90e3f5004dc7686d848853af70cb715ea/backend/tauri/src/features/agent/core_probe.rs) 的实例、控制器和版本检查。首次只增加一次按 ID 的只读查询，建议沿用两秒探测超时。切核、重载、撤销授权时丢弃旧结果。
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

4. 桌面端先生成可复核的事实卡。可选模型只解释事实、理解追问和提出下一步建议。关闭模型、超时或输出不合法时保留原卡片。现有 [Agent 工具注册表](https://github.com/MFSGA/Chimera/blob/48b4bab90e3f5004dc7686d848853af70cb715ea/backend/tauri/src/features/agent/registry.rs) 在基线版本有八个工具。桌面分支新增的三项读取分别为 `connection.explain`、`dns.health` 和 `connection.failures`，都跳过完整快照采集。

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

### 第二批桌面工具与内核联调

- 使用本地 `0423ae86`、Rust 1.100.1，在 macOS arm64 运行 `cargo build --offline --locked -p clash-rs --no-default-features --features port,ring`。测试目录临时创建，随机端口仅监听回环，不加载用户配置或更改主机网络。
- 桌面端 Rust 读取器连接真实内核，无凭据时两项均被拒绝。鉴权后读到 DNS 观测关闭。两个 SOCKS5 目标分别接收了测试数据和拒绝连接，路径列表按新到旧给出 `dialFailed` 与 `connected`。测试应核对最终路径记录。[SOCKS5 入站](../clash-lib/src/proxy/socks/inbound/stream.rs) 在调用 dispatcher 之前就发送握手成功。
- 在 `clash-dashboard/` 运行 `node --experimental-strip-types --test tests/*.test.mjs`，25 项通过。桌面端 33 项控制器测试、53 项 Agent 与绑定测试、5 项前端单元测试和 14 项 Chromium 模拟 IPC 测试通过。本轮没有运行打包桌面、真实上游 DNS、系统 TUN、跨平台和吞吐测试。

### 合并整合分支后

- 签名合并提交 `32e71a61` 的两个父提交为 `344330cf` 和 `b193b13f`。相对整合分支，仅有 Dashboard 与本文档变化。再次比对远端分支头，`ref@04a85af4`、`ref-meow@a69472d7` 和 `ref-mihomo@95492550` 均与本次检出的源码一致。
- 在仓库根目录运行 `cargo check --workspace --locked`，在 `clash-dashboard/` 运行 `node --experimental-strip-types --test tests/*.test.mjs`（25 项）、`pnpm run lint`、`pnpm run build`，均通过。Chromium 模拟控制器重测连接、历史失败、DNS、Flows 和 TUN 五个入口，切换实例、超时和复制等场景通过。未调用外部模型，未操作主机网络。

### 原址重载与流量摘要

基线 `5ae28504` 复用了旧流量订阅。仅模拟浏览器断线无法验证控制器是否真的关闭旧连接。通过本机回环地址重载控制器并更换测试凭据，复现旧 `/ws/flows` 在两秒后仍未关闭。参考 [clash-rs](https://github.com/oxi-proxy/clash-rs/blob/04a85af4e0dd3c972e1aa5895818a76d06713e07/clash-lib/src/app/api/websocket.rs) 的流生命周期，在本地沿用 `/ws/connections` 的取消信号。原控制器退出时停止发送，浏览器清空旧摘要。HTTP 与现有鉴权保持不变。

运行 `cargo test --locked -p clash-lib --features ws --test dashboard_websocket_contract_tests -- --test-threads=1`，6 项通过，覆盖旧连接终止及新凭据读取新流。测试所需的 `ws` 特性由测试文件声明，控制器 WebSocket 服务本身仍可独立启用。单独撤销该修复会恢复旧流风险。

### codex/ai-evolution 初始验证

- 基于远端 `master` 的 `9de420fa`（v0.32.0）及本地已整理的三笔提交，起点为 `258a43dd`，文件树与原 AI 分支 `6ad76701` 一致。原本地 `master` 为 `348a3495`，当时尚未完成分叉整合。只读核对桌面端 `48b4bab9`，现有八个工具仍未接入单条路径决策。
- 初始验证固定 `ref@39d06a49`、`ref-meow@3bf59376`、`ref-mihomo@63bd52ec`。沿用本项目已有的按 ID 查询，未修改参考子模块、内核接口、Cargo feature 或依赖。只影响 Dashboard 资源。
- 在 `clash-dashboard/` 下用 Node 22.23.3、pnpm 11.27.0 与已安装的锁定依赖运行 `node --experimental-strip-types --test tests/routeSummary.test.mjs`，7 项通过。包含恶意规则、进程路径、未知值、命名出口、Fake-IP 映射缺失、跨版本及过时决策。`pnpm run lint` 和 `pnpm run build` 通过。
- Chromium 模拟 Controller 和剪贴板，验证同目标切换、旧响应、控制器重载、401、404、超时与恢复。14 次主动展开产生 14 次详情请求，摘要和复制未增加请求。复制内容与预览逐字一致，禁止剪贴板和缺少该接口时都保留手动复制。未调用模型，未做真实剪贴板、跨平台或吞吐验证。
- 在 `98a096b3` 上补充近期失败的诊断。原页面模拟 4 条记录后没有失败筛选项。实现后复跑上面的 Node 测试共 9 项通过，lint、构建及连接页原有 14 次查询验证均通过。Chromium 模拟 4 条同目标决策，无活动连接，筛出拨号与规划失败 2 条。预览和复制只用页面原有 4 个运行时请求的数据，没有发起单条或外部请求。过期、空结果、重新出现、切换控制器和 401 均不复用旧预览。
- 复审发现 `GLOBAL` 可在分组选择前因规则网卡解析失败而中止。在 `c7000514` 上新增回归用例，复现了摘要误报已使用选择器的问题。改为只说明逻辑出口，最终跳点仍为未知。复跑上述 Node 测试 10 项、lint、构建和两组 Chromium 模拟均通过。

### 同一分支的后续诊断

基线为 `dfc450a4`，远端 `master` 仍为 `9de420fa`，上述参考版本不变。只改 Dashboard、测试与本记录，未改服务端协议、转发、依赖或发布流程。

- DNS 页按需读取 `GET /dns/health`，只把固定分类放入查询结果，失效时不回放旧摘要。读取失败与 DNS 观测失败分别处理。两秒超时，切换控制器取消旧请求。Chromium 模拟了无请求待机、主组健康与回退故障、过期、未启用、401、403、404、格式错误、超时恢复和切换控制器。9 次主动请求均未携带域名，没有发起主动解析。
- 在 `clash-dashboard/` 运行 `node --experimental-strip-types --test tests/dnsSummary.test.mjs`，6 项通过。保持 Node 22.23.3 和 pnpm 11.27.0，运行 `pnpm run lint` 与 `pnpm run build`。
- Flows 复用现有 WebSocket。选择消失、断开、过滤或切换控制器时不保留上一次预览。运行 `node --experimental-strip-types --test tests/flowSummary.test.mjs` 覆盖量级边界、未知结束类别、不一致计数和敏感字段。Chromium 模拟同目标不同端口、重排、断线重连和切换历史范围，无新增 HTTP 请求。
- TUN 卡片复用原有 `/configs` 请求。Chromium 模拟旧内核、显式路由、默认路由、主机自行管理路由、任务未就绪和鉴权失败。运行 `node --experimental-strip-types --test tests/*.test.mjs` 共 25 项通过，另运行 lint、生产构建。没有操作主机网卡、调用模型或验证真实系统路由。

### codex/ai-diagnostics 历史验证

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
