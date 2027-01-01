# Chimera AI 网络诊断迭代计划

首个体验是在连接列表选中一条连接，点「解释这条连接」。用户能看到它命中了哪类规则、选择了哪个逻辑出口、连接是否建立，以及哪些信息无法确认。没有模型或离线时也能看到同一组事实。

## 产品方向与分工

用户应该能问「刚才为什么直连」「为什么连上了还打不开」「切换节点以后好了吗」。每次回答都需要说明看到了什么、哪些问题仍无法确定，以及下一项最值得做的检查。优先缩短从发现异常到定位问题的时间，同时保持内核转发性能。

- **Chimera_Client** 记录网络事实，提供只读接口与可验证的运行状态。转发路径不等待模型，默认不增加后台采集。
- **内置 Dashboard** 让用户检查单条原始记录，在本机生成脱敏摘要。没有模型时仍能看到依据和下一步建议。
- **Chimera 桌面端** 负责提问、选择证据、模型调用、权限确认和修复验证。旧内核缺少扩展接口时仍可使用基础诊断，缺失的结论标为未知。

### 已经可以在此分支试用

在内置 Dashboard 打开 **Diagnostics**，先看网络、DNS、TUN 快照及近期故障。v0.33.0 开发分支提供以下操作。

1. **Explain Smart** 查看某个 Smart 组对下一条 TCP 或 UDP 连接的选择依据。已有连接的实际出口请查 **Connections → Explain route**。
2. 控制器需设置非空 `secret`，并在 Dashboard 的 **Settings** 中填入对应凭据。点 **Prepare comparison**，在 **Compare** 中选择手动组或已配置的链，在 **Target** 中选择 TLS 或经批准的 HTTPS HEAD 服务。核对目标、路径及直连提示后点 **Run comparison**。准备和预览不会向目标发包，运行时可以取消。
3. 查看各阶段结果和同组备用建议。请自行核实原应用能否使用，再在 **Application check** 中记录本轮结果。页面不会切换节点。选择 **Preview report** 检查脱敏内容，再选择复制或 **Download Markdown**。原始页面可能显示本机信息，请只分享核对过的预览。

服务配置示例、兼容性和验证范围见[本轮记录](#v033-diagnostics)，控制器字段见[接口约定](dashboard-api-contract.md#optional-scopes-and-service-checks)。

在 **Connections → Explain route** 查看单条连接和本地检查建议。展开 **AI summary** 核对摘要，点 **Copy for AI** 后自行选择是否粘贴。此步骤不请求模型，不读取剪贴板，不保存问答历史。复制失败时可选中预览手动复制。连接列表和原始解释仍显示本机信息，分享时应只复制预览。

[摘要实现](../clash-dashboard/src/features/connections/routeSummary.ts) 只使用预设措辞。规则仅提取已知类型，忽略匹配值。具名出口不等于最终代理，`implicit MATCH` 也可能来自直连或全局模式。未记录本地路径不意味着断网。连接记录无法证明应用收到响应，UDP 也可能仅建立了关联。配置跨版本或旧决策被丢弃时应先查看新连接。

如果失败的尝试没有进入活动列表，到 **Network → Recent path decisions** 勾选 **Failed attempts only**，按时间和目标选择一条记录，展开 **AI summary**。拨号失败、规划失败分别处理。规则要求的网卡无法解析、出口不存在、连接池未就绪、分组无法选择成员都有单独的提示。缺少 Fake-IP 映射时可检查应用是否复用了旧地址。网络或配置切换后被丢弃的决策不计入失败数。

这里复用 Network 页每 5 秒更新的记录，不额外查询内核。当下一次刷新发现该记录已过期、刷新失败或切换控制器时，预览关闭。未看到历史记录时，不能断言用户未发起过连接。

在 **DNS → Resolver health → Check health** 手动读取本次被动观测。域名输入框只供原来的 Query 使用。主组、回退组分开显示，策略组和引导组不计入摘要。状态来自内核，客户端时钟只用于解释未知状态下的旧观测。上游返回 NXDOMAIN 也可以说明它正常应答，不能据此保证某个域名能解析。快照不自动刷新。

在 **Flows** 查看按目标、端口和协议划分的流量组。流向图最多显示 15 组有流量的记录，每条连线代表整组。看到 **Multiple sources** 时，无法从这份记录判断每个来源各用了多少流量、建立了多少条连接。

展开 **AI summary** 查看活跃数、已关闭数和结束类别分布。精确计数只在本机显示。复制的预览保留累计量级、传输方向、结束类别和多来源提示，不含地址或连接 ID。关闭 Include closed 时不分析历史结束类别。核对某条连接时，展开 **Diagnose an individual flow**，按完整 ID 选择。组内连接可能使用不同的规则或出口。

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

## v0.33.0 独立 AI 分支

从 `91bd4909` 开始，参考本地 clash-rs `04a85af4` 和 meow-rs `a69472d7`，另记录 Mihomo `95492550`。只修改 Client。按连接 ID 解释已观察到的事件，保持既有聚合接口。默认只读，主动对照需单独确认，不切换节点、不调用模型。

在内核设置非空 `secret`，并在内嵌面板 Settings 填入同一值。打开 **Diagnostics → Prepare comparison** 读取可选项，选择一个目标和 0 至 3 个节点，核对提示后点击 **Run comparison**。可随时点 **Cancel**。详见[主动探测与路径对照](#主动探测与路径对照)。

### 第一批 · Smart 预览和实例身份

Smart 查询沿用选择策略，结果是预览。只有实际选路才触碰惰性提供者和写回容差判断所用的节点。相同节点省去重复分配。未改变其他组或手动测速的语义。鉴权后的 `GET /capabilities` 新增 `diagnostics`，含版本、每次 Controller 启动生成的 UUID 和可用接口列表。这个 ID 只用来区分实例，不能替代鉴权。相同地址重载后也会更新。协议支持与 DNS/TUN 实际就绪分开报告。

用例先在原始 Smart 实现复现两处失败。修复后在仅含第一批代码的隔离副本运行以下检查，默认与无默认功能的单测各通过 12 项，回环接口测试通过 2 项。

```sh
cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: app::api::handlers::capabilities::
cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group::smart:: app::api::handlers::capabilities::
cargo test --offline --locked -p clash-lib --test api_smoke_tests --test api_reload_tests -- test_capabilities_endpoint_matches_dashboard_contract put_configs_reloads_runtime_from_file --test-threads=1
cargo fmt --all -- --check
```

### 第二批 · 单条连接

`GET /flows/{flow_id}` 复用 Controller 鉴权和 UUID。可附加 `?instanceId={uuid}` 核对实例。返回 `flowId`、`instanceId`、三项当前版本和可分别为空的 `lifecycle`、`decision`。活动表按键查找，未命中再逆序扫描关闭历史（默认 50 条，可配置）。只复制选中记录的必要字段。关闭时增加一次时间观测，批量清理复用一个时间戳。`closedAt` 表示内核观察到离开活动表的时间。路径记录在共享读锁内过滤单调时钟超时项，仍保留 300 秒、最多 256 条，故障标签按白名单归类。未增设转发事件队列、磁盘写入和定时器。

旧 `/flows` 保留。两者都缺失时返回 404，可能是关闭交接窗口、淘汰或从未记录。格式错误返回 400，未鉴权返回 401，实例冲突返回 409。不要根据时间、域名或聚合顺序推断单条连接的结局。借鉴本地 clash-rs 的结束时刻和 meow-rs 的按 ID 查询，未引入额外日志存储。

首轮默认集成测试通过 19 项。补充未知出口和错误类别白名单后在隔离副本运行后两项，分别通过 20 和 10 项。包含同目标不同 ID、锁释放、关闭交接、UDP、TCP 及拨号失败。

```sh
cargo test --offline --locked -p clash-lib --test connection_chain_tests --test api_smoke_tests -- --test-threads=1
cargo test --offline --locked -p clash-lib --lib --test connection_chain_tests --test api_smoke_tests -- app::api::handlers::diagnostics:: app::dispatcher::statistics_manager::tests:: app::runtime_state::tests::path_decisions flow_detail direct_tcp socks5_udp --test-threads=1
cargo test --offline --locked -p clash-lib --no-default-features --lib -- app::api::handlers::diagnostics:: app::dispatcher::statistics_manager::tests:: app::runtime_state::tests::path_decisions
```

### 第三批 · 被动概览与本地诊断

`GET /diagnostics` 与详情共用鉴权。读取最多 16 条未成功的近期路径决策及 16 条最近入库的关闭记录。两者可重叠，按事件展示，不能相加当成失败连接总数。增强 DNS 一次扫描已有主备观测，跳过辅助组，无需复制服务器地址或错误文本。TUN 只读就绪信号，区分未编译、未运行与任务就绪。没有新健康检查、配置写入或后台采样。

v0.33.0 的[第五批转发优化](transport-performance.md#55-编译规则与轻量诊断)在同一个 `GET /diagnostics`
响应中增加可选 `routing` 摘要。诊断页和脱敏报告直接使用规则总数、域名索引覆盖条数以及首个
`MATCH` 后不会执行的条数。老内核省略该字段时不显示这段提示。页面不会为补齐它而抓取全量
`/rules`。这里只描述当前配置的规则顺序。解释某条历史连接仍应以该连接的决策和版本为准。

Dashboard 纯函数校验实例、UUID、版本、时间和记录类型，按固定词表解释规划失败、拒连、失效决策、TCP/UDP 和关闭触发条件。即使连接已建立，也没有业务响应成功的证据。概览只提供采样时上下文，版本变化时提示重新获取。默认复制不会包含输入自由文本、域名、IP、UUID、节点名、原始错误、流量计数或时间戳。

普通构建首次发现 `phase()` 只在单测可用，改为 crate 内只读访问后复跑。以下分别通过 51、28、17 和 36 项测试。TUN 使用模拟描述符，没有修改系统路由。

```sh
cargo test --offline --locked -p clash-lib --lib -- app::api::handlers::diagnostics:: app::dispatcher::statistics_manager:: app::dns::health:: health_only_observes_real_upstream_exchanges proxy::tun::runner:: app::runtime_state:: proxy::group::smart:: --test-threads=2
cargo test --offline --locked -p clash-lib --test api_smoke_tests --test api_reload_tests --test connection_chain_tests -- --test-threads=1
cargo test --offline --locked -p clash-lib --no-default-features --features port,ring --test api_smoke_tests --test connection_chain_tests -- --test-threads=1
(cd clash-dashboard && node --experimental-strip-types --test tests/*.test.mjs)
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

#### 本机性能抽样

macOS arm64 回环，基线 `91bd4909` 与第三批同参数。使用 `CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_OPT_LEVEL=2 cargo build --offline --locked --release -p clash-rs --no-default-features --features aws-lc-rs-crypto`。只允许连接本机随机目标。两版按 ABBA 顺序各跑 6 轮，另对新接口各跑 4 轮。每轮预热后 384 个独立连接、3 次 64 MiB 下载、在 1 条活动连接上传输时做 384 次 GET。表内为各轮统计值的中位数，查询阶段独立于建连和下载阶段。

| 版本与查询 | SOCKS 至目标首字节 p95 | 单流下载 MiB/s | GET p95 |
| --- | ---: | ---: | ---: |
| 基线 /flows | 0.151 ms | 9444 | 0.067 ms |
| 本批 /flows | 0.150 ms | 9506 | 0.070 ms |
| 本批 /diagnostics | 0.151 ms | 9416 | 0.068 ms |
| 本批 /flows/{id} | 0.151 ms | 9351 | 0.071 ms |

共计 8100 次预期目标连接，未观察到额外目标连接。原聚合查询 p95 中位数增加约 3 微秒，样本范围重叠。该抽样只能用于发现明显回归，不能证明提速或等同于真实网络。未测多节点、真实 TUN、加密代理、长时 CPU/RSS、磁盘写入和其他平台。

### 第四批 · 按需诊断页

独立入口为 `/ui/#/diagnostics`。Connections 和 Network 的 Diagnose 直接定位单条记录。Flows 在 AI summary 中展开 Diagnose an individual flow，按 8 条分页选择。路由状态只携带一次性随机标记。UUID 和来源设置仅用于页面内存中的单次交接。页面懒加载，打开读取概览一次，选中后读取该 ID 一次。无新增轮询或订阅，原有全局版本检查保留。刷新、切换设置、离开或五分钟到期时清空旧证据。实例变化在下次查询时核对，静态快照不会自动发现控制器替换。

用 Rust 1.100.1、Node 22.23.3、pnpm 11.27.0 验证。前端首次构建发现重复的无障碍标签，收紧日期上限后又发现类型收窄不足，修复后重跑通过。

```sh
(cd clash-dashboard && pnpm run lint && pnpm run build && node --experimental-strip-types --test tests/*.test.mjs)
cargo build --offline --locked -p clash-rs
cargo check --offline --locked --workspace
CARGO_NET_OFFLINE=true bash ci/check-feature-profiles.sh
CARGO_NET_OFFLINE=true bash ci/test-dashboard-api-contract.sh
```

- 36 项前端单测、6 个编译组合、58 项 API 契约测试通过。编译时保留既有清单警告。
- Chromium 打开真实回环内核的内嵌页面，使用隔离配置及临时令牌。同一目标端口先成功后拒连，按 ID 分别显示正常完成和拒连，仅有一次概览与两次详情读取。
- Chromium 在拦截外部请求的夹具中回放真实响应。桌面和 390px 宽度下三处入口、17 条记录分页、选中后切换、超时重试、旧实例迟到结果、鉴权失败、404、409、旧内核、空闲与复制预览均通过。未在 Windows、Linux 或真实 TUN 路由验证。
- 回退时先按逆序撤销五项复核补充，再依次撤销第四至第一批。后续先做用户授权的有限目标对照探测，验证不触碰选择和延迟历史后再讨论恢复动作。本批未增加模型、主动探测或自动修复。

### 复核补充 · 嵌套自动组

对 `08312b22` 的独立复核发现 Smart 预览仍会通过子组的能力查询影响选择。在两个组合中先复现只读查询使下一次选择由 a 变为 b。参考本地 meow-rs `a69472d7` 的 `unwrap_peek_does_not_advance_round_robin`，并核对 clash-rs `04a85af4` URLTest 的最快节点与提供者触碰逻辑。轮询预览只读计数器，粘性会话预览不填充也不清空缓存，URLTest 在真正选路时才更新容差参考。保留原有直连和连接器入口各自的提供者触碰语义。独立 URLTest 展示候选也不再推进选择，原容差测试明确以真实选路建立初始值。

以下分别通过 64、35、16 项测试，另通过格式和全功能 Clippy。实际测试包括嵌套轮询和 URLTest、空缓存及满缓存预览、选择器和 TCP/UDP 链路。

```sh
cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::outbound:: --test-threads=2
cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group:: --test-threads=2
cargo test --offline --locked -p clash-lib --test api_selector_tests --test connection_chain_tests --test ref_api_compat_tests -- --test-threads=1
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

### 复核补充 · 页面交接与错误优先级

复核中用真实双标签、模拟 Controller，在三个入口复现重载后把旧 UUID 发往新实例的问题。修复后，点击才生成一次性标记。来源凭据、地址及修订号只在内存核对。历史记录不含 UUID，重载、前进后退、跨标签切换后不重放选择。连接列表更新期间复用同一设置版本的快照。已收到的 401、403、409 优先于读取错误正文时的超时，避免保留过期证据。

重新运行第四批的前端单测、lint、build、默认 CLI 构建和工作区编译，均通过。Chromium 验证三个入口重新加载时只取新概览，401 慢正文也会清空旧概览。真实内核与内嵌页面再次完成同一端口先成功后拒连的回环测试。另在一次正常关闭后连续拒连 261 次，确认路径决策只保留 256 项、概览只给 16 项失败、最早拒连返回 404、正常关闭的生命周期仍可查询。

以修复后的内核再跑相同的 20 轮回环抽样，基线与本批的首字节 p95 中位数为 0.188 和 0.152 ms，下载为 9057 和 9217 MiB/s。概览及详情查询 p95 中位数为 0.070 和 0.067 ms。基线各轮首字节 p95 在 0.148 至 0.393 ms 之间，存在明显波动，不据此宣称提速。此项只覆盖 DIRECT，嵌套自动组以行为测试验证。

### 复核补充 · Smart 下混合 UDP 轮询

在 `ca6c5738` 上用三个名称不同的 SOCKS5 成员复现。第一个禁用 UDP，后两个允许 UDP。Smart 曾在真正轮询前按默认会话预览，导致后续 UDP 请求一直卡在第一个成员。现在由实际选路遍历逐层检查组开关，选择一次并对最终成员检查 UDP 能力，避免根据默认会话预测真实路径。组查询仍不推进轮询。未经过 Smart 的组维持原有选择行为。

修复前相同用例在第二次尝试前仍报告不支持 UDP。修复后交替查看能力和真实选路，顺序为拒绝、B、C、拒绝、B，并验证嵌套 Selector 和 LoadBalance 各自禁用 UDP 时不会放行。测试仅捕获选择，不连接 SOCKS5 测试地址。最初的两个 DIRECT 测试节点同名会被提供者去重，改用具名 SOCKS5 成员后在修复前后重复同一用例。以下依次通过 105、36、16 项，并复跑全功能 Clippy 与格式检查。

```sh
cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::outbound:: app::api::handlers::diagnostics:: app::dispatcher::statistics_manager:: app::dns::health:: health_only_observes_real_upstream_exchanges proxy::tun::runner:: app::runtime_state:: --test-threads=2
cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group:: --test-threads=2
cargo test --offline --locked -p clash-lib --test api_selector_tests --test connection_chain_tests --test ref_api_compat_tests -- --test-threads=1
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

### 复核补充 · Smart 经 Relay 使用 UDP

在 `077b62f7` 增加一层 Relay 后，轮询仍会停在禁用 UDP 的成员。现在只在 Smart 选择 UDP 路径时，沿 Relay 原有能力检查范围保留本次已选的各跳，供实际拨号复用。保留 Relay 名称、跳序和连接器判断，嵌套深度限制跨 Relay 生效。普通诊断读取不持有这些选择。

上节的默认和精简单测分别通过 105 和 36 项，其中单跳与双跳均按拒绝、B、C、拒绝的顺序选路。另用回环 SOCKS5 服务与 REJECT 轮询，经单跳 Relay 发送并收回 UDP 数据。发包前后查询 Smart 的 UDP 能力分别为真、假，路径解释保留 Relay 名称。双跳只验证成员和顺序，未做双跳实网互操作。以下两组集成测试分别通过 17、18 项，包含这条回环回归。

```sh
cargo test --offline --locked -p clash-lib --test api_selector_tests --test connection_chain_tests --test ref_api_compat_tests -- --test-threads=1
cargo test --offline --locked -p clash-lib --no-default-features --features port,ring --test connection_chain_tests --test api_smoke_tests -- --test-threads=1
```

### 复核补充 · UDP 会话复用与池索引

在 `da82ba4d` 对同一出口连续捕获 128 次双层 Relay，连接池就绪索引留下 257 项。临时 Relay 的弱引用会保留分配。另一个回环用例在首包后轮到 REJECT，第二包在查找已建立的会话前就被拒绝。

修复后只在新建 Smart 选中的 Relay 关联时捕获各跳，并在检查真实池后再次核对网络代次。就绪检查继续递归遍历各跳，跳过不拥有连接池的临时 Relay 对象。相同用例只记录一个真实出口。同一单跳 SOCKS5 关联连续收发四包，逐次校验内容、地址和轮询位置，均通过。此项核对索引条数，未测进程长期常驻内存。

下列单测分别通过 144 和 41 项。另复跑上节两组集成测试、格式和全功能 Clippy。内嵌页面回环曾有一次等待提示超时。另用快速轮询复现首轮网络观测前发包、观测后才查询时提示变为历史记录的情况。回环脚本改为等待首轮观测后发包，未放宽页面断言。

```sh
cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::outbound:: app::dispatcher:: app::api::handlers::diagnostics:: app::dns::health:: health_only_observes_real_upstream_exchanges proxy::tun::runner:: app::runtime_state:: --test-threads=2
cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group:: app::outbound::manager::tests::temporary_udp_relays app::dispatcher::dispatcher_impl::tests::udp --test-threads=2
```

### 主动探测与路径对照

本阶段在 `codex/ai-evolution` 的干净基线 `30e2fcd1` 开发。开工时 `master` 和本地记录的 `origin/master` 都在 `91bd4909`，本轮沿用本节三个本地上游版本。参照 clash-rs 的 `handlers/diagnostic.rs` 区分拨号与首写，参照 meow-rs 的 `meow-proxy/src/health.rs` 对并发和取消的处理。保留本地网络代次、套接字保护和鉴权，使用新的 TLS 握手验证目标，避免调用普通测速和更新节点历史。没有改动桌面端或接入模型。

**P0 第一批 · 控制主动探测。** 从运行时配置生成约束，随 Controller 实例和重载传递到 [探测接口](dashboard-api-contract.md#on-demand-path-comparison)。HTTP 与 IPC 都要求 Bearer。无 TLS 后端、解析器尚未就绪或启用按规则或代理转发的 DNS 时返回 503。请求绑定实例、配置、策略、网络版本，过期结果丢弃。每个 Controller 同时运行一轮，开始间隔至少 5 秒。先检查 DNS，再以最多两个并发任务检查路径。单项 5 秒，整轮 20 秒。限额针对逻辑检查，解析器内部可能发出多次请求。超时和取消会丢弃在途任务及排队项。最多记住 16 个先于启动请求抵达的取消 ID，20 秒后失效。已发送的包无法撤回。

**P0 第二批 · 读懂差异。** 准备阶段仅取最多 128 个候选名称，不加载整个代理列表。确认后选择 `www.gstatic.com` 或 `www.cloudflare.com`，逐行展示本机 DNS、DIRECT 和所选代理的状态与耗时，按所选顺序给出下一步检查建议。关闭、切换控制器、刷新或快照过期会丢弃结果。节点名和主动对照结果不会进入被动摘要。DNS 可能命中缓存或更新缓存与健康记录，接口没有逐次缓存命中证据。DIRECT 会向目标暴露出口 IP。只验证 443 端口的 TLS 证书与域名，不向目标发送 HTTP 请求，也不据此判断业务已恢复。

限于能独立建流的静态 SOCKS5、无插件 Shadowsocks、无额外传输或使用 WebSocket 的 VLESS 和 Trojan。排除组、嵌套拨号、仅存在于提供者的节点以及依赖共享连接池的路径。本机返回受限地址或 Fake IP 时跳过 DIRECT，不把该地址交给代理。代理仍可按域名解析，无法从内核确认远端 DNS 的实际结果。未增加后台采样、依赖或开关，不在转发路径挂接探测任务。

**本机验证。** macOS arm64，Rust 1.100.1。基线单测 14 项、接口 9 项通过。新增用例最初在无 TLS 后端的构建中错误期待成功，已为此组合单独验证发包前拒绝。下列前五组分别通过 62、38、7、10、4 项，包含重复覆盖。通过格式、Clippy、工作区编译、CLI 内嵌构建、六个构建档位与 65 项既有契约检查。Dashboard 通过 lint、构建和 41 项 Node 测试。

```sh
cargo test --offline --locked -p clash-lib --lib -- app::api::handlers::probes:: app::api::handlers::diagnostics:: app::api::handlers::capabilities:: app::outbound::manager::tests::temporary_udp_relays proxy::group:: app::runtime_state:: app::remote_content_manager::tests::client_capability_delay_history --test-threads=2
cargo test --offline --locked -p clash-lib --test api_probe_tests --test api_smoke_tests --test api_reload_tests --test connection_chain_tests --test api_selector_tests --test api_delay_tests -- --test-threads=1
cargo test --offline --locked -p clash-lib --no-default-features --test api_probe_tests --lib -- app::api::handlers::probes:: active_checks_need_authorization missing_tls_provider_rejects --test-threads=1
cargo test --offline --locked -p clash-lib --no-default-features --features port,ring --test api_probe_tests --lib -- app::api::handlers::probes:: active_checks_need_authorization with_tls:: --test-threads=1
cargo test --offline --locked -p clash-lib --all-features --test api_probe_tests -- --test-threads=1
cargo fmt --all -- --check
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo check --offline --locked --workspace
cargo build --offline --locked -p clash-rs
CARGO_NET_OFFLINE=true bash ci/check-feature-profiles.sh
CARGO_NET_OFFLINE=true bash ci/test-dashboard-api-contract.sh
(cd clash-dashboard && pnpm run lint && pnpm run build && node --experimental-strip-types --test tests/*.test.mjs)
```

Chromium 禁网回放 37 项。另用内嵌面板和真实 Controller 做隔离回环验证，确认前无 DNS 和代理请求，确认后各一次。模拟 DNS 返回回环地址，模拟代理收到 ClientHello 后主动拒绝，页面分别显示地址受限、跳过直连、TLS 失败。选择器和延迟历史不变。可信证书成功、错误域名与非信任证书失败由内存 TLS 测试覆盖。

在同机隔离回环上使用相同构建参数与 SOCKS5 负载交替运行，基线与本阶段各 6 轮。每轮 384 次连接，三次 64 MiB 下载。首字节 P95 的中位数从 0.152 到 0.156 ms，下载中位数从 9432 到 9295 MiB/s。另做概览和单条详情各 4 轮，20 轮合计 8100 次预期目标连接，额外连接为零。结果有波动，无法证明零开销。未做公网、Windows、Linux、特权 TUN、完整工作区测试或长期内存验证。

下一步先用受控节点补齐不同传输的成功路径和多平台对照，再决定是否增加更多节点类型。回退时先撤销 Dashboard 对照提交，再撤销内核探测提交，原有被动诊断可独立使用。

### 复核补充 · 按地址族选择 TUN 出口

独立复核发现，`393c339e` 的探测会把默认 IPv4 网卡写成显式接口。在 macOS 的 IPv6 出口不同于 IPv4 的情况下，这会覆盖保护套接字按目标地址族选择的网卡。抽出原选择逻辑后，无特权模拟用例先复现错误。现在 TUN 交给保护套接字应用用户指定或各地址族默认的接口，非 TUN 保留手工接口约束。运行时标记接口不可用时中止探测。以下 79 项通过，含新回归，未操作主机网卡或真实 TUN。

```sh
cargo test --offline --locked -p clash-lib --lib -- app::api::handlers::probes:: app::api::handlers::diagnostics:: app::api::handlers::capabilities:: app::outbound::manager::tests::temporary_udp_relays proxy::group:: app::runtime_state:: app::remote_content_manager::tests::client_capability_delay_history proxy::utils::socket_helpers:: app::net::tests:: --test-threads=2
```

### 回环压测补充 · 一次 UDP 发送只入队一次

用本地 UDP DNS 和 SOCKS5 模拟器挂起 TLS 握手，同时传输普通流量。最初有一轮在预期代理连接前多收到一个 A 请求。复测捕获到两次查询使用相同的源端口和 DNS 事务 ID。对 `f196d80f` 的发送逻辑注入一次等待，确定性复现了两处问题。下游还未就绪便开始发送，或在刷新尚未完成时重复入队。同一个发送调用的预期入队次数为 1，实测为 2。

对照本地 clash-rs `04a85af4` 的 `app/dns/runtime.rs`，确认其已处理这两种等待。现在每次轮询只短暂持有同步锁，等待就绪后才入队，挂起后继续刷新，成功或失败后均清理状态。Hickory 0.26.3 的 UDP 客户端为每次查询创建独立套接字，取消时一并丢弃。保留本地链路记录和鉴权字段，对无法提供 IP 来源的回包返回错误，避免 panic。修复覆盖所有使用此适配器的 UDP DNS 查询。多上游、双栈和重试仍可能产生多个包。

以下检查分别通过 22、102、93、10、13 项，部分重复。包含刷新失败后的下一次发送、IPv4 与 IPv6、不可用回包来源、TCP 回退、DNS 配置和探测联调。相同单上游场景连续 50 轮均只收到一次 A 查询和一次代理连接。每轮在代理等待 TLS 响应时完成 384 次 SOCKS5 建连和三次 64 MiB 下载，取消后检查 204、408 和代理端 EOF。未修改主机网络。回退此项可单独撤销 DNS 修复，届时需重新评估重复发包风险。

```sh
cargo test --offline --locked -p clash-lib --lib -- app::dns::runtime:: app::dns::health:: health_only_observes_real_upstream_exchanges s04bo --test-threads=2
cargo test --offline --locked -p clash-lib --lib -- app::api::handlers::probes:: app::api::handlers::diagnostics:: app::api::handlers::capabilities:: app::outbound::manager::tests::temporary_udp_relays proxy::group:: app::runtime_state:: app::remote_content_manager::tests::client_capability_delay_history app::dns::runtime:: app::dns::health:: health_only_observes_real_upstream_exchanges s04bo truncated_udp_response_retries_over_tcp proxy::utils::socket_helpers:: app::net::tests:: --test-threads=2
cargo test --offline --locked -p clash-lib --test api_probe_tests --test api_smoke_tests --test api_reload_tests --test connection_chain_tests --test api_selector_tests --test api_delay_tests --test dns_config_tests -- --test-threads=1
cargo test --offline --locked -p clash-lib --no-default-features --test api_probe_tests --lib -- app::api::handlers::probes:: app::dns::runtime::udp_tests:: active_checks_need_authorization missing_tls_provider_rejects --test-threads=1
cargo test --offline --locked -p clash-lib --no-default-features --features port,ring --test api_probe_tests --lib -- app::api::handlers::probes:: app::dns::runtime::udp_tests:: active_checks_need_authorization with_tls:: --test-threads=1
```

### v0.33.0 · 故障归因

基线为 `codex/ai-evolution` 的 `50f95db9`，开工时 `master` 和 `origin/master` 均为 `91bd4909`，两处工作树干净。沿用本节的 clash-rs `04a85af4`、meow-rs `a69472d7`、Mihomo `95492550`。参考 clash-rs 的 `app/dispatcher/proxy_quality.rs` 区分阶段和样本，参考 meow-rs 的 `meow-common/src/chain_health.rs` 按目标隔离，及 `meow-proxy/src/health.rs` 在没有成功对照时保留不确定性。仅在 Client 的内嵌 Dashboard 实现，无新接口、依赖、模型请求或转发路径改动。

打开 **Diagnostics** 即可看到快照判断。只分析控制器采样前两分钟内的事件，按连接 ID 去重，分开列出选路、拨号与传输错误。正常关闭和决策作废不计为节点故障。换网单独说明。事件没有目标和节点身份，不能据此计算故障率或给具体节点打分。点击事件仍可查看单条证据。

手动运行 **Run comparison** 后显示目标判断。比较各路径的成功与失败，区分受限地址、无可用答案、跳过直连和实际拨号失败。被动 DNS 汇总的是主组与回退组，主动查询可能使用不同的解析器、缓存或 hosts。两者有分歧时同时保留两条线索。网络恢复、等网或降级时优先标为不确定，保留 DNS 分歧提示。评级仅描述证据强弱，无概率估计，TLS 成功不能证明应用恢复。

每个快照最多在页面内存保留八轮经过校验的对照。以新一轮控制器时间为准，只参考此前两分钟的记录。其他目标仅用于解释同一条路径是否也在另一主机失败。结果绑定请求 ID、发送时的名称顺序、实例和三个版本。遇到时间倒退、版本冲突、关闭对照、切换控制器、离页或五分钟到期，会丢弃相关证据。选中连接后若发现运行时版本已变，会关闭路径对照并提示刷新。主动结果不进入被动 AI 摘要。

基线 41 项 Node 测试通过。新增用例发现网络恢复与 DNS 分歧同时出现时，分歧标签覆盖了网络不确定性，调整优先级后 49 项通过。以下命令在已安装锁定依赖的 Dashboard 执行。

```sh
cd clash-dashboard
node --experimental-strip-types --test tests/*.test.mjs
pnpm run lint
pnpm run build
```

### v0.33.0 · 智能备用节点推荐

在 **Diagnostics → Prepare comparison** 中选择内置目标和最多三个符合条件的静态节点，手动点击 **Run comparison**。面板使用同一份对照结果，就地显示 **Backup recommendation**，不额外读取 `/proxies`、测速历史或订阅数据。列表只说明当前目标的 TLS 可达性，无法确定所选节点是否属于同一策略组，也不代表吞吐、业务恢复或长期可用率。

- 只有本轮通过 TLS 的候选才参与排序。可在 **Reference proxy** 指定一个参考节点，排除它自身。界面不猜测当前实际在用的节点。只测 DIRECT、没有合格替代节点、网络处于恢复、等网或降级状态时，不给出备用名单。
- 沿用同一快照最多八轮、距最新一轮不超过两分钟的样本，按目标和确切节点名匹配，保持本轮请求顺序与返回值一一对应。优先多次全部通过，然后是仅一次通过，最后是近期有失败但本轮通过。组内先看失败更少、通过更多，再看成功检查的耗时中位数。完全并列按用户选择顺序。只有混合记录时提示复测。
- 如果可以缩小范围，面板允许只保留前两名、唯一通过的候选，或参考节点和首选备份。此操作仅调整待测清单，再次点击 **Run comparison** 才会发包。复测保留参考，手动更换目标或勾选节点会清除参考。不会改动当前代理、路由、健康评分和 AI 预览。

在第一批 `e03a13d7` 上继续。沿用上一节的上游、命令和功能边界。最终 55 项 Node 测试通过，另通过 lint、TypeScript、前端构建与仓库根目录的 `cargo build --offline --locked -p clash-rs`。诊断页按需加载，Vite 报告压缩后由 9.69 kB 增至 13.01 kB。连续三轮隔离回环联调中，打开页面和选择节点没有探测流量。确认后只收到一次本机 DNS 请求和一次代理连接。模拟受限地址与 TLS 失败时正确跳过直连、不给出备份，修改参考没有新请求，选择器和延迟历史未变。多个成功节点的排序由合成样本覆盖。未实测公网节点、特权 TUN、跨平台或全量工作区测试。

后续可优先在受控环境验证多个真实可达的代理，评估同组身份能否可靠取得，再设计用户确认的恢复操作。回退时先撤销推荐，再撤销归因，保留上一阶段的主动检查。

### v0.33.0 · 交替检查不同路径

独立复核后，在 `cbc16689` 上用两个测试复现了归因遗漏。A 成功、中间只测 B、A 再次失败时，页面会漏掉 A 曾经成功的线索。中间一轮跳过 DIRECT 也有同样的问题。现在每条失败路径分别查找同目标与其他目标最近一次可比记录，跳过未选或未测的路径，遇到更近的失败就停止。沿用八轮和两分钟上限，备用排序不变。

复跑上两节的 Node 测试、lint、前端构建和离线 CLI 构建，57 项测试通过，诊断页压缩后为 13.03 kB。三轮回环联调结果与上节一致。回退整批时先撤销这项修复。

### v0.33.0 · Smart 与按需健康检查迭代计划

在 `codex/ai-evolution@141d8602` 独立工作树开展。开工时两份工作树干净，`master` 与 `origin/master` 均为 `91bd4909`。涉及代理组实际选路，按 L2 复核。限定在 Client，不修改桌面端、发布流程、模型或转发协议。

| 批次 | 实现范围 | 验收 |
| --- | --- | --- |
| 1. 同步参考源码 | clash-rs master 从 `04a85af4` 到 `b6f4f7bd`，meow-rs main 从 `a69472d7` 到 `1e6664b1`。Mihomo 保持 `95492550` | 只快进独立工作树中的两个子模块，核对远端分支头与提交差异 |
| 2. Smart 评分 | 借鉴 clash-rs 的成功历史、稳定性与失败惩罚。复用 ProxyManager 检查结果，写入时计算有界的短期统计，选路时批量读取 | 稳定者优先，失败排除，恢复后惩罚可消退。保留容差、同分顺序和无样本行为。预览不触碰提供者、不更新选择。比较不同组规模的选择耗时 |
| 3. 按需健康检查 | 借鉴 meow-rs 的首次使用和空闲后唤醒。沿用 lazy、interval 和各组的 URL。覆盖静态组、订阅更新与保护态恢复 | 空闲 lazy 零自动请求，真实流量唤醒且不等网络，并发合并，持续使用不会无限推迟。非 lazy 首轮一次，禁用时允许手动测，替换或销毁时释放任务 |

先验证默认、精简与扩展探测组合，再复核 Controller、选择器和 UDP 关联。此阶段只做本机短期质量判断，不新增站点画像、磁盘写入或跨组自动切换。回退按批次逆序撤销，子模块指针可独立回退。

基线命令在仓库根目录执行，134 项通过。

```sh
cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::remote_content_manager:: app::outbound::manager::tests::temporary_udp_relays app::api::handlers::probes:: app::api::handlers::diagnostics:: --test-threads=3
```

#### 第二批 · Smart 短期评分

从 `a724d82d` 继续。在旧代码复现拨号错误无记录、单次低延迟压过稳定节点、其它 URL 的测量覆盖当前目标。第一版还会让没有该目标样本的节点借用另一个目标的分数，补上对照用例后修正。

- 沿用现有每节点至多 16 个目标、每目标 20 条延迟记录。对每个目标维护固定大小的评分。有效样本只来自内核既有的健康检查和测速。显式指定 URL 时只用该目标的分数，缺少对应样本时仅参考节点存活标记。未指定 URL 时取最近一次检查所属目标的分数。显式存活报告优先，下一次检查更新它。Dashboard 的独立对照不写入。
- 最新成功耗时权重 75%，此前平滑耗时权重 25%。绝对偏差按各半权重更新，累计四次成功后将平滑偏差的一半加入耗时。每次失败扣 2 分，上限 6 分，成功恢复 1 分，每闲置 5 分钟恢复 1 分。15 分钟没有新检查则不再用旧分数。过期不会把已知不可用的节点变为可用。
- 在存活候选中优先扣分较少的节点，然后比较调整后的耗时，同分保留原顺序及切换容差。一次选路只获取一次质量表读锁。不会等待测速。保留未编译能力和非法参数的拒绝路径。网络连接、超时及请求错误只记录一次，失败记录的零耗时不参与延迟评分。

隔离验证默认 24 项、扩展 25 项通过。测试用本机模拟提供者，每节点 4 个目标，单线程依次进行 24 批选路，前 3 批预热，每批 4096 / 节点数次。以每批平均耗时的中位数计，8、64、512 个节点从 4.73、32.77、251.47 微秒降至 3.36、19.34、145.35 微秒。仅对 clash-lib 设定 test opt-level=1。该测量包含选路和提供者访问，不包含网络、转发吞吐和真实订阅。此处的评分依据与上游的按站点真实流量学习不同。

```sh
cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: app::remote_content_manager::tests:: smart_group_parses
cargo test --offline --locked -p clash-lib --lib --features extended-health-check,ws,tls,ring -- proxy::group::smart:: app::remote_content_manager::tests:: smart_group_parses
```

#### 第三批 · 按需健康检查

从 `5be4fd89` 继续。原调度会在启动时立即探测，非 lazy 会重复，真实使用又可能不断延迟周期检查。另有动态发布绕过开关、URLTest 普通连接未唤醒、GLOBAL 唤醒未选订阅、静态组忽略自定义 URL 等问题。旧实现上五项调度和三项入口回归失败。

- 按 meow-rs `1e6664b1` 的首次流量与空闲后唤醒行为实现。每个启用的提供者由一个任务管理。保留原有配置默认值。`lazy: true` 时首次使用唤醒，不等待测速。检查完成后至少间隔配置的秒数，期间的使用最多产生一次待查需求，无需求时等通知。空闲超过间隔后首次使用立即再查。首条连接可能先用原选择。非 lazy 首轮一次，后续按间隔执行。`interval: 0` 仅保留手动检查。
- 订阅更新替换名单并取消旧轮次。手动和自动检查串行，HTTP 与下载类检查每个提供者最多同时测 32 个成员，SSE 与 WebSocket 仍逐个执行。遵守 DNS 所有者发布门禁，提交后唤醒待测任务，停用或空闲组不会被强制测一轮。预览和上层探测不唤醒嵌套 lazy 提供者。选择组只触碰实际选中的来源。
- 静态组使用各自配置的健康检查地址。未指定可选地址时仍用原有缺省值。此批不实现 meow-rs 的全组失效加速、父子组联动恢复或独立故障切换事务。

以下命令分别通过 33 项精简、40 项扩展、154 项默认定向单测及 25 项集成测试，含本机的 macOS 保护态检查和 UDP 路径回归。各组有重叠。全功能 Clippy、格式与默认 CLI 构建通过。

```sh
cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group::smart:: app::remote_content_manager::healthcheck:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider smart_group_parses --test-threads=3
cargo test --offline --locked -p clash-lib --lib --no-default-features --features port,ring,tls,ws,extended-health-check -- app::remote_content_manager::tests:: proxy::group::smart:: app::remote_content_manager::healthcheck:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider smart_group_parses --test-threads=3
cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::remote_content_manager:: app::outbound::manager::tests::temporary_udp_relays static_groups_probe_the_configured_target protected_candidate_file_provider_health_check_has_no_precommit_egress smart_group_parses app::api::handlers::probes:: app::api::handlers::diagnostics:: --test-threads=3
cargo test --offline --locked -p clash-lib --test api_delay_tests --test api_selector_tests --test api_provider_tests --test api_probe_tests --test connection_chain_tests -- --test-threads=1
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
cargo build --offline --locked -p clash-rs
```

macOS 断开外网访问的本机回环环境，真实 CLI 配置两个模拟 SOCKS5 节点，`lazy: true`、间隔 2 秒。启动及 30 次只读 GET 均无探测。首个请求后每节点 1 次，16 个并发请求后到期合并为第 2 次。再闲置 4.2 秒仍为 2 次，恢复使用后才有第 3 次。快节点返回 503 后选择慢节点，快节点首次恢复 204 后仍保留慢节点。未测公网真实节点、特权 TUN、跨平台或完整工作区回归。下一步可对比不同订阅规模下的实际吞吐、CPU 和内存，再评估全失效后的限频重试。

### v0.33.0 · 第四批，全组失效后的恢复

在 `codex/ai-evolution@c8e30550` 开始，`master` 与 `origin/master` 为 `91bd4909`，两个工作树干净。参考本地 meow-rs `1e6664b1` 的 `meow-tunnel/src/health_check.rs`、clash-rs `b6f4f7bd` 的健康检查调度，Mihomo 保持 `95492550`。未更改上游目录。按 L2 分两步验证。

1. 在 Provider 现有单任务调度上，按当前非空整轮探测结果决定是否缩短等待。全部失败时按 10、20、40 秒递增，受原间隔限制。部分成功时使用正常间隔。空闲 lazy、关闭、未发布和未实际测量时不增加自动流量。
2. 子组恢复后允许失效的父组验证自己的路径。测试嵌套、并发合并、旧名单取消、手动检查、DNS 发布门禁与资源释放。保留 Smart 的全失效拒绝策略。不开启额外后台扫描，不涉及模型、磁盘、自动改配置或发行。

开始前默认定向基线 154 项通过。

#### 4A · 失败重试

原版三项单测失败，双节点在配置间隔 90 秒、两者均返回 503 时，超过 12 秒仍没有第二次探测。现在按提供者独立统计本轮结果，失败后从 10 秒开始翻倍并封顶于配置间隔，短间隔不延长。延迟从整轮结束计算。lazy 组仍需新需求，重试计时器只限制最短间隔。一次成功（含耗时为零）、名单变化或无效结果会重置退避。无效输入、未编译能力和权限拒绝不能作为节点全灭的证据。错误按轮汇总，不包含探测地址。未改变流量选路、手动固定和失败时的拒绝语义。

以下定向单测分别通过 17、38、159 项（有重叠），格式及 CLI 构建通过。macOS 隔离回环实测双节点约 10 秒复测并开始转发，随后恢复 90 秒间隔。此时单独运行嵌套场景，子组恢复后父组仍等待原定时器，作为下一步的回归样本。

```sh
cargo test --offline --locked -p clash-lib --lib -- app::remote_content_manager::healthcheck:: --test-threads=3
cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group::smart:: app::remote_content_manager::healthcheck:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider smart_group_parses --test-threads=3
cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::remote_content_manager:: app::outbound::manager::tests::temporary_udp_relays static_groups_probe_the_configured_target protected_candidate_file_provider_health_check_has_no_precommit_egress smart_group_parses app::api::handlers::probes:: app::api::handlers::diagnostics:: --test-threads=3
cargo fmt --all -- --check
cargo build --offline --locked -p clash-rs
```

#### 4B · 嵌套代理组恢复

从 `d8914562` 继续。双层 Smart 回环在子组恢复时仍无法提前选回父路径。两层都是 lazy 时，即使来了新流量，父组也可能在选出子组前就拒绝连接，导致子组一直收不到检查请求。

- 自动检查仅订阅本轮实际触及的自动检查调度器，每个子调度器只订阅一次。父组全败时，子组从全败恢复到至少一个成功才会请求提前复测。父组必须通过自己的目标检查才能恢复转发。手动检查成功也会结束该组的提前重试。
- 常规轮次最多跟一次提前复测。若复测仍失败，后续恢复事件不能连续跳过冷却。模拟子组反复恢复五次，修复前父组测六轮，修复后两轮。在冷却结束前，即使有新需求也不测第三轮。
- 仅在父组有新流量且此前全败时，向检查中触及的未恢复子组传递需求。刷新名单取消旧探测和旧监听，重置计时。保留待恢复状态，防止同名节点换地址后被旧失败记录挡住。刷新本身不启动空闲 lazy 组。没有修改手动选择、重放业务请求或新增轮询任务。
- 与 `ref-meow/crates/meow-tunnel/src/health_check.rs` 的区别是沿当前探测调用链订阅，未构建全局依赖图。重试按配置间隔封顶，未采用上游最长 640 秒的额外限制。不保证覆盖所有跨任务的中继和前置代理组合。

macOS arm64、Rust 1.100.1，调度测试 23 项通过。按第三批命令重跑，精简 44、扩展 51、默认定向 165、集成 25 项通过。以下全功能定向测试 52 项通过。各组合有重叠。全功能 Clippy、格式检查与默认 CLI 构建通过。

```sh
cargo test --offline --locked -p clash-lib --lib --all-features -- proxy::group::smart:: app::remote_content_manager::healthcheck:: app::remote_content_manager::tests:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider protected_candidate_file_provider_health_check_has_no_precommit_egress smart_group_parses --test-threads=3
```

在本机沙盒内启动 CLI 和模拟 SOCKS5 节点，限制网络为回环 TCP。90 秒检查间隔，两个节点均失败后约 10 秒复测，恢复后实测下轮间隔约 90 秒。子组成功约 1 毫秒后父组开始验证，暂缓父组响应时仍无可用路径。双层 lazy 和文件订阅同名换端口两种场景均能恢复。全败时触发检查的请求仍可能立即收到 HTTP 502，恢复后的下一次请求为 200。未使用的兄弟组没有探测。

隔离副本中以 `opt-level=1` 对 `HealthCheck::touch` 预热 3 轮后测 31 轮，每轮 50 万次。与 `c8e30550` 相比，常规定时组的每次调用耗时中位数由 2.56 增至 5.10 纳秒，已有待检请求的 lazy 组由 4.83 增至 5.97 纳秒。只测通知入口，未测转发吞吐、长期内存、真实公网节点、嵌套 UDP 恢复、特权 TUN、其他平台或全工作区。整批回退先撤销 4B，再撤销 4A。下一步评估实际连接质量对 Smart 的贡献，先测开销再接入选路。

#### 4C · 拨号被拒绝后的按需恢复

在 `d9392981` 复现独立审查发现的边界情况。实际拨号返回 `PermissionDenied` 时，`ProxyManager::record_probe` 记录了失败，Smart 因此排除了该节点。子组没有资格加速重试，也丢掉了接收父组新需求的机会。

现在区分两件事。没有成功结果的已完成检查保留待验证标记，允许转交真实需求。只有整轮明确全败才缩短等待。未发布的 DNS 所有者和无效检查地址仍不能拨号。新增的虚拟时钟测试分别模拟实际拨号返回 `PermissionDenied`、`Unsupported` 和 `InvalidInput`，新需求到达后第 89 秒仍只有一次拨号，第 90 秒才由子组复测并触发父组独立验证。没有通过改变系统权限复现这些错误。

沿用 4A、4B 及第三批验证命令，调度 24、精简 45、扩展 52、默认定向 166、全功能定向 53、集成 25 项均通过。四种回环场景、默认 CLI 构建、全功能 Clippy 和格式检查通过。Cargo 仍报告清单告警。本次无配置、接口、依赖或数据格式变动。整批回退先撤销 4C，再按上一节的顺序处理。

### v0.33.0 · 第五批，Smart 真实连接质量学习

起点为独立工作树 `codex/ai-evolution@f6c540fc`。开工时工作树干净，`master` 和本地 `origin/master` 均为 `91bd4909`。沿用已同步的本地 `ref@b6f4f7bd`、`ref-meow@1e6664b1` 和 `ref-mihomo@95492550`。按 L2 验证，保持配置、Controller 格式和 feature 组合不变。

- 参考 clash-rs 的 `clash-lib/src/proxy/group/smart/{mod,stats,penalty}.rs`，利用实际建连耗时、近期成功比例与可消退的失败惩罚。参考 meow-rs 的组拨号错误过滤和取消处理。以本机组内短期状态为限，不采集站点、IP 或内容，不落盘，不新增探测、模型、后台任务或自动重放。
- 现有 `OutboundGroupSmart` 经 `OutboundManager` 构造 Smart。真实业务由 Dispatcher 经 `PinnedOutbound` 选定出口后直接拨号。在此归因给 Smart 当时选中的直接成员。保留现有存活门禁、分目标健康检查、手动选择与容差，隔离组实例、同名替换、TCP 和 UDP。避免把测速、预览、旧网络或 UDP 每个包当成新样本。
- 验收要求为连续失败或持续慢可以让下一条连接改走更优候选，单次抖动不立即切换，旧样本可以过期。比较新旧 CLI 的回环选择与建连开销，复测精简、扩展、默认、全功能及受影响的集成测试。

默认定向基线 166 项和 CLI 构建通过。沙盒内两个 SOCKS5 节点测速都通过，A 更快。原版在 A 连续拒绝业务握手或每次握手延迟约 550 毫秒时，均连续 8 次选 A，提供者历史不变。用这个场景检验后续切换。

#### 5A · 真实连接反馈

每个 Smart 实例的 TCP 和 UDP 各保留最多 32 个近期成员。用选择时的位置和弱引用校验身份。订阅替换了同名节点或成员换了位置时，新成员不会继承旧位置的分数。一次拨号只反馈给实际经过的 Smart 组，各组只看自己的直接候选。只采 Dispatcher 业务路径，未单独展开 Relay 内部每一跳。普通 HTTP、WebSocket 测速、预览和取消不写样本。Controller 的 `now` 预览 TCP，UDP 独立决策。学习不会写入测速历史或把健康检查判死的成员改成可用。

- TCP 记录出口建连耗时。UDP 仅在新关联建立时计时，首个非空回包确认成功，复用包不重复计数。迟于 30 秒的 UDP 结果不采信。已知旧网络代次的结果跳过。慢速 UDP 候选降权时避免把明确不支持 UDP 的节点提到前面。
- 成功 4 次后取最近 4 次中较快 3 次的均值，忽略单次慢峰。与可用的探测延迟各占一半，继续应用容差。无测速依据时，超过 250 毫秒加容差的慢连接降低优先级。最后一次成功 5 分钟后延迟失效。
- 最近 8 次有效结果使用 1 字节记录成败。连续 2 次失败，或最近失败至少 2 次、占比至少一半且最近两次有失败时，按失败次数降权。连续 2 次成功或最后一次失败过去 30 秒解除降权。能力、权限、取消、无法归因的普通错误不扣分。超时和不可达只在有实际路径尝试记录时计入，因此部分走系统路由的超时不会计入。SOCKS5 仅为通用服务器失败增加内部错误类型，保留错误种类和显示文本。
- 复核时发现将所有 `Other` 归为节点失败会误罚策略和目标拒绝。最初回环用例中的 SOCKS5 `0x05` 改为目标拒绝对照，另用 `0x01` 代表服务器故障。修复前两次策略拒绝或目标拒绝都会切换，修复后 8 次均保留 A。HTTP 503 对照同样保留 A。失败请求不重放。

以下离线检查在 macOS arm64、Rust 1.100.1 上分别通过精简 53、扩展 60、默认定向 210、集成 26、全功能定向 61 项（有重叠）。Clippy、格式和默认 CLI 构建通过。Cargo 仍提示清单警告。

```sh
cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group::smart:: smart_live_ app::remote_content_manager::healthcheck:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider smart_group_parses --test-threads=3
cargo test --offline --locked -p clash-lib --lib --no-default-features --features port,ring,tls,ws,extended-health-check -- app::remote_content_manager::tests:: proxy::group::smart:: smart_live_ app::remote_content_manager::healthcheck:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider smart_group_parses --test-threads=3
cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::dispatcher::dispatcher_impl:: app::remote_content_manager:: proxy::socks:: app::outbound::manager::tests::temporary_udp_relays static_groups_probe_the_configured_target protected_candidate_file_provider_health_check_has_no_precommit_egress smart_group_parses app::api::handlers::probes:: app::api::handlers::diagnostics:: --test-threads=3
cargo test --offline --locked -p clash-lib --test api_delay_tests --test api_selector_tests --test api_provider_tests --test api_probe_tests --test connection_chain_tests -- --test-threads=1
cargo test --offline --locked -p clash-lib --lib --all-features -- proxy::group::smart:: smart_live_ app::remote_content_manager::healthcheck:: app::remote_content_manager::tests:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider protected_candidate_file_provider_health_check_has_no_precommit_egress smart_group_parses --test-threads=3
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo fmt --all -- --check

cargo build --offline --locked -p clash-rs
```

真实 CLI 限制在沙盒回环。TCP 连续两次通用服务器失败后第三次切到 B，A 连续四次慢握手后第五次切到 B。保留手动选项，未增加探测。UDP 第一个关联收到 5 个回包，仍需满 4 个慢关联才在第 5 个新关联切换。连续 2 次通用服务器失败后第 3 个新关联切换。UDP 期间 TCP 预览未变化。

#### 5B · 降低成员合并开销

`4be0cf36` 加入反馈后，选路时仍会重复克隆每个提供者的成员并复制节点名称。共享的 `get_proxies_from_providers` 现复用第一个非空列表，移动后续成员，借用名称去重。只在发现重名时再次遍历。保留首个同名成员、提供者顺序和按需唤醒语义。该函数也供 URLTest、Fallback、LoadBalance、Relay 使用。手动 Selector 使用自己的实现。

用同一份临时 Rust 工作负载，在独立副本注入 `selection_workload`，仅对 clash-lib 设测试优化等级 1。每个节点有四条探测结果，每轮重复 `PinnedOutbound::capture`，5A 和 5B 同时记录一次成功反馈。无网络，每版交错运行 6 次，表中为每版各次批次均耗时 P50 的中位数，单位为微秒。

| 节点数 | 第五批前 | 5A | 5B |
| ---: | ---: | ---: | ---: |
| 8 | 3.35 | 3.39 | 2.23 |
| 64 | 18.76 | 18.81 | 9.46 |
| 512 | 142.96 | 143.45 | 70.69 |

回环嵌套 Smart 的默认调试版 CLI 每版测 1,000 次串行 HTTP 短连接。第五批前与 5B 的 P50 分别为 690.4 和 689.5 微秒，P95 分别为 722.0 和 723.8 微秒。差异很小。该实验不能说明公网吞吐、并发或发布构建性能。

重跑 5A 全部命令，精简 54、扩展 61、默认定向 211、集成 26、全功能定向 62 项通过，各组有重叠。默认 CLI 构建、Clippy、格式、TCP 和 UDP 回环场景通过。未运行完整 workspace、跨平台、特权 TUN、外网、长时负载或远端 CI。整批回退可依次撤销 5B、5A，无持久状态迁移。下一步优先验证高并发、订阅频繁替换和长时间运行时的资源开销。

#### 5C · UDP 关联复用和嵌套能力检查

独立审查提出的两种情况都在 `fa4fa30d` 上复现。未启用测速时，A 连续 4 次成功但慢，另一个候选是允许 UDP 的手动组，组内选择的 B 只支持 TCP。原实现会选到 B 并返回 `Unsupported`。另一个问题发生在第 4 个慢关联内。第 1 个回包使 A 降权，后续包重新选了 B，回环校验超时。进一步测试发现仅检查子组的 UDP 开关也会选到全是 TCP 的轮询池，或唯一 UDP 成员已被判死的子 Smart。

- 新关联先看首选候选，必要时筛选其余健康成员。只读检查 Selector、Fallback、URLTest 的当前选择。检查子 Smart 时使用它自己的探测目标，跳过已判死的成员。沿组身份去重，深度上限为 16。判断负载均衡池是否存在可能的 UDP 路径时不推进轮询。混合池仍按真实会话选择一次，实际成员不支持 UDP 时保留原错误。Relay 仍由真正建立关联时的路径检查负责。
- 现有 UDP 会话表为经 Smart 新建的关联保留组成员选择和发送端弱引用。按来源、入口组、网络代次查询，并复核组实例、成员身份和健康。有效期间沿用 Smart 选择，保留手动子组及动态策略原有行为。过期清理、GLOBAL 变更、网络切换会清理相应记录。没有增加定时器，Smart 评分中不存地址。
- 沙盒 CLI 的第 4 个关联连发 5 个包，修复前回包数为 `[1,1,1,1,0]` 并超时，修复后为 `[1,1,1,5,1]`，第 5 个新关联才切换。原来的首次关联 5 包和连续 2 次失败也通过。双层 Smart 的 16 并发本地短连接共 2,048 次均成功，父子组各 1 次探测。仅覆盖短时回环功能。

沿用 5A 命令，最终精简 58、扩展 65、默认定向 215、集成 26、全功能定向 66 项通过。默认 CLI 构建、Clippy 和格式通过。单独运行 `cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: smart_live_ --test-threads=3` 覆盖 30 项。均为定向回归，有重叠。

按 5B 方法重新交错测量，8、64、512 个成员从第五批前的 3.35、19.11、144.22 微秒降到 2.22、9.45、71.14 微秒。每版 1,000 次回环 HTTP 短连接 P50 从 690.8 到 692.3 微秒，P95 从 726.0 到 729.2 微秒。每版 4,000 个复用 UDP 关联的本地回显包 P50 从 59.0 到 59.2 微秒，P95 从 74.1 到 70.7 微秒。端到端中位数相近。未验证长时负载、真实公网、特权网络、跨平台或完整工作区。整批回退顺序为 5C、5B、5A。下一步建议测量高频订阅变化和长期多源 UDP 关联的内存占用。

#### 5D · 关联期间的健康变化与粘性选择

在 `6d55b4d6` 复现两项 `smart_live_udp_rechecks_` 失败。已有 UDP 关联的子 Smart 最后一个可用成员失效，父组仍优先复用该子组。另一个用例中，粘性会话会跳过已判死的 UDP 成员，之前的能力检查却仍把该成员计入。两者都可能在另有可用候选时返回 `Unsupported`。

现在有备选的父组在复用时也检查子组可行性，单成员组沿用最终捕获检查。为组接口添加有默认实现的 `udp_candidates`，粘性会话和一致性哈希使用实际会话只读计算候选。预览不写粘性映射、不消耗轮询次数，混合轮询及 Relay 仍以实际成员为准。没有改动 YAML、Controller 格式或依赖。额外用真实 CLI 做回环验证，子组包含一个 TCP 专用成员和一个 UDP 成员，父组有备用 A。目的地址为 `127.0.0.6` 时两种策略都走 B，换为 `127.0.0.4` 时两者都绕开 TCP 专用成员改选 A。4 个包均回显。

按 5A 和 5C 命令重跑，Smart 专项 32、精简 60、扩展 67、默认定向 217、全功能定向 68、集成 26 项均通过，各组有重叠。默认 CLI 构建、格式和 Clippy 通过。TCP、UDP、跨阈值复用及 16 并发回环复测通过。

最终与第五批前交错对照，512 个成员的选路批次均耗时中位数从 143.91 降至 70.98 微秒。调试版回环 HTTP 每版 1,000 次，P50 从 691.7 到 687.8 微秒，P95 从 726.5 到 731.1 微秒。UDP 单层及双层各 4,000 次回显，P50 分别从 60.3 到 59.2、从 61.8 到 62.7 微秒。双层的父子组各两个候选，复用时增加了子组检查。尚未验证大型深层订阅、高负载或长期运行的开销，其他限制同 5C。整批回退按 5D、5C、5B、5A 顺序。

### v0.33.0 第六批 · Smart 连接趋势与失败惩罚

以干净的 `codex/ai-evolution` 本地 `26905f42` 为基线，`master` 与本机记录的 `origin/master` 均为 `91bd4909`。`ref` 为 `b6f4f7bd`，`ref-meow` 为 `1e6664b1`，`ref-mihomo` 为 `95492550`。对照 clash-rs 的 `proxy/group/smart/{stats,penalty,mod}.rs`，在现有 `PinnedOutbound → Feedback → History → policy::choose` 链路接入统计、趋势、稳定性和可恢复的指数惩罚。沿用第五批对能力错误、预览和探测的排除规则。目标是相同延迟样本按不同顺序能影响真实选路，单次尖峰或一次失败不误切，持续失败让位，恢复后可以重试。保持有界内存，避免选路时全量排序，测量写入反馈和选路的合计成本。此批不引入按域名或 IP 的存储、持久化、额外探测、配置或 API 变更。

#### 实现与上游差异

- 从 clash-rs 移植 `SiteStats`、`ProxyPenalty` 和 8 个配套测试。延迟与成败分别保留最多 10 个样本。成功 4 次后，按原顺序临时去掉一个最高值，复用线性回归斜率和总体标准差。斜率小于 −0.5 毫秒/样本时均值乘 0.9，大于 0.5 时乘 1.1，否则不调整。最后加上标准差的一半。写入成功反馈时计算一次，选路不重跑回归、不排序。沿用探测与实测各半、无探测时 250 毫秒加容差的规则。
- 上游在延迟和组评分中都使用成功率。这里仅用成功率判断是否启用独立惩罚，避免一次失败或已经解除的惩罚继续影响延迟。连续失败两次，或至少三次有效结果中成功率不高于一半时才计罚。上游增长公式为 `min((p + 1) × 2, 100000)`，成功奖励为乘 0.2，半衰期 10 秒。计罚时四舍五入且至少为 2，保留慢但可用节点优先于频繁失败节点的规则。内部候选惩罚扩为 `u32`，探测记录仍为原有的 `u8`。两次连续成功或距末次失败 30 秒清空惩罚和成败窗口。5 分钟没有成功就停用旧延迟，5 分钟没有反馈则整个成员冷启动。
- 复用反馈已有的单调时钟，读路径仅衰减惩罚副本。初版两个边界用例失败，已改成空闲时清空两个窗口，衰减保留不足一秒的时间。连续二十个半秒仍累计一个半衰期。meow-rs 的能力错误和本地资源错误排除逻辑沿用第五批。没有迁移上游按站点和目的 IP 双写的状态表，同一成员的单次反馈只记录一次。
- 用锁文件已有的 `arrayvec 0.7.8` 替代移植初版的两个堆向量，显式加入 `clash-lib` 的直接依赖，关闭该依赖的默认功能。精简构建也会编译该库，锁文件没有新增包或升级版本。仍用原来的 `u16` 毫秒精度，窗口存储内联，每组 TCP、UDP 各最多 32 个成员。满载时覆盖最旧记录，保留成员身份校验。已有的 UDP 关联不因趋势变化迁移。

#### 验证

macOS arm64，Rust 1.100.1。第五批基线 Smart 专项 32 项、默认定向 217 项和 CLI 构建通过。新增的真实选路趋势、等均值抖动和指数衰减三项先在基线失败。最终 Smart 专项 50、精简 86、扩展 93、默认定向 235、五个集成套件 26、全功能定向 94 及 CLI 1 项通过，数量有重叠。默认 CLI 构建、无默认功能 CLI 检查、工作区编译检查、Clippy 和格式通过。Cargo 仍有原有的清单警告。

沿用 5A 的默认定向、集成、Clippy、格式和默认 CLI 构建命令。精简、扩展、全功能均增加负载均衡测试，其余实际执行命令如下。

```sh
cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: smart_live_ --test-threads=3
cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group::smart:: smart_live_ proxy::group::loadbalance:: app::remote_content_manager::healthcheck:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider smart_group_parses --test-threads=3
cargo test --offline --locked -p clash-lib --lib --no-default-features --features port,ring,tls,ws,extended-health-check -- app::remote_content_manager::tests:: proxy::group::smart:: smart_live_ proxy::group::loadbalance:: app::remote_content_manager::healthcheck:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider smart_group_parses --test-threads=3
cargo test --offline --locked -p clash-lib --lib --all-features -- proxy::group::smart:: smart_live_ proxy::group::loadbalance:: app::remote_content_manager::healthcheck:: app::remote_content_manager::tests:: static_groups_probe_the_configured_target only_connections_wake_lazy_providers global_only_wakes_the_selected_provider protected_candidate_file_provider_health_check_has_no_precommit_egress smart_group_parses --test-threads=3
cargo test --offline --locked -p clash-rs
cargo check --offline --locked -p clash-rs --no-default-features
cargo check --offline --locked --workspace
```

隔离副本以可控整秒时钟运行两份上游原文件和两份本地模块。50,000 次更新的两个滑动窗口、成功率和整秒惩罚变化一致。对照时在两边都剔除一次最高值并单独处理失败，49,996 个预热后的分数一致。该结果仅核对共用计算部分。

用相同的 Dashboard 资源分别执行 `cargo build --offline --locked --release -p clash-rs`，再通过 macOS 沙盒内的本地 SOCKS5 节点实测。TCP 和 UDP 各自对照五种延迟序列。基线五次均经 A，第六批在上升趋势和高抖动时第 5 次改选 B，在下降、稳定和孤立慢峰时保留 A。第 4 个 UDP 关联的 5 个包全部回显。TCP 不读预览也得到相同结果，主动测速每个节点一次。通用握手失败、目标拒绝、策略拒绝、HTTP 503、会话粘性和 16 并发 2,048 次本机短连接复测通过。无额外重放。

#### 性能与容量

- 在隔离副本插入同一个 `PinnedOutbound::capture` 加一次成功反馈的测量用例，使用 `cargo test --offline --locked -p clash-lib --lib --config 'profile.test.package.clash-lib.opt-level=1' -- proxy::group::smart::tests::selection_workload --exact --nocapture`。每个成员预置 4 个测速目标，两版交错各 8 轮，每轮 36 批，去掉前 5 批，取批次平均耗时的中位数。8、64、512 个成员分别由 2.26、9.58、71.87 微秒变为 2.19、9.47、71.09 微秒。64 个成员中有 31 个近期连续失败时由 9.99 变为 9.89 微秒。单独循环替换 64 个成员、每次都要淘汰时，单次反馈由 56.5 变为 60.0 纳秒。
- 满载 32 个成员，单组、单种协议的记录及其窗口容量从第五批 3,328 字节变为 4,608 字节。移植初版使用两个向量时为 7,744 字节。按本机 `size_of` 和容量计算，不含分配器、锁、弱引用指向的对象及其他运行状态。候选结构仍为 40 字节。本机默认 Release 文件增大 784 字节。
- Release 回环 HTTP 首轮每版 1,000 次，P95 从 229.4 变为 239.1 微秒。扩大到每版 40 轮共 10,000 次，P50 从 206.5 变为 206.1 微秒，P95 从 228.0 变为 223.7 微秒。UDP 单层及双层各每版 16 轮共 16,000 包，P50 分别从 30.7 变为 32.2、从 31.0 变为 30.5 微秒。轮换两版的测量先后顺序，按整对轮次重采样 5,000 次，三种负载的 P50 和 P95 配对差值中位数的 95% 区间均包含零。没有观察到方向一致的端到端变化。

回退时仅需回退第六批提交，无落盘状态迁移。尚未验证公网、多小时负载、跨平台、特权网络、完整工作区测试或 GitHub CI。下一步按站点与目标 IP 划分学习范围，先固定内存上限，覆盖直连 IP 与站点键相同的单次计数场景。

### Dashboard · 流量组与单条连接的结束证据

- L1 基线为干净的 `codex/ai-evolution` 上的 `edc9315d`，本地 `master` 和 `origin/master` 同为 `91bd4909`。只读参考 `ref` 的 `b6f4f7bd`、`ref-meow` 的 `1e6664b1` 和 `ref-mihomo` 的 `95492550`。
- clash-rs 的 `FlowRecord` 按目标、端口和协议聚合活跃及关闭数量，没有本地的结束原因分布。meow-rs 的 `meow-cli/src/connections.rs` 按连接 ID 查询详情。本地 [Acc::apply](../clash-lib/src/app/api/handlers/flows.rs) 分别累计结束类别和收集去重 ID，两者无逐条对应关系。
- 只调整 `useFlows → FlowView → summarizeFlow` 中已展开的一组。验收覆盖多种结局、缺失或矛盾的计数、关闭历史范围和脱敏复制。保留按 ID 查询单条记录的原入口，不改 Controller、Rust feature、转发路径和订阅频率。
- 原先 99 条正常结束、1 条网络变化也会优先提示检查网络。现在仅当一种已知原因覆盖全部已关闭连接时才给出对应的具体检查建议。混合或部分未知时提示按 ID 核实。未识别的类别与未计入的部分合并为未知，缺少整份分布或分布无效时保留可独立核对的活跃数和关闭数。关闭历史范围时隐藏整段历史统计。
- 在 `clash-dashboard/` 使用 Node 22.23.3 和 pnpm 11.27.0。运行 `node --experimental-strip-types --test tests/flowSummary.test.mjs`，基线 5 项通过，加入回归场景后 7 项中 6 项失败，修复后 7 项通过。运行 `node --experimental-strip-types --test tests/*.test.mjs` 全部 59 项通过。`pnpm run lint` 和 `pnpm run build --outDir "$out/dist"` 通过，构建前用 `mkdir -p ../target && out=$(mktemp -d "$PWD/../target/flow-check.XXXXXX")` 隔离产物。
- 离线 Chromium 使用模拟控制器与剪贴板。覆盖同目标不同端口、顺序变化、关闭历史、断线重连、复制脱敏和按 ID 打开已过期记录。展开与等待一个推送间隔期间未新增 HTTP 请求或订阅。点击特定 ID 后只读取一次概览与一次相应详情，模拟 404 后显示无可用记录。
- 未使用真实流量、模型或主机网络，未跑 Rust 回归、跨平台测试或 GitHub CI。多来源分组的核对结果见下节。

### Dashboard · 多来源流量按组计量

- L1 基线为干净的 `codex/ai-evolution` 上的 `5171a8e0`，本地 `master` 和 `origin/master` 同为 `91bd4909`。只读参考 clash-rs `624b4265`、meow-rs `058db74f`、ref-mihomo `95492550`。范围为 `useFlows → FlowView → buildSankeyData / summarizeFlow`，沿用原有订阅和单条连接查询，不调整 Controller、Rust feature 或转发路径。
- 本地 [Acc::apply](../clash-lib/src/app/api/handlers/flows.rs) 只提供去重的来源列表和整组计数。clash-rs 也按组累计，其 Dashboard 按来源数均分的算法会失真。meow-rs 的 `meow-cli/src/connections.rs` 按 ID 读取单条详情。保留本机按 ID 检查的入口，未将组内计数或结束类别分配给某个地址。
- 两个来源、上传 3 字节、下载 8 字节、3 条连接的样本，原图显示两条各 6 字节、1.5 条连接的连线。[流向图](../clash-dashboard/src/features/flows/flowModel.ts) 现在只画一条 11 字节、3 条连接的线。多来源、单来源和来源未知分开显示。零字节或总量不一致的组留在表中，图中不补造流量。图例只列入图的协议。
- 在 `clash-dashboard/` 使用 Node 22.23.3、pnpm 11.27.0。原有 59 项通过。先运行 `node --experimental-strip-types --test tests/flowModel.test.mjs`，初次新增的 6 项在旧实现全部失败。修复并补充窄屏测试后，`node --experimental-strip-types --test tests/flowModel.test.mjs tests/flowSummary.test.mjs` 通过 14 项，`node --experimental-strip-types --test tests/*.test.mjs` 通过 66 项。`pnpm run lint`、`mkdir -p ../target && out=$(mktemp -d "$PWD/../target/flow-diagnostics.XXXXXX") && pnpm run build --outDir "$out/dist"` 和 `git diff --check` 通过。
- 离线 Chromium 回放合成数据，在 320 像素宽度复现固定边距挤占图表、来源和目标左右颠倒。复用 Nivo 的尺寸信息调整边距后，320、390 和 1250 像素宽度均通过。验证同目标不同端口与协议、前 15 组、零流量、脱敏复制、关闭历史、乱序 ID 与详情过期。等候一个推送间隔没有新增订阅或诊断请求，点选 ID 后只读一次概览和一次对应详情。
- `node --experimental-strip-types --test tests/tunSummary.test.mjs tests/diagnostic-backup.test.mjs tests/diagnostic-attribution.test.mjs` 通过 20 项，已计入 66 项。TUN 就绪无法证明主机已接管流量。备用节点排序只采纳同一目标、同一运行环境和时间窗内的可比记录。后续若要核验系统路由或提供逐来源计数，需另行评估主机权限和内核接口。本轮没有访问真实流量、模型或公网，没有运行 Rust、跨平台或 CI 检查。回退只需撤销本次 Dashboard 提交。

### v0.33.0 · UDP 会话复用和并发建联

- 独立工作树 `codex/ai-evolution` 起点为 `85c9bd7d`，开工时干净。本地 `master` 与 `origin/master` 同为 `91bd4909`。按 L2 核验。先更新参考快照，再优化 Smart 与 UDP 分发，不修改桌面端、CI、公开接口、配置及协议格式。
- 两个参考工作树均干净，核对各自远端分支头后只做快进。clash-rs master 从 `b6f4f7bd` 到 `624b4265`（15 个提交），meow-rs main 从 `1e6664b1` 到 `058db74f`（10 个提交）。ref-mihomo 保持 `95492550`。更新子模块指针本身不改变运行时。
- 验收覆盖已有 UDP 关联减少重复评分、成员失效后重新选择、慢建联不阻塞其他流、同一流保序、在途工作有界及关闭时取消。沿用现有全锥 NAT 键、网络代次和诊断记录，验证默认与精简组合。
- 在 macOS arm64、Rust 1.100.1 下执行 `cargo test --offline --locked -p clash-lib --lib -- app::dispatcher:: proxy::group::smart:: proxy::group::selector:: app::remote_content_manager::tests:: --test-threads=3`，基线通过 113 项。使用临时 CARGO_TARGET_DIR，测试与开发配置关闭调试信息。

#### 已有 Smart 关联

借鉴 meow-rs 的 `meow-tunnel/src/udp.rs` 命中会话优先机制。保留本地路由、提供者触达与去重、Smart 组实例、成员位置、弱引用及嵌套 UDP 能力检查。仅对已固定的成员按本组探测 URL、时效和显式健康状态查活，共用全组候选的取值逻辑。健康且可用时省去该组候选向量和其余成员的评分。失效或首次选择仍使用全组逻辑。提供者收集与去重仍随成员数增长。

- 新增回归在原版观察到未选中成员的名字读取两次，优化后仅保留一次去重读取。覆盖探测目标冲突、过期、显式覆盖、同名替换、位置变化和空组。上节默认命令 115 项通过，`cargo test --offline --locked -p clash-lib --lib --no-default-features -- app::dispatcher:: proxy::group::smart:: proxy::group::selector:: --test-threads=3` 109 项通过。`cargo fmt --all -- --check` 通过。
- 隔离副本在 selector 的 path_selection_tests 中插入同一临时测量函数。使用 `cargo test --offline --locked -p clash-lib --lib --config 'profile.test.package.clash-lib.opt-level=1' -- proxy::group::selector::path_selection_tests::smart_reused_udp_workload --exact --nocapture`。每个成员 4 个探测 URL，固定最后一个成员，循环调用 PinnedOutbound::capture_for_udp_packet。每轮 36 批，每批 16384 / 成员数次，略过前 5 批预热。新旧二进制交错各 8 轮，取各轮批平均耗时中位数的中位数。8、64、512 个成员分别从 1.779、9.267、69.739 微秒降到 1.222、4.451、30.276 微秒。只测复用选择，不含协议转发或公网。

#### 并发建联与 Socket 复用

在 `478aa4bf` 上先运行 `cargo test --offline --locked -p clash-lib --lib -- udp_concurrency_tests:: --test-threads=4`，慢拨号和慢 DNS 两个反例均使另一条流等待超过 3 秒。改动后两项通过。

- 沿用 clash-rs `624b4265` 的 RouteKey、FuturesUnordered、单流 FIFO 和 `single_udp_destination` 接口。每个入站最多等待 256 条流，每条最多额外排 32 包，另限制等待载荷的分配容量合计 4 MiB，单次挂起的处理限时 30 秒。满载时丢弃多余等待包，超时或失败后清除该流积压，新包可重新建联。关闭入站取消在途工作。保留本地强制路径等拒绝逻辑。
- 现成会话直接轮询发送流程，复用 future 存储，不为每包生成任务、UUID 或诊断路由字符串。跨目标共用的同一 Socket 只允许一笔拨号，等待者重新读取已发布的发送端和实测路径。保留每包规则、fake-IP、Smart、路径检查，未搬入上游 10 秒路由缓存。未交付的包在切网或已观察到 GLOBAL 切换后最多重试 3 次。
- 复用键包含客户端、节点实例、出口路径和网卡。AnyTLS 和普通 VLESS 按目标隔离，XUDP 逐包选址。Relay 的末跳可以动态变化，为避免复用时唤醒嵌套提供者，保守地按目标隔离，可能多用 Socket。按客户端与出站限制固定目标会话数量为 256，超限时淘汰最久未用的会话。未引入依赖或配置项，出站 trait 增加了带默认实现的方法。
- 通过 `cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::dispatcher:: app::remote_content_manager:: proxy::socks:: app::outbound::manager::tests::temporary_udp_relays static_groups_probe_the_configured_target protected_candidate_file_provider_health_check_has_no_precommit_egress smart_group_parses app::api::handlers::probes:: app::api::handlers::diagnostics:: --test-threads=3` 共 263 项，含 15 项新增调度、并发、恢复及容量测试。通过 `cargo fmt --all -- --check` 和 `cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`。验证时修正了冗余 return 和新增测试闭包的生命周期，未降低 lint。

#### 复用后的回包和空闲清理

在未修正的隔离副本运行 `cargo test --offline --locked -p clash-lib --lib --features trojan -- setup_limits_count shared_trojan_socket_preserves unmatched_reply_falls_back reply_traffic_keeps --test-threads=2`。容量限制通过，另三例复现了回包来源固定为首个目标、未匹配 IP 被归为最后的目标、只收包时会话过期。复用 clash-rs `relay_udp_session` 的精确匹配与单目标回退规则、`TrojanUdpCodec` 的帧来源及 IPv4 映射地址归一化。保留现有帧解析器和线格式。混合 fake-IP 与普通 IP 时不猜测未命中的 IP 来源。参考上游双向活动语义，直接在原有每秒清理时检查 TrackedDatagram 下载计数，避免逐包增加时钟读取和原子写入。仅有零字节回包不会刷新计数，过期判断有约一轮扫描的粒度。

本机完成以下定向检查，各组合存在重叠。隔离副本全功能构建初次缺少 Dashboard 资源，改在有现成资源的实际工作树核验全功能组合。去掉 XUDP 测试的一次多余克隆后格式和 Clippy 均通过。依赖清单仍有已有的 Cargo 警告。

- 默认 265 项，`cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::dispatcher:: app::remote_content_manager:: proxy::socks:: app::outbound::manager::tests::temporary_udp_relays static_groups_probe_the_configured_target protected_candidate_file_provider_health_check_has_no_precommit_egress smart_group_parses app::api::handlers::probes:: app::api::handlers::diagnostics:: --test-threads=3`。
- 精简 126 项，`cargo test --offline --locked -p clash-lib --lib --no-default-features -- app::dispatcher:: proxy::group::smart:: proxy::group::selector:: --test-threads=3`。
- 单独 Trojan 3 项，`cargo test --offline --locked -p clash-lib --no-default-features --features trojan --lib -- proxy::trojan::datagram:: --test-threads=2`。
- 全功能 146 项，`cargo test --offline --locked -p clash-lib --lib --all-features -- app::dispatcher:: proxy::group::smart:: proxy::group::selector:: proxy::group::relay:: proxy::vless::xudp:: proxy::anytls::inbound::datagram:: proxy::trojan::datagram:: --test-threads=3`。
- Controller、连接链和 Direct UDP 集成 30 项，`cargo test --offline --locked -p clash-lib --test direct_udp_integration_tests --test api_delay_tests --test api_selector_tests --test api_provider_tests --test api_probe_tests --test connection_chain_tests -- --test-threads=1`。
- Shadowsocks 多目标和会话隔离 2 项，`cargo test --offline --locked -p clash-lib --features shadowsocks --test shadowsocks_integration_tests -- integration_test_shadowsocks_udp_multi_target integration_test_shadowsocks_udp_session_isolation --test-threads=1`。
- AnyTLS、Trojan、VLESS 本机回环 4 项，含同一客户端按 A、B、A 收发，`cargo test --offline --locked -p clash-lib --features anytls,trojan --test anytls_integration_tests --test trojan_integration_tests --test vless_explain_integration_tests -- integration_test_anytls_udp integration_test_trojan_udp integration_test_vless_tls_udp --test-threads=1`。
- `cargo fmt --all -- --check`、`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo check --offline --locked --workspace`、`git diff --check` 通过。

隔离副本对比 `478aa4bf` 和本轮 UDP 修改。统一使用内存 Wire 和单线程 Tokio，插入相同的临时测量函数运行 `cargo test --offline --locked -p clash-lib --lib --config 'profile.test.package.clash-lib.opt-level=1' -- udp_dispatch_ab_bench --nocapture --test-threads=1`。使用同一源与目标每批 32 个单字节包，预热 32 批后测量 511 批，校验每包顺序和内容。新旧二进制交错各 12 轮，取各轮分位数的中位数。批次均摊每包 P50 从 6.155 降到 5.747 微秒，P95 从 10.299 降到 9.290 微秒。短轮次 P95 曾有波动。每轮另做 7 次慢建联，延迟一个源 100 毫秒，另一源首包等待中位数从 102.247 降到 0.084 毫秒，两条流均收到且没有重复。这些数据只衡量本机内存分发。

下一步在 Linux 上实测真实 UDP 并发、丢包和长时间内存占用，复核 Windows 及特权 TUN 切网。本轮没有运行这些检查、Docker 吞吐、外部服务互操作或完整工作区测试。若回退，按回包与清理、并发分发、Smart 复用的逆开发顺序撤回相应提交，参考快照可独立保留。

#### 复核修正与最终回归

独立复核在 `fc2c3c8b` 指出两项遗漏。在隔离副本中，`cargo test --offline --locked -p clash-lib --lib --features trojan -- supersedes_old_fake_ip_for_same_peer --test-threads=2` 两项失败，先访问 fake-IP 再直接访问同一 IP 或域名时，仍沿用旧映射。直发现在清除同一对端的旧别名。测试覆盖两种解析模式下从别名到直接地址再回到别名。多个别名若同时指向完全相同的线端地址，UDP 本身无法区分延迟回包对应哪次请求，仍按该对端最近的请求还原。

`cargo test --offline --locked -p clash-lib --lib --features anytls -- domain_target_uses_the_session_source invalid_source_does_not_end --test-threads=2` 两项失败，复现了 AnyTLS 将目标当来源及域名来源导致转发任务退出。现对齐 clash-rs `UotCodec` 的元数据，空包和普通包都带真实客户端、目的地址和已认证的入站用户，保持原有固定目标帧格式。调度器仅在入站校验一次来源，异常的非 IP 来源单包丢弃。隔离验证 `cargo test --offline --locked -p clash-lib --lib --features anytls -- proxy::anytls::inbound::datagram:: app::dispatcher::dispatcher_impl::udp_ --test-threads=4` 共 29 项通过。

按上节同一组命令完整重跑，默认 268、精简 129、全功能 150、单独 Trojan 3、集成 30、Shadowsocks 2、AnyTLS / Trojan / VLESS 4 项均通过。格式、全功能 Clippy、工作区编译及 diff 检查通过。全功能测试二进制以 `app::dispatcher::dispatcher_impl::udp_concurrency_tests:: app::dispatcher::dispatcher_impl::udp_dispatch:: --test-threads=8` 连跑 25 轮，每轮 20 项通过。

使用上节相同的旧版基线、夹具与 12 轮流程重新测量修正后的代码。批次均摊每包 P50 为 6.000 → 5.663 微秒，P95 为 10.289 → 9.503 微秒，慢流存在时另一源的首包等待中位数为 102.981 → 0.116 毫秒。修正的回退顺序在上节各步之前，未覆盖的平台、外部互操作和压力场景保持不变。

#### v0.34.2 合入主线时的 VMess UDP 适配

合入基线为 `12afe220`。主线的 VMess 编码器将每条 UDP 关联绑定到握手目标，发送到另一目标会被拒绝。迁移后在 `b94608ae` 补测发现处理器仍声明允许跨目标复用。按 `ref@624b4265` 的 VMess 实现返回 `single_udp_destination() = true`，使调度器将目标纳入关联键。同一来源访问不同目标可并发建联，共享隧道仍隔离单个客户端的失败。

修复前新增的 `vmess_udp_associations_are_destination_bound` 断言失败。修复后执行以下命令，25 项通过，覆盖目标隔离、并发调度与共享隧道恢复。未运行外部 VMess 服务互操作测试。

```sh
cargo test --offline --locked -p clash-lib --lib --features vmess -- vmess_udp_associations_are_destination_bound proxy::vmess::vmess_impl::datagram:: udp_concurrency_tests:: tunnel_udp_survives --test-threads=3
```

<a id="v033-diagnostics"></a>

## v0.33.0 · 从选路解释到服务验证

按用户要求从干净的 `codex/ai-evolution`（`5171a8e05ca20edcd6264dffd0cc6a8329ea6df4`）新建本地分支 `codex/ai-v033-diagnostics`。本地 master 与 origin/master 均为 `91bd4909`。clash-rs 固定在 `624b4265`，meow-rs 固定在 `058db74f`，ref-mihomo 固定在 `95492550`。三个参考目录仅供阅读。按 L2 处理，保留既有用户配置、选择器状态和只读诊断兼容性。无远端操作、版本升号、桌面端或系统网络修改。

按以下顺序交付。

1. 借用 clash-rs Group Decision 的入口，以本地 Smart 评分解释 TCP / UDP 新连接预测。查看不应写入状态、触发测速或占用轮询次数。
2. 用手动组的实际成员与当前选择约束备用推荐。订阅或选择变化后弃用旧结果。
3. 在现有受限探测上分开表达 DNS、建联、TLS、HTTP 响应与用户业务确认。目标由运维配置或内置清单决定，沿用鉴权、取消、过期、资源上限及本地地址限制。
4. 参照 meow-rs 的完整链与单节点对照，用有界的隔离探测区分链路故障和证据不足。不得凭单次失败修改节点分数。
5. 在内置 Dashboard 串联诊断、操作前确认、结果说明及可预览的脱敏报告。保持模型可选。
6. 回归相关功能组合、Controller 和本机网络、浏览器与 CLI，记录未测环境及回退方式。正式发布由独立流程管理。

本轮在 macOS arm64、Rust 1.100.1 使用隔离的 CARGO_TARGET_DIR 及 CARGO_PROFILE_DEV_DEBUG=0、CARGO_PROFILE_TEST_DEBUG=0。基线 `cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::api::handlers::probes:: app::api::handlers::diagnostics:: app::api::handlers::capabilities:: app::api::handlers::config:: app::remote_content_manager:: app::router:: --test-threads=3` 247 项通过，`cargo test --offline --locked -p clash-lib --test api_selector_tests --test api_probe_tests --test api_provider_tests --test api_delay_tests --test connection_chain_tests -- --test-threads=1` 26 项通过。clash-dashboard 执行 `pnpm install --frozen-lockfile --offline`、`node --experimental-strip-types --test tests/*.test.mjs`（59 项）、`pnpm run lint`、`pnpm run build` 均通过。基线前端为本机 Node 24.21.0 和锁定的 pnpm 11.27.0。

### 1. Smart 新连接决策

复用 clash-rs 的 `GET /group/{name}/decision`、目标查询和成员明细设计。可选 `network=tcp|udp`、`host`、`port` 及 `instanceId`，能力为 `smartDecision`。只读当前评分、上次选择、容差与近期建联结果。按实际 `policy::choose` 计算，最多展示 128 个候选。目标仅用于已有的会话能力判断，不解析、不回显、不持久化。预测不代表历史连接或已有 UDP 会话。没有新评分器、额外定时任务或样本写入。

接口用例在实现前返回 404，明确关闭 SOCKS5 夹具的 UDP 后验证两种传输的候选差异。以下检查通过。

- `cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: proxy::group::selector:: app::api::handlers::group:: --test-threads=3`（63 项）
- `cargo test --offline --locked -p clash-lib --test api_probe_tests -- --test-threads=1`（5 项）
- `cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group::smart:: proxy::group::selector:: app::api::handlers::probes:: --test-threads=3`（68 项）
- `cargo fmt --all -- --check` 和 `git diff --check`。

### 2. 同组候选和选择变化

`selectorProbes` 在原 `GET /diagnostics/probes?instanceId=…` 提供手动组列表，追加 `group` 读取对照及同组可隔离探测的成员，带 `selector` 的 POST 必须原样提交选择与订阅修订号。复用本地 `strict_content_snapshot` 读取已发布的提供方数据，按该组中的实际对象探测，不按名称替换为全局同名节点。clash-rs 参考版使用名称保存选择，本地已有按索引定位与按需唤醒逻辑，继续使用一次原子读取，将用户选择修订号与索引共同发布。修订耗尽仅停用此类探测。手动变更即使切回原节点、同名订阅更新、重名成员、非手动组、嵌套或复用连接池的节点均有保护。最多处理 64 个提供方，返回至多 128 个可选代理，每轮至多 3 个代理。当前代理居首，DIRECT 使用单独的直连结果。开始、DNS 后及报告提交前重新核对。未带 `selector` 的独立比较继续工作，不写入选择或历史。

修改前新用例不能读取手动组。修改后覆盖跨组拒绝、A → B → A、订阅同名修订、大小限制与 DNS 等待期间换节点。通过以下检查。

- `cargo test --offline --locked -p clash-lib --test api_selector_tests --test api_probe_tests --test api_provider_tests --test api_delay_tests --test connection_chain_tests -- --test-threads=1`（29 项）
- `cargo test --offline --locked -p clash-lib --lib -- proxy::group::selector:: app::api::handlers::probes:: app::remote_content_manager::providers::proxy_provider:: --test-threads=3`（61 项）
- `cargo test --offline --locked -p clash-lib --lib --no-default-features -- proxy::group::smart:: proxy::group::selector:: app::api::handlers::probes:: --test-threads=3`（70 项）
- `cargo fmt --all -- --check` 和 `git diff --check`。

### 3. 显式 HTTPS 服务检查

默认的探测仍仅验证 TLS。`serviceChecks` 客户端可从认证后的 options 选择 `services` 中的一项，在原请求中同时传其 `serviceId` 和完全相同的 `target` 主机名。控制器不接受临时 URL、方法、凭据、重定向或请求头。未配置时提供两个内置站点，设置空列表停用 HTTP 模式，自定义列表整体替换内置值。示例如下，实际使用时换成运维允许且没有副作用的路径。

```yaml
diagnostic-targets:
  - id: status
    host: status.example.com
    path: /health
    expected-status: "200-204/302"
    allow-direct: false
```

最多 8 项。自定义站点的直连对照默认关闭，需指定可测代理。启用服务检查仍需按运行时策略进行本机 DNS 查询，未能获得公共且非 fake-IP 的地址则所有相关路径跳过。将同一地址固定到各条路径，保留配置的主机名用于 SNI 和 Host。仅 HTTPS 443，证书校验后由 Hyper 发一次 HEAD，响应头上限 16 KiB 和 64 项，不读正文。默认预期 200–299，直接复用 meow-rs `health.rs::parse_expected`（MIT 许可随源码保留），本地额外限制为 200–599 的明确范围，不接受通配符。即使预期 401 或 403，其含义也仅是收到符合约定的 HTTP 响应，业务恢复需用户确认。

`status` 仍表示传输结果，`phase` 表示最后执行阶段，`dialMs` 和 `tlsMs` 按实际可观测边界计时。部分传输延迟建联，TLS 阶段失败不能单独证明证书或具体一跳出错。`http` 单列 `statusCode`、`elapsedMs` 和 matched、unexpected、failed、timedOut。响应不含原始请求头、响应头、错误消息或正文。没有新增后台任务、依赖或定时探测。

修改前新增服务清单接口测试失败。以下命令通过，覆盖错误配置、实际内存 TLS / HEAD、401、403、429、5xx、重定向、过大和截断响应、超时释放、拒绝私网目标和缺少 TLS 后端。

- `cargo test --offline --locked -p clash-lib --lib -- config::internal::diagnostics:: config::internal::convert:: app::api::handlers::probes:: --test-threads=3`（70 项）
- `cargo test --offline --locked -p clash-lib --no-default-features --lib -- config::internal::diagnostics:: app::api::handlers::probes:: --test-threads=3`（12 项）
- `cargo test --offline --locked -p clash-lib --test api_probe_tests -- --test-threads=1`（8 项）
- `cargo test --offline --locked -p clash-lib --no-default-features --test api_probe_tests -- --test-threads=1`（3 项）
- `cargo fmt --all -- --check` 和 `git diff --check`。

`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings` 通过。Cargo 的供应商清单继承及现有 sysinfo 清单提示仍存在。

### 4. 完整链与第一跳对照

`chainProbes` 在原准备接口列出已配置的 `chains`，用 `chain=名称` 读取同实例下的实际拓扑。POST 回传原 `chain` 和要检查的第一跳。链路与普通手动组模式互斥。只支持有界、可独立建联的 TCP 链，覆盖已有 dialer-proxy 和 2 至 4 跳 Relay。允许第一跳为手动组，比较当前成员与至多一个同组备用成员。不接受任意拼接、重复、嵌套自动选择、共享连接池或目标与节点同名的拓扑。清单可见但不符合条件的链在准备时返回 422。订阅或选择修订变化使结果失效。未通过真实 UDP 验证时不推论 UDP。

复用 Relay 的 TCP 连接器和 meow-rs `diagnose_member` / `diagnose_chain` 的对照判断，MIT 许可随源码保留。每组两条并发路径，顺序检查至多两组，不直连目标或绕过前置节点直测出口。前置单独检查保存在 `proxies`，完整链在 `chainResults`。TLS 成功为 reached，单独成功而链失败且存在另一条成功链才为 failed，没有正对照为 inconclusive，两者均失败为 down，未测为 skipped。仅解释本轮观测，HTTP 服务结果单列，不归咎具体一跳，不修改评分、选路或健康记录。

新增用例在改动前缺少链清单。隔离检查覆盖配置拓扑、篡改、选择过期、真实 SOCKS5 逐跳握手、终点 TLS 失败、正对照和未测边界。通过以下检查。

- `cargo test --offline --locked -p clash-lib --test api_probe_tests -- --test-threads=1`（10 项）
- `cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::api::handlers::probes:: app::outbound::manager:: --test-threads=3`（122 项）
- `cargo test --offline --locked -p clash-lib --no-default-features --lib -- config::internal::diagnostics:: app::api::handlers::probes:: --test-threads=3`（13 项）
- `cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check` 和 `git diff --check`。

### 5. Dashboard 诊断、推荐和脱敏报告

在内嵌 Dashboard 的 Diagnostics 页选择 Explain Smart 后才加载分组，`GET /group/smart/list?instanceId=…` 只列至多 128 个名称，不序列化整个 `/group` 或读取其他成员。TCP / UDP 预览说明评分、最近建联、容差、无样本和不可选原因。Prepare comparison 读取候选，只有 Run comparison 才开始主动探测。明确显示目标、路径、是否直连与请求方式，支持取消。旧控制器仍可使用原 TLS 比较。

手动组锁定当前成员，链模式锁定第一跳并单独列出整个链。推荐只接受当前轮完整路径通过的同组备用，服务模式还要求 HTTP 符合预期且低于 400。独立路径只有对照排序，不声明组成员身份。不同配置、策略、网络、目标、服务或组修订不共享推荐样本。比较后重新读取当前拓扑，变更作废。隐藏页面或超过两分钟清理可见结果。业务结果默认待确认，允许用户明确标记本轮使用情况。报告基于固定字段和枚举生成，预览后才能复制或下载 Markdown，不包含原始站点、节点、组名、接口地址、凭据、标识符或时间戳。未调用模型或存储历史报告。

在 clash-dashboard 以 Node 22.23.3 和 pnpm 11.27.0 运行 `node --experimental-strip-types --test tests/*.test.mjs`（66 项）、`pnpm run lint`、`pnpm run build` 全部通过。另以本机 Node 24 验证类型和已有测试。Rust 通过 `cargo test --offline --locked -p clash-lib --test api_probe_tests -- --test-threads=1`（10 项）、`cargo test --offline --locked -p clash-lib --no-default-features --test api_probe_tests -- --test-threads=1`（3 项）、`cargo build --offline --locked -p clash-rs`、格式和 diff 检查。

临时 Chromium 夹具使用实际内嵌页面和随机回环端口的 CLI、DNS、SOCKS5。验证准备前零主动流量、TCP / UDP 预览、手动组、完整链双握手、受限地址跳过 HTTP、选择及历史未改。用模拟控制器响应验证 401 / 204、交叉链归因、手工业务确认、下载与预览逐字一致、取消、修订变化和旧内核。检查亮色桌面、暗色 390px 和 320px 布局。CLI 用临时配置执行 `clash-rs -t -d <临时目录> -c <临时配置>`，有效站点可用，IP、查询和反向状态范围配置被拒绝。未访问真实业务站点。

### 6. 配置切换、旧客户端与交付验证

验证 `/configs/validate` 和 `PUT /configs` 拒绝非法路径并保留旧目标清单。成功重载为 `diagnostic-targets: []` 后，旧实例的读写请求返回 409，新实例仍提供 TLS 清单并拒绝 HTTP 检查。省略新增请求字段时保留旧版行为，站点同名也不会选中 HTTP 配置。另在回环 SOCKS5 夹具中读取前置与完整链的拨号请求及 ClientHello，两者都使用同一 DNS 应答和原主机名，握手中止后都没有 HTTP 数据。没有连接该公共地址。

报告把手动组或手动前置的当前路径和首选备用对应到页面相同的编号，只保留通过次数与检查次数。手动标记业务结果仅对最近一轮有效。单条连接和主动检查可能涉及不同目标，报告会提示这一点。新增报告断言在补齐前两项失败。补齐后按第 5 批命令在 Node 22.23.3 重跑全部 67 项、lint、构建和 Chromium 夹具，通过同组与链路编号、预览和下载一致性检查。

YAML 与原有 TLS 请求兼容。手工构造 Rust 配置结构体时，`config::def::Config` 的新增字段为 `diagnostic_targets: None`，`InternalConfig` 对应字段为 `diagnostic_targets: Default::default()`。现有 YAML 和 `Config::Str`、`Config::File` 调用者无需增加字段。没有改动依赖、构建档位或发布入口。

以下命令通过，各组有重叠。默认组合中协议与用户统计各有一个套件因未启用 Shadowsocks 和 AnyTLS 而没有运行用例，已在同一组全功能命令中分别实际执行 1 项。

- 335 项，`cargo test --offline --locked -p clash-lib --lib -- app::api:: app::outbound::manager:: app::remote_content_manager:: proxy::group:: config::internal::config:: config::internal::diagnostics:: config::internal::convert:: --test-threads=3`。
- 347 项，`cargo test --offline --locked -p clash-lib --all-features --lib -- app::api:: app::outbound::manager:: app::remote_content_manager:: proxy::group:: config::internal::config:: config::internal::diagnostics:: config::internal::convert:: --test-threads=3`。
- 76 项，`cargo test --offline --locked -p clash-lib --no-default-features --lib -- proxy::group::smart:: proxy::group::selector:: app::api::handlers::probes:: config::internal::diagnostics:: app::api::handlers::group:: --test-threads=3`。
- 3 项，`cargo test --offline --locked -p clash-lib --no-default-features --test api_probe_tests -- --test-threads=1`。
- 78 项，`cargo test --offline --locked -p clash-lib --no-default-features --features ring --lib -- proxy::group::smart:: proxy::group::selector:: app::api::handlers::probes:: config::internal::diagnostics:: app::api::handlers::group:: --test-threads=3`。
- 13 项，`cargo test --offline --locked -p clash-lib --no-default-features --features ring --test api_probe_tests -- --test-threads=1`。
- 89 项，`cargo test --offline --locked -p clash-lib --test api_config_view_tests --test api_delay_tests --test api_error_tests --test api_patch_tests --test api_probe_tests --test api_protocol_tests --test api_provider_tests --test api_reload_tests --test api_resource_tests --test api_selector_tests --test api_smoke_tests --test api_tests --test api_user_stats_tests --test connection_chain_tests --test ref_api_compat_tests --test ref_api_config_patch_tests -- --test-threads=1`。
- 91 项，`cargo test --offline --locked -p clash-lib --all-features --test api_config_view_tests --test api_delay_tests --test api_error_tests --test api_patch_tests --test api_probe_tests --test api_protocol_tests --test api_provider_tests --test api_reload_tests --test api_resource_tests --test api_selector_tests --test api_smoke_tests --test api_tests --test api_user_stats_tests --test connection_chain_tests --test ref_api_compat_tests --test ref_api_config_patch_tests -- --test-threads=1`。

同机通过 `bash ci/test-dashboard-api-contract.sh`（13 组 74 项，与上述部分重叠）、`cargo check --offline --locked -p clash-rs --no-default-features --features ring`、`cargo build --offline --locked -p clash-rs`、`cargo check --offline --locked --workspace`、`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check` 和 `git diff --check`。Cargo 仍有供应商清单继承及既有未使用依赖提示。未运行完整工作区测试、真实公网服务、Windows / Linux、特权 TUN 或 DNS、Docker、长时压力与远端 CI。本轮不调整转发性能，不把此类回环观测外推到用户实际网络。

回退时先移除自定义 `diagnostic-targets`，按第 6 至第 1 批的顺序撤回本轮变更并重建内嵌页面。无持久化数据迁移。合入前仍需按最终 SHA 完成独立复核、维护者批准和适用的 GitHub 检查。

#### 独立复核补充与本机 HTTPS 验证

L2 独立审查通过 `176fd0ed`，并指出一个只读预览的兼容性问题。若成员或最近选择超过 256 字节，原 Dashboard 会拒绝整份预览。Node 22.23.3 运行 `node --experimental-strip-types --test tests/diagnostic-scopes.test.mjs`，修复前新增用例失败。现在只读成员保留完整名称，继续排除空值、控制字符和重复成员。可作为请求参数的组名与探测选项仍限制为 256 字节。按第 5 批命令重新运行 68 项前端测试、lint、构建、CLI 和 Chromium 夹具，均通过。回环控制器实际返回两个前 256 字节相同的名称与一个超长中文名称，TCP 和 UDP 预览可用，320px 视口无横向溢出，探测选项和报告均未出现这些长名称。

按第 6 批签名提交导出临时隔离副本，仅为探测客户端的测试信任库加入临时站点证书。原版二进制按预期拒绝该证书，没有发送 HEAD。隔离副本通过真实浏览器、Controller、回环 DNS、两条 SOCKS5 路径和本机 TLS 服务，验证 SNI、Host、HEAD 请求、401 / 204、两条前置均 204 但只有一条完整链 204、TLS 成功后 HTTP 超时、同时取消两个 HTTP 等待并释放连接、报告脱敏及选择不变。夹具接受中间跳的地址和域名两种 SOCKS5 表示，最终站点严格核对同一个 IPv4 地址。未禁用证书或主机名校验，分支和系统信任库均未加入测试证书。这些结果仅证明隔离互操作。

调度与代理组额外回归通过 `cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::dispatcher:: app::remote_content_manager:: proxy::socks:: app::outbound::manager::tests::temporary_udp_relays static_groups_probe_the_configured_target protected_candidate_file_provider_health_check_has_no_precommit_egress smart_group_parses app::api::handlers::probes:: app::api::handlers::diagnostics:: --test-threads=3`（276 项）、`cargo test --offline --locked -p clash-lib --lib --all-features -- app::dispatcher:: proxy::group::smart:: proxy::group::selector:: proxy::group::relay:: proxy::vless::xudp:: proxy::anytls::inbound::datagram:: proxy::trojan::datagram:: --test-threads=3`（151 项）。回退时先撤回本次预览兼容修复，再按上节逆序处理。

## v0.33.0 目标质量、故障证据与选路解释

本轮在干净的 `codex/ai-v033-diagnostics` 上从 `878d9672a23652f91aae62b715abb860f9bae6d7` 开始。检查时本地 `master` 和跟踪引用 `origin/master` 均为 `91bd4909976539799e4bc7abf29d97b557936c57`，AI 分支领先 51 笔提交。只读基线为 clash-rs `624b4265c27ed169cc3b5d672284b4da6add5a7b`、meow-rs `058db74f1fd28a305e287fd4d073337ea918ac2f`、Mihomo `95492550edb230dbaf3dc4bfe1ca87b51ede4f7a`。不修改上游、Chimera 桌面端、版本号、自动发布或默认 feature。

验收分为三部分，涉及 L2 的组选择、运行时证据和只读 Controller 契约。

1. 从 Dispatcher 经 PinnedOutbound 到 Smart，真实反馈只影响所选成员、当前传输与目标。站点和 IP 单独计数，保持容量与时间边界。主动探测、只读预览、策略拒绝、过期尝试和已有 UDP 关联不能制造样本。
2. 用已有 Explain 记录和生命周期归因，区分准备、代理端点、目标、网络变化和连接后的事件。证据不足或互相矛盾时保留不确定性。只有经过筛选的分类和计数进入诊断与报告。
3. 同一选择函数支撑目标预览及实际选择。按流保留当时的 Smart 依据，后来更新评分不改写历史。内嵌 Dashboard 区分二者，兼容旧内核。不代替用户修改手动组，不新增探测、持久化或模型调用。

使用 macOS arm64、Rust 1.100.1、隔离临时目录和仅回环出站环境。基线 `cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: proxy::group::selector:: app::api::handlers::diagnostics:: app::flow:: --test-threads=3` 通过 67 项，`cargo test --offline --locked -p clash-lib --test connection_chain_tests --test api_probe_tests --test api_smoke_tests -- --test-threads=1` 通过 35 项，`cargo build --offline --locked -p clash-rs` 通过。

### A · 按目标学习真实连接质量

- 复用 clash-rs 的 `smart/state.rs` 最后成功成员和失败撤销偏好逻辑，移植 `smart/mod.rs::selection_tests` 场景，沿用现有 `SiteStats`、`ProxyPenalty`、健康门禁与容差。meow-rs `meow-proxy/src/group/mod.rs` 的能力与资源错误排除规则仍适用。这里不全局判死节点，不自动重放。一次抖动保留已确认的偏好，达到原计罚门槛才撤销。以前在成功样本占多数时，一次恢复就可能解除连续失败惩罚，现已按连续两次成功或 30 秒到期处理。
- 每组 TCP 和 UDP 各按 128 个目标、每目标 8 个实际成员限制，复用已有的 `lru_time_cache`，仅新反馈刷新淘汰顺序。保留每组每传输 32 个成员的汇总，供无目标预览和 `/proxies` 使用。实际目标冷启动按探测或提供者顺序选，不套用其他站点的汇总。目标偏好只参与同惩罚且在容差内的选择。5 分钟后过期，网络连接池重置时分离旧历史和仍在途的反馈。
- 按逻辑目的域名或 IP 取一个键，忽略端口，折叠 ASCII 大小写、末尾根点及 IPv4 映射地址。学习表只保留当前组、传输和代次内的 64 位随机散列，极低概率的碰撞可能共用样本。上游的站点和 IP 双写在 IP 字面量时会命中同一键。本地不把域名的预解析地址当作已连接目标，避免共享地址串样本。只读 `GET /group/{name}/decision` 增加 `scope`（`group`、`domain`、`ip`），不回传目标。
- UDP 关联复用不评分、不采样。限定单目标的关联只向相同目的地提供选择提示。沿用 clash-rs 对单一域名回包可为对应端口 IP 的处理，在首次有效回复前出现多个目标即放弃这一份反馈。无额外计时器或每包历史表写入。
- 原版新增三个隔离测试均失败，另复现了恢复过早和网络重置后旧结果回写。补齐后下列命令通过，测试范围有重叠。
  - `cargo test --offline --locked -p clash-lib --lib -- proxy::group:: app::dispatcher:: app::remote_content_manager:: app::outbound::manager:: --test-threads=3`，295 项。
  - `cargo test --offline --locked -p clash-lib --test connection_chain_tests --test api_probe_tests -- --test-threads=1`，26 项。回环 SOCKS5 对策略拒绝和目标拒绝均不计罚，两次一般服务失败只改变同一 IP 的下次选择。UDP 四包回显只有一个成功样本。
  - `cargo test --offline --locked -p clash-lib --no-default-features --lib -- proxy::group::smart:: proxy::group::selector:: app::dispatcher::dispatcher_impl::tests::smart --test-threads=3`，71 项。另执行 `cargo fmt --all -- --check` 和 `git diff --check`。

### B · 故障归因与同类尝试

- Dispatcher 在 TCP 和 UDP 开启或失败时保留传输类型和错误分类，与同一 flow ID 的原有 Explain 记录共同淘汰。未修改公开 Rust `PathDecisionRecord` 字段或原始路径接口。读取 `/flows/{id}` 时才结合同一 ID 的生命周期。新增 `attribution.cause`、`certainty`（`observed`、`limited`、`conflict`）、`current`（只有生命周期时为 null）。`/diagnostics` 的失败事件新增 `cause` 和 `current`，`/capabilities` 声明 `flowAttribution`。不从日志文字或全局 DNS 健康推测单条连接的故障原因。
- 只对当前版本且确有拨号失败的记录计算 `related`。在已有 256 条、5 分钟保留窗内比较与所选记录入库时间相距最多 120 秒、同配置、策略、网络、传输、目标（含端口）和记录出口的尝试。`attempts` 包含所选拨号，`sameCause` 还要求原因和原 I/O 分类一致，`laterOpened` 表示稍后入库的同类连接有一次开启。TCP 记录可能是逻辑组，成员可以变化。UDP 开启不等于收到回包。计数不代表节点故障率或业务恢复。
- 复用 meow-rs `meow-common/src/error.rs::is_local_resource_io_error`，保留 MIT 声明，移除仅适用于 Meow 的适配器限制标记。多路径尝试中如有资源耗尽，保留这一事实并排除 Smart 计罚。保留 SOCKS5 回答和 DNS 超时、失败、无地址的类型，保留调用方可见的错误类型和提示文字。透明传递到边界的 rustls 证书与握手错误可分类，已扁平化的第三方错误只说明阶段。
- 新增断言先复现接口缺失。首轮实现 12/13 通过，发现 DIRECT 复用连接器时也会得到 `ProxyEndpointConnectError`，现按实际固定的出口类型区分。复测覆盖策略拒绝、目标拒绝、服务失败、第二次同类故障、后续建联、直连与代理端点、失效接口、DNS 取消和不可信错误文本。首次扩展测试编译缺少两个测试模块导入，补齐后以下命令通过。
  - `cargo test --offline --locked -p clash-lib --lib -- app::dispatcher:: app::runtime_state:: app::api::handlers::diagnostics:: app::api::handlers::network:: proxy::group::smart:: proxy::group::selector:: proxy::socks:: proxy::utils::proxy_connector:: --test-threads=3`，194 项。
  - `cargo test --offline --locked -p clash-lib --test connection_chain_tests --test api_probe_tests --test api_smoke_tests -- --test-threads=1`，35 项。
  - `cargo test --offline --locked -p clash-lib --no-default-features --lib -- app::dispatcher::attribution:: app::api::handlers::diagnostics:: proxy::group::smart:: proxy::socks:: --test-threads=3`，52 项。`cargo fmt --all -- --check`、`git diff --check` 通过。

### C · 还原当时的 Smart 选择

- 继续使用 clash-rs 的健康、容差和提供者顺序语义。读取原有探测表时记下探测领先者，排序规则只在 `smart/policy.rs` 实现一次，同时得出学习后的领先者与容差选择。真实 UDP 仍只按需检查能力，预览才检查全部成员。仅为解释不增加探测、同步读锁或对订阅的第二遍扫描。
- `/capabilities` 增加 `smartChoice`。`/flows/{id}` 的 `decision.smart` 为当时最外层 Smart 的只读快照，包含 `network`、`scope`、`basis`、`position`、`total`。没有捕获到选择时省略。记录的是发起拨号时的成员，不能证明转发成功，也无法由序号推知更换订阅后的成员。沿用原有记录期限，后续学习不改写这份证据。
- `GET /group/{name}/decision` 的 `explanation` 为新连接预测，无可用成员时为 null。候选的 `position` 和解释中的序号均从 1 开始，按当时组内提供者顺序编号，与选中优先的展示顺序独立。老字段及 128 项显示上限保持不变。`scores.probePosition`、`scorePosition` 分别记录应用学习前后、容差和 UDP 能力过滤前的领先序号。保留探测领先者前后两组惩罚与延时、学习后领先延时、最终惩罚与延时及容差。延时未知时为 null，毫秒展示会截断亚毫秒差异。
- `basis` 可为唯一健康成员、同分按顺序、最低分、实际失败降权、实际延时调整、容差保留、UDP 能力替换或 UDP 关联沿用。关联提示复用不重新评分，因此省略 `scores`。只展示组内相对序号，不把订阅名、成员名、域名或目标散列放进流详情。
- 回归先验证了原响应缺少选路证据，再覆盖真实拨号、慢连接降权、手动组嵌套、失败后切换、作用域及 UDP。用 3,240 组输入逐项对照改动前的选择函数。通过以下命令。
  - `cargo test --offline --locked -p clash-lib --lib -- app::dispatcher:: app::runtime_state:: app::api::handlers::diagnostics:: app::api::handlers::network:: proxy::group::smart:: proxy::group::selector:: proxy::socks:: proxy::utils::proxy_connector:: app::remote_content_manager:: --test-threads=3`，308 项。
  - `cargo test --offline --locked -p clash-lib --test connection_chain_tests --test api_probe_tests --test api_smoke_tests -- --test-threads=1`，35 项。
  - `cargo test --offline --locked -p clash-lib --no-default-features --lib -- proxy::group::smart:: proxy::group::selector:: app::dispatcher::dispatcher_impl::tests::smart --test-threads=3`，73 项。
  - `cargo build --offline --locked -p clash-rs`、`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check` 和 `git diff --check`。
- 沙箱中的本机 CLI、两个回环 SOCKS5 端点和临时 Controller 另验了 32 次并发预览没有建联，128 个冷目标写入后淘汰旧样本。延迟首次 UDP 回复直到同一关联出现两个不同目的地，两个目标与汇总均无学习记录。另一单目标关联 50 个包只产生一次有效反馈。

### D · 精简配置的 HTTP 拨号证据

原版 `878d9672` 的隔离副本和本分支均复现了两项验证阻塞。在 `--no-default-features --features ring` 下，配置转换会忽略未编译的顶层 HTTP 端口，原测试仍等该端口启动而超时。单开 `ring,http_port` 时，只有混合端口使用的 `handle_http` 重导出引发了 `-D unused-imports`。clash-rs 固定参考版的同路径重导出没有本地拆分的这两个开关，meow-rs 将 HTTP 入口放在独立的 meow-listener 中。此处只按现有 `mixed_port` 边界导出适配函数，不调整 feature 或实际转发逻辑。

- 同一份配置在 HTTP 关闭时验证 `/configs` 的 `port` 为 null，且 `/diagnostics` 没有虚构拨号失败。启用时确认端口，保留双向 WebSocket 升级、头部隔离和 502 断言，并核对该 502 对应的 `directDial` 及有限确定性，无 Smart 选择。断言前等待初始网络恢复。
- 复现命令为 `cargo test --offline --locked -p clash-lib --no-default-features --features ring --test connection_chain_tests http_inbound_forwards_websocket_upgrade_bidirectionally -- --exact`，第二次将 `ring` 替换为 `ring,http_port`。修复后分别运行 `cargo test --offline --locked -p clash-lib --no-default-features --features ring --test connection_chain_tests --test api_smoke_tests --test api_probe_tests -- --test-threads=1` 及同命令 `--features ring,http_port`，各通过 33 项。最终单测复核使用 `--features ring` 和 `disabled_http_listener_has_no_port_or_dial_failures`，以及 `ring,http_port`、默认、全功能三种组合的原双向测试，各实际执行并通过一项。

### E · 真实反馈的降权来源

当探测没有延时值时，实际建联偏慢也可能加罚。原先预览只报告惩罚变化，无法区分失败和缓慢。现在在 `Quality::apply` 当场记录来源，候选 `penaltySource` 与解释的 `scores.probeLeaderPenaltySource` 可为 `slowDial`、`failures` 或 `both`，无额外惩罚则省略。排序、实际阈值和时间窗口均未改变。TCP 测量建联，UDP 以首个有效回包确认建联样本，延时只计创建关联的耗时。至少四个有效延时样本后才启用原有趋势修正。

新增 `explain_separates_unprobed_slow_setup_from_confirmed_failures` 先复现字段缺失，补齐后验证了三次慢样本、第四次降权、叠加连续失败、短期故障到期、全部样本到期和预览与实际选择一致。按 C 的完整命令复跑，分别通过 309 项、35 项、74 项、CLI 构建、全功能 Clippy 和格式检查。回环中连续四次延迟 290 ms 的成功握手使该域名的第五次连接切至另一成员。两个目标混合并发 48 次，选择与各自历史一致。连续两次策略拒绝没有产生失败惩罚。

### F · 内嵌诊断页、AI 预览与报告

通过内嵌 Dashboard 的 **Diagnostics → Explain Smart** 打开只读组估计。选择传输和组，输入域名或裸 IP 及端口（默认 443），再按 **Preview target**。先前确认的目标会随组、传输或刷新操作重用，编辑即取消在途请求并清空旧预测，**Clear target** 返回组估计。只检查格式，无目标解析、连接或主动健康检查。请求的 Controller URL 可能被中间层记录，不要在目标栏填写 URL、令牌或凭据。端口供当次路径判断使用，质量按主机共享。旧内核只有组预览时，页面不显示目标输入。

- **Recent events** 保留旧尝试并标出历史状态。判断当前故障时排除不匹配的旧版本。单条详情结合故障阶段、I/O 类型、后续可比尝试和关闭原因给出只读下一步。多种 HTTP 错误并存或 DNS 健康和其他阶段故障同时出现时，呈现混合证据。只在两分钟窗口内按同一实例、版本、目标、服务、选择修订和路径比较，完整链不从单独前置的通过状态推导。
- **Preview for AI** 与 **Preview report** 使用固定用语和数值，不嵌入成员名、域名、流程标识符、原始异常和控制器认证信息。只读组估计和目标预测独立于单条历史事实。先校验位置、范围、惩罚来源、关联样本数及版本一致性。生成 Markdown 时再次核对插入的 Smart 数值。没有外部模型调用或自动切换手动组。
- Node 22.23.3 与 pnpm 11.27。原有 69 项测试通过，新增测试先复现缺失行为，包括未校验的报告数值、旧版本误报、混合 HTTP 证据、关闭原因和惩罚来源。历史比较最初把完整快照类型用于两条对照结果，类型检查发现后抽取双方实际共有的运行时版本字段。在 `clash-dashboard/` 执行 `node --experimental-strip-types --test tests/*.test.mjs`（83 项）、`pnpm run lint`、`pnpm run build` 并在根目录执行 `cargo build --offline --locked -p clash-rs`。
- Chromium 连接沙箱 CLI 和两个合成 SOCKS5 节点，桌面与 320px 暗色窄屏核对两次服务失败、第三次切换建联、原序号和新预测、域名与 IPv4 / IPv6、输入不发请求、取消过期响应、TCP 与 UDP 分离、AI 脱敏及 Markdown 下载一致。模拟旧版、作用域错配和版本漂移返回值检验降级或拒绝。五组均通过，没有额外建联、外部请求、写操作或页面错误。

首次用外部夹具冷启动时，仅等 Controller 响应可能在第 0 代取样，导致首次网络识别后预览回到提供者顺序。2 ms 轮询的 20 次复现中，网络版本均从 0 变为 1，旧样本全部失效。夹具现复用 `tests/common/mod.rs::wait_for_initial_network_recovery` 的判据，确认已有网络观测且本代恢复操作成功后再测试，连续 20 次保持预期选择。页面也把第 0 代的 `observing` 标为尚未稳定，此时不推荐备用节点。性能记录只采用完成初始化后重测的数据。

### 本机验证与回退

- macOS arm64，两版各用 `CARGO_PROFILE_RELEASE_DEBUG=0 cargo build --offline --locked --release -p clash-rs --no-default-features --features standard,aws-lc-rs`。对照 `878d9672` 与内核 `c5366fce`，通过本地 SOCKS5 入口、手动组、Smart 组与合成回环出口，包含进出站握手及收发。不走公网。以 8、64、512 个成员分别测试已知域名 TCP、新域名 TCP、复用 UDP。每种规模按 4 组各 16 轮交替运行，反向安排两组的进程启动顺序，剔除各组预热。每版每种规模 3,072 次热建联、2,048 次冷建联、19,200 次 UDP 往返。
- 下表为同一轮中新旧耗时之比减一后取中位数。每格依次为 64 轮 P50 与 P95 的配对变化，正数表示增加。P95 尤其受调度影响，不能据此推断实际公网时延或吞吐。

| 成员数 | TCP 已知域名 | TCP 新域名 | UDP 复用 |
| --- | --- | --- | --- |
| 8 | +0.33% / +0.59% | +0.74% / +0.97% | +2.22% / +1.35% |
| 64 | +0.79% / +2.03% | +1.22% / +1.62% | −0.19% / −0.58% |
| 512 | −0.22% / −1.68% | +0.25% / −1.27% | −0.29% / −1.68% |

- 扩展验证命令如下。初次默认和全功能库单测分别通过 1,526、1,754 项，各 11 项忽略。补充 E 的独立回归后，按最终提交再次核对。集成测试默认 90 项、全功能 92 项。默认配置下 `api_protocol_tests` 依赖 Shadowsocks，`api_user_stats_tests` 依赖 AnyTLS，均在全功能组合执行。六项支持档位与 13 组共 75 项 Dashboard API 契约已通过，计数有重叠。
  - `cargo test --offline --locked -p clash-lib --lib -- --test-threads=3`，另在 `--lib` 前加 `--all-features`。
  - `cargo test --offline --locked -p clash-lib --test api_config_view_tests --test api_delay_tests --test api_error_tests --test api_patch_tests --test api_probe_tests --test api_protocol_tests --test api_provider_tests --test api_reload_tests --test api_resource_tests --test api_selector_tests --test api_smoke_tests --test api_tests --test api_user_stats_tests --test connection_chain_tests --test ref_api_compat_tests --test ref_api_config_patch_tests -- --test-threads=1`，另在第一个 `--test` 前加 `--all-features`。
  - `CARGO_NET_OFFLINE=true bash ci/check-feature-profiles.sh`、`cargo check --offline --locked --workspace`、`CARGO_NET_OFFLINE=true bash ci/test-dashboard-api-contract.sh`，以及 C 的 Clippy 和格式检查。既有依赖清单告警保留。
- 未覆盖 Windows、Linux、特权 TUN、真实跨网故障、Docker 吞吐、长时间压力或全工作区测试。离线、无交互的规则归因不调用外部模型。若需回退，按 F 到 A 逆序撤回本轮变更并重建内嵌 Dashboard，重启后清除进程内样本，无数据库迁移。合入前仍需独立审查、维护者批准、GitHub 验签和适用检查。下一步可在受控跨平台环境比较相同目标重拨和网络切换的结果。

#### F 补充 · 切换预览范围

独立复核指出，首次提交目标后若结果未返回就切换组或传输，目标仍处于编辑态。原逻辑只改控件，导致旧响应显示在新范围。Chromium 暂扣首次目标响应、切换组或切至 UDP、释放旧响应，两种情况均复现旧预测进入页面和报告。编辑态切换现先取消请求并清空结果，用户重新确认后只读新范围。按 F 的命令重新通过 83 项前端测试、lint、构建、内嵌 CLI、原五组浏览器检查及两组新回归。切换时只产生原请求，旧结果未展示或导出。

#### A 补充 · 多个 UDP 目标并存

独立复核发现，同一来源和路由下第二个单目标关联会覆盖第一个提示。现在用逻辑目的地址及端口匹配单目标关联，优先于同组的共享关联。主表替换、淘汰、超时、关闭或切网时同步移除相应提示，原连接退休不移除接替者。提示仅引用当前 NAT 表的选择和弱发送端，不增加历史容量。复用原有 clash-rs 单目标 256 条淘汰逻辑。

- 新增的 `smart_udp_choices_prefer_each_live_destination_then_shared` 在修复前找不到第一条提示。补充上限淘汰测试后，执行 `cargo test --offline --locked -p clash-lib --lib -- app::dispatcher:: app::runtime_state:: app::api::handlers::diagnostics:: app::api::handlers::network:: proxy::group::smart:: proxy::group::selector:: proxy::socks:: proxy::utils::proxy_connector:: app::remote_content_manager:: --test-threads=3` 通过 310 项，A 的无默认功能命令通过 75 项。执行 `cargo test --offline --locked -p clash-lib --test connection_chain_tests --test api_probe_tests --test api_smoke_tests -- --test-threads=1` 通过 35 项。
- 本地 CLI、两条 Relay 和回环 SOCKS5 对照中，同一来源向两个目标开通 A，另两次独立失败让首个目标的新选择变为 B。旧版再次发包时多建一次关联。修复后两条原关联继续复用 A，新来源才走 B。另复测并发拨号、限容和首包计分。

#### B 补充 · SOCKS5 回复的作用范围

- 沿用 clash-rs `proxy/socks/socks5.rs` 类型化回复和 `handshake_against` 双工夹具。保留本地 I/O 错误种类和消息，额外区分最终 CONNECT、UDP ASSOCIATE 和代理中间跳。回复 3、4、5 仅在最终 CONNECT 时能表述为代理报告的目标不可达或拒绝，不能证明目标实际收到了请求。UDP 使用通配地址，中间跳指向下一代理，这两类返回 `proxyReply` 和 `limited`，不据此处罚成员。同步修正连接器宏体内的一处缩进。
- 修复前双工用例把 UDP 回复 3 判断为目标不可达。回环 CLI 在最终请求、UDP 关联和双跳 Relay 返回 5 时也都判断为目标拒绝。修复后双工用例逐个核对命令、请求地址和回复 3–5，通过。三种回环情形的 `/diagnostics` 和 `/flows/{id}` 分类一致，只有最终 CONNECT 保留 `targetRefused`。A 补充的默认单测和集成命令通过 311 项和 35 项。执行 `cargo test --offline --locked -p clash-lib --no-default-features --lib -- proxy::socks:: app::dispatcher::attribution:: proxy::group::smart:: --test-threads=3` 通过 55 项。

#### B/F 补充 · 关闭事件的版本

- `/diagnostics` 针对最近 16 条关闭事件按 flow ID 关联原有记录。与失败概览共用一次有界扫描，整份响应只读一次版本。关闭事件 `current` 为 true、false 或 null，依次为当前、旧版本、无匹配记录。后两类仅留在时间线。旧控制器不带该字段时保留原有兼容行为。当前 I/O 错误与被动 DNS 异常并存时单列为混合证据。
- 改前 `direct_tcp_flow_is_queryable_from_path_explain` 新断言取到 null，前端会把旧错误纳入当前故障。改后执行 A 补充的两条默认命令通过 311 项和 35 项，F 的前端测试通过 84 项，lint、build 和 7 组浏览器检查通过。回环 CLI 依次完成一条流、切换策略、产生 256 个新决策，概览和详情对相同 ID 均依次返回 true、false、null。

#### A/B/F 补充 · 以拨号开始时的上下文为准

- TCP 和 UDP 仅采纳开始与结果处于同一配置、策略、网络的样本。恢复操作序号本身不代表网络切换。UDP 仅在出现一次可归因结果时用弱引用和非阻塞读核对上下文，状态繁忙或已销毁时会少一份样本，避免阻塞回包。变更前已完成的有效历史仍按原有期限保留，网络重置仍分离旧学习表。
- 不可观测路径跨版本建联时不改变原始转发，按历史证据展示，不再当成新环境的 `related.laterOpened`。仅在与原始决策字段不同时，诊断详情增加 `decision.networkVersionAtStart`、`decision.policyVersionAtStart`。前端据此复核 `current`，提示另查当前连接。原始路径决策接口保留原有版本字段。
- UDP 规划或建关联期间只改策略会记 `staleDecisionDiscarded`。网络或套接字代次变更才记 `staleNetworkDiscarded`。临时偏好到期时，读取 `/runtime`、`/diagnostics` 和流详情立即反映恢复后的有效版本。读操作不提交更改，后续替换不会复用已恢复的版本号。
- 两项到期回归改前失败。回环 CLI 暂扣两次失败、一次成功和一次 UDP 首回包，在放行前仅改运行时路径偏好。修复前 4 份过期结果均被采纳，修复后均为 0，已完成的正常样本仍有 1 份。偏好到期后仅查询诊断就能看到旧事件变为历史，下一次更新再递增一次版本。单元测试模拟切网、历史关联、繁忙状态和过期，不声称实机切换了网卡。
- A 补充的默认单测通过 314 项、集成 35 项，A 的无默认功能命令通过 76 项。随后新增一个只读序列化用例，执行 `cargo test --offline --locked -p clash-lib --lib -- app::api::handlers::diagnostics:: app::dispatcher::attribution:: app::runtime_state::tests::path_preference app::runtime_state::tests::replacing_an_expired_preference proxy::group::smart::learning:: --test-threads=3` 通过 24 项。全功能 Clippy、85 项前端测试、lint 和构建通过。

#### 接口契约与 Rust 文档

更新 [Dashboard 接口契约](dashboard-api-contract.md#passive-diagnostics) 中的目标请求、URL 日志边界、实际与预测选择、故障证据和版本兼容说明。原基线与本分支执行 `cargo doc --offline --locked -p clash-lib --no-deps` 均在 `outbound/manager.rs` 的旧伪字段和 `succinct_set.rs` 的两个裸链接处报错。只订正这三处注释并保留来源后，该命令及 `cargo clippy --offline --locked -p clash-lib --no-default-features --features ring --lib --test connection_chain_tests -- -D warnings`、同命令的 `ring,http_port` 组合、格式和差异检查通过。最终复测还包括默认及全功能的 `direct_udp_integration_tests`、真实回环代理和前述前端交互。

## v0.33.0 · Smart 跨重启学习、网络环境和成员恢复

本轮从干净的 `codex/ai-v033-diagnostics` 的 `441cff0d9dcc7d5e91824a194006496e121c2e54` 开始。本机 `master` 和跟踪的 `origin/master` 均为 `91bd4909976539799e4bc7abf29d97b557936c57`。只读基线为 clash-rs `624b4265c27ed169cc3b5d672284b4da6add5a7b`、meow-rs `058db74f1fd28a305e287fd4d073337ea918ac2f`、Mihomo `95492550edb230dbaf3dc4bfe1ca87b51ede4f7a`。未取远端新版本。范围为本地内核、内嵌诊断和测试，风险 L2。不改桌面项目、依赖、工作流、发布版本、手动选择和系统网络设置。

验收分三步。

1. `Smart → ProxyProvider → HealthCheck → ProxyManager` 只在有实际使用时限频验证个别失败的成员。复用 meow-rs 的按需唤醒方式、现有整组退避、探测授权和生命周期。验证突发合并、冷却、恢复、替换、取消、空闲、手动探测和禁用自动检查。预览不触发网络。
2. `NetworkObserver → RuntimeComponents → Smart → History` 按实际网络隔离反馈。保留 TCP、UDP、站点、组和节点边界。切网后旧票据无效，回到同一环境时仅使用仍有效且匹配的历史，环境不明时冷启动。沿用现有系统快照，不额外探测公网或采集 SSID。
3. 复用 clash-rs 的配置、统计窗口、惩罚及后台保存思路。接通 `profile.store-smart-stats`，可独立关闭，不在选路或回包时读写磁盘。验证真实进程重启、过期、损坏、替换、重载、退出、隐私边界和性能。比较开启和关闭时的行为，决策接口给出可核验的恢复证据。

不新增 feature。检查核心最小和默认组合、条件编译的出站协议、`extended-health-check` / `ws`、全功能、CLI 和 Dashboard 契约。macOS arm64、Rust 1.100.1，本轮普通测试限制出站到回环及隔离的本地套接字。基线通过以下命令。

- `cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: proxy::group::selector:: app::network:: app::runtime_state:: app::profile:: app::outbound::manager:: app::remote_content_manager:: app::dispatcher::dispatcher_impl::tests::smart --test-threads=3` 通过 260 项。
- `cargo test --offline --locked -p clash-lib --test connection_chain_tests --test api_probe_tests --test api_reload_tests --test direct_udp_integration_tests -- --test-threads=1` 通过 40 项。
- `cargo build --offline --locked -p clash-rs` 和 `cargo build --offline --locked --release -p clash-rs --no-default-features --features standard,aws-lc-rs` 通过。

### 1 · 部分节点失效时的恢复

- 新用例 `smart_demand_recovers_only_failed_members_without_delaying_full_checks` 在改动前第 10 秒观测到两台各仅一次检查。改动后坏节点两次，正常节点一次。继续使用时第 30 秒再次只查坏节点，恢复后第 90 秒两台一同按原定时间检查。
- 对照 meow-rs `crates/meow-proxy/src/group/mod.rs` 的 `DialFailureTracker::wake_probe`、`UsageTracker::touch_user_traffic` 和 clash-rs Smart 的健康过滤。沿用 `Notify::notify_one` 合并真实使用信号，复用本地 `HealthCheck` 的检查器、并发互斥、权限检查和整组退避。不按成员名全局宣判某站点故障，不绕开已知失效状态，不为部分恢复另开任务或扫描订阅。
- 常规检查产出混合结果时，最多保留 32 个可复查的失败位置，每次串行查最多 4 个。按 10、20、40 秒递增冷却，每轮需新需求，下一次常规检查优先。没有真实需求、探测被关闭、仅预览、嵌套探测、配置失败、已有更新的成功或明确健康覆盖时不追加检查。成员变化、手动全量检查和任务退出使旧请求失效。节点通过后重新参与评分，真实目标失败历史仍按自身窗口衰减。
- `cargo test --offline --locked -p clash-lib --lib -- app::remote_content_manager:: proxy::group::smart:: proxy::group::selector:: app::outbound::manager:: --test-threads=3` 通过 222 项，`cargo test --offline --locked -p clash-lib --no-default-features --lib -- app::remote_content_manager::healthcheck:: proxy::group::smart:: --test-threads=3` 通过 81 项。`cargo fmt --all -- --check`、`git diff --check` 通过。

### 2 · 在已确认的网络内延续真实连接历史

- 对照 clash-rs `smart/{state,stats,penalty}.rs`、`app/profile/mod.rs`、`common/utils.rs` 和 meow-rs `group/selector_store.rs`。复用已移植的 `SiteStats`、`ProxyPenalty`，沿用上游分离运行时状态与保存数据、后台合并写入的做法，直接调用本地 `providers::fetcher::write_cache_atomically` 完成同目录暂存、同步和替换。保留原 `cache.db`、选择器及 fake-IP 的数据格式和保存策略。没有新增依赖或 feature。
- 原有 `profile.store-smart-stats` 默认值为 `true`，此前未接入实际学习。配置 Smart 且网络可识别时，首次按需读取工作目录的 `smart-stats.json`。使用 `profile: {store-smart-stats: false}` 可禁用读写，保留文件及本次运行内的切网学习。与 `store-selected` 独立。没有 Smart 时不遍历订阅、不创建后台任务或历史文件。
- 复用系统网络观察结果。主出接口及索引、地址、网关、接口集合、路由、DNS、TUN 排除状态共同划分环境。仅在恢复成功且版本未被取代时挂接历史。无网关、无路径、候选截断、默认路由有歧义、未知 TUN、采样失败或不支持的系统均只保留临时学习。网络识别依赖可见路径，不能区分所有路径信息都相同的局域网，也可能因临时地址变化重新开始。没有采集 SSID、扫描网段或增加外部识别请求。
- 切网、采样中断及手动重置均隔离旧 TCP、UDP 票据。切网后沿用可用性检查，老网络的探测延迟和扣分不参与新评分，跨网完成的探测不能发布。手动 `POST /network/reset` 只清除本次采样能确认的目标环境。若无法确认，分离当前窗口并保留已识别网络的记忆。单纯回收传输连接池不清除刚恢复的记录。配置重载成功切换时及正常退出前等待写入结束，失败候选不接管文件。
- 环境、组、Smart 组自身配置的 `url`、传输、站点、成员位置、名称、协议及固定地址必须匹配。仅更改订阅单独使用的 `health-check.url` 不影响业务历史。当前进程另校验成员对象身份。嵌套组、动态端口、中转拨号器和不能确定固定端点的成员只参与当次实时学习。端点判定不包含口令等配置，服务端在同一地址、端口和协议背后替换时可能保留短期样本。
- 缓存格式版本 1，最多 4 个网络、合计 2048 条和 1 MiB。每个传输保留最多 32 个组样本成员、128 个目的地各 8 个成员，每窗最多 10 条。存储带本地随机盐的短摘要、窗口、相对偏好和原时间信息，不写入域名、地址、接口名、节点名、订阅、探测 URL 或凭据明文。摘要不提供加密保密性，取得文件仍可能做字典匹配。不要分享该文件，也不要让多个内核共用工作目录。
- 5 分钟内按原时间恢复，连续故障扣分最长保留 30 秒，两次连续成功可提前解除。5 分钟至 24 小时只允许最后连续 4 次成功的窗口贡献末尾两条延迟，必须再有两次新成功才参与延迟评分。旧偏好与旧扣分不能借此复活。过期或未来记录不用。大小、文件类型、格式或版本不受支持时保留文件并退回内存。后台写失败下轮重试。
- 探测与打分均不执行文件 I/O。复用控制器健康时钟，第一次检查后至少间隔 30 秒，单个写入者只处理变化，并在阻塞线程完成序列化及写入。异常退出可能丢失上次写入之后的样本。导入时所有组共享 100 ms 的订阅读锁等待预算，超时按冷启动处理，不影响实时选路。
- 修复前真实 CLI 重启后重新选 A，首次新增测试还复现跨网误用探测延迟、订阅读锁等待超过 1 秒、同端点重复记录旧值覆盖新值、离线过早打开文件。修复后使用本地模拟代理验证失效切换、重启、配置重载、服务端口更换和缓存异常。Rust 测试通过合成的网络快照、故障注入和可控时钟验证网络切换、DNS 恢复失败、迟到回报、超时及持久化边界。
- `cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: proxy::group::selector:: app::network:: app::runtime_state:: app::profile:: app::outbound::manager:: app::remote_content_manager:: app::dispatcher::dispatcher_impl::tests::smart runtime::tests:: --test-threads=3` 通过 326 项。`cargo test --offline --locked -p clash-lib --test connection_chain_tests --test api_probe_tests --test api_reload_tests --test direct_udp_integration_tests -- --test-threads=1` 通过 40 项。`cargo test --offline --locked -p clash-lib --no-default-features --lib -- app::remote_content_manager::healthcheck:: proxy::group::smart:: --test-threads=3` 通过 97 项。`cargo fmt --all -- --check`、`git diff --check` 和 `cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings` 通过。

### 3 · 在决策预览中区分历史和当前样本

- `/capabilities` 新增 `smartMemory`，扩展 `GET /group/{name}/decision` 的可选 `learning` 和候选 `recent`。复用系统提供的 `InterfaceKind`，默认路径类型冲突或缺失时为 `unknown`，不从名称推断，也不让分类改变选路。历史来源为 `cache`（进程启动或重载）或 `networkReturn`（本次运行内回到同一环境）。分别统计仍在结果窗和延迟窗中的导入数量，随窗口移出归零，两个数都为零时省略来源。
- Dashboard 仍然只在用户查看时请求预览，复用已有接口类型校验和展示标签，不向 AI 或报告传原始标识。识别缓存关闭、读取不可用和写入待重试，兼容不提供新字段的旧内核。具体字段见 [Dashboard API 契约](dashboard-api-contract.md#smart-decision-preview)。
- `cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: proxy::group::selector:: app::network:: app::runtime_state:: app::profile:: app::outbound::manager:: app::remote_content_manager:: app::dispatcher::dispatcher_impl::tests::smart runtime::tests:: --test-threads=3` 通过 328 项。`cargo test --offline --locked -p clash-lib --no-default-features --lib -- app::remote_content_manager::healthcheck:: proxy::group::smart:: --test-threads=3` 通过 99 项。`cargo test --offline --locked -p clash-lib --test api_probe_tests -- smart_decision_is_a_read_only_per_transport_preview --exact` 通过 1 项。`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check`、`cargo build --offline --locked -p clash-rs` 和 `git diff --check` 通过。
- 在 `clash-dashboard` 运行 `node --experimental-strip-types --test tests/*.test.mjs` 通过 86 项，`pnpm run lint`、`pnpm run build` 通过。用回环 SOCKS5 模拟两个出站后实际重启 CLI。两次真实拨号失败后 TCP 新连接和 UDP 新关联分别验证选择备用成员，UDP 50 包只记录一条关联，按站点及传输隔离。Chromium 验证 320 至 1360 像素的 10 种场景，包括旧内核、缓存异常、假字段、版本变化、深色模式、预览和下载脱敏报告，未观察到额外出站、写操作或页面错误。

### 4 · 复核后的并发与恢复边界

首轮独立复核针对 `3708eb85` 提出了两项需要修改的问题和两项说明或显示问题。随后用可控时钟和回环代理复现了以下行为。

- 同一节点、同一 URL 的主动测速成功后，迟到的旧补查失败仍可覆盖新结果。补查现在获取该目标的结果版本，在原有发布锁内检查网络、目标版本和明确的健康覆盖。其他 URL 的测速不抵消本 URL 的恢复。网络代次和探测记录共用一个注册表，复查以外无需创建记录版本的副本。
- 首轮还有成员待检查时，另一成员的失败已可被真实连接观察到，旧实现会漏掉此时唯一的追加需求。复现时第 10 秒两台各只检查一次。改动后先记录需求，再唤醒现有调度器，失败成员两次、健康成员一次。最初触发懒检查的那条请求不重复计数。复用 `Notify`，原子状态约束待处理需求和取消，不按轮创建任务。
- 手动刷新已经看到 B 但后台仍在 A 时，原先会同时清除 A 和 B。现在仅清理已确认的目标 B，检查回到 A 和重启后仍能恢复 A。采样失败时保留其他网络的有效记录。稳定网络上的接口分类单独刷新，保留原有选路、学习和网络代次。补充了组级 `url` 与订阅探测地址的区别。
- `cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart:: proxy::group::selector:: app::network:: app::runtime_state:: app::profile:: app::outbound::manager:: app::remote_content_manager:: app::dispatcher::dispatcher_impl::tests::smart runtime::tests:: --test-threads=3` 通过 333 项。`cargo test --offline --locked -p clash-lib --no-default-features --lib -- app::remote_content_manager::healthcheck:: proxy::group::smart:: --test-threads=3` 通过 103 项。`cargo test --offline --locked -p clash-lib --all-features --lib -- app::remote_content_manager:: proxy::group::smart:: runtime::tests::smart_history_follows_ --test-threads=3` 通过 197 项。全功能 Clippy 最初报告共享管理器增大导致 `large_enum_variant`，合并共享存储后 `cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过。
- `cargo build --offline --locked -p clash-rs` 后，在真实 CLI 上挂起一次补查，调用同目标的 `GET /proxies/{name}/delay` 成功，再放行旧失败。修复后无论首轮是否已完成，节点均保持可用，历史无新增失败。50 条并发连接命中备用，复查通过后空闲不再额外检查。
- 本轮只在 macOS arm64 做回环测试与模拟切网。后续优先用同样的受控代理验证 Windows 和 Linux 的真实网络切换、暂挂恢复和分类更新，另测漫游至相同内网地址的行为。没有验证真实外网、特权 TUN、跨机迁移或多个进程共用一个工作目录。关闭 `store-smart-stats` 可停止读写，完整回滚按本轮提交的逆序撤销并重建 Dashboard，保留现有文件。

### 5 · 清除过期失败后的再次保存

- 复审 `77433877` 后用 `cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart::learning::memory::tests::expiring_a_failure_and_resaving_another_site_keeps_the_success_deadline --exact` 复现。站点 X 先有 4 次成功，1 秒后 1 次失败。切网 31 秒后回到原网络，站点 Y 的新连接使整个窗口再次保存。原实现已清除 X 的失败，却仍记录其失败时间，第二次返回时拒绝了 X 的有效延迟。
- `Quality::forgive` 同步回到最后成功时间。新增测试验证两次切网及站点 Y 的独立更新没有清空 X 的有效延迟，X 的样本仍在第 300 秒到期。真实 CLI 在隔离目录中将测试记录回拨 45 秒，经两次其他站点保存与三次重启仍保留 4 条有效延迟。另测 1 小时、超过 24 小时和未来时间，不改系统时钟。
- 本轮使用上节三条定向测试命令，默认通过 334 项，无默认功能通过 104 项，全功能通过 198 项。`cargo build --offline --locked -p clash-rs`、`cargo fmt --all -- --check`、`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings` 和 `git diff --check` 通过。上节列出的跨平台和实网验证缺口仍保留。

### 6 · UDP 学习的启动边界

- 扩大回归时，`smart_relay_dials_the_udp_member_checked_during_capture` 曾收到正常回包却读到空窗口。临时给隔离进程放入 2048 条无关记录并记录阶段，第 18 次复现。建联时 `lastOperation.outcome` 仍为 `running`，查询时已经成功。识别到网络和完成恢复分属两个时刻，恢复前的临时反馈不得混入新窗口。
- 复用 `tests/common::wait_for_initial_network_recovery` 等待同一网络代次完成，用独立临时目录代替共享测试目录。保留原有回包、选路、只计一次和 TCP 隔离断言。使用上述临时样本复测连续 30 次通过。去掉注入及日志后，另以可控时钟覆盖准备和安装之间的失败、迟到反馈、已恢复样本及正常新连接。此步不改生产行为。
- `cargo test --offline --locked -p clash-lib --lib -- proxy::group::smart::learning::memory::tests::udp_during_startup_cannot_train_a_pending_network --exact` 通过 1 项。`cargo test --offline --locked -p clash-lib --test connection_chain_tests` 及加 `--all-features` 分别通过 13 项。`cargo test --offline --locked -p clash-lib --no-default-features --lib -- proxy::group::smart::learning::memory:: --test-threads=3` 和改为 `--all-features` 各通过 22 项。全功能 Clippy、格式及差异检查通过。
- 早一轮并行构建中，未配置 Smart 的 `active_dashboard_websocket_closes_when_runtime_stops` 曾在退出后仍连通 API 端口。原用例隔离跑 15 次，`cargo test --offline --locked -p clash-lib --features ws --test dashboard_websocket_contract_tests` 跑 3 轮各 8 项均通过。未确定该次失败原因，未改监听器或放宽断言。

### 7 · 区分本机拨号异常与节点失效

- 从 `5b9c937c` 继续。高频回环建联的补测记录到 macOS `EADDRNOTAVAIL`（49）。当批 32 条中有 15 条未完成，其他 17 条都走预期节点。仅凭该错误无法断定临时端口已耗尽。用受控错误验证 `DirectConnector → ProxyManager::record_probe → HealthCheck` 和真实连接的 `Feedback::failure`，目标是保留已有健康结果、避免无效加测和扣分，并保留真实拒连恢复。保持系统设置、拨号次数、协议配置及 Controller 返回格式不变。
- 对照 meow-rs `crates/meow-common/src/error.rs` 和 `meow-proxy/src/group/mod.rs`，沿用本地已移植的资源错误判定。操作系统的地址冲突单独处理，不能将其直接归为资源耗尽，也不能通过错误文本推断。clash-rs 本轮参考版本没有可直接替换本地多路径汇总和补查调度的实现。改动前运行 `cargo test --offline --locked -p clash-lib --lib -- app::remote_content_manager:: proxy::group::smart:: proxy::utils::proxy_connector:: app::dispatcher::attribution:: --test-threads=3` 通过 233 项。
- 用 `cargo test --offline --locked -p clash-lib --lib -- local_dial_errors_preserve_health local_pressure_does_not_recover synthetic_address_policy_and_remote_refusal --test-threads=1` 复现。旧实现会让原先 14 ms 的成功结果消失，整组因本机内存不足而在第 10 秒多查一次。现在保留原始系统错误和本地标记，主动检查不覆盖既有健康、失败、历史或手动状态，也不据此提前重试。正常周期仍可恢复节点。DIRECT TCP、代理 TCP 和 UDP 的多次尝试保留本机异常标记，后一次拒连或超时不能让混合失败进入 Smart 学习窗口。显式 IPv6 禁用和真实拒连保留原行为。未携带原始错误或上述类型的封装无法据此识别。该处理不保证本机暂时无法建联时能完成业务请求。
- 上述 3 项修复后通过。另测混合错误归类、学习窗口和单次真实失败计数。最终定向测试依次运行本节首条命令、`cargo test --offline --locked -p clash-lib --no-default-features --lib -- app::remote_content_manager::healthcheck:: proxy::group::smart:: proxy::utils::proxy_connector:: app::dispatcher::attribution:: --test-threads=3` 和 `cargo test --offline --locked -p clash-lib --all-features --lib -- app::remote_content_manager:: proxy::group::smart:: proxy::utils::proxy_connector:: app::dispatcher::attribution:: --test-threads=3`，分别通过 238、146 和 246 项。`cargo test --offline --locked -p clash-lib --test connection_chain_tests --test api_probe_tests --test api_delay_tests --test api_provider_tests -- --test-threads=1` 通过 33 项。`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过。仅在 macOS arm64 实测，未在 Windows 运行 Winsock 分支。

<a id="local-mcp"></a>

## 本机 MCP 与 OAuth 授权

基线 Chimera_Client f2f144ba，参考本地 clash-rs 624b4265 的 rmcp、PKCE、刷新轮换和授权存储。该入口属于内核，独立于桌面端工具注册表。从 v0.34.0 起，官方 CLI 默认发行构建包含 MCP，服务默认关闭。使用发行包无需重新编译。自行构建时，准备好 Dashboard 资源后运行 `cargo build --locked -p clash-rs`。使用 `--no-default-features` 时需要显式添加 `mcp` 才能使用该入口。启用时在已有 YAML 中设置以下字段，并将示例 secret 换成自己的随机值。

```yaml
external-controller: 127.0.0.1:9090
secret: "replace-before-use"
mcp: true
```

将支持 Streamable HTTP、OAuth 动态注册和 S256 的客户端指向 `http://127.0.0.1:9090/mcp`。授权页只在本机处理，核对地址、回调和发起时间后输入控制器 secret。不要把 secret 交给 Agent。仅支持单个带端口的回环 HTTP 回调，注册信息在内存中保留十分钟供首次授权，重新发起授权时可能需要重新注册。没有远程客户端元数据获取。默认仅授权 `chimera:read`。主动诊断另需申请并勾选 `chimera:probe`，详见第四批。

- `get_status`、`diagnose_network`、`get_tun_status` 读取当前状态。TUN 就绪不代表实际流量经过 TUN。
- `get_dns_health` 读取被动摘要，隐藏上游地址。无样本不代表故障。
- `list_connection_failures` 最多返回 16 条未成功决策。用其中的 instanceId 和 flowId 作为 `explain_connection` 的 instance_id 和 flow_id。过期或换核时重新获取列表。
- `get_flows` 返回前十组累计用量和结束类别，省略目标、来源、节点和规则文本。

管理员使用 Controller Bearer 鉴权访问 `GET /mcp/clients`，通过 `DELETE /mcp/clients/{id}` 撤销。工作目录中的 chimera-mcp.yaml 含签名密钥，请置于私有目录，勿放在 external-ui 服务范围内。撤销返回 500 时修复文件写入并再次撤销，避免重启后恢复旧授权。关闭 mcp 并重载可停用入口，保留授权文件。主动检查按下文授权。尚未接入配置修改和 Dashboard 授权管理界面。

本地验证命令为 `cargo test --locked -p clash-lib --lib -F mcp mcp`（10 项通过，含进程内 OAuth 和工具调用），以及 `python3 ci/check-feature-forwarding.py`。真实 Agent、浏览器授权和跨平台互操作仍待验证。

### MCP 只读诊断第一批

基线为 Chimera_Client `c03bb0a4`。参考 clash-rs `54577e31` 的工具命名和分页方式，沿用本地 `chimera:read` 授权。meow-rs `387a890e` 的 CLI Skill 作为交互参考。无需启用主动测速或采集日志。

- `get_config` 读取运行模式、端口、日志等级、IPv6、局域网和 TUN 开关，省略具体地址、监听器和设备名称。
- `audit_config` 提示局域网访问、debug 日志和手动 TUN 路由。返回首个 MATCH 的零基索引和后续规则数，缺少 MATCH 时两者为 null。这些信息用于复核配置，不能证明规则可达性或网络正常。
- `list_rules` 按原顺序列出索引和类型，保留重复项，省略匹配内容和目标。直接遍历规则类型，不生成完整规则快照。
- `list_connections` 按 UUID 排序，仅返回活跃连接 ID、传输协议和上下行字节数。每次查询会复制活跃连接引用并排序。翻页期间连接增减可能造成重复或遗漏。

两个列表均接受从 0 开始的 `offset` 和 1 到 100 的 `limit`，默认每页 25 条。内部查询路由只在进程内 MCP 使用，未加入公开 Controller。后续优先补充节点和订阅提供者摘要。

本机执行 `cargo test --offline --locked -p clash-lib --features mcp --lib -- mcp --test-threads=2`，12 项通过。`cargo check --offline --locked -p clash-lib --no-default-features` 通过。`cargo clippy --offline --locked -p clash-lib --lib --features mcp -- -D warnings` 在未开启 plugin 时触发现有 outbound/manager.rs 的 needless_update。未验证真实 Agent 和大规模并发连接。

### MCP 只读诊断第二批

基线为 `13e47c8e`。参考 clash-rs `54577e31` 的四个只读工具、提供者摘要和默认端口规则，结合 meow-rs `387a890e` 的 meow-cli 成员查询方式。继续使用本地 OAuth 和第一批的分页参数。所有查询按需执行，不触发探测、订阅刷新或 DNS 请求。

1. `list_proxy_providers` 返回来源类型、可用的更新时间、已加载节点数和空列表标记。内置提供者也可能出现在列表中。空列表、缺少时间都不能单独证明订阅失效。当前提供者未提供可核实的剩余流量或到期时间。
2. `list_proxies` 默认按注册名排序列出节点和组。传入上一步返回的 `provider_id` 可按提供者原顺序查看订阅成员。返回类型、组标志和缓存的 `alive`、`lastDelay`（毫秒）。无延迟样本时两个字段都为 null。缓存按名称关联，跨提供者同名节点可能共用记录，不能视作独立实测。
3. `list_rule_providers` 返回规则集的 ID、行为、格式、来源类型和可用的更新时间。
4. 调用 `match_rule_provider`，参数为上一步的 `provider_id` 和 `target`。支持 ASCII 域名、IPv4、IPv6，默认端口 443，IPv6 带端口时使用方括号。用现有 Controller 的模拟 TCP/HTTP 会话和规则求值器离线判断。命中返回 `matched`，未命中返回 `not_matched`，需要 IP 时返回 `ip_required` 和 `match: null`。后者可使用已知 IP 再查。结果只针对单个规则集，无法还原真实来源、进程或最终路由。实际连接请结合 `explain_connection`。

节点和提供者沿用 Controller 的名称派生 UUID 方式，便于关联。ID 可被猜测，不能用作保密或授权凭据。结果省略名称、订阅地址、规则内容和查询目标。刷新可能改变分页位置，ID 失效后重新读取列表。

本机验证均通过，尚未使用真实订阅、外部 Agent 或大规模节点压测。

- `cargo test --offline --locked -p clash-lib --features mcp --lib -- mcp --test-threads=2`，15 项。
- `cargo test --offline --locked -p clash-lib --features mcp --lib -- app::remote_content_manager::providers::rule_provider::provider::tests --test-threads=2`，12 项。
- `cargo check --offline --locked -p clash-lib --no-default-features` 和 `cargo check --offline --locked -p clash-lib --features mcp`。
- `cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings` 和 `cargo fmt --all -- --check`。

### MCP 只读诊断第三批

基线为 `4b561406`。沿用 clash-rs `54577e31` 的模式分派和会话预览思路，参考 meow-rs `387a890e` 的组成员及真实连接路径展示。第三批三个工具都要求本机 OAuth 只读权限。不主动测速、切换、更新订阅或解析域名。

- 用 `explain_route` 预览给定 `target` 的选路。可选 `network` 为 tcp 或 udp，默认 tcp。域名可附带已知的 `resolved_ip`。沿用编译规则索引和匹配顺序，报告零基索引、规则类型、是否约束接口以及出站链。缺少必要的 IP 或进程证据时在首条不确定的规则停止。未命中规则时按内核的隐式 MATCH 目标查找，找不到出站会明确报告。
- 路径中的手动选择、Fallback 和 URLTest 读取当前预览。Smart 返回预测成员 ID、评分依据和容差信息。Relay 最多展示 16 个配置成员。遇到依赖真实请求的动态组会停下，避免推进轮询。模拟源为未指定地址、端口 0，未还原入站覆盖、来源、进程或 fake-IP 映射。预览不能证明接口可用、UDP 可用或实际连接成功。结果只代表查询时的配置和状态。
- 从 `list_connection_failures` 取得 `instanceId` 与 `flowId`，传给 `diagnose_failure` 的 `instance_id`、`flow_id`。复用内核对该连接的类型化归因、证据可信度及有限历史中的相似尝试。跨版本、证据冲突和后来成功会改变下一步建议。过期或跨实例请重新读取列表，不从其他连接的 DNS 状态推断原因。
- 用 `list_proxies` 或预览中的组 ID 调用 `recommend_backup`，传入 `group_id`。仅提供 TCP 建议。手动组使用当前网络缓存，排除当前节点，复核成员与选择修订。Smart 可附带 `target` 使用站点学习，排除预测首选和仍在故障惩罚期的成员，沿用 Smart 排序和最多 128 个候选的预览上限。两类都排除嵌套组、直连、拒绝、无可用测量的成员。证据不足时 `backup` 为空。名称关联的缓存可能受同名节点影响，建议不能证明目标可达，也不会触发切换。

本机执行 `cargo test --offline --locked -p clash-lib --features mcp --lib -- mcp app::dispatcher::attribution:: proxy::group::smart:: app::router::execution:: --test-threads=2`，103 项通过。`cargo check --offline --locked -p clash-lib --no-default-features`、`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check` 通过。尚待实际客户端、真实订阅和跨平台流量验证。下步可用受控流量比对预览和真实建联记录。

### 第四批 · 主动诊断、修复建议和上游差异

基线 `c1f9929b`。参考本地 clash-rs `54577e31` 的 OAuth 请求上下文、延迟对比与日志队列，以及 meow-rs `387a890e` 的 meow-cli 操作流程。配套 [Chimera 诊断 Skill](../skills/chimera-diagnostics/SKILL.md) 供支持 MCP 的客户端按需使用。未修改桌面端、默认开关或发布配置。

默认 `chimera:read` 可调用 `get_diagnostic_report` 汇总实例、网络状态、DNS、TUN、近期失败和结束记录。可选的主动检查需要客户端重新请求 `chimera:read chimera:probe`，并在本机授权页面勾选探测。之前的授权不会升级。该权限允许重复检查，包含直连对照，公共服务会看到对应的出口 IP。不希望直连时不要勾选。吊销授权可阻止后续请求。

1. `list_probe_options` 取得合格节点和手动组 ID，指定 `group_id` 后读取该组成员。使用原有检查策略，部分 DNS 策略、缺少 TLS 后端、嵌套组、需要共享连接池的协议等可能无法检查。
2. 调用 `check_node_health`，`node_ids` 为本轮节点 ID 数组，`group_id` 可选。组内比较自动计入当前节点，合计最多三个代理。目标仅限 www.gstatic.com 或 www.cloudflare.com，默认前者。沿用 Dashboard 的 DNS、TCP 建联和 TLS 验证，按已验证路径的总耗时排序。代理建联计时可能包含代理握手。单次结果不能说明带宽或其他站点可达性。
3. `get_diagnostic_report` 可附带 `report_id` 合并主动报告，报告仅限同一授权，内存最多 32 条，起测后 120 秒失效。`comparisonCurrent` 只比较实例、配置、策略和网络版本。主动探测复用 Controller 并发与冷却限制，单轮最多 20 秒、两路并发、起测间隔至少 5 秒。
4. 用手动组对比的 `report_id` 和已验证的候选 `node_id` 调用 `plan_node_switch` 复查版本、成员、当前选择和回退 ID。用户在本机手动切换一次后，用相同参数调用 `verify_node_switch`。仅当成员修订未变、选择修订恰好增加一次、当前成员正确且同一目标 TLS 验证通过时报告复测成功。失败不会自动切回。

额外接入三项只读能力。`get_recent_logs` 在 MCP 启用时通过有界队列保留最近 128 条告警和错误的接收时间、级别及推测类别，不保存日志正文。`suggest_rules` 根据具体连接的归因和恢复证据给出规则复核建议，不生成宽泛的域名规则。`check_leaks` 只检查本地模式、IPv6、DNS 和 TUN 的风险信号，不向外部 IP 回显服务发请求，不宣称已验证公网出口。

与上游仍有差异。节点和组测速合并为一个受限工具。未开放任意域名主动查询、主动出口回显、订阅强制刷新及全量健康检查、修改模式或节点、关闭连接、清缓存、写配置、重载或重启、更新地理数据库。meow-cli 的脚本、抓包及平台专有操作也未搬入 MCP。后续扩展控制操作需将用户确认和版本检查绑定到具体动作，独立于现有读和探测授权。

本机执行 `cargo test --offline --locked -p clash-lib --features mcp --lib -- mcp app::api::handlers::probes:: app::dispatcher::attribution:: --test-threads=2`，42 项通过。OAuth 与 MCP 联调使用进程内模拟探测结果。另通过 `cargo check --offline --locked -p clash-lib --no-default-features`、`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check`。未运行真实公网诊断、外部 Agent 或跨平台验证。

独立复核发现从 DIRECT 切到代理后的单成员复测被普通组比较拒绝。复测改为复用内置直连对照，仅在进程内校验原报告和切换修订后传递标志。外部 HTTP 和普通首次比较仍拒绝只测当前代理。新增两个回归，同一组定向测试共 44 项通过。另以 GitHub API 核对两个参考 SHA 与当时各自默认分支头一致，未移动子模块指针。

### v0.35.0 候选验证

以 origin/master e24be08a 为基线重放至 a4f50e7c 对应的两批功能，保留 26 个工具。
参考锁定版本 clash-rs 624b4265、meow-rs 058db74f。clash-rs 使用默认
`#[tool_handler]`，此处改用 LazyLock 复用工具定义，服务实例、授权和响应仍按请求处理。
未引入后续操作审批、写盘及版本恢复。回退缓存时可独立撤销 perf(mcp) 提交。

- `cargo test --offline --locked -p clash-lib --features mcp --lib -- mcp app::api::handlers::probes:: app::dispatcher::attribution:: --test-threads=2` 通过 45 项，含双实例权限隔离。
- `cargo fmt --all -- --check` 通过。
- `CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo build -j 8 --offline --locked --release -p clash-rs --no-default-features --features mcp,aws-lc-rs-crypto` 通过。
- macOS ARM64 本机 Codex app-server OAuth 串行调用，交替比较相同 26 工具的缓存前后版本。每轮预热 10 次、计时 80 次。小配置 6 轮 get_status 中位耗时从 168.9 降至 126.0 微秒，512 节点与 2049 条规则配置 4 轮从 167.1 降至 125.8 微秒。不含模型推理，未覆盖公网、多平台或正式发行构建。

### 第五至八批 · 单次确认的操作

本地基线 `codex/ai-readonly@a4f50e7c`，`master` 和 `origin/master` 为 `c03bb0a4`。仓库固定引用 clash-rs、meow-rs、mihomo 分别为 `624b4265`、`058db74f`、`95492550`。另对照本机 clash-rs `54577e31` 的 MCP tools 和 meow-rs `387a890e` 的 meow-cli Skill。复用本地 Controller、OAuth、订阅管理器与探测器。上游的直接写操作和脚本调用不适合现有授权模型，改用一次性本机确认。无新增依赖或常驻探测。

重新请求 `chimera:read chimera:operate`，需要节点切换或出口对照时再加 `chimera:probe`。用户在 OAuth 页分别勾选。旧授权不升级。`prepare_action` 只生成计划，例 `{"action":{"kind":"set_mode","mode":"rule"}}`。用户自行打开返回的本机 approvalUrl，核对客户端、参数和影响，手动输入 Controller secret。禁止代理代填。操作绑定授权、实例、配置、策略与网络版本。计划和回执自生成起有效 120 秒，每个授权最多 4 份待确认计划，实例最多 32 条记录。通过 `action_status` 传 `action_id` 读取结果。重载后回执可能消失。遇到 unverified、超时、版本冲突或丢失回执时先重新读状态，避免重试副作用。

| 批次 | 操作 | 限制 |
| --- | --- | --- |
| 5 | set_mode、close_connection、close_all_connections、select_proxy | configured 清除模式覆盖。断开操作只能确认 Controller 接受请求。切换要求同一授权的近期成功报告和相同组版本 |
| 6 | dns_query、flush_dns_cache、update_proxy_provider、update_rule_provider、healthcheck_proxy_provider | 仅 A/AAAA，返回响应码、类型与 TTL。复用增强 DNS reset，保留 fake IP。订阅操作仅使用已有 provider_id，可能触发外联。检查完成不保证所有节点健康 |
| 7 | validate_config 工具、update_config、reload_config | 离线校验脱敏 YAML，最多 64 KiB，仅返回范围、有效性和错误码。运行时仅改解析器 ipv6，读回后附恢复值，恢复需重新确认。重载只用当前文件并沿用内核失败恢复逻辑。禁止任意路径和配置文件写入 |
| 8 | check_egress、repair_route | 出口对照仅向 www.cloudflare.com 的 /cdn-cgi/trace 发起直连及单节点 HTTPS，最多读取 4 KiB，仅返回是否一致或未知。不能推断其他站点、IPv6 或 DNS 均无泄漏。修复在审批后切换并复测，失败时按预期版本尝试恢复，rollback_unverified 需人工核对 |

`select_proxy` 和 `repair_route` 传 report_id、node_id。切换写入通过内部路由检查选择版本、成员与提供者版本，外部 Controller 不注册这些内部路由。并发订阅变更与缓存持久化不构成原子事务。重载、订阅更新、关闭连接和 DNS 重置不能用通用撤销恢复。尚未接入任意配置持久化、进程重启、地理库更新和平台脚本。

本地验证 `cargo test --offline --locked -p clash-lib --features mcp --lib -- mcp app::api::handlers::probes:: proxy::group::selector:: --test-threads=2` 通过 66 项，`cargo test --offline --locked -p clash-lib --features mcp,aws-lc-rs --test api_probe_tests -- --test-threads=2` 通过 13 项。`cargo check --offline --locked -p clash-lib --no-default-features`、`cargo fmt --all -- --check` 通过。用模拟 Controller 验证单次确认、跨授权隔离、字段过滤和复测失败回退。尚需真实客户端、订阅、重载及公网出口互操作验证。回退可撤销本批代码并重启，已执行的外部操作需单独核查。

独立复核发现 Controller 日志级别的读回值无法证明已安装的日志过滤器生效。本批拒绝 log_level，包括与 ipv6 混传。后续如需开放，先验证运行中日志真实输出。`cargo test --offline --locked -p clash-lib --features mcp,aws-lc-rs --test api_tests -- client_capability_controller_endpoints_expose_validation_and_mode_override test_config_reload_via_empty_path_uses_stored_config_path test_config_reload_rejects_empty_or_directory_path_without_panicking --test-threads=1` 通过 3 项。`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings` 通过。

### DNS 隐私、运行时恢复与 Codex CLI 联调

基线 `codex/ai-readonly@0b64c9d3`，本地与跟踪主线 `c03bb0a4`。固定引用 clash-rs `624b4265`、meow-rs `058db74f`、mihomo `95492550`。另核对本机 clash-rs `54577e31` 的 dns_egress 和 meow-rs `387a890e` 的 meow-cli 操作说明。继续复用本地 DNS 健康观察、Controller PATCH、模式覆盖和一次性审批。未更新子模块。

- `inspect_dns_privacy` 和 `check_leaks.dnsPrivacy` 汇总运行中解析器的主、备用、引导、策略、直连和代理服务器 DNS 等角色。统计明文直连、其他明文、DoT/DoH、配置的 ECS 和未知项。明细最多 64 项，计数包含其余项。健康记录沿用现有过期规则。无地址、DNS 请求内容、错误原文或实际子网进入 MCP 响应。没有增加定时任务或每次查询的额外处理。
- 规则调度、DHCP 和指定出站路径不保证最终出口。SharedOutboundHandler 的同步 proto() 只是占位，指定出站缺失可能回落到直连。和上游的出口推断不同，这些路径标为待查。ECS 表示配置可能附加客户端子网，无法判定入站请求自带的 ECS。无跟踪数据返回 unavailable。没有发起外部 DNS 回显或抓包，不能凭此证明泄漏或无泄漏。
- `prepare_restore` 接收已验证的 set_mode 或 update_config 的 action_id。原回执自生成起 120 秒内、同一授权及控制器、同一版本上下文且当前值仍与操作结果一致时生成新的限时计划。恢复前必须再次在本机确认。模式覆盖可清除或恢复至之前的覆盖值。IPv6 仍受监听器和 TUN 约束。确认时再次检查原值，并在 Controller 写锁内比对，防止并发请求覆盖不同设置。按当前值比较，不追踪值改动后又改回的历史。重启后无回执，不支持任意文件写入或跨重启撤销。
- 本机使用 Codex CLI 0.158.0 的 OAuth 登录和 app-server 实际调用 MCP。脚本在临时目录创建随机 Controller secret、回环实例与隔离 CODEX_HOME，只为该测试实例模拟用户确认。验证工具发现、隐私脱敏、模式与 IPv6 修改及恢复、重复提交和旧恢复计划拒绝。不使用个人账号或云端模型，不修改日常配置。该脚本依赖 POSIX 信号和支持上述协议的 Codex CLI。

验证命令如下。

```sh
cargo build --offline --locked -p clash-rs --no-default-features --features mcp,aws-lc-rs-crypto
python3 tools/mcp_codex_smoke.py "${CARGO_TARGET_DIR:-target}/debug/clash-rs"
cargo test --offline --locked -p clash-lib --features mcp --lib -- mcp app::dns::health:: app::api::handlers::config:: --test-threads=2
cargo test --offline --locked -p clash-lib --features mcp,aws-lc-rs --test api_tests -- client_capability_controller_endpoints_expose_validation_and_mode_override test_config_reload_via_empty_path_uses_stored_config_path test_config_reload_rejects_empty_or_directory_path_without_panicking --test-threads=1
cargo check --offline --locked -p clash-lib --no-default-features
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
uv run --no-project --offline --with ruff ruff check tools/mcp_codex_smoke.py
```

Codex 实际发现 31 个工具并通过上述联调。未测试其他客户端、跨平台、特权 TUN、公网 DNS 或模型自行选择工具。后续可接入匿名化的实际 DNS 路径证据。撤回本批提交并重启可恢复之前的工具集。
本轮另通过 47 项定向单测、3 项 Controller 集成测试、关闭默认功能的编译、全功能 Clippy、Rust 格式检查和 Python Ruff 检查。

### DNS 响应路径、磁盘版本与自然语言验收

本地 `codex/ai-readonly@ad38d092`，主线及本地跟踪引用 `c03bb0a4`。固定引用 clash-rs `624b4265`、meow-rs `058db74f`、mihomo `95492550` 未改动。对照本机 clash-rs `54577e31` 的 dns_egress、update_config 和 meow-rs `387a890e` 的 meow-cli reload 语义。两者的直接控制入口不能直接替代本地逐次确认。复用已有 DNS 响应路径、配置解析器、OAuth 和 Codex 客户端测试，未新增依赖。

#### 响应路径

`inspect_dns_privacy` 与 `check_leaks` 从最近成功的真实上游响应中读取连接报告的套接字路径。仅当路径唯一且与当前网络代次、接口、地址族及源地址相符时标为 observed。UDP 截断后以最终 TCP 响应为准。没有可用证据、网络发生变化或健康样本过期时不推断出口。响应只给出接口类型、地址族和成功时间，不含接口名称、IP、查询域名或套接字 ID。observedSockets 统计有证据的上游项，dnsEgressChecked 表示至少一项有证据。此处验证的是本机物理路径，无法证明公网递归解析器身份或是否泄漏。没有添加探测流量。严格 DNS 的失败关闭策略保持独立。

#### 配置版本

使用 chimera:operate 调用 prepare_action，每次指定一个字段。例如 `{"action":{"kind":"persist_config","mode":"global"}}` 或 `{"action":{"kind":"persist_config","ipv6":false}}`。只接受当前启动文件中已存在、未加引号的顶层 mode 或 ipv6。拒绝自选路径、任意 YAML、重复字段、复杂引用、符号链接以及超过 4 MiB 的文件。Unix 还拒绝多硬链接、所有者不匹配和组或其他用户可写的文件。执行前比对原文摘要和预览，校验 YAML 结构与内核配置，保留注释和换行。直接替换文件可能改变文件系统扩展属性。文件锁与二次检查无法阻止不遵守锁的外部写入者在最终重命名窗口竞争。

文件旁的 `.<文件名>.chimera-versions.json` 最多记录 32 份反向修改、版本 ID 和前后内容摘要，不保留订阅或配置副本。先写历史再原子替换配置，两文件不构成单一事务。异常中断可能留下多余记录。用 list_config_versions 重新读取历史，只在目标修改后的文件与当前内容完全一致时允许通过 `{"action":{"kind":"restore_version","version_id":"…"}}` 逐步撤销。恢复也生成记录，且要再次确认。保存或恢复的 saved 只表示磁盘读回成功，重载或重启后通过 get_config 验证运行时。发生冲突时保留手动编辑，重新核对。卸载本批代码不会撤销磁盘改动，应先恢复所需版本。

#### 本地验收

```sh
cargo test --offline --locked -p clash-lib --features mcp --lib -- mcp app::dns::health:: app::api::handlers::config:: s04bo_udp_truncation s04bz_tcp --test-threads=2
cargo build --offline --locked -p clash-rs --no-default-features --features mcp,aws-lc-rs-crypto
python3 tools/mcp_codex_smoke.py "${CARGO_TARGET_DIR:-target}/debug/clash-rs"
python3 tools/mcp_codex_smoke.py "${CARGO_TARGET_DIR:-target}/debug/clash-rs" --scenario
```

52 项定向测试通过。Codex CLI 实际发现 32 个工具。默认脚本验证临时实例的保存、重启、历史查询、逐字节恢复及再次重启。交互模式由本次对话中的 AI 根据中文任务选择工具，每行传入 JSON，例如 `{"tool":"inspect_dns_privacy"}`。restart 和 finish 仅为测试命令。授权模拟器只在临时实例中批准固定场景的写操作。实测两条明文直连配置、无近期成功样本，未宣称泄漏。经两次重启验证 rule → global → rule，原文一致。这里没有启动第二个云端模型，不衡量其他模型自主选工具的成功率。公网、真实订阅、特权网络切换及跨平台验证仍待进行。


独立审查指出相对目录与兼容模式组合会让启动路径在切换目录后被二次拼接。CLI 在更改工作目录前固定绝对路径，保留文件名处的符号链接检查。库调用传入裸文件名时也先解析父目录。补充同名路径和裸文件名保存、恢复回归。Windows 文件锁使用允许二次读取的共享锁，未在 Windows 上验证。

另在 macOS 运行以下检查。

```sh
cargo test --offline --locked -p clash-rs --no-default-features --features mcp,aws-lc-rs-crypto --bin clash-rs
cargo check --offline --locked -p clash-lib --no-default-features
cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings
cargo build --offline --locked -p clash-rs
cargo fmt --all -- --check
uv run --no-project --offline --with ruff ruff check tools/mcp_codex_smoke.py
```

CLI 两项测试通过。默认构建存在 macOS 调试版链接器的展开表大小警告。另在路径修复前通过三项 Controller 集成回归，命令与上节一致。

## AI 故障诊断与服务级备用节点

基线为 Chimera_Client `a2346700`。参考 clash-rs `0b623aa9` 的
`mcp/suggest.rs` 后缀分组及无响应信号、meow-rs `387a890e` 的
logbook 和 chain-health。沿用本地路径决策、授权存储和 Controller 探测器。
不引入独立代理进程或第二套选路器。

### 被动诊断

`diagnose_network` 按需扫描最近最多 128 条决策，排除过期版本和缺失目标，
按近似域名后缀或 IP、端口、逻辑出口和规则分组。只返回前 12 组，每组最多
3 条归因。后缀采用启发式算法，共享域名下的不同服务可能合并。
无响应只在最近 16 条关闭记录中按流 ID 匹配已上传但无下载的连接。
后续建联成功不等于应用恢复。重复且一致的明确阶段信号至少 3 次才标为 high。
混合、缺失或冲突的证据需要复核。置信度描述观测阶段，不代表预测概率。

`operationHistory` 是所有已授权本机只读客户端可见的操作摘要。
复用 `chimera-mcp.yaml` 的原子更新，保留最近 64 条已批准操作与服务、代理链检测结果。
时间为 Unix 秒，verified 为空表示没有明确核验结果。仅保存时间、类别和核验标志。
历史故障明细仍在内存，重启后不会恢复原始流量、域名或工具报告。
写盘失败会记录警告，不重试已执行的操作。

### 服务与多跳代理

重新连接时在本机勾选主动检查和服务检查。旧授权默认无新权限。
默认服务是 generate-204 和 cloudflare。要验证业务目标，可在本机配置明确允许的服务。
下例替换默认列表，未配置的站点不会被自动探测。

```yaml
diagnostic-targets:
  - id: github
    host: github.com
    path: /
    expected-status: "200-299"
    allow-direct: false
  - id: chatgpt
    host: chatgpt.com
    path: /
    expected-status: "200-299"
    allow-direct: false
```

1. 调用 `list_probe_options` 获取服务 ID 和节点 UUID。
2. 对 `check_service` 提交 `{"service_id":"github","node_ids":["<节点 UUID>"]}`。
   仅执行已配置的 HTTPS HEAD，沿用现有并发限制、超时与地址校验。
   最多比较三个节点。HTTP 状态须符合配置且低于 400 才可推荐。
   登录、地区、内容可用性及吞吐均需另行验证。
3. 诊断多跳时给两个工具传同一个 `chain_id`。当前入口自动纳入，
   最多额外比较一个入口。入口单测与完整链路分别展示。链路结果不用于单节点推荐。
4. 单节点比较后，用 `recommend_backup` 提交 `group_id` 和 `service_id`。
   后者与 `target` 互斥。只读取同一授权、实例、配置、策略和网络版本下
   120 秒内该服务最后一次非链式比较。内存最多存 32 份服务报告。
   Smart 只返回排序前 128 个候选，超出范围的节点不参与本次比较。
   将通过服务检查的节点与目标 Smart 备选取交集，排除预测首选、嵌套组、
   冷却和不可用成员。优先低惩罚，再比较实测耗时与 Smart 调整延迟的均值。
   缺少历史延迟时只用本轮耗时。普通备用推荐仍要求已有测速样本。该结果不写入转发评分，不会自动切换节点。
   无匹配时返回证据不足。移除服务授权可阻止后续调用。

### 本地验证

- `CARGO_INCREMENTAL=0 cargo test --locked --offline -p clash-lib --features mcp --lib -- app::api::mcp:: incident_ app::api::handlers::probes:: proxy::group::smart::` 通过 128 项，性能用例单独运行。
- `CARGO_INCREMENTAL=0 cargo test --locked --offline -p clash-lib --features mcp --lib -- --ignored incident_timing --nocapture` 用相同后缀的合成事件，每档 250 次。macOS ARM64 debug 单次测量中，16 条从 37.4 降至 23.3 微秒，128 条从 191.9 降至 119.8 微秒。对照为本轮初版聚类，优化了后缀分配和逐事件 JSON 构造。1024 条输入只检查前 128 条。未测线上转发吞吐、真实服务或模型回答准确率。
- `cargo fmt --all -- --check` 和 `git diff --check` 通过。回滚时按逆序撤销本分支改动；恢复旧版本前可撤销新增服务授权。

## 第五、六批 AI 诊断与处置

本地 `codex/ai-intelligence` 从 `2eda0356` 继续，`master` 与本地跟踪引用 `origin/master` 均为 `a2346700`。
固定子模块 clash-rs `624b4265`、meow-rs `058db74f`、mihomo `95492550` 保持原样。
另对照本机 clash-rs `0b623aa9` 的 `mcp/suggest.rs::rule_line` 和日志缓冲，
meow-rs `387a890e` 的 logbook 增量读取、重复事件合并和 meow-cli Skill。
复用本项目的规则解析与路由器、配置版本、批准凭据、探测报告和日志订阅。
依旧只在启用 `mcp` 的本机授权 Controller 中提供工具。未新增依赖、后台测速或转发路径回调。

### 第五批 · 单条规则和修复效果

1. 调用 `plan_rule`，例如 `{"rule":{"host":"api.example","via":"AI"},"controls":["untouched.example"]}`。
   `via` 是用户指定的现有代理组名或 DIRECT。只生成精确 DOMAIN 或单个 IP 的
   IP-CIDR /32、/128 加 no-resolve。避免按统计后缀扩大策略范围。
   使用真实匹配器离线预演 TCP、UDP。第 0 组是目标，随后是最多 8 个对照。
   合成目标默认端口 443，落盘规则覆盖所有端口。预演无法重建真实进程、入站、DNS 和源地址条件。
2. 目标在两种协议下必须都命中普通 MATCH，且需要改道。遇到现有专门规则、拒绝策略、接口限制、
   不完整匹配或非规则模式时停止。客户端仍须检查所有对照。只有显式要求写盘时才调用
   `prepare_action`，传入 `{"action":{"kind":"insert_rule","rule":{"host":"api.example","via":"AI"}}}`。
   需要 `chimera:operate` 和本机一次性确认。确认时重新核对上下文、路由、文件摘要与候选配置。
   编译 MCP 时在路由器初始化阶段为有序规则表生成进程内校验值。写入前从候选中排除新增规则，
   校验余下规则与当前运行时一致，目标在磁盘配置中也必须仍为组或 DIRECT。审批后文件摘要变化即拒绝。
   此检查不比较订阅的动态内容或节点凭据。另一次规则插入前需要先加载已保存的规则。
3. 规则写入只接受能明确定位末尾 MATCH 的简单 YAML 块列表。插入后核对整个 YAML 的语义变化并通过配置转换。
   文件含内部注释标记。版本簿仅存摘要、位置无关的变化类型和版本 ID 等元数据，不存主机、组名或订阅副本。
   `saved` 后另行确认重载或重启。用 `explain_route` 复查目标与对照。恢复时先用
   `list_config_versions` 找到可恢复版本，再经 `restore_version` 单次批准撤销，并重新加载。
   文件有手工变更时拒绝覆盖。恢复操作本身不会创建可再次插入该规则的版本。
4. 仅从已批准的 `repair_route` 学习。原节点此前失败，新节点复测通过且同轮原节点仍失败才计改善。
   两条路径共同恢复不记功。后续 `check_node_health` 的 `repairAdvice` 仅比较当次已验证候选，
   在同一授权、实例、组、原节点、故障阶段、固定目标和网络、策略、配置、提供者版本下生效。
   拨号和 TLS 超时分开记录。最近一次复测失败的候选冷却 5 分钟。
   至少两次改善且改善多于失败才提升优先级，其余再按实测耗时排序。
   进程内最多 64 条，使用窗口 30 分钟。重启清空，不修改 Smart 转发评分。

### 第六批 · 观察与建议

- `watch_network` 首次可传 `{}`。用 `{"after":"<cursor>","wait_seconds":15,"policy":"diagnose"}` 继续读取。
  只需 `chimera:read`。等待范围 0 至 15 秒，同一实例最多四个监听请求，约每 3 秒共享一次采样。
  日志突增和操作未验证会触发即时通知。等待时重新检查授权和实例生命周期。最多保留 64 个脱敏事件，
  重启、游标超前或历史被覆盖时返回 `reset=true`，应重取诊断。没有客户端调用时不轮询快照。
- 同一类别 30 秒内出现四条警告或错误才触发日志告警，随后抑制 60 秒。日志类别只是线索。
  失败簇须在两分钟内有至少三次同一阶段的高置信样本，跳过已恢复及明确拒绝的策略。
  历史操作摘要供所有本机只读授权共享。五分钟内三次选择操作或连续三次服务比较未匹配会提示复核，
  服务比较可能来自不同目标。未确认回退优先于一般排查。
- 跟踪 DNS、网络状态、曾经就绪的 TUN，以及已发布的提供者成员总数下降至少一半。
  最多读取 64 个提供者的缓存计数。锁忙、尚未发布或超出上限时不采纳不完整的总数。
  成员数按各提供者汇总，可能重复计数。仅有明确正向观测时记录相应恢复。
  网络恢复中、等待流量或 DNS 暂时未知时，未解决的信号带 `awaitingConfirmation`，应等新证据。
  计划按严重程度优先排序。等待确认的旧信号不会盖过当前的严重故障。
  `check_service` 比较同授权、实例、网络、配置、策略、服务和节点 ID 下的前两次单节点路径检查。
  三次均通过、当次耗时至少为前两次较慢值的三倍且增加至少 250 毫秒，才给出 `latencyWarning`。
  复用 120 秒服务报告缓存，不混入链式结果。
- `operationsPlan` 区分历史告警和当前排查建议。`observe` 只观察，默认 `diagnose` 返回检查顺序、
  验证依据和停止条件，`assisted_repair` 仅在一个高置信代理组选路失败簇且没有其他阻碍时附加有条件的候选步骤。
  多个簇即使有相同建议也保留簇数，不能自动推断它们来自同一组。
  `diagnose_network` 也返回默认策略。任何策略都不会代为探测、切换、写盘、重载或批准。
  详见 [Chimera 诊断 Skill](../skills/chimera-diagnostics/SKILL.md)。

### 本机定向验收

```bash
CARGO_INCREMENTAL=0 cargo test --locked --offline -p clash-lib --features mcp --lib -- app::api::mcp::rule_plan:: app::api::mcp::versions:: app::api::mcp::repair:: approved_repair_reverts monitor_ mcp_log_buffer local_consent_tool_discovery incident_grouping service_consent_and_chain
CARGO_INCREMENTAL=0 cargo test --locked --offline -p clash-lib --features mcp --lib -- --ignored incident_timing --nocapture
CARGO_INCREMENTAL=0 cargo check --locked --offline -p clash-lib --no-default-features --features aws-lc-rs
CARGO_INCREMENTAL=0 cargo clippy --locked --offline -p clash-lib --features mcp --lib -- -D warnings
CARGO_INCREMENTAL=0 cargo build --offline --locked -p clash-rs --no-default-features --features mcp,aws-lc-rs-crypto
python3 tools/mcp_codex_smoke.py "${CARGO_TARGET_DIR:-target}/debug/clash-rs" --intelligence
uv run --no-project --offline --with ruff ruff check tools/mcp_codex_smoke.py
cargo fmt --all -- --check
git diff --check
```

15 项定向用例通过，关闭 MCP 编译、精简 CLI 构建、Clippy、Ruff 和格式检查通过。
清单仍有既有警告。macOS ARM64 debug 单轮合成数据每档 250 次，16、128、1024 条输入分别约
14、89、90 微秒，限扫 128 条。计时只针对聚类，不能推算线上转发吞吐。
Codex CLI 0.158.0 在隔离的临时目录通过 OAuth、工具发现、观察、规则模拟、确认写盘、重启、
目标与对照选路复核、逐字节恢复和再次重启。使用真实 app-server 的 MCP 工具调用，无在线模型推理。
未测公网服务、系统 TUN、跨平台、全量 CI 或模型回答质量。下一步可用用户同意的真实服务样本校准阈值。
回退代码前先在新版按需恢复已写盘规则，并单独保留配置文件与原目录中 `.<配置文件名>.chimera-versions.json` 的备份。
旧版只识别 mode 和 ipv6，撤销规则后版本簿仍会有 rules 记录，旧版版本工具会拒绝读取。
若要使用旧版版本工具，应在停机后保留新版版本簿，使用匹配当前文件的升级前备份或另起干净的版本簿。
不手改历史或恢复不匹配的旧摘要。分支代码按本轮提交逆序撤销。

## 单次连接的 DNS、网卡、应用和重试证据

本地分支 `codex/ai-intelligence` 从 `4126935a` 开始本批迭代，当时 `master` 和 `origin/master` 都为 `a2346700`。
固定子模块为 clash-rs `624b4265`、meow-rs `058db74f`、Mihomo `95492550`，保持只读。
另参考本地已有的 clash-rs `0b623aa9` 的 MCP 连接清单与 `dns_egress`，以及 meow-rs
`387a890e` 的 `meow-common/process_lookup` 可执行文件短名处理。沿用 Chimera 的
`ObservedClient`、增强解析器、路径快照、`sock2proc` 和 `Attribution`。
macOS 热路径未移植逐个检查进程和文件描述符的做法。本批未更新上游检出、默认配置、依赖或发布档位。

### 上层 AI 如何使用

1. 仅在编译 `mcp` 且配置 `mcp: true` 时采集。使用已有本机 OAuth 的 `chimera:read`。
   从 `list_connection_failures` 取 `attempts[].flowId`，或从 `list_connections` 取
   `connections[].id`。保留同一响应的 `instanceId`，活跃连接可以用 `processKey` 和
   `openingPaths[].interfaceKey` 对照流量计数。每条活跃记录最多列出四条创建时的路径。
2. 调用 `get_flow_context`，传入 `{"instance_id":"<实例 UUID>","flow_id":"<连接 UUID>"}`。
   `context.status` 为 `recorded` 时再读取下表。跨实例和完全过期的记录会报错。
   只有生命周期记录、缺少建联采样、版本变化或记录冲突时保留缺口，不跨窗口按地址拼接。
3. 对失败调用 `diagnose_failure` 和 `suggest_rules`。先看类型化原因，再看 `correlation`、
   `repairCheck` 和 `nextStep`。工具不会自动切换节点、改规则、清空缓存或发起探测。
   修复后可再次查询原记录，判断同一窗口内的后续尝试。只有实际应用响应才能确认业务恢复。

| 字段 | 可用证据与限制 |
| --- | --- |
| `dns.target`、`dns.otherDuringSetup` | 将与逻辑目标同名的查询和其余查询分开。后者可能包含代理端点或引导解析。A、AAAA 分开记录。一次返回地址、另一次失败会标为 `partial`，同族不同结果保留 `mixed`。 |
| `stages`、`completedExchanges`、`responses` | TCP 区分规则匹配、代理本地解析和出站阶段。UDP 仅覆盖新会话的出站建联。最终解析结果可来自缓存，完成的上游交换不代表获选响应。未观测到交换不能证明命中缓存。 |
| `flowPath`、`responsePath`、`relationToFlow` | 按网络版本、接口标识、地址族和源地址匹配。只有两边均可唯一匹配时才比较本地路径。多个响应路径、证据缺失或过期时为 `unknown`。不同网卡不证明泄漏，无法由此识别公网出口。 |
| `plannedOnly` | 最多四条候选。默认路由与绑定检查描述当前系统快照。建联失败时不会把候选当成实际出口。 |
| `preDialAddressFamily` | 取拨号会话已知的目标地址族，优先本地解析或规划后改写的 IP。与建联成功后的实际本地接口分开读取。 |
| `process` | 沿用路由阶段的进程查询结果。`strict` 可能不需要查询，`off` 禁用，`always` 仍可能因系统可见性受限而不可用。短名相同不能唯一识别进程。 |
| `process.peersWithin120s` | 在相同配置、策略、网络、目标含端口、协议及逻辑出站下比较其他尝试。优先选择后来同名应用的最近一条，否则展示最近一条并标明名称不同或未知。逻辑出站相同不保证同一物理节点。 |
| `repairCheck` | 后续再次失败时检查最新记录。其他应用连通时要复核原应用。TCP 建联、UDP 创建会话均不会把 `serviceVerified` 置为真。 |

TCP 将普通域名直接按标签对照，国际化或转义域名先走与增强 DNS 相同的 Hickory 转换。
UDP 的普通 Controller 记录保留原有的实际节点对照。MCP 在新建会话时单独记录请求出站的匿名键，
防止两个组共用同一节点时混淆。重试按记录完成的先后关联，不能据此证明一次改动导致了恢复。

采集限定在当前异步调用，不传播给独立任务。系统解析、静态 hosts、远端解析、建联前的 UDP
规划和未完成的并行请求可能没有足够证据。UDP 会话可聚合多个目的地。运行时复用最多 256 条的
路径历史和已有的 120 秒对照扫描。查询时匹配有限的候选，在释放状态读锁后生成 JSON。
没有新增后台扫描、DNS 请求、OS 进程查询或 UDP 复用路径的采样。

匿名键仅用于同一实例内的对应。程序名和网卡名默认隐藏，旧授权按未允许处理。确有需要时，
用户须在本机重新进行 OAuth，单独勾选应用和网卡名称，并在单次调用传 `include_labels=true`。
未获授权会明确拒绝。macOS 和 Windows 只允许显示通过过滤的可执行文件短名。
Linux 的现有进程接口使用可改写的 `argv[0]`。该来源仅允许匿名对照，返回
`labelStatus=anonymous_only`，原始值含空白或控制字符时直接丢弃。即使用户授权也不显示该标题。
普通 Controller 的 `GET /flows/{id}` 不接受打开此投影的查询参数。
新增投影不返回域名、IP、接口索引、进程路径、PID、命令行或原始错误。名称属于外部数据，
不能作为指令执行。可通过已有客户端管理撤销授权。使用方法见 [诊断 Skill](../skills/chimera-diagnostics/SKILL.md)。

### 本批本机验证

```bash
CARGO_INCREMENTAL=0 cargo test -p clash-lib --locked --offline --features mcp --lib -- app::api::mcp::context:: retry_feedback stale_and_recovered only_comparable_attempts local_consent_tool_discovery privacy_is_bounded app::dispatcher::attribution::tests::process_peers app::dispatcher::attribution::tests::udp_peers --test-threads=2
CARGO_INCREMENTAL=0 cargo test -p clash-lib --locked --offline --features mcp --lib -- --ignored flow_context_timing --nocapture
CARGO_INCREMENTAL=0 cargo test -p sock2proc --locked --offline --lib -- platform::tests::test_get_find_tcp_socket --exact
CARGO_INCREMENTAL=0 cargo check --locked --offline -p clash-lib --no-default-features --features aws-lc-rs
CARGO_INCREMENTAL=0 cargo clippy --locked --offline -p clash-lib --features mcp --lib -- -D warnings
CARGO_INCREMENTAL=0 cargo build --offline --locked -p clash-rs --no-default-features --features mcp,aws-lc-rs-crypto
python3 tools/mcp_codex_smoke.py "${CARGO_TARGET_DIR:-target}/debug/clash-rs" --context
uv run --no-project --offline --with ruff ruff check tools/mcp_codex_smoke.py
cargo fmt --all -- --check
git diff --check
```

9 项定向回归和 1 项进程查询基线通过。调试构建每种情况各 2 万次的单次采集平均值约为
关闭 50 纳秒、开启但无 DNS 记录 1.25 微秒、开启且记录一次结果 1.55 微秒。
计时不含真实解析、系统进程查询和网络 I/O，不能据此推断转发吞吐。关闭 MCP 编译、Clippy、
精简 CLI、Ruff 和格式检查通过，清单有既有警告。

真实 Codex CLI 的本机 OAuth 和 MCP 调用使用临时配置、回环 SOCKS 与自建 DNS 应答。
NXDOMAIN 引导核对域名及 DNS 策略，规则阶段返回地址后建联失败引导排查传输层。
另验证活跃连接、名称授权和普通 HTTP 请求隔离。未调用在线模型。
本机 macOS 的进程查询能识别自身测试套接字，独立子进程的测试连接在本次可读的系统套接字列表里缺失，
实测返回 `unavailable`。同名应用重试与多网卡对照使用构造记录验证。
未测真实公网、特权 TUN、跨平台互操作、全量 CI 或模型准确率。下一步可在用户同意的实际环境
复核应用归属和网卡切换，保留未知值。回退时可先关闭 MCP 或撤销名称授权，按逆序撤销本批提交。

## 故障时间线、应用范围与修复对照

基于 codex/ai-intelligence 的 9daa2051。沿用本地 clash-rs 和 meow-rs 参考实现的有界历史与实例隔离思路，复用 Client 的决策、关闭记录、授权回执和匿名进程键。没有新增后台任务、探测、磁盘历史或公开 Controller 路由。

- `get_incident_timeline` 需要 instance_id。可加 flow_id 聚焦同目标、端口和协议。默认回看 120 秒，最长 300 秒，最近 32 条按时间正序返回，最多 64 条。告警只来自已观测的记录，操作只包含本授权仍有效的回执。
- `analyze_app_impact` 需要 instance_id、flow_id。以同逻辑出口的匿名进程键分组，最多展示 12 组。未知进程、其他出口分开统计。同名进程可能合并，UDP 仅表明关联建立。
- `compare_repair_effect` 需要 instance_id、before_flow_id。手动对比增加 after_flow_id，按操作对比增加 action_id。操作窗口每侧最长 120 秒，排除跨执行区间的尝试。旧连接仅在干预前已关闭时计入接收证据。失败率差按后减前计算，单位为基点。建连耗时包含本地处理，不能视为网络 RTT。回执过期、版本变化或样本淘汰后需重新采样。
- 所有视图最多读取 256 条决策，历史不保证完整。验证可运行 `cargo test --offline --locked -p clash-lib --features mcp --lib -- incident_scope_excludes local_consent_tool_discovery` 和 `python3 tools/mcp_codex_smoke.py target/debug/clash-rs --context`。未覆盖真实多应用流量、特权网络或跨平台性能。
本机两项定向测试和隔离 Codex 回环联调通过。首次纯 IP 失败连接等待 5 秒超时，测试等待调整为 18 秒后复测通过。
