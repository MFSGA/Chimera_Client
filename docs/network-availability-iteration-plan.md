# 主机网络变化后的可用性迭代计划

## 全局 IPv6 开关（2026-11-08）

- 根配置 `ipv6` 现在是运行时的全局 IPv6 能力开关：启用时代理流量、解析和 socket 可以使用 IPv6；禁用时 IPv6 字面量节点、AnyTLS fallback、监听地址、DNS IPv6 nameserver/listener、IPv6 hosts、fake-IP/DNS IPv6 选项及 TUN IPv6 路由会在配置加载时明确拒绝。
- `dns.ipv6` 仍独立控制向 DNS 客户端提供 AAAA 答案；有效 AAAA 策略同时要求根 `ipv6: true` 和 `dns.ipv6: true`。根开关关闭时，域名节点仍可配置，运行时只采用 IPv4 解析结果；域名没有 A 记录时返回可诊断错误。配置加载不提前查询域名，因为其答案会随 DNS 和网络变化。
- 根 `ipv6: true` 且启用 TUN 时，必须同时配置 `tun.ipv6: true`（或等效 `gateway-v6`）；IPv4-only TUN 不能承载全局 IPv6。默认值保持现状，不因添加开关而改变既有配置的默认行为。
- Controller 修改开关或监听绑定时，会拒绝关闭全局 IPv6 后仍保留 IPv6 入站、DNS 或 Controller 监听；PATCH 请求与 TCP Controller listener 建立共用互斥锁串行化，辅助 DNS resolver 也同步开关。`external-controller` 使用主机名时在监听绑定阶段解析地址；根 `ipv6: false` 会过滤 IPv6 候选，PATCH 则读取实际绑定的地址族，避免主机名绕过保护。可在同一次 PATCH 中将入站绑定切到 IPv4 再关闭开关。若 DNS 或 Controller listener 仍绑定 IPv6，需先通过配置重载将其改为 IPv4。AnyTLS fallback 与 XHTTP 独立上传/下载端点在运行时按同一开关筛选地址，并在没有 IPv4 地址时给出诊断错误。
- 运行中切换开关会影响后续解析和拨号；不会强制断开已有连接，也不保证取消已经进入 socket 建立阶段的在途拨号。应用启动/配置重载时开关固定，不存在此热切换窗口。
- 验证：Windows 主机 `cargo test -p clash-lib --lib ipv6_ -- --nocapture` 为 48 passed；`cargo test -p clash-lib --lib --features "anytls aws-lc-rs" ipv6_ -- --nocapture` 为 50 passed；`cargo test -p clash-lib --lib --no-default-features --features "xhttp-h3 aws-lc-rs" xhttp_ -- --nocapture --test-threads=1` 为 104 passed。Controller 主机名绑定过滤回归 1 passed，API runner 测试 8 passed，配置 PATCH 测试 4 passed；默认和无默认 feature 的 `clash-lib` 检查、`standard aws-lc-rs` feature 的 `clash-rs` 检查、`cargo fmt --all -- --check` 和 `git diff --check` 均通过。macOS、Linux、Android 目标尚未执行构建或实机运行验证；跨平台 socket 修改需要在对应平台继续验证。

日期：2026-10-30。状态：B0–B6 已完成代码级与受控回归；B7 已接入代理端点 TCP/UDP、DNS socket 路径、多个代理协议的路径健康证据及连接池网络代际/PathId 管理，但远端代理互操作与完整 pooled transport 行为仍待验收。本轮以本机 SOCKS5、in-process Shadowsocks、TLS Trojan、AnyTLS 与 VLESS 服务端验证真实握手、应用请求/响应、回退获胜 PathId 及端点/目标健康证据关联。Hysteria2 QUIC/端口跳跃沿用 connector 选定路径；Relay 首跳 PathId 与活动/关闭 Flow 的本机 `networkPaths` 观测已接入，不代表代理服务器之后的远端转发路径。B8 的 DIRECT 与代理端点 TCP 有界多路径调度代码已接入；loopback 测试验证了首选源地址不匹配后的候选回退。B9 被动恢复防抖代码已完成。B10 Explain 覆盖 TCP/UDP 路径决策、拨号结果、旧网络结果丢弃与配置 reload 版本差异；运行时偏好/临时覆写 API、本机 UDP 恢复、Explain 记录单调时钟过期及过期查询处理已有定向回归；UDP 路径规划失败的缓存现保留完整结构化诊断上下文，并能识别网络/策略版本变化后作废的决策；规则要求的网卡无法解析时，TCP/UDP 也会生成 Explain 失败记录；出站查找、代理组选择和连接池就绪失败现在也会记录 Explain，并标记版本变化期间过期的结果。其他代理路径 Explain 与完整 API 面仍待补充验证。默认 `clash-lib` 单元测试为 977 通过、12 忽略；全 Rust feature 单元测试最近一次为 1164 通过、11 忽略；Dashboard 外全 feature Clippy、格式与 diff 检查通过。Linux 快照与路径绑定观察尚未在 Linux 上验证；Windows IP Helper 自动观察代码已实现，但尚未完成完整 Windows target 构建、live snapshot 或实机换网验收。B11 的物理双网卡切换、route-all、休眠、资源趋势及恢复时间预算仍待专用环境验收。

用户确认的目标：主机切换网卡或网络后，自动恢复新连接；已有连接尽力恢复，无法恢复时明确结束。典型场景包括 Wi-Fi ↔ 有线、同一网卡换 Wi-Fi/DHCP 地址、断网重连和休眠唤醒。服务恢复无需用户重启 Chimera、重新加载配置或手动调用 reset。

现有恢复链路作为后续路径调度的基础，不以完整 Core Domain / RouteEngine 重构为前置工作。原完整重构计划继续暂缓；按当前 macOS 环境逐步验证，平台适配和验证状态分别记录。

## 当前执行计划：Flow、多网卡与双栈（2026-10-02 修订）

本节是当前实施队列；下方 A0–A4 及状态机章节保留为历史基线、已完成证据与未完成验收，不再以其中“下一最小步骤”决定代码执行顺序。原用户目标继续有效：**在用户允许的路径内最大限度恢复新连接；已有连接尽力保留，无法恢复时明确结束。**

设计参考：[Flow、多网卡与双栈设计指南](/Users/adam/Downloads/Chimera_Client_Flow_MultiNIC_DualStack_Rust_Design_Guide_zh.md)。该文档提供设计建议；实施范围由用户关于网络切换可用性、状态机观测和“继续代码直到计划完成”的请求，以及本计划的切片门槛决定。文档中的命令、API 和参数不会自动改变默认行为，也不授权运行主机网络实验、提交或发布。

### 现状与设计之间的差距

| 当前工作区能力 | 与指南的差距 / 迁移方式 |
| --- | --- |
| `Session`、Dispatcher、StatisticsManager 已承载会话与统计 | 不另起全局 Flow 单例；以轻量适配建立只保存事实的 `FlowContext` 和独立决策记录，不携带 Router/Resolver 服务对象 |
| `/flows` 按目标/端口/协议聚合统计 | 不等同于逐会话 FlowRegistry；复用 tracker 身份，明确统计聚合与路径决策查询的关系，保留现有 API |
| UDP 每包路由，NAT socket 按 outbound + client source 复用 | 逻辑 UDP Flow 按入站、源、原始目标和必要身份隔离；决策缓存与 NAT socket 所有权分开，保留 full-cone、多目标及多客户端语义 |
| macOS `NetworkPath` 记录 v4/v6 主路径，其他接口是变化指纹 | 尚非全部网卡 × 地址族候选；补实际地址、接口种类和可路由证据，不能将“接口存在”当作可达路径 |
| typed RuntimeStatus、版本防护、组件 reset 报告与有限真实响应证据 | 尚无逐 Path/目的地健康、policyVersion、路径选择/拒绝理由、持续任务健康；现有 trafficVerified 不能直接升级成路径全局健康 |
| 网络观察与恢复串行，实际接口/mark/TUN 为租约保护的进程级变量 | 先独立观察和提交前版本复核；逐步让每次 dial 使用不可变路径选择，不绕过租约或一次重写全部全局变量 |
| 默认出口恢复、UDP 退休、DNS/协议池 reset 与 TUN 防回环已实现 | 保留并接入新模型；不重复做同一轮 reset，不先启动完整 Router/Core 重构 |

### 冻结的行为契约

1. **Route 与 Path 分离。** Router 决定 DIRECT/代理/REJECT；PathScheduler 决定承载 socket 的接口、源地址和地址族。代理连接的目的地是代理端点；经代理访问的最终网站失败不能直接证明承载路径或代理端点不可用。
2. **事实、意图、决策、执行和证据分离。** FlowContext 保存会话事实；ResolutionResult、RouteDecision、PathPlan、ExecutionResult 分别输出；应用生命周期、任务健康、路径健康和目的地健康分别呈现。
3. **硬约束先过滤。** Preference 允许降级，Require 不允许越界。显式接口和现有 IPv6 开关继续约束候选；偏好列表不是允许列表。合法候选为空则明确失败并记录全部拒绝原因。运行时命令可显式更新意图，但不能由健康优化自行覆盖约束。
4. **默认兼容。** 现阶段保留现有系统选路。指南的 Ethernet IPv4 → Wi-Fi IPv4 → Ethernet IPv6 → Wi-Fi IPv6 作为新策略的可选示例与单元测试输入；不因本次调整计划就认定用户要求换默认。未列出的 VPN/Other 候选按明确、可解释的补全规则处理，禁止通过枚举排序或模糊权重偷偷决定。
5. **版本分别表示。** 保留 configVersion、networkVersion、operationId；新增 policyVersion。环境观测、已应用环境和操作编号不能混为同一个 generation。路径身份包含接口重建/地址变化语义；缓存、池和异步完成结果携带相关版本，配置回滚或失败的 policy 更新不提升已提交版本。
6. **旧 Flow 不被强行迁移。** 偏好更新默认只影响新 Flow；普通 TCP 不重放应用数据、不承诺无缝迁移。已失效 UDP 可按新环境重建，但必须保持响应归属；只退休失效路径关联的资源，初期仍可复用已有保守 reset 并记录其范围。
7. **DNS 路径独立。** 保留 nameserver/policy/direct、bootstrap、防递归和 fake-IP 映射；企业/VPN DNS 不被业务 Flow 偏好隐式改路。首版仅全局策略，不加应用级覆盖、Agent 自动改策略、QUIC/MPTCP 迁移或新 crate。

### 实施顺序与每步门槛

每次选择一个可独立验证的切片；所列文件为现有入口，新文件按职责需要建立，不按指南目录一次搬迁。B0–B6 已完成代码级与受控回归；B7 仍有未完成子项，B8–B10 已完成各自当前明确范围内的代码切片，B11 需要专用运行环境。

| 切片 | 工作范围与入口 | 完成门槛 |
| --- | --- | --- |
| B0 恢复期间持续观察 | `app/network.rs`、`lib.rs`：独立可取消采样，watch 只保留最新快照，恢复提交前复核；最多两轮实际恢复，持续变化后明确 degraded 并退避 | A→B 未结束又到 C 时拒绝 B 成功并恢复 C；持续抖动有界；采样错误可见；sampler 随 shutdown 取消。reload/shutdown 场景和真实 macOS 采样仍待实机验收 |
| B1 长驻任务监督（已完成） | `lib.rs`、inbound/DNS/TUN/API runner 与 `runtime_state.rs`：报告 readiness、存活、退出和错误；必要/可选组件明确区分；不自动无限重启 | readiness 有界；任务异常在 `/runtime` 可见并使总健康降级；控制循环返回或 panic 都进入错误路径而不让顶层永久等待；可回收的 API、数据面和采样任务停止并 join |
| B2 最小 Flow / Path / Intent 模型（已完成） | `app/flow.rs`、Dispatcher/tracker：只读适配 FlowId/FlowContext、path 身份、family/kind、policy snapshot、plan/decision 类型 | TCP 原始入站目标、逻辑目标、解析地址及身份分别保留；UDP 聚合 tracker 不冒充单目标 Flow；模型不依赖运行时服务；未启用 scheduler 时现有路由、DNS 时机及 API 行为不变 |
| B3 环境与候选观察（已完成） | macOS `networksetup` / SystemConfiguration、`app/network`、`socket_helpers`：观测每个接口地址族、系统主路由证据与真实本地绑定能力，候选只读输出 | Ethernet/Wi-Fi 同时在线、双栈拆分、同接口换地址、IPv6 scope、VPN 和接口重建均有受控用例；排除自身 TUN 回流，未知种类不猜成 Ethernet；其他平台能力明确 |
| B4 策略编译与影子决策（已完成） | 纯候选过滤/显式排序、immutable intent、PathPlan、CandidateRejection；影子计算复用实际路由结果 | Require Ethernet/IPv4 无满足项必失败；偏好仅列 v4 不禁 v6；偏好顺序与源地址身份可测试；决策记录 route/rule、拒绝理由和 `shadowOnly`，不改变 socket。实际 socket 路径统一回报由 B5/B7 接入 |
| B5 非 TUN DIRECT 新 Flow 接入（已完成） | TCP 按解析地址族选路；UDP literal 或可解析域名按真实地址族选路，逐 Flow 决策缓存，NAT socket 按 `NetworkPathId` 隔离 | 实际 source/interface 绑定与决策一致；硬约束失败明确结束 TCP/UDP；fake-IP 不作为远端地址或族提示；同目标复用决策、不同目标/身份隔离；旧网络代际 socket 退休；多目标/多客户端响应归属保持。活动 TUN 仍沿用当前防回环 socket 保护 |
| B6 非 TUN DIRECT 健康证据（已完成） | TCP、literal/resolved-domain UDP 和 DNS direct 响应/发送错误接入独立健康记录；API 输出有界状态，不改变选路 | 单目标拒绝/超时不判死路径；不同主机网络错误升级；UDP 响应归回实际远端目标；DNS 成功证据绑定上游 PathId；旧版本/重载事件拒绝 |
| B7 代理 / DNS / 池接入（进行中） | 代理端点与最终目标、DNS 独立意图；接入实际 socket 路径；给可复用连接记录实际 path/network 代际 | 已实现非 TUN 代理端点 TCP/UDP 与 DNS direct socket 路径选择、DNS 响应健康证据、VLESS/Trojan/AnyTLS/SOCKS/Shadowsocks TCP 最终目标响应路径证据、gRPC/XHTTP H2/H3 按 PathId 选择性退休、Hysteria2 普通及 Salamander QUIC connector 路径、端口跳跃沿用 connector 并固定到初始 PathId、代理端点 UDP 与 Hysteria2 UDP 最终目标响应证据、Relay 首跳 TCP/UDP 本机 PathId 传递，以及活动/关闭 Flow 的 `/flows` `networkPaths` 字段；该字段不代表代理服务器之后的远端转发 NIC。本地 SOCKS5 出站 UDP 现有真实 UDP ASSOCIATE、loopback 上游转发与响应闭环回归；SOCKS5、in-process Shadowsocks、TLS Trojan、AnyTLS UoT 与 VLESS TLS 服务端现覆盖握手、应用请求/响应、获胜 PathId 及相应 TCP/UDP 健康证据关联；Hysteria2 端口跳跃现有多轮 fake-socket 状态机与取消单测。其他代理远端互操作、端口跳跃真实服务端互操作与完整 pooled transport 行为仍待验证 |
| B8 有界多路径尝试（代码已接入；DIRECT 调度与代理端点源地址不匹配后的候选回退已受控验证） | 有界 AttemptBudget、错峰启动、单 winner、取消与清理；只竞速代理端点 TCP 建连，协议握手不跨连接重放 | DIRECT 与代理端点 DNS+拨号总预算均为 5 秒、最多 3 次/并发 2、120ms hedge，快速失败立即推进；代理端点计划最多纳入 3 个 DNS 地址，跨地址族与候选 PathId 轮次调度；Preference 保留一个 system-route 回退名额，Require 不回退；旧 networkVersion 完成的 socket 丢弃；失败 socket future 随 winner 取消；不竞速 UDP 业务包或重放应用数据。本轮 loopback 验证源地址不匹配后经 SOCKS5 握手和请求/响应成功回退；代理服务器互操作、连接池与其他网络拓扑仍待验证 |
| B9 首选恢复与防抖（被动证据范围已完成） | cooldown、真实流量响应和稳定窗口；只改变新 Flow 候选可用性 | 冷却期排除不可用路径；恢复至少 3 次真实响应且跨越 15 秒；单次成功不恢复；不发送面向猜测目标的合成探测。主动探测与 minimum-dwell 校准不在当前实现范围 |
| B10 运行时意图与 Explain API（偏好 API、本机 UDP 恢复、成功 UDP/TCP 代理连接、SOCKS 握手失败及 flowId 错误状态均有定向验证，其余范围继续补验） | 基于现有鉴权开放偏好更新、effective-paths 和 decision 查询；临时覆盖使用单调时钟及 TTL | 偏好更新校验后在 RuntimeStatus 锁内原子替换并增加 `policyVersion`；临时覆盖到期恢复基础偏好；Explain 记录有界并覆盖 TCP/UDP 路径规划失败、DIRECT/PROXY 拨号成功与失败、旧网络代次结果丢弃；记录候选 PathId、策略拒绝原因、版本和操作编号；成功 UDP 关联的 `flowId` 出现在 `/flows.flowIds`，可查询 `/runtime/network/path-decision/{flowId}`；SOCKS5 出站 UDP 已验证上游转发成功后同一 Flow 的 Explain 列表和详情一致；记录连接完成时发现的 reload 版本差异，`/runtime/network/path-decisions` 可列出近期结果。Explain 记录 TTL 使用单调时钟，避免系统墙钟调整延长或缩短保留期。物理代理端点 TCP/UDP 拨号错误以结构化 `io::Error` 来源保留候选、实际尝试 PathId 与策略/健康拒绝原因，Dispatcher 将其写入 Explain；UDP DIRECT 路径规划失败的每 Flow 缓存现保留错误种类、版本、候选 PathId 和拒绝原因，重复数据报命中缓存后 Explain 不再丢失这些上下文；协议 TLS/认证阶段错误仍保持现有错误边界，不伪称已逐协议分类。偏好更新/临时覆写、有效路径查询、本机 UDP 恢复、成功 DIRECT TCP/UDP、SOCKS5 多跳 TCP、Shadowsocks TCP/UDP、AnyTLS TCP/UDP、Trojan TCP/UDP、VLESS TLS TCP/UDP、生产 `ApiRunner` listener 的 Explain 列表无 token 请求返回 401 且该路由 CORS 预检返回允许头、SOCKS 握手失败详情及格式错误 `flowId` 返回 400、未知 `flowId` 返回 404、过期 Explain 的真实 TCP listener + 认证路由测试（未认证为 401、认证后列表排除且详情为 404，并复用生产公共 HTTP/CORS/追踪层）均已有定向回归；代理端点 TCP 拒绝用例另验证结构化候选及实际尝试 PathId；真实 `ApiRunner` listener 现已覆盖成功启动时 readiness、普通路径到 `/ws/...` 的 URI 改写、查询 token 鉴权及关闭后的 listener 回收；非 loopback 的 secret/CORS 策略现有纯函数单测覆盖拒绝与允许分支，现又覆盖启动时 readiness 错误传播和 API listener 清理；集成测试短暂绑定 `0.0.0.0`，在 `axum::serve` 前拒绝，尚未验证有效配置下真实非 loopback API 服务；其他代理协议路径 Explain 和跨平台行为仍待验证 |
B10 Explain 现为 TCP/UDP 决策记录提供可选的逻辑目标地址，并在 Network 详情展开时显示；旧记录没有目标字段时仍兼容。目标地址来自连接会话，不表示代理端后的物理转发目标或可达性证明。本机回环 DIRECT TCP 成功和拨号拒绝回归均校验列表与单条详情中的目标值；Dashboard loopback mock 交互已确认失败记录展开后显示目标地址。该覆盖不代表其他代理协议、真实网络错误或换网行为均已验证。

| B11 实机与平台验收 | 保留 A4 的专用双网卡验证；DIRECT/代理/DNS、双栈/TUN、资源趋势与时间预算 | 不使用 reset 的物理切换、DHCP、离线/唤醒和抖动有真实响应证据；20 轮资源回收可核查；macOS/Linux/Windows 各自记录编译、受控测试与实机结果 |

依赖：B0 → B1 → B2 → B3 → B4 → B5 → B6；B7 的协议/池子切片继续推进，B8 DIRECT TCP 已基于 B5 的 PathPlan 独立验证，B9 消费 B6 的真实流量健康证据，B10 读取并更新运行时 PathIntent；它们不表示 B7 全部已完成。B11 依赖可达的专用多网卡环境。不得把未验证前置标成完成。可取得专用硬件时，既有 A4 基线验收提前运行，不必等 B11；它不能替代新 scheduler 的实机验收。

### B11 验证安排（计划，尚未执行）

本计划不在当前 Mac 上安装或启动 Linux 虚拟机，也不改动宿主机网络。后续 Linux 测试使用专用 Linux 主机或一次性虚拟机；每轮记录代码提交、内核版本、网络拓扑、配置摘要和完整测试命令，不复制生产凭据、`config-prod.yaml`、缓存或数据库。

| 阶段 | 环境与操作 | 通过条件 / 证据 |
| --- | --- | --- |
| V0 环境准备 | 确认隔离 Linux 环境支持 network namespace、veth、`iproute2` 与 `CAP_NET_ADMIN`；在干净检出中构建，测试流量只留在隔离网络 | `uname -a`、`ip -details link`、路由表、代码基线和配置摘要归档；确认不会改宿主机接口或默认路由 |
| V1 Linux 当前能力基线 | 在 Linux 上编译并运行最小配置，查询 `/network`；本分支已接入 Linux 快照代码，源代码预期报告自动观察支持，但结果尚未验证 | 确认实际启动可采样接口、IPv4/IPv6 地址、main-table 默认路由及可绑定候选；编译失败、快照失败或 API 与观测不一致均退回修复，不进入 V3 |
| V2 网络观察能力门槛 | Linux rtnetlink observer、默认路由签名、DNS 可见配置签名和本地绑定探测代码已加入；本机可运行的平台无关单测已通过，Linux 专属解析与链路变化验证尚未执行 | 链路/地址/默认路由改变可生成新 network generation，重复快照不重复 reset，shutdown/reload 可取消采样；非 Wi-Fi 接口保持 `unknown`，避免把 sysfs 设备猜成 Ethernet；策略路由表、内核 multipath 和 systemd-resolved 后端差异须记录限制或另行补齐。通过前不进入 V3 |
| V3 双虚拟路径切换 | 在 namespace 中建立 client、两条独立 gateway 路径和同一测试服务；按顺序执行 A 链路 down/up、A 地址/DHCP 替换、默认路由变化、短暂断网和抖动。每种变化至少 20 轮，记录新 TCP、UDP、DNS 与配置的代理协议结果 | 不调用 `/network/reset`；新连接在路径失效后自动选择合格路径，硬接口/地址族约束仍生效；旧 TCP 不重放应用数据，能存活的流继续运行，传输失败或空闲超时后进入 terminal 状态；检查 `/flows?include_closed=true` 聚合字段 `endReasons`，TCP 仅在网络代次变化与传输错误同时出现时计入 `networkChanged`，UDP 旧 association 因代次切换退休时计入 `networkChanged`，API 主动关闭计入 `controllerRequested`；分别报告检测、资源恢复、新拨号、旧流结束的 P50/P95/max 与失败轮次 |
| V4 真实平台验收 | 有专用双网卡设备后分别在目标平台执行 Wi-Fi/有线切换、DHCP、断网重连、睡眠唤醒和 TUN 场景；Linux namespace 结果不替代 macOS SystemConfiguration、真实驱动或物理 TUN 验证 | 平台、场景和结果分别登记；保留旧 TCP、真实 DNS/HTTP/代理响应以及 socket/任务资源计数；稳定重复后再校准并批准恢复时限 |

阶段顺序是 V0 → V1 → V2 → V3 → V4。Linux 观察代码已开始实现，但 V1/V2 通过前不把 Linux 自动恢复标为完成；不能用 `ip link` 成功切换代替产品观察能力。Linux 虚拟网络结果也不能替代专用 macOS 双网卡验收。

### 代码与验证增量（2026-10-08）

- Linux observer 代码与解析单测已写入 `app/network.rs`，包含 main-table unicast 默认路由和最小 metric 选择、ECMP 歧义保留、DNS 可见配置签名、链路 down 不被本地 bind 成功掩盖。当前主机为 macOS；Linux 专属解析分支、rtnetlink 实际事件和 namespace 换网仍须在 V0–V3 环境验证。
- TCP 关闭历史新增 `endReason`，`/flows` 聚合为 `endReasons` 计数。dispatcher 在流建立时保存 network generation；传输异常结束时若观察到 generation 已变化，标记为 `networkChanged`。该字段只表达同时发生的诊断证据，不断言网络变化是唯一原因；半关闭后由 inactivity guard 结束也会单独报告 `idleTimeout`。UDP association 的 session map 保留追踪器句柄，在网络代次切换退休或拒绝过时代次的延迟拨号时标记 `networkChanged`，idle 清理时标记 `idleTimeout`。
- Controller 单条/全部主动关闭会进入关闭历史，标记 `controllerRequested`。关闭原因、idle-timeout、历史记录和 API 聚合的回归用例已在全量库单测中执行并通过；Linux-only 结果仍须在 V1 环境取得。
- UDP association 的网络代次退休与空闲过期现在分别写入追踪器的 `networkChanged` / `idleTimeout` 终态。代次切换退休、过时代次拨号拒绝、空闲过期均有定向用例；回环网络恢复集成测试检查 `/flows.endReasons.networkChanged` 与 flow/decision ID 关联，已通过。
- Relay 首跳 connector 现在复用 OutboundManager 提供的网络观察源；DIRECT、常用代理 TCP/UDP、Hysteria2 与 XHTTP HTTP/3 传输会把连接时实际拿到的本机 `NetworkPathId` 留在 stream/datagram 链中，代理链包装器继续传递该身份。tracker、关闭历史和 `/flows` 聚合提供可选 `networkPaths`，不把远端代理服务器的转发接口伪装成本机事实。
- 代理端点 TCP dial 改为有界调度：最多 3 个 DNS 地址/PathId 尝试、最多 2 个并发、120ms hedge、5 秒含 DNS 的总预算；Preference 保留 system-route 回退，Require 不回退；完成时再次核对 networkVersion。物理 endpoint dial 错误保留候选、实际尝试路径和拒绝原因，便于 Explain 关联。这里只在原始 TCP socket 层竞速，不会重放或并发执行 TLS/代理认证握手。
- TCP/UDP 代理 endpoint 物理 socket 拨号错误通过类型化 `io::Error` 来源携带候选路径、实际尝试路径和拒绝原因；TCP Dispatcher Explain 可查询到该信息，UDP 硬约束/尝试失败也可查询候选与拒绝原因。错误来源关联与路径调度单测已在全量库单测中执行并通过；TLS/代理认证失败继续遵循协议当前的错误边界。
- `/flows` 聚合记录现在包含可选 `flowIds`，让多个连接折叠在同一目标记录时仍能保留 tracker 身份。
- Explain API 记录 TCP/UDP 路径规划失败、DIRECT/PROXY 拨号结果和旧网络代次连接丢弃；决策携带编译阶段候选 PathId 与策略拒绝原因。物理代理端点错误保留候选、尝试与拒绝详情。成功 UDP 关联复用 tracker 的 `flowId`，可由 `/flows.flowIds` 关联到 path decision。全量库单测和回环集成用例已覆盖相关 ID、候选计划、硬接口 fail-closed 与 UDP 终态关联；后续 Linux/专用环境仍需覆盖真实多路径 bind、5 秒 deadline、hedge loser 取消和切网期间旧 socket 丢弃。协议 TLS/认证阶段错误仍沿现有错误边界，可能没有物理端点 PathId。

本轮实际验证如下：

```bash
cargo fmt --all -- --check
cargo check -p clash-lib --all-features --locked
cargo check -p clash-lib --no-default-features --locked
cargo check -p clash-lib --locked
cargo check -p clash-rs --locked
cargo test -p clash-lib --lib --all-features --locked
cargo test -p clash-lib --test api_tests --all-features --locked runtime_path_preference_updates_are_versioned_and_temporary -- --nocapture --test-threads=1
cargo test -p clash-lib --test direct_udp_integration_tests --all-features --locked network_recovery_replaces_udp_socket_without_restarting_inbound -- --nocapture --test-threads=1
git diff --check
```

结果：格式检查、core all-features/no-default/default 编译及 CLI 默认编译通过；库单测 831 passed、0 failed、12 ignored；运行时路径偏好 API 测试 1 passed，UDP 网络恢复集成用例 1 passed。测试只使用本地 Controller 和 UDP echo，没有切换宿主机网卡。以上不覆盖 Linux 专属解析、namespace 换网、真实双网卡和平台 TUN。

`app::network::tests::` 中的 Linux parser 用例必须在 Linux 目标执行；在 macOS 上过滤后零个测试运行不构成覆盖。之后再按 V0–V4 执行 namespace 与专用硬件验收。

V3 开始前先冻结测试的时间预算和终止状态定义；现有 2 秒检测、15 秒新连接、30 秒旧连接仍是待校准目标，不能预先当作通过标准或产品承诺。任何最终阈值都由测试结果与用户确认后写入验收标准。

B5 在执行前已检查 OS 明确不可用状态，B6 才加入被动健康推断。B4 影子观察仅为短期迁移验证，不新增 old/new Cargo feature；启用真实调度并完成对照后移除重复影子执行，保留可查询的最终决策。B10 写 API 最后开放，期间可用 fixture 注入 intent 测试，读侧解释记录随各步实现。

B5 的 UDP 决策缓存设容量与 idle TTL；明确 network/config/规则提供器版本、认证身份变化及失效后的重新决策规则，原始域名/fake-IP 与解析后的地址分别保存。偏好更新默认不打断仍有效的 UDP Flow；其路径失效或 Flow 超时重建时采用新策略。避免为了缓存规则把本可分开的目标或用户合并成一条 Flow。

B10 首版运行时覆盖不落盘，记录来源、创建/到期时间与生效版本；持久化另列后续需求。优先级为显式运行时命令、持久配置约束、偏好、健康优化、默认；命令只改变显式指定的维度，单纯改 preference 不解除已有 Require。重载时临时覆盖是否保留与配置约束冲突如何处理必须在 API 开放前冻结并测试，禁止默默放宽限制。

### 观测设计与验收证据

每个 PathSelected/SelectionFailed/Switch 记录 FlowId（适用时）、from/to、reason、trigger、config/network/policy/operation 版本、候选拒绝理由、时间和实际执行结果。先复用现有 tracing 与有界状态记录，确有多个消费方再抽事件通道；不为了图示先搭建通用 EventBus。

区分“新 Flow 改选路径”“UDP 失效后重建”和“协议实际迁移”，不把不同 Flow 的选择称作旧 TCP 切换。观察阶段为 Unknown/Available/Unavailable，真实响应作为带目标/路径/时间/版本的证据；unknown 不冒充 healthy。目的地、Flow 和事件记录限量、到期释放，API 沿用鉴权，日志不输出代理凭据或完整配置。

指南示例的 100ms hedge、1500ms total、3 次成功 + 15 秒稳定仅为待校准参数；原 2 秒检测/15 秒新连接/30 秒旧连接亦保留为待验收目标。预算要区分采样、资源恢复、DNS、连接和协议握手，不能将普通 connect 成功当作完整业务响应。

最低测试集包含：恢复期间连续新环境、控制任务退出、候选硬约束、偏好缺项、IPv4/IPv6 分离、UDP 决策缓存隔离、路径实际绑定、目的地失败隔离、旧版本健康/池结果拒绝、winner 取消、无业务数据重复、防抖、policy 更新/到期/重载与真实响应。

每步先跑实际影响的 package/feature 与非零定向测试，保留第 5 节相关集成入口；新增用例后记录完整命令和数量。涉及公共 socket/跨组件接口时扩大到默认核心/CLI、支持的最小组合、协议组合及受支持平台检查。精简 feature 的现有失败继续记录，不用启用无关 feature 掩盖。真实网络/TUN 测试仅在明确的隔离或专用环境运行。

### B1 实施与本轮验证（2026-10-02）

- `/runtime` 和 `/network` 的快照新增 `application.health` 与固定组件状态列表：`control`、`api`、`dns`、`inbound`、`tun` 可呈现 `starting`、`ready`、`notConfigured`、`failed`、`stopped`，并给出 `required`。控制循环始终为必要任务；其余组件在配置启用时必要、未配置时标为可选。故障保留受控错误文本和状态变更时间。控制循环每两秒巡检已启动的长驻 listener，异常退出记录日志并将整体健康降为 `degraded`，不做自动无限重启。
- API、DNS、TUN、inbound readiness 等待上限为 30 秒；inbound 启动协调任务现在有句柄并可取消/join。启动失败会记录具体组件；reload 成功或回滚成功后刷新活动组件状态。
- 顶层同时等待关闭信号与控制任务退出。控制循环正常关停和返回错误都统一取消并 join API、DNS、TUN、inbound；panic 会转成错误后执行同一收尾路径。网络 sampler 仍随根取消 token 结束。新增可控测试覆盖控制任务提前结束、取消、panic，以及组件失败导致状态降级；已有 DNS bind failure 和 inbound fail-fast 测试继续验证错误分支。
- `/runtime` 的 DIRECT UDP 集成断言 `control`、`api`、`inbound` 为 `ready` 且应用健康为 `healthy`。没有执行真实 DNS/TUN 故障注入或系统接口切换；各 runner 的持续退出状态由同一类型化状态路径报告，平台端到端仍留待专用验收。
- 验证：`cargo test -p clash-lib --lib --all-features --locked` 为 768 passed、11 ignored；`cargo test -p clash-lib --test direct_udp_integration_tests --test api_reload_tests --locked -- --test-threads=1` 为 3 + 4 passed；`cargo test -p clash-lib --test api_tests --locked test_get_set_allow_lan -- --exact` 单测通过；`cargo check -p clash-lib --all-features --locked`、`cargo check -p clash-lib --no-default-features --locked`、`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 均通过。
- 完整 `api_tests` 串行运行曾为 7/8：`test_get_set_allow_lan` 在随机 SOCKS 端口重绑定时偶发 `Address already in use`；同用例单独运行通过。记录为集成测试端口冲突，未把整组失败隐藏为通过。
- B3 完成后已进入 B4；B4 完成后，下一最小代码步骤为 B5：先接入 DIRECT TCP 新 Flow 的实际 socket 绑定，再扩展 UDP。

### B2 实施与本轮验证（2026-10-02）

- 新增纯数据模型 `app::flow`：FlowId 复用现有 tracker UUID；FlowContext 不持有 Resolver、Router 或其他运行时服务；NetworkPathId 分开表达接口 index、地址族及 network generation；接口种类保留 `Unknown`，不从接口名猜测；NetworkIntentSnapshot、PathPlan 和 PathDecision 分别携带 policy/network generation，决策记录选择原因和候选拒绝理由。
- TCP Dispatcher 在 fake-IP 反查前保留 inbound destination，并在 tracker 注册时同时保存原始入站目标、反查后的逻辑目标、已有 resolved IP、协议、入站类型、来源、进程名及认证用户。原 TrackerInfo JSON 使用 `serde(skip)` 隔离该内部字段，现有 `/flows`、统计和 route 行为不变。
- UDP Tracker 当前代表 outbound + client source 的 NAT 聚合，可能转发多目标、多用户数据包；因此没有把这个聚合对象错误标成单目标 Flow，也没有改变 NAT/session 复用。未来 UDP Flow 身份须在逐目标决策缓存切片中定义。
- Path/Intent 类型当前只是可序列化的纯模型；没有接入观察器、候选过滤、socket 绑定或运行时 API，`policyGeneration` 尚无运行时来源。系统仍使用既有 DNS 时机、路由和选路行为。
- 验证：`cargo test -p clash-lib --lib --all-features --locked` 为 771 passed、11 ignored；`cargo test -p clash-lib --lib app::flow::tests --no-default-features --locked` 为 2 passed；`cargo test -p clash-lib --lib flow_context_tests --all-features --locked` 为 1 passed；`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 均通过。真实网络环境及 TUN 未在本切片操作。

### B3 实施与本轮验证（2026-10-02）

- macOS 快照枚举每个非 loopback 接口的单播源地址，按 IPv4 / IPv6 建独立候选；读取 SystemConfiguration 的 IPv4 / IPv6 主默认接口与 gateway 作为路由证据。候选明确区分 `primaryDefaultRoute`、`otherInterface` 和 `noPrimaryRouteObserved`；后两者仅说明不在系统主默认路由上，不能据此断言任意目的地无路由。
- 使用 `networksetup -listallhardwareports` 把明确的 Wi-Fi / Ethernet 硬件端口映射到设备名；Unknown 保持 Unknown，分类命令最多等待 500ms，失败只降级种类信息，不阻止接口观察。IPv6 link-local 候选携带接口 scope/index。
- `socket_helpers` 为每个候选临时创建 UDP socket，绑定接口和源地址后立即释放，绝不 connect 或发送数据。`binding=verified` 只证明当前进程能完成本地绑定，不代表路径可达。绑定与链路种类属于诊断元数据，变化会刷新 `/network` 与 `/runtime` 的 `pathCandidates`，但不会提升 `networkVersion` 或触发 recovery。对候选上限 128，超出数量通过 `pathCandidatesTruncated` 报告；DNS 配置内容不随路径诊断输出。
- TUN 配置提供精确设备名时只排除自身接口；通过外部 FD 启动而名字未知时保守排除 `utun*` / `tun*`，状态以 `tunCandidateExclusion` 说明。这个保守模式可能同时隐藏用户 VPN 候选；拿不到 FD 对应接口的精确身份是剩余限制。TUN 关闭时 VPN 接口可见但类型为 Unknown，不会因 `utun` 名称猜成 VPN 或 Ethernet。
- 用可控接口清单覆盖 Wi-Fi/Ethernet 并存、IPv4/IPv6 分离默认路由、link-local scope、已知/未知 TUN 排除、用户 VPN Unknown、source bind 失败和接口 index 重建；另有一个默认忽略的 macOS 本机 smoke test，读取当前接口并绑定临时 UDP socket但不发流量。该本机检查通过；没有两张物理网卡的真实切换证据，留给 B11。
- 验证：`cargo test -p clash-lib --lib --all-features --locked` 为 776 passed、12 ignored；`cargo test -p clash-lib --test api_reload_tests --test direct_udp_integration_tests --locked -- --test-threads=1` 为 4 + 3 passed，之后为新增 `/runtime.pathCandidates` API 断言单独重跑 DIRECT UDP 3 passed；`cargo test -p clash-lib --lib app::network::tests::live_macos_snapshot_reports_local_bind_capabilities --all-features --locked -- --ignored --exact` 为 1 passed；`cargo check -p clash-lib --no-default-features --locked`、`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过。

### B4 实施与本轮验证（2026-10-02）

- 新增纯策略编译器 `app::path_policy`，输入有界 OS 候选、不可变 intent、network generation、真实 Router/mode 生成的 outbound/rule，以及可选的出站端点地址族；输出 PathPlan 与 PathDecision。Require 对候选做硬过滤并逐项保留 intent index 拒绝原因；Prefer 按输入顺序尝试，缺少首选时继续回退；默认选择只接受系统 primary-default-route 证据，没有证据或出现等价候选时明确返回 `noDefaultRouteEvidence` / `ambiguous*`，不靠接口枚举顺序猜路。
- `NetworkPathId` 纳入源地址，使同接口、同地址族的多个源地址候选仍有唯一身份。偏好不是允许列表；例如只偏好 IPv4、当前仅有 IPv6 默认路径时仍可选 IPv6。显式约束无满足候选时绝不越界回退。
- TCP Dispatcher 在连接前从 RuntimeStatus 短暂克隆当前候选，锁在纯计算前释放；结构化 debug 记录携带实际 outbound/rule、policy/network generation、地址族提示、候选拒绝/选择理由和 `execution=shadowOnly`。DIRECT 仅在连接目标是 IP literal 时提供 family hint；代理连接不从最终网站地址推断代理端点地址族。此阶段没有把影子选择传给 socket，所以现有路由、绑定和拨号行为保持原样；统一的实际 socket path 回报留给 B5/B7。
- 验证：`cargo test -p clash-lib --lib --all-features --locked` 为 783 passed、12 ignored；覆盖 Require 交集失败、Prefer IPv4 缺项后 IPv6 回退、显式顺序胜过候选输入顺序、代理不继承网站地址族、bind 失败拒绝、DIRECT literal 地址族过滤及多源地址 ID 唯一性。`cargo check -p clash-lib --no-default-features --locked`、`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 均通过。
- 未执行真实双网卡切换；没有运行 TUN 或改变主机网络。当前 policy generation 仍为默认 0，运行时 intent 更新及其版本提交属于 B10；B5 TCP 的 stale network generation 和硬约束失败边界已在本切片处理。

### B5 完成：非 TUN DIRECT TCP/UDP 新 Flow（2026-10-02）

- Dispatcher 对 DIRECT outbound 为 IPv4、IPv6 分别编译 PathPlan，并把当前 Router/mode route、policy/network generation 和选择依据写入结构化 debug。活动 TUN 或平台没有自动候选观察时保持既有保护/拨号流程；当前真实候选来源只在 macOS 提供。
- Direct TCP connector 在 DNS 返回地址后按地址族取对应路径；选中路径时同时绑定 interface index 与具体 source address，并核验成功 socket 的本地地址。解析出 v4/v6 双栈时分别使用匹配路径。无硬约束的缺族路径保留系统拨号行为；显式 interface 要求缺少对应族候选时跳过该地址，不能越界回退。旧 networkVersion 上完成的连接会立即关闭，不进入应用数据转发。
- Direct UDP 的 literal-IP 直接使用地址族；域名在 fake-IP 反查后通过与 DIRECT 一致的 resolver 取得实际 A/AAAA 地址，再按地址族编译路径，不把 fake-IP 当远端地址或族提示。仅选中路径时建立健康 proof，域名 Flow 的路径/目标健康证据记录实际 connect destination，保持真实地址族信息。逐 Flow 决策键包含 outbound、入站类型、客户端源、进程/用户身份、原始与逻辑目标、session/network/policy 代际；缓存每个入站 UDP 会话最多 1024 项并以 10 秒 idle TTL 清理。NAT socket 仍按 outbound + 客户端源 + `NetworkPathId` 复用：同路径不同目标保持 full-cone 多目标语义，不同路径分 socket；网络代际变化清理旧 socket，拨号前后拒绝旧代际结果。硬 interface 约束无法满足或无法绑定时，明确结束该 UDP association。
- Direct handler 为被选路径绑定 interface 和具体源地址，并验证 socket 本地地址。受控回环测试覆盖 TCP/UDP 源地址绑定、双栈 TCP 解析按族选择、硬约束失败、多路径 NAT socket 隔离、目标/用户缓存隔离与 TTL。没有修改主机路由或切换物理网卡。
- 验证：`cargo test -p clash-lib --no-default-features --lib direct_tcp --locked` 为 2 passed；`cargo test -p clash-lib --no-default-features --lib direct_udp_selected_path_binds_its_source_address --locked` 为 1 passed；`cargo test -p clash-lib --lib --all-features --locked` 为 787 passed、12 ignored；`cargo test -p clash-lib --test direct_udp_integration_tests --locked -- --test-threads=1` 为 3 passed，包含 20 轮网络代际 socket 重建、多目标和多客户端隔离；`cargo check -p clash-lib --no-default-features --locked`、`cargo check -p clash-lib --all-features --locked`、`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过。
- B5 已覆盖非 TUN DIRECT 的 literal-IP 与可解析域名/fake-IP UDP 真实答案族选择；活动 TUN 继续沿用现有防回环 socket 保护，不宣称已接入新 scheduler。自动候选观察目前只有 macOS 实现；实机双网卡切换仍留给 B11。

### B6 完成：非 TUN DIRECT 路径与目的地健康证据（2026-10-02）

- `/network`（与 `/runtime` 共用的 `RuntimeStatus`）新增 `pathHealth` 和 `destinationPathHealth`。TCP literal-IP 拨号结果关联路径和目标；UDP 每包 proof 随 NAT 队列传递，响应按远端源地址回查目标后才更新。对于 DIRECT 域名/fake-IP 流，路径规划基于真实解析答案地址族，健康 evidence 使用实际 connect destination。DNS direct 成功证据来自所用上游响应并标记其实际 socket PathId。共享 full-cone socket 上不同目标回包不会互相污染。活动 TUN 的新 scheduler 与代理协议握手证据尚未接入。
- 收到非空远端响应将路径标为 `available`，并在目标表更新该目标。DIRECT TCP connect 失败只把对应目标标为 `unavailable`；`ConnectionRefused`、认证等目标侧错误不会判死整条路径。`AddrNotAvailable`、`HostUnreachable`、`NetworkDown`、`NetworkUnreachable`、`TimedOut` 只有在 30 秒内来自至少三个不同目标主机时才将路径标为 `unavailable`；同一主机的不同端口不算独立证据。新真实响应可把路径和对应目标恢复为 `available`。
- 健康表最多保留 128 条路径、256 条路径/目标项，5 分钟无活动过期；失败仲裁每路径只保留三个不同目标的单调时钟记录。目的地主机不以明文序列化，API 使用进程内随机 ID。网络快照变化与配置成功重载清空旧状态，异步证据必须匹配当前 operation/config/network token；健康表目前仅用于观测，尚不改变候选过滤或选路。
- 单测覆盖单目标拒绝只降目标、多主机网络失败升级路径、响应恢复、旧 token 与旧路径 generation 拒绝、5 分钟 TTL、健康表容量淘汰、UDP NAT 回包目标归属、proof 队列上限/TTL 及 proof 只报告一次。健康证据只观测、不改变候选过滤；B5/B7 已接入非 TUN DIRECT 域名/fake-IP 与 DNS 证据，活动 TUN 和代理协议握手仍未接入。B9 将健康状态用于新 Flow 的可用候选，并始终服从用户硬约束。

### B7 首段：代理服务器端点与 DNS socket 选路（进行中，2026-10-02）

- `OutboundManager` 为代理的 `RemoteConnector` 共享一个延迟绑定的网络状态来源。初始运行和配置重载在 Dispatcher 开始服务前，将当前 `RuntimeStatus` 接到新建的 outbound 图；connector 不捕获配置构建时的旧网络快照。
- 普通代理及 dialer-proxy 的底层 DIRECT connector 对代理服务器域名解析出的每个 IPv4/IPv6 地址独立编译路径。自动选路只使用唯一的系统主路由证据；代理配置的显式接口作为 `Require`，观测不到可绑定候选时明确失败，不切换到另一接口。成功 socket 核对本地源地址，并在返回前复核 networkVersion，过期连接被丢弃。
- 当前实际应用范围为自动观察支持的平台、非 TUN 代理端点；活动 TUN 继续走既有 socket protector / 接口保护流程，避免旁路保护或回流。未附着状态、其他不支持自动观察的平台也保留现有拨号路径。Linux mark、DNS bootstrap 与现有代理协议 connector 链仍沿原参数传递。
- DNS direct transport 在 socket 实际创建后记录路径与上游端点，只有收到 DNS 响应才产生成功证据；连接建立失败按实际选中路径上报。它不把最终解析出的业务地址当作 DNS 上游路径，也不改变 bootstrap/rule 防递归。B5 已覆盖 DIRECT UDP 域名/fake-IP 的真实答案族选择，并将目的地证据关联到实际 connect address。代理端点 socket 暂能按解析地址族选出单条路径并在旧 networkVersion 拒绝连接；端点首响应路径证据已接入，但代理协议认证/握手成功及最终业务流量仍未纳入逐 Path 健康证据。
- 代理 endpoint 的实际 socket 在绑定了观察到的路径后，会以 `ProxyEndpointHealthStream` 记录 endpoint 地址、PathId 和首个非空远端响应；读写失败也按实际绑定路径上报。新增 `proxyEndpointTcp` 明确表示代理服务器端点返回了字节，不代表代理认证成功或最终网站可用；没有明确可绑定路径的系统路由 fallback 不伪造路径证据。
- `OutboundManager::get_outbound_for_new_flow` 会在新 Flow 借出代理前检查 network generation，并串行、全局退休上一代全部可复用连接；reset 失败时不推进已退休代际，后续查找会重试。这避免普通新 Flow 复用上一代连接，但目前没有逐连接 PathId，不能只退休失效路径池并保留其他仍健康的池；已经越过代际门槛的并发 Flow 仍靠恢复期取消和拨号完成后的版本检查收敛。因此 B7 整体保持进行中。
- 本轮增量给 gRPC 与 XHTTP 的可复用 H2/H3 连接写入创建时的 network generation；VLESS 借出时只选当前代际，XHTTP 上传、独立下载和 H3 池也按代际隔离，旧代条目会在查找时退休。代理 connector 把底层当前代际传递到 VLESS。回归 `grpc_pool_rejects_a_connection_from_an_older_network_generation` 和 `xhttp_h2_pool_rejects_a_connection_from_an_older_network_generation` 均验证旧代不被借出。该实现仍是代际级保护，不包含每连接 PathId；同一代内的路径切换不能选择性保留其他 NIC 的池。
- 验证还包含 `proxy_endpoint_response_reports_the_bound_path`：真实响应会生成带 endpoint 地址族和实际 path 的 `proxyEndpointTcp` 证据；以及 `stale_pool_generation_resets_once_and_retries_after_failure`：上一代池在新 Flow 前全局退休，失败不会推进代际。

### B8–B10 当前代码切片与验证（2026-10-02）

- **B8 DIRECT TCP 有界调度**：直接 TCP 在一个 5 秒总 deadline 内解析 DNS 并最多执行 3 次 socket 尝试，同时最多 2 个并发，错峰 120ms。首选绑定失败即推进下一候选；偏好候选都失败后，仅非硬约束可尝试系统路由。胜出后丢弃未完成尝试；不会复制或重放应用数据。严格 Require 不会回退系统路由。成功时回报实际 winner 的 `NetworkPathId`；多候选全部失败不会把健康失败错误记到未实际胜出的路径。当前 scheduler 仅用于非 TUN DIRECT TCP；代理端点握手、多 UDP 竞速都不在实现范围。
- **B9 被动恢复与防抖**：路径达到 unavailable 后 30 秒冷却；冷却内新 Flow 排除该路径，冷却后允许真实业务流尝试。恢复需要至少 3 个成功响应，且首次至第三次跨越至少 15 秒；这些响应尚未要求来自不同目的地主机，路径级失败会清零恢复进度。当前不产生主动探测包，避免探测任意/猜测的公网目标；代价是空闲的备用路径无法靠自身探测转为 available，只能由真实 Flow 提供恢复证据。此能力仅影响新 Flow 候选，不迁移稳定 TCP。
- **B10 偏好与 Explain API**：在既有 Controller 鉴权下提供 `/runtime/network/path-preference`（GET/PUT/DELETE 临时覆盖）、`/runtime/network/effective-paths` 和 `/runtime/network/path-decision/{flow_id}`。接口验证接口种类、重复项、条数和 TTL 后原子提交并递增 `policyVersion`；临时 TTL 为单调时钟，范围 1 秒至 24 小时，最多 16 个偏好项。显式接口 Require 仍先于 preference，偏好不构成 allow-list；重载不会将偏好写入磁盘。Explain 记录容量 256、存活 5 分钟，当前仅由 DIRECT TCP 记录 route/rule、版本、候选/拒绝、winner 和原因；代理、UDP、失败拨号、运行时重启后的持久查询仍不覆盖。
- 回归覆盖代理 endpoint 首响应映射实际路径、旧池按网络代际清理、DIRECT 多路径在首选 bind 失败后推进、Require 不回退、DIRECT UDP 域名解析族和健康 evidence 使用实际 connect endpoint、单次成功不足以恢复、3 次/15 秒恢复阈值、冷却与 API 临时覆盖/版本/有效路径查询，以及 gRPC/XHTTP 旧代连接池拒绝。最近全量实际验证：`cargo test -p clash-lib --lib --all-features --locked` 为 812 passed、0 failed、12 ignored；新增旧代用例过滤 `cargo test -p clash-lib --lib older_network_generation --all-features --locked` 为 2 passed，代际查询过滤 `cargo test -p clash-lib --lib network_generation --all-features --locked` 为 5 passed；`cargo check -p clash-lib --no-default-features --locked`、`cargo check -p clash-rs --locked`、`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 均通过。更早针对 DIRECT、API、endpoint 证据和池重置的定向检查结果仍见各切片记录。
- `cargo test -p clash-lib --lib --no-default-features --locked` 曾尝试但失败：该全量测试组合包含关闭 TUN/XHTTP 后不适用的测试，并触发 TLS provider 初始化冲突；不据此把该 feature 组合标作完整测试通过。无默认 feature 的生产代码编译和本轮 DIRECT TCP 定向测试均通过。
- `cargo fmt --all -- --check` 与 `git diff --check` 在本段记录写入前已针对代码通过；文档修改后会再次运行两项检查。

### B0 实施与本轮验证（2026-10-02）

- `app/network.rs` 的独立 sampler 以一秒周期读取有 2 秒 deadline 的快照；`watch` 容量为 1，仅保留最新采样，并记录单调序号和采样时刻。采样错误继续上报，取消时会中止当前采样 future 并退出。
- 控制循环消费采样结果，资源恢复不阻塞 sampler。恢复提交前只接受操作开始后完成的最新采样；环境变化则将已完成的旧操作记为 `superseded`，封存于有界 `operationHistory` 后，在最新环境重试。连续变化最多执行两轮资源恢复，仍变化则报告 degraded 并进入已有退避，避免网络抖动造成无限同步重试。
- `/network/reset` 的等待上限从 30 调整为 45 秒，以覆盖最多两轮各组件独立 deadline 和一次新快照；现有组件各 7.5 秒，合计约 15 秒/轮。
- 新增屏障测试覆盖恢复挂起时新环境到达后再次恢复并验证版本；持续切换测试验证两轮上限；采样测试覆盖 latest 合并、过期样本丢弃、序号及取消。测试使用注入快照，不操作主机网络。
- 实际验证：`cargo test -p clash-lib --lib --all-features --locked` 为 764 passed、11 ignored；`cargo test -p clash-lib --test direct_udp_integration_tests --test api_reload_tests --test api_tests --locked -- --test-threads=1` 为 3 + 4 + 8 passed；`cargo check -p clash-lib --no-default-features --locked`、`cargo check -p clash-rs --locked`、`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 均通过。
- 代码级回归不等于 macOS 真实 sampler 在双网卡切换中的端到端验收；B1 监督也不替代真实 DNS/TUN 故障和平台运行验收。

## 1. 基线与已有能力

本地 Chimera 基线为 `redacted-client-snapshot-0397`，本地 `ref/` 为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`。仅以本地检出作为参考。本轮修改计划前已查看 `git status --short`；已有子模块、AGENTS、Nix 和脚本改动保持原状。

| 当前源码 | 已核实的能力与限制 |
| --- | --- |
| `app/net/mod.rs` | `init_net_config` 写入默认出口状态；macOS TUN 无显式接口时选择并保存物理接口。`get_outbound_interface` 按地址/名称优先级排序接口，不能据此认定选中了当前有效默认路由 |
| `proxy/utils/socket_helpers.rs` | socket 选择显式接口或保存的默认接口；Linux/Windows 部分路径已有按目的地选路，需保留平台差异 |
| `app/api/handlers/network.rs` | 已有 `POST /network/reset`，依次重置 DNS transports 和 outbound pools；此函数不更新默认出口接口、TUN 路由或 Dispatcher UDP 会话 |
| `app/dns/resolver/enhanced.rs` | `reset_transports` 涵盖 main/fallback/proxy/policy/direct，并清理普通 reverse lookup cache；不能当作更新所有 DNS 配置或清理所有 DNS 缓存 |
| `app/dns/dns_client.rs` | `reset_transport` 释放客户端、取消后台任务，并标记下一次重建刷新上游地址；仍需核查捕获的旧接口信息 |
| `app/dns/dhcp.rs` | 有 lease / interface TTL 检查，但持有接口对象；不是通用的主机网络事件监听器 |
| `app/outbound/manager.rs`、`proxy/mod.rs` | 有去重后的 connection-pool reset；trait 默认实现返回 0，不能认定所有协议都已覆盖 |
| `proxy/hysteria2/mod.rs` | 已覆写 reset，关闭缓存 QUIC 连接并清理其 UDP session；不等于现有流可迁移到新网络 |
| `proxy/tun/routes/`、`lib.rs` | 已有平台路由、启动/重载、取消与网络独占租约；动态恢复需遵守这些生命周期 |

上述为实施前基线核查；实际实现与验证见第 7 节。已有手动 reset 和平台 socket 保护应优先复用，不重新实现一套平行运行时。

## 2. 恢复契约

1. **新连接恢复优先。** 稳定且可达的新网络出现后，DIRECT TCP/UDP、所配置代理 TCP/UDP 和真实 DNS 查询恢复；只得到 fake-IP 答案或看到接口 UP 不算端到端可用。
2. **已有连接尽力保留。** 未受影响的 TCP 不因每条事件全部断开；确已失效的连接在有限时间内退出并通知客户端。不能把新建普通 TCP socket 当作续传旧 TCP，也不能自动重放已经发送的应用字节。
3. **离线是可表示的状态。** 没有可用物理路径时等待网络，失败请求有超时，重试退避；网络恢复后继续收敛，不要求重启进程。
4. **自动出口与显式绑定不同。** 未指定接口时跟随有效物理路径；用户指定 `interface-name` / 接口 IP 时保留绑定意图。指定接口消失应明确报告不可用，恢复后重试，不能静默改走另一网卡。
5. **DNS 按配置恢复。** 系统/DHCP 派生的 DNS 信息需要重读；显式 nameserver/policy/direct 配置保留。重建受影响 transports、bootstrap 地址及网络相关失败缓存；保留 fake-IP ↔ domain 映射，避免让应用已获得的 fake-IP 无法反查。
6. **TUN 不形成回环。** 新出口不能误选 utun/TUN 自身；主机更换网关、地址族后，核心拥有的排除路由和 socket 保护仍正确。不能为恢复而自动改写系统 DNS 或用户路由策略。
7. **恢复有顺序且有生命周期。** 自动事件、手动 reset、热重载和 shutdown 协调执行；过期恢复结果不得覆盖更新网络或新配置。所有后台任务可取消、可回收，网络状态写入继续由持租约实例执行。

状态建议：`WaitingForNetwork → Recovering → Ready`；部分恢复失败进入 `Degraded` 并有界重试。阶段成功、接口存在和 reset 返回计数都不能直接代表 Ready。

初始验收预算建议：受控测试中网络状态稳定后 **2 秒内检测、15 秒内完成新连接恢复或报告明确失败**；失效旧连接默认在 **30 秒内收敛退出**。这些是待 A0 校准的测试目标，不是已验证的保证；预算与现有协议超时的冲突必须显式解决。持续离线时间不计作已出现可用网络后的恢复耗时。

## 3. 实施切片与门槛

| 切片 | 工作与主要文件 | 完成条件 |
| --- | --- | --- |
| A0：复现与冻结契约 | 追踪 `lib.rs → app/net → socket_helpers → DNS/pools/TUN`；核对本地 `ref/`；盘点当前启用协议的复用资源与旧接口快照；建立可控网络事件/假时钟 fixture | 能复现至少一个切换后仍使用旧出口或旧 transport 的问题，或明确记录没有复现的边界；给出旧连接、显式绑定、恢复时限的测试断言 |
| A1：检测变化 | 在 `app/net/` 附近增加最小网络快照与监测；接入运行时取消；先实现 macOS，平台接口与不支持诊断保持清楚 | 识别接口 index/地址、物理网关/路径、IPv4/IPv6 可用性、系统/DHCP DNS 的相关变化；同网卡换网络也能触发；事件去重、合并、退避，忽略自己安装路由产生的反馈 |
| A2：恢复出口与传输 | 在现有运行时中串行协调；先重新选路/更新自动出口，再刷新 DNS 绑定/信息并复用 reset hooks；自动恢复与手动 reset 共用内部流程 | 下一次 dial/query 使用当前网络；单组件失败不阻止其他独立组件尝试；失败可见且可重试，不能把部分成功标为 Ready；保留现有 API 鉴权与成功响应字段 |
| A3：TUN 与失效会话 | 核查 `proxy/tun/routes/`、socket 保护、Dispatcher UDP 复用及协议内池；只补缺失的失效/重建路径，扩充 deadline/cancel | TUN 下出口切换仍能 DIRECT/代理出站，无回环；旧 UDP/池不永久占用旧接口；不受影响连接保留，失效连接明确结束；启动/重载/停止不会与恢复抢写全局状态 |
| A4：端到端与重复切换 | 新增网络恢复集成用例，复用 loopback DNS/HTTP/SOCKS fixture；在专用环境做真实网卡切换 | 单元、受控集成与实机证据分别记录；连续切换没有任务/socket/路由残留，连接不需要手动 reset 或重启即可恢复 |

A0 → A1 → A2 → A3 → A4 逐步验证。若 A0 显示某个路径已经支持恢复，保留其证据并缩小修改范围。A2 的非 TUN 恢复与 A3 的 TUN 恢复分别验收，不能因一项完成就宣称全场景可用。

A1 先选择现有平台能力能够支持的事件监听或受控轮询；恢复时重新读取当前快照，不依赖单条事件的完整性。快照不能用接口名称排序代替有效物理路由，IPv4/IPv6 路径应分别核查。是否需要额外依赖由该切片诊断决定，不先升级依赖。

A2 为每个网络版本与运行时版本关联恢复请求，合并重复事件；旧版本异步任务的提交需检查版本和取消状态。DNS、代理池和路由变更可能部分成功，不能声称整个过程原子；失败时保留可检查状态和清理责任，重试需幂等。不要直接对运行中的 TUN 再调用完整 `init_net_config` 来刷新接口，因为它也修改其他平台状态。

A3 对普通 UDP 会话按当前网络版本失效后重建下一次出站；能迁移的协议须由其自身能力证明。DNS reset、outbound pool reset 与 Dispatcher NAT/session 是不同资源范围。只清理自身拥有且已失效的状态，不盲目清空 fake-IP 池、规则、用户选择或所有活跃连接。

## 4. 场景矩阵

| 场景 | 重点验收 |
| --- | --- |
| Wi-Fi → Ethernet → Wi-Fi | 自动模式跟随有效物理路径；DIRECT、代理、DNS 新请求成功 |
| 同一网卡切换 Wi-Fi / DHCP 更新 | 名称/index 不变但地址、网关或 DNS 改变时仍检测并恢复 |
| 断网 → 离线一段时间 → 重连 | 请求超时有界、无忙循环；重连自动恢复 |
| 休眠/唤醒 | 不沿用失效 socket/pool；漏事件时仍可收敛 |
| 仅 DNS 改变 | 派生 DNS 刷新、显式 DNS 保留；不无差别中断健康 TCP |
| IPv4/IPv6 路径变化 | 各自正确选路；不在已失效地址族上永久重试 |
| 显式接口消失/重新出现 | 不静默回退其他接口；可用性状态与恢复可观测 |
| TUN route-all / 仅 fake-IP 子网 | 新出口 socket 不回 utun，排除路由可收敛，fake-IP 域名规则保留 |
| DIRECT / 当前使用的代理，TCP / UDP | 分别验证 DNS、目标响应、代理链；代理协议是否支持 UDP 按配置标明 |
| 连续抖动/快速切换 | 合并事件、旧结果不覆盖新网络；建议稳定切换 20 轮检查资源数量 |
| reset 与 reload/shutdown 并发 | 无双重恢复、过期引用、悬挂任务或停止后的路由写入 |
| DNS reset 或某个 pool reset 失败 | 其余可恢复组件继续执行；错误可见、后续重试可恢复 |
| 不变网络 | 不持续 reset，不周期性断开健康连接 |

记录每次的事件发生/检测/恢复完成时间、路径与地址族、真实 DNS 与新请求结果、旧连接结局、清理结果。日志仅记录必要网络 metadata，不输出节点凭据或完整配置。

## 5. 计划验证命令

以下为计划验证命令，实际执行结果单列于第 7 节；未列入实际结果的命令不得当作通过。

```bash
cargo check -p clash-lib --locked
cargo check -p clash-lib --no-default-features --locked
cargo check -p clash-lib --features tun --locked
cargo test -p clash-lib --lib app::net::tests:: --locked
cargo test -p clash-lib --lib app::api::handlers::network::tests:: --locked
cargo test -p clash-lib --lib reset_transports_covers_all_upstream_collections --locked
cargo test -p clash-lib --lib reset_connection_pools_deduplicates_shared_handlers --locked
cargo test -p clash-lib --test api_tests network_reset_reports_dns_and_connection_pool_counts --locked -- --exact
cargo test -p clash-lib --test direct_udp_integration_tests --locked -- --test-threads=1
cargo test -p clash-lib --test api_reload_tests --locked -- --test-threads=1
```

新增自动恢复用例使用可注入快照、故障与假时钟；待新测试建立后记录完整全名和命令，并确认执行数量非零。受控集成测试让旧 transport 失效并验证新请求走更新出口，不能只断言 reset hook 被调用。协议池变化时显式指定所需 feature，保留现有默认与 CLI 转发。

切片结束检查 `cargo fmt --all -- --check`、相关测试和 `git diff --check`；最后核查默认 CLI 的 `cargo check -p clash-rs --locked` 及 CI 对应的 `cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`。Dashboard/工具链/既有组合失败须记录，不能加无关 feature 或伪造预构建标记掩盖。

真实网卡切换、TUN、系统路由和休眠验证在专用环境执行并保留恢复方案，不在普通单元测试里修改主机网络。本轮运行了隔离 fake-IP 子网的真实 TUN 测试；没有切换主机网卡、系统默认路由或休眠。macOS、Linux、Windows 的编译、自动测试与实机结果分开登记；没有对应证据的平台不能标为完成。

## 6. 当前执行记录

| 切片 | 状态 | 剩余验收 |
| --- | --- | --- |
| A0 | 调用链盘点、故障回归已完成 | 时间预算仍需实机校准 |
| A1 | macOS 自动观察与取消已实现，事件测试通过 | Wi-Fi/有线、DHCP、睡眠的实际变化采样 |
| A2 | 串行恢复、当前接口/DNS/池、独立失败处理已实现 | 实际代理节点在新网络上的端到端响应 |
| A3 | UDP 网络版本失效、池退休、TCP keepalive、TUN 接口刷新与路由所有权已实现 | route-all 实际出口切换、旧 TCP 失效时限 |
| A4 | 自动事件受控测试、20 轮 UDP 集成、隔离真实 TUN 回归通过 | 专用环境的物理网卡切换、休眠与资源计数 |
| Linux / Windows | Linux 快照与自动观察代码已加入、未验证；Windows IP Helper 快照已实现并开启自动观察，但完整目标构建与 live snapshot 尚未验证 | Linux 编译、定向用例、namespace 换网和实机验收待后续统一执行；Windows CI、live snapshot 和实机换网验收待完成 |
| Core / Router 重构 | 暂缓 | 不属于本轮范围 |

## 7. 本轮实现与实际验证（2026-10-02）

基线保持第 1 节记录；未创建提交、未 push。参考 `ref/` 的默认接口初始化仍是静态选取，本轮沿用本地已有网络租约和生命周期，增加 macOS 专属恢复；参考 `ref-mihomo` 的 DNS reset 为资源清理入口，不直接照搬其 Go 运行时。没有在参考版本复现本轮缺陷，不能称其为已确认上游缺陷。

### 实现

- `app/network.rs`：每秒观察 SystemConfiguration 的 IPv4/IPv6 物理主路径、网关、地址/index 与全局 DNS；额外比较其他物理接口，覆盖显式绑定的非主接口变化。排除 TUN/loopback，避免自身路由反馈；快照读取有 2 秒 deadline。失败按 2–32 秒退避，新快照立即重试，不变网络不重复 reset。
- `lib.rs`：自动观察、`POST /network/reset`、重载、停止在原控制任务串行执行，停止可取消恢复。只由持网络租约的实例更新默认出口，保留 mark 和 TUN 索引；DNS-only 变化不清空数据池或 UDP 会话。新增 `GET /network`，鉴权沿用 Controller 中间件，`automaticSupported` 始终说明平台自动观察能力，状态为 `observing/recovering/awaitingTraffic/waitingForNetwork/degraded/unsupported`。reset 完成只表示资源已刷新，不声称外网可达。
- DNS：`#auto` 不固定启动接口；创建 transport 时重读显式接口；DHCP 在探测和 lease 检查时重读接口。所有上游集合及 direct resolver 独立重置，单项 5 秒 deadline，聚合错误；bootstrap reset 失败也释放自身 transport。query/reset 并发时返回明确错误，避免 `expect` panic。fake-IP 映射保持，正常 DNS TTL 缓存保留，NXDOMAIN/ServFail 本来就不写入本地 response cache。系统解析通过现有 libc 查询读取系统 DNS，不修改系统配置。
- 会话/池：Dispatcher UDP 会话按网络版本退出，拒绝切换期间完成的旧 dial；下一包重建。gRPC/XHTTP 池新增 reset hook，由 VLESS/Trojan/AnyTLS 转发；构建与 reset 用传输内读写锁和取消 token 协调；先取消未完成的构建，再取得写锁清池，避免无响应握手阻塞 reset；池退休不主动关闭健康 H2 逻辑流。WireGuard 懒初始化改为可重置状态，旧驱动任务取消；Hysteria2 复用既有 QUIC reset。健康普通 TCP 保留，不重放应用数据，出站 TCP 应用现有 10 秒 idle、1 秒 interval、Unix 3 次 keepalive 参数。
- macOS TUN：长期入站不保存旧默认接口；新拨号刷新当前 index/地址，缺少物理出口明确失败，防止回流 TUN。IPv4/IPv6 默认接口分别保存；DIRECT UDP 在两族使用不同物理接口时分开 socket，轮流接收响应。物理 scoped 路由只记录成功创建的项，停止按原接口/网关清理；网关已改变的路由不删除，原本已有的路由不认领。

### 复现与回归证据

`reset_transport_releases_own_state_when_bootstrap_reset_fails` 在修复前失败：bootstrap 错误跳过了自己的背景任务释放；调整清理顺序后通过。新 UDP 回归验证旧 socket 被退休、旧版本 dial 不能重新入池。真实 TUN 扩展测试初次失败来自 fixture 仅返回固定 marker，已改为回显请求路径，随后通过；不能将其称为网络实现缺陷。

| 实际命令 | 结果 |
| --- | --- |
| `cargo check -p clash-lib --locked` | 基线与实现阶段通过 |
| `cargo check -p clash-lib --no-default-features --locked` | 通过，最后复核在新增双族 UDP 后 |
| `cargo test -p clash-lib --lib --locked` | 609 passed、11 ignored（随后新增 deadline、DNS auto、pool 故障测试由全 feature 测试覆盖） |
| `cargo test -p clash-lib --lib --features wireguard --locked` | 626 passed、11 ignored（随后新增测试见最终全 feature 结果） |
| `cargo test -p clash-lib --lib app::network::tests:: --locked` | 当时 7 passed；随后增加 reset deadline 用例 |
| `cargo test -p clash-lib --test direct_udp_integration_tests --test api_reload_tests --test api_tests --locked -- --test-threads=1` | DIRECT UDP 3、reload 4、API 8 个测试通过；UDP 同一入站会话恢复 20 轮，真实响应成功，出站源端口每次改变 |
| `cargo test -p clash-lib --test tun_fake_ip_real_tests --locked --no-run` | 编译通过 |
| `sudo -n target/debug/deps/tun_fake_ip_real_tests-9820147240b6604f --ignored --test-threads=1` | 隔离真实 macOS TUN 1 passed；3 次恢复后 fake-IP 不变，DIRECT/本地 SOCKS TCP 与真实 DNS 上游继续工作；测试专属路由清理后 `netstat` 无该前缀残留 |
| `cargo check -p clash-rs --locked` | 通过，包含正常 Dashboard 构建 |
| `cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings` | 实现阶段通过；最终复核结果追加于下方 |

初次 CLI/全 feature 检查遇到 Dashboard 的 root 所有权缓存导致 `npm ci` EACCES；修正 `node_modules` 和 `dist/assets` 的所有权后重跑通过。没有改依赖、生成假 prebuilt marker 或放宽 lint。

两个尝试的精简组合未通过：`--no-default-features --features tun` 在 TLS/DNS/XHTTP 未使用字段报 dead_code；`--no-default-features --features tun,tls,aws-lc-rs` 在 `vless/encryption.rs::validate_crypto_keys` 报 dead_code。未改变这些文件/feature 依赖以掩盖失败，也未在独立基线重跑这两个组合；保留组合债务，不标为支持验证通过。

### 尚未完成的验收

- 2026-10-02 只读检查 `networksetup -listallhardwareports` 与 `ifconfig -a`：Ethernet `en0` 有活动链路；Wi-Fi `en1` 和其他硬件/桥接接口均未活动，因此当前没有可用于切换验收的第二条物理路径。没有人为关闭正在使用的网络，也没有修改接口、路由或 DNS；实际 Wi-Fi↔Ethernet、DHCP 换网、休眠/唤醒、TUN route-all 或真实远程代理验证仍需专用测试环境。
- 20 轮自动测试是可注入快照驱动的生产恢复方法；20 轮 UDP 集成和 3 次真实 TUN 恢复使用 reset API。这些证据组合覆盖链路，不能替代物理自动切换的端到端证明。
- 2 秒检测 / 15 秒新连接 / 30 秒旧连接仍是待校准目标。实际资源重置最多 15 秒，另有快照与具体协议拨号时间；不能承诺整个新连接 15 秒内成功。TCP keepalive 的实际失败时限受 OS、在途数据和协议驱动影响，不能承诺所有旧流 30 秒结束。
- 真实 TUN 当前用 `route-all: false`，仅自身 fake-IP 子网；物理 scoped default 的动态环境、IPv6 两张物理接口、长期资源计数与跨平台运行均待专用环境验证。

下一最小验收步骤：在 Docker 可用环境运行受控 Hysteria2 服务端，验证端口跳跃跨多轮实际 QUIC 流量、服务端端口映射与 reset 期间取消；本轮只补了 fake-socket 状态机多轮与取消验证，不能替代服务端互操作。当前 macOS 缺少 `docker` 命令。随后评估代理链逐跳 PathId 的可观测边界；路径身份不明的 SOCKS/SS UDP 不沿用控制 TCP 的 PathId。物理验收仍需专用 macOS 双网卡环境：保留 fake-IP 与一条旧 TCP 流，轮换物理路径 20 次，采集 `/network`、真实 DNS/HTTP/SOCKS 响应及 socket/路由/任务计数，再校准时限与 A4；平台实现/验证另行排期。

### B7 本轮增量复核（2026-10-02）

- `Transport` 增加带 network generation 的创建/借出入口；`RemoteConnector` 暴露当前 generation，代理链向底层 connector 查询；VLESS 统一在借池和新建 H2 transport 时传递同一 generation。gRPC、XHTTP H2 主池及独立下载池、XHTTP H3 上传/下载池仅保留当前代际连接。generation 缺失的独立测试和没有网络观察的调用仍走 `None` 代际池。
- `cargo test -p clash-lib --lib older_network_generation --all-features --locked`：2 passed；`cargo test -p clash-lib --lib network_generation --all-features --locked` 与 `--no-default-features --locked` 均为 5 passed；完整 `cargo test -p clash-lib --lib --all-features --locked`：812 passed、0 failed、12 ignored；`cargo check -p clash-lib --no-default-features --locked`、`cargo check -p clash-rs --locked`、全目标/all-features Clippy、fmt 与 diff 检查通过。
- 仍未证明每个池条目与真实物理 PathId 一一对应，也未测得同代 NIC 改道、代理认证成功或硬件双网卡切换；因此这是 B7 代际隔离增量，不代表 B7/A4/B11 完成。

### B7 PathId 池隔离增量（2026-10-06）

- `RemoteConnector::connect_stream_with_pool_context` 返回成功拨号实际获胜的 `NetworkPathId`；DirectConnector 仍保留原 `connect_stream` 接口，并在返回前沿用旧 networkVersion 校验。VLESS 在借池前查询当前网络代次和允许路径，成功新拨号后将实际 PathId 传给 transport。
- gRPC 与 XHTTP HTTP/2 上传连接条目现在记录 `network_generation + PathId`。借出时同时检查代次与当前候选路径：失效 PathId 被惰性移出，其他仍合格路径的条目可保留；新连接只有实际路径仍在允许集合时才入池。连接路径无法验证时不写入受路径策略管理的池。
- 在该阶段，XHTTP HTTP/3 尚未从 QUIC connector 获得物理 PathId；有路径候选上下文时清除未标记缓存并使用单次连接。此临时限制已由下方 2026-10-06 的 B7 UDP/H3 增量更新：目前 QUIC UDP connector 返回池上下文，按已知 PathId 复用，路径不明时仍不缓存。
- VLESS、Trojan、AnyTLS、SOCKS 与 Shadowsocks 会在各自协议处理之后观察应用可见的目标响应；证据记录 `proxyTcp` 与最终 destination。Trojan/AnyTLS 的 UDP-over-TCP 使用 `proxyUdp`。VLESS 的代理响应头解析错误不会生成成功证据；代理 endpoint 的先前响应仍单独标为 `proxyEndpointTcp`。SOCKS/SS UDP 使用单独的数据 socket，未把控制 TCP 路径误记到 UDP 流。
- `grpc_pool_rejects_a_connection_from_an_older_network_generation` 与 `xhttp_h2_pool_rejects_a_connection_from_an_older_network_generation` 增加同代路径变更断言：Path A 建立的池在仅 Path B 合格时不再借出并被移除；两者还验证借池返回原 PathId 元数据。`vless_target_response_reports_the_actual_proxy_path` 驱动完整 VLESS 响应头与目标字节，验证只产生最终目标的路径健康证据。`cargo test -p clash-lib --lib older_network_generation --all-features --locked` 为 2 passed；`cargo test -p clash-lib --lib vless_target_response_reports_the_actual_proxy_path --all-features --locked` 为 1 passed；最终 `cargo test -p clash-lib --lib --all-features --locked` 为 814 passed、0 failed、12 ignored。
- Trojan、AnyTLS、SOCKS 和 Shadowsocks 复用同一层 PathId-aware 流观察；当前普通库测试没有为这些协议启动真实代理服务，因此其端到端认证与最终目标响应仍未被本轮受控测试证明。未运行 Docker/远端代理测试。
- 最终验证：`cargo check -p clash-lib --no-default-features --locked`、`cargo check -p clash-rs --locked`、`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check` 和 `git diff --check` 均通过。
- 本增量当时尚未验证双条真实池并存、代理协议认证成功、最终业务目标响应和真实网卡切换；后续受控测试补充项见下方 B7 UDP/Hysteria2/H3 增量。路径身份仍未知时禁用 H3 池复用会增加握手开销，是保守退化。

### B7 UDP / Hysteria2 / H3 / 端口跳跃增量（2026-10-07）

- 只读对照基线：本地 `ref/` 为 `39d06a4`，`ref-mihomo/` 为 `63bd52e`。`ref/` 的 `UdpHop` 直接创建未受保护的系统 UDP socket，切换 socket 与上一 socket 清理较简单；当前工作树已具有接口/mark 保护、异步预建及 5 秒旧 socket 接收宽限。没有覆盖本地实现，而是在其生命周期上补 connector 与路径约束。
- `RemoteConnector` 增加携带池上下文的 UDP 拨号入口。DirectConnector 在代理端点 UDP socket 上按当前可选 PathPlan 最多尝试 3 条路径，绑定失败后有限推进；显式接口/Require 无法满足时明确失败，软偏好候选耗尽时保留系统路由回退。socket 只有在实际绑定并通过网络版本复核后才携带 PathId。
- 代理端点 UDP 使用独立的 `proxyEndpointUdp` 证据类型；只有 QUIC 数据报获得实际响应时才更新路径健康，并归属代理端点与实际绑定路径。受控本地 UDP echo 测试 `proxy_endpoint_udp_response_reports_the_bound_path` 验证此归属。
- Hysteria2 UDP 隧道在请求与响应之间按目标地址关联证据，使用 `proxyUdp` 记录最终目标的真实回包；待关联目标数有 64 项上限，路径和 reporter 缺失时不生成证据。受控本地 UDP echo 测试 `proxy_target_udp_response_reports_the_bound_path` 验证目标归属，与外层 `proxyEndpointUdp` 证据分开。
- Hysteria2 普通 QUIC、Salamander QUIC 和端口跳跃都通过注册的 connector 建立 UDP socket，因此仍经过配置的代理链。Hysteria2 可复用连接保存创建时的路径与代次，借出时按当前候选过滤并退休失效连接。端口跳跃的新 socket 限制在初始 QUIC PathId 上；当 connector 只能提供 generation 时，将继续传递该 connector 并要求代次不变，不会私自直连或另选观测路径。network reset 取消正在握手的旧连接构建；连接取消令牌也传给 `UdpHop`，阻止旧连接继续建立 hop socket。`port_hop_sockets_are_pinned_to_the_initial_path`、`unknown_port_hop_path_does_not_select_a_new_observed_path`、`network_reset_cancels_an_inflight_hysteria_dial` 和 `connection_retirement_cancels_a_pending_port_hop_socket` 覆盖路径约束与取消边界。
- XHTTP H3 的 QUIC connector 现在返回实际 UDP socket 的池上下文；上传/下载 H3 连接按路径和代次复用或退休，握手完成后再次检查路径资格。无法确认物理 PathId 的路径受控连接不进入可复用池。QUIC 层响应仅证明代理端点路径可用，不等于最终网站业务响应已成功。
- 最终验证：`cargo test -p clash-lib --lib --all-features --locked`（821 passed、0 failed、12 ignored）、`cargo test -p clash-lib --lib --all-features --locked hysteria2::`（10 passed）、`cargo check -p clash-lib --features hysteria --locked`、`cargo check -p clash-lib --no-default-features --locked`、`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、格式和 diff 检查均通过。此前 `cargo check -p clash-lib --no-default-features --features hysteria --locked` 未通过，错误是精简 feature 组合触发的既有 `dead_code` deny（`dns_client.rs`、`app/net/mod.rs`、`app/network.rs`、`common/tls.rs`），本轮未放宽 lint 或修改无关 feature 边界。
- 尚未覆盖代理链逐跳 PathId、端口跳跃在真实 Hysteria 服务器上的多轮切换，以及绑定失败后跨多物理 NIC 的真实恢复；Docker Hysteria 服务器、真实双网卡和物理切换均未运行。上述受控状态机测试不替代代理服务端协议验收。

### 最终复核

- `cargo test -p clash-lib --lib --all-features --locked`：753 passed、0 failed、11 ignored，耗时 7.53 秒；覆盖双族 UDP、自动观察生产恢复方法、DNS deadline、池故障隔离、H2 健康流保留与 WireGuard 生命周期。
- `cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`：通过。
- `cargo test -p clash-lib --test direct_udp_integration_tests --test api_reload_tests --test api_tests --locked -- --test-threads=1`：最终重跑通过（3 + 4 + 8）。
- `cargo fmt --all -- --check`、`git diff --check`：通过。Cargo.lock 无变更，原有 AGENTS/Nix/submodule/脚本改动保留。
- 不将未运行的 workspace 全回归、Docker 协议服务器、吞吐、Linux/Windows 编译或物理切换标为通过。

补充复核：`cargo test -p clash-lib --lib network_reset_cancels_stalled_xhttp_construction --all-features --locked` 实际执行 1 个测试并通过，模拟不返回响应的对端，reset 取消连接构建后及时取得锁，并换用新取消 token。随后全 feature 单元回归 753 passed、11 ignored。最后增加的平台能力字段 `automaticSupported` 已通过全 feature 编译与测试。

一次过滤运行 `cargo test -p clash-lib --lib proxy::transport:: --all-features --locked` 得到 208 passed、1 failed：现有 Reality `test_connection_has_required_methods` 在两个 Rustls provider 同开、其他测试未初始化 provider 的情况下 panic；未修改该非本轮测试，保留其隔离运行的初始化问题。完整全 feature 测试通过不能证明该过滤命令已通过。

## 状态机与可观测性迭代（2026-10-02）

本轮聚焦恢复状态的可信性，不将前述硬件验收或完整任务监督标为完成。

- `app/runtime_state.rs` 是运行时状态转换入口：应用生命周期使用枚举；网络观察、恢复、等待响应、收到响应、离线及失败分别表示。停止/失败后拒绝恢复完成和流量证据；启动监听失败明确进入 failed，取消中的恢复记录 cancelled。
- `/runtime` 与 `/network` 返回同一把锁下克隆的状态快照；原 reset 返回字段不变。新增 `application`、`configVersion`、`networkVersion`、`lastOperation`、`transitions`、`trafficEvidence`、`observationError`、`nextRetryAtMs`、`rejectedStaleResults`、`droppedEvidence`。时间为 Unix 毫秒；重试时间是绝对计划时间，不是会随读取减少的倒计时。
- 操作包含原因、三个版本标记、开始/结束时间、耗时、结果和接口/DNS/连接池独立报告。`refreshed` 只表示资源刷新完成，不证明远端可达。状态转换历史限制 32 项，流量证据每个版本最多四种，证据通道容量 128；满时不阻塞转发并累计丢弃计数。
- 新 TCP/UDP 流在拨号之前捕获版本，收到非空远端响应才报告一次；Linux 零拷贝读取也接入。旧连接不会被重新标记成新版本。`trafficVerified` 只证明 `trafficEvidence` 指明的路径收到过响应，不代表全部代理、DNS、IPv4/IPv6 或应用功能健康；不会解除 DNS/池失败。
- 手动恢复失败会保留重试需求；不变的网络快照不能抹除恢复失败。只有对应成功恢复解除组件错误；网络观察错误单独保存。

### 修复前后证据

`cargo test -p clash-lib --lib unchanged_snapshot_does_not_clear_failed_manual_recovery --locked` 修复前实际失败：失败恢复后下一次相同快照将 degraded 清为 awaitingTraffic；修复后实际执行一个用例并通过。状态单元测试覆盖部分失败、旧操作/配置/网络版本、终止状态、只报告一次及有界队列。UDP 集成通过 `/runtime` 等待真实响应证据，验证证据版本等于最后恢复版本。

### 边界与下一步

应用 `running` 当前表示生命周期已启动并完成现有监听 readiness，尚未汇总每个长驻任务的持续存活状况。网络采样与恢复仍由同一个控制任务串行执行，恢复期间不会独立采样；版本防护拒绝已知旧版本，不能据此承诺立即发现恢复期间发生的另一轮物理切换。进程级实际接口/mark/TUN 变量仍沿用已有租约保护和适配方式，本轮没有迁移成一个原子绑定快照。

下一代码切片：独立、可取消的最新网络快照采样；恢复结束前核对更新快照；为 API/DNS/TUN/inbound 长驻任务建立持续健康报告与退出监督。之后在专用双网卡环境完成既有物理切换验收。上述工作继续以新连接自动恢复、旧连接尽力保留或明确结束为目标，不把有限路径证据称为全局健康。

### 本轮实际验证

- `cargo test -p clash-lib --lib --all-features --locked`：最终 760 passed、0 failed、11 ignored。
- `cargo test -p clash-lib --test direct_udp_integration_tests --test api_reload_tests --test api_tests --locked -- --test-threads=1`：3 + 4 + 8 passed；随后只新增取消结果记录、启动失败状态及单元用例，最终核心回归与 lint 覆盖这些变更。
- `cargo check -p clash-lib --no-default-features --locked`、`cargo check -p clash-rs --locked`：通过。
- `cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check`：最终通过。
- 未再次运行提权 TUN 测试、物理切换或其他平台运行；不改变前述验收缺口。保留用户既有改动，没有提交或推送。

## UDP 路径决策缓存策略版本修复（2026-10-09）

- 基线：Chimera `redacted-client-snapshot-0979`（`master`），工作区初始无未提交改动；参考目录 `ref/` 为本地 `39d06a4`，本轮仅修改本地缓存版本使用，不迁移参考实现。
- 问题：`Dispatcher::dispatch_datagram` 创建 `UdpFlowDecisionKey` 时将 `policy_generation` 固定为 `0`。当 `/network` 的路径偏好更新而物理网络版本未变化时，同一目标持续复用旧缓存，错误归属旧策略；有界缓存空闲超时不足以处理持续活跃的 UDP 流。
- 修复：统一取得当前 `network_version` 与 `policy_version` 并使用二者作为缓存键；在读取前刷新临时路径偏好到期状态。网络状态提供不复制完整路径候选的版本读取；路径规划返回时、使用缓存路径前和建立 UDP association 后同时核对策略与网络版本。版本失效时丢弃当前包或新建 association，不使用过期的路径选择。
- 回归：`udp_flow_decision_cache_invalidates_after_policy_change` 在修复前实际执行 1 个用例并失败（`left: 0, right: 1`），修复后 1 passed；既有 `udp_flow_decision_cache_is_scoped_to_target_and_inbound_user` 1 passed。无默认 feature 的相同新用例 1 passed。
- 验证：`cargo test -p clash-lib --lib --locked` 为 686 passed、0 failed、12 ignored；`cargo test -p clash-lib --test direct_udp_integration_tests --locked -- --test-threads=1` 为 3 passed；`cargo check -p clash-lib --no-default-features --locked`、`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过，均在 `nix develop --command` 环境中执行。
- 未验证：真实双物理网卡的 UDP 路径迁移、活跃 socket 的端到端接管、Linux/Windows 真实平台运行仍待专用环境；本轮不修改网络/TUN 配置、不进行发布或推送。

## DIRECT fallback 出站身份一致性修复（2026-10-09）

- 基线：Chimera `redacted-client-snapshot-0979`（`master`），本轮开始时保留上一切片的 `dispatcher_impl.rs`、`runtime_state.rs` 与本计划未提交改动；本地 `ref/` 为 `39d06a4`，参考行为同样在目标出站缺失时使用 DIRECT 回退，本轮不调整兼容策略。
- 问题：TCP 取得 DIRECT fallback handler 后仍以原规则出站名选择 DNS resolver、路径规划与健康证据类型；UDP 的 fallback handler 也保留旧名称，导致 DIRECT 路径相关逻辑未执行，且缺少原始/实际目标区别。
- 修复：TCP/UDP 共用 `select_outbound_with_direct_fallback`，返回真实 handler、有效出站名和是否发生回退；只有查找返回 `None` 时才使用 DIRECT，查找或连接池重置的实际错误仍按错误处理。TCP 后续 DNS、路径和健康分类使用有效名称；UDP 有效名称仍可从 Proxy Group 取得活跃子节点，不改变普通组选路，fallback 的 Explain 保留原规则目标。
- 回归：新增 `missing_outbound_fallback_uses_direct_network_behavior_for_tcp_and_udp` 和 `outbound_fallback_only_happens_when_target_is_missing`，覆盖 TCP/UDP 缺失出站、DIRECT resolver、禁止 proxy-resolve-local 意外解析域名、存在的节点不触发回退、查找错误不回退、DIRECT 缺失的返回结果。
- 验证：`cargo test -p clash-lib --lib --locked` 为 688 passed、0 failed、12 ignored；`cargo test -p clash-lib --test direct_udp_integration_tests --test lan_proxy_tests --locked -- --test-threads=1` 分别为 3 和 2 passed；`cargo check -p clash-lib --no-default-features --locked` 通过。以上命令由 `nix develop --command` 在 macOS 上执行。
- 边界：未对可变更规则集的真实缺失出站场景进行端到端注入；此切片不修改 Proxy Group → DIRECT 的实际路径指令传递、不验证多网卡物理切换、不更改默认 DIRECT fallback 安全策略。未提交、未推送。

## Selector → DIRECT 真实路径证据修复（2026-10-09）

- 基线：本地 `master` `redacted-client-snapshot-0979`，参考 `ref/` 为本地 `39d06a4`；本轮开始时保留前三个文件的前两轮未提交改动。本轮聚焦 Selector/Direct 的 TCP 与 UDP，不改动网络配置或参考仓库。
- 原问题：TCP 对 Selector 的逻辑名称不识别已选择的 DIRECT 子节点，因而缺少 DIRECT 路径规划；Selector 的 `connect_*_with_path_selection` 没有透传到底层；`OutboundHandler` 默认 TCP 路径返回方法可以把规划候选当作执行结果。UDP 会话键、健康证据与 Explain 曾同时使用未验证的规划路径 ID。
- 修改：在 TCP 路径规划前读取 Selector 活跃子节点，用其名称选择 DIRECT DNS 与路径策略；Selector 的 TCP/UDP 特殊连接方法把路径指令交给当前选中的子处理器。默认 TCP `connect_stream_with_path_selection_result` 仅从返回流 `network_path_ids()` 获取已报告的执行路径，不再猜测候选。UDP 内部继续用规划路径 ID 区分会话，但 scoped 的响应健康证据只在该 ID 与 Datagram/Tracker 的已观测路径一致时生成；`get_observed_path_id` 从既有 `TrackerInfo.network_paths` 取得信息，不另存冗余状态。已连接 Explain 不再用规划 ID 兜底，失败和取消时也不将规划路径当作已建立连接。日志明确标识 `pathPlanned`。
- 回归：新增 `selector_forwards_tcp_and_udp_path_selection_and_preserves_observed_path`，用模拟子处理器验证 DIRECT/PROXY 切换后的 TCP/UDP 路径指令及返回路径；新增 `planned_udp_path_is_not_treated_as_observed_socket_path` 验证无实际 ID 或 ID 不符时不能构造 scoped 证据，并检查会话复用。现有 `outbound_handle_map_separates_sockets_by_selected_path` 同时核对已登记的实际路径。
- 已通过验证（本轮）：`cargo test -p clash-lib --lib --locked` 为 690 passed、0 failed、12 ignored；`cargo test -p clash-lib --lib --no-default-features --locked selector_forwards_tcp_and_udp_path_selection_and_preserves_observed_path` 为 1 passed；`cargo test -p clash-lib --test direct_udp_integration_tests --locked -- --test-threads=1` 为 3 passed；`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 全部通过，均在 Nix 环境执行。
- 仍需验证：真实双网卡/TUN 的物理路径验证、Selector 正在切换时从读取活跃节点到打开 socket 的并发窗口、嵌套 Selector 及其他代理组类型（Fallback/UrlTest/LoadBalance）均未在本轮覆盖；因此不能宣称所有代理组或竞态均已修复。未提交、未推送。

## Selector 单连接选路快照（2026-10-09）

- 基线：本地 `master` `redacted-client-snapshot-0979`，参考 `ref/` 为本地 `39d06a4`；开始前工作区已有前三轮未提交的五个文件修改，全部保留。本轮不修改参考仓库和系统网络配置。
- 复现依据：旧 Dispatcher 的 TCP/UDP 流先通过 `get_active_proxy()` 判断 DIRECT 并在异步 DNS/规划后调用原 Selector handler；后者在真正拨号时又调用 `selected_proxy(true)`，用户在这段间隔切换 Selector 会导致规划节点与实际拨号节点不一致。
- 修复：`PinnedOutbound::capture` 在每个 TCP/UDP 新连接开始规划前，沿 Selector 链固定最终的 `AnyOutboundHandler`，使用与实际拨号相同的 provider-touch 选择方式；DNS、路径规划、拨号共享快照结果。Selector 切换仅影响此后的新连接；成功连接后以由内到外顺序补齐原来的 Selector 链记录。嵌套 Selector 递归捕获，拒绝循环或超过 16 层的异常配置。非 Selector 组仍沿用当前逻辑，未改造 Fallback/UrlTest/LoadBalance。
- 回归：`pinned_selector_ignores_later_switch_for_tcp_and_udp` 在固定 DIRECT 后切至 PROXY，再验证 TCP/UDP 均使用原节点、新连接选择 PROXY、链记录不丢失；`nested_selectors_pin_leaf_and_preserve_chain_order` 验证嵌套捕获、切换内层后不影响旧连接、链顺序正确。测试为确定性快照/切换场景，非真实多线程竞态或双网卡实验。
- 验证：`cargo test -p clash-lib --lib --locked` 为 692 passed、0 failed、12 ignored；`cargo test -p clash-lib --test direct_udp_integration_tests --test lan_proxy_tests --locked -- --test-threads=1` 分别为 3 与 2 passed；`cargo test -p clash-lib --lib --no-default-features --locked pinned_selector_ignores_later_switch_for_tcp_and_udp` 为 1 passed；`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 全部通过。以上均在 `nix develop --command` 环境执行。
- 边界：单次拨号节点固定，不意味热更新的整个配置或 DNS/网络版本原子固定；Proxy Group 的非 Selector 动态组选路、代理链中的 Relay/Fallback、物理双网卡/TUN、其他 OS 实机尚待验证。未提交、未推送。

## Fallback / UrlTest / LoadBalance 单连接选路快照（2026-10-09）

- 基线：`master` `redacted-client-snapshot-0979`，参考仓库本地 `ref/` 为 `39d06a4`；前四轮 6 个文件的未提交修改全部保留，本轮没有提交/推送或改动系统网络配置。
- 问题：先前 `PinnedOutbound::capture` 只展开 Selector。Fallback 在健康状态变化、UrlTest 在延迟/可用性变化、LoadBalance 的 RoundRobin 在新流到来时都可能重新选择节点。Dispatcher 的 DNS 与路径规划如果依据组名而实际拨号由组内部再选子节点，会导致 DIRECT 物理路径与真实连接错位；LoadBalance 不能在规划与拨号阶段分别消费 RoundRobin 计数。
- 修复：沿用现有 `PinnedOutbound`，在 TCP/UDP 单次连接开始规划时把 Selector、Fallback、UrlTest、LoadBalance 沿组链展开到同一个最终子处理器。`GroupProxyAPIResponse::select_proxy_for_connection(&Session)` 允许 Session 感知的选路，Fallback 按健康状态调用原 `find_alive_proxy(true)`，UrlTest 沿用普通连接的 `fastest(false)`，LoadBalance 仅调用一次 `selected_proxy(true, session)`；新选出的节点决定 Resolver、DIRECT 路径规划、实际拨号与物理路径证据。连接成功后恢复由内到外的原代理组链顺序。Fallback 无可用子节点时返回明确错误，不再对空列表索引越界。其他类型（如 Relay）保留原逻辑。
- 确定性回归：`fallback_health_change_does_not_change_captured_tcp_or_udp`、`urltest_latency_change_does_not_change_captured_outbound`、`loadbalance_round_robin_selects_once_per_connection`、`selector_over_fallback_pins_direct_and_preserves_group_chain` 和 `empty_fallback_group_returns_error_not_panic` 均通过，测试覆盖捕获后节点状态变化、TCP/UDP 子节点调用计数、嵌套 Selector → Fallback → DIRECT 与链顺序。
- 验证：`cargo test -p clash-lib --lib --locked` 为 697 passed、0 failed、12 ignored；`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过；`cargo test -p clash-lib --test direct_udp_integration_tests --test lan_proxy_tests --locked -- --test-threads=1` 分别为 3 与 2 passed；`cargo test -p clash-lib --lib --no-default-features --locked path_selection_tests` 为 8 passed，均在 `nix develop --command` 中执行。
- 边界：这轮的测试是可控的选路快照/状态变化与普通本地 TCP/UDP 转发，**不是**真实 Fallback/UrlTest/LoadBalance 多网卡环境端到端测试；未覆盖 Relay 的多跳链、运行时热重载/Provider 变更的并发交错、真实双网卡/TUN 迁移、跨平台运行和多线程竞争压力测试。特别是策略决策取用的 `Session` 为选路时刻的路由会话（在代理本地 DNS 解析之前），后续需要针对基于地址的负载均衡规则单独确认兼容预期。

## 网络版本与连接池退役竞争（2026-10-09）

- 基线：`master` `redacted-client-snapshot-0979`，本地参考子模块 `ref/` 为 `39d06a4`。开始前保留前五轮九个文件未提交改动。范围仅限 `clash-lib/src/app/outbound/manager.rs` 的新连接池版本检查，不修改系统网络/TUN 或参考仓库。
- 调用链：运行时的手动网络恢复与配置热重载由控制循环串行处理；但网络观测状态可以异步更新，新连接的 `get_outbound_for_new_flow` 会等待 `pool_reset_gate`（其他流或网络恢复也使用此锁）。旧实现进入锁之前调用 `NetworkPathSource::snapshot()`，因此排队期间网络版本变化会使实际重置目标版本过期；重置过程中变化又会直接返回 `Interrupted`，即使新版本能够立即再清理一次。
- 修复：先获得 `pool_reset_gate` 和已有的 `pool_network_generation` 锁，再读取网络版本。若重置期间网络版本变化，重新获取最新快照并执行退役，最多三轮；成功仅将稳定的实际版本写入 `pool_network_generation`。持续变化达到上限时返回 `Interrupted`，不错误地把过期版本标记为完成；重置处理器的实际错误保持立即返回。已有失败后重试测试使用可多次调用的 `FnMut` 回调。
- 可控并发回归：`network_change_during_pool_retirement_retries_new_generation` 验证重置中观测变更时二次执行退役、最终记录版本 2；`queued_flow_uses_latest_generation_after_concurrent_reset` 通过 `Notify` 控制第一个流在退役中暂停，网络变化后第二个排队流不重复执行；`continuously_changing_network_bounds_pool_retirement_retries` 验证三次上限、错误类型和不记录过期版本；原有 `stale_pool_generation_resets_once_and_retries_after_failure` 继续通过。未为热重载启动/回滚的完整数据面执行集成测试。
- 验证：`cargo test -p clash-lib --lib --locked` 为 700 passed、0 failed、12 ignored；`cargo test -p clash-lib --test direct_udp_integration_tests --test lan_proxy_tests --locked -- --test-threads=1` 分别为 3、2 passed；`cargo test -p clash-lib --lib --no-default-features --locked pool_retirement` 为 2 passed；定向排队及原有失败测试均单独通过；`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 均通过。上述命令在 `nix develop --command` 中执行；all-features Clippy 曾因 `clash-lib/build.rs` 调用 Dashboard `npm ci` 花费较长时间，但最终正常退出。
- 未完成：配置热重载和真实网络切换交错的端到端场景、手动重置和热重载同时由外部控制时的资源切换、某个无关出站池重置失败导致全局新连接失败的故障隔离、Linux/Windows 实机，以及实际多网卡/TUN 长跑压测。此切片不解决这些独立问题。未提交、未推送。

## 出站连接池故障隔离（2026-10-09）

- 基线：本地 `master` `redacted-client-snapshot-0979`、参考子模块 `ref/` 为本地 `39d06a4`。本轮之前保留前六轮 10 个未提交文件修改；未改动参考仓库、依赖或系统网络配置。
- 问题：旧 `get_outbound_for_new_flow` 在新网络版本首次查询时执行全量连接池退役，任何一个不相关 handler 的错误/超时都会使所有出站查找失败；简单忽略全局错误又可能让失败 handler 复用旧池。
- 修复：仍对 registry 与 Provider 中的已知 handler 做去重、带超时的全量退役，但按实际 handler 身份记录各自成功或失败；稳定网络版本可标记已完成全量扫描。正常出站不受其他池错误影响，失败或新替换的 handler 在新连接前单独重试池退役，失败则拒绝使用该 handler，不触发 DIRECT fallback。动态 Selector/Fallback/UrlTest/LoadBalance 的最终子节点在 Dispatcher TCP/UDP 捕获后验证；Relay 对其可见子处理器保守验证。按规则选 DNS 出站也捕获最终子节点并检查失败状态。手动网络恢复仍会聚合报告任一池的真实退役错误，但将稳定版本的正常池状态保留，避免后续新连接被无关错误阻断。
- 对象生命周期：成功集合使用 `Weak<dyn OutboundHandler>`，核对 `Arc::ptr_eq`，避免 Provider 热更新时复用同一内存地址误继承旧安全状态，也不强引用过期代理节点。
- 回归：`failing_pool_does_not_block_unrelated_outbound_and_stays_fail_closed`、`manual_pool_reset_reports_failed_pool_without_poisoning_healthy_flow`、`failed_pool_recovery_is_scoped_and_not_retried_after_success`、`retirement_bookkeeping_does_not_keep_replaced_provider_handler_alive` 通过；原有重置去重、失败重试及网络版本并发测试继续通过。
- 验证：`cargo test -p clash-lib --lib --locked` 为 704 passed、0 failed、12 ignored；`cargo test -p clash-lib --test direct_udp_integration_tests --test lan_proxy_tests --locked -- --test-threads=1` 为 3、2 passed；`cargo test -p clash-lib --lib --no-default-features --locked app::outbound::manager::tests::` 为 10 passed；`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 均通过。全部在 Nix 开发环境执行。
- 限制：本轮只模拟连接池成功/失败/恢复与生命周期；没有启动真实 VLESS/Hysteria2 故障代理或验证热更新时所有 DNS bootstrap 与 Relay 的异步内部出站；未覆盖两个不同 handler 共享同一底层 Transport 实例的特殊配置，也未做物理双网卡/TUN/跨平台运行。API 状态与已有连接对重置错误的反应保持原有逻辑。未提交、未推送。

## Windows GitHub Actions 回归工作流（2026-10-09）

- 现有 `.github/workflows/ci.yml` 的 `quality` 已有 `windows-latest`（Clippy、LAN 代理测试），`compile` 已有 Windows x64/x86/ARM64（PR 中部分目标跑 Cargo 测试）。新增独立的 `.github/workflows/windows-network-regression.yml` 不改变原 CI 或发布过程。
- 触发：`workflow_dispatch` 手动运行；`master` 的相关源码提交、面向 `master` 的相关 PR 自动运行（按 `clash-lib`、`clash-dns`、`clash-netstack`、Cargo/toolchain/workflow 文件过滤）。GitHub 官方要求 `workflow_dispatch` 工作流先存在于默认分支，才能通过 Actions UI 手动选择运行。
- 环境：`windows-latest` x64/MSVC、稳定 Rust、NASM、Protoc、PowerShell、依赖缓存。默认 feature 下执行 `clash-lib` 全库单元测试、`direct_udp_integration_tests`、`lan_proxy_tests`；无默认 feature 下分别执行 OutboundManager 故障隔离、Selector 路径与 Dispatcher 路径测试，全部串行指定 `--test-threads=1`。
- 隔离：只运行普通库测试以及回环 TCP/UDP socket 测试；`direct_udp_integration_tests` 的 `/network/reset` 只调用 Chimera 内部协调器，不更改 Windows 主机物理网卡/TUN/DNS/路由。此工作流不需要管理员权限或真实双网卡，不声称验证了物理 TUN 与网络切换。由于默认 feature 不包含 Dashboard，此专用工作流不调用前端 npm 构建，已有全 feature CI 保持原样。
- 验证状态：本地已使用 Ruby YAML 解析器校验工作流语法和触发/runner/steps 结构，并通过 `git diff --check`。**尚未推送/合并，不能声称已经在 GitHub Windows runner 上跑过这份新工作流**；下一步通过用户发起 PR，或将工作流加入默认分支后使用 Actions → Windows Network Regression → Run workflow。

## CI 跨平台 UDP 首包恢复与 Linux 诊断（2026-10-09）

- 基线：PR #56 对应 `test/windows-network-reliability-20261009`，Windows Network Regression/Windows Rust Quality 成功，但完整 CI 中 Linux x64 的 `/network/reset` 返回 HTTP 500、macOS AnyTLS UDP 偶发超时、Linux ARM 容器进程查询触发 `sock2proc` NETLINK_SOCK_DIAG panic。
- 可复现原因：本地 macOS 对 `integration_test_anytls_udp` 重复运行时捕获到 `discarding UDP socket created for a stale network path`，唯一首包在自动网络版本变化后被丢弃；此前的循环只消费新的 UDP datagram，不再处理旧首包。该竞态与真实网络版本切换有关，增加测试超时无法修复。
- 修复：Dispatcher 为尚未发送成功、因网络版本或路径策略过期而丢弃的 UDP 首包保留最多 3 次重规划机会。再次读取最新生成版本、重新选择路由和出站，避免在旧 Socket 上重发；真正的拨号错误/required 路径失败、已交给活动出站的包均不会盲目重放。补充 `stale_udp_first_packet_is_replayed_with_a_bounded_retry_budget` 测试确保有效载荷保留与有界重试。
- Linux ARM：上游 `sock2proc` 在 NETLINK_SOCK_DIAG 不受内核支持时对 socket 创建失败执行 `unwrap()`。Linux 进程识别结果不应影响数据转发，使用 `catch_unwind` 将异常降级为无进程名；不修改系统内核或配置。后续可考虑修复上游错误处理，避免 panic hook 输出。
- `/network/reset`：先增强 `api_tests` 的失败报告，输出 HTTP 500 的实际响应正文，用于区分 DNS/Pool 退役失败、网络观测失败、无物理路径和重复网络采样竞态；尚未据此改变 HTTP API 语义，也未降低成功断言要求。
- 本地验证：修复后 macOS AnyTLS UDP 重复运行 10 次均通过，第一次重试上限单元测试通过；全库/Clippy 等最终结果取后续实际执行日志。以上测试都在 Nix 开发环境运行，未使用管理员 TUN 或真实双网卡。本节的 Linux 根因必须以更新后的 GitHub Actions 日志复核；未完成前不得宣称整个 CI 全绿。

## macOS/Linux 热重载监听端口释放（2026-10-09）

- PR #56 的 CI #571 显示 macOS ARM64 `test_config_reload_via_empty_path_uses_stored_config_path` 中旧 SOCKS listener 已结束、替换监听器仍在旧端口得到 `EADDRINUSE`，API 状态 500；本地重复测试又复现 API Controller 自己的相同端口重绑定错误，严重时回滚后原 API listener 也无法重新绑定。
- 处理：在共享 TCP inbound socket helper 及 API Controller 上为 *AddrInUse* 增加最多五次有界的异步退避重试（25/50/100/200/400ms，累计不超过 775ms），避免单纯等待 task join 与 OS 端口释放之间的短暂竞争；其他 socket 错误即时返回，持久端口冲突依然不能被忽略。Socks、HTTP、Mixed、Redir、Shadowsocks、AnyTLS 的 TCP listener 统一调用新 helper；UDP/TUN socket 行为没有改动。
- 新增 `tcp_listener_retries_only_while_previous_bind_is_active`、`api_listener_rebinds_after_old_address_is_released` 可控测试；macOS 配置 reload 集成测试重复 8 次通过，`cargo test -p clash-lib --lib --locked` 707 passed / 12 ignored，完整 API 集成 9 passed，direct_udp 集成 3 passed，all-targets all-features Clippy 与格式检查通过。均在 Nix 开发环境执行。
- Linux x64 CI #571 已确认 `/network/reset` 在单独 API 集成测试中通过，但随后在正在执行的 `direct_udp_integration_tests` 的第一个网络恢复请求上再次返回 500；该测试已添加响应正文报告以便 CI 明确暴露失败成因。不在原因确认前放松 200 / socket 替换的断言。

## Linux 受限容器的网络观测退路（2026-10-09）

- CI #572 Linux x64/ARM64 的 `/network/reset` HTTP 500 已由测试响应正文定位为 `operation error: observation: A netlink request failed`。不能简单吞掉恢复错误或假装已观察到可用物理路径。
- 修复：Linux 优先用原有 rtnetlink 链路、地址与主路由证据；仅在 netlink 观测失败时，使用内核只读 `/proc/net/route`、`/proc/net/ipv6_route` 和 `/sys/class/net` 获取主表默认路由、真实链路状态。仍要求命中系统接口索引、route-up 标志、正确的默认目的地和接口地址，不把未知/不可用链路当成 verified；如果 procfs 也不可读取则保留真正错误。运行时会记录回退警告，禁止靠忽略错误满足 API 成功断言。
- 新增 Linux 特定默认路由解析回归，包含 v4/v6 网关与 metric、错误接口以及非默认/非 up 路由。不改动 Linux 系统路由、DNS、TUN 或容器权限。macOS 端本地全库/API/UDP 回归通过；Linux 平台编译/测试仍需后续 GitHub CI 验证。
- Windows Shadowsocks UDP 多 session 回包在 CI 曾超时，VLESS gRPC TLS 吞吐量 E2E 曾报告 `tls handshake eof`。本次未跳过或放宽这些测试，两者仍需分别验证真实失败原因。

## Windows Shadowsocks 双客户端重放与 VLESS gRPC Docker 就绪（2026-10-09）

- Windows x64 全量 Cargo 集成在 `integration_test_shadowsocks_udp_session_isolation` 中第二个客户端超时。日志证明同一 Shadowsocks 2022 客户端源地址 + `client_session_id` + `packet_id=0` 的首包在服务端被解密转发了两次，抢占 UDP echo 的第二次请求机会，第二个独立客户端无法得到响应。这不是提高等待时限能解决的问题。
- 修复：在 Shadowsocks 2022 UDP inbound 上增加按来源 / 客户端会话隔离的 128 包滑动重放窗口；只接受不重复的新 ID、允许有限乱序和客户端 session 重建；过期包、重复 packet id 直接丢弃，最多保留 2048 个来源的窗口，避免无限占用内存。并不会影响没有 SS 2022 控制信息的旧算法。
- 回归：`shadowsocks_2022_duplicate_packet_is_not_forwarded_twice` 在启用 all features 的单元测试中通过；本地 macOS 四个 Shadowsocks TCP/UDP 集成用例（包括两个客户端共用目标）均通过，Windows 仍需本轮后续 GitHub CI 复核。
- VLESS `test_vless_grpc_tls` Docker E2E 曾报告 `tls handshake eof`；原测试只等待 Xray TCP 端口可连接，再 sleep 一秒，不能证明服务端已经完成 TLS/h2 初始化。为测试容器启动增加真正的 TLS 握手加 h2 ALPN 就绪探测，有界 20 秒超时；不重试已发送的应用请求、不影响生产 TLS/GRPC 实现。Docker 运行结果待 CI；未通过前不宣称修复完成。

## Linux ARM64 SOCK_DIAG 与复核补丁（2026-10-09）

- CI #573 Linux ARM64 单独的 SS 2022 TCP 多用户测试出现 `sock2proc` 内部 netlink socket `EPROTONOSUPPORT` panic 记录、以及上层 `early eof`。原 `catch_unwind` 仍会运行不受支持的库调用并触发 panic hook。现在在 Linux 进程归属查询前使用 `libc::socket(AF_NETLINK, SOCK_DGRAM|SOCK_CLOEXEC, NETLINK_SOCK_DIAG)` 探测一次内核支持能力，随即 close；不支持时跳过可选的进程名，阻止调用上游库；后续调用仍保留异常隔离。ARM64 TCP 归属用例还需新 CI 证实。
- 同轮 macOS ARM64 SS UDP 双客户端测试也出现一次首包超时。新增的 AEAD2022 包去重解决了 Windows 日志中明确的相同客户端 session+packet-id 重复转发，但不宣称已经排除全部启动时序或 UDP 送达故障。下一次 GitHub CI 继续保留相同真实集成测试。

## 合并前 ARMv7/i686-musl CI 闭环（2026-10-09）

- PR #56 commit `redacted-client-snapshot-0586` 的 Windows regression、Windows/macOS/Linux quality 和 x86_64 Linux 完整 CI 通过；跨平台测试中 ARMv7 `lan_proxy_tests` 出现 `SOCKS-IN` 与 `MIXED-IN` **同用端口 36325** 的确定性冲突。原因是四次独立的 `bind(0)` 后立即释放，内核可能再次分配相同端口。测试改为同一时间保留四个通配 IPv4 TCP socket，再统一取端口，增加 32 轮互异性检查，绝不吞掉启动失败。
- 同轮 i686 musl `ss2022_tcp_attributes_traffic_to_authenticated_user` 出现 `UnexpectedEof`，但缺少握手失败证据。原 `ClashInstance::start` 仅等待传入列表的 **首个 API 端口**；在慢速 cross/QEMU runner，不能由 API ready 推断 Shadowsocks server TCP 或 client SOCKS TCP listener ready。本测试增加真实业务监听端口 `wait_port_ready` 的启动同步，且四个测试服务端口同时保留以避免重复分配。这里只消除已知时序隐患，不宣称已定位所有架构兼容问题，需后续 i686 musl 真实运行复核。
- macOS Nix 验证：`cargo test -p clash-lib --test lan_proxy_tests --all-features --locked -- --test-threads=1`（3 passed）、`cargo test -p clash-lib --test shadowsocks_multiuser_tests --all-features --locked -- --test-threads=1`（2 passed）、all-features Clippy `-D warnings`、fmt/diff check 均通过。绝不因多平台 CI 失败而跳过跨平台测试。

## Shadowsocks 双客户端回显测试生命周期（2026-10-09）

- 在 PR #56 `redacted-client-snapshot-1530` CI 中，ARMv7 GNU hard-float 的 LAN 代理 Cargo 测试已通过；Linux aarch64 GNU 的 `integration_test_shadowsocks_udp_session_isolation` 仍出现第二客户端超时。该测试的 UDP 回显 target 仅在收到**两个报文**后退出，收到重复报文就会提前关闭，使独立的第二客户端无回包。即使 SS2022 inbound 有自己的包重放过滤，测试不能依赖底层 UDP 网络恰好传输两个报文。
- 测试修复：回显 UDP socket 在测试生命周期中持续回应，两个独立客户端的完整 payload 回包断言均成功之后才主动 abort 回显任务；超时断言保持不变，绝不跳过或放宽。Shadowsocks E2E pair 也改为同时占有四个随机服务端口作预约，并分别等待真正的 Shadowsocks TCP 与 SOCKS TCP listener ready，避免慢速 cross/QEMU runner 的控制面就绪与代理就绪竞态。
- 本地 `cargo test -p clash-lib --test shadowsocks_integration_tests --all-features --locked -- --test-threads=1` 4/4 通过；Clippy all-features `-D warnings`、fmt/diff check 通过。跨平台 CI 仍需新提交后复核。

## 跨平台根因复核：区分代码、测试与环境（2026-10-09）

- **不要将跨平台 CI 失败一概归为 Runner 问题。** PR #56 `redacted-client-snapshot-0500` 的最新 CI 显示 GNU Linux x86_64、Windows x86_64、macOS ARM64、ARMv7 均通过，但 Linux x86_64-musl 的 SS2022 TCP 用户归属测试报 `UnexpectedEof`，Linux i686-musl 的 AnyTLS UDP 测试在十秒后无回包且 echo 目标未接收包。x86_64-musl (`-F perf`) 与 GNU (`-F plus`) 的有效 feature 等价：`perf = ["plus"]`，因此 feature 开关本身不能解释两者差异；然而 musl libc、cross 容器运行环境和内核网络行为仍可能影响时序。单靠 OS/ABI 对比不能证明是库缺陷或平台缺陷。
- **测试协议错误，已修复：** `shadowsocks_multiuser_tests` 的 TCP echo 服务器原先只执行一次 `read()`，立即把不一定完整的前缀回写并关闭 TCP 连接；客户端却要求 `read_exact(payload_len)`。TCP byte-stream 不保证一次 read 等于一次 write，分片或读短会直接诱发 `UnexpectedEof`。改成 echo 服务端对明确的 payload 长度 `read_exact()` 后再回写完整消息，所有字节断言保留。这是与平台无关的测试缺陷，在不同 libc/调度下暴露概率可能不同。
- **生产状态缺陷，失败先行确认：** PR 新增 SS2022 UDP anti-replay 窗口曾只按客户端 SocketAddr 保存当前 session；相同 socket 的 A(0)→B(0)→A(0) 会错误接纳最后的 A(0)。新增测试 `replay_from_previous_session_must_not_be_accepted_after_session_change` 在旧实现实际失败，修复为键 `(source, client_session_id)` 的 128-bit 有界滑窗，仍允许 session 切换与乱序合法包，不跨 session 重置已见过的序号。缓存总项数限制 2048，并以淘汰换取有界内存；不能声称对无限久以前的 session 提供持久抗重放保证。
- **musl AnyTLS UDP 根因暂未证明：** 当前只有 SOCKS5 UDP 单发 10 秒无回包、目标 echo 未收到的证据，不能由此判定底层 UDP 不支持，也不能只加大超时。测试为 musl 环境开启端到端 debug 日志，并在发出 SOCKS5 UDP datagram 时记录 relay/target 地址。还同时保留四个唯一的监听端口、分别等待 AnyTLS 和 SOCKS 业务端口就绪，以排除已知端口/启动竞态；协议断言和超时阈值未改变。等 Linux i686-musl 的下一轮完整 CI 判断 datagram 卡在 SOCKS、AnyTLS UoT 还是网络规划层。
- **平台证据边界：** 这里的本地 all-features 单元、Shadowsocks 多用户与 AnyTLS TCP/UDP 集成测试是在 macOS/Nix 运行，不代表 musl 或 i686 真实运行通过。Linux 专用网络采样/sock_diag 检查和实际 ABI 差异仍必须用各 Runner 的日志确认。主分支合并前尤其要求 musl 原失败目标的可复现验证和 CI 结果，不通过 skip、`allow-failure` 或降级断言伪造绿灯。

- **更正 AnyTLS UDP 旧诊断歧义：** 原日志 `echo_server_received_packet={echo_task.is_finished()}` 只检查回显任务是否结束，不能证明报文有没有到达，尤其无法区分目标收到报文后尚未回写与真正没有收到。新测试在 UDP echo `recv_from()` 成功后用 `AtomicBool(Release)` 记录真实到达事实；超时日志分别报告 `echo_server_received_packet` 和 `echo_task_finished`，避免用任务结束状态推断网络丢包。测试成功条件、原有 10s 截止与端到端回包断言保持不变。

## PR #56 CI #579：ARM 回归复核与候选修复（2026-10-09）

- 基线：PR #56 `redacted-client-snapshot-0573` 的 CI run `38024440994` 中，`aarch64-unknown-linux-musl` 执行 `api_smoke_tests::test_memory_endpoint` 时记录 `qemu-aarch64: QEMU internal SIGSEGV {code=MAPERR, addr=0x20}`；这是 QEMU 报告的内部故障，尚不能归因于 Rust 内存错误或证明 `/memory` 处理函数已经进入。Linux 内存统计库默认解析完整 `/proc/self/smaps`；本轮对 `memory-stats 1.2.0` 显式启用 `always_use_statm`，改用轻量但精度略低的 `/proc/self/statm`。这是收窄潜在触发条件和降低周期性统计开销的候选修复，不是已经由 ARM64 musl 实测确认的 SIGSEGV 根因。
- `armv7-unknown-linux-gnueabi` 的 `runtime_allow_lan_toggle_changes_access_policy` 在收到真实 LAN TCP 连接后，Dispatcher 明确记录 `network changed while validating outbound pool retirement` 并返回 `early eof`。对 `OutboundManager::ensure_outbound_ready_for_new_flow` 增加至多三轮的**新代次池退休及逐叶 handler 验证**；仅当观察到代次变化才重新尝试，失败池绝不授权，持续抖动仍返回 `Interrupted`。补充一次改变及持续改变时的单元测试。
- `armv7-unknown-linux-gnueabihf` 的 `integration_test_shadowsocks_udp_session_isolation` 仅有第二客户端单次 UDP 回包超时证据，根因仍未证实。E2E 用例改为两个客户端并行发送，未收到回包则每 400ms 重发各自独立 payload，且整体仍受原 10 秒（Windows 30 秒）截止约束；继续严格验证每个客户端的完整 payload 和回包源地址，持续丢包、错误会话或串包依旧失败。此处修复的是测试对 UDP 单发可靠性的错误假设，不宣称修好了尚未定位的协议缺陷。
- 本地 Mac 定向单测 `new_observation_during_leaf_validation_retires_pools_again`、`constantly_changing_observation_cannot_authorize_leaf_pool` 已各 1/1 通过；`cargo test -p clash-lib --test shadowsocks_integration_tests -F shadowsocks --locked -- --test-threads=1` 为 4/4 通过；`cargo test -p clash-lib --test lan_proxy_tests --locked -- --test-threads=1` 为 3/3 通过；`cargo test -p clash-lib --test api_smoke_tests --locked -- --test-threads=1` 为 4/4 通过；`cargo test -p clash-lib --test missing_outbound_fails_closed --locked` 为 1/1 通过；`cargo test -p clash-lib --lib --all-features --locked` 为 859 passed、12 ignored、0 failed；`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 均通过。ARM 交叉 CI、musl 实机/QEMU 对照、release 吞吐结果未由本分支验证；PR #56 不包含这些新候选修复，合并前必须在相同目标重跑验证。

## PR #56 CI #580：Linux 32-bit 内存统计溢出（2026-10-10）

- PR #56 commit `redacted-client-snapshot-0511` 的 CI #580（run `38036874574`）中，`armv7-unknown-linux-gnueabi` 的 `api_resource_tests::test_get_connections_rest` 因 `memory-stats 1.2.0/src/linux.rs:81` 的 `attempt to multiply with overflow` 失败。实际溢出的是库为 `virtual_mem` 执行的 `total_size_pages * page_size`；Chimera 的 `/memory`、`/connections` 统计只需要 `physical_mem`（RSS），不消费 `virtual_mem`。不能因此把 LAN 允许策略视为失败。
- 修复：Linux 内存统计入口改为直接读 `/proc/self/statm` 的 RSS 第二列，页面大小来自 `sysconf(_SC_PAGESIZE)`，`u64` 计算使用 saturating multiplication，转换为 `usize` 时截顶，解析/系统调用失败返回 0（与此前无统计结果的降级契约一致）。不再计算无用的虚拟内存；其余平台继续沿用 `memory-stats`。移除此前为 QEMU 限制启用的 `always_use_statm` feature，因为 Linux 生产路径不再调用该库。
- 回归：加入覆盖虚拟地址空间超过 32-bit `usize`、缺损输入和 RSS 极值的纯解析单元测试。本地 macOS `cargo test -p clash-lib --lib linux_statm --locked` 2/2、`cargo test -p clash-lib --test api_resource_tests --all-features --locked -- --test-threads=1` 7/7、`cargo test -p clash-lib --test api_smoke_tests --all-features --locked -- --test-threads=1` 4/4 均通过；`cargo test -p clash-lib --lib --all-features --locked` 为 861 passed、12 ignored；all-features Clippy `-D warnings`、fmt、diff check 通过。这些不能代替 ARMv7 native/QEMU 证据。CI #580 的 `aarch64-unknown-linux-musl` 与 `armv7-unknown-linux-gnueabihf` 任务被取消，仍需要在新提交的完整 CI 里重新运行原失败目标。禁止以跳过测试或吞掉失败掩盖问题。

## PR #56 CI #581：ARM64 musl 的 SS2022 TCP 用户归属回归（2026-10-10）

- GitHub Actions run `38075763254`、job `114283646090` 的 `aarch64-unknown-linux-musl`：`api_smoke_tests` 4/4、普通 Shadowsocks TCP/UDP/双客户端会话隔离 4/4 均通过，`shadowsocks_multiuser_tests::ss2022_udp_attributes_traffic_to_authenticated_user` 也通过；但 `ss2022_tcp_attributes_traffic_to_authenticated_user` 在等待完整回显时发生 `UnexpectedEof`（测试文件 `read_exact`）。单凭该日志无法证明是 SS2022 握手失败、网络代次变化还是 TCP 关闭竞态。
- 本轮首先消除可控的测试半关闭竞态：TCP echo target 在 `read_exact` 收到完整请求后继续严格核对字节、`write_all` 和 `flush`，等待测试客户端确认完整回显才 `shutdown`。客户端保留 `read_exact`、字节一致、user1 有双向流量及 user2 无归属等全部断言；在 15 秒内没有完整回显仍失败，没有引入连接重试或放宽安全策略。两个代理实例的日志级别提高到 warn，以便 CI 留下真实握手或流量拒绝原因。
- 本地 macOS 使用 `cargo test -p clash-lib --test shadowsocks_multiuser_tests --all-features --locked -- --test-threads=1` 连续运行 12 轮，每轮 TCP/UDP 2/2 通过；`cargo test -p clash-lib --test shadowsocks_integration_tests --all-features --locked -- --test-threads=1` 4/4 通过。此修改属于对测试生命周期的针对性消歧和候选修复，而不是已经证明的 musl 原因；需在新的 ARM64 musl CI 运行中验证。`wait_port_ready` 会建立并立即关闭一个探测 TCP 连接，因而 warn 日志可能存在独立的探测握手 `early eof`，不可直接据此认定业务连接失败。

## Missing outbound selection: fail closed

A route, proxy group, or runtime mode must explicitly authorize DIRECT.
When a rule selects a named outbound that cannot be found at dispatch time,
TCP is closed and UDP datagrams are dropped rather than transparently falling
back to DIRECT.

## Why this matters

The configuration validator already rejects references to unknown proxies
at initial load. A missing handler can nevertheless occur at runtime if
outbounds or providers are being replaced, or if a route and registry are
temporarily out of sync. Treating absence as permission to use DIRECT
can expose destination traffic that the user intended to proxy.

The Dispatcher shares outbound resolution between TCP and UDP; a missing
handler has no substitute, while genuine lookup/pool errors remain errors.
Direct mode, an explicit DIRECT rule, and a group that has deliberately
selected DIRECT continue to use direct networking.

This is an intentional tightening of existing compatibility behavior. A
configuration that depended on an implicit direct fallback should add an
explicit MATCH,DIRECT rule (where direct traffic is intended) rather than
rely on a missing proxy name.

## Verification

- A regression test first demonstrated that a missing named outbound would
  select the available DIRECT handler; after this change it does not even
  query that handler.
- A separate test confirms an explicitly selected DIRECT handler works.
- An integration test confirms unknown names in static routing rules are
  rejected during configuration load.
- Existing composite TCP/UDP DIRECT integration tests and UDP recovery
  tests verify explicitly allowed traffic remains functional.

This does not claim that every possible dynamic registry race is exercised
end-to-end: those scenarios still need deterministic injectable runtime
lifecycle tests.

## 2026-10-20：规则附加参数与硬网卡约束（P0）

- 依据本地固定上游 `ref/` SHA `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b` 核对规则选项语义。
- `clash-lib/src/config/internal/rule.rs` 统一识别 `no-resolve` 与
  `interface=NAME`，重复、空值和未知选项报配置错误；
  `MATCH,DIRECT,interface=...` 按无 payload 规则解析，不错认代理目标。
  `DOMAIN-REGEX` 默认大小写不敏感。
- `app/router/mod.rs` 保留匹配规则的接口约束，
  `get_all_rules()` 快照仅对有约束的规则附加 `interface` 字段；
  无该字段时 JSON 形态不变。
- Dispatcher TCP/UDP 和 DNS `RuleDispatch` 把规则上的硬网卡约束写入
  `Session.iface`；网卡不存在、不可用或者编译未启用 `tun`
  时失败关闭/丢弃，而不是回退系统默认出口。明确网卡仍由各协议
  Connector/PathPlan 现有连接逻辑执行实际绑定。
- Classical `RULE-SET` 的子规则不可单独携带接口约束；
  如果子规则出现 `interface=...`，明确报错，要求把选项写在外层
  `RULE-SET,<provider>,<outbound>,interface=...` 上。
- 代码验收：macOS `cargo test -p clash-lib --lib --locked`：
  787 通过，0 失败，12 ignored；规则解析定向测试 14 通过；
  新 RuleMatcher 约束测试 3 通过；
  `cargo clippy -p clash-lib --lib --locked -- -D warnings` 通过。
  最小 feature 编译 `cargo check -p clash-lib --no-default-features --locked`
  通过。`cargo fmt --all -- --check` 通过。
- `cargo clippy -p clash-lib --all-targets --locked -- -D warnings`
  在默认 feature 的旧 `tests/api_protocol_tests.rs` 未使用导入/函数处失败；
  不是本次路由文件的诊断，尚未修复此测试 feature gate。
  `--all-features` 会启动 Dashboard 构建脚本的 `npm ci`；
  本机安装持续无进展后已取消，未把其视为通过。
- 尚未执行真实多网卡连接验证；特别是各协议对
  `Session.iface` 的全部路径绑定语义、旧流连接池行为仍按 B11 留待专用
  网络环境。对嵌套组合规则中的每个子项设置独立接口也不是本次支持范围。
- 原 `clash-lib/src/proxy/vless/datagram.rs` 未提交修改未纳入本切片。

### 2026-10-20 补充：`no-resolve` 适用类型严格校验

- 基线：Chimera 本地 `redacted-client-snapshot-0473`；
  `ref/` 固定 SHA `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`。
- 回归测试复现：此前 `DOMAIN,example.com,PROXY,no-resolve`
  会被接受而实际忽略；新增 `no_resolve_is_only_valid_for_ip_and_geo_rules`
  测试修复前失败（1 failed），修复后通过。
- `no-resolve` 仅允许 GEOIP、IP-CIDR/IP-CIDR6、SRC-IP-CIDR，
  其余规则明确报 `InvalidConfig`，同时保留合法的 `interface=`
  组合。SRC-IP-CIDR 的源地址本身就是 IP，兼容接受 `no-resolve`
  但无额外 DNS 解析可禁用。
- `RuleType::new` 是顶层规则与 Classical Provider 子规则的共同入口，
  校验置于此处，因此无效子规则同样不会静默绕过。
- macOS 本地已完成 `cargo fmt --all -- --check`；
  `cargo test -p clash-lib --lib --locked config::internal::rule::tests::`
  共 16 通过、0 失败；`cargo test -p clash-lib --lib --locked`
  共 789 通过、0 失败、12 ignored；
  `cargo clippy -p clash-lib --lib --locked -- -D warnings` 通过；
  `cargo check -p clash-lib --no-default-features --locked` 通过。
- 未运行 Dashboard 全 feature、实机多网卡、跨平台网络验证；
  本切片不变更运行时路由选项或协议 wire 格式。

### 2026-10-24：B10 API 与本地 UDP 恢复回归

- 基线：本地 `master` `redacted-client-snapshot-0915`；在 Darwin 上按默认 `clash-lib` feature 运行，不启用 Dashboard `--all-features`。
- `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --test api_tests --locked runtime_path_preference_updates_are_versioned_and_temporary -- --exact --nocapture`：1 项通过，覆盖偏好读取/更新、临时覆写、清除恢复、版本递增、effective-paths 与未知 Flow 决策查询。
- `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --test direct_udp_integration_tests --locked network_recovery_replaces_udp_socket_without_restarting_inbound -- --exact --nocapture --test-threads=1`：1 项通过；仅使用 loopback UDP echo 和本地 `/network/reset`，验证 socket 更换、runtime readiness、恢复证据及 UDP Flow 到 Explain 记录的关联，不修改宿主机网卡、路由、DNS 或 TUN。
- 这两项使 B10 的偏好 API/临时覆写和本机恢复链路有了实际测试证据；不代表 B8 代理端点多路径竞速、B7 全协议池行为或 B11 专用网络验收已完成。`--all-features`、其他平台及真实多网卡仍未验证。
- 随后 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --locked` 首次运行发现 `proxy::tun::datagram::tests::ipv4_tun_udp_non_a_privacy_and_excluded_forwarding` 的 mock 未声明新增的 `safe_srv_enabled()` 查询；为 mock 补上 `false` 预期后，完整默认单元测试为 972 通过、0 失败、12 ignored。定向用例通过；`cargo clippy -p clash-lib --lib --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过。该修复只调整测试夹具，不改变 DNS 行为。

### 2026-10-24：B8 代理端点多路径源地址回退

- 基线：本地 `master` `redacted-client-snapshot-1192`；测试只监听本机 loopback，不修改系统路由、接口、DNS 或 TUN。
- 新增 `proxy_endpoint_dial_uses_next_path_when_actual_source_mismatches`：安排 wildcard 源地址路径优先、具体 `127.0.0.1` 路径作为候选回退；确认两条路径均在计划和连接池上下文中可选。首个 TCP socket 到达本地 listener，但实际本地源地址与请求绑定不符而被丢弃，connector 随后用具体源地址路径成功；返回上下文必须指向该回退 PathId，并有界接收两次本地连接，避免 listener 残留。
- 定向测试通过：`CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --locked proxy::utils::proxy_connector::tests::proxy_endpoint_dial_uses_next_path_when_actual_source_mismatches -- --exact --nocapture`。完整默认单元测试 973 通过、0 失败、12 ignored；`cargo clippy -p clash-lib --lib --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过。
- 独立审查未发现阻塞项；审查确认路径计划顺序、实际 winner PathId、两次 listener 接收和有界等待均可检出候选跳过/不回退问题。审查者未独立重跑测试。此证据只覆盖本机 loopback 上的 TCP 实际源地址不匹配回退，不代表代理服务器互操作、连接池复用、其他 NIC/地址族或实机切换已验收。

### 2026-10-24：B7 SOCKS5 路径健康闭环

- 基线：本地 `master` `redacted-client-snapshot-0440`；测试使用 loopback 上的受控 SOCKS5 服务，不访问公网、不改宿主网络设置。
- 新增 `socks5_handshake_and_target_response_keep_the_dialed_path`：首选 wildcard 源路径连接后因本地实际地址不匹配而退出，具体 loopback 源地址路径赢得拨号；随后通过真实 SOCKS5 greeting、CONNECT 和隧道内 `target-request` / 单字节 `R` 目标响应。断言最终 `ChainedStream.network_path_ids()` 指向具体获胜 PathId，端点 2 字节握手证据与目标 1 字节响应证据分开记录，且获胜 PathId 下端点和目标各有独立的 `available` 健康记录。
- 定向用例通过：`CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --locked proxy::socks::outbound::path_health_tests::socks5_handshake_and_target_response_keep_the_dialed_path -- --exact --nocapture`。既有真实代理链测试 `cargo test -p clash-lib --test connection_chain_tests --locked -- --test-threads=1` 为 2/2 通过；完整默认单元测试为 974/974 通过、12 ignored；`cargo clippy -p clash-lib --lib --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过。
- 首版测试只等待两项路径结果，因此在证据收集断言处失败；检查运行时记录后发现失败尝试也会发送一个路径结果，现版显式消费三个有界事件并核对两种成功响应证据。独立审查发现长响应的精确字节数断言理论上受 TCP 短读影响，改为唯一单字节目标响应，并与 2 字节 SOCKS 握手响应区分。此项只验证本机 SOCKS5 流式代理路径，不代表 UDP、TLS/认证代理、其他协议池、Linux 实机或真实多网卡切换已完成。

### 2026-10-24：B7 Shadowsocks 路径健康闭环

- 基线：本地 `master` `redacted-client-snapshot-0698`；仅连接 loopback 上的 in-process Shadowsocks 服务端，不访问公网、不改宿主网络设置。
- 新增 `encrypted_handshake_and_target_response_keep_the_dialed_path`：首选 wildcard 源路径连接后因本地实际地址不匹配而退出，具体 loopback 源地址路径赢得拨号；本地 AES-256-GCM 服务端解密真实 Shadowsocks handshake 与 `target-request`，再加密返回单字节 `R`。断言服务端解析到目标与请求字节正确、客户端收到解密后的 `R`，最终链路保留获胜 PathId；端点加密 socket 响应和目标明文响应分别产生 `proxyEndpointTcp`/`proxyTcp` 证据，获胜 PathId 下端点与目标有独立的可用记录。
- 定向用例与全功能单元测试通过：`CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --all-features --locked proxy::shadowsocks::outbound::tests::path_health_tests::encrypted_handshake_and_target_response_keep_the_dialed_path -- --exact --nocapture` 通过；`cargo test -p clash-lib --lib --all-features --locked` 为 1144 passed、0 failed、12 ignored。默认单元测试 974 passed、0 failed、12 ignored；`cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过。
- 该受控测试证明本地 TCP Shadowsocks 加密流的握手后目标响应归属；未覆盖 Docker/远端 Shadowsocks 服务、插件、UDP、池复用或物理网络变化，不能替代其他代理协议互操作与 B11 实机验收。

### 2026-10-24：B7 Trojan TLS 路径健康闭环

- 基线：本地 `master` `redacted-client-snapshot-1017`；服务端绑定 loopback，使用测试生成的自签 TLS 证书并只在测试客户端跳过证书校验，不访问公网、不改宿主网络设置。
- 新增 `tls_handshake_and_target_response_keep_the_dialed_path`：首选 wildcard 源路径连接后实际源地址校验失败，具体 loopback 源地址路径回退成功；本地 TLS 服务端校验 Trojan SHA-224 密码帧、CONNECT 命令、目标地址和请求，再通过 TLS 返回单字节 `R`。断言获胜 PathId 沿链路保留，TLS endpoint socket 响应单独产生 `proxyEndpointTcp`，解密后的目标响应产生 1 字节 `proxyTcp` 证据，且端点/目标健康记录分别可用。
- 定向用例与全功能测试通过：`CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --all-features --locked proxy::trojan::path_health_tests::tls_handshake_and_target_response_keep_the_dialed_path -- --exact --nocapture` 通过；`cargo test -p clash-lib --lib --all-features --locked` 为 1145 passed、0 failed、12 ignored。默认测试 974 passed、0 failed、12 ignored。
- `cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings` 在 Dashboard 构建步骤的 `npm ci` 因 macOS `ENOTEMPTY`（`clash-dashboard/node_modules/lucide-react`）失败，Rust Clippy 尚未开始。为不删除 node_modules 中的用户 `.DS_Store`，改用明确列出除 Dashboard 外所有 Cargo feature 的组合运行 `cargo clippy -p clash-lib --all-targets --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked -- -D warnings`，通过。`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 此项证明受控本地 TLS Trojan TCP 握手后的健康证据归属；未覆盖远端 Trojan 服务、WebSocket/gRPC、UDP、连接池或多网卡实机切换。全 feature Clippy 的 Dashboard build 分支仍因用户数据保留和 `npm ci` 环境问题未验证。

### 2026-10-24：B7 AnyTLS TLS 路径健康闭环

- 基线：本地 `master` `redacted-client-snapshot-1612`；服务端绑定 loopback，使用测试生成的自签 TLS 证书并只在测试客户端跳过证书校验，不访问公网、不改宿主网络设置。
- 新增 `tls_handshake_and_target_response_keep_the_dialed_path`：验证 AnyTLS SHA-256 密码校验、v2 SETTINGS（含 padding scheme）、SYN、携带目标地址的 PSH 帧，以及 tunneled 请求/响应。首选 wildcard 源路径被服务器接收后关闭，具体 loopback 源地址路径回退成功；断言获胜 PathId 沿链路保留，TLS endpoint socket 响应单独产生 `proxyEndpointTcp`，AnyTLS 解帧后的目标响应产生 1 字节 `proxyTcp` 证据，endpoint 与目标健康记录分别可用。
- 定向用例通过：`CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --all-features --locked proxy::anytls::path_health_tests::tls_handshake_and_target_response_keep_the_dialed_path -- --exact --nocapture`。全库测试命令 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked` 为 1146 passed、0 failed、12 ignored；该组合启用所有 Rust feature，不启用仅驱动 npm 资源的 `dashboard` feature。
- 全 `--all-features` 库测试与 Clippy 均在 Dashboard `npm ci` 时因 macOS `ENOTEMPTY`（`clash-dashboard/node_modules/lucide-react`）失败，Rust Clippy 尚未开始。为保留目录中的用户 `.DS_Store`，未改动 `node_modules`；显式 Rust feature 组合下全库 Clippy `-D warnings` 通过。`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 此项证明受控本地 TLS AnyTLS TCP 握手后的路径和健康证据归属；不覆盖 sing-box/anytls-go 远端互操作、UDP-over-TCP、多路复用会话、池复用、其他路径 Explain 或真实网络切换。

### 2026-10-24：B7 AnyTLS UDP-over-TCP 回显

- 基线：本地 `master` `redacted-client-snapshot-0237`。测试服务端只绑定 loopback；证书在测试中生成，客户端跳过证书校验仅限测试，不访问公网、不修改宿主网络设置。
- 新增 `udp_over_tcp_echo_keeps_the_dialed_path_and_health_evidence`：本地 TLS 服务端校验 AnyTLS v2 认证与 SETTINGS/SYN 帧、特殊 UoT stream 目标、connect 模式和实际 UDP 目标，然后按 length-prefixed 格式回显完整数据。客户端核对回包 payload/source/destination、获胜 PathId、`proxyEndpointTcp` 与 `proxyUdp` 收发证据，并确认 endpoint 和 UDP 目标分别产生可用健康记录。
- 定向用例 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --all-features --locked proxy::anytls::path_health_tests::udp_over_tcp_echo_keeps_the_dialed_path_and_health_evidence -- --exact --nocapture` 通过。全 Rust feature 库测试命令 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked` 为 1147 passed、0 failed、12 ignored；Dashboard 外严格 Clippy 命令 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo clippy -p clash-lib --all-targets --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked -- -D warnings` 通过；`cargo fmt --all -- --check` 与 `git diff --check` 通过。`--all-features` 的完整测试/Clippy 仍被 Dashboard build `npm ci` 的 `ENOTEMPTY` 阻断，详情见上一条。
- 此项验证客户端 UoT 实际帧封装、UDP 回显及本机路径健康关联，不替代 anytls-go/sing-box 远端互操作、不同 MTU/大包、丢包/重连、多路复用与连接池切换测试。

### 2026-10-24：B7 VLESS TLS 路径健康闭环

- 基线：本地 `master` `redacted-client-snapshot-0555`；测试服务端绑定 loopback，证书在内存生成，客户端跳过证书校验仅用于测试，不访问公网、不改宿主网络设置。
- 新增 `tls_handshake_and_target_response_keep_the_dialed_path`：本地 TLS 服务端校验 VLESS 版本、UUID、空 add-on 长度、TCP 命令、VMess 地址编码与 `target-request`；服务端分次写入两字节响应头字段和单字节 `R` payload，验证客户端接受完整响应。TLS 层可能合并这些写入，因此这不证明客户端必然经历短读，也不覆盖短读恢复。客户端断言具体 loopback 源地址路径胜出、获胜 PathId 保留、endpoint TLS 收包产生 `proxyEndpointTcp`、VLESS 解包后的 `R` 产生 1 字节 `proxyTcp`，并核对该路径上的 endpoint/目标健康记录分别可用。
- 定向命令 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --lib --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked proxy::vless::path_health_tests::tls_handshake_and_target_response_keep_the_dialed_path -- --exact --nocapture` 通过。相同 Rust feature 组合全库测试为 1148 passed、0 failed、12 ignored；严格 Clippy `-D warnings`、`cargo fmt --all -- --check`、`git diff --check` 通过。
- 本轮验证基础 VLESS-over-TLS TCP 与路径健康闭环；未覆盖 Xray/远端服务互操作、REALITY/Vision/gRPC/WS、加密扩展、UDP、连接池或真实网络切换。完整 `--all-features` 仍受 Dashboard `npm ci` 的 `ENOTEMPTY` 限制；其余 Rust feature 已在上述命令中完整启用。

### 2026-10-24：B10 成功 UDP 的单条路径 Explain 查询

- 基线：本地 `master` `redacted-client-snapshot-0351`。测试复用 loopback UDP echo 与本地 SOCKS 入站，不访问公网、不修改宿主网络设置。
- 扩展 `network_recovery_replaces_udp_socket_without_restarting_inbound`：在 `/flows` 找到真实 UDP association 的 `flowId`，再从 `/runtime/network/path-decisions` 选出同一 Flow 的成功记录，调用 `/runtime/network/path-decision/{flowId}` 并断言单条接口完整返回与列表一致的 JSON 记录。
- 定向验证命令 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --test direct_udp_integration_tests --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked network_recovery_replaces_udp_socket_without_restarting_inbound -- --exact --nocapture`：1 passed。该 feature 集合覆盖所有 Rust feature，排除只触发 Dashboard npm 资源构建的 `dashboard`；`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 本项只补足现有成功 UDP decision detail 路由的真实 Controller 查询回归，不改变 API 实现；未覆盖 TCP 代理 Explain、失败/过期记录查询、认证拒绝或跨平台路径状态。

### 2026-10-24：B10 成功代理 TCP 的单条路径 Explain 查询

- 基线：本地 `master` `redacted-client-snapshot-1101`。使用本机两跳 SOCKS5 relay 和 HTTP target，不访问公网、不修改宿主网络设置。
- 扩展 `dialer_proxy_connects_through_a_local_socks5_hop`：完成通过 `upstream-hop → leaf-proxy` 的本地 TCP 请求/响应后，在 `/flows?include_closed=true` 取得 TCP `flowId`，从 `/runtime/network/path-decisions` 找到该 ID 对应的 `connected`、`route.outbound=leaf-proxy` 记录，再查询 `/runtime/network/path-decision/{flowId}` 并比对完整记录。
- 定向命令 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --test connection_chain_tests --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked dialer_proxy_connects_through_a_local_socks5_hop -- --exact --nocapture`：1 passed。`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 本项证明成功的受控 SOCKS5 多跳 TCP flow 可从 Controller `/flows` 追到 Explain 列表及单条详情；不覆盖其他代理协议、代理失败/过期记录、网络切换或远端互操作。

### 2026-10-24：B10 SOCKS 握手失败的单条路径 Explain 查询

- 基线：本地 `master` `redacted-client-snapshot-1422`。本地 SOCKS5 假服务接受 TCP 连接后立即关闭，不访问公网、不修改宿主网络设置。
- 新增 `proxy_handshake_failure_is_queryable_from_path_explain`：通过本地 SOCKS 入站发起连接，令 outbound 的 SOCKS 握手因对端关闭而失败；轮询 `/runtime/network/path-decisions` 取得 `route.outbound=failing-proxy` 且 `outcome=dialFailed` 的记录，检查有错误类别与失败原因，再用相同 `flowId` 查询单条详情并核对完整 JSON。
- 完整连接链集成测试命令 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --test connection_chain_tests --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked -- --nocapture`：3 passed。Dashboard 外全 Rust feature Clippy 命令 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo clippy -p clash-lib --all-targets --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 该记录验证 outbound connection setup 的失败结果可查询，错误发生在 TCP accept 之后的 SOCKS 握手阶段；不验证 TCP connect refusal 的逐候选 PathId 诊断，也不证明 TLS/各协议认证错误已有专用分类。过期记录 API、跨平台及远端互操作仍待验收。

### 2026-10-24：B10 单条路径 Explain 的 flowId 错误状态

- 基线：本地 `master` `redacted-client-snapshot-0911`。
- 扩展 `runtime_path_preference_updates_are_versioned_and_temporary`：在自动路径观察器不支持平台的早退之前，对 `/runtime/network/path-decision/{flowId}` 分别发送格式错误的 UUID 与格式正确但不存在的 UUID，确认返回 `400 Bad Request` 和 `404 Not Found`。
- 定向命令 `CARGO_TARGET_DIR=/private/tmp/chimera-client-capability-target cargo test -p clash-lib --test api_tests --no-default-features --features zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing --locked runtime_path_preference_updates_are_versioned_and_temporary -- --exact --nocapture`：1 passed。`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 这验证参数解析错误与缺失记录的 HTTP 状态；没有构造已过期但曾存在的记录，因此过期清理后的 API 行为仍未单独覆盖。

### 2026-10-24：B7 Dispatcher 代理 UDP 路径健康证据

- 基线：本地 `master` `redacted-client-snapshot-0660`；实现限定于代理 UDP association 的健康证据，不改变代理选路、DNS 或网络设置。
- 新 association 与复用 association 现在都可将连接器实际报告的首个本地 `NetworkPathId` 作为 `ProxyUdp` 健康证据路径。DIRECT 仍要求所选计划 PathId 与 socket 观测完全相等；缺少实际 PathId 时两类 outbound 都不产生路径级证据。`TrafficReporter` 继续按当前 operation/network token 丢弃旧代事件。
- 代理 UDP 回包仅更新其本机承载路径健康，不将经代理的远端目标登记为 DIRECT 目的地健康。成功响应可以证明承载路径有响应；该证据不携带目标，因此发送失败至多更新路径错误诊断字段，不增加独立失败计数，也不会据此将路径标为 `unavailable`。
- 新增 `proxy_udp_health_uses_observed_path_without_attributing_target_health`，并扩展 association cache 回归：代理无计划 PathId 时保留 connector 观测路径；DIRECT 的 planned/observed 不匹配仍拒绝证据。定向用例在默认和所有 Rust feature 组合下均通过。`cargo test -p clash-lib --lib --locked` 为 976 passed、0 failed、12 ignored；Dashboard 外全 Rust feature 库测试为 1149 passed、0 failed、12 ignored；`cargo test -p clash-lib --test direct_udp_integration_tests --locked -- --test-threads=1` 为 3 passed；Dashboard 外全 Rust feature 严格 Clippy、格式与 `git diff --check` 通过。
- 此切片的新增回归覆盖 Dispatcher 选用证据的 helper → `TrafficReporter` → `NetworkStatus` 记录链，以及 session cache 复用选择；测试注入 PathId，尚未在有物理网卡 PathId 的真实代理 UDP 服务端上跑完整端到端数据包。loopback connector 不会伪造物理路径，因此远端代理 UDP 互操作、非 loopback 实网与 B11 仍待验收。

### 2026-10-24：B10 Explain 记录使用单调时钟过期

- 基线：本地 `master` `redacted-client-snapshot-0503`；`ref/`、`ref-mihomo/` 与 `ref-meow/` 分别固定于 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。工作区保留既有未跟踪文件与 `ref-meow` 子模块状态。
- Explain 对外 `recordedAtMs` 仍是墙钟时间用于展示；私有存储另记单调 `Instant`，五分钟保留期限从状态接纳该记录时开始计算。这样系统时间回拨不会让旧记录继续留存，向前跳变也不会提前删掉新记录；容量上限、flowId 去重、版本检查及 JSON 结构不变。
- 扩展 `path_decisions_are_version_checked_bounded_and_expiring`：将记录的展示时间分别拨到远未来与过往，再单独控制单调存储时刻，断言过期只由单调经过时长决定，且新接纳记录不会因墙钟时间较旧而立即消失。旧实现会在两种断言上分别错误保留或删除记录。
- 验证通过：定向 `path_decisions_are_version_checked_bounded_and_expiring` 为 1 passed；默认 `cargo test -p clash-lib --lib --locked` 为 976 passed、0 failed、12 ignored；默认 `cargo test -p clash-lib --test api_tests --locked` 为 10 passed、0 failed。显式全 Rust feature 集合（`zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check,ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tproxy,redir,http_port,mixed_port,tracing`，不含驱动 npm 的 `dashboard`）全库单测为 1149 passed、0 failed、12 ignored，Dashboard 外全目标严格 Clippy `-D warnings` 通过；`cargo check -p clash-lib --no-default-features --locked`、`cargo fmt --all -- --check`、`git diff --check` 通过。
- 本项只改变 Explain 内存记录 TTL 的计时来源，不改变 API 响应时间字段或其他路径健康 TTL；真实 API 过期 404 路径和跨平台行为仍待验证。

### 2026-10-24：B10 过期 Explain handler 状态

- 基线：本地 `master` `redacted-client-snapshot-0474`。本项仅增加单元测试与测试专用时间推进辅助，不改变生产 handler/API 行为。
- 新增 `expired_path_decision_is_not_found_and_absent_from_list`：先写入有效 Explain 记录，再通过测试辅助将其单调存储时刻推进到 TTL 之外；直接调用单条 Controller handler 断言返回 404 和过期说明，再调用列表 handler 确认该记录已被清理。测试分别覆盖过期后的单条和列表语义，但未通过完整 HTTP router 请求。
- 默认 `clash-lib` 库测试为 977 passed、0 failed、12 ignored；显式全 Rust feature 库测试为 1150 passed、0 failed、12 ignored；Dashboard 外全目标严格 Clippy `-D warnings` 通过；`cargo fmt --all -- --check` 与 `git diff --check` 通过。初次 `--no-default-features` 单测构建被既有 `dns_client.rs` 测试参数 `unused_variables`（warnings deny）阻断；后续修复和受支持最小 feature 组合验证见下节。
- 这补足过期条目清理后的 handler 错误映射和列表排除证据；没有更改 Controller wire/API 结构，完整 HTTP router 的 TTL 过期请求仍待验证。

### 2026-10-24：DNS 测试最小 feature 组合

- 基线：本地 `master` `redacted-client-snapshot-0673`。`dns_stream_builder` 的测试根证书参数只会在 `aws-lc-rs` 或 `ring` 启用的 TLS 分支中读取；将参数命名为 `_tls_root_store` 保留原分支行为，同时让无 TLS backend 的 `cfg(test)` 编译通过。没有改变生产逻辑。
- 定向 `--no-default-features` Explain 过期 handler 测试为 1 passed。完整的零 feature 库测试可编译，但 22 个既有测试失败：它们无条件要求加密 DNS/TLS provider 或 TUN 能力；该组合不能代表功能测试的有效最小支持集。显式 `ring,tun,port` 组合的完整库单测为 786 passed、0 failed、12 ignored。
- 验证使用独立 `/tmp` target（本仓库 `target` 链接到的测试盘只剩 33 MiB，第一次编译因盘满退出；未清理或改动该用户 target）。复现命令：`CARGO_TARGET_DIR=/tmp/chimera-client-no-default-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p clash-lib --lib --no-default-features --features ring,tun,port --locked -j 6`。格式检查及 `git diff --check` 通过。
- 尚未做完整零 feature 测试分支的 cfg 整理；下一步应按 TLS、TUN 等 feature 为依赖这些能力的测试加精确条件，或清楚记录其不属于受支持的测试组合，避免把功能被关闭误报成运行时回归。

### 2026-10-24：B10 过期 Explain Axum route-level 验证

- 基线：本地 `master` `redacted-client-snapshot-0798`。将过期 Explain 测试从直接调用两个 handler 改为对 `/runtime/network/path-decisions` 与 `/runtime/network/path-decision/{flowId}` 的 Axum `oneshot` 请求。
- 列表请求先于详情请求执行，独立验证列表路由会排除并清理过期记录；随后详情路由返回 404 和过期说明。测试使用生产同一 `status_routes` 和 `/runtime` 挂载路径，但没有启动 TCP listener，也没有经过生产鉴权/CORS/trace middleware；listener 的真实 HTTP 测试仍待补。
- 验证：定向 `expired_path_decision_is_not_found_and_absent_from_list` 在 `--no-default-features --features ring,tun,port` 配置下 1 passed；`cargo fmt --all -- --check` 与 `git diff --check` 通过。该构建缓存位于 `/tmp/chimera-client-no-default-target`。同 feature 组合的首次 strict all-target Clippy 被既有 `clash-lib/src/proxy/transport/mod.rs:101` `items_after_test_module` lint 阻断；该测试模块位置已在后续小切片修正，见下文。

### 2026-10-24：B10 Shadowsocks TCP 单条路径 Explain 查询

- 基线：本地 `master` `redacted-client-snapshot-1638`。复用 loopback 上的 in-process Shadowsocks 加密服务端与 HTTP target，不访问公网、不修改宿主机网络配置。
- 扩展 `integration_test_shadowsocks_tcp`：真实完成 SOCKS 入站 → Shadowsocks TCP 加密代理 → HTTP target 的请求/响应后，从运行中的 Controller `/flows?include_closed=true` 取得目标 TCP Flow 与 `flowIds`，在 `/runtime/network/path-decisions` 中匹配 `route.outbound=shadowsocks-out` 的 `connected` Explain 记录，再查询 `/runtime/network/path-decision/{flowId}` 并要求单条 JSON 与列表记录一致。测试 helper 返回 client API 端口，其他 UDP 集成场景继续使用同一 pair helper。
- 完整 `shadowsocks_integration_tests` 为 4 passed、0 failed；针对该集成测试 target 的严格 Clippy `-D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。该测试验证本地 Shadowsocks TCP 的 Flow→Explain 列表→详情查询链，不代表 Shadowsocks UDP 的 Explain、远端实现互操作、TLS/认证错误细分、物理多网卡 PathId 或跨平台网络切换已验收。

### 2026-10-24：B10 Shadowsocks UDP 单条路径 Explain 查询

- 基线：本地 `master` `redacted-client-snapshot-1136`。扩展 `integration_test_shadowsocks_udp`，复用 loopback 加密 Shadowsocks server 与 UDP echo target，不访问公网或修改宿主机网络配置。
- 收到目标 UDP 回显后，测试从运行中 Controller `/flows?include_closed=true` 找出目标端口及其 `flowIds`，再从 `/runtime/network/path-decisions` 找到同 ID、`route.outbound=shadowsocks-out`、`outcome=connected` 的记录，最后查询单条详情并断言 JSON 一致。
- 完整 `shadowsocks_integration_tests` 为 4 passed、0 failed；针对该集成测试 target 的严格 Clippy `-D warnings`、格式和 diff 检查通过。本项覆盖本地 Shadowsocks UDP association 的 Flow→Explain 列表→详情链，不代表远端代理互操作、多 PathId UDP 实网切换或跨平台网络恢复已验收。

### 2026-10-24：B10 AnyTLS TCP/UDP 单条路径 Explain 查询

- 基线：本地 `master` `redacted-client-snapshot-1684`。扩展 AnyTLS 测试 pair 暴露客户端 Controller 端口，并共用一个回归辅助函数：按目标协议/端口从 `/flows?include_closed=true` 找到含 `flowIds` 的实际连接，再匹配 `route.outbound=anytls-simple`、`outcome=connected` 的 Explain 记录，查询单条详情并断言与列表一致。
- AnyTLS TCP 用例在 SOCKS5 → 本机 AnyTLS 加密服务端 → HTTP echo 请求/响应后验证 Explain；UDP 用例在 SOCKS5 UDP ASSOCIATE 经 AnyTLS UoT → 本机 UDP echo 回显后验证 Explain。测试只使用 loopback，不访问公网或修改宿主网络。
- `cargo test -p clash-lib --test anytls_integration_tests --features anytls,ring,tun,port --locked -j 6` 为 2 passed、0 failed；`cargo clippy -p clash-lib --test anytls_integration_tests --features anytls,ring,tun,port --locked -j 6 -- -D warnings`、格式与 diff 检查通过。本项不证明远端 AnyTLS 互操作、TLS 认证错误细分、真实多 PathId 切换或跨平台网络恢复。

### 2026-10-24：B10 Trojan TCP 单条路径 Explain 查询

- 基线：本地 `master` `redacted-client-snapshot-1216`。新增 `trojan_integration_tests`，使用 loopback TLS/Trojan 假服务端校验 SHA-224 密码认证、CONNECT 命令及目标地址，返回 HTTP echo 响应；客户端从实际 `/flows` 取得目标 TCP Flow，再关联成功的 `trojan-out` Explain 列表记录并核对单条详情。
- 该用例执行了客户端真实 TLS/Trojan 编码和认证及应用请求/响应，但服务端是同进程 loopback fixture，不代表第三方 Trojan 实现互操作，也不覆盖 Trojan UDP、WebSocket/gRPC、认证失败 Explain、真实多 NIC 或跨平台网络切换。
- `cargo test -p clash-lib --test trojan_integration_tests --features trojan,ring,tun,port --locked -j 6` 为 1 passed、0 failed；`cargo clippy -p clash-lib --test trojan_integration_tests --features trojan,ring,tun,port --locked -j 6 -- -D warnings`、格式与 diff 检查通过。

### 2026-10-30：B10 Trojan UDP 单条路径 Explain 查询

- 基线：本地 `master` `281f86e9bc7e8493eac297f00e2411d327317b80`。扩展 `trojan_integration_tests`：loopback TLS/Trojan fixture 校验 SHA-224 认证、UDP 命令、目标地址和数据帧；fixture 将负载转发到本机 UDP echo，再经 Trojan UDP 帧返回客户端。
- 客户端通过 SOCKS5 UDP ASSOCIATE 完成真实请求/响应后，从运行中 Controller `/flows?include_closed=true` 查找目标 UDP Flow，并关联同一 `flowId`、`route.outbound=trojan-udp-out`、`outcome=connected` 的 Explain 列表记录；最后查询单条详情并核对 JSON 一致。
- `cargo test -p clash-lib --features 'trojan aws-lc-rs anytls' --test trojan_integration_tests --locked -- --test-threads=1` 为 2 passed、0 failed。测试服务端是同进程 loopback fixture；本项不代表第三方 Trojan 服务端互操作、WebSocket/gRPC、远端代理认证失败 Explain、多 PathId UDP 实网切换或跨平台网络恢复已验收。

### 2026-10-24：B10 VLESS TLS TCP 单条路径 Explain 查询

- 基线：本地 `master` `redacted-client-snapshot-0934`。新增 `vless_explain_integration_tests`，本机 TLS/VLESS fixture 校验 UUID、TCP 命令、VMess 地址字段顺序与目标地址，返回 tunneled HTTP 响应；随后从实际 `/flows` 关联 `vless-out` 成功 Explain 记录并校验单条详情与列表一致。
- `cargo test -p clash-lib --test vless_explain_integration_tests --no-default-features --features ring,tun,port --locked -j 6` 为 1 passed、0 failed；`cargo clippy -p clash-lib --test vless_explain_integration_tests --no-default-features --features ring,tun,port --locked -j 6 -- -D warnings`、格式与 diff 检查通过。该项仅覆盖标准 VLESS-over-TLS TCP，不包含 Reality、Vision、gRPC、WebSocket、加密扩展、第三方服务端互操作或真实多网卡切换。

### 2026-10-30：B10 VLESS UDP 单条路径 Explain 查询

- 基线：本地 `master` `966afefb1eb8ced1caa5f8770111834f03c7d905`。扩展 `vless_explain_integration_tests`：loopback TLS/VLESS fixture 校验 UUID、UDP 命令、VMess 目标地址与长度前缀数据帧，将数据转发到本机 UDP echo 并返回 VLESS UDP 响应帧。
- 客户端通过 SOCKS5 UDP ASSOCIATE 完成请求/响应后，测试从 Controller `/flows?include_closed=true` 找到目标 UDP Flow，以同一 `flowId` 关联 `route.outbound=vless-udp-out`、`outcome=connected` 的 Explain 列表记录，再查询详情并断言与列表 JSON 一致。
- `cargo test -p clash-lib --no-default-features --features ring,tun,port --test vless_explain_integration_tests --locked -- --test-threads=1` 为 2 passed、0 failed。loopback fixture 不代表第三方 VLESS 服务端互操作，也不覆盖 Reality、Vision、gRPC、WebSocket、加密扩展、真实多 PathId UDP 切换或跨平台网络恢复。

### 2026-10-24：B10 生产 Controller listener 的 Explain 鉴权

- 基线：本地 `master` `redacted-client-snapshot-0314`。扩展 `runtime_path_preference_updates_are_versioned_and_temporary`：在已通过真实 `ApiRunner` TCP listener 和 Bearer token 读取 Explain 列表后，对同一列表路由发起不带认证头的请求，确认返回 `401 Unauthorized`。
- 完整 `api_tests` 为 10 passed、0 failed；`cargo clippy -p clash-lib --test api_tests --locked -j 6 -- -D warnings`、格式与 diff 检查通过。它证明 Explain 列表遵循生产 listener 的鉴权层；过期数据的 TCP listener 回归仍只挂载生产 `status_routes`，没有覆盖完整 `ApiRunner` 中间件链。

### 2026-10-24：B10 Explain 列表路由的生产 CORS 预检

- 基线：本地 `master` `redacted-client-snapshot-0703`。将 `test_cors_preflight_without_auth_returns_cors_headers` 的预检目标改为实际 `/runtime/network/path-decisions` 路由；真实 `ApiRunner` TCP listener 对无认证 OPTIONS 请求返回成功，并带有允许 Origin、GET 方法和 Authorization 请求头。
- 完整 `api_tests` 为 10 passed、0 failed；`cargo clippy -p clash-lib --test api_tests --locked -j 6 -- -D warnings`、格式与 diff 检查通过。该项验证 Explain 路由生产 CORS 预检，不覆盖过期状态在完整 ApiRunner 下的注入，也不把 trace span 当作 HTTP 响应行为。

### 2026-10-24：B10 DIRECT TCP 单条路径 Explain 查询

- 基线：本地 `master` `redacted-client-snapshot-1235`。新增 `direct_tcp_flow_is_queryable_from_path_explain`，使用 loopback HTTP target 和本地 SOCKS 入站，将规则明确配置为 `MATCH,DIRECT`。
- 测试完成真实 HTTP 请求/响应后，从运行中的 Controller `/flows?include_closed=true` 取得 TCP `flowId`，确认它匹配 `/runtime/network/path-decisions` 中 `route.outbound=DIRECT` 且 `outcome=connected` 的 Explain，再查询详情端点并核对记录一致。没有修改宿主网络状态。
- 完整 `connection_chain_tests` 为 4 passed、0 failed；`cargo clippy -p clash-lib --test connection_chain_tests --locked -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。此受控 loopback 用例不证明真实多 NIC 或跨平台路径选择。

### 2026-10-24：B10 过期 Explain 的 TCP listener 验证

- 基线：本地 `master` `redacted-client-snapshot-0310`。在已有过期 Explain 用例中，用本机 TCP listener 和 Hyper HTTP/1 client 替换 Axum `oneshot` 调用；服务端仍挂载生产 `status_routes` 于 `/runtime`，测试通过同一 keep-alive 连接先 GET 列表，再 GET 单条详情。
- 过期列表通过真实 HTTP 请求返回空数组，随后过期 flow 详情通过真实 HTTP 请求返回 404 和过期说明。测试在 Axum `status_routes` 外安装与生产相同的 `AuthMiddlewareLayer`，覆盖本机 socket → Hyper → 鉴权 middleware → route/extractor → handler 的链路；没有构造完整 `ApiRunner`，所以生产 CORS/trace 与过期查询的完整组合仍待验证。
- 默认 feature 完整过滤名测试为 1 passed；`--no-default-features --features ring,tun,port` 的同一测试也为 1 passed。第一次使用不完整 `--exact` 测试名执行了 0 项，未计入通过数；随后使用完整模块路径重跑并通过。`cargo clippy -p clash-lib --lib --locked -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过；测试 target 的 all-target Clippy 当时仍受前节记录的既有 lint 阻断，随后在下一小切片修复。

### 2026-10-24：B10 过期 Explain 的认证 TCP 请求

- 基线：本地 `master` `redacted-client-snapshot-0811`。增强过期决策回归：在生产同款 `AuthMiddlewareLayer` 外安装 `status_routes`，通过同一 keep-alive TCP/HTTP 连接先请求无 token 的列表并确认 401，再用正确 Bearer token 读取空列表和过期详情 404。
- 该用例把过期缓存清理、认证层、Axum 路由/提取器、handler 与真实本机 socket 放进同一序列；没有构造完整 `ApiRunner`，因此生产 CORS/trace 和 runner 组装组合仍未覆盖。`cargo test -p clash-lib --lib --no-default-features --features ring,tun,port expired_path_decision_is_not_found_and_absent_from_list --locked -j 6` 为 1 passed；`cargo clippy -p clash-lib --lib --no-default-features --features ring,tun,port --locked -j 6 -- -D warnings`、格式与 diff 检查通过。

### 2026-10-24：B7 Hysteria2 端口跳跃多轮状态机

- 基线：本地 `master` `redacted-client-snapshot-0659`。新增 `port_hopping_rotates_udp_sockets_across_multiple_rounds`：用 `AsyncUdpSocket` fake dialer 连续发布三代 UDP socket，检查初始端口和后续候选端口范围、generation 递增、每轮安装新 socket，并确认写入使用 transmit 副本、不改调用方目标。既有连接退休取消未完成 hop 的用例继续保留。
- `cargo test -p clash-lib --lib --no-default-features --features hysteria,ring,tun,port proxy::hysteria2::udp_hop::tests --locked -j 6` 为 6 passed、0 failed；`cargo clippy -p clash-lib --all-targets --no-default-features --features hysteria,ring,tun,port --locked -j 6 -- -D warnings`、格式与 diff 检查通过。
- 完整 `e2e_network_reset_reauthenticates_hysteria2` 位于 `docker_test + throughput_test` 条件下。本机 `docker info` 返回 `command not found`，因此未运行容器端到端用例；真实服务器端端口映射、QUIC 多轮切换和 reset 互操作仍待 Docker 可用环境验证。

### 2026-10-24：B10 代理端点 TCP 拒绝的 PathId 诊断

- 基线：本地 `master` `redacted-client-snapshot-0737`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本轮仅增加 connector 回归测试和本记录，不改生产拨号行为。
- 新增 `proxy_endpoint_tcp_refusal_reports_attempted_path_ids`：用真实 loopback interface 和临时关闭的本地 TCP 端口触发拒绝，构造两个可用 PathId；断言结构化 `ProxyEndpointConnectError` 同时保留完整候选集合和两个实际尝试路径。
- 验证：定向测试 1 passed；`ring,tun,port` 下完整 `clash-lib` 库测试 787 passed、0 failed、12 ignored；Dashboard 外同 feature 组合的 all-target strict Clippy（`-D warnings -D unused-variables`）、`cargo fmt --all -- --check`、`git diff --check` 通过。测试使用 `CARGO_TARGET_DIR=/private/tmp/chimera-client-no-default-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`；仓库 `target` 卷及默认测试缓存卷空间不足，未清理既有缓存，改用已有低体积缓存完成验证。
- 此项证明 loopback 上的连接拒绝仍能返回逐候选 PathId 诊断；不覆盖非 loopback 实际网络错误、完整 Dispatcher Explain 返回、代理认证阶段错误或跨平台行为。

### 2026-10-30：Linux/macOS 只读实时快照纳入常规测试

- 基线：本地 `master` `redacted-client-snapshot-1065`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本轮不迁移或改变参考实现。
- 将原本仅限 macOS 且默认忽略的实时快照用例扩展为 Linux/macOS 共用、默认执行的测试。它读取本机接口、路由和 DNS 元数据，并绑定临时 UDP socket 采集本地源地址绑定结果；不发送数据、不改系统网络。断言覆盖快照边界、地址族和 IPv6 scope 一致性，不要求任一候选的绑定状态为 `Verified`。Linux 专属路由解析用例仍由 Linux cfg 门控。
- 本机 macOS：新实时快照用例 1 passed；`app::network::tests::` 为 17 passed；`runtime::tests::` 为 16 passed；`cargo clippy -p clash-lib --lib --tests --locked -- -D warnings`、`cargo fmt --all -- --check` 和 `git diff --check` 通过。实际网卡切换、DNS 服务器变更和断网恢复未在本机复现。
- Linux 目标编译尝试 `cargo check -p clash-lib --lib --tests --target x86_64-unknown-linux-gnu --locked` 在 `zstd-sys` 构建阶段被环境阻断：缺少 `x86_64-linux-gnu-gcc`。之后 GitHub 上的 CI run `41029993056` 在 Ubuntu all-target Clippy 中编译了测试目标，但 push 事件不会执行该 workflow 中受 PR 条件限制的 `cargo test` 步骤；Coverage workflow 在 2026-10-30 的 GitHub 状态为 `disabled_manually`，本次没有运行。因此 Linux 实时快照测试仍未在 Linux 上执行。
- 本次 push 触发的 Windows Network Regression run `41029993059` 成功，执行了 Windows 库单测、loopback UDP recovery、LAN proxy 和最小 feature 路径测试；新快照测试按 cfg 不会在 Windows 编译或运行。主 CI `41029993056` 的 Linux/macOS/Windows quality 与全部多架构编译 job 均成功。
- 同一 master push 还触发 `ci.yml` 的 `Release` job：稳定版步骤跳过，`latest` 预发布被重建并指向 `redacted-client-snapshot-0589`。这属于 push 工作流行为，不代表完成真实换网验收。
- Windows 自动网络观察仍未实现，`AUTOMATIC_SUPPORTED` 保持关闭；Windows loopback reset 测试不等于 Windows 主机网络切换验收。下一步需要 Linux Runner 实际执行快照测试，再在隔离 Linux namespace 验证换网恢复；Windows 需另行补齐路由、接口状态和 DNS 观察后才适合开启自动支持。

### 2026-10-30：在主 CI 实际运行 Linux/macOS 实时快照测试（CI 已通过）

- `.github/workflows/ci.yml` 的 Linux 与 macOS quality job 新增精确测试步骤，执行 `app::network::tests::live_supported_platform_snapshot_reports_local_bind_capabilities`。这使 master push 不再只通过 Clippy 编译该测试目标，也会实际运行该只读快照用例。
- 本次仅调整 CI 执行范围，不增加网络操作；该用例读取本机网络元数据并绑定临时 UDP socket，不发送数据、不改主机网络。
- GitHub Actions run `41052184434` 在 Linux 和 macOS 实际执行该测试并通过；Dashboard、三平台质量检查、12 个跨平台编译和 Release job 均成功。`latest` 预发布更新到 `redacted-client-snapshot-1143`，包含 15 个资产。
- 这只验证 Linux/macOS 的只读快照采集与本地绑定探测，不替代 Linux namespace 换网、Windows 网络观察或专用双网卡实机验收。

### 2026-10-30：GLOBAL 手动选择器切换时退休旧 UDP association

- 基线：本地 `master` 与 `origin/master` 均为 `redacted-client-snapshot-1143`。原 Dispatcher 每个数据报都会重新捕获 GLOBAL selector 的当前叶节点；叶节点变化后，新数据走新出站，但旧 NAT association 的后台转发任务仍可继续收发，直到 10 秒空闲过期。
- `PinnedOutbound` 现在只记录在自动组之前捕获到的手动 `Selector` 直接选择，不把 Fallback、URLTest、LoadBalance、Smart 等自动组或其下游 Selector 分支纳入比较。GLOBAL 模式的顶层手动 `Selector` 在下一次数据报观察到直接选择变化时，退休该入站的旧 UDP associations，记录 `endReason: outboundChanged` 并清除旧路径决策缓存；Rule 模式和自动组内部变化不触发此逻辑。纯手动的嵌套 Selector 链仍保留各层直接选择身份。
- 新增 loopback 集成回归：DIRECT 首包得到 echo 响应，Controller 将 GLOBAL 切到 REJECT 后发送下一包，旧 association 必须出现在 `/flows?include_closed=true` 的 `outboundChanged` 计数中。临时关闭选择变化检测时，该用例按预期在 5 秒内因未退休而失败；恢复实现后通过。
- 独立审查发现并推动修复两类误判：最初按最终叶节点比较会把自动组轮换误判为手动切换；随后发现自动组可能在多个内层 Selector 间轮换。最终 identity 只保留自动组之前的手动 Selector 直接选择；新增 Fallback 叶节点轮换、LoadBalance 在两个内层 Selector 间轮换保持 identity 稳定，以及纯手动嵌套 Selector 改变 identity 的测试。
- 已通过：`cargo test -p clash-lib --lib --locked`（983 passed、11 ignored）、`cargo test -p clash-lib --test direct_udp_integration_tests --locked -- --test-threads=1`（4 passed）、定向 selector 单元测试（9 passed）、`cargo clippy -p clash-lib --lib --test direct_udp_integration_tests --locked -- -D warnings`、格式和 diff 检查。测试只使用本机 loopback，不修改系统网络。
- 边界：选择变化在该 UDP 入站收到下一包时被观察；本轮未增加 selector 事件订阅来主动唤醒所有空闲中的 UDP 入站，也未覆盖真实代理服务器 UDP 互操作或跨平台网络切换。

### 2026-10-24：修复 feature 组合下的测试 Clippy 阻断

- 基线：本地 `master` `redacted-client-snapshot-1673`。将 `s04br_tests` 从 `Transport` trait 定义之前移到 `clash-lib/src/proxy/transport/mod.rs` 文件末尾，消除 `items_after_test_module`。只调整测试模块位置，不改传输 trait、网络池实现或运行时行为。
- `s04b` 相关单测为 66 passed；受支持最小 `ring,tun,port` feature 组合的完整 `clash-lib` 库测试为 786 passed、0 failed、12 ignored。Dashboard 外 strict all-target Clippy 命令 `CARGO_TARGET_DIR=/tmp/chimera-client-no-default-target CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo clippy -p clash-lib --all-targets --no-default-features --features ring,tun,port --locked -j 6 -- -D warnings -D unused-variables` 通过；格式与 diff 检查通过。

### 2026-10-30：Dashboard 网络恢复诊断页

- 基线：本地 `master` `1249f6121878002f2a045753943bce3e9858f8d3`，`origin/master` `redacted-client-snapshot-1143`；参考检出 `ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本切片只消费当前 Controller API，不迁移参考实现。
- Dashboard 新增只读 Network 页面，展示恢复状态与最近操作、有效本地路径、当前 DIRECT 优选候选、接口偏好顺序、冷却到期时间，以及最近的 Flow 路径决策。页面每 5 秒刷新，保留现有 Controller 认证；不提供修改偏好或重置网络的控制。
- 为避免诊断页面增加首屏下载体积，该路由改为按需加载。最终 `npm run build` 生成独立 `Network` chunk 44.92 kB，主 JS 637.62 kB；主包原有的 500 kB 体积提示仍存在。`npm run lint`、`npm run build` 均通过。
- 使用本地受控 HTTP fixture 手动打开 Dashboard 页面，验证恢复卡片、路径表、优选标记、冷却时间和最近决策均渲染正常；未连接正在运行的实际核心，也未进行实机换网或跨平台运行验证。页面明确说明本地 socket 绑定只证明源地址可绑定，不证明互联网可达。
- 本切片仅改 Dashboard 与本迭代记录；核心网络行为、Controller wire 格式、网络偏好及主机网络状态均未改变。

### 2026-10-30：展开查看连接的候选路径与拒绝原因

- 基线：本地 `master` `f9084b1699a8b2070b7e8a14d61763bdf5995b55`。沿用已存在的 `/runtime/network/path-decisions` 数据，不新增核心 API。
- Explain 表格新增可展开的路径说明：列出记录中的候选 PathId，以及因强制偏好不匹配、路径不可用、地址族不符或平台不支持而被拒绝的路径；保留 Flow 的出站、规则、结果、选中路径和具体原因。
- `npm run lint`、`npm run build` 通过。用本地 HTTP fixture 实际展开行内说明，确认候选接口、被拒接口、拒绝原因和偏好序号可见；没有接入实际运行中的核心。
- 最终 Dashboard 主 JS 为 637.62 kB，按需加载的 Network chunk 为 46.38 kB；主包已有的 500 kB 体积提示仍在。该页面使用的路径名和本地源地址属于网络诊断信息，只通过本地 Controller 提供给已访问 Dashboard 的用户。

### 2026-10-30：显示接口恢复结果

- 基线：本地 `master` `3816d4f5e8271bd5e32c6c7aa8f383c5f3af53ab`。扩展 `/runtime` 已有恢复报告，不修改核心和 Controller API。
- 最近一次恢复摘要现在同时展示接口刷新、DNS transport 和连接池的结果及错误文本，避免只看 DNS/连接池时遗漏默认出口接口刷新失败。
- `npm run lint`、`npm run build` 通过。使用本地 fixture 注入接口刷新失败、DNS 成功和连接池跳过的组合，Dashboard 正确显示三项结果与接口错误；没有调用实际网络恢复。
- 最终 Network chunk 为 46.57 kB，主 JS 637.62 kB；原有主包体积警告仍在。

### 2026-10-30：展示核心组件就绪状态

- 基线：本地 `master` `60b4cc1ddbb12096db2378332914b00fa9065992`。使用 `/runtime` 已有的 `components` 字段，未改运行时生命周期或 API。
- Network 页面新增 Control、Controller API、DNS、入站和 TUN 组件卡片，展示是否必需、当前阶段、阶段开始时间和错误。这样可以区分进程整体 `running` 与某个必需组件尚未就绪或失败。
- `npm run lint`、`npm run build` 通过。用本地 fixture 验证 DNS 失败、其他必需组件 ready、TUN 未配置且可选的状态能分别呈现；未连接实际运行核心。
- 最终主 JS 637.62 kB，按需加载的 Network chunk 48.21 kB；原有主包体积警告仍在。

### 2026-10-30：Dashboard 编辑运行时路径偏好（L2，本地已验收）

- 基线：本地 `master` `7cb55506692c09085d821d704b17308ae768cef7`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。只使用已有 `/runtime/network/path-preference` API。
- Network 页面可按接口类型和地址族增删、调整软偏好顺序，选择运行时有效期或 15 分钟/1 小时/24 小时临时覆写；可清除临时覆写并恢复原运行时偏好，也可用空列表回到核心默认规则。偏好仅影响使用自动选路的新连接，不改系统路由、不移动已有连接、不写回 YAML；显式 `Require` 仍由核心优先处理。
- `npm run lint`、`npm run build` 通过。受控本地 HTTP fixture 手动验证添加、排序、15 分钟覆写、应用、清除和恢复默认；选择 15 分钟后点击“Use core default”，GET 返回 `source=runtime`、空 `priority`、`createdAtMs=null` 和 `expiresAtMs=null`，确认不会留下临时 TTL；没有连接真实核心或改变真实网络。
- 最终构建 Network chunk 55.30 kB、主 JS 637.94 kB；主包原有的 500 kB 体积提示仍存在。维护者已批准本地 SHA `7402e680ae41bb40a4301580310715f51a37e1a7`；该批准仅针对当时的路径偏好页面切片。
- 独立审查发现手动刷新按钮未立即刷新偏好查询；偏好查询现加入同一刷新流程并纳入忙碌状态，独立复审通过。

### 2026-10-30：HTTP 入站转发 WebSocket Upgrade（L2，待维护者验收）

- 基线：本地 `master` `7402e680ae41bb40a4301580310715f51a37e1a7`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本轮不迁移参考实现。
- HTTP 入站在既有 `CONNECT` 和普通请求之外，现识别含 `Upgrade` 且 `Connection` token 含 `upgrade` 的请求。使用启用 Hyper upgrade 的 HTTP/1.1 client connection 经 Dispatcher 建立上游连接；代理 absolute-form URI 转为 origin-form，并始终按 URI authority 重建 `Host`。代理认证头只用于本地认证，不会发给目标；升级请求/响应会移除 `Connection` 指定的逐跳头并重建 `Connection: Upgrade`。上游返回 101 后双向复制升级流；TCP 连接被拒绝时返回 502。
- 新增 loopback WebSocket 回归：有效 101 握手、上游提前发送的未掩码文本帧、客户端掩码文本帧、服务端回帧，以及认证通过后代理凭据不外泄、伪造 Host 被 URI authority 覆盖、请求/响应逐跳字段清除和 TCP 拨号被拒时返回 502。`cargo test -p clash-lib --test connection_chain_tests --locked -- --test-threads=1` 为 5 passed；该 target 严格 Clippy、格式和 diff 检查通过。未访问公网或修改宿主网络。
- TLS WebSocket 仍经现有 CONNECT 路径，本轮未新增其实现；未验证第三方服务端、长时升级连接或跨平台运行。独立 Reviewer 对修复后的最终 HTTP Upgrade diff 通过；维护者验收仍待确认最终 SHA `be68f4ea80383dc9bdf39f96e6c6e3296acf7ab3`。
- 初次独立审查发现代理认证、Host 权威性和逐跳头边界问题；已在后续修复中逐项加入实现与回归检查。修复后的最终 diff 已由独立 Reviewer 复审通过。

### 2026-10-30：Windows 网络恢复只读观察器（L2，待平台验收）

- 基线：本地 `master` `be68f4ea80383dc9bdf39f96e6c6e3296acf7ab3`，`origin/master` `redacted-client-snapshot-1143`；参考检出 `ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本切片没有迁移参考代码。
- Windows 现在用 IP Helper 读取适配器地址、运行状态、按优先顺序排列的 DNS 服务器、连接/搜索后缀，以及 IPv4/IPv6 默认路由；按“路由 metric + 接口 metric”挑选主路由，等价路由保留为 ambiguous 证据。候选路径按 family interface index 绑定临时 UDP socket，仅证明本地地址/接口可以绑定，不发送探测包。每次快照最多绑定探测 128 个候选；阻塞采集使用单一 permit，若超过 2 秒，后续轮询等待该任务释放 permit，不再并行堆积工作。现有 TUN interface index/名称用于排除虚拟隧道路径。自动网络恢复状态因此在 Windows 也会进入观察阶段。
- 新增 Windows 路由选择、等价路由、TUN/断开接口过滤、IPv6 interface index、默认路由解析、DNS 顺序/后缀变化和候选探测上限用例，以及只读实时快照用例。macOS 上 `app::network::tests::` 定向测试 17 passed；核心库无默认 feature 的 `ring,tun,port` 严格 Clippy、`cargo fmt --all` 和 `git diff --check` 通过。Windows GNU target 的最小独立 harness 使用 `windows 0.62` 编译 Windows 模块和测试；`cargo clippy --manifest-path /private/tmp/chimera-win-network-check/Cargo.toml --target x86_64-pc-windows-gnu --tests -- -D warnings` 通过。该 harness 不等同于完整 `clash-lib` target 构建。
- 完整 `cargo check -p clash-lib --lib --tests --target x86_64-pc-windows-gnu --no-default-features --locked` 被本机缺少 MinGW C 工具链/Windows C 标准头文件阻断于 `zstd-sys`，尚未编译到完整 workspace 的 Windows target。Windows 代码没有在 Windows runner 或真实 Windows 机器运行；新增 live snapshot 测试也尚未执行。因此当前切片尚不能称为 Windows 跨平台验收完成，合入/推送前仍需完整 Windows CI，后续还需在真实多网卡/TUN 环境确认恢复行为。
- 本机 Linux 交叉检查 `cargo check -p clash-lib --lib --target x86_64-unknown-linux-gnu --no-default-features --features ring,tun,port --locked -j 6` 在构建依赖 `ring` 时因缺少 `x86_64-linux-gnu-gcc` 停止，尚未编译到本项目 Linux cfg；这属于交叉编译工具链阻塞，不是源码失败。当前 macOS 主机没有 Docker、Linux cross-GCC 或 QEMU，故 Linux namespace V1/V2 和 Windows 实机验收仍须在目标 runner/专用环境执行。
- 网络观察为 L2；独立 Reviewer 已对最终 SHA `325d65c3dad44c8a86b44d671559643828613c9e` 复审通过，维护者验收仍待确认。回滚方式是撤回本切片提交，恢复 Windows `AUTOMATIC_SUPPORTED=false` 及旧的 unsupported snapshot 路径；没有执行 push、release 或系统网络改动。

### 2026-10-30：V2Ray WebSocket 插件 Host 头大小写（L2）

- 基线：本地 `master` `325d65c3dad44c8a86b44d671559643828613c9e`，`origin/master` `redacted-client-snapshot-1143`；参考检出 `ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。仅修复本地 V2Ray WebSocket 插件 Host 默认逻辑，不迁移参考代码。
- 原逻辑只识别大小写恰为 `Host` 的自定义头；使用合法的小写 `host` 时，又额外插入默认 Host，导致实际 WebSocket 握手带两个 Host 头。现按大小写不敏感识别单个自定义 Host；若配置同时有 `Host` 与 `host` 等多项大小写等价字段，则在握手前以 `InvalidInput` 拒绝，避免根据 HashMap 顺序选择不确定的 authority。回归用例用本机 TCP 和 WebSocket 握手复现：修复前服务端收到两个 Host 值；修复后保留单个配置值，并保留配置路径和 query。
- 定向明文握手测试修复前 1 failed（服务端观察到 2 个 Host），修复后 1 passed；重复大小写 Host 配置用例修复前 1 failed、修复后 1 passed；TLS WebSocket 握手 1 passed。`cargo test -p clash-lib --lib --no-default-features --features ring,ws,shadowsocks v2ray_plugin_ --locked -j 6 -- --nocapture`：7 passed；相同 feature 下库级严格 Clippy、格式和 diff 检查通过。
- 明文和 TLS 均使用本机 WebSocket 服务端覆盖实际握手；TCP、协议握手和服务端任务均有 5 秒截止，避免回归导致测试永久等待。TLS 测试确认 ALPN 为 `http/1.1`，并检查唯一 Host 与路径/query。没有验证第三方 V2Ray 插件互操作或生产证书链。无外网访问、无系统网络修改。

### 2026-10-30：SOCKS5 出站 UDP 的 Explain 闭环覆盖（L2）

- 基线：本地 `master` `74e894f420b326d9576282200453aba0aed721ec`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本轮参考 `ref/` 的 SOCKS5 UDP 关联生命周期与数据包包装语义，没有修改参考代码或生产协议实现。
- 新增 `socks5_udp_outbound_roundtrip_is_queryable_from_path_explain`：本地 SOCKS 入站通过 SOCKS5 出站 UDP ASSOCIATE 将数据送到回环 UDP 上游；上游解码请求、转发到回环 echo 并将响应封装回 SOCKS5 UDP 数据报。测试对 SOCKS5 UDP ASSOCIATE 握手、数据往返和控制连接关闭都设 5 秒上限；公共 SOCKS5 UDP 测试 helper 检查响应 RSV/FRAG 均为零。测试确认目标地址和 payload 真实往返，再从 `/flows` 取得 UDP Flow，并验证 `/runtime/network/path-decisions` 的成功记录与单 Flow Explain 详情一致且共享 `flowId`；关闭入站 UDP 会话后，等待并断言上游 SOCKS5 控制连接收到 EOF。
- 基线 `cargo test -p clash-lib --test connection_chain_tests --locked -j 6`：5 passed。新增用例定向运行 1 passed；完整 `connection_chain_tests` 为 6 passed，使用共享 SOCKS5 UDP 响应 helper 的 `direct_udp_integration_tests` 为 4 passed。`cargo fmt --all -- --check` 与 `git diff --check` 通过；目标严格 Clippy `cargo clippy -p clash-lib --test connection_chain_tests --locked -j 6 -- -D warnings` 通过。
- 首轮 CI 等价全 feature 严格 Clippy 暴露了 `clash-lib/src/proxy/transport/v2ray/websocket.rs` 测试中的两处 `clippy::result_large_err`；已在后续“V2Ray WebSocket 测试回调的 Clippy 门禁修复”切片处理。
- 本轮只有集成测试与迭代记录变更；fixture 限于本机回环，不访问公网、不改变系统网络。尚未验证第三方 SOCKS5 服务端互操作。回滚方式是撤销本切片提交；没有 push、release 或标签操作。

### 2026-10-30：V2Ray WebSocket 测试回调的 Clippy 门禁修复（L2）

- 基线：本地 `master` `f139641e1fcd1bd2c48a858c1c0c5490002dd3e2`；`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。没有更改 V2Ray WebSocket 的生产行为。
- Tungstenite 的握手回调约定用完整 HTTP `Response` 表示拒绝结果，因此返回类型固定较大。将两个测试回调先绑定为局部闭包，并仅在这两个绑定处说明性地允许 `clippy::result_large_err`，避免全 feature 严格 Clippy 因第三方 API 的固定签名失败。
- `cargo clippy -p clash-lib --all-targets --all-features --locked -j 6 -- -D warnings` 通过；`cargo test -p clash-lib --lib --all-features v2ray_plugin_ --locked -j 6` 为 7 passed；`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 本切片只调整测试回调写法和局部 lint 注释；协议握手断言保持不变。没有访问公网、改动系统网络或执行 push/release。

### 2026-10-30：ApiRunner 普通路径 WebSocket 改写的真实 listener 覆盖（L2）

- 基线：本地 `master` `b5a1a98b715918ff0d0b30cda2995c879789da7b`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。只扩展集成覆盖，没有改变 API 生产代码。
- 真实 Dashboard WebSocket 测试现用普通 `/traffic`、`/connections` 和带 `interval/top` 查询的 `/flows` URL。成功收到 JSON 证明生产 `ApiRunner` listener 将普通路径改写到 `/ws/...` 并保留查询；普通 `/traffic?token=invalid` 返回 401，验证改写路由的 token 鉴权仍有效。测试使用 `ClashInstance` 启动完整 runtime，成功启动依赖 API readiness；结束时 helper 取消 runtime、等待 listener 关闭并 join。
- `cargo test -p clash-lib --test dashboard_websocket_contract_tests --features ws --locked -j 6`：2 passed；目标严格 Clippy `cargo clippy -p clash-lib --test dashboard_websocket_contract_tests --features ws --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 后续切片补上了端口占用导致的 readiness 失败、活跃 WebSocket shutdown 回归，以及非 loopback secret/CORS 策略的纯函数覆盖；完整非 loopback listener readiness 错误、真实第三方客户端与跨平台运行仍待验证。fixture 仅本机回环，没有外网请求或系统网络变更。

### 2026-10-30：ApiRunner 端口绑定失败不会误报就绪（L2）

- 基线：本地 `master` `e37b2437d535c9368c8b3d4fb063b3a71774fcb3`，`origin/master` `redacted-client-snapshot-1143`；参考检出与前一节记录一致。本轮没有更改运行时生产代码。
- 新增 `occupied_api_port_is_reported_as_startup_failure`：测试先用本机 loopback listener 占住 Controller 端口，再启动完整独立 runtime；`start_scaffold_instance` 必须返回带有 API bind 失败和“地址已占用”原因的错误，不能返回 ready。错误断言兼容 Unix 与 Windows 的常见错误文案。
- `cargo test -p clash-lib --test api_tests --locked -j 6`：11 passed；新增用例定向运行 1 passed；目标严格 Clippy `cargo clippy -p clash-lib --test api_tests --locked -j 6 -- -D warnings`、格式和 diff 检查通过。
- 该回归只占用临时的 loopback API 端口，不修改系统网络。非 loopback listener 缺少 secret/CORS 的安全 readiness 失败仍待覆盖；活跃 WebSocket shutdown 已由下一切片覆盖。没有 push、release 或标签操作。

### 2026-10-30：runtime shutdown 时关闭活跃 Dashboard WebSocket（L2）

- 基线：本地 `master` `6f5be5d33ee29fe58d310dfd09e4bcd5a4f1cc60`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 与前节相同。只新增集成覆盖，没有更改 API 生产代码。
- 新增 `active_dashboard_websocket_closes_when_runtime_stops`：通过普通 `/traffic` URL 建立真实鉴权 WebSocket、收到首条数据后保持连接，取消完整 runtime；断言 WebSocket 在 3 秒内关闭、运行线程正常退出、API listener 已关闭。错误路径也先取消 token 并 join runtime，避免留下后台实例。
- `cargo test -p clash-lib --test dashboard_websocket_contract_tests --features ws --locked -j 6`：3 passed；`cargo clippy -p clash-lib --all-targets --all-features --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 验证仅访问本机回环 API，不改系统网络；非 loopback 安全策略及第三方客户端、其他平台 runner 行为尚未覆盖。没有 push、release 或标签操作。

### 2026-10-30：抽取并覆盖非 loopback API 安全策略（L2）

- 基线：本地 `master` `3c86877f3638617ab8a0537819dd9d472c1f9a12`，`origin/master` `redacted-client-snapshot-1143`；参考检出仍为本记录前文所列 SHA。本轮没有修改 `ref/`。
- 将非 loopback API listener 的密钥与有效 CORS 检查提取为纯策略函数，生产 listener 仍按原顺序执行校验并保留原错误分类、日志与错误文本。单测覆盖缺密钥、缺有效 CORS、两项齐全，以及 loopback 豁免。
- `cargo test -p clash-lib --lib --locked non_loopback_api_listener_requires_secret_and_valid_cors -- --nocapture`：1 passed；`cargo clippy -p clash-lib --all-targets --all-features --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 使用 `192.0.2.1` 文档保留地址做纯函数输入，没有绑定非 loopback socket；因此覆盖策略判定，不证明完整 ApiRunner 对非 loopback readiness 错误的传播和清理。本地 loopback 的 ApiRunner readiness 成功、端口绑定失败和 shutdown 集成覆盖由前述切片验证。没有外网请求或系统网络变更。

### 2026-10-30：B10 过期 Explain 复用生产公共 HTTP 层

- 基线：本地 `master` `bf3afe845ed9bae5635d4528bd15eae76e3994ea`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。没有修改参考实现。
- 将 `ApiRunner` 使用的公共 HTTP 层集中到 `add_shared_http_layers`：JSON content-type 修正、CORS、共享 AppState 与 HTTP trace。过期 Explain 测试通过该生产 helper 创建本机 TCP listener，再安装相同认证 middleware；一个序列覆盖未认证列表 401、认证后过期列表为空、过期详情 404，以及 Explain 详情路由的 CORS 预检允许头。
- 定向过期 Explain 测试 1 passed；`cargo test -p clash-lib --test api_tests --locked -j 6` 为 10 passed；`cargo clippy -p clash-lib --lib --tests --no-default-features --features ring,tun,port --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 和 `git diff --check` 通过。测试使用本机回环 listener 和测试注入的过期状态，没有外网或宿主网络变更。
- 该项验证 handler 与生产公共 HTTP 层组合；未启动完整 `ApiRunner`，因此绑定 readiness、安全地址检查、WebSocket URI 改写和完整长驻 runner 生命周期仍待验证。TraceLayer 参与请求，但本项未断言输出的 trace 内容。

### 2026-10-30：Network Dashboard 展示 Explain 版本上下文

- 基线：本地 `master` `3fbf2eadc918e1cf1c42e31992c3d7cc66aea094`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本轮不读取或修改上游实现。
- Recent path decisions 每条记录新增可展开的诊断详情，展示 `flowId`、操作编号、配置版本及连接完成版本、网络版本和策略版本；如果连接完成时配置已经变化，页面明确提示该路径判断依据的是哪一版配置。候选与拒绝路径仍在详情中展示。只使用现有 Explain API 字段，不改变 Controller API 或运行时决策。
- `npm run lint` 与 `npm run build` 通过。使用本机 loopback mock API 在浏览器实际展开记录，确认版本字段、配置变化提示和候选路径均可见；没有连接真实核心或修改网络。Network chunk 为 56.87 kB，主 JS 637.94 kB，原有主包体积警告仍在。
- 该交互检查验证页面展示和展开操作，不覆盖实际换网、真实核心数据兼容或窄屏/移动端实机布局；跨平台网络恢复验收仍需目标平台环境。

### 2026-10-30：DIRECT TCP 拨号失败可从 Explain 列表和详情查询（L2）

- 基线：本地 `master` `6568185f8898c308c120ce379b85a5e892fd9235`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。未修改参考实现或生产拨号行为。
- 新增 `direct_tcp_dial_failure_is_queryable_from_path_explain`：先启动并占住 API/SOCKS 端口，再保留并释放一个 loopback TCP 目标端口，经 SOCKS5 入站请求 DIRECT 连接；请求前记录已有 Explain ID，仅接受本次新增记录。验证连接关闭后列表出现 `dialFailed` / `directDialFailed`、非空失败类型及空 `selectedPath`，详情与列表记录一致，所有 API 等待均有明确截止时间。
- `cargo test -p clash-lib --test connection_chain_tests --locked -j 6 direct_tcp_dial_failure_is_queryable_from_path_explain -- --exact --nocapture`：1 passed；`cargo test -p clash-lib --test connection_chain_tests --locked -j 6`：7 passed；`cargo clippy -p clash-lib --test connection_chain_tests --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 和 `git diff --check` 通过。测试仅用本机 loopback，不访问公网或更改宿主网络。
- 本用例覆盖本机拒绝拨号下的 API 诊断闭环，不断言平台专属错误文案，也不代表第三方网卡路径、其他协议或真实换网的失败分类已覆盖。

### 2026-10-30：Explain 记录显示逻辑目标地址（L2，独立审查与维护者验收通过）

- 基线：本地 `master` `b6b9c0eead54f5e04faaa1ad19278b4d6a9fe91e`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本轮不修改参考实现。
- `PathDecisionRecord` 增加可选 `destination`，Dispatcher 在 TCP/UDP 的 Explain 记录中从逻辑 `Session.destination` 填值；为 `None` 时跳过序列化，避免改变没有目标值的旧记录。Network Dashboard 在展开详情时显示目标，并对长地址换行；目标字段为诊断信息，不等同于代理端之后的最终出口，也不能作为可达性证明。
- `connection_chain_tests` 的 DIRECT TCP 成功与拨号拒绝用例、`direct_udp_integration_tests` 的 DIRECT UDP 恢复用例均校验目标值；Explain 版本/过期回归同时断言 `None` 不输出该字段。已运行的定向结果：connection chain 7 passed、direct UDP integration 4 passed、path-decision 序列化/限额单测 1 passed；Dashboard lint/build、`cargo clippy -p clash-lib --all-targets --all-features --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 均通过。浏览器用 loopback mock API 实际展开失败记录，确认 `127.0.0.1:54321` 显示在 DESTINATION 项。
- 受控 UI 检查不连接真实核心、不访问公网或更改系统网络。跨平台真实换网、代理协议端到端诊断和目标隐私策略仍未由本项验证；目标地址沿用 Controller API 当前认证策略，只有配置非空 `secret` 时才要求鉴权。Reviewer 对 `5eae7f0398d5540ea6fd9dd634f4e3df219f8fd9` 审查通过；维护者已批准 `5eae7f0` 与最终 SHA `617f4d315de12c25d2ed2194e07230e06f52b35b`。非阻塞限制：本次断言使用字面 IPv4，尚无 fake-IP、域名目标或 UDP 拨号失败的独立目标值用例；UDP Explain 目标描述建立决策关联时的逻辑目标，不代表该关联后续每个数据报的目标。

### 2026-10-30：代理端点 TCP 拒绝的 Explain 诊断闭环（L2）

- 基线：本地 `master` `5eae7f0398d5540ea6fd9dd634f4e3df219f8fd9`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。核对 `ref/` 后保留其 SOCKS5 入站在 Dispatcher 调用前发送 CONNECT 成功响应的既有语义；本项只验证其后的拨号失败和 Explain，不改 SOCKS wire 行为。
- 新增 `proxy_endpoint_dial_refusal_is_queryable_with_logical_destination`：占用 loopback 代理端口完成本地客户端 readiness 后释放该端口，向 `refused-proxy` 发起 SOCKS5 CONNECT；断言 SOCKS5 `REP=0` 的上游兼容响应仍先于 Dispatcher 执行，再验证流在无回包数据后关闭。近期 Explain 列表新增 `proxyEndpointDialFailed` 记录、记录包含 attemptedPaths 和候选路径数组、`destination` 保留用户请求的 `127.0.0.1:80` 而不是代理服务器地址，单 Flow 详情与列表记录一致。请求前的 flow ID 用于排除旧记录，API 等待和本地请求均有界。
- 基线 `proxy_handshake_failure_is_queryable_from_path_explain`：1 passed。新增端点拒绝定向测试：1 passed；完整 `cargo test -p clash-lib --test connection_chain_tests --locked -j 6`：8 passed。`cargo clippy -p clash-lib --test connection_chain_tests --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 该用例验证本机 TCP 连接拒绝的 Dispatcher/API 诊断链，不覆盖远端网络故障、真实多网卡路径、其他代理协议互操作、fake-IP/域名 Explain 目标或跨平台换网。

### 2026-10-30：SOCKS5 UDP 代理端点拒绝的 Explain 诊断闭环（L2）

- 基线：本地 `master` `617f4d315de12c25d2ed2194e07230e06f52b35b`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本项仅覆盖 UDP Dispatcher/API，不修改生产转发行为。
- 新增 `socks5_udp_proxy_endpoint_refusal_is_queryable_from_path_explain`：先占用 SOCKS5 UDP 出站控制端点，启动后读取 Explain 初始列表并成功完成本地 SOCKS5 UDP ASSOCIATE；在确认本地 SOCKS listener 就绪后、发送首包前释放出站端点。首包发往保留的 loopback UDP 目标并触发代理控制端点 TCP 拒绝。校验新 `dialFailed` 记录的 `proxyUdpEndpointDialFailed` 原因、尝试路径上下文、失败类型、空 `selectedPath`、逻辑目标地址，以及详情与列表一致。请求前的 flow ID 用于排除旧记录，所有请求和等待均有界。
- 基线 `socks5_udp_outbound_roundtrip_is_queryable_from_path_explain`：1 passed；新增用例 `cargo test -p clash-lib --test connection_chain_tests --locked -j 6 socks5_udp_proxy_endpoint_refusal_is_queryable_from_path_explain -- --exact --nocapture`：1 passed；最终 `cargo test -p clash-lib --test connection_chain_tests --locked -j 6`：9 passed。`cargo clippy -p clash-lib --test connection_chain_tests --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 该用例验证本机 loopback SOCKS5 UDP 出站控制连接拒绝，不覆盖真实 SOCKS5 服务器、远端网络故障、Hysteria2 UDP、其他协议互操作或真实换网。

### 2026-10-30：Explain 保留域名逻辑目标（L2）

- 基线：本地 `master` `582294946b823f6a4e44e1896824d372fd58ac32`，`origin/master` `redacted-client-snapshot-1143`；参考实现 SHA 与前述 B10 切片相同，本项未修改参考实现或生产转发代码。
- 扩展 `proxy_endpoint_dial_refusal_is_queryable_with_logical_destination`：通过 SOCKS5 域名地址类型请求 `example.test:443`，将代理端点连接故意设为本机拒绝，并断言 Explain 列表和详情保留域名逻辑目标。失败发生在代理端点握手之前，不需要解析目标域名或访问公网；既有 DIRECT TCP 拒绝测试仍覆盖字面 IP 目标。
- 定向测试与连接链全量测试均通过：前者 1 passed，后者 9 passed。目标地址字段当前已有域名和字面 IP 的 TCP 失败路径覆盖；fake-IP 经 TUN 反查后进入 Explain 的 API 集成路径仍未覆盖，UDP 目标字段也不代表关联期间每个数据报的目标。
- 后续补充 `reverse_lookup_restores_domain_for_fake_ip`：resolver 返回映射时，fake-IP `198.18.0.11:8443` 转为 `mapped.example.test:8443`；原有映射缺失测试继续断言返回 `None`。`cargo test -p clash-lib --lib --locked -j 6 reverse_lookup_`：2 passed；`cargo clippy -p clash-lib --lib --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 和 `git diff --check` 通过。该单测验证反查转换，不验证 TUN ingress、Dispatcher 记录写入及 Explain HTTP API 的组合。
- 本地改动未推送。`05344f6` 与当前 fake-IP 单测的完整区间独立审查通过；最终 SHA `405ebc6392a094a207c56b36373ec5b0576851af` 已获维护者批准。

### 2026-10-30：UDP 路径规划错误缓存保留 Explain 上下文（L2，独立审查通过，维护者验收已批准）

- 基线：本地 `master` `6c44de6595176f70591d51e13d8322800dc42388`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。
- UDP DIRECT 路径决策缓存原先只保存错误文本。首次遇到硬接口约束无法满足时，Explain 有错误类型、网络/策略版本、候选路径和拒绝理由；同一逻辑 UDP Flow 的后续数据报命中缓存时，这些结构化字段会丢失。缓存现改为保存可克隆的完整路径规划错误，Explain 对缓存命中和首次规划使用同一份上下文。
- 回归单测 `udp_flow_decision_cache_is_scoped_to_target_and_inbound_user` 现验证带候选 PathId、拒绝类型、intent 索引、错误类型和版本的失败对象经缓存后完全保留。基线定向测试为 1 passed；修改后定向测试为 1 passed；`cargo test -p clash-lib --test direct_udp_integration_tests --locked -j 6` 为 4 passed；`cargo clippy -p clash-lib --lib --locked -j 6 -- -D warnings` 通过。格式与 diff 检查在文档更新后复核。
- 此修复保留 Explain 诊断上下文，不改变 UDP 路由、路径约束、缓存键或转发行为；本轮没有构造真实网卡缺失/接口约束失败的端到端场景，也未验证其他平台网络恢复。独立 Reviewer 对最终 SHA `c1f13e607c611258feafb6be9295ccdeb8c36f16` 审查 PASS；维护者已批准该 SHA。提交本地签名有效、信任未知（`%G?=U`）；没有 push、release 或标签操作。

### 2026-10-30：策略变化时丢弃过期 UDP 路径规划失败（L2，独立审查通过，维护者已验收）

- 基线：本地 `master` `c1f13e607c611258feafb6be9295ccdeb8c36f16`，`origin/master` `redacted-client-snapshot-1143`；参考检出与上一节相同，未修改 `ref/`。
- UDP 路径规划错误记录前现同时比较网络代次与策略代次。两者均未变时保留真实 `pathPlanningFailed`；网络或策略任一变化时记为新增 `staleDecisionDiscarded`，并在 `reason` 中区分网络变化、策略变化或两者变化。Network Dashboard 将此结果显示为失败状态，避免把过期决策当成当前路径仍不可用。
- 新增纯函数回归覆盖版本未变、仅策略变化、仅网络变化、两者均变化四种情况；另验证新增 outcome 的 JSON wire 名为 `staleDecisionDiscarded`。定向 Rust 单测 1 passed，wire 名单测 1 passed；`cargo test -p clash-lib --test direct_udp_integration_tests --locked -j 6` 为 4 passed；全 feature 严格 Clippy、Dashboard `npm run lint`、`npm run build`、格式与 diff 检查通过。Build 保留既有 500 kB 主包体积告警。
- 该项不改变路径选择或 UDP 转发，不增加重放；HTTP 响应 schema 仅增加一种 outcome 字符串。没有进行真实网络切换或跨平台运行。独立审查 PASS；维护者已批准最终 SHA `442353f43ffb3028b5c2e3bc4bbaeb3abee3a1ee`。没有 push、release 或标签操作。

### 2026-10-30：非 loopback API 安全失败通过 readiness 返回（L2）

- 基线：本地 `master` `405ebc6392a094a207c56b36373ec5b0576851af`，`origin/master` `redacted-client-snapshot-1143`；本项只增加集成覆盖与记录，不改变运行时代码。
- 新增 `non_loopback_api_security_failures_are_reported_before_readiness`：以 `0.0.0.0` listener 分别验证缺少 secret、secret 存在但没有有效 CORS origins 时，`start_scaffold_instance` 返回具体安全错误；确认失败返回后该 wildcard API 地址可重新绑定。`ApiRunner` 当前是在 bind 后检查本地地址及安全策略，但在 `axum::serve` 前发送 readiness 失败并退出；inbound 尚未启动，因此本用例不声称覆盖 SOCKS listener 清理或绑定前拦截。
- 定向 API 集成测试：1 passed；`cargo test -p clash-lib --test api_tests --locked -j 6`：12 passed；`cargo clippy -p clash-lib --test api_tests --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 和 `git diff --check` 通过。测试只短暂绑定测试端口，不处理 API 请求、不修改系统网络。
- 独立审查 PASS；维护者已批准 SHA `6c44de6595176f70591d51e13d8322800dc42388`。本地工作，不包含推送授权。

### 2026-10-30：规则指定网卡不可用时记录 TCP/UDP Explain（L2，独立审查通过，维护者已验收）

- 基线：本地 `master` `442353f43ffb3028b5c2e3bc4bbaeb3abee3a1ee`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。
- TCP 和 UDP Dispatcher 现先创建 Explain 上下文，再执行规则接口解析；解析失败时写入 `pathPlanningFailed`，包含路由、逻辑目标、`ruleInterfaceResolutionFailed` 和底层错误文本。未解析出具体路径时 `candidatePaths` 为空、`selectedPath` 为 null。连接继续按原有 fail-closed 行为关闭，不回退默认网卡。
- 新增 `unavailable_rule_interface_is_queryable_for_tcp_and_udp`，用不存在的命名接口在真实本机 SOCKS5 TCP、UDP 会话上验证 Explain 列表和单条详情，并确认 TCP 在既有 SOCKS 响应后关闭。定向测试 1 passed；`cargo test -p clash-lib --test connection_chain_tests --locked -j 6`：10 passed；`cargo test -p clash-lib --test direct_udp_integration_tests --locked -j 6`：4 passed；全 feature 严格 Clippy、`cargo fmt --all -- --check` 和 `git diff --check` 通过。
- 测试只使用 loopback 和临时端口，没有改系统网络；没有验证 Linux/Windows 的网卡枚举差异或真实换网。独立 Reviewer PASS；维护者已验收 SHA `9a9176cb646cff561db50060217bfefab5e9815e`；没有 push、release 或标签操作。

### 2026-10-30：记录 TCP/UDP 出站准备失败与过期决策（L2，独立审查与维护者验收待完成）

- 基线：本地 `master` `9a9176cb646cff561db50060217bfefab5e9815e`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。
- TCP/UDP 在出站不存在、网络代次池回收失败、动态代理组选择失败或组成员池无法安全复用时，现写入有界 Explain 记录，携带失败类型、规则路由、逻辑目标和底层错误；原有 fail-closed 行为不变，也不回退 DIRECT。规则接口失败复用同一记录构造器。若配置、策略、网络或操作版本在失败处理期间变化，记录为 `staleDecisionDiscarded`，保留开始与失败版本。
- 基线 `missing_named_outbound_does_not_look_up_direct`：1 passed；基线连接链：10 passed。修改后 `pre_dispatch_failure_records_route_destination_and_stale_versions`：1 passed；`connection_chain_tests`：10 passed；`direct_udp_integration_tests`：4 passed；全 feature 严格 Clippy、格式和 diff 检查通过。
- 独立 Reviewer PASS；维护者已批准代码 SHA `90b3b411e93f861d1618d4e636275a5a86f17928`。后续 Dispatcher 回归见下一条记录。没有验证真实网络切换或其他平台；没有 push、release 或标签操作。

### 2026-10-30：Dispatcher 中真实注入连接池重置失败（L2，独立审查与维护者验收待完成）

- 基线：本地 `master` `90b3b411e93f861d1618d4e636275a5a86f17928`，`origin/master` `redacted-client-snapshot-1143`；参考检出 SHA 与上一项相同，本轮不改参考实现。
- 新增 `outbound_pool_reset_failure_is_recorded_for_tcp_and_udp`：用测试处理器在真实 OutboundManager 的网络代次池回收中注入重置失败，再调用真实 Dispatcher TCP/UDP 入口；两路都检查 `outboundPoolNotReady`、路由、逻辑目标和底层错误。loopback TCP listener 未收到连接，UDP receiver 未收到数据，证明原有失败关闭/丢包行为没有 DIRECT 回退。使用进程内状态、临时目录、loopback 与 duplex stream，不改系统网络。
- 基线 OutboundManager 池失败恢复单测 1 passed；本轮全 feature 库测试 1166 passed、11 ignored，连接链 10 passed，DIRECT UDP 集成 4 passed；全 feature 严格 Clippy、格式和 diff 检查通过。
- 该用例直接检查 Dispatcher 写入的 RuntimeStatus 记录；真实 HTTP 列表/详情 API 使用同一存储与序列化模型，规则接口失败的 API 列表/详情闭环由前一项覆盖。本轮未验证真实网卡切换或跨平台行为；没有 push、release 或标签操作。

### 2026-10-30：fake-IP 反查失败写入 TCP/UDP Explain（L2，独立审查与维护者验收待完成）

- 基线：本地 `master` `eac49abcb3090576374d65149d7346f721608886`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。本轮不修改参考实现。
- TCP/UDP 原先在 fake-IP 反查缺少映射时直接关闭/丢弃，没有 Explain。现在这类分支记录 `fakeIpMappingMissing`、原始目的地址和明确的“路由选择已跳过”；`route.outbound=notEvaluated`、`rule=null`，不会伪造已选代理或规则，也不改变 TCP 关闭及 UDP 丢弃行为。Explain 版本与 Flow ID 在反查前创建，正常成功路径沿用同一上下文。Dashboard 仅当失败类型与路由占位同时匹配时显示 “Not evaluated / Selection skipped”，避免与用户自定义的同名出站组冲突。
- 新增 Dispatcher 级回归 `missing_fake_ip_mapping_is_recorded_for_tcp_and_udp`，用 mock resolver 注入两种协议的映射缺失，并核验 RuntimeStatus 中的独立失败记录、路由占位、起始版本字段与目标地址；该测试覆盖 Dispatcher 分支，未在生产 FakeDns 中构造映射淘汰竞态。`cargo test -p clash-lib --lib --all-features --locked -j 6`：1167 passed、11 ignored；`cargo test -p clash-lib --test connection_chain_tests --test direct_udp_integration_tests --locked -j 6 -- --test-threads=1`：10 + 4 passed；严格 Clippy、无默认 feature 编译、格式和 diff 检查通过。Dashboard `npm run lint`、`npm run build` 通过；构建保留原有主 bundle 超过 500 kB 提示。使用 loopback mock API 实际打开 Network 页，展开 fake-IP 记录并同时放入真实出站名为 `notEvaluated` 的第二条记录；前者显示 “Not evaluated / Selection skipped”，后者仍显示原始组名与规则，详情可见 `198.18.0.10:443`。
- UI 手动检查使用本机静态 Dashboard 和模拟 API；没有连接真实核心、查询公网 DNS、启动 TUN 或更改宿主网络。API 列表/详情复用已有 PathDecisionRecord 序列化与 handler；本轮新增用例直接检查 RuntimeStatus，不单独发 HTTP 列表/详情请求。未验证跨平台或真实 fake-IP 映射淘汰竞态；没有 push、release 或标签操作。

### 2026-10-30：fake-IP Explain 经 Controller 列表和详情返回（L2，独立审查与维护者验收待完成）

- 基线：本地 `master` `d7d99c89144cf3511e5a25e20bdd5bb4f7a04217`，`origin/master` `redacted-client-snapshot-1143`；参考检出与上一节相同，未修改参考实现。
- 扩展网络 handler 的本机 HTTP 回归：先写入并过期一条历史记录，再写入 `fakeIpMappingMissing` 决策；使用生产的 `status_routes`、共享 HTTP layer 和 Bearer auth，通过本机 TCP listener 确认 Explain 列表仅返回有效记录、单条详情 JSON 与该记录完全一致、过期详情仍返回 404。保留列表未认证时的 401 与详情路由 CORS 预检检查。
- 基线过期记录测试 1 passed；更新后的网络 handler 单测 2 passed；全 feature 库测试 1167 passed、11 ignored；全 feature 严格 Clippy、格式和 diff 检查通过。测试只访问 loopback listener，不访问外网或修改主机网络。
- 此用例验证已构造的 fake-IP Explain 数据穿过真实 HTTP handler/认证/序列化闭环；它不通过活动 Dispatcher 与生产 FakeDns 同时生成该记录。生产映射淘汰竞态、真实网络变化和跨平台行为仍未在本机验证；没有 push、release 或标签操作。

### 2026-10-30：fake-IP 映射在反查间隙丢失仍生成 Explain（L2）

- 基线：本地 `master` `365b435915927399b47dcec1df51cc3fd9f4f796`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。未修改参考实现或生产运行代码。
- 新增 `missing_fake_ip_reverse_index_is_explained_by_dispatcher`：使用真实 `FakeDns` 与 `EnhancedResolver`，测试存储在 `is_fake_ip` 确认分配后、独立 `reverse_lookup` 前模拟映射淘汰；通过真实 Dispatcher TCP 入口确认连接在有界等待内关闭，并记录 `fakeIpMappingMissing`、`notEvaluated` 与“路由选择已跳过”。这补上此前只有 mock resolver 覆盖 Dispatcher 分支、只有预置记录覆盖 Controller handler 的组合缺口。
- 定向测试在默认全 feature 与 `--no-default-features --features ring,tun,port` 下各 1 passed；`cargo test -p clash-lib --lib --all-features --locked -j 6`：1168 passed、11 ignored。全 feature all-target 严格 Clippy、格式及 diff 检查通过。测试只使用进程内 fake-DNS 存储、临时目录和 duplex stream，不访问外网、启动 TUN 或修改宿主网络。
- 本项验证确定性模拟的映射淘汰时序，不触发真实持久化缓存损坏或并发删除，也没有把此新测试与 Controller HTTP 请求放在同一条用例中；HTTP 鉴权/列表/详情行为由上一项回归覆盖。真实换网与跨平台验收仍待专用环境；独立审查和维护者验收结果随最终 SHA 交付记录。本地未推送。

### 2026-10-30：DIRECT TCP 总预算包含 DNS 并取消超时查询（L2）

- 基线：本地 `master` `fb89ef687cba97c9853d823bcc9e3668cf427885`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。未修改参考实现或生产连接代码。
- 新增 `direct_tcp_total_budget_includes_and_cancels_dns`：通过生产 `DirectConnector` 调用一个挂起的 resolver，确认 DNS 计入 5 秒总预算、最终返回 `TimedOut`，且超时会 drop DNS future。回归只验证 deadline 与取消边界，不创建 socket 或发送 DNS/业务流量；已有 `direct_connector_tries_the_next_resolved_address` 保持地址快速失败后继续尝试的覆盖。
- 新用例在默认全 feature 与 `--no-default-features --features ring,tun,port` 下各 1 passed；全 feature 库测试 1169 passed、11 ignored；严格 Clippy、格式和 diff 检查通过。超时回归约耗时 5 秒，其外层测试等待上限为 10 秒。
- 本项未验证真实 DNS 上游慢响应、TCP 连接阶段预算、并发 hedge loser 清理、代理端点预算或真实网络切换；没有改生产实现。独立审查与维护者验收结果随最终 SHA 交付记录。本地未推送。

### 2026-10-30：代理端点 TCP 总预算包含 DNS 并取消超时查询（L2）

- 基线：本地 `master` `d867bd270a80d54b6d2ec5078b96d42b52d6561a`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。未修改参考实现或生产连接代码。
- 新增 `proxy_endpoint_total_budget_includes_and_cancels_dns`：通过生产 `DirectConnector::connect_stream` 走代理端点拨号路径，注入挂起的 resolver，确认 DNS 纳入 5 秒 endpoint 总预算、返回 `TimedOut` 且 resolver future 已被取消。测试在 DNS 获取阶段终止，不创建 socket 或发送流量。
- 定向测试在默认全 feature 与 `--no-default-features --features ring,tun,port` 下各 1 passed；全 feature 库测试 1170 passed、11 ignored；严格 Clippy、格式和 diff 检查通过。测试约耗时 5 秒，外层上限为 10 秒。
- 该项补足 DIRECT 与代理端点的 DNS 预算分别验证；仍未覆盖真实 DNS 慢响应、代理 TCP 阶段超时与并发 hedge loser 清理，也不代表真实网络切换验收。独立审查与维护者验收结果随最终 SHA 交付记录。本地未推送。

### 2026-10-30：DIRECT TCP hedge 获胜后取消未完成拨号（L2，独立审查与维护者验收待完成）

- 基线：本地 `master` `728ae845badf6f8b4daba1eaf13fb1daa1ac7817`，`origin/master` `redacted-client-snapshot-1143`；`ref/`、`ref-mihomo/`、`ref-meow/` 分别为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`3bf59376708809386c20b648c4d709148a077a79`。未修改参考实现。
- 将 DIRECT TCP 的错峰并发尝试、快速失败推进、deadline 与首个成功结果选择抽成内部调度器，生产拨号仍使用原来的 120ms hedge、最多 2 并发、5 秒总预算和候选上限；成功返回时调度器释放剩余尝试集合，使未获胜 socket future 取消。
- 新增三个调度器回归：`direct_tcp_winner_cancels_pending_hedged_attempt` 验证 loser future 在另一个尝试成功时被 drop；`direct_tcp_failure_starts_next_attempt_immediately` 验证快速失败不等待 hedge；`direct_tcp_deadline_cancels_attempts_at_parallel_limit` 验证并发不超过 2 且 deadline 释放挂起 future。执行 `cargo test -p clash-lib --lib --all-features --locked -j 6 direct_tcp_ -- --nocapture` 与 `cargo test -p clash-lib --lib --no-default-features --features ring,tun,port --locked -j 6 direct_tcp_ -- --nocapture`，两者均 5 passed；全 feature 库测试 1173 passed、11 ignored。
- `cargo clippy -p clash-lib --all-targets --all-features --locked -j 6 -- -D warnings`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。定向测试只使用可控 future 和已有 loopback 测试；本次三个新测试不创建 socket。
- 测试验证生产共用的调度逻辑和 future 取消边界，不创建真实 socket，不覆盖真实网络中的 connect 取消时序、并发切网或跨平台行为。无 push、release 或标签操作；签名提交及独立审查/维护者验收结果待最终 SHA 确认。

### 2026-10-31：Windows 网络快照测试类型仅在测试构建导入（L2）

- PR #92 的 Windows Rust quality 与 UDP loopback job 在非测试库构建阶段都因 `IP_ADDRESS_PREFIX` 未使用而失败；该类型只被 `windows.rs` 中的测试辅助代码引用。将导入限定到 `#[cfg(test)]`，不改变网络快照运行逻辑。
- 本机没有 MinGW C 编译器；尝试 `cargo clippy -p clash-lib --target x86_64-pc-windows-gnu --all-targets --all-features --locked -j 6 -- -D warnings` 因缺少 `x86_64-w64-mingw32-gcc` 被依赖构建阻断。Windows MSVC CI 将验证修正后的目标构建与回归；在新 SHA CI 完成前不将 Windows 修复标为远端验证通过。

### 2026-10-31：跨平台集成测试就绪和日志断言（L2）

- PR #92 的 Linux quality job 日志显示 Explain 请求可能在 `/runtime` 首次网络观察前启动：UDP 首次规划使用 `networkVersion=0`，快照变为 `1` 后触发 stale-generation 重规划；SOCKS5 UDP fixture 也曾在核心启动期间提前耗尽等待时间。补齐相关 UDP 拒绝用例的首次快照等待，并把 UDP 成功 fixture 延后到核心及首次快照 ready 后启动；等待有界。
- 跨目标编译 job 的测试日志还发现三项可移植性问题：Linux 将端口占用错误写作 `Address in use`，测试原先只接受 `Address already in use`；WebSocket 合约 fixture 配置 `log-level: error`，在 cross 容器未继承 `RUST_LOG` 时会过滤它自己发送的 warning；SOCKS5 UDP 端点拒绝用例同样需要先等网络代际建立。测试现改为匹配平台无关的 `in use`，WebSocket fixture 使用 `debug`，并在 UDP 拒绝流量前等待首次快照。
- 这些调整只改测试和迭代记录，不修改生产网络、Controller 或日志行为。本机此前 `cargo test -p clash-lib --test connection_chain_tests --locked -j 6` 为 10 passed；追加修改后的 Linux/Apple/Windows 目标矩阵需在新 SHA 上重跑确认。未进行真实网络切换、TUN 或公网测试。
- 新 SHA 的跨目标日志进一步发现两项测试覆盖遗漏：socket helper 静态守卫逐个扫描 `src/proxy` 的物理文件，没有识别 `xhttp/mod.rs` 以 `#[cfg(test)] mod tests;` 引入的 `xhttp/tests.rs`，因此把测试夹具里的 `TcpStream::connect` 误当作运行时代码；测试专用扫描范围现精确排除此文件，并有单测确认只匹配该文件。i686 musl 上 GLOBAL UDP 回收用例在启动后立即发流量，超时未观察到 `outboundChanged`；该目标日志还显示同一类 runtime 网络代际会从 0 变为 1。尚无证据认定生产回收实现错误，测试现在等待当前代际的首次成功恢复完成后再建立 UDP 关联，避免首次恢复先以 `NetworkChanged` 结束该关联。armv7 Shadowsocks UDP Explain 用例也在完成 UDP 回环后未观察到成功决策；测试现在在首个 UDP 关联前等待同一类首次网络恢复完成。Mac 本机运行 `cargo test -p clash-lib --all-features --test shadowsocks_integration_tests --locked -j 6` 得到 4 passed；`cargo test -p clash-lib --all-features --locked -j 6 --test direct_udp_integration_tests --test socket_protection_guard_tests` 得到 4 + 6 passed。尚未在 armv7 环境确认这两项等待是否消除超时。以上均只改测试和迭代记录，需由新 SHA 的目标矩阵验证。
- `f912944` 的下一轮交叉目标日志在 aarch64 macOS、x86_64 Linux GNU 与 i686 musl 上都发现 Trojan UDP Explain 测试超时；日志确认该测试的首次 UDP 流量使用 `networkVersion=0`，随后当前网络版本变成 `1`，并出现 UDP-over-TLS 连接重置。Trojan UDP fixture 现也在发送首包前等待当前网络代际的首次成功恢复；本机运行 `cargo test -p clash-lib --all-features --test trojan_integration_tests --locked -j 6` 得到 2 passed。此处只改测试和迭代记录，需由新 SHA 的交叉目标矩阵确认修正效果。
- `9156c80` 的 CI 在 6 个交叉目标上发现 VLESS UDP 首包也可能早于首次网络恢复，表现为代理端点连接被重置或拒绝、UDP 回包超时；aarch64 Linux GNU 的 Shadowsocks TCP 用例完成业务请求后没有观察到 connected Explain 记录。两者均在客户端启动后、首个出站连接前加入同一个有界 readiness 等待。本次只改集成测试和本记录，不改生产逻辑。本机 `cargo test -p clash-lib --all-features --locked -j 6 --test vless_explain_integration_tests --test shadowsocks_integration_tests`：6 passed；全 feature all-target 严格 Clippy、格式与 diff 检查通过。跨平台 CI 需在新 SHA 上复核。
- `29e5a1e` 的网络等待修正已在 aarch64 Linux GNU 的完整集成矩阵中通过，随后同一 job 在 `vendor/sock2proc` 的 TCP/UDP 进程归属测试失败；armv7 GNU hard/soft-float 和 aarch64 Linux musl 的日志也出现相同两项失败。矩阵使用 Ubuntu x86_64 runner 加 `cross` 运行 ARM 二进制；x86_64 Linux targets 通过。根据目标与运行器的组合，判断为 QEMU user-mode 下 ARM 进程和 `/proc` socket 所有权关联限制，尚无真实 ARM 主机失败证据。`sock2proc` 的这两项测试现对 Linux ARM 目标标记为 ignored，因为交叉仿真不能验证原生 `/proc` 进程归属；真实 ARM 主机可用 `cargo test -p sock2proc --lib -- --ignored` 运行。本轮不改生产查找实现。
- `c69eec2` 的目标矩阵显示基于 `/proc/cpuinfo` 识别仿真的跳过条件未命中，ARM 的 sock2proc 两项用例仍失败；x86_64 Linux musl 的 Shadowsocks 多目标 UDP fixture 也在首包期间超时。现将两项进程归属用例明确标为 Linux ARM ignored（真实硬件的验证缺口保留），并让 Shadowsocks 多目标 UDP 用例在首包前等待网络恢复。需由下一 SHA 的跨目标 CI 验证这些调整。
- 后续 Windows 矩阵还发现两个测试夹具问题：x86_64 的 dialer-proxy Explain 请求在首次网络恢复前启动，现加入有界网络就绪等待；i686 的 DNS 监听占用测试遇到 Windows 排除端口范围，TCP 成功绑定后同端口 UDP 可能返回 `PermissionDenied`（WSAEACCES），现对临时端口候选重试，直到 TCP/UDP 都能占用同一端口。本轮不改生产代码；Windows 两个目标需在新 SHA 上复验。
- 最终 i686 Windows 日志还发现 Dashboard log WebSocket 会先发送启动期已有的 error，再发送测试注入的 warning；原断言误把第一条消息当成目标 warning。测试现等待包含唯一测试标记的事件后再核对 `type=warning`，不受无关日志顺序影响；只改测试和本记录，需在新 SHA 的 i686 Windows 矩阵复验。

**Windows CI 后续（2026-11-04）：** Windows 网络回归工作流发现 3 个 DNS 测试先选择
TCP 临时端口，再尝试绑定同号 UDP 端口；当该端口属于 Windows UDP 排除范围时，UDP 绑定会返回
`WSAEACCES`（错误码 10013）。由于 Windows 的 TCP、UDP 动态/排除端口范围可以分别配置，简单
反转绑定顺序仍可能碰到 TCP 排除端口。3 个测试现共用一个辅助函数：先分配 loopback UDP
端口，再绑定同号 TCP；任一协议的候选端口绑定返回 `AddrInUse`、`AddrNotAvailable` 或
`PermissionDenied` 时释放已打开的 socket 并最多重试 64 次。此修改只影响测试准备；仍需在
新提交上重新运行 Windows CI。

### 2026-11-15：抽出 OutboundManager 连接池退休机制（L2）

- 基线：本地 `master` `redacted-client-snapshot-1672`，`origin/master` `redacted-client-snapshot-1425`，`ref/` `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`。
- 将 handler 身份去重、连接池重置结果汇总、退休状态记录及网络代次有界重试移到 `clash-lib/src/app/outbound/manager/pool_retirement.rs`。`OutboundManager` 仍负责触发恢复和访问 provider；调用顺序、超时、代次校验及失败行为不变。
- 这是相对 `ref/` 的本地结构偏离：参考版本没有 Chimera 的网络代次池退休逻辑，因此保留行为实现，只抽出其内聚辅助模块。provider 加载、代理组构建和 API 门面仍留在 manager，后续按独立边界处理。
- 基线与修改后均运行 `cargo test -p clash-lib --lib --no-default-features --locked app::outbound::manager::tests`：29 passed、0 failed、0 ignored；修改后 `cargo check -p clash-lib --no-default-features --locked`、目标文件 `rustfmt --check` 与 `git diff --check` 通过。未运行全 workspace 检查或跨平台运行验证。
- 仅移动内部代码和测试可见性，没有更改配置、协议或网络恢复语义。最终 SHA 的独立 Reviewer 与维护者验收需在提交后记录。

### 2026-11-16：VLESS Vision 标准 TLS 切换与 Hysteria2 cwnd 闭环（L2）

- 基线：候选基于 `origin/master` `redacted-client-snapshot-1653`；原主工作区开始时位于本地 `master` `redacted-client-snapshot-1462`，有 7 项未提交改动且落后远端 1 个提交。参考基线为 `ref/` `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`、`ref-mihomo/` `63bd52ec794b7051569b76ede2f6cdbf4c091fda`、`ref-meow/` `3bf59376708809386c20b648c4d709148a077a79`。
- Hysteria2 已将 `cwnd` 传到 Quinn BBR factory；缺省或零值按 Mihomo 兼容默认 32 包设置，显式值保留，初始窗口仍至少为 2 包。`DynCongestion` 现在存储规范化后的非零包数，避免运行期保留无意义的 `Option` 分支。`ref/` 的相同初始化位置仍留有 TODO；行为对照为锁定的 `ref-mihomo/`、[Hysteria2 outbound 的 cwnd 字段与接线](https://github.com/MetaCubeX/mihomo/blob/Alpha/adapter/outbound/hysteria2.go)、[Mihomo 配置默认值](https://github.com/MetaCubeX/mihomo/blob/Alpha/docs/config.yaml) 和[共享拥塞控制器](https://github.com/MetaCubeX/mihomo/blob/Alpha/transport/tuic/common/congestion.go)。
- VLESS Vision 增加可 splice 的标准 rustls TLS stream。底层读取适配器按完整 TLS record 向 rustls 提供输入；切换时先交付 rustls 已解密的剩余明文，再从底层 TCP 读取；写方向先 flush TLS，再切到 raw TCP。外层 TLS 必须协商 TLS 1.3；是否进入 direct mode 仍由 Vision 对内层 TLS 1.3 的解析决定。该外层要求与锁定的 Mihomo `ref-mihomo` `63bd52ec794b7051569b76ede2f6cdbf4c091fda` 的 [`checkTLSVersion`](https://github.com/MetaCubeX/mihomo/blob/63bd52ec794b7051569b76ede2f6cdbf4c091fda/transport/vless/vision/vision.go) 一致。配置校验拒绝非 TCP、未配置 TLS/REALITY，以及构建未启用所需 Reality 或 TLS crypto provider 的 Vision 组合。其他行为依据为 [Xray VLESS flow 文档](https://xtls.github.io/en/config/inbounds/vless.html) 和 [Xray 的 raw connection 解包路径](https://github.com/XTLS/Xray-core/blob/main/proxy/proxy.go)。保留 Reality 原实现；Vision 的无 splice 写路径继续发送 `CMD_PADDING_END`。
- 定向检查通过：`cargo test -p clash-lib --lib --no-default-features --features ring,tun,port vision -- --nocapture`（39 passed）；同一 feature profile 下 `splice_tls_rustls` 过滤器（4 passed，含 TLS 1.2 握手拒绝）、`vision_requires_outer_tls13`（1 passed）、`vless_xhttp_tls_endpoints_override_unused_top_level_reality`（1 passed）和 `reality_requires_reality_feature_at_config_load`（2 passed）；`cargo test -p clash-lib --lib --no-default-features --features ring,tun,port,hysteria dyn_congestion -- --nocapture`（4 passed），默认 feature 加 `hysteria` 的同名过滤器（4 passed）。`cargo clippy -p clash-lib --all-targets --no-default-features --features ring,tun,port -- -D warnings`、`cargo clippy -p clash-lib --all-targets --features hysteria -- -D warnings`、`cargo check -p clash-lib --no-default-features --locked`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。
- 一次非标准 feature 组合 `--no-default-features --features ring,tls,port` 的单测构建被既有 `TunCandidateExclusion::Named` dead-code 警告阻断；未为此放宽 lint 或改无关代码。带 TUN 的受支持 `ring,tun,port` profile 和文档化的无默认 feature `cargo check` 均通过。
- 独立 L2 审查发现 no-Reality 构建会接受普通 VLESS Reality 配置并静默降级为明文；现在普通 VLESS 路径在配置转换时 fail-closed，XHTTP 则由 endpoint 转换器按实际 security 决定，避免重复推断继承规则。XHTTP endpoint 的空 `reality_opts.public_key` 按现有转换语义清除继承值，feature 检查与回归用例现保持一致；显式 TLS/none endpoint 可忽略未使用的顶层 Reality。另对没有 `aws-lc-rs`/`ring` crypto provider 的标准 TLS Vision 增加显式配置拒绝。无 crypto provider 的专用单测组合仍被既有 DNS/TLS/XHTTP `dead_code` deny 阻断；没有放宽 lint。该未支持组合的错误分支未声称已执行。
- TLS 切换回归使用进程内 rustls client/server 与 duplex I/O，覆盖 TLS 1.3 读写记录边界和 TLS 1.2 实际握手后的拒绝；未运行 Xray/Mihomo 远端互操作、真实 TCP/公网场景或跨平台运行测试。这些仍是验收边界。最终 SHA 的独立 Reviewer、维护者验收与本地 master 集成状态在最终交付中记录。

### 2026-11-16：VLESS server-first 首读握手（L2）

- 基线：本地 `master` / `origin/master` `redacted-client-snapshot-1366`；Mihomo 参考 `ref-mihomo` `63bd52ec794b7051569b76ede2f6cdbf4c091fda`。非 Vision VLESS 流此前只在首次应用写入时发送请求头；SSH/SMTP 等先读欢迎语的协议会等服务端回复，而服务端还在等 VLESS 请求头，造成互相等待。Mihomo 的 `tunnel/tunnel.go` 在转发前通过空写触发协议握手。
- `VlessStream::poll_read` 现在在首次读取时发送空 payload 的 VLESS 请求头，然后按既有逻辑读取响应头；header 有独立 pending 状态，读写两侧完成时互相唤醒，应用 payload 只由 `poll_write` 写入。新增 duplex 回归验证先读到 `SSH-2.0-test` banner。
- 对首版实现的 L2 复核发现 read/write 同时进行时，读路径可能代发 pending 首写 payload 并造成重发；反向时序还可能把空握手误报为 `Ok(0)`。现以小缓冲双向回归覆盖这两种时序，确认 payload 恰好发送一次且 read-first 后的首写成功。
- `cargo test -p clash-lib --lib --locked first_`：11 passed，包含上述两项并发回归、server-first 首读与首次写入既有用例。只验证本机 duplex 时序，不代表第三方 VLESS 服务端互操作或实际 SSH/SMTP 服务器测试。

### 2026-11-16：HTTP Upgrade 空 header 的 early-data 回退（L2）

- 基线：本地 `master` `redacted-client-snapshot-1139`；Mihomo 参考 `ref-mihomo` `63bd52ec794b7051569b76ede2f6cdbf4c091fda`。其 `transport/vmess/websocket.go` 在 `early-data-header-name` 为空时把 URL-safe Base64 early data 追加到 URI path；当前 HTTP Upgrade 分支却把空字段当作非法 HTTP header 名并失败。
- HTTP Upgrade 现在复用 WebSocket 的 early-data 编码逻辑：有 header 名时以 `HeaderMap::insert` 替换所有已有同名值，避免残留用户 header/占位符导致重复 header；为空时把数据追加到 path 且保留 query。新增重复配置 header、路径含 query 的握手、尾部数据与回包回归。
- `cargo test -p clash-lib --lib --features ws --locked early_data_`：8 passed；包含 HTTP Upgrade header/path 两种模式与原 WebSocket early-data 用例。未进行 Mihomo/Xray 远端互操作或长连接压测。

### 2026-11-16：REALITY 调试日志移除密钥材料（L2）

- 基线：本地 `master` `redacted-client-snapshot-1637`。REALITY 的 debug 日志此前输出认证密钥、nonce、Session ID 明文/密文、握手流量密钥、TLS 派生 secret、Finished 校验数据及证书 HMAC 内容；启用 debug 并保留日志会暴露可用于还原会话加密材料的数据。
- 移除上述字节内容日志，保留 cipher suite、长度、消息阶段及验证成功/失败状态，分别覆盖 ClientHello/握手、TLS 1.3 key schedule 与证书验证代码；不改变握手计算和验证行为。
- `cargo test -p clash-lib --lib --locked reality`：151 passed。对 REALITY 目录执行字节格式占位符与关键字段日志静态检索，未发现原始密钥/secret 输出。未做运行时日志采集或远端互操作验证。

### 2026-11-16：REALITY Session ID 客户端版本对齐（L2）

- 基线：本地 `master` `redacted-client-snapshot-0727`；`ref-mihomo` `63bd52ec794b7051569b76ede2f6cdbf4c091fda`。当前实现写入 `[1, 8, 0]`，固定 Mihomo 源码写入 `[1, 8, 2]`。REALITY 服务端支持 `minClientVer` 并以 Session ID 中解密出的客户端版本作比较，因此第三个版本字节的差异会影响设置最低版本为 `1.8.1` 或 `1.8.2` 的服务端；这里仅做 Mihomo metadata parity。
- 提取 Session ID 生成函数并将版本改为 `[1, 8, 2]`，保留时间戳、Short ID 和长度拒绝行为。它不能满足高于 `1.8.2` 的最低版本门槛（例如 `26.3.27`）；尚未在配置此门槛的 Xray 服务端做互操作验证。
- `cargo test -p clash-lib --lib --locked reality`：153 passed，包含版本布局、Short ID 上限和既有 ClientHello/REALITY 回归。

### 2026-12-12：TUN TCP 环形缓冲区移除不安全共享（L2）

- 基线：隔离候选分支基于本地 `master` `6204c364`。参考 gitlink 为 `ref/` `d9abebfb1e551a0eab1b988a0c5cdd7c21aee33e`、`ref-meow/` `1d621b7f33b36d07fc29a741b1dbe5e1d18444d0`、`ref-mihomo/` `af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0`。同路径 `ref/` 仍使用旧环形缓冲区实现；保留 Chimera 的 TUN/netstack 架构，不把不同架构的参考实现直接移植进来。
- 旧 `LockFreeRingBuffer` 通过共享 `UnsafeCell<Box<[u8]>>` 创建覆盖整段存储的引用，并手写 `Send`/`Sync`。即使生产者和消费者按索引访问不同区域，这种整段引用的别名安全仍难以由类型系统保证；本修复处理的是实现的安全边界，并未声称动态复现过旧代码的未定义行为。
- 改为 `Mutex` 保护字节区和读写索引，删除本模块中的 `unsafe` 与手写线程安全实现。保留一个空槽的满/空区分、固定容量、FIFO、部分读写和调用方既有背压/waker 流程；单次锁内复制限制为最多 64 KiB，所有现有唤醒仍发生在缓冲区方法返回、锁释放之后，锁不跨越 `.await`。
- 新增回绕与满/空、容量上限、单次复制上限和 1 MiB 并发生产/消费顺序测试。`cargo test -p watfaq-netstack --locked`：17 个单测与 28 个集成测试通过；`cargo clippy -p watfaq-netstack --all-targets --locked -- -D warnings`、`cargo check -p clash-lib --locked` 及格式/diff 检查通过。构建输出另有既存 vendor manifest 与 `clash-lib` 未使用依赖警告。
- 16 MiB 模拟 TCP bulk 用例在修改前为 20.2 MB/s；修改后连续三次为 20.3、20.0、19.7 MB/s，未见明显变化。该用例在进程内 mock TUN 和模拟 TCP 对端上运行，样本少且有抖动，只能作为局部回归信号，不能代表真实 Linux TUN、WAN 吞吐、CPU 或尾延迟。
- 尚未运行 Miri（当前 toolchain 未安装 `cargo-miri` 组件）、特权系统 TUN、跨平台目标运行或真实网络互操作；这些结果不证明旧版实际触发过未定义行为，也不构成生产主机性能验收。候选分支保持未推送，待独立 L2 审查后再决定是否集成。

### 2026-12-23 REALITY 调试日志脱敏

基于 v0.29.2 移植 1d646a5e 的日志修复。握手、证书校验和 TLS 1.3 密钥派生不再输出原始密钥、会话字节和校验数据。保留阶段与长度信息。已有日志不会被清除。

### 2026-12-23 TUN TCP 缓冲区并发访问

从 a5b09ee0 移植至精简候选 ae0c035a。TCP 任务与应用读写端通过互斥锁共享环形缓冲区的字节和索引，去除原先的 UnsafeCell 和手写 Send、Sync。每次持锁复制最多 64 KiB，保留 FIFO、部分读写和原有唤醒流程。锁不跨异步等待。

运行 `cargo test --locked -p watfaq-netstack` 检查回绕、满空边界、分段复制、并发字节顺序和模拟网络栈。真实 TUN 的吞吐和尾延迟需要单独测量。
