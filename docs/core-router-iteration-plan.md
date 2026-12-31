# Core / Router 渐进式重构迭代计划

日期：2026-10-02。状态：R0–R3 方案仍暂缓；2026-11-30 完成了一个独立的 Router 执行层切片，但不代表 R0–R3 已实施，详见第 8 节。

用户已将当前目标调整为主机网络变化后的可用性。下一轮执行 [网络变化可用性计划](network-availability-iteration-plan.md)；本记录保留作为后续架构设计参考，R0–R3 不再是当前实施队列，也不是网络恢复的前置依赖。

本轮目标：建立最小 Core 数据模型和可替换的路由调用边界，保留当前 Router 的决策、DNS 调用、Session 更新、统计与错误行为。交付边界为 R0–R3；通过每个切片的检查后才推进依赖它的下一步。

设计参考为用户提供的 `Chimera_Client_Progressive_Refactor_Coding_Guide_zh.md`。其中示例是设计建议，本计划按当前源码调整；本次请求只涉及计划，不执行文档中的实现、提交或启动步骤。

## 1. 基线与工作区

| 项目 | 本轮只读核查结果 |
| --- | --- |
| Chimera HEAD | `redacted-client-snapshot-0397` |
| 本地 `ref/` | `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b` |
| 本地 `ref-mihomo/` | `63bd52ec794b7051569b76ede2f6cdbf4c091fda` |
| 本地 `ref-meow/` | `3bf59376708809386c20b648c4d709148a077a79`；本轮无需迁移其实现 |
| 工具链 | `rustc 1.99.0`，`cargo 1.99.0`；仓库选择 `stable`，并使用本地 `tokio_unstable` / `RUSTC_BOOTSTRAP` 配置 |
| 架构起点 | 当前无 `core` 模块、`FlowContext`、`RouteEngine` 或 `CompiledRouteEngine` |
| 已有资料 | 根目录 `ITERATION_PLAN.md` 保留历史迁移记录；`docs/20260928-tun-dns-macos.md` 保留 TUN/DNS 验证边界 |

开始时已有用户改动：`.gitmodules`、`AGENTS.md`、`flake.lock`、`flake.nix`、新增子模块 `ref-meow`，以及未跟踪的 `mihomo-tun-start.sh`、`record-release-log.sh`、`run-tun-fake-ip-demo.sh`。这些不属于本轮重构，保留原状。三个参考目录的 `git status --short` 均为空；参考提交来自本地检出，不声称是远端最新版。

当前 `clash-lib` 默认 feature 为 `zero_copy,tls,aws-lc-rs,tun,port,reality,vless-encryption,extended-health-check`；CLI 默认为 `standard,aws-lc-rs,dashboard`。新 Core 类型不引入可选依赖，不增设表示迁移状态的 Cargo feature，也不改变默认 feature。当前 `trojan` 已依赖 `tls`，历史文档中的旧描述不能作为本轮事实。

## 2. 已核实的调用链与契约

```text
clash-bin/src/main.rs → start_scaffold → 运行时组件装配
Inbound / TUN → Dispatcher
  TCP：dispatch_stream
  UDP：dispatch_datagram 内逐包构造 Session
    → fake-IP 反查与进程名补充
    → mode = Rule 时 Router::match_route(&mut Session)
    → OutboundManager 按目标名查找 handler
    → connect_stream / connect_datagram → 流量跟踪

DNS respect-rules → DnsRuntimeProvider::pick_outbound
                 → Router::match_route(&mut Session)
Controller /rules 与 rule-provider API → 同一 Router 的快照 / provider
```

核心入口为 `clash-lib/src/app/router/mod.rs::Router::match_route`：

```rust
pub async fn match_route(
    &self,
    sess: &mut Session,
) -> (&str, Option<&Box<dyn RuleMatcher>>)
```

| 当前行为 | 重构必须保留的约束 |
| --- | --- |
| 按 `rules` 原始顺序扫描，首条匹配即返回 | 不能按 matcher 类型重新排序 |
| 需要 IP 的规则可调用 `resolve(host, false)` | 保留调用时机、次数及 `no-resolve`；解析失败后仍可能在后续规则重试 |
| 匹配过程中写入 `resolved_ip`、`country`、`asn` | 不能在临时 Session 中更新后丢弃，也不能只比较目标名 |
| 无规则命中返回 `("MATCH", None)` | 区分显式 MATCH 规则与无命中；不提前改写为 DIRECT |
| 目标名既可指代理节点，也可指组或内建出站 | 不把指南的 `Proxy(String)` 限定为组名 |
| Dispatcher 找不到目标时回退 DIRECT | 保留 TCP/UDP 数据面的现有回退行为 |
| DNS respect-rules 在 router / outbound 不可用时返回错误 | 保留 DNS 路径的 fail-closed 行为 |
| `TrackedStream` / `TrackedDatagram` 使用匹配规则的类型与 payload | 只有 target / rule index 不足以保留 Controller 统计 |
| TCP 在缺进程名时补充；UDP 逐包查进程并设置 `inbound_user` | 不合并两条路径而改变身份或归属信息 |
| fake-IP 映射缺失时丢弃对应 TCP 流 / UDP 包 | 在路由适配层前保留拒绝路径 |

`Session` 目前只有 `process_name`，没有可靠 PID、独立 process path 或 application attribution。`PROCESS-PATH` 当前对 `process_name` 做子串匹配。模型不能凭空填入 PID，也不能借重构改变该规则语义。

本地 `ref/` 使用 `RuleEntry` 包装 matcher，本地 Chimera 返回 matcher 本身；迁移参考测试时需适配类型。本轮优先冻结 Chimera 的现有行为，单独记录差异，不把参考实现机械覆盖到本地。

源码核查发现三项需独立调查的语义疑点：`RuleSet` / `CompositeRule` 未覆写 `should_resolve_ip()`；IP-CIDR provider 查询未使用 `Session.resolved_ip`；provider 查询锁忙时返回不匹配。相关代码在本地 `ref/` 也有类似实现，但本次没有运行最小复现，不能认定为已确认的上游缺陷。R0 先记录当前结果，并让 provider fixture 等待初始化完成；结构重构不顺带修正这些行为。

## 3. 本轮切片

| 切片 | 产出与涉及文件 | 验收条件 |
| --- | --- | --- |
| R0：冻结当前契约 | 在本记录补齐调用链；在 `app/router/mod.rs` 附近新增路由兼容测试；复用 resolver mock、临时 provider 文件与现有集成辅助 | 新用例在原 Router 上实际执行；记录目标、匹配规则、Session 更新和 resolver 次数 |
| R1：最小 Core 模型 | 新增 `core/{mod,flow,decision,trace}.rs`，在 `lib.rs` 导出；Session 转换放在内部适配层 | Core 本体不依赖 Router/DNS/出站；转换保留地址、端口、协议与已知身份，不改变调用链 |
| R2：Legacy 适配层 | 在 `app/router/` 新增 `RouteEngine` 和 `LegacyRouteEngine`，包装已有 `Arc<Router>`；先不切换调用方 | 同一组 fixture 分别运行原 Router 与 adapter，结果、规则信息、DNS 调用及 Session 副作用一致 |
| R3：TCP/UDP 接入 | 修改 `dispatcher_impl.rs` 及 `lib.rs` 装配；保留同一 Router 供 DNS、API 和 providers 使用；扩充本地集成回归 | TCP 与 UDP 的 Rule 模式均经过 adapter；Global/Direct、统计、回退、热重载和 DNS 路径保持兼容 |

R0 必须先于 R2/R3。R1 可以在 R0 的契约明确后实施；每个切片应可独立编译、审查和回退。若 R3 中装配与数据面变化过大，可分为两个提交，但不得留下 TCP/UDP 使用不同决策实现的最终状态。提交粒度是未来实施建议；本次不创建提交。

### R1 的模型边界

- 保留指南建议的 `TransportProtocol`、`Endpoint`、`ProcessIdentity`、`ApplicationIdentity`、`FlowContext`、`RouteTarget`、`RouteDecision`、`DecisionTrace`。
- `Endpoint` 保留 IPv4/IPv6 socket 与原始 domain/port；转换时不额外解析或规范化域名。注意现有 `SocksAddr::clone()` 会把 IP 字面量 domain 转成 IP，不能无意将这种行为引入新的借用转换。
- `FlowContext` 作为快照，增加独立的可选 `resolved_ip`，允许域名与解析 IP 并存。其余尚未迁移的执行字段仍由原 Session 持有，不做 Flow → Session 的反向重建。
- `ProcessIdentity.pid` 使用 `Option<u32>`；已知名字可保留，PID/path 未知时为 `None`。`ApplicationIdentity` 只预留类型，适配结果为 `None`，本轮不做进程归因采集。
- `RouteTarget::Proxy(String)` 表示任意命名代理节点或组；未知名字原样保留。规则序号统一为原始列表的零基索引，`None` 表示无匹配规则；序号只在所属 Router 实例内有效。
- 新类型附公开 API 注释；不增加无调用场景的序列化格式或 Controller 字段。

### R2/R3 的适配决定

第一版 `RouteEngine` 放在应用层，使用 async 方法并保留 `&mut Session` 和当前借用结果（目标名与匹配 matcher）。`LegacyRouteEngine` 原样调用 Router，不新增一次 DNS 查询、Session clone 或规则日志。这样先建立可替换边界，并保留现有 tracker 调用。

这是相对指南 `decide(&FlowContext) -> RouteDecision` 的明确过渡设计：当前不可变快照无法完整表达 Router 的更新与统计依赖。Core 模型先独立建立，Flow 原生接口在后续拥有明确的 enrichment / rule metadata 契约后再接入；不承诺本轮已经实现 Flow 原生路由。

保持现有 `Dispatcher::new` 的对外调用兼容，可在构造函数内部包装 adapter；测试注入入口控制在内部。API/provider 与 `RuleDispatch` 继续引用同一 `Arc<Router>`；重载时 adapter 随新 Router 一起构造，不留旧实例引用。DNS 路由本轮继续使用 Router，并通过回归证明其错误行为不变。

## 4. 兼容用例清单

以下是 R0–R3 的目标覆盖，不是已通过的测试。已有覆盖应复用，缺失项补用例；使用明确输入和 mock 断言，不靠“测试数达到 10”代替行为覆盖。

| 用例组 | 必须断言的行为 |
| --- | --- |
| DOMAIN / DOMAIN-SUFFIX | 精确、子域、标签边界、当前大小写语义；域名先命中时不调用真实解析 |
| DOMAIN-KEYWORD / DOMAIN-REGEX | 当前匹配语义与负例 |
| first-match | 多种规则同时匹配时最早规则胜出；重复规则保留身份和顺序 |
| IP-CIDR v4/v6 | 纯 IP 与 domain 解析路径；正确目标和 `resolved_ip` 更新 |
| GEOIP / GEOSITE 与地理信息 | 本地可控 fixture / mock；目标匹配及 country/asn 更新，不触发数据库下载 |
| no-resolve / SRC-IP-CIDR | 不发 DNS 请求；保留已有解析 IP 与源地址的当前使用方式 |
| DNS 失败 / 空答案 | 后续规则、可能的重复解析及最终 fallback；不将当前容错改成新错误 |
| PROCESS-NAME / PROCESS-PATH | exact / substring 与未知进程；不依赖 OS 查询结果 |
| NETWORK / SRC-PORT / DST-PORT | TCP/UDP、源/目的端口不混淆 |
| AND / OR / NOT | 复合表达式、嵌套与当前解析行为 |
| RULE-SET | 本地 provider fixture，顶层目标、provider 更新可见性和当前解析语义 |
| MATCH / 空规则 | 显式 MATCH 的规则信息与无命中的 `None` 不混淆 |
| DIRECT / 命名节点 / 命名组 / REJECT | 保留原目标、后续 handler 行为及规则统计 |
| 缺失目标 | Dispatcher 回退 DIRECT；DNS respect-rules 报错，两条路径各自验证 |
| fake-IP | TCP/UDP 反查保留域名；无映射拒绝；IPv6 不丢失地址族 |
| 出站本地解析 | 保留 `proxy_resolve_local` 与 DIRECT resolver 的当前选择，不新增提前解析 |
| tracker / reload | 规则 type/payload、代理链、`inbound_user` 保留；重载后新连接使用新规则 |

发现现有行为疑似错误时，先记录最小复现与参考提交，区分本地差异、上游问题和测试环境失败。R0 的 characterization 用例不等于认定该行为是长期正确契约；修复另开切片，避免混入结构重构。

## 5. 实施时验证顺序

所有命令从仓库根目录运行；以下均为计划命令，本次未执行编译或测试。

R0 先确认原有基线：

```bash
cargo check -p clash-lib --locked
cargo test -p clash-lib --lib session::tests:: --locked
cargo test -p clash-lib --lib config::internal::rule::tests:: --locked
cargo test -p clash-lib --lib app::router::rules:: --locked
cargo test -p clash-lib --lib app::dispatcher::dispatcher_impl::tests:: --locked
cargo test -p clash-lib --lib app::dispatcher::statistics_manager::tests:: --locked
cargo test -p clash-lib --lib app::dns::runtime::tests:: --locked
cargo test -p clash-lib --test composite_rule_integration_tests --locked -- --test-threads=1
```

每个切片运行受影响用例，并保留命令、执行数量和结果。新测试模块建立后，定向运行它；使用 `-- --list` 确认全名，精确用例加 `-- --exact`，零用例不计通过。

| 检查层 | 命令 | 执行时机 |
| --- | --- | --- |
| 格式 | `cargo fmt --all -- --check` | 每个切片；检查前仅格式化本轮文件，避免带入无关改动 |
| 最小候选组合 | `cargo check -p clash-lib --no-default-features --locked` | R0 重新建立当前基线，R1–R3 检查新增无条件依赖；历史记录通过不代替本次结果 |
| 基础加 TUN | `cargo check -p clash-lib --no-default-features --features tun --locked` | 涉及装配或条件编译时；失败需定位，不追加无关 feature 掩盖 |
| 默认核心 | `cargo check -p clash-lib --locked` | 每个切片 |
| 默认 CLI | `cargo check -p clash-rs --locked` | R1 导出变动与 R3 装配后；包含真实 Dashboard 构建前提 |
| Ring 组合 | `cargo check -p clash-lib --no-default-features --features ring,port,trojan,ws --locked` | R3；不叠加强制 AWS-LC 的 Reality |
| 本地数据面 | `cargo test -p clash-lib --test composite_rule_integration_tests --locked -- --test-threads=1` | R0、R3 |
| UDP / 代理链 | `cargo test -p clash-lib --test direct_udp_integration_tests --locked -- --test-threads=1`；`cargo test -p clash-lib --test connection_chain_tests --locked -- --test-threads=1` | R3 |
| 热重载 | `cargo test -p clash-lib --test api_reload_tests --locked -- --test-threads=1` | R3 |
| CI lint | `cargo clippy -p clash-lib --all-targets --all-features --locked -- -D warnings` | R3 完成前 |
| CI 数据面 | `cargo test -p clash-lib --test lan_proxy_tests --all-features --locked` | R3 完成前 |
| 默认单元回归 | `cargo test -p clash-lib --lib --locked` | R3 完成前；不自动运行 ignored 测试 |
| 最终 diff | `git diff --check` 与人工审阅本轮 diff | 每个切片 |

若 Dashboard、原生依赖或既有 feature 组合阻塞，记录完整错误和影响范围。关闭 Dashboard 的 CLI 检查可以帮助定位，但不能替代默认 CLI 验收。R0 失败项先分类；与其相关的依赖切片保持待验证，只推进独立分析。真实 TUN、系统 DNS、公共网络、跨平台实机与吞吐验证不作为本轮常规执行项；编译成功不等于这些行为已验证。

## 6. 下一轮入口与后续顺序

R0–R3 验收后，下一轮先设计 Flow 原生请求/结果契约，明确 enrichment、匹配规则元数据和 provider 快照，再引入线性 `CompiledRouteEngine`。

Shadow 必须显式启用，生产结果继续来自 Legacy；比较 target、规则索引/元数据及相关副作用。新引擎不得重复发送真实 DNS 查询、修改共享 Session、更新生产缓存或影响 provider 生命周期；使用同一规则版本和受控解析事实进行对照。Shadow 出错不改生产决策，并记录有界、脱敏的差异；运行时启用前明确耗时预算、取消和任务回收，不直接把第二次 await 串入生产关键路径。若当前数据不足以重放，先补采集契约，不能把有副作用的两次路由调用直接并排运行。

兼容性通过后逐项考虑：Domain 索引 → IP 索引 → Process / RuleSet 索引 → 带 policy generation 的缓存 → ApplicationIdentity 归因 / APP-ID → Resolver 抽象 → FakeIPMapper。每项重新建立验证门槛，不以本轮计划授权全部实施。

缓存键届时必须覆盖实际规则所依赖的源/目的地址与端口、协议、进程及其他身份信息；指南的示例键不能直接覆盖当前 SRC-IP-CIDR、SRC-PORT、PROCESS 与复合规则。provider 更新和配置重载都需要明确的失效策略。

## 7. 持续执行记录

| 项目 | 当前状态 | 证据 / 下一步 |
| --- | --- | --- |
| 本轮计划 | 已完成 | 已只读核查调用链、Cargo 清单、现有测试、CI 和本地参考代码；本次修改计划文档，并为新记录添加精确的 `.gitignore` 例外 |
| R0 | 待开始 | 先运行第 5 节基线命令，再建立 Router characterization fixtures |
| R1 | 待开始 | R0 明确契约后新增最小类型与转换用例 |
| R2 | 待开始 | 原 Router / adapter 双路径等价检查 |
| R3 | 待开始 | TCP/UDP 接入、装配与本地集成回归 |
| Compiled / Shadow | 后续评审 | 本轮完成后确定 Flow 原生契约与无额外副作用的比较方案 |

本次计划交付检查：`git diff --check` 通过；两份计划文件的存在与行尾空白检查通过；`git status --short` 确认新记录未被忽略，已有用户改动保留。未运行 Rust 编译、测试或任何网络实例，R0–R3 不计为已验证完成。

实施时在本节追加：起止提交、实际改动文件、验证命令与测试数量、失败/未运行项、本地偏离及下一最小切片。不要仅修改状态为“完成”而省略证据。

## 8. 2026-11-30：Router 执行层独立切片

本轮目标是将规则匹配执行与 Router/provider 构造职责分开，并把 `ref-meow` 子模块指针同步到远端 `main`。候选基于 `origin/master` `redacted-client-snapshot-0687`，不包含本地 `master` 相对 `origin/master` 多出的 126 个提交；原本地 `master` `redacted-client-snapshot-1180` 及工作区中的三个子模块指针改动保留在原处。参考基线为 `ref/` `2f62452678211746348b97e72fee0e78b8dc1b40`、`ref-mihomo/` `100ff73ae769c15562d6e174e88bf0da401ec4e2`、`ref-meow/` `c0bf1bd6763b9784fa7c85a0ae13dfe372981526`；已核对远端 `ref-meow` `origin/main` 最新为 `78eda596eda76d3f4df00aa0cb56a8cad4d3b0c9`（2026-11-30，`perf(anytls): bound client receive queue with a four-frame window (#1040)`）。

代码分为三个可独立审查的批次：

| 批次 | 提交 | 变化 |
| --- | --- | --- |
| 1 | `redacted-client-snapshot-1492` | 更新 `ref-meow` gitlink：`c0bf1bd6` → `78eda596`。 |
| 2 | `redacted-client-snapshot-1580` | 新增 `app/router/execution.rs::RuleExecution`，承接有序规则扫描、按需 DNS 解析、GeoIP/ASN 补充及匹配日志；`Router` 保留规则/provider 初始化并委托执行。保留 first-match 顺序、Session 更新及现有匹配接口。 |
| 3 | `redacted-client-snapshot-0236` | 稳定 reload 回归测试的探测时序：首轮即可探测候选 Controller；只有观测到 reload 窗口时才要求已执行 API 探测，移除无条件最少探测次数。 |

该切片没有新增 Core 类型、`RouteEngine`、Shadow 执行、Cargo feature 或配置字段；原计划中的 R0 characterization 与 R1–R3 仍未完成。`RuleExecution` 是现有 `Router` 的内部执行边界，不改变 DNS/provider 生命周期或调用方 API。

### 验证与边界

以下检查在代码与测试树相同的候选 `c0a74be9fcbdd9b044ddc187f227ccb9de3fdb53` 上执行；分批候选的代码树与该树一致：

- `cargo fmt --all -- --check`：通过。
- `cargo check --workspace`：通过。执行前构建了 Dashboard 资源；出现 vendor lint 配置和未使用依赖的既有警告。
- `cargo test -p clash-lib --test api_reload_tests failed_data_plane_reload_preserves_active_fake_ip_dns_owner -- --exact`：1 passed。
- `cargo test -p clash-lib --test composite_rule_integration_tests composite_tcp_rule_routes_matching_traffic -- --exact`：1 passed。
- `git diff --check origin/master..HEAD`：通过。

跨平台运行、真实协议互操作和远端 CI 未验证。此分支提交均通过本地 `git verify-commit`，`%G?=G`；尚未推送，因此 GitHub `Verified` 状态未知。未推送、未将候选合入本地 `master`；本地 `master` 仍被另一工作树占用且原工作区有未提交子模块指针改动。

### 下一步

若继续扩大路由分层，先补足 R0 characterization 并核对 resolver 调用、Session 副作用和 provider 更新可见性，再评估 RouteEngine 边界；不要把本切片描述为已经实现 Core/CompiledRouter。提交或合并前仍需解决 `master` 工作树占用与未提交指针的处理，并遵守远端 Verified 与分支保护门禁。

## 9. 2026-12-01：DNS listener 关闭屏障修复

PR #131 的 `aarch64-apple-darwin` job 在同一 GitHub Actions run `46459034614` 的首次尝试和 `run_attempt=2` 失败项重跑中，都于两项 Fake-IP DNS reload 用例失败：成功重载及失败后恢复均得到 HTTP 500，日志显示 replacement DNS listener 未能就绪。[失败 job](https://github.com/MFSGA/Chimera_Client/actions/runs/46459034614/job/142326507219)。之前用于对照的 `origin/master` 运行来自 push 事件，其 `Cargo test` 步骤被跳过，不能作为基线通过证据。macOS 日志未显示底层 socket bind errno；修复依据是 reload 生命周期与 Hickory server 的任务管理实现。

根因是 `DnsRunner` 原先在外层 `select!` 收到取消后直接丢弃 Hickory `ServerFuture`。其内部 Tokio `JoinSet` 的 Drop 会 abort listener 子任务，但不会等待这些任务结束；`stop_all_and_join()` 因而可能在 UDP socket 真正释放前返回，紧接着的 reload/rollback 就会重绑同一地址。部分 listener 初始化失败时也可能丢弃已启动的 sibling listener。

本轮在 `chimera-dns` 新增 shutdown-aware listener helper：收到关闭信号后取消 Hickory server token，并等待 `block_until_done()` 排空子任务；部分 listener 初始化失败时也执行 graceful shutdown。`DnsRunner` 改为等待所有 listener future 完成，单个 listener 退出时通知其余 listener 关闭。新增单元用例覆盖正常关闭与 partial-startup 失败后端口可立即重用。

本地验证：

- `cargo fmt --all -- --check`：通过。
- `cargo test -p clash-lib app::dns::server::tests::dns_ -- --nocapture`：2 passed。
- `cargo test -p clash-lib --test api_reload_tests -- --test-threads=1`：7 passed。
- `cargo test -p chimera-dns`：7 passed。
- `cargo check -p chimera-dns --no-default-features`：通过。
- `cargo clippy -p clash-lib --all-targets --all-features -- -D warnings`：通过；输出包含既有 vendor/manifest unused-dependency warnings。
- 新 SHA 的远端 macOS ARM CI 尚待运行；本地未在 macOS 上执行测试。

## 10. 2026-12-04：meow-rs 路由与 DNS 差异修复

本轮从 `master` / `origin/master` `redacted-client-snapshot-0100` 建立隔离分支 `codex/meow-router-fixes`。对照的 meow 源码基线为 `ref-meow` `78eda596eda76d3f4df00aa0cb56a8cad4d3b0c9`（2026-11-30）；源码从已有只读 worktree 检查，本任务 worktree 的 `ref-meow` gitlink 保持未初始化且未改动。本记录只说明本地固定源码基线，不声称本轮重新确认远端最新提交。

按三批实施并独立签名提交；全 feature lint 发现构造器参数过多后，再补一个独立的 DNS 构造修正提交：

| 批次 | 提交 | 实施 |
| --- | --- | --- |
| 1 | `redacted-client-snapshot-0225` | RuleProvider 以不可变发布快照供路由读取；刷新持有写锁期间仍使用上一份已发布规则，成功发布后切换。 |
| 2 | `redacted-client-snapshot-0868` | `respect-rules` DNS 保留上游 hostname 与 bootstrap IP，并把规则选出的接口及完整 Session 传到拨号层；本地 DIRECT 固定使用已 bootstrap 的 IP，避免第二次解析。 |
| 3 | `redacted-client-snapshot-0518` | IP-CIDR RuleProvider 使用 `resolved_ip`，移除未解析时伪造 `0.0.0.0` 的匹配；RuleSet 和复合规则声明按需解析，组合表达式保留短路语义，失败解析每次路由只尝试一次；`RULE-SET` 支持 `no-resolve`。 |
| 2a | `redacted-client-snapshot-1601` | 保留 `DnsRuntimeProvider::new` 现有参数数目，通过 builder 附加可选上游 host，消除新增的 Clippy 参数数量告警。 |
| 4 | `redacted-client-snapshot-0121` | 修复独立审查发现的刷新竞态：单次 provider 路由评估从同一份已发布快照判断 DNS 需求和规则命中；新增回归用例覆盖 Classical 规则刷新后从仅域名条件变为 IP-CIDR 的情况。 |
| 5 | `redacted-client-snapshot-1337` | 补充 Composite OR / NOT 经 `RuleExecution` 的端到端定向覆盖，分别验证 OR 到达 IP 子规则后的解析匹配，以及 NOT 对解析后 CIDR 结果的反转。 |

meow 对照要点：meow `RuleSet` 暴露 `should_resolve_ip()`，Classical set 汇总剩余规则的解析需求，`RuleSetRule` 尊重 `no-resolve`；组合规则向子条件递归传播需求。本地实现保留现有 `RuleMatcher` / `RuleProvider` 接口，在此基础上增加 session-aware 判断，避免 AND/OR 已短路时提前查询 DNS。DNS upstream 路由也保留 bootstrap 的域名和已解析 IP，使域名规则能命中且 IP 规则复用已有解析结果。

### 验证与剩余项

- `cargo test --locked -p clash-lib --lib app::router:: -- --test-threads=1`：38 passed。
- `cargo test --locked -p clash-lib --lib app::remote_content_manager::providers::rule_provider::provider::tests:: -- --test-threads=1`：9 passed。
- `cargo test --locked -p clash-lib --lib config::internal::rule::tests::no_resolve_is_valid_for_ip_geo_and_rule_set_rules -- --exact --test-threads=1`：1 passed。
- `cargo test --locked -p clash-lib --lib app::dns::dns_client::dns_comparisons:: -- --test-threads=1`：2 passed，覆盖 UDP/TCP/DoT/DoH 上游 hostname、bootstrap IP 和所选接口。
- `cargo test --locked -p clash-lib --lib app::dns::runtime::tests:: -- --test-threads=1`：7 passed。
- `cargo test --locked -p clash-lib --test lan_proxy_tests --all-features`：3 passed。
- `cargo clippy --locked -p clash-lib --all-targets --all-features -- -D warnings`：通过。
- `cargo check --locked -p clash-lib`、`cargo fmt --all -- --check`、`git diff --check`：通过。Cargo 仍显示 vendor manifest lint 与 `memory-stats` / `sysinfo` unused-dependency 警告。

全 feature Clippy 前用仓库锁定的 Node `22.23.3`、pnpm `11.27.0` 执行 frozen install 和 Dashboard build，满足 `dashboard` feature 对静态资源的构建前提。当前 `rust-toolchain.toml` 实际固定 `1.100.1`，本机 rustc/cargo 版本匹配；`nix develop` 在 flake 求值阶段因锁定的 rust-overlay 不含 `1.100.1` 属性而失败，本轮检查直接使用已安装的匹配工具链继续，未修改 Nix 配置。

未运行 workspace 全量测试、真实网络 DNS/TUN 或 macOS 实机验证；未推送、未创建 PR、未合入 `master`。六个代码提交本地 `git verify-commit` 通过且 `%G?=G`。因涉及 DNS 与路由行为，最终 SHA 需由独立 Reviewer 复核；结论在最终交付中记录。

## 11. 2026-12-19：Linux 未连接 UDP 进程归因

- 基线为隔离 worktree 的 `origin/master` `d0ac1d910fda74c94ad6e817e5e625fbbb709de2`；固定 gitlink 为 `ref/` `2f62452678211746348b97e72fee0e78b8dc1b40`、`ref-meow/` `78eda596eda76d3f4df00aa0cb56a8cad4d3b0c9`、`ref-mihomo/` `100ff73ae769c15562d6e174e88bf0da401ec4e2`。子模块未初始化；本修复针对 Chimera vendored `sock2proc` 的 Linux 分支，不依赖参考源码迁移。
- `dispatch_datagram` 对每个 TUN UDP 包都以源和目的 tuple 调用 `find_process_name`。原 `sock2proc` 将两端都填入 `NETLINK_SOCK_DIAG` dump 请求；本机 loopback 红灯用例显示：`UdpSocket::send_to` 的未连接 socket 仅传源地址能归因，传入 TUN 的目的地址则返回 `None`。因此 Linux 上常见的未连接 UDP 流程缺少 `process_name`，进程名规则会失去该匹配输入。`[sock_diag(7)](https://man7.org/linux/man-pages/man7/sock_diag.7.html)` 定义 `NLM_F_DUMP` 为 socket 列表请求；未连接 UDP 在响应中没有远端 tuple。
- 对 TUN/TProxy 提供的完整 `(src, dst)` tuple，UDP dump 现在只按本地 tuple 构造查询，再在用户态识别 connected UDP 的完整 tuple 与目的端未指定的 unconnected UDP。只有匹配的 socket owner 唯一时才归因；connected 和 unconnected 两类候选同时存在且 owner 不同、共享端口产生多个候选，或 dump 中断/报错时均返回无归因，避免猜错进程。完整 TCP tuple 使用内核的单 socket exact query，语义仍是按该 tuple 获取 owner；`dst=None` 保留原先首个匹配 owner 的 dump 行为。
- 新增 loopback 回归覆盖未连接 `send_to` 与 connected UDP；前者修复前实际失败，修复后两项均通过。新增纯函数测试覆盖未连接 socket 识别、同类和混合类型 owner 歧义 fail-closed，以及 Netlink dump 中断或错误结束时丢弃部分结果。两项 `/proc` 归因集成测试沿用既有规则，在 ARM/aarch64 QEMU 交叉运行时标记 ignored。
- 验证：本机 `cargo test -p sock2proc --locked -- --test-threads=1` 为 **11/11**；`cross test -p sock2proc --target aarch64-unknown-linux-gnu --locked -- --test-threads=1` 与 `cross test -p sock2proc --target armv7-unknown-linux-gnueabihf --locked -- --test-threads=1` 均为 **7 passed / 4 ignored**，四项 `/proc` 进程归因用例按 ARM QEMU 条件跳过。`armv7-unknown-linux-gnueabi` 也尝试运行，但其 Docker 镜像拉取停滞，因无对应容器而中断，未得到测试结果。`cargo clippy -p sock2proc --all-targets --locked -- -D warnings`、`cargo check -p clash-lib --no-default-features --features tun,ring --locked`、`cargo fmt --all -- --check` 与 `git diff --check` 通过。实际输出含既有 vendor manifest lint 警告，以及核心库的 `memory-stats` / `sysinfo` unused-dependency 警告。
- 本节对应的 correctness-only SHA `91e3bd73` 当时尚未量化性能；该 SHA 后由独立 Reviewer 复核通过。它的实现与限制后续见第 12 节。仍未在其它 Linux 内核、网络命名空间、SO_REUSEPORT 多进程数据面、macOS/Windows 或真实 TUN 上运行；维护者批准及集成仍待处理。

## 12. 2026-12-19：Linux 进程归因热路径缓存与基准

- 对照仍基于 `origin/master` `d0ac1d910fda74c94ad6e817e5e625fbbb709de2` 与修复后代码。同一 standalone Release loopback harness 分别在基线和候选上运行（预热 30 次，7 轮、每轮 100 次；每轮均值再取中位数）。`Linux 6.18.35 x86_64`、Rust `1.100.1`、16 个逻辑 CPU、`/proc` 约 461 个进程目录：baseline connected UDP / TCP 命中为 **10.56 / 12.66 ms/lookup**；最新候选复测为 **22.7 / 16.1 µs**，约 **465 倍 / 786 倍**。baseline 的 unconnected `send_to` tuple **700/700 次均未归因**；最新候选 connected/unconnected UDP 分别为 **22.7 / 22.7 µs**，不存在的 tuple 为 **7.3 µs**。这是同一台机器上的微基准，不构成 TUN 端到端吞吐或 WAN 结论。
- 实现用有界 4096 项缓存，key 为 kernel 返回的 `(uid, inode)`，缓存 PID 和 FD。每次命中仍核对 `/proc/<pid>` 的 UID、`/proc/<pid>/fd/<fd>` 是否仍指向相同 `socket:[inode]`，并重新读 `cmdline`；验证失败就清理并回退完整扫描。因此不会仅靠 TTL 把已退出进程的名字继续用于路由。`[proc_pid_fd(5)](https://www.man7.org/linux/man-pages/man5/proc_pid_fd.5.html)` 说明该目录的 socket FD 符号链接包含 socket inode。
- 每个 OS 线程持有自己的 `NETLINK_SOCK_DIAG` socket、序列号和复用的发送/接收缓冲区。UDP 的多候选判断仍使用 dump，并只在成功读到 `NLMSG_DONE` 后复用；完整 TCP tuple 则按 Linux `sock_diag(7)` 的非 dump 单 socket 查询发请求，内核 TCP handler 按四元组查找并返回一个对象，避免遍历 TCP socket 列表。请求把 socket cookie 设为全 1，表示不对 opaque cookie 做限制。来源：[sock_diag(7)](https://man7.org/linux/man-pages/man7/sock_diag.7.html)、[Linux TCP diag handler](https://github.com/torvalds/linux/blob/master/net/ipv4/tcp_diag.c)。未完成或中断的 dump、序号不匹配、传输或格式异常会丢弃线程本地 socket；已消费的 TCP exact 查询终止 `NLMSG_ERROR` 可安全复用该 socket。
- 增加 Linux loopback 集成回归：先验证一个子进程持有源 tuple 时能归因到其 `argv[0]`，再启动第二个独立进程以 `SO_REUSEPORT` 绑定相同 UDP 本地 tuple，查询必须返回 `None`；第二个进程退出后应恢复归因到第一个进程。该测试不发出 loopback 之外的流量。
- 可重复基准：`cargo run --release --manifest-path bench/sock2proc-attribution/Cargo.toml -- --calls 100 --rounds 7 --threads 1,4,8,16`。最近一次复测 connected TCP 为 **16.1 µs**，connected / unconnected UDP 分别为 **22.7 / 22.7 µs**，miss 为 **7.3 µs**；并发 1/4/8/16 线程分别约 **38k / 144k / 266k / 343k lookups/s**（并发项各线程查询同一 connected UDP tuple）。短 loopback 微基准对系统负载敏感；性能结论应以数量级改善为主，不能把单次结果当作稳定容量承诺。两个独立进程以 `SO_REUSEPORT` 共享本地 tuple 的歧义已由本机 Linux loopback 回归验证为 fail-closed；其它 Linux 内核和真实 TUN 中的行为、以及按 UDP association 生命周期减少逐包归因仍需继续验证。
- 实现验证：新增回归后本机 `cargo test -p sock2proc --locked -- --test-threads=1` 为 **17/17**，其中实际 `SO_REUSEPORT` 多进程用例通过；独立 benchmark 的 `cargo test --manifest-path bench/sock2proc-attribution/Cargo.toml --locked` 为 **1/1**（最近秩 p95 样本索引）；aarch64 与 armv7 hard-float QEMU 的既有结果各为 **9 passed / 6 ignored**（ARM QEMU 按条件跳过 `/proc` 归因用例；新增多进程 loopback 用例本轮未交叉运行）；本轮 Clippy、`clash-lib` 的 `tun,ring` feature check、根目录和独立 benchmark fmt 检查及 `git diff --check` 均通过。独立 L2 Reviewer 对代码与测试最终 SHA `3304e0d74e1773436de669754a54e80ffbf16564` 的只读审查为 PASS；Reviewer 未重跑测试，测试结果来自本轮本地执行记录。真实 TUN、高 socket 数服务端、其它 Linux 内核和 namespace 尚未实测，维护者批准与集成仍待处理。

## 13. 2026-12-19：UDP 归因随 socket 表规模变化

- 在独立 benchmark 加入 `--noise-sockets N`：同一进程创建并保持 N 个空闲 `127.0.0.1` UDP socket，不发送数据；基线与候选使用相同 Release harness、`--calls 50 --rounds 5 --threads 1`。统计量是每轮平均时延的中位数，p95 为五轮均值中的最大值。计数为 0、512、2048、4096；没有更改生产实现。
- 对照是本机 `origin/master` 快照 `d0ac1d910fda74c94ad6e817e5e625fbbb709de2` 的 `vendor/sock2proc`，四个相关源文件 SHA 与该快照逐一相同。当前环境无法连接 Git 远端刷新 ref（SSH 连接被关闭），所以这些结果只代表本地已同步快照，不声明为此刻远端 HEAD。测试机为 Linux `6.18.35`、Rust `1.100.1`、16 CPU、455 个 `/proc` PID 目录、`RLIMIT_NOFILE=524288`。

| 空闲 UDP socket 数 | 基线 TCP | 候选 TCP | 基线 connected UDP | 候选 connected UDP | 候选 unconnected UDP |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 12,557 µs | 16.0 µs | 10,613 µs | 22.7 µs | 22.7 µs |
| 512 | 14,142 µs | 15.8 µs | 12,069 µs | 31.8 µs | 31.8 µs |
| 2,048 | 18,474 µs | 15.9 µs | 16,704 µs | 52.1 µs | 52.1 µs |
| 4,096 | 24,547 µs | 15.9 µs | 23,283 µs | 76.7 µs | 77.1 µs |

- 基线的 unconnected `send_to` 在四个负载点都为 **0/250** 次命中；候选均为 **250/250**。候选 TCP exact query 在增加空闲 UDP sockets 时保持约 16 µs，而 UDP 归因从约 23 µs 升至约 77 µs。4,096 socket 时候选完整 lookup 路径约比基线快 300 倍，单线程约为 13k 次/秒；但这是该工作负载的端到端归因查找对比，不是单独的内核 UDP 表性能倍率。噪声 socket 与被测程序同进程，基线的 `/proc/<pid>/fd` 扫描也可能遍历这些额外 FD，因此基线随 socket 数增长的部分不能全部归因于内核 UDP 表遍历。这只是 lookup 微基准，不是 TUN 包转发容量。
- 在 `bsy` 的 Linux `6.12.93` 上用同一基线/候选二进制复测 0 与 512 socket：主机 1 CPU、100 个 `/proc` PID、`RLIMIT_NOFILE=1024`，测试时约 643 MB 可用内存且 load average 接近 0。候选 connected UDP 为 **36.5 / 43.1 µs**，基线为 **4,649 / 7,488 µs**；候选 TCP 为 **29.1 / 28.4 µs**，基线为 **4,907 / 7,722 µs**。候选 unconnected UDP 均命中；基线仍为 0 命中。两端二进制共享临时 glibc 运行库，未安装系统包；socket 均限于 loopback。`ame99` 因根盘仅约 77 MB 可用且使用率 100% 未执行。
- 结果定位出剩余成本：候选的 UDP 歧义检测仍需要 `NLM_F_DUMP`；Linux UDP diag 的 dump 路径会遍历 UDP table 后过滤并返回匹配项。非 dump 请求被定义为查询单个 socket，内核 `udp_diag_dump_one` 用 tuple lookup 并只返回一个对象；直接改用它可能掩盖共享 tuple 的另一个进程，违背当前 fail-closed 保证。[Linux `udp_diag.c`](https://github.com/torvalds/linux/blob/master/net/ipv4/udp_diag.c) · [`sock_diag(7)`](https://manpages.ubuntu.com/manpages/noble/man7/sock_diag.7.html)。后续应先证明存在可靠的歧义检测/失效通知，再评估减少逐包 dump；不能仅凭单 socket 微基准切换查询方式。
- 本轮没有测 TUN/NIC 端到端吞吐、CPU/RSS 或真实并发数据流。远端 `git fetch` 失败、`ame99` 空间不足以及 bsy 的文件句柄上限均已记录；没有调整这些主机配置。

## 14. 2026-12-20：按需进程归因与 TUN UDP 对照

- 本轮在隔离候选 worktree `codex/sock2proc-linux-udp-20261219` 实施，起点 `d0953076ff28e8f1ba7e80f1082fc6141d9af778`，同步基线仍是本地 `origin/master` `d0ac1d910fda74c94ad6e817e5e625fbbb709de2`；包含第 11–13 节已记录的 Linux `sock2proc` 修复与缓存。参考 gitlink 仍以第 11 节记录为准，本轮没有修改参考仓库。
- 新增 `find-process-mode: strict | always | off`，省略时为 `strict`，对应 Mihomo 配置中的进程匹配模式；固定参考 `ref-mihomo` `100ff73a` 的 `tunnel/tunnel.go` 将 lookup callback 延迟到 `PROCESS` matcher，`AND` / `OR` 按实际短路路径决定是否触发。[Mihomo general configuration](https://wiki.metacubex.one/en/config/general/)。Chimera 同样只在实际执行到 `PROCESS-NAME` / `PROCESS-PATH`（包括 Classical RuleSet 内的 matcher）时查找；先前规则命中会跳过查询。`always` 在路由选择前为每条流量补充进程元数据，已有 `process_name` 时复用；`off` 不查找。默认 `strict` 会使不含 PROCESS 命中的连接不再自动填充流量中的 `process_name`；需要旧的全流量元数据时显式使用 `always`。使用 `off` 时缺少进程名的流量不会命中 PROCESS 规则。
- Process lookup callback 沿顶层规则、复合表达式和 RuleSet 的实际评估路径传递；RuleSet 每次从当前 ArcSwap 快照读规则，因此刷新后新的 PROCESS matcher 会触发查找，移除后不会触发。TUN TCP 进程归因移到 Dispatcher，与普通 TCP 共用模式判断；`Dispatcher::new` 保留原有公开签名，运行时通过内部构造入口传入配置。
- 增加 TUN ignored 测试的可选 UDP 对照开关：`CHIMERA_TUN_UDP_BENCH_ONLY=1`、`CHIMERA_TUN_FIND_PROCESS_MODE=strict|always|off`、`CHIMERA_TUN_UDP_BENCH_PACKETS=N`。benchmark-only 不运行完整 HTTP/reset 场景；每个 64-byte UDP 包发出后等候并校验本地 echo，再发下一个。Linux benchmark-only 示例在隔离 network namespace 中运行：

  ```sh
  sudo unshare --net --fork sh -euxc '
    ip link set lo up
    CHIMERA_TUN_UDP_BENCH_ONLY=1 CHIMERA_TUN_FIND_PROCESS_MODE=strict \
      cargo test -p clash-lib --features tun --test tun_fake_ip_real_tests \
      -- --ignored --exact tun_fake_ip_answers_without_upstream_and_routes_direct_and_proxy \
      --test-threads=1 --show-output
  '
  ```

  该测试会安装 fake-IP 路由，不能在宿主 network namespace 中直接运行。benchmark-only 只需启用 namespace 内的 loopback；完整 fake-IP / direct-proxy / reset 场景还需在同一 namespace 内创建 `dummy0` 并设默认路由（`ip link add dummy0 type dummy`、`ip link set dummy0 up`、`ip route add default dev dummy0`）。本轮实际测试均在隔离 namespace 中执行，没有触碰宿主机路由。
- 在 `bsy`（Linux `6.12.93`，1 个逻辑 CPU）以同一 Release 测试二进制、同一 fake-IP TUN + loopback UDP echo 路径交错运行 strict/always/off，各 5 轮、每轮 512 个包，所有单包 echo 及 payload 校验通过。strict 中位数 **118.8 µs / 8,415 往返包每秒**；always **201.0 µs / 4,976 往返包每秒**；off **119.8 µs / 8,349 往返包每秒**。同一负载下 always 的单包往返时延比 strict 高约 69%，strict 中位时延低约 41%。这是单流、单包往返的 loopback TUN 指标，不是多流饱和吞吐、NIC、WAN 或服务端容量结论。另一次 32 包突发对照里 strict 回显完整，always 在 5 秒等待窗口中未收齐回显；这是单次队列压力观察，尚未隔离根因，不能据此给出批量丢包率。
- 完整 ignored TUN fake-IP / direct-proxy / API network-reset 测试在 namespace 中使用稳定 dummy 默认路由，最新 Release 二进制 **1/1 通过**。测试现在等待 `/runtime` 报告非零 `networkVersion` 和 `lastObservedAtMs` 后才发出业务流量；否则首个 Direct DNS 查询可能与启动中的首次网络采样竞争并 fail-closed。这个等待只稳定测试前置条件，没有验证或修复真实运行时首样本前的可用性窗口。仅有 loopback 时，稳定样本不可建立；benchmark-only loopback 测试不需要 network snapshot。dummy 路由场景不适合本地 UDP echo 性能对照，因为 Direct 出站按所选接口发包，不能用 loopback echo 模拟该出口。
- 验证：懒查实现的 `process_lookup` 定向单测 **3 passed**；router 单测 **42 passed**；RuleProvider provider 单测 **10 passed**；`direct_udp_integration_tests` **4 passed**；`connection_chain_tests` **10 passed**；TUN ignored 测试 Release 编译成功，隔离 benchmark strict/always/off **15/15 通过**，完整隔离 TUN 集成 **1 passed**；`cargo check -p clash-lib --no-default-features --features tun,ring --locked` 与 `cargo fmt --all -- --check` 通过。默认 Clippy 命令 `cargo clippy -p clash-lib --all-targets --locked -- -D warnings` 通过；显式启用未依赖 Dashboard 的受支持 feature 组合后，`cargo clippy -p clash-lib --all-targets --no-default-features --features zero_copy,tls,extended-health-check,transport-bench-api,splice-diagnostics,aws-lc-rs,ring,dns-doh3-aws-lc-rs,dns-doh3-ring,ws,anytls,shadowsocks,wireguard,trojan,hysteria,xhttp-h3,tun,tproxy,redir,http_port,mixed_port,tracing,port,reality,vless-encryption --locked -- -D warnings` 通过。全 feature Clippy 因隔离 worktree 没有 `clash-dashboard/dist` 未能运行；不能声称 Dashboard feature 已验证。`git diff --check` 通过；输出保留既有 vendor manifest 与 unused-dependency 警告。
- 尚未验证多流批量吞吐、CPU/RSS 的稳定基线、其它 Linux 内核、物理 NIC/WAN、macOS/Windows。性能收益适用于 strict 且没有实际执行到 PROCESS 规则的流量；进入 PROCESS matcher 后仍按规则需要做进程归因。启动首次网络观察前，首个需要严格 DNS 出站的真实流量仍存在可用性验证缺口。集成前应由独立 L2 Reviewer 审查最终 SHA；本轮没有推送、合并或发布。

## 15. 本地功能整合与上游参考更新（2026-12-25）

整合分支 `codex/next-batches` 从 `258a43dd` 接续，包含远端 `9de420fa`（v0.32.0）和三项已整理的运行时、TUN 与路径解释改动。本地 `348a3495` 与远端从 `f94ca5bd` 起分别独有 113、28 笔。按文件和功能重组，原始历史保留。检查整合结果请比较文件树和测试，不能用旧分支的领先数判断剩余工作量。

| 范围 | 整合结果 |
| --- | --- |
| DNS 与配置 | `e82526b8` 到 `600adc60` 引入隐私校验、策略顺序、订阅引导、DHCP 和缓存事务。域名类型的内联规则使用纯域名，避免以空规则集测试控制器。 |
| 进程与控制器 | `837b95f9` 和 `dd105c89` 保留 UDP 归属、IPC 升级和分组列表。控制器仅返回自己绑定的 TUN 运行状态，调试日志不打印完整控制器配置。 |
| 传输与路由 | `673a72bb` 和 `75d74e93` 保留独立协议库、Vision/XUDP、按代理链隔离的多连接池、Quinn 端点校验和流控、按需进程识别、规则快照及重载恢复。沿用简化的手动发版和现有平台矩阵。仅在现有吞吐工作流增加协议库路径，验证脚本增加两个性能档位。 |
| 旧 DNS 分支 | 复用截至 `975ee08d` 的监听器取消保护及 `44af3227`、`88ac0bec` 的地址族与 CNAME 校验。适配拆分后的解析器，保留专用解析的缓存隔离。监听器取消后不发送 SERVFAIL，实际解析失败仍返回 SERVFAIL。未生效的局部 AAAA 应答同样等待发布。YAML 和内部配置共同检查代理解析策略的每一个 IPv6 上游。 |
| 依赖 | `673a72bb` 同时吸收了 `75665de5` 的四项升级，包括 rtnetlink 0.24、netstack-smoltcp 0.2.5、tun-rs 2.8.18 和 uuid 1.29.1。 |
| 未迁入 | 旧的签名发布流程、被替代的吞吐实现和实验草稿。完整配置、密钥与本机缓存不进入提交。现有 PR 仍由各自分支处理。 |

旧快照 `39d06a49`、`3bf59376`、`63bd52ec` 已经在 `31e3d459` 更新到下表三个提交。相对旧本地开发线，原参考提交依次为 `2f624526`、`78eda596`、`100ff73a`。三个仓库仅供源码比较，未作为依赖编译。

| 对照 | 关注点 |
| --- | --- |
| [clash-rs 04a85af4](https://github.com/oxi-proxy/clash-rs/tree/04a85af4e0dd3c972e1aa5895818a76d06713e07) | 对照诊断阶段、节点质量历史和 DNS 统计。保留本项目已发生连接的路径证据，避免用当前规则推断旧连接。 |
| [meow-rs a69472d7](https://github.com/meow-rs/meow-rs/tree/a69472d78e6057005467258e74a36ac0e50cc63d) | 对照链路健康的目标维度、无样本状态和恢复。单次测速成功不能证明代理链上的每一跳可达。 |
| [Mihomo 95492550](https://github.com/MetaCubeX/mihomo/tree/95492550edb230dbaf3dc4bfe1ca87b51ede4f7a) | 对照 `dns/resolver.go` 的全地址过滤。这里按请求地址族检查所有同族记录，保留本地专用解析防护。 |

本地 macOS arm64，整合后 `rust-toolchain.toml` 使用 Rust 1.100.1。前 3 个 DNS 批次逐个执行同一组集成测试，依次通过 93、101、101 项。IPC 第一次拆分漏带 `get_groups`，补入同一提交后 14 项通过。监听器回归曾在无默认特性时收到取消后的 UDP 响应，修复后该用例连续通过 10 次。另复现并修复了 AAAA 提前响应、DNS 隐私字段拼写漏检和代理策略第二项 IPv6 漏检。

另补了三项 DNS 答复回归，修复前 37 项通过、3 项失败，修复后 40 项通过。专用解析拒绝带地址的负答复，对无需改写的签名答复保留原记录，涉及改写的受保护答复返回错误。反向映射只采纳成功答复中与请求地址族一致的 IN 地址。用例验证消息处理与缓存，未做公网 DNSSEC 验证。新增公开错误类型分支 `DNSError::ListenerCancelled`，外部 Rust 调用方如使用穷尽匹配需补充分支。

| 本轮本地命令 | 结果 |
| --- | --- |
| `cargo test --locked -p clash-lib --lib -- --test-threads=3` | 1,348 通过，11 项按原设置忽略 |
| `cargo test --locked -p clash-lib --lib --no-default-features -- app::dns::server::tests:: enhanced::tests::answers:: config::def::tests:: proxy_dns_policy_ipv6_gate_checks_every_upstream --test-threads=2` | 84 通过 |
| `cargo test --locked -p clash-lib --test dns_config_tests --test dns_legacy_golden_tests --test dns_policy_s01_tests --test dns_policy_s02_tests -- --test-threads=1` | 101 通过 |
| `cargo test --locked -p chimera-dns` 及追加 `--no-default-features` | 7 和 4 项通过 |
| `cargo test --locked -p chimera-hysteria2-core --all-features` 与 `cargo test --locked -p chimera-reality-core --all-features` | 20 和 171 项通过，REALITY 另忽略 3 个文档示例 |
| `cargo fmt --all -- --check`、`cargo clippy --locked -p clash-lib --all-targets --all-features -- -D warnings`、`cargo clippy --locked -p chimera-dns --all-targets --all-features -- -D warnings` | 通过。Cargo 另有清单警告 |
| `bash ci/check-feature-profiles.sh`、`cargo check --workspace --locked` | 整合时通过 |
| `RUSTFLAGS='--cfg tokio_unstable --cfg docker_test --cfg throughput_test' cargo check --locked -p clash-lib --tests --all-features` | 测试代码编译通过，未执行 Docker 吞吐测试 |
| `python3 -B -m unittest discover -s tools/tests`、`python3 -B -m unittest discover -s ci -p test_release.py`、`actionlint .github/workflows/proxy-throughput.yml` | 150、22 项离线测试和工作流静态检查通过 |

尚需在 Windows、Linux 和真实 TUN 路由环境验证，并复测多连接、网络切换与混合负载吞吐。下一步在独立 AI 分支复用现有控制器只读接口。按依赖倒序撤销对应批次即可回退，参考版本可单独回退。

### 以远端 9de420fa 为基线的合入复核

本次保留远端发布入口和原开发线。第一批从 `b193b13f` 继续修复，第二批接入 `10a2c449` 的只读诊断。参考版本沿用本节记录。WebSocket 重载沿用 clash-rs 的统一取消思路，保留本项目的 HTTP 鉴权和 IPC 入口。

- 内部配置换网关后曾沿用旧的 Fake-IP 保留列表。YAML 和内部重载现在共同派生保留地址，地址耗尽时拒绝启动，停用 TUN 后清空。补测两个不支持的 DNS 选项的近似拼写，拼写检查例外仅匹配测试字段。
- 更新密钥后旧日志流曾超过两秒仍未退出。Controller 替换时统一停止日志、流量、内存、连接和 Flows 推送。共享日志源在消费每条记录时检查取消状态。
- 无 TLS 提供者的本地运行时曾在创建 HTTP 客户端时崩溃。沿用已安装的提供者，缺失时保留普通 HTTP，HTTPS 在选择出站前返回 Unsupported。Vision 在两种后端下验证真实回环握手，无后端时检查拒绝路径及记录边界。

| macOS arm64 本地复核 | 结果 |
| --- | --- |
| `cargo test --offline --locked -p clash-lib --lib -- --test-threads=3` | 1,352 通过，11 忽略 |
| `cargo test --offline --locked -p clash-lib --features ws --test dashboard_websocket_contract_tests --test dashboard_logs_websocket_contract_tests -- --test-threads=1` | 9 通过 |
| `cargo test --offline --locked -p clash-lib --lib --no-default-features -- app::outbound::manager::tests:: proxy::group::selector::path_selection_tests:: app::dispatcher::dispatcher_impl::tests:: --test-threads=1` | 73 通过 |
| `cargo test --offline --locked -p clash-lib --lib --no-default-features -- --test-threads=3` | 扩展检查 1,199 通过、20 失败、9 忽略。远端原版 782 通过、24 失败、9 忽略。剩余 20 项均在原版失败，涉及 DNS/TUN 配置、直连模拟和 XHTTP 夹具。该档位仅有编译支持，完整单测仍待修复。 |

本轮未操作真实 TUN 或更改主机路由。后续按测试名逐个处理无默认功能的旧失败，不放宽正常 CI。回退时先撤销第二批合并，再按相反顺序撤销第一批，不改写共享历史。

## v0.36.0 第一批 · CIDR 与 GeoIP

基线 origin/master 4ae9d93e，本地 master c03bb0a4，开发分支 codex/ai-v036。锁定 ref 624b4265、ref-meow 058db74f、ref-mihomo 95492550。只读参考更新后的 clash-rs 0b623aa9 和 meow-rs 387a890e，未改子模块指针。无新增依赖、配置或 feature。

- 文本、YAML 和 MRS 的 IP 提供者使用 meow-rs 的 ip_set.rs 与 MIT 测试，合并相邻或重叠区间。保留 MRS 的地址族校验和映射地址转换，直接传递解析后的 CIDR。不同目标的顶层规则不能按集合合并。
- 顶层借用 clash-rs 的连续前缀批处理和最小原始序号选择。至少 8 条连续、同方向、同解析策略的 CIDR 才建表。首条保留直接比较，其余用树索引。保留本地域名索引、接口、进程识别和 MCP 离线预览。inlineRules 按原规则计数。
- GeoIP 仅复用本次顶层求值已执行的同地址查询，包括未命中。已有 country 的会话仍走原匹配器。组合规则和独立提供者不共享结果。未采用 meow-rs 启动时扫描整个 MMDB 的方案，当前 MmdbLookup 只暴露单地址查找，新增全库遍历需先验证启动与内存代价。

### 本机验证

macOS arm64，Rust 1.100.1。基线 `cargo test --offline --locked -p clash-lib --lib app::router::` 55 项通过。

- `cargo test --offline --locked -p clash-lib --features mcp --lib -- app::router:: rule_provider app::api::mcp::` 125 项通过。
- `CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo test --release --locked --offline -p clash-lib --lib bench_route036 -- --ignored --nocapture --test-threads=1` 单独运行两个手工基准。同一测试二进制加 `--test-threads=2 app::router:: rule_provider` 100 项通过。
- `cargo check --locked --offline -p clash-lib --no-default-features`、`cargo fmt --all -- --check`、`cargo clippy --offline --locked -p clash-lib --all-targets --all-features -- -D warnings` 均通过，Cargo 仍有已有清单警告。

### 交替运行十轮的中位数

基线归档只追加相同的两项基准。每轮路由各 1 万次、提供者各 20 万次，建表每轮一次。单位 ns，build 统计整次构造，其余为单次平均耗时。provider 为 16384 个 /24，1 表示连续、2 表示间隔一个网段。first、last、miss 对应顶层 CIDR 首条、末条和未命中。geo64 使用模拟 MMDB，反映重复查询成本。4 条规则首次构造包含初始化开销，不可跨规模比较。

|场景|4ae9d93e|0be68a54|变化|
|---|---:|---:|---:|
| provider-build-1 | 1394229.00 | 571604.00 | -59.00% |
| provider-1 | 10.39 | 0.70 | -93.31% |
| provider-build-2 | 1420437.50 | 616125.50 | -56.62% |
| provider-2 | 15.43 | 7.14 | -53.70% |
| build-4 | 17687.50 | 21937.50 | +24.03% |
| first-4 | 15.12 | 15.71 | +3.91% |
| last-4 | 37.53 | 38.26 | +1.94% |
| miss-4 | 38.25 | 38.58 | +0.84% |
| build-64 | 3021.00 | 11396.00 | +277.23% |
| first-64 | 15.16 | 15.93 | +5.10% |
| last-64 | 496.94 | 74.91 | -84.92% |
| miss-64 | 487.33 | 28.12 | -94.23% |
| build-4096 | 56437.00 | 249354.50 | +341.83% |
| first-4096 | 15.05 | 16.03 | +6.54% |
| last-4096 | 30752.43 | 70.99 | -99.77% |
| miss-4096 | 30696.38 | 28.29 | -99.91% |
| geo64 | 2058.40 | 613.16 | -70.21% |

4096 条规则建表多约 193 微秒，首条命中慢约 1 纳秒。小规则集没有明显收益。这里没有测实际公网流量、真实 MMDB、峰值 RSS、其他平台或完整 workspace。下一步使用真实规则分布测量冷热命中与内存，验证 8 条阈值。回退时按逆序撤销两笔实现提交，无持久化格式迁移。
