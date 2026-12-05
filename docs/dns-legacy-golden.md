# Chimera DNS 旧行为金标准与 S00 验收索引

> 本页是 **S00 的版本化测试入口和观测契约**，不是下一代 DNS 规则已经实现的声明。
> 指南：[`chimera-nextgen-dns-ai-guide.md`](chimera-nextgen-dns-ai-guide.md) §14、§15、§17、§19。产品字段取舍见 [`dns-compat-matrix.md`](dns-compat-matrix.md)。

## 1. 固定基线

| 项目 | 精确值及说明 |
|---|---|
| 指南原参考 commit | `71ddfd62ddb3dd6820130ae6282a786dfbe0b87f`（公开仓库基线，非当前实现） |
| S00 开工 HEAD | `275ac992808acac4dd51783f5fc295c157218f8e`（本地 `master`） |
| 本地较指南新增 | `eff9164ed57615330b4bb69f212413876ddb656a`（缓存完整性/并发否定应答）；`275ac992808acac4dd51783f5fc295c157218f8e`（RFC 2308 负缓存及 policy 防泄漏） |
| 原参考 | `ref/` `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`；Mihomo 参考 `ref-mihomo/` `63bd52ec794b7051569b76ede2f6cdbf4c091fda`（本地快照，未宣称最新） |
| 本次测试改动范围 | 新增 `clash-lib/tests/dns_legacy_golden_tests.rs`；补充 `clash-lib/src/app/dns/server/handler.rs` 的 SRV 旧行为测试；没有修改生产 DNS 行为 |
| 用户本地工作区 | 既存 VLESS `datagram.rs` 未提交差异须保留；其他未跟踪文件与 submodule 均不属于 S00 |

**行为版本差异**：指南依据的 `71ddfd6` 之后，`eff9164` 对缓存完整性、EDNS/不安全缓存、上游否定响应竞争做了修复；`275ac99` 增加带 SOA 的 RFC 2308 NXDOMAIN/NODATA 缓存、网络重置失效、正答覆盖负缓存及策略隔离测试。S01 不得基于旧版“所有 NXDOMAIN 不缓存”的假设重复实现。完整证据见 `docs/dns-error-diagnostics.md`。

## 2. 旧配置 Golden — 独立集成测试

执行：`cargo test -p clash-lib --test dns_legacy_golden_tests --locked`。

| 用例（全部前缀 `s00_`） | 固定的可观察行为 |
|---|---|
| `dns_disabled_remains_disabled_without_upstream` | 没有 DNS 上游且 DNS 禁用的状态仍被接受，不擅自启用 resolver |
| `legacy_normal_nameserver_order_protocol_port_and_listeners` | UDP/TCP server 顺序、端口与 listener 解析保持一致 |
| `ipv6_requires_global_and_dns_flags` | 全局与 DNS 层 IPv6 必须同时允许（只是旧兼容性事实，不代表 Fake IPv6 功能已完整） |
| `fake_ip_filter_and_range_remain_legacy_values` | Fake-IP 模式/IPv4 CIDR/filter 原样传递 |
| `nameserver_policy_single_string_keeps_original_server` | 旧 string 值仍解析为单一指定 DNS server，保留 host/协议/端口 |
| `fallback_filter_keeps_geoip_cidr_and_domain_values` | fallback、GeoIP country code 规范化、IP CIDR 与 domain filter |
| `proxy_and_direct_nameservers_remain_distinct` | 特定代理节点 DNS 与 direct DNS 不被默认 nameserver 合并 |
| `respect_rules_and_legacy_proxy_modifier_are_preserved` | `respect-rules` 与地址级 `#proxy=...` 解析不丢失 |
| `legacy_invalid_values_remain_explicit_errors` | 缺 nameserver、只给 system、启用 redir-host、默认 DNS 域名等必须明确报错 |
| `old_nameserver_policy_does_not_accept_new_array_syntax` | 旧字段的值目前是 string，不能把新拟议数组当作已实现 |
| `business_rule_order_and_no_resolve_options_are_preserved` | GEOIP、DOMAIN-SUFFIX、MATCH 原顺序和 `no-resolve` 不经 DNS 变更被重排 |

## 3. 旧数据面 / DNS wire Golden — 现有测试索引

仅列源码/测试实际已包含的入口；**“已有用例”不等于 S00 本轮已运行所有组合**。

| 旧行为/观测指标 | 源码中现成的测试 / 新增保护 |
|---|---|
| Fake-IP A 不查真实 DNS；SRV 隔离与过滤放行 | `app/dns/server/handler.rs::a_query_returns_fake_ip_without_forwarding_to_upstream`、`s00_legacy_srv_is_preserved_only_for_fake_ip_excluded_domains`、`filtered_domain_non_address_queries_reach_upstream` |
| SRV 的 Target / Priority / Weight / Port 不被旧链路改写 | `s00_legacy_srv_is_preserved_only_for_fake_ip_excluded_domains`，固定原始 RDATA 与 TTL（离线 Mock） |
| Fake-IP IPv4 PTR 反查 | `app/dns/server/handler.rs::allocated_fake_ipv4_ptr_returns_local_hostname_without_upstream` |
| 非 A 记录防泄漏与多 Question | `non_a_queries_are_not_forwarded_for_fake_ip_domains`、`shared_dns_entry_rejects_multiple_questions_without_resolver_access` |
| Fake-IP 实际 TUN UDP/TCP DNS 报文封装 | `proxy/tun/datagram.rs::ipv4_tun_udp_*`、`proxy/tun/stream.rs::ipv4_tun_tcp_*`（netstack/offline，无系统设备） |
| Policy 指定上游优先、故障不越权 fallback | `resolver/enhanced.rs::policy_negative_cache_does_not_leak_to_main_or_fallback`、`policy_upstream_failure_fails_closed_without_public_fallback` |
| Proxy server DNS 优先于 policy/main | `proxy_server_nameserver_precedes_nameserver_policy_without_leaking`、`test_proxy_server_domain_resolved_via_proxy_nameserver` |
| DIRECT DNS 与旧 fallback 语义 | `direct_resolver_prefers_direct_nameserver_without_fallback_query`、`direct_resolver_falls_back_when_direct_nameserver_has_no_ip` |
| DNS 上游全失效、SERVFAIL、主+fallback 双失败 | `all_failed_upstreams_preserve_each_upstream_reason`、`main_and_fallback_errors_are_both_reported`、`all_servfail_upstreams_are_reported_as_failures` |
| NXDOMAIN/NODATA 与正答竞争 | `fast_nxdomain_must_not_mask_later_positive_address`、`fast_nodata_must_not_mask_later_positive_address` |
| 正/负缓存 RCODE、Authority、TTL 与失效 | `cached_response_preserves_authority_additional_and_metadata`、`soa_based_nxdomain_is_cached_with_code_and_transaction_id`、`soa_based_nodata_is_cached_per_question_type`、`expired_negative_cache_does_not_hide_upstream_failure` |
| respect-rules 出站无法获取 router 时失败关闭 | `app/dns/runtime.rs::respect_rules_fails_closed_before_router_is_ready` |
| 业务 `no-resolve` 配置合法性及顺序 | `config/internal/rule.rs::no_resolve_preserves_valid_rules_and_explicit_interface`、`no_resolve_is_only_valid_for_ip_and_geo_rules`，新 `s00_business_rule_order_and_no_resolve_options_are_preserved` |

采用以上断言而不是原样快照日志字符串：每项固定 RCODE、RecordType、SOA TTL、地址/端口、上游调用次数/ID、失败与回退；只有实际影响语义的内容进入 Golden。

## 4. 旧路径与下一代规则的 A/B 验证合同

S00 **没有**实现新路径，也不能凭单测声称已有可执行的“legacy / nextgen”双实现。为 S01/S02 固定对照流程：

1. 输入固定 YAML + 查询 fixture，取当前 legacy 的解析配置结果或模拟 upstream 的 DNS Message。
2. 不配置任何新增字段时必须调用当前 `exchange_with_resolver` / `EnhancedResolver` 路径；未来 shadow 计划不能改变拨号或 DNS 输出。
3. 记录 `(QNAME,QTYPE,QCLASS)`、客户端 Fake-IP/真实答复、RCODE、TTL、受查询的 upstream ID、fallback 调用次数、业务规则 ordinal/最终出口。
4. S01 的规则编译单元测试不允许实际拨号；S02 的计划器必须在“无新增规则”和“不命中新规则”条件下与第 2 步一致。
5. 新增规则改变 DNS upstream 但不能自动改变 Business Router 原始顺序、GEOIP/no-resolve 语义及最终 DIRECT/PROXY。

## 5. S00 尚需在后续阶段完成的风险验证

- 本轮配置 Golden 锁定*解析产物*而不是系统 DNS 出口；实际代理 DNS 的每个 wire 协议、路由接口绑定、真实 OS TUN/网关多租户泄漏尚无强保证。
- `respect-rules` 已有 router 未就绪时 fail-closed 用例；动态代理组叶节点、多个网络代际切换后的真实连接池隔离属于 S03/S04。
- IPv6 Fake-IP 的配置输入虽然存在，真实假 IPv6 数据面尚不满足“已验证”，不纳入本轮功能实现。
- 官方 Mihomo 的实际行为尚未在固定 `ref-mihomo` 执行互操作对照；只以指南中的 A/B/C 建议作为待确认取舍。
- 文档中的 T01–T28 为整个下一代 DNS 的最终验收矩阵，**S00 不是声称 28 项全部通过**；S00 主要为 T01、T05、T07/T08、T10/T11 建立既有行为证据。其余应在相应后续切片逐项验收。
- 尚未实现 `dns.resolver-profiles`、`dns.policy-rules`；旧对象对未知字段可能静默忽略，这是 S01 的严格新对象解析必须消除的风险，不能在文档里写成已支持。
- S01/S02 对 RuleEngine 规则顺序的保证目前是**配置/解析级 Golden**，不是端到端路由选择的新的实际网络执行测试。

## S06a：可选安全 SRV 转发

`dns.service-discovery-mode: safe` 是新加的 opt-in 设置，仅改变 Fake-IP 范围内的 SRV 查询：保留上游返回的 SRV answer（包括 target、priority、weight 和 port），移除 Additional section 中的 A/AAAA 地址。`exchange_with_resolver` helper 收到的完整请求若要求 DNSSEC、携带签名，或响应带认证/签名标志且需要移除地址时返回 SERVFAIL，避免修改已签名数据。普通 DNS listener 转发 DO/CD/AD 请求标志；AD-only SRV 请求需要清理地址附加记录时也会触发 SERVFAIL 保护。listener 尚未实现 TSIG 端到端透传或校验。HTTPS/SVCB 等其他非 A/AAAA 查询继续沿用原有过滤行为。

默认值 `legacy` 保留 S00 行为：Fake-IP 范围内的非 A/AAAA 查询返回空答复，Fake-IP filter 排除的域名仍走原上游路径。`safe` 模式对标准 SRV QNAME `_service._protocol.domain` 使用 `domain` 匹配 Fake-IP filter，使 `*.lan` 这类规则能正确应用于服务发现；`legacy` 仍按完整 QNAME 匹配，以保留旧行为。此切片只处理 SRV response 的附加地址泄漏；它不启用 `policy-rules`，也不做 SRV/GeoDNS 自动选择。回归用例位于 `app/dns/server/handler.rs` 与 `tests/dns_config_tests.rs`。

本轮验证记录（2026-10-23）：

| 命令 | 结果 |
|---|---|
| `cargo fmt --all -- --check`、`git diff --check` | 通过 |
| `CARGO_TARGET_DIR=/tmp/chimera-dns-review-target CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p clash-lib --lib --no-default-features --locked --offline app::dns::server::handler::tests` | 25 passed |
| `CARGO_TARGET_DIR=/tmp/chimera-dns-review-target CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p clash-lib --no-default-features --features ring,port --test dns_config_tests --locked --offline` | 17 passed |
| `CARGO_TARGET_DIR=/tmp/chimera-dns-review-target CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p clash-lib --no-default-features --features ring,port --test dns_legacy_golden_tests --locked --offline` | 11 passed |

默认 feature 的 handler 单测重跑在 `rustc` 连续数分钟无 CPU 活动、占用约 3.4 GB 后中断；no-default 首次尝试使用共享 `target` 时遇到旧 `displaydoc` 元数据与 Rust 1.99 不兼容及卷空间耗尽，未清理共享构建缓存。改用 `/tmp` 临时 target 后，handler 定向测试通过。`dns_config_tests` 不带 TLS provider 的 no-default 组合有 4 项依赖加密 provider 的既有测试失败；改用 `ring,port` 后 17 项通过。

DNSSEC 单元回归在 `exchange_with_resolver` helper 层覆盖 DO/CD/AD 与 TSIG 请求，以及 AD、RRSIG 和 TSIG 响应在需要清理附加地址时返回 SERVFAIL。helper 收到的签名响应若没有需要清理的 A/AAAA 附加地址，会保持 Hickory `Message` 的 wire 编码不变；该测试使用示例 TSIG 字段，不验证 MAC。DNS listener 的回归测试通过真实 UDP 请求确认 AD-only SRV 请求位会送达 exchanger；响应清理仍由 helper 单测覆盖。listener 和 TUN 路径均未实现 TSIG MAC 验证或重签，也不承诺端到端 TSIG 支持。通用 DNS 错误应答目前没有 TSIG 密钥，因此需要清理时返回的 SERVFAIL 不带 TSIG；TSIG 客户端可能无法认证该错误答复，但带地址的签名响应仍会被阻止。配置兼容测试确认 YAML 缺省为 `legacy`、显式 `safe` 可解析。外部 Rust 调用方若直接构造公开 `app::dns::Config` 结构体，需要为新增字段补值；YAML 用户配置保持兼容。该增量不表示下一代 DNS 已完成：`dns.policy-rules` 仍未接入生产执行路径，S01–S06 的剩余验收项保持待办。

## S06b：普通 DNS listener 保留 AD 请求位

**基线与范围**：本地 `master` 开工于 `493bd400a2b89cd2c354406fce7890490a353bb9`，`origin/master` 为 `0f498f6add689196b7623bd5cfe0131477c4d1fe`；`ref/` 为 `39d06a49ccb5c812ed7cd70b3028f3efcebeae6b`，`ref-mihomo/` 为 `63bd52ec794b7051569b76ede2f6cdbf4c091fda`。目标是让普通 UDP/TCP listener 重建请求时保留 AD 位，使 S06a safe SRV 的 DNSSEC fail-closed 判定覆盖 AD-only 客户端请求。仅调整 `clash-dns` 请求元数据转发和相应回归，不改变 `legacy` 默认、SRV 数据或上游选择；TSIG 端到端支持不在本切片范围内。

**结果**：`DnsHandler` 现在将 `request.metadata.authentic_data` 复制到交给 resolver 的 `Message`。真实 UDP 回归发送 AD-only SRV 问题，并验证 exchanger 收到该位后返回的 SERVFAIL 被传给客户端。底层 helper 的 25 项 DNS handler 用例继续验证：存在需要清理的 A/AAAA 附加地址时，DNSSEC/签名请求和响应均 fail closed。

| 验证命令 | 结果 |
|---|---|
| `CARGO_TARGET_DIR=/Volumes/ChimeraBuild/Chimera_Client_dns_s03c_target CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 cargo test -p chimera-dns --no-default-features --locked --offline` | 4 passed；含 AD-only SRV UDP listener 回归 |
| `CARGO_TARGET_DIR=/Volumes/ChimeraBuild/Chimera_Client_dns_s03c_target CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 cargo test -p clash-lib --lib --features aws-lc-rs --locked --offline app::dns::server::handler::tests` | 25 passed |
| `cargo fmt --all -- --check`、`git diff --check` | 通过 |

本地未跟踪文件和 `ref-meow` submodule 的既有改动均保持原样。实现提交 `8e055f5e9d3bb519f0973d36430c41bf248313e4` 已通过独立 L2 审查（APPROVE，无阻断发现）；审查指出 safe SRV 请求同时带 AD 且上游返回需清理的地址附加记录时会按既有策略返回 SERVFAIL，这是已记录的 fail-closed 行为。该提交位于本地 `master`，提交时相对 `origin/master` ahead 2，尚未推送。`git verify-commit HEAD` 通过，GPG 签名有效但本地信任级别未知（`%G? = U`）；GitHub Verified 和远端 CI 未核实。

S00 原则：不改变任何 DNS 运行时决策，不删除/重命名旧字段；保护用户未提交文件。提交、审查和 CI 状态必须根据实际执行结果记录，而不是预先标成 pass。

## 2026-12-05：DNS resolver 分层迭代

### 基线与范围

- 2026-12-05 基线：任务分支、`master` 和 `origin/master` 均为 `68a4a6b4dc2288214866a466b485e1b7354e97cd`。`master` 工作区已有 `ref-meow` 检出差异，本轮在独立任务工作区操作。
- 固定 gitlink：`ref` 为 `2f62452678211746348b97e72fee0e78b8dc1b40`，`ref-mihomo` 为 `100ff73ae769c15562d6e174e88bf0da401ec4e2`，`ref-meow` 为 `78eda596eda76d3f4df00aa0cb56a8cad4d3b0c9`。参考目录不属于当前 workspace。
- 保留现有 DNS 上游、`nameserver-policy`、Proxy Provider 引导解析、Fake-IP、DIRECT 和 `respect-rules` 路径；分层不改变旧配置和网络行为。
- 对照 `ref-meow/crates/meow-dns/src/{resolver,cache,client}.rs`，以职责划分为参考；缓存实现继续使用本地 Hickory 及既有世代保护，不复制上游代码。

### 缓存组件

- 将普通正、负缓存、Provider 世代缓存与网络重置世代收拢至 `ResolverCache`，将负缓存 TTL、缓存准入和读写辅助方法移入独立文件。网络重置仍先持有 Provider 世代缓存锁，再推进网络世代、清理其他缓存并释放锁。
- `cargo test -p clash-lib --lib --locked app::dns::resolver::enhanced::tests:: -- --test-threads=1`：重构前后均为 223 passed、7 ignored；`cargo check -p clash-lib --no-default-features --locked`、`cargo fmt --all -- --check` 通过。忽略项依赖真实网络，平台切换和实际 TUN 未在本轮验证。

### 待推进

- 为 DNS 调用链提供可信的实际出口身份/代际快照，之后再评估安全的并发请求合并。
- `dns.policy-rules` 继续按现有 S02/S03/S04 边界推进。可信 bootstrap、动态出口及缓存隔离没有接入生产前，保留启动拒绝；完整条件见 [S04 记录](dns-s04a-isolation.md)。

### DNS policy 匹配组件

- `PolicyMatcher` 管理旧 `nameserver-policy` 的域名 trie、有序 GeoSite/RuleSet 分段和注册表，代理节点策略的选择器匹配也移入独立模块。DIRECT 子 resolver 继续共享原先的策略与传输重置所有权。
- `cargo test -p clash-lib --lib --locked app::dns::resolver::enhanced::tests:: -- --test-threads=1`：223 passed、7 ignored；`cargo check -p clash-lib --locked` 和 `cargo check -p clash-lib --no-default-features --locked` 通过。测试覆盖现有声明顺序、未就绪时拒绝回退、DIRECT 共享及网络重置路径；未覆盖真实网络切换。

### DNS 上游查询组件

- 将既有上游竞速、负响应等待及错误聚合移入独立模块，保留 `EnhancedResolver::batch_exchange` 入口供 DHCP 等调用。先前已有的 200 ms 负响应等待、10 秒批次超时和健康计数保持不变。
- `cargo test -p clash-lib --lib --locked app::dns::resolver::enhanced::tests:: -- --test-threads=1`：223 passed、7 ignored，包含快速负响应、较慢正响应及多个上游失败的回归。测试未覆盖真实公网 DNS。

### DNS 查询编排组件

- 将 `EnhancedResolver` 的查询分类、缓存候选选择/重验、Provider 节点隔离、policy 上游派发、A/AAAA fallback 与代际校验迁入 `enhanced/query.rs`。`enhanced.rs` 保留 resolver 构造、发布/退役、网络重置和公共 `ClashResolver` 接口；查询实现的输入与返回语义未改变。
- `cargo test -p clash-lib --lib --locked app::dns::resolver::enhanced::tests:: -- --test-threads=1`：226 passed、7 ignored。该模块切分复用所有现有并发、缓存 handoff、Provider ABA、取消与 fallback 回归。
- 暂不加入请求 singleflight：目前请求入口没有稳定的实际出口/动态代理叶节点身份，缓存隔离里的 Strict DNS key 也没有生产请求路径保证的 pinned egress。按 QNAME 合并可能跨越不同 policy/upstream、Provider 或网络代际；下一步需先定义可验证的出口快照和失效边界，再评估合并。

### DIRECT 子 resolver 的共享传输重置

- 独立审查发现 DIRECT 子 resolver 在共享父级 DNS policy 的域名、GeoSite 或 RuleSet upstream 时，也会再次重置相同客户端。`direct-nameserver-follow-policy: false` 时，子 resolver 的 fallback 同样包装并引用父级 main upstream；父子各自去重，导致底层连接重置两次。此前新增的最小用例在修复前分别复现 `7` 对预期 `4`、`3` 对预期 `2`。
- 现在只在生产构造将父级 main 交给 DIRECT fallback 时标记其由父级持有；独立 DIRECT fallback 仍由子 resolver 重置。共享 policy segments 与域名 policy 都只由其父级遍历，子 resolver 仍重置自己的 main clients。取消、失败关闭和父子 reset 锁顺序没有改变。
- `cargo test -p clash-lib --lib --locked app::dns::resolver::enhanced::tests:: -- --test-threads=1`：226 passed、7 ignored；新用例覆盖共享域名/GeoSite/RuleSet policy、共享父级 fallback 以及独立 fallback。
- `cargo check -p clash-lib --locked`、`cargo check -p clash-lib --no-default-features --locked`、`cargo fmt --all -- --check`、`git diff --check` 通过。
- `cargo test -p clash-lib --test api_reload_tests --locked dns_owner -- --test-threads=1`：3 passed；`cargo test -p clash-lib --test api_tests --locked network_reset_reports_dns_and_connection_pool_counts -- --exact`：1 passed。集成测试日志有端口占用诊断，但所有过滤到的用例通过。真实物理网卡切换、TUN 与跨平台恢复仍未验证。
