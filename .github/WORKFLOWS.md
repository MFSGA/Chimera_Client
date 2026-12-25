# Chimera Client：GitHub Actions 事实清单与 AI 门禁

> 这份清单以本仓库 `.github/workflows/` 文件为事实来源。**这是说明文档，不是本次自动安装或开启的 GitHub Ruleset、Codex Reviewer、required-check、定时任务或自动发布机制。** 实际运行结果以 GitHub run/job 和仓库设置为准。

参阅：[AGENTS.md](../AGENTS.md)、[AI 治理规范](../docs/ai-development-governance.md)、[独立审查清单](../docs/ai-review-checklist.md)。

## 1. 现有工作流

| 文件                                 | 现有触发器                                                   | 实际重点与限制                                                                                                                                                                                |
| ------------------------------------ | ------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ci.yml` — CI                        | push/PR 到 `master`；`v*` tag push；手工 `workflow_dispatch` | Dashboard 在 Ubuntu 从 `clash-dashboard/.node-version` 与 `package.json` 读取 Node.js/pnpm 版本，执行 frozen install、lint、build 并上传 `dist/`；Rust quality 下载产物后在 Ubuntu/Windows 跑 Clippy 与 LAN proxy；compile 依赖 dashboard+quality，按目标平台交叉编译；release 依赖 compile |
| `coverage.yml`                       | 以 YAML 为准的 push/PR                                       | Linux 和 Windows 的独立覆盖率作业                                                                                                                                                   |
| `windows-network-regression.yml`     | `master` 上相关路径 push/PR、手动                            | Windows 上的 TCP/UDP loopback、pool/selector/dispatcher 回归；触发路径包含 Rust 工具链读取器；代码明确不做特权 TUN/NIC 真实变更                                                                 |
| `proxy-throughput.yml` | 指定路径 PR、`throughput` 分支和 `v*` 标签推送、手动、Release 调用 | 统一使用 `--release --locked`。默认功能的 CLI 配合全功能库测试，检查 VLESS、吞吐和 Hysteria2 断网重连。吞吐用例串行执行。吞吐失败后仍单独运行断网重连，保留原失败结果。每组须实际通过测试，至少 19 个不同标签各有 3 轮有效双向样本。 |
| `macos-build.yml`                    | 手工                                                         | 独立 macOS 构建入口；先按 Dashboard 版本文件和 `package.json` 设置 Node.js/pnpm，再构建 Dashboard 资源                                                                                           |
| `spell-check.yml`、`email-check.yml` | PR                                                           | 拼写与 Commit 邮箱检查，检查结果不得忽略                                                                                                                                                      |
| `dependabot-automerge.yml`           | CI `workflow_run: completed`                                 | **只处理通过 CI 的 Dependabot PR**；二次核对作者、HEAD SHA、base、所有 PR checks，然后 rebase merge 并手工 dispatch CI                                                                        |
| `candidate-validation.yml` | 仅由 Release 调用 | Linux 和 Windows 本地回环恢复与 Linux 容器互通验证 |
| `release.yml`                        | 仅手动 `workflow_dispatch` | 选择版本增量，在 master 升版。通过构建和验证后自动打标签并发布正式版 |

**重要事实**：手动运行 CI 默认只构建和检查。更新 `latest` 预发布需要向 `master` 推送或在 `master` 手动勾选 `refresh_latest`。Dependabot 合并后显式传入该选项。更新前会核对当前分支头，已过时的构建跳过发布。正式版仅由 Release 手动入口发布。CI、Windows 网络回归、候选验证及吞吐检查均支持 Release 通过 `workflow_call` 固定候选 SHA 调用。远端写入和发行按 L3 处理。

仓库没有通用 AI 自动合并入口；Dependabot 专用 workflow 的凭据与权限不能授给未审查的 AI 任务。

### 日常检查和全量构建

暂时仅在 Linux 和 Windows 上执行质量检查、PR 测试、覆盖率和发行候选回环测试。普通 PR 从 `ci/compile-targets.json` 选择 5 个非扩展目标，跳过发行打包和二进制上传。将仓库 Actions 变量 `CI_FULL_MATRIX` 设为 `true` 时，PR 构建并打包 10 个非 Mac 目标，其中 Windows ARM64 按 `no-test` 跳过目标测试。

`master` 推送、手动 CI、版本标签及正式候选均保留 12 个构建目标。macOS 仅构建和打包 Intel 与 ARM64 两份归档，正式发行仍在 Linux 校验归档内容与来源。完整构建仍可能等待 Mac 机器。恢复 Mac 测试时可单独撤销暂停测试的提交。

预发布仍先删除旧版再上传。上传失败可能使 `latest` 暂时不可用。确认 `master` 仍指向所需提交后，可在 CI 手动勾选 `refresh_latest` 重建。若仅有孤立的 `latest` 标签，清理步骤会报错，请先核对来源再处理。

### 手动发布正式版

仓库所有者打开 **Actions → Release → Run workflow**，保留 `master`，选择版本增量后运行。只需这一次操作。以工作区和现有正式格式标签中的最高版本为基准。

| 选项 | 从 0.31.0 升至 |
| --- | --- |
| `patch`（默认） | 0.31.1 |
| `minor` | 0.32.0 |
| `major` | 1.0.0 |

- Prepare 使用内置 `GITHUB_TOKEN` 在触发时的 `master` 上追加一个版本提交，只改根清单及锁文件中继承版本的包。分支已前进会拒绝写入。无需发行分支、私钥、历史签名清单或环境审批。
- 运行页面的 `head_sha` 是触发时的提交，Prepare 摘要中才是升版后的 SHA。Release 直接调用 CI、Windows 网络回归、候选验证和吞吐测试，均固定到该 SHA。普通 master 推送仍自动更新 `latest` 预发布。机器人升版使用[内置令牌](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)，不会重复触发 push CI。
- 通过检查、Linux CLI 冒烟测试和归档校验后，自动创建指向该提交的轻量标签并从上一正式版生成更新日志。草稿中的 12 个平台包、`LICENSE`、`version.txt`、`sha256sums.txt` 共 15 份文件全部匹配后才公开。发布前再次核对分支、标签和草稿。

**失败时在原运行选择 Re-run failed jobs**。已写入的升版提交会保留，重新点击 Run workflow 会再升一次版本。保留 7 天的已验证制品可供续传。仅复用指向同一提交的标签和摘要一致的草稿，不覆盖已有文件。分支已变化、标签冲突或草稿内容不符时先核实原因。撤销工作流变更可经审查后回退对应提交，已公开版本独立处理。

离线回归使用 Python 3.11 以上运行 `python3 ci/test_release.py -v`。另运行 `actionlint .github/workflows/{ci,release,windows-network-regression,candidate-validation,proxy-throughput}.yml`。这两项均不触发 GitHub 写入。

## 2. 项目事实与检查范围

- **Dashboard**：CI、macOS build 和吞吐 workflow 复用 `.github/actions/setup-dashboard/action.yml`，从 `clash-dashboard/.node-version` 和 `package.json` 的 `packageManager` 读取 Node.js/pnpm 版本并执行 frozen install、按需 lint/build；Dashboard job 完成后把 `dist/` 交给 quality / compile。Nix 开发环境和 package 会校验锁定的 Node.js/pnpm 包版本与这两个来源一致。`clash-lib/build.rs` 只校验并追踪已构建资源，不运行 Node.js/pnpm；未启用 `dashboard` 时不需要前端产物。只代表构建阶段通过，不能证明与真实 Proxy/TUN 交互。
- **Actions 固定**：工作流第三方 action 使用完整提交 SHA；有对应 release tag 或分支时在行尾标注；Dependabot 每日检查 GitHub Actions 更新。
- **Rust quality**：所有 Rust workflow 从 `rust-toolchain.toml` 读取固定工具链版本；`cargo fmt --all -- --check` 与 CLI feature 转发检查（均仅 Linux），`cargo clippy -p clash-lib --all-targets --all-features -- -D warnings`（Linux、Windows）及 LAN proxy 集成测试。查 job 时同时确认平台与选中的 feature。
- **Rust cache**：直接使用 `actions/cache` 的 quality、compile、coverage、macOS build 和 Windows network job 按操作系统/目标、Rust 版本、`Cargo.lock`、Cargo 清单与 `.cargo/config.toml` 区分缓存；吞吐工作流使用 rust-cache action 自带的工具链与锁文件键。
- **Compile**：多个 Linux/Windows/macOS 目标、部分 `cross`/不同 feature，`no-test` 与 PR 条件使某些目标不会运行测试。构建成功不等于真实运行或网卡/TUN 权限验证通过。
- **Windows network**：测试明确使用本地 loopback；不覆盖真实 NIC 修改、安装网络驱动或生产路由权限。
- **Coverage / throughput / spell / email**：是不同独立工作流；PR checks 未完成或按路径跳过时均需说明，不可混为全绿。

## 3. CI 不空等，但仍是合并门禁

- 完成相关本地测试，记录实际命令、平台、运行数量、失败/ignored、最后成功日志或摘要。
- 只有**得到授权**才能 push、创建 PR、触发手工 release/CI 或系统测试。触发后记录本次 SHA、PR、run URL、`pending/pass/fail/skipped/not run`。
- 远端 CI 执行时不要长时间反复轮询或原地等待；继续已授权、相互独立的审查/文档/本地检查。没有其他独立工作时如实交接 pending，不虚构后台监控。
- 合并或手工操作工作流以外的发行标签前，必须针对**当前最终 SHA**核对 required checks、维护者审批及提交的 GitHub **Verified** 状态；L2 默认独立 Reviewer，但仓库所有者可以对具体 SHA 明确豁免独立审查或非强制验证。未 Verified 的 SHA 必须取得所有者单独审核批准或重签名；旧 SHA 的绿色、签名状态和豁免不能继承给改写后的提交。L3 仍需独立审查和明确批准。
- CI 失败先诊断问题是否由扩大测试范围、前置环境、cross feature、Dashboard 等引起；不为变绿而禁用失败测试、改权限或删除审查门禁。

## 4. 工程门禁复现与外接磁盘（2026-10-20）

- `clash-lib/tests/api_protocol_tests.rs` 的全部具体用例都受
  `shadowsocks` feature 限制。文件顶部依赖和端口分配辅助函数也作相同
  `#[cfg]`，不禁用任何已有的、feature 已启用的测试。
- CLI/Core feature 转发的结构性一致性可用
  `python3 ci/check-feature-forwarding.py` 复查。
  对 `onion` 空占位和 `perf` 与上游不等价的情况只报告
  `LIMITATION`，不伪称已支持 Tor/jemallocator。
- `ci/verify-quality-gates.sh --quick` 验证格式、转发、
  默认 feature 的全 target 严格 Clippy 和核心单元测试；
  `--full` 再验证 Dashboard 已安装依赖、lint/build、
  `ci/check-feature-profiles.sh` 定义的最小/默认 core 与 headless/Dashboard CLI 档位、
  全 feature 的全 target Clippy 与 LAN 集成。需要验证纯净安装时显式使用
  `--reinstall-dashboard` 执行 `pnpm install --frozen-lockfile`；CI 每次均运行 frozen install。
  Dashboard 构建是 Cargo 之外的显式步骤，`--full` 只将成功生成的 `dist/`
  提供给后续 Rust 检查，不生成或依赖构建标记。
- 默认 `CARGO_TARGET_DIR` 指向
  `/Volumes/ChimeraClientVlessTests/Chimera_Client_master_target`：
  这是外接 Ventoy USB 上的 APFS sparsebundle 挂载卷（不是原始
  exFAT 分区）；未挂载时脚本明确失败，不回退几乎已满的 Mac
  系统盘。其他机器用 `--target-dir /绝对/路径` 或
  `CARGO_TARGET_DIR` 指定实际的可用文件系统。
  `--full` 默认复用经过 `pnpm list --depth=0` 校验的已有依赖，避免每次删装 `node_modules`；
  需要重装时使用 `--reinstall-dashboard`，其 pnpm install 默认离线，缺包时
  显式添加 `--allow-network`。
- CI 的 Dashboard job 现在作为 `quality` 的前置条件；
  quality 和 compile 从 Dashboard artifact 读取真实构建产物，
  Rust `--all-features` 不重复运行 pnpm install。
  原有 Rust Clippy 的 `--all-targets --all-features -- -D warnings`
  **保留不变**，并在 Linux 额外运行转发检查与四档支持 feature 编译矩阵。
- 本轮包含 CI YAML 的 L3 调整：本地验证和源码审查
  不等于独立 Reviewer 结论或远端 CI green；
  在获得相应审查及维护者批准前，不自动推送、触发发布或认定已过门禁。

## 5. 同一 Issue 的提交整理与历史改写

1. 调试阶段允许多个修复 commit；保留失败日志、先前尝试和 Review 证据。
2. **确认问题实际解决以后**，仅在自己的未合并任务分支用 `rebase -i`、`squash` 或 `fixup` 整理同一 Issue 的相关提交。避免把不相关改动混入一项修复。
3. 改写前验证干净状态、共同 base、远端旧 SHA、参与协作的人和恢复备份。改写后对照最终 tree/diff、署名、必要测试。
4. 未经单独明确授权不得重写 `master`、发行 tag 或其他人/共享分支历史。需覆盖已获授权的自有任务分支时用带具体预期 SHA 的 `--force-with-lease`，不能裸 `--force`。
5. 更新后的 SHA **重新执行 CI/Review**。对共享/保护分支的特殊历史整理，即使用户明确要求，也须先校验保护规则、协作者、备份与原远端 SHA；不应作为一般修复的默认步骤。

## 6. Codex 自动化：待单独实现

目前本次治理文档不实现以下动作：自动派 Issue 给 Codex、自动创建工作分支或 PR、自动 AI Reviewer、CI 检查后通用自动合并、定时生成经验文档、设置 GitHub Rulesets。

如后续要实现，应另开 L3 任务，列出最小 GitHub token scopes、不可信 PR 内容的隔离策略、自动化失败可追溯性、维护者审批和回滚；不可复用 `release.yml` 或 Dependabot 的写权限作为一般 AI 任务令牌。
