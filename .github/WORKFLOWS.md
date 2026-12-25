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
| `release.yml`                        | 仅手动 `workflow_dispatch` | 验证已有签名标签或准备新版本。复用检查和构建，最终经环境审批后发布稳定版 |

**重要事实**：手动运行 CI 默认只构建和检查。更新 `latest` 预发布需要向 `master` 推送或在 `master` 手动勾选 `refresh_latest`。Dependabot 合并后显式传入该选项。更新前会核对当前分支头，已过时的构建跳过发布。正式版仅由 Release 手动入口发布。CI、Windows 网络回归、候选验证及吞吐检查均支持 Release 通过 `workflow_call` 固定候选 SHA 调用。远端写入和发行按 L3 处理。

仓库没有通用 AI 自动合并入口；Dependabot 专用 workflow 的凭据与权限不能授给未审查的 AI 任务。

### 日常检查和全量构建

暂时仅在 Linux 和 Windows 上执行质量检查、PR 测试、覆盖率和发行候选回环测试。普通 PR 从 `ci/compile-targets.json` 选择 5 个非扩展目标，跳过发行打包和二进制上传。将仓库 Actions 变量 `CI_FULL_MATRIX` 设为 `true` 时，PR 构建并打包 10 个非 Mac 目标，其中 Windows ARM64 按 `no-test` 跳过目标测试。

`master` 推送、手动 CI、版本标签及正式候选均保留 12 个构建目标。macOS 仅构建和打包 Intel 与 ARM64 两份归档，正式发行仍在 Linux 校验归档内容与来源。完整构建仍可能等待 Mac 机器。恢复 Mac 测试时可单独撤销暂停测试的提交。

预发布仍先删除旧版再上传。上传失败可能使 `latest` 暂时不可用。确认 `master` 仍指向所需提交后，可在 CI 手动勾选 `refresh_latest` 重建。若仅有孤立的 `latest` 标签，清理步骤会报错，请先核对来源再处理。

### 手动发布正式版

入口为 **Actions → Release → Run workflow**，工作流分支选 `master`。只从经过审查的默认分支加载发布逻辑。候选代码在独立的构建和测试作业中运行，发布作业不执行候选二进制。手动运行记录的 `head_sha` 属于工作流分支，候选的实际 SHA 见 Prepare 摘要、各作业的固定 checkout、归档名和两份 macOS 的 BUILD-INFO。

| version_type | source | 行为 |
| --- | --- | --- |
| `existing`（默认） | 已签名标签，如 `v0.30.1`，或它指向的完整 40 位提交 SHA | 核对标签签名、提交和工作区版本。保留原标签，不需要发行分支或私钥 |
| `local` | 本机签署并上传的附注标签对象 SHA（40 位） | 校验对象签名、版本和本次 master SHA。无需上传私钥。仅在检查与环境审批后创建公开标签引用 |
| `patch` / `minor` / `major` | 留空采用本次 master SHA，也可以填 master 历史中的完整 SHA 或已签名版本标签 | 取工作区和全部正式格式标签的最大版本后升版。只更新工作区及继承版本的本地锁文件条目，不变更 vendor 或注册表依赖 |

1. 首次启用需要配置 GitHub Environments。将 `release-signing` 和 `release` 的部署来源限定为 `master`。在 `release` 指定维护者为 Required reviewers，禁止管理员绕过。缺少匹配的审批记录会阻断发布。独立审查仍按 [治理规范](../docs/ai-development-governance.md) 针对候选最终 SHA 进行，维护者核查审查记录、实际 required checks 及保护规则。若另有仅认可候选 SHA 的检查，需在审批前单独满足。
2. 使用 `patch`、`minor` 或 `major` 自动升版时，需在两个受保护环境分别配置专用发行身份。环境变量 `RELEASE_EMAIL` 和 `RELEASE_GPG_FINGERPRINT` 分别为 GitHub 已验证邮箱和 40 位密钥指纹。环境 Secret `RELEASE_GPG_KEY` 为 ASCII 装甲的专用签名私钥，`RELEASE_GPG_PASSPHRASE` 为口令。公钥须已登记到对应 GitHub 身份。限制签名环境的使用者，切勿上传个人日常私钥。已签名标签路径不用配置这些值。工作流使用作业级 `GITHUB_TOKEN`，无需管理员 PAT。
3. 自动升版在独立 Git 索引签名，通过 [Git 数据库 API](https://docs.github.com/en/rest/git/commits#create-a-commit) 写入对象并比对 SHA，不推分支。已发布的最高稳定版本为签名检查基线。对新增提交逐个核查 GitHub Verified，包含分叉历史。以 `v0.29.2` 为基线时，仅允许历史升版 `15e9d651` 和 Actions 升级 `19e301a3` 的精确完整 SHA 返回 `unsigned`，并单独记录。两者均不能作为发行候选。其他未签名提交、无效签名、无法核实的提交或标签仍会阻断。下一稳定版发布后不再适用这两条例外。
4. Release 直接调用 CI、Windows 网络回归、候选验证和吞吐测试。12 个平台只构建一次，Linux CLI 版本由隔离作业运行检查。核对工作流摘要中的 SHA、制品、独立审查及回滚依据后，在 **Review deployments → release** 的评论中粘贴摘要里的整行 `vX.Y.Z 完整SHA 制品清单SHA256` 再批准。签名标签由发布作业按需创建，后续发布在同一工作流内完成，不依赖 [GITHUB_TOKEN 的 push 触发其他工作流](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)。
5. 先创建草稿，12 个平台包、`LICENSE`、`version.txt` 及 `sha256sums.txt` 共 15 份资产的远端 SHA-256 全部匹配后才公开。该流程不更新 master 和 `latest`，不改写已有标签或正式版。新版 CI 的普通 `v*` 推送仅构建和检查。旧提交内嵌的工作流不随 master 更新，**不要重跑旧标签的旧 CI 来代替新入口**。

使用 `local` 时，先将版本清单和锁文件同步到准备发行的 master 提交。用本机签名密钥创建指向该提交的 Git 附注标签并核签。通过 Git 数据库的 `POST git/tags` 仅上传对象，保留签署人、UTC 时间和含签名的完整消息。确认返回的对象 SHA 与本地一致且 GitHub 验签通过。将该对象 SHA 交给 Release 的 `source`，无需推送标签引用或配置发行私钥。标签名、目标提交和签名在准备与正式发布时均会核实。若标签已经公开，可使用 `existing` 验证同一版本。两种方式均保留环境审批。

失败恢复优先在原运行选择 **Re-run failed jobs**。Dashboard 和已验证资产保留 7 天。成功的准备作业固定版本和 SHA，重跑整个升版流程会阻止重复计算版本。已有草稿时只续传同一 SHA 和相同摘要清单中缺少的文件。若上传故障留下 `starter` 状态的空文件，流程会暂停。由维护者核实后单独清理该占位文件，再续跑原作业。重新构建可能因归档时间等导致摘要不同，此时必须人工核查，不能覆盖或拼接。若尚无草稿、原运行已取消且签名标签存在，可用 `existing` 重新验证。回滚工作流变更须独立审查后撤销对应提交，已公开的版本需另行处理。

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
- 合并、打 tag 或发布前，必须针对**当前最终 SHA**核对 required checks、维护者审批及提交的 GitHub **Verified** 状态；L2 默认独立 Reviewer，但仓库所有者可以对具体 SHA 明确豁免独立审查或非强制验证。未 Verified 的 SHA 必须取得所有者单独审核批准或重签名；旧 SHA 的绿色、签名状态和豁免不能继承给改写后的提交。L3 仍需独立审查和明确批准。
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
