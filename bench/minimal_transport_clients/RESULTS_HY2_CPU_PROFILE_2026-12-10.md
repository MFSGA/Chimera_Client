# HY2 本机产品路径 CPU profile 结果

日期：2026-12-10。用途：定位本机 HY2 混合业务负载中可见的 CPU 热点，为下一轮局部 profile 选择方向。该 profile 是采样诊断，不是吞吐排名或完整 CPU 时间分解。

## 条件与身份

- Linux loopback，kernel version omitted，perf 7.3.8，CPU affinity 0–7；HY2 TLS/H3，Chimera Server/BBR，Q2（两条已认证 QUIC 会话）。
- 生产 HY2 Handler，4 条业务流（2 上传、2 下载），API 固定到达率 40 req/s；交错比较 buffered 与 owned-chunk batch512，各 4 个 ABBA 单元。
- 8 格均完成全内容校验，API 错误数为 0。采样合计约 12,486 个样本，lost samples 为 0。
- Client 基线提交 `redacted-client-snapshot-0648`。用于符号解析的 release Client 保留调试符号，构建命令：

  ```sh
  CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=2 \
    CARGO_TARGET_DIR=/tmp/chimera-client-hy2-profile-target-20261210 \
    cargo build --locked --release -p chimera-hy2-core-perf-client \
    --no-default-features --features hy2-core
  ```

- 符号化 Client profile binary SHA-256：`33dc6bb104b76455e7d8cecc34725efeb4a0fbff7b0bee8e6779e145865fd263`。用于普通吞吐测量的 stripped Client SHA-256：`6da5f36dec4bf0dc8dd3de011da8efe939bee86ba198dc571c42f34408ebb6aa`。
- Server 源码提交 `redacted-server-snapshot-1409`，binary SHA-256：`ea8f379cc9d214cdc8a45236a0bd15726b1da8f7b7ee6a48eb763818fd3df466`。
- 采样配置：用户态 `cycles:u`、49 Hz、DWARF call graph、继承子进程并收集 build ID。符号报告按进程聚合；约 70.4% 样本解析到可见符号，约 29.6% 未解析或低于报告阈值。

## 可见符号样本占比

以下为各符号自样本约占该进程全部采样的比例，百分比经四舍五入；它们不是墙钟 CPU 时间百分比，也不表示各项之和覆盖全部工作。

| 进程 | 符号/路径 | 约占样本 | 说明 |
|---|---|---:|---|
| Client | `_aesni_ctr32_ghash_6x` | 18.0% | AES-GCM 硬件加速路径 |
| Client | `__memmove_avx_unaligned_erms` | 12.2% | 内存移动 |
| Client | `aws_lc_0_47_0_aes_hw_encrypt` | 3.2% | AWS-LC AES 加密 |
| Client | `aws_lc_0_47_0_gcm_gmult_clmul` | 2.1% | GCM multiply |
| Client | Quinn `Connection::populate_packet` / `poll_transmit` | 各约 2.0% | 构包与发送驱动 |
| Client | Quinn `PacketBuilder::new` | 1.2% | QUIC packet 构建 |
| Client | mutex lock contended | 1.1% | 锁等待采样 |
| Server | `__memmove_avx_unaligned_erms` | 12.3% | 内存移动 |
| Server | Ring AES-GCM decrypt / encrypt | 9.3% / 6.3% | AEAD 解密与加密 |
| Server | Quinn `Connection::populate_packet` | 3.2% | QUIC packet 构建 |
| Server | payload processing / assembler heap pop | 各约 1.7% | 收包处理与流重组 |
| Server | Quinn `poll_transmit` / mutex lock | 各约 1.4% | 发送驱动与锁等待 |

## 判读

当前可见采样中，AEAD 和内存移动占比高于 Quinn 构包/发送符号。它说明两端的密码运算和数据搬移值得在下一轮按方向拆分观察；QUIC packet 路径有成本，但现有份额不足以仅凭该 profile 认定它是主要瓶颈。

本 profile 混合了 buffered 与 owned512，两种 relay 没有各自的独立采样结果。它不能说明 batch512 是造成 `memmove`、AES 或 API 尾延迟变化的原因。约 29.6% 样本没有解析到目标符号，采样本身也不能代表最终二进制的吞吐表现。故本轮不据此提交热路径代码改动。

## 复现与后续

- `perf` 通过临时 Nix shell 提供，版本为 7.3.8；采样事件、频率、调用图和 build ID 设置见上文。临时 runner 与测试配置留在 `/tmp`，未提交；配置含本机测试凭据，不复制到仓库。
- 下一轮固定同一 Client × Server × Q2 和 4 流/API 负载，分别记录 buffered 与 owned512，并单独做上传、下载方向 profile。每次关联有效吞吐、CPU 秒/GiB、API p95/p99、丢包与调度等待。随后再做 256/512 批次的同条件长时 ABBA；任何热路径改动都先在本机用相同服务端和负载复测。
- 本结果只代表本机 loopback。公网/remote-host、不同 RTT/丢包、其他客户端、非 Linux 平台和真实浏览器流量尚未覆盖。
