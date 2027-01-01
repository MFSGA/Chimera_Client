# Tsubasa Streams outbound

Chimera Client can send TCP streams and UDP datagrams over one authenticated
Tsubasa session. Applications connect to the usual local proxy port. The
outbound uses the [native Rust transport](https://github.com/MFSGA/tsubasa-rs/tree/720ea7e055bdac9accbdda7e7e3bf5fcde8d1162)
and needs a **Streams** server. The stand-alone fixed-target UDP relay uses a
different application mode.

## Try the loopback example

1. Start a Streams listener on `127.0.0.1:15300`. Set a fresh password on both
   sides. The [example](../examples/tsubasa.yaml) contains a public placeholder.
2. In a development shell, build and check the headless client.

   ```sh
   cargo build --release --locked -p clash-rs --no-default-features --features mixed_port,aws-lc-rs-crypto,tsubasa
   target/release/clash-rs -t -c "$PWD/examples/tsubasa.yaml"
   target/release/clash-rs -c "$PWD/examples/tsubasa.yaml"
   ```

3. Select SOCKS5 at `127.0.0.1:1080` in the application. The example routes every
   request to the listener. The server must authorize the final destination.

Default CLI builds include `tsubasa`. Only a configured Tsubasa outbound uses
the transport. The library feature remains opt-in. To build the CLI without
the noncommercial transport, prepare the Dashboard assets and run
`cargo build --locked -p clash-rs --no-default-features --features standard,aws-lc-rs,dashboard,mcp`.
A build without it rejects the proxy and reports the missing feature. Check
the running binary's capabilities before loading a subscription.

## Configuration

Each `proxies` entry follows the [Mihomo Alpha proxy object](https://github.com/MetaCubeX/mihomo/blob/b461ca187cddd6420d7a36da48a974db03155c73/adapter/outbound/tsubasa.go).
Validate one entry with the [JSON Schema](../schemas/tsubasa-client.schema.json).
It marks unsupported Mihomo fields with `not: {}` and explains the differences.
The runtime also checks address and duration syntax, packet windows and MTU.

| Option | Behavior |
| --- | --- |
| `name`, `type`, `server`, `port`, `password` | Required. Use `type: tsubasa` and a single UDP endpoint. |
| `udp` | Off by default. Set to `true` to open one flow per destination. |
| `paths`, `keepalive` | 1–16 sockets to the same endpoint, one by default. Keepalive defaults to 15 seconds. |
| `mtu`, `window`, `policy`, `calibrate` | Native sizing with automatic policy. MTU is 508–2048 bytes. |
| `cc` | Request inline datagrams when enabled. Reliable streams always use pacing. |

On Linux, macOS and Windows the runtime processes the first network sample
before opening proxy listeners. Clients can send traffic as soon as the
listener is ready. A failed sample or offline state still allows startup.
The controller can bind earlier for validation. It serves requests only
after startup completes, so a pending port change cannot start a proxy
listener while the first sample is still in flight.

Chimera resolves the server, applies socket protection, interface and Linux
routing mark, and shares one dial for a given binding. A network reset closes
the pooled session. Future requests redial. Up to two nodes at a time can
derive a key. This bounds concurrent Argon2 memory to 128 MiB across
group health checks. Oversized UDP messages can be lost while the
association remains usable. Interrupted application requests
are never replayed. Connection chaining, alternate servers, custom FEC
controls, outer look modes and a Tsubasa TUN device are outside this profile.

## Verification and licensing

The Rust reference at `624b4265` has no Tsubasa outbound. This extension uses
the [Go relay at e06cc89](https://github.com/AFK-in-RL/tsubasa/tree/e06cc89237427763668f77b8517386c28983a465)
and the Mihomo revision above for comparison. The headless binary passed
TCP and UDP loopback exchanges through the Go, Rust and Mihomo listeners.
Run the focused checks with
`cargo test --locked -p clash-lib --no-default-features --features tsubasa --lib tsubasa`.
They exercise the example, stream half-close, UDP target checks, session
reuse and network reset. Run
`cargo test --locked -p clash-lib --lib --features tsubasa cold_start_`
to check startup ordering and recovery. Remove the proxy and omit the feature
to roll back.

The release archive includes the notice and terms in `LICENSE`. The transport is
distributed under [PolyForm Noncommercial 1.0.0](https://github.com/MFSGA/tsubasa-rs/blob/720ea7e055bdac9accbdda7e7e3bf5fcde8d1162/LICENSE).
Include its license and [notice](https://github.com/MFSGA/tsubasa-rs/blob/720ea7e055bdac9accbdda7e7e3bf5fcde8d1162/NOTICE)
when distributing a build that includes the transport.

The native client schema is copied from the same transport revision.
See the [original license terms](https://polyformproject.org/licenses/noncommercial/1.0.0).

Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
