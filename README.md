# Perno-TLS

[![CI](https://github.com/IbarraSamuel/perno-tls/actions/workflows/ci.yml/badge.svg)](https://github.com/IbarraSamuel/perno-tls/actions/workflows/ci.yml) [![Mojo 1.3.0](https://img.shields.io/badge/Mojo-1.3.0-orange)](https://www.modular.com/mojo) [![OpenSSL 3.x](https://img.shields.io/badge/OpenSSL-3.x-721412)](docs/compatibility.md) [![Version](https://img.shields.io/badge/Version-0.2.0-informational)](CHANGELOG.md) [![Platforms](https://img.shields.io/badge/Platforms-macOS%20arm64%20%7C%20Linux%20x86__64%20%7C%20Linux%20arm64-lightgrey)](docs/compatibility.md) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Zero-allocation, OpenSSL 3.x-backed TLS 1.2 & 1.3 for Mojo.**

**Perno-TLS** (`perno_tls`) adds hardened, high-throughput async TLS to [**Perno**](https://github.com/IbarraSamuel/perno) with zero steady-state heap allocations, compile-time linear connection safety, wait-free certificate hot reload, and deterministic simulation testing. Built on pure-memory OpenSSL 3.x BIO rings, it works standalone for any Mojo TCP client or server and powers TLS in [**`perno-http`**](https://github.com/IbarraSamuel/perno-http) and [**`perno-web`**](https://github.com/IbarraSamuel/perno-web).

> Building an HTTP service or REST API? Start with [**`perno-web`**](https://github.com/IbarraSamuel/perno-web) (web framework) or [**`perno-http`**](https://github.com/IbarraSamuel/perno-http) (HTTP/1.1 & HTTP/2 engine).

## Features

- **Hardened defaults:** TLS 1.2 & 1.3 (1.3 preferred, opt-in `TLS_1_3_ONLY`), ECDHE + AEAD-only ciphers, full CA + hostname/IP SAN checks, and strict truncation defense.
- **Zero-allocation steady-state I/O:** Pure-memory OpenSSL 3.x BIO rings with zero-copy ring slices, vectored write coalescing, and deterministic teardown.
- **Production server features:** ALPN (`h2` / `http/1.1`), exact & wildcard SNI, wait-free atomic certificate reload across shards, mTLS, OCSP stapling, and rotatable session tickets.
- **Fast client resumption:** Thread-safe bounded LRU + TTL session cache with opt-in lock-free shard-local mode (`with_shard_local_cache()`).
- **Unified plain/TLS & full-duplex split:** Zero-vtable `MaybeTlsStream` (`Plain | Tls`), concurrent `into_split(io)`, and linear `Closing*` guards.
- **Hermetic simulation testing:** Runs deterministically under `perno.sim_run` with virtual wall-clock certificate validation and zero host trust-store probes.

## Installation

Add `perno-tls` to your `pixi.toml`. `pixi-build-mojo` compiles `perno_tls.mojoc` and `perno.mojoc` against your exact Mojo toolchain and installs `openssl >=3.0,<4` and `ca-certificates` automatically:

```toml
[workspace]
name = "my-tls-service"
version = "0.2.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-tls = { git = "https://github.com/IbarraSamuel/perno-tls", tag = "v1.3.0" }
```

```bash
pixi install && pixi run mojo run --Werror main.mojo
```

> `.mojoc` archives require an exact `mojo ==1.3.0` match on macOS Apple Silicon or Linux (`x86_64` / `aarch64`). See [Compatibility & Packaging](docs/compatibility.md) for local path deps, manual `.mojoc`, `uv`, and `rattler-build`.

## Quickstart

**TLS Client** (hardened defaults + system CA roots):

```mojo
from std.collections import Array
from perno import Duration, FiberIo, SockAddr, run
from perno_tls import TlsConnector

def main() raises:
    def _client(mut io: FiberIo[]) raises -> Bool:
        var connector = TlsConnector()  # TLS 1.2/1.3, ECDHE+AEAD, full verify, system CAs
        var stream = connector.connect_addr(
            io, SockAddr.loopback(8443), "localhost", timeout=Optional(Duration.secs(5))
        )
        with stream^.closing(io) as conn:
            conn.write_all(io, "ping".as_bytes())
            var buf = Array[UInt8, 64](fill=UInt8(0))
            print("received bytes:", conn.read(io, Span(buf)))
        return True

    _ = run(_client)
```

**TLS Server** (PEM files + ALPN + off-loop `accept_incoming` + linear closing guard):

```mojo
from std.collections import Array
from perno import Duration, FiberIo, SockAddr, run
from perno_tls import CertKeyPair, TlsAcceptor, TlsConfig, TlsListener, TlsServerConfig

def main() raises:
    def _server(mut io: FiberIo[]) raises -> Bool:
        var cert = CertKeyPair.from_pem_files("fullchain.pem", "privkey.pem")
        var cfg = TlsServerConfig(
            cert^, tls_config=TlsConfig(alpn_protocols=[String("h2"), String("http/1.1")])
        )
        var acceptor = TlsAcceptor(cfg^)
        with TlsListener.bind(
            io, SockAddr.loopback(8443), acceptor, handshake_timeout=Optional(Duration.secs(5))
        ).closing(io) as listener:
            # In multi-connection servers, spawn TLS worker fibers with `usable_stack_bytes=262144` (see docs/getting-started.md).
            var incoming, _ = listener.accept_incoming(io)
            with incoming^.handshake_closing(io) as conn:
                var buf = Array[UInt8, 1024](fill=UInt8(0))
                var n = conn.read(io, Span(buf))
                if n > 0:
                    conn.write_all(io, Span(buf)[0:n])
        return True

    _ = run(_server)
```

Run the self-contained loopback echo demo from a repo checkout: `pixi run mojo run --Werror -I . examples/tls_echo.mojo`.

## Performance Highlights

| Workload (TLS 1.3 `TLS_AES_256_GCM_SHA384`) | `perno-tls` (`-O3`, *1-core*) | Plain `TcpStream` *(1-core)* | OpenSSL C (`-O3`, *2-thread*) |
| :--- | :---: | :---: | :---: |
| **Bulk 64 KiB streaming (16 MiB)** | **`1652.21 MiB/s`** | `7835.46 MiB/s` | `2663.56 MiB/s` |
| **`BufChain` 4 × 16 KiB coalesced** | **`1689.55 MiB/s`** | — | — |
| **64 B ping-pong latency** (`p50` / `p99`) | **`24.0 µs` / `47.0 µs`** | `19.0 µs` / `35.0 µs` | `24.0 µs` / `39.0 µs` |
| **Handshake latency** (full / resumed `p50`) | **`606.0 µs` / `398.0 µs`** | — | `607.0 µs` / `376.0 µs` |

Measured on macOS `osx-arm64` (Apple M1), Mojo `1.3.0`, OpenSSL `3.6.5` (1-core cooperative client + server fibers vs. 2-thread OpenSSL C; zero steady-state allocations). See [Benchmarks](docs/benchmarks.md) for full tables and repro commands.

## Perno Ecosystem

```mermaid
flowchart BT
    perno["perno (Async I/O, Fibers, DST, Compute)"]
    tls["perno-tls (OpenSSL 3.x TLS 1.2/1.3)"]
    http["perno-http (HTTP/1.1 & HTTP/2 Engine)"]
    web["perno-web (Web Framework)"]
    perno --> tls
    perno --> http
    tls --> http
    http --> web
    tls --> web
    perno --> web
    compute["perno-compute (opt-in)"] -.-> perno
    compress["perno-compress (opt-in)"] -.-> http
    ws["perno-ws (opt-in)"] -.-> http
    mojn["perno-web-mojn (opt-in)"] -.-> web
```

| Package | Layer | Use When You Need | Optional Siblings |
| :--- | :--- | :--- | :--- |
| [**`perno`**](https://github.com/IbarraSamuel/perno) | Async Runtime | Thread-per-core `io_uring`/`kqueue`/`epoll`, stackful fibers, DST (`SimProactor`), sync primitives | [`perno-compute`](https://github.com/IbarraSamuel/perno/tree/main/perno_compute), [`perno-gpu`](https://github.com/IbarraSamuel/perno/tree/main/perno_gpu) |
| **[`perno-tls`](https://github.com/IbarraSamuel/perno-tls)** *(this repo)* | Transport Security | Zero-alloc OpenSSL 3.x TLS 1.2/1.3, mTLS, ALPN, SNI hot reload, `MaybeTlsStream` | — |
| [**`perno-http`**](https://github.com/IbarraSamuel/perno-http) | Protocol Engine | Raw HTTP/1.1 & HTTP/2 multi-shard server, pooled client, Sans-I/O SIMD codecs | [`perno-compress`](https://github.com/IbarraSamuel/perno-http/tree/main/perno_compress), [`perno-ws`](https://github.com/IbarraSamuel/perno-http/tree/main/perno_ws) |
| [**`perno-web`**](https://github.com/IbarraSamuel/perno-web) | Web Framework | Radix routing, typed extractors, middleware, JSON, WS/SSE, OpenAPI 3.1, auth, metrics | [`perno-web-mojn`](https://github.com/IbarraSamuel/perno-web/tree/main/perno_web_mojn) |

## API Stability

- **Tier 1 (`perno_tls`)** — Curated application prelude (`TlsAcceptor`, `TlsConnector`, `TlsListener`, `TlsStream`, `MaybeTlsStream`, configs, certs, errors).
- **Tier 2 (`perno_tls.spi`)** — Sans-I/O `TlsSession`, `BioPair`, and OpenSSL 3.x backend/lifecycle primitives.
- **Tier 3 (`perno_tls.experimental`)** — Evolving runtime diagnostics and opt-in stats.

Full symbol contract and versioning policy: [Compatibility & Packaging](docs/compatibility.md).

## Documentation & Examples

| Guide | Summary |
| :--- | :--- |
| [Getting Started](docs/getting-started.md) | Installation, OpenSSL probe, server/client walkthrough, and TLS fiber stack sizing. |
| [Security & Trust Store](docs/security-and-trust.md) | Protocol/cipher policy, verification modes, IP-literal SNI, and system vs. hermetic roots. |
| [Architecture & I/O](docs/architecture-and-io.md) | Sans-I/O `BioPair`, `TlsStream`, `MaybeTlsStream`, full-duplex `into_split`, and error model. |
| [Server Features & Reload](docs/server-features-and-reload.md) | ALPN, multi-domain SNI, wait-free `.reload()`, tickets, mTLS, OCSP stapling, and `SessionCache`. |
| [Testing, DST & Sanitizers](docs/testing-dst-and-sanitizers.md) | `SimProactor` DST, zero-allocation checks, ASan/LSan/TSan, and seccomp `epoll`. |
| [Benchmarks](docs/benchmarks.md) · [Troubleshooting](docs/troubleshooting.md) | Full M1 comparative tables + repros; compile-time linear/tier error & runtime cookbook. |
| [Compatibility](docs/compatibility.md) · [Design](DESIGN.md) · [Changelog](CHANGELOG.md) | Platform matrix, `.mojoc` pin policy, living ABI specification, and release history. |

Run any example with `pixi run mojo run --Werror -I . examples/<file>.mojo`:

| Example | Demonstrates |
| :--- | :--- |
| [`examples/tls_echo.mojo`](examples/tls_echo.mojo) | Async TLS 1.3 echo server & client (`TlsListener`, `TlsIncoming`, `ClosingTlsStream`) |
| [`examples/tls_client_https.mojo`](examples/tls_client_https.mojo) | `MaybeTlsStream` HTTPS client, `write_chain_with`, `probe_idle_healthy`, and resumption |
| [`examples/tls_sni_hot_reload.mojo`](examples/tls_sni_hot_reload.mojo) | Exact + wildcard SNI, wait-free shared `TlsAcceptor.reload()`, and ticket rotation |
| [`examples/tls_mtls_and_ocsp.mojo`](examples/tls_mtls_and_ocsp.mojo) | Mutual TLS (`ClientAuthMode.REQUIRED`), peer cert inspection, and OCSP stapling |
| [`examples/tls_split_duplex.mojo`](examples/tls_split_duplex.mojo) | Concurrent full-duplex `into_split(io)`, TLS 1.3 `KeyUpdate`, and `reunite()` |
| [`examples/tls_dst_sim.mojo`](examples/tls_dst_sim.mojo) | Hermetic `SimProactor` DST with virtual clock and zero-FD-leak checks |

## Development

```bash
pixi run test-all
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full test, sanitizer, packaging, and formatting matrix.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). To report a vulnerability, see [SECURITY.md](SECURITY.md).
