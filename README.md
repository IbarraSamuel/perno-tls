# Perno-TLS

[![CI](https://github.com/IbarraSamuel/perno-tls/actions/workflows/ci.yml/badge.svg)](https://github.com/IbarraSamuel/perno-tls/actions/workflows/ci.yml) [![Mojo 1.3.0](https://img.shields.io/badge/Mojo-1.3.0-orange)](https://www.modular.com/mojo) [![OpenSSL 3.x](https://img.shields.io/badge/OpenSSL-3.x-721412)](docs/compatibility.md) [![Version](https://img.shields.io/badge/Version-1.3.4-informational)](CHANGELOG.md) [![Platforms](https://img.shields.io/badge/Platforms-macOS%20arm64%20%7C%20Linux%20x86__64%20%7C%20Linux%20arm64-lightgrey)](docs/compatibility.md) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Fast, OpenSSL 3.x-backed TLS 1.2 & 1.3 for Mojo.**

Perno-TLS adds secure async TLS connections to [Perno](https://github.com/IbarraSamuel/perno) with safe defaults, zero steady-state heap allocations, and live certificate reloading. Use it directly for any custom TCP client or server — or start higher up with [Perno-HTTP](https://github.com/IbarraSamuel/perno-http) or [Perno-Web](https://github.com/IbarraSamuel/perno-web) if you are building an HTTP service or web API.

## Why Perno-TLS

- **Secure by default:** Supports TLS 1.2 and 1.3 (preferring 1.3, with an optional TLS 1.3-only mode), strong modern ciphers, full certificate and hostname verification, and system trust roots out of the box.
- **Built for production servers:** Includes ALPN (`h2` / `http/1.1`), exact and wildcard SNI, zero-downtime certificate reloading across worker cores, mutual TLS (mTLS), OCSP stapling, and rotatable session tickets.
- **Fast and steady:** Runs OpenSSL 3.x through pure-memory rings with no extra heap allocations during reads and writes, plus bounded session resumption caching for clients.
- **Clean ergonomics & safety:** One unified stream type works for both plain TCP and TLS, full-duplex splitting supports concurrent reads and writes, and scoped guards prevent leaked connections at compile time.
- **Deterministic testing:** Test TLS handshakes, expirations, and errors under Perno's virtual-clock simulator without touching the network or system trust store.

## Installation

Add `perno-tls` to your `pixi.toml` from [Mojo Forge](https://prefix.dev/mojo-forge). Pixi installs OpenSSL 3.x, CA certificates, and `perno` automatically:

```toml
[workspace]
name = "my-tls-service"
version = "0.2.0"
channels = ["https://prefix.dev/max", "https://prefix.dev/mojo-forge", "https://prefix.dev/conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]

[dependencies]
mojo = "==1.3.0"
perno-tls = ">=1.3.3,<1.4"
```

```bash
pixi install && pixi run mojo run --Werror main.mojo
```

Supports macOS Apple Silicon and Linux (`x86_64` and `arm64`). Because precompiled Mojo archives require an exact compiler match, keep `mojo = "==1.3.0"` — see [Compatibility & Packaging](docs/compatibility.md) for local paths and alternative workflows.

## Quickstart

### TLS Client

Connect to a server with hardened defaults and system CA verification:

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

### TLS Server

Load a certificate and key, negotiate ALPN, accept connections off the accept loop, and close every stream cleanly:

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

To try a self-contained loopback demo from a repo checkout, run:

```bash
pixi run mojo run --Werror -I . examples/tls_echo.mojo
```

## Performance at a Glance

Measured on Apple Silicon M1 (TLS 1.3 `TLS_AES_256_GCM_SHA384`, `-O3`, OpenSSL `3.6.5`, single-core cooperative fibers vs. 2-thread OpenSSL C):

- **Bulk 64 KiB streaming:** `1652.21 MiB/s` (`1689.55 MiB/s` coalesced), vs. `2663.56 MiB/s` for 2-thread OpenSSL C.
- **64 B ping-pong latency:** `24.0 µs` p50 / `47.0 µs` p99 (matching OpenSSL C's `24.0 µs` p50).
- **Handshake latency (p50):** `606.0 µs` full / `398.0 µs` resumed (matching OpenSSL C's `607.0 µs` / `376.0 µs`).

See [Benchmarks](docs/benchmarks.md) for full comparison tables and reproduction commands.

## The Perno Ecosystem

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

| Package | Role | Best For |
| :--- | :--- | :--- |
| [**`perno`**](https://github.com/IbarraSamuel/perno) | Async runtime | Custom network servers, RPC engines, deterministic testing, and parallel compute |
| [**`perno-tls`**](https://github.com/IbarraSamuel/perno-tls) *(this repo)* | Transport security | Adding TLS 1.2/1.3, mTLS, ALPN, and hot certificate reloads to TCP streams |
| [**`perno-http`**](https://github.com/IbarraSamuel/perno-http) | Protocol engine | High-speed HTTP/1.1 and HTTP/2 servers, pooled clients, and raw protocol codecs |
| [**`perno-web`**](https://github.com/IbarraSamuel/perno-web) | Web framework | REST APIs, routing, typed extractors, middleware, WebSockets, SSE, and auth |

## Documentation & Resources

Perno-TLS keeps its application API in `perno_tls`, low-level OpenSSL and ring primitives in `perno_tls.spi`, and evolving diagnostics in `perno_tls.experimental`. See [Compatibility & Packaging](docs/compatibility.md) for the full stability contract.

- **Guides**
  - [Getting Started](docs/getting-started.md) — OpenSSL checks, client/server setup, and worker fiber stack sizing.
  - [Troubleshooting](docs/troubleshooting.md) — Solutions for common compile-time safety errors and TLS runtime issues.
  - [Examples](examples/README.md) — 6 runnable demos covering echo, HTTPS, SNI hot reload, mTLS/OCSP, full-duplex split, and simulation.
- **Deep Dives**
  - [Security & Trust Store](docs/security-and-trust.md) — Cipher policy, certificate verification, IP-literal SNI, and custom trust roots.
  - [Architecture & I/O](docs/architecture-and-io.md) — Memory rings, plain-or-TLS streams, full-duplex splitting, and error handling.
  - [Server Features & Reload](docs/server-features-and-reload.md) — ALPN, SNI, hot certificate reload, session tickets, mTLS, OCSP, and client caching.
  - [Testing, DST & Sanitizers](docs/testing-dst-and-sanitizers.md) — Deterministic simulation, allocation checks, sanitizers, and OpenSSL interop.
  - [Benchmarks](docs/benchmarks.md) — Full benchmark tables and reproduction commands.
  - [Compatibility & Packaging](docs/compatibility.md) — Supported platforms, version pinning, and packaging recipes.
- **For AI Coding Agents & Contributors**
  - [`AGENTS.md`](AGENTS.md) — Concise guide for AI coding agents consuming or contributing to `perno-tls` (also referenced by [`CLAUDE.md`](CLAUDE.md)).
  - [Architecture (`DESIGN.md`)](DESIGN.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md)

## Development

```bash
pixi run test-all
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full test, sanitizer, packaging, and formatting workflow.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). To report a security issue, see [SECURITY.md](SECURITY.md).
