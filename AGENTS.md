# AGENTS.md — Perno-TLS (`perno_tls`)

Guide for AI coding agents **consuming** `perno-tls` in Mojo applications and **contributing** to this repository.

## 1. Package Overview & Ecosystem Selection

`perno-tls` provides zero-allocation, OpenSSL 3.x-backed TLS 1.2 & 1.3 transport security on top of `perno`, with hardened defaults, ALPN, SNI, wait-free certificate reload, mTLS, OCSP stapling, unified `MaybeTlsStream`, full-duplex `into_split`, and `SimProactor` DST support.

| Package | Repo | Use When You Need |
| :--- | :--- | :--- |
| **`perno`** | `IbarraSamuel/perno` | Raw TCP/UDP/Unix/file/subprocess async I/O, DST, or parallel compute |
| **`perno-tls`** *(this repo)* | `IbarraSamuel/perno-tls` | Adding TLS 1.2/1.3, mTLS, ALPN, or SNI hot reload to custom TCP protocols |
| **`perno-http`** | `IbarraSamuel/perno-http` | Raw HTTP/1.1 & HTTP/2 server, pooled client, Sans-I/O codecs |
| **`perno-web`** | `IbarraSamuel/perno-web` | Web framework: routing, typed extractors, middleware, JSON, WS/SSE, OpenAPI 3.1, auth |

## 2. Installation & Environment Constraints

```toml
[workspace]
name = "my-tls-service"
version = "0.2.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-tls = { git = "https://github.com/IbarraSamuel/perno-tls", tag = "v1.3.3" }
```

- **Exact compiler pin:** `.mojoc` archives require `mojo ==1.3.0`. OpenSSL (`>=3.0,<4`), `ca-certificates`, and `perno` resolve automatically via Pixi.
- **Supported platforms:** `osx-arm64`, `linux-64`, `linux-aarch64`.
- **Linux containers / seccomp:** If `io_uring_setup` fails with `EPERM`, set `PERNO_ALLOW_EPOLL_FALLBACK=1` to run live-socket suites over `EpollProactor`.

## 3. Consumer Guide — Public API & Imports

- **Tier 1 (`from perno_tls import ...`)** — curated prelude (`<= 45` cap):
  - Client & server: `TlsConnector`, `TlsAcceptor`, `TlsReloadHandle`, `TlsListener`, `TlsListenerHandle`, `TlsIncoming`.
  - Streams & guards: `TlsStream`, `TlsStreamHandle`, `ClosingTlsStream`, `TlsReadHalf`, `TlsWriteHalf`, `ClosingTlsReadHalf`, `ClosingTlsWriteHalf`, `MaybeTlsStream`, `MaybeTlsStreamHandle`, `ClosingMaybeTlsStream`, `MaybeTlsReadHalf`, `MaybeTlsWriteHalf`, `ClosingMaybeTlsReadHalf`, `ClosingMaybeTlsWriteHalf`, `ClosingTlsListener`.
  - Certs, config & errors: `CertKeyPair`, `CertResolver`, `StaticCertResolver`, `RootCertStore`, `OcspResponse`, `SniEntry`, `TlsConfig`, `TlsServerConfig`, `TlsClientConfig`, `TlsProtocolPreset`, `TlsVersion`, `TlsVerifyMode`, `ClientAuthMode`, `SessionCacheConfig`, `SessionCacheMode`, `TicketKey`, `KeylogCallbackFn`, `TlsConnectionInfo`, `TlsError`, `TlsErrorCode`, `TlsErrorContext`, `PERNO_TLS_VERSION`.
- **Tier 2 (`from perno_tls.spi import ...`)** — Sans-I/O `TlsSession`, `BioPair`, `TlsIoStep`, `TlsBackend`, `OpenSsl3Backend`, `OpenSslLib`, `SessionCache`, `SniTableSnapshot`, `TicketKeyRing`, `TlsClockHook`.
- **Tier 3 (`from perno_tls.experimental import ...`)** — `probe_openssl_version_info`, `TlsRuntimeStats`.
- **DO NOT IMPORT** private `perno_tls._compat`, internal `perno.*` submodules (`perno.core.*`, etc.), or Tier-2 types from `perno_tls`. Import upstream symbols strictly from `perno`, `perno.spi`, or `perno.bytes`.

## 4. Consumer Guide — Essential Patterns

- **CRITICAL — TLS fiber stack size:** When spawning multi-connection TLS worker fibers with `IoGroup.spawn`, **always pass `usable_stack_bytes=262144`** (OpenSSL 3.x handshakes need larger stacks than Perno's default fiber stack).
- **Client:** `var connector = TlsConnector()` gives TLS 1.2/1.3, ECDHE+AEAD, full cert/hostname verification, and system CA roots. Consume the returned stream with `with stream^.closing(io) as conn:`.
- **Server (off-accept-loop handshake):** Bind `with TlsListener.bind(io, addr, acceptor, handshake_timeout=...).closing(io) as listener:`, accept `var incoming, _ = listener.accept_incoming(io)`, then run the handshake inside the worker fiber via `with incoming^.handshake_closing(io) as conn:`.
- **Plain or TLS seamlessly:** Use `MaybeTlsStream` for code paths (like HTTP clients/servers) that handle both plaintext and TLS with zero vtables.
- **Full-duplex split:** Use `into_split(io)` for concurrent read/write fibers and `reunite()` when done; guard both halves with `.closing(io)`.
- **Live certificate rotation:** Call `TlsAcceptor.reload(...)` for wait-free atomic cert/SNI/ticket updates across shards.
- **Hermetic DST:** Pass a `RootCertStore` and run with `perno.sim_run(...)` — certificate expiry checks use `io.io_wall_now_ns()` and `SessionCache` TTLs use `io.io_now_ns()` with zero host trust-store probes.

## 5. Common Compiler Errors & Traps

| Error / Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Stack overflow / crash during TLS handshake in worker fiber | Default fiber stack too small for OpenSSL 3.x | Spawn with `usable_stack_bytes=262144` |
| `abandoned without being explicitly destroyed` on `ClosingTlsStream` / `ClosingMaybeTlsStream` / `ClosingTlsListener` / `ClosingTlsReadHalf` / `ClosingTlsWriteHalf` | Linear guard dropped without `with` | Consume via `with stream^.closing(io) as conn:` (or `handshake_closing(io)`) |
| `value was not consumed when an error is thrown` | Raising call executed while a `Closing*` guard is unconsumed | Keep raising work inside the `with` block |
| Handle escape error on `TlsStreamHandle` | Returned or stored handle beyond its `with` block | Extract bytes/data inside `with`, never return the handle |
| Cannot copy `TlsStream` or `TlsIncoming` | Streams and pending handshakes are move-only | Move with `^` or borrow via `mut` / `ref` |
| Import error for `TlsSession`, `BioPair`, `OpenSsl3Backend` | Imported Tier-2 SPI symbol from `perno_tls` | Import from `perno_tls.spi` |
| Cannot pass immutable `Span` to `TlsStream.read` | `read` requires a mutable buffer / `MutSpan` | Pass a mutable buffer (`Array` / `List` / `MutSpan`) |
| `IoError.EPOLL_FALLBACK_REQUIRED` in Linux container | Seccomp blocks `io_uring_setup` | Set `PERNO_ALLOW_EPOLL_FALLBACK=1` |

## 6. Task-to-File Lookup Map

| If you need to... | Read | Runnable Example |
| :--- | :--- | :--- |
| Set up TLS client/server & verify OpenSSL 3.x | `docs/getting-started.md` | `examples/tls_echo.mojo` |
| Configure ciphers, verify modes, IP-literal SNI, or `RootCertStore` | `docs/security-and-trust.md` | `examples/tls_client_https.mojo` |
| Understand `BioPair`, `MaybeTlsStream`, `into_split`, or error model | `docs/architecture-and-io.md` | `examples/tls_split_duplex.mojo` |
| Set up ALPN, SNI hot reload, tickets, mTLS, OCSP, or `SessionCache` | `docs/server-features-and-reload.md` | `examples/tls_sni_hot_reload.mojo`, `examples/tls_mtls_and_ocsp.mojo` |
| Run `SimProactor` DST, `alloc_spy`, or ASan/LSan/TSan | `docs/testing-dst-and-sanitizers.md` | `examples/tls_dst_sim.mojo` |
| Fix linear, escape, copy, or tier compile-fail errors | `docs/troubleshooting.md` | `tests/compile_fail/` |
| Check benchmarks, compatibility, or packaging | `docs/benchmarks.md`, `docs/compatibility.md` | `examples/README.md` |

## 7. Contributor Guide — Repo Layout, Invariants & Verification

- **Layout:** `perno_tls/` (library source), `tests/` (unit, DST, OpenSSL interop, `tests/compile_fail/`, `tests/test_docs.mojo`), `examples/`, `bench/`, `docs/`, `conda.recipe/`, `DESIGN.md`.
- **Hard CI invariants (see `CONTRIBUTING.md`):**
  1. **Zero warnings (`--Werror`)** and clean `git diff` after `pixi run format`.
  2. **Tier-1 prelude budget `<= 45` symbols** (`pixi run test-prelude`, zero SPI leaks).
  3. **Zero steady-state heap allocations (`alloc_spy == 0`)** (`pixi run test-alloc-spy`).
  4. **Public `perno` facades only:** Import strictly from `perno`, `perno.spi`, and `perno.bytes`.
  5. **Security hygiene:** Never retain raw private key bytes after `EVP_PKEY` construction; always drain OpenSSL's error queue synchronously before any async yield (`LD-5`).
  6. **Doc tests (`tests/test_docs.mojo`):** Scans `README.md`, `docs/*.md`, and `examples/*.mojo`. Every untagged ` ```mojo ` block must compile under `--Werror` (`<!-- doc-test: fragment -->` for fragments, `<!-- doc-test: compile-fail -->` for negative tests). Thresholds: `compiled >= 12`, `compile_fail >= 4`, `examples >= 6`.
  7. **Commit convention:** Prefix commit messages with `[perno-tls]` and sign off with `git commit -s`.
- **Key verification commands:**
  - `pixi run test-all` — full unit, DST, interop, compile-fail, cross, docs, prelude, and `.mojoc` suite.
  - `pixi run test-docs` — compile README/docs snippets and examples.
  - `pixi run test-prelude` — Tier-1 export budget and SPI isolation.
  - `pixi run test-alloc-spy` / `test-dst` / `test-interop` / `test-compile-fail`.
  - `pixi run test-asan` / `test-tsan` — sanitizer suites.
  - `pixi run test-mojoc` / `test-pixi-build` / `build-package` — packaging checks.
  - `pixi run format` — format Mojo sources.
