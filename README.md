# Perno-TLS

**Perno-TLS** (`perno_tls`) is a performance-first TLS 1.2/1.3 package for Mojo built on **OpenSSL 3.x** and [**Perno**](https://github.com/IbarraSamuel/perno) — designed as the zero-allocation, thread-per-core TLS foundation connecting `perno` and `perno-http`.

**Priority Hierarchy:** `1. Speed → 2. Safety → 3. Robustness → 4. Ease of use`

- **OpenSSL 3.x Sans-I/O & zero-copy `BioPair`**: Loads strictly versioned OpenSSL 3.x SONAMEs (`libssl.so.3` / `libssl.3.dylib`) via `OwnedDLHandle` (rejecting Apple LibreSSL and OpenSSL 1.1) with a process-wide shared default backend (`OpenSsl3Backend.shared()`) and libctx-bound key loading (`_ex` APIs), caches every C-ABI function pointer once with zero C macros, drives pure-memory `BIO_new_bio_pair` rings via `BIO_nread0` / `BIO_nwrite0` + 2-iovec `writev` wraparound flushing (`alloc_spy == 0` steady-state I/O), and drains OpenSSL's error queue synchronously before any async yield (`LD-5`).
- **Hardened security defaults & hermetic DST**: TLS 1.2 + TLS 1.3 enabled by default (TLS 1.3 preferred), `TLS_1_3_ONLY` preset, ECDHE + AEAD-only TLS 1.2 ciphers, compression/renegotiation/server-internal-cache (`SSL_SESS_CACHE_OFF`) disabled, `SSL_VERIFY_PEER` + strict DNS/IP SAN verification enabled by default on `TlsConnector`, `SSL_CERT_FILE` / `SSL_CERT_DIR` system trust store, full-chain in-memory `CertKeyPair` with zero private-key retention, hermetic `RootCertStore` skipping OS file probes under `SimProactor` DST, and `io.io_wall_now_ns()` -> `X509_VERIFY_PARAM_set_time` virtual clock verification.
- **Production web-framework features**: ALPN (`h2` / `http/1.1` / custom) with zero-alloc `selected_alpn()`, exact + wildcard SNI (`SniEntry` & `TlsServerConfig.from_resolver`, `strict_sni` rejecting both unknown and missing SNI) with shared `TlsAcceptor.copy()` wait-free `.reload()` (off-lock `SniTableSnapshot.build`), mTLS (`NONE` / `OPTIONAL` / `REQUIRED`) with RFC 4514 DNs and full `peer_cert_chain_der`, stateless session tickets (`TicketKey.generate()` / rotation preserved across reloads), TSan-safe DER-serialized bounded LRU + TTL client `SessionCache` (`SHARED` or zero-lock `with_shard_local_cache()` with monotonic clock refresh on late TLS 1.3 `NewSessionTicket`), server-side OCSP stapling, and opt-in keylog callbacks.
- **Layer-1 `FiberIo` streams, full-duplex split & `perno-http` bridge**: `TlsStream[S]` and zero-vtable `MaybeTlsStream[S]` (`Plain | Tls`) conforming to `AsyncRead`, `AsyncWrite`, `AsyncWriteVectored`, `AsyncClose`, and conditional `SplittableStream` + `Deinitable`, with linear `not Deinitable` `Closing*` guards, true `writev` on plaintext `write_chain_with` + 16 KiB TLS coalescing, unified `read_with`/`write_with`, `probe_idle_healthy(io)` (live + DST, `alloc_spy == 0`), slab-backed `into_split(io)` (`alloc_spy == 0`, zero-FD-leak error handling) with `LocalMutex`-ordered record flushes, single-deadline `TlsConnector.connect_addr`, post-handshake `io_timeout = None` default, `TlsListener` / `TlsIncoming` off-accept-loop handshaking, and zero internal `perno.*` imports or private field access required by downstream consumers.

---

## Three-Tier API Surface

`perno-tls` partitions its exports into three explicit stability tiers (see [`COMPATIBILITY.md`](COMPATIBILITY.md)):

| Tier | Import Path | Primary Symbols | Overhead / Scope |
| :---: | :--- | :--- | :--- |
| **Tier 1** *(Application Prelude)* | `perno_tls` | `TlsAcceptor`, `TlsConnector`, `TlsListener`, `TlsIncoming`, `TlsStream`, `ClosingTlsStream`, `TlsReadHalf`/`TlsWriteHalf`, `MaybeTlsStream`, `ClosingMaybeTlsStream`, `TlsConnectionInfo`, `CertKeyPair`, `RootCertStore`, `OcspResponse`, `SniEntry`, `StaticCertResolver`, `TlsConfig`, `TlsServerConfig`, `TlsClientConfig`, `TlsVersion`, `TlsProtocolPreset`, `ClientAuthMode`, `TlsVerifyMode`, `SessionCacheConfig`, `TicketKey`, `TlsError`, `TlsErrorContext` (`43` symbols, `<= 45` gated by `pixi run test-prelude`) | Zero vtables, linear `Closing*` safety, `alloc_spy == 0` steady-state read/write |
| **Tier 2** *(Systems Interface)* | `perno_tls.spi` | `TlsSession`, `BioPair`, `TlsIoStep`, `TlsClockHook`, `TlsBackend`, `OpenSsl3Backend`, `OpenSslLib`, `SessionCache`, `TicketKeyRing`, `SniTableSnapshot`, `AcceptorSnapshotGuard`, `ServerSnapshotController`, `ClientSslCtxOwner`, `TlsLastError` | Sans-I/O pure byte-buffer pump & OpenSSL 3.x lifecycle internals |
| **Tier 3** *(Experimental)* | `perno_tls.experimental` | `OpenSslVersionInfo`, `probe_openssl_version_info()`, `TlsRuntimeStats` | Runtime OpenSSL 3.x diagnostics & opt-in zero-global counters |
| **Internal** | `perno_tls._compat` | `PERNO_TLS_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`, stdlib compat shims | Private Mojo `1.3.0` compiler/stdlib compatibility shim |

---

## Security Policy Summary

| Policy | Default in `v0.2` | Notes |
| :--- | :--- | :--- |
| **Protocol Versions** | TLS 1.2 + TLS 1.3 (1.3 preferred) | Opt into `TlsProtocolPreset.TLS_1_3_ONLY` or set `min_version` / `max_version` |
| **TLS 1.2 Ciphers** | ECDHE + AEAD-only (`AES-GCM` / `CHACHA20-POLY1305`) | Never OpenSSL `DEFAULT`; TLS 1.3 defaults to `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256` |
| **Downgrade / Renegotiation** | `SSL_OP_NO_COMPRESSION \| SSL_OP_NO_RENEGOTIATION` | Always enabled; `SSL_OP_CIPHER_SERVER_PREFERENCE` on servers |
| **Client Verification** | `TlsVerifyMode.FULL` | `SSL_VERIFY_PEER` + strict hostname/IP SAN check; IP literals omit SNI per RFC 6066 |
| **Trust Store** | System roots (`SSL_CERT_FILE` / `SSL_CERT_DIR` / `SSL_CTX_set_default_verify_paths` / conda & OS PEM probes) | Fails cleanly with `TlsError.TRUST_STORE_EMPTY` if 0 anchors found; explicit `RootCertStore` skips all OS probes |
| **Private Key Handling** | `EVP_PKEY*` only + `OPENSSL_cleanse` on temporary key buffers | Zero raw key bytes retained or logged in `TlsErrorContext` |
| **Unclean Transport EOF** | Raises `TlsError.UNEXPECTED_EOF` (`IoError.CONNABORTED`) | Opt-in `TlsConfig(ignore_unexpected_eof=True)` for non-compliant peers |

---

## Installation (`pixi-build-mojo`)

Add `perno-tls` to your `pixi.toml` directly from GitHub. `pixi-build-mojo` compiles `perno_tls.mojoc` and `perno.mojoc` against your exact `mojo-compiler` and pulls in `openssl >=3.0,<4` and `ca-certificates` automatically:

```toml
[workspace]
name = "my-tls-service"
version = "0.2.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-tls = { git = "https://github.com/IbarraSamuel/perno-tls", rev = "<commit-sha>" }
# Or for a local checkout:
# perno-tls = { path = "/path/to/perno-tls" }
```

```bash
pixi install
pixi run mojo run --Werror main.mojo
pixi run mojo build --Werror -O3 main.mojo -o my-tls-service
```

See [`COMPATIBILITY.md`](COMPATIBILITY.md) for manual `.mojoc` builds, `uv` PyPI environments, and two-step `rattler-build` `.conda` packaging.

---

## Quickstart: TLS Server & Client (`perno_tls` + `perno`)

```mojo
from std.collections import Array
from std.testing import assert_equal

from perno import Duration, FiberIo, IoGroup, SockAddr, run
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    TlsAcceptor,
    TlsClientConfig,
    TlsConnector,
    TlsListener,
    TlsServerConfig,
)


def tls_echo_roundtrip(
    cert_pem: StringSpan,
    key_pem: StringSpan,
    ca_pem: StringSpan,
) raises:
    var server_cfg = TlsServerConfig(
        CertKeyPair.from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes())
    )
    server_cfg.tls_config.alpn_protocols.append(String("h2"))
    var acceptor = TlsAcceptor(server_cfg^)

    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(ca_pem.as_bytes())
    var client_cfg = TlsClientConfig(root_store=Optional(roots^))
    client_cfg.tls_config.alpn_protocols.append(String("h2"))
    var connector = TlsConnector(client_cfg^)

    def _app(
        mut io: FiberIo[],
    ) raises {imm acceptor, imm connector} -> Int:
        with TlsListener.bind(
            io,
            SockAddr.loopback(0),
            acceptor,
            handshake_timeout=Optional(Duration.secs(5)),
        ).closing(io) as listener:
            var addr = listener.local_addr()
            var grp = IoGroup.for_io(io)
            var echoed = 0

            def _serve(
                mut sio: FiberIo[],
            ) raises {var listener, mut echoed}:
                var incoming, _ = listener.accept_incoming(sio)
                with incoming^.handshake_closing(sio) as conn:
                    var buf = Array[UInt8, 64](fill=UInt8(0))
                    var n = conn.read(sio, Span(buf))
                    if n > 0:
                        conn.write_all(sio, Span(buf)[0:n])
                        echoed += n

            grp.spawn(io, _serve)

            var cli_stream = connector.connect_addr(
                io, addr, "localhost", timeout=Optional(Duration.secs(5))
            )
            with cli_stream^.closing(io) as client:
                assert_equal(client.selected_alpn().value(), "h2")
                client.write_all(io, "ping-tls".as_bytes())
                var rx = Array[UInt8, 8](fill=UInt8(0))
                var got = client.read(io, Span(rx))
                assert_equal(got, 8)

            grp^.wait_all_raising(io)
            return echoed

    var total = run(_app)
    assert_equal(total, 8)


def main():
    pass
```

> **Runnable Quickstart & Verified Snippets:** All fenced `mojo` examples in [`docs/`](docs/) are compiled with `--Werror` in CI (`pixi run test-docs`), and full runnable programs live in `examples/`.

---

## Deep-Dive Documentation

| Guide | What's Inside |
| :--- | :--- |
| **[Getting Started](docs/getting-started.md)** | Installation via `pixi-build-mojo`, three-tier API overview, TLS server (`TlsListener`/`TlsAcceptor`) & client (`TlsConnector`) walkthrough, `TlsConnectionInfo`, and `perno.sim_run` DST. |
| **[Security & Trust Store](docs/security-and-trust.md)** | TLS 1.2/1.3 presets, ECDHE+AEAD cipher policy, `TlsVerifyMode` (`FULL`, `CA_ONLY_NO_HOSTNAME`, `INSECURE_SKIP_VERIFY`), IP-literal SNI suppression, `CertKeyPair` zero key retention, hermetic `RootCertStore` vs. system CA probes, and `ignore_unexpected_eof`. |
| **[Architecture & I/O](docs/architecture-and-io.md)** | OpenSSL 3.x `OwnedDLHandle` SONAME loader & macro-free `ctrl`, Tier-2 Sans-I/O `TlsSession` + `BioPair` (`BIO_nread0`/`BIO_nwrite0`), Layer-1 `TlsStream` + `ClosingTlsStream` + `BufChain` `write_chain_with` (`writev` + 16 KiB coalescing + 2-iovec wraparound), `probe_idle_healthy(io)`, cancellation/poisoning, slab-backed `into_split(io)` (`TlsReadHalf`/`TlsWriteHalf`/`LocalMutex`), `MaybeTlsStream`, and `TlsError`/`TlsErrorContext`. |
| **[Server Features & Reload](docs/server-features-and-reload.md)** | ALPN (`h2`/`http/1.1` + zero-alloc `selected_alpn()`), SNI (`SniEntry`, `StaticCertResolver`, `TlsServerConfig.from_resolver`, exact + wildcard, `strict_sni`), shared `TlsAcceptor.copy()` wait-free atomic `reload()`, stateless session tickets (`TicketKey.generate()` / rotation), mTLS (`ClientAuthMode`, RFC 4514 DN + `peer_cert_chain_der`), server OCSP stapling (`OcspResponse`), and DER-serialized client LRU+TTL `SessionCache` (`SHARED` vs. `with_shard_local_cache()`). |
| **[Testing, DST & Sanitizers](docs/testing-dst-and-sanitizers.md)** | `SimProactor` DST (`io.io_wall_now_ns()`, `X509_VERIFY_PARAM_set_time`, expired cert, `probe_idle_healthy`, & long-idle ticket TTL refresh), `alloc_spy == 0` steady-state + slab `into_split` + narrow OpenSSL attribution, ASan/UBSan/LSan & TSan suites, Docker seccomp `epoll` (`LD-3`), compile-fail guards, and `.mojoc` consumer tests. |
| **[Troubleshooting & Errors](docs/troubleshooting.md)** | Compile-time linear/origin/tier error cookbook (`tests/compile_fail/`) and runtime OpenSSL/TLS diagnostics (`TRUST_STORE_EMPTY`, `UNEXPECTED_EOF`, `POISONED`, `BACKEND_UNAVAILABLE`). |
| **[Compatibility & Packaging Policy](COMPATIBILITY.md)** | Supported platforms, `.mojoc` exact-pin policy, three-tier stability contract, v0.1 vs. v0.2 scope, and downstream `pixi-build-mojo` / `rattler-build` instructions. |
| **[Architecture & ABI Specification](DESIGN.md)** | Complete living design spec: module DAG, OpenSSL 3.x SONAME & `ctrl` ABI, `BIO_new_bio_pair`, `LD-5` error queue draining, wait-free SNI reload, `LocalMutex` split halves, DST clock hook, and `perno-http` bridge. |

---

## Runnable Examples

- [`examples/tls_echo.mojo`](examples/tls_echo.mojo) — Async TLS echo server & client using `TlsListener`, `TlsIncoming`, `TlsAcceptor`, `TlsConnector`, `selected_alpn()`, `read_with`, and linear `ClosingTlsStream` guards.
- [`examples/tls_client_https.mojo`](examples/tls_client_https.mojo) — HTTPS client over `MaybeTlsStream[TcpStream]` + `RootCertStore` + ALPN + `write_chain_with` coalescing + `probe_idle_healthy(io)` keep-alive validation + session resumption.
- [`examples/tls_sni_hot_reload.mojo`](examples/tls_sni_hot_reload.mojo) — Multi-domain SNI (`SniEntry` exact + wildcard) with shared `TlsAcceptor.copy()` lock-free atomic `.reload()`, `TicketKey.generate()`, and ticket rotation.
- [`examples/tls_mtls_and_ocsp.mojo`](examples/tls_mtls_and_ocsp.mojo) — Mutual TLS (`ClientAuthMode.REQUIRED`, RFC 4514 DN + `peer_cert_chain_der` inspection) and server-side OCSP stapling (`OcspResponse`).
- [`examples/tls_split_duplex.mojo`](examples/tls_split_duplex.mojo) — Concurrent full-duplex `into_split(io)` (`TlsReadHalf` + `TlsWriteHalf`, slab-backed `alloc_spy == 0`), `write_chain_with`, TLS 1.3 `KeyUpdate`, and `reunite()`.
- [`examples/tls_dst_sim.mojo`](examples/tls_dst_sim.mojo) — Deterministic simulation testing under `perno.sim_run` (`SimProactor` `io_wall_now_ns()` virtual wall clock, `probe_idle_healthy(io)`, and zero-FD-leak invariants).

---

## Build & Verification

Requires Mojo `==1.3.0` managed via `pixi` (pulling `openssl >=3.0,<4` and `ca-certificates` from `conda-forge`):

```bash
# Run full unit, DST, OpenSSL interop, alloc_spy == 0, compile-fail, cross-compile, docs, prelude & .mojoc suite
pixi run test-all

# Individual test & verification tasks
pixi run test                 # All unit, stream, split, MaybeTls, DST, interop, alloc_spy & lifecycle tests
pixi run test-prelude         # Enforce Tier-1 <= 45 exports & zero SPI leaks
pixi run test-dst             # Deterministic Simulation Testing (SimProactor)
pixi run test-interop         # Live OpenSSL 3.x CLI (s_client / s_server) interoperability
pixi run test-alloc-spy       # Strict alloc_spy == 0 steady-state I/O gate
pixi run test-compile-fail    # Linear Closing*, handle escape, Copyable & Tier-1 isolation guards
pixi run test-cross           # Cross-target LLVM/ASM IR verification
pixi run test-docs            # Compile all fenced mojo snippets in docs/*.md with --Werror
pixi run test-asan            # AddressSanitizer + UBSan (+ LSan leak detection on Linux)
pixi run test-tsan            # ThreadSanitizer multi-shard hot-reload & session cache stress
pixi run test-mojoc           # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build      # External pixi-build-mojo consumer workspace verification
pixi run format               # Format perno_tls, tests, examples & bench with mojo format
```

---

## Comparative Benchmarks (`-O3`, `alloc_spy == 0`)

Measured on **macOS `osx-arm64` (Apple M1)** on **2026-12-18** (median of 3 quiet-host interleaved runs, loopback TCP, **TLS 1.3 `TLS_AES_256_GCM_SHA384`**, **OpenSSL `3.6.5`**, **Mojo `1.3.0 (421b1046)`**) comparing [`bench/bench_tls.mojo`](bench/bench_tls.mojo) (`perno-tls` and plain `perno` `TcpStream` at `-O3`, single-core cooperative client + server fibers) against [`bench/bench_openssl_c.c`](bench/bench_openssl_c.c) (OpenSSL C at `-O3`, 2 OS threads: client + `pthread` server).

### 1. Bulk Streaming Throughput (16 MiB)

| Workload / Chunk Size | Plain `TcpStream` *(1-core)* | `perno-tls` (`-O3`, *1-core*) | OpenSSL C (`-O3`, *2-thread*) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **16 KiB chunks** | `5716.33 MiB/s` | **`1549.04 MiB/s`** | `2754.82 MiB/s` | Zero-alloc `BioPair` ring I/O (`~3.0 GiB/s` aggregate encrypt+decrypt on 1 core) |
| **64 KiB chunks** | `7835.46 MiB/s` | **`1652.21 MiB/s`** | `2663.56 MiB/s` | Zero-alloc `BioPair` ring I/O (`BIO_nread0`/`BIO_nwrite0`) |
| **`BufChain` 4 × 4 KiB** | — | **`1541.57 MiB/s`** | — | Stack `iovec` coalescing into `wbio` |
| **`BufChain` 4 × 16 KiB** | — | **`1689.55 MiB/s`** | — | `+2.3%` over single-slice 64 KiB |

### 2. Small-Payload Ping-Pong Latency (`n = 1000`)

| Payload Size | Plain `TcpStream` (`p50` / `p99`) | `perno-tls` (`p50` / `p99`) | OpenSSL C (`-O3`, `p50` / `p99`) |
| :--- | :---: | :---: | :---: |
| **64 B** *(HTTP/2 frames / RPC)* | `19.0 µs` / `35.0 µs` | **`24.0 µs` / `47.0 µs`** | `24.0 µs` / `39.0 µs` |
| **1024 B** | `20.0 µs` / `30.0 µs` | **`26.0 µs` / `34.0 µs`** | `26.0 µs` / `37.0 µs` |

### 3. Handshake Latency (`n = 200`, Full TLS 1.3 vs. Resumed Ticket)

| Handshake Mode | `perno-tls` (`p50` / `p99`) | OpenSSL C (`-O3`, `p50` / `p99`) |
| :--- | :---: | :---: |
| **Full TLS 1.3** *(handshake-only)* | **`606.0 µs` / `754.0 µs`** | `607.0 µs` / `791.0 µs` |
| **Full TLS 1.3** *(TCP + handshake)* | **`652.0 µs` / `822.0 µs`** | `638.0 µs` / `852.0 µs` |
| **Resumed Session Ticket** *(handshake-only)* | **`398.0 µs` / `483.0 µs`** | `376.0 µs` / `420.0 µs` |
| **Resumed Session Ticket** *(TCP + handshake)* | **`460.0 µs` / `594.0 µs`** | `407.0 µs` / `461.0 µs` |

```bash
# Reproduce Mojo benchmarks (`plain TcpStream` + `perno-tls`)
pixi run bench-tls

# Reproduce OpenSSL C reference benchmarks (matched 16 MiB / n=1000 / n=200)
pixi run sh -c 'cc -O3 -I"$CONDA_PREFIX/include" -L"$CONDA_PREFIX/lib" -Wl,-rpath,"$CONDA_PREFIX/lib" bench/bench_openssl_c.c -lssl -lcrypto -pthread -o /tmp/bench_openssl_c && /tmp/bench_openssl_c --bulk-mb 16 --ping-iters 1000 --hs-iters 200 && rm -f /tmp/bench_openssl_c'
```
