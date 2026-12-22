# Compatibility, Security Policy, Stability Tiers & Packaging Policy

This document specifies `perno-tls`'s platform and OpenSSL 3.x compatibility matrix, Mojo `1.3.0` `.mojoc` packaging rules, TLS 1.2/1.3 security defaults, three-tier API stability contract, v0.1 vs. v0.2 scope boundaries, and downstream consumption workflows.

> **Related Guides:** [README](../README.md) · [Getting Started](getting-started.md) · [Security & Trust Store](security-and-trust.md) · [Architecture & I/O](architecture-and-io.md) · [Benchmarks](benchmarks.md) · [DESIGN.md](../DESIGN.md)

`perno-tls` is a **performance-first, Sans-I/O + Layer-1 `FiberIo` TLS 1.2/1.3 package** built on OpenSSL 3.x and [`perno`](https://github.com/IbarraSamuel/perno) (`0.2.0`, `tag = "v1.3.0"` / `14a2689`), designed as the TLS bridge between `perno` and `perno-http`.

---

## 1. Supported Platforms, Mojo Toolchain & OpenSSL 3.x Matrix

`perno-tls` targets **Unix platforms natively** across macOS Apple Silicon and Linux (`x86_64` and `aarch64`), verified across push/PR GitHub CI jobs covering native `kqueue` / `io_uring`, Docker seccomp `LD-3` `epoll` fallback, macOS & Linux ASan/UBSan/LSan & TSan, two-step `rattler-build` `.conda` packaging, and `pixi-build-mojo` local + GitHub consumer builds:

| Platform | Architecture | Default Perno Proactor | Runtime TLS Library | Status |
| :--- | :--- | :--- | :--- | :---: |
| **macOS** | Apple Silicon (`arm64`) | `KqueueProactor` | `libssl.3.dylib` + `libcrypto.3.dylib` (`openssl >=3.0,<4`) | Tier-1 Native CI (`macos-15`) |
| **Linux** | `x86_64` (`x86-64-v3`) | `IoUringProactor` *(opt-in `EpollProactor` via `LD-3`)* | `libssl.so.3` + `libcrypto.so.3` (`openssl >=3.0,<4`) | Tier-1 Native CI (`ubuntu-24.04`, live `io_uring` + Docker seccomp `epoll`) |
| **Linux** | `aarch64` (Neoverse N1+) | `IoUringProactor` *(opt-in `EpollProactor` via `LD-3`)* | `libssl.so.3` + `libcrypto.so.3` (`openssl >=3.0,<4`) | Tier-1 Native CI (`ubuntu-24.04-arm`, live `io_uring`) |

### Mojo Toolchain ABI & `.mojoc` Exact-Pin Policy

- **Pinned Mojo version**: `mojo ==1.3.0` (`421b1046`, exact pin; tracked centrally via `TESTED_MOJO_MIN_VERSION` and `TESTED_MOJO_SNAPSHOT` in [`perno_tls/_compat/__init__.mojo`](../perno_tls/_compat/__init__.mojo)).
- **Pinned `perno` runtime**: `https://github.com/IbarraSamuel/perno` (`0.2.0`) at `tag = "v1.3.0"` (`14a2689`).
- **`.mojoc` binary compatibility**: Mojo's precompiled `.mojoc` archive preserves non-elaborated IR and **requires an exact `mojo-compiler` version match** between build and consumption.
  - Downstream Pixi projects consuming `perno-tls` via `pixi-build-mojo` automatically build `perno_tls.mojoc` and `perno.mojoc` against the exact `mojo-compiler` resolved in their environment.
  - [`conda.recipe/recipe.yaml`](../conda.recipe/recipe.yaml) pins `- ${{ pin_compatible('mojo-compiler', exact=true) }}` in `requirements.run`.
- **Compiler/stdlib compatibility isolation (`perno_tls._compat`)**: Compiler-version-sensitive Mojo stdlib bindings and toolchain metadata (`downcast`, `rebind_var`, `forget_deinit`, `optimization_level`, `sanitize_address`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`) live exclusively in `perno_tls._compat`.

### OpenSSL 3.x Dynamic Loading & Runtime Dependencies

- **Runtime Conda dependencies**: Both [`pixi.toml`](../pixi.toml) (`[package.run-dependencies]`) and [`conda.recipe/recipe.yaml`](../conda.recipe/recipe.yaml) (`requirements.run`) declare:
  - `openssl >=3.0,<4`
  - `ca-certificates`
  - `perno >=0.2.0,<0.3`
- **Strict versioned SONAME loading**: `OpenSslLib` loads strictly versioned OpenSSL 3.x shared libraries via `std.ffi.OwnedDLHandle`:
  - macOS: `libcrypto.3.dylib`, `libssl.3.dylib`
  - Linux: `libcrypto.so.3`, `libssl.so.3`
  - Resolution order per library: `$CONDA_PREFIX/lib/<soname>` → `<exe_dir>/../lib/<soname>` → bare `<soname>`.
  - Unversioned `libssl.dylib` / `libssl.so` are **never** loaded, guaranteeing Apple LibreSSL and OpenSSL 1.1.x are rejected at startup (`OPENSSL_version_major() != 3` raises `TlsError.BACKEND_UNAVAILABLE`).
- **Dynamic linker symbol visibility (`RTLD.GLOBAL` for `libcrypto.3`)**: `OpenSslLib.__init__` ([`perno_tls/ffi/openssl3.mojo`](../perno_tls/ffi/openssl3.mojo)) loads `libcrypto.3` with `RTLD.NOW | RTLD.GLOBAL` before loading `libssl.3` with `RTLD.NOW | RTLD.LOCAL`:
  - **Why:** Exposing `libcrypto.3` globally ensures `libssl.3` resolves its `libcrypto` symbols against the exact same OpenSSL 3.x `libcrypto` instance loaded by `perno-tls`, preventing split-library state mismatches when OpenSSL is loaded from `$CONDA_PREFIX/lib` or `<exe_dir>/../lib`.
  - **Linux & mixed C-extension (`uv` / Python) deployments:** On Linux (and any process loading additional native shared libraries), `RTLD.GLOBAL` publishes `libcrypto.3` symbols into the process-wide dynamic linker namespace. Subsequent C extensions or Python wheels loaded into the same process (e.g., under `uv` or embedded Python interop) will resolve `libcrypto` symbols against this OpenSSL 3.x instance, and conversely an earlier `RTLD.GLOBAL` load of an incompatible OpenSSL 1.1 / LibreSSL / OpenSSL 4.x `libcrypto` can interpose symbols. Keep the entire process aligned on a single OpenSSL `>=3.0,<4` installation (automatic inside a `pixi` environment).

> **Host Note:** On macOS systems with Homebrew OpenSSL 4.x or Apple LibreSSL on `PATH`, always run inside `pixi run` (or ensure `$CONDA_PREFIX/lib` contains OpenSSL 3.x) so both `perno-tls` and the `openssl` CLI resolve `openssl >=3.0,<4`.

---

## 2. TLS Protocol, Cipher & Verification Policy

| Policy Axis | Default (`v0.2`) | Configurable Options |
| :--- | :--- | :--- |
| **Protocol Versions** | TLS 1.2 + TLS 1.3 enabled (`TLS 1.3` preferred; `TlsProtocolPreset.DEFAULT`) | `TlsProtocolPreset.TLS_1_3_ONLY`, or explicit `min_version` / `max_version` (`TlsVersion.TLS_1_2` / `TLS_1_3`) |
| **TLS 1.2 Ciphers** | ECDHE + AEAD-only (`ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305`) — **never** OpenSSL `DEFAULT` | `TlsConfig.tls12_cipher_list` |
| **TLS 1.3 Ciphersuites** | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256` | `TlsConfig.tls13_ciphersuites` |
| **Hardening Options** | `SSL_OP_NO_COMPRESSION \| SSL_OP_NO_RENEGOTIATION` on all contexts; `SSL_OP_CIPHER_SERVER_PREFERENCE` and `SSL_SESS_CACHE_OFF` on server contexts | Always enforced (`strict_sni=True` rejects both unrecognized and missing SNI) |
| **Client Verification** | `TlsVerifyMode.FULL` (`SSL_VERIFY_PEER` + strict DNS hostname or IP SAN verification via `X509_VERIFY_PARAM_set1_host` / `set1_ip_asc` + `SockAddr.is_ip_literal` SNI suppression for IP literals) | `CA_ONLY_NO_HOSTNAME`, `INSECURE_SKIP_VERIFY` |
| **Trust Store** | System roots (`SSL_CERT_FILE` / `SSL_CERT_DIR` + `SSL_CTX_set_default_verify_paths` + conda/OS PEM bundle probes; fails with `TRUST_STORE_EMPTY` if 0 anchors) | Explicit `RootCertStore` (in-memory PEM/DER, **skips all OS/env probes** for 100% hermetic DST) |
| **Unclean EOF** | Treated as `TlsError.UNEXPECTED_EOF` (`IoError.CONNABORTED`) | `TlsConfig(ignore_unexpected_eof=True)` (`SSL_OP_IGNORE_UNEXPECTED_EOF`) |
| **Timeouts & Shutdown** | `TlsStream.io_timeout = None` after accept/connect (decoupled from `handshake_timeout`); `close()` calls `shutdown_write` and bounds `wait_for_peer_close_notify=True` to `5s` (`DEFAULT_CLOSE_NOTIFY_TIMEOUT`) | Explicit per-op `read_with`/`write_with`/`write_chain_with` timeouts, `set_io_timeout(...)`, or `close(io, close_timeout)` |
| **BIO Ring Size** | `32_768` bytes (`32 KiB`) per direction (`BIO_new_bio_pair`, 2-iovec `writev` wraparound); `SSL_MODE_RELEASE_BUFFERS` off | `bio_buf_size >= 18_432`, `release_buffers: Bool = False` |

---

## 3. Three-Tier API Stability Contract

`perno-tls` partitions its public surface into three stability tiers plus one private compatibility module:

| Tier | Import Path | Exported Symbols | Stability Commitment (`0.1` → `1.0`) |
| :---: | :--- | :--- | :--- |
| **Tier 1** | `perno_tls` | Curated application prelude (**44** exported symbols, strictly `<= 45` enforced by `pixi run test-prelude`): `PERNO_TLS_VERSION`, `TlsAcceptor`, `TlsReloadHandle`, `TlsConnector`, `TlsListener`, `TlsIncoming`, `TlsListenerHandle`, `ClosingTlsListener`, `TlsStream`, `TlsStreamHandle`, `ClosingTlsStream`, `TlsReadHalf`, `TlsWriteHalf`, `ClosingTlsReadHalf`, `ClosingTlsWriteHalf`, `SplittableStream`, `MaybeTlsStream`, `MaybeTlsStreamHandle`, `ClosingMaybeTlsStream`, `MaybeTlsReadHalf`, `MaybeTlsWriteHalf`, `ClosingMaybeTlsReadHalf`, `ClosingMaybeTlsWriteHalf`, `TlsConnectionInfo`, `CertKeyPair`, `RootCertStore`, `OcspResponse`, `SniEntry`, `CertResolver`, `StaticCertResolver`, `TlsConfig`, `TlsServerConfig`, `TlsClientConfig`, `TlsVersion`, `TlsProtocolPreset`, `ClientAuthMode`, `TlsVerifyMode`, `SessionCacheConfig`, `SessionCacheMode`, `KeylogCallbackFn`, `TicketKey`, `TlsError`, `TlsErrorCode`, `TlsErrorContext`. | Breaking changes require deprecation notes and migration guidance; core signatures stabilize first for `1.0`. |
| **Tier 2** | `perno_tls.spi` | Sans-I/O & systems interface: `TlsSession`, `BioPair`, `TlsIoStep`, `TlsClockHook`, `TlsConnectionInfo`, `TlsBackend`, `OpenSsl3Backend`, `OpenSslLib`, opaque handle aliases (`SslCtxHandle`, `SslHandle`, `BioHandle`, `X509Handle`, `EvpPkeyHandle`, `SslSessionHandle`, `X509VerifyParamHandle`, `X509StoreHandle`), `SessionCache`, `SessionCacheState`, `TicketKey`, `TicketKeyRing`, `TicketKeySnapshot`, `SniTableSnapshot`, `AcceptorSnapshotGuard`, `ServerSnapshotController`, `ClientSslCtxOwner`, `ClientSslCtxGuard`, `ClientSslExData`, `SslCtxExData`, `TlsLastError`, `TlsReloadHandle`, `TlsStatsCollector`, `TlsReadHalfHandle`, `TlsWriteHalfHandle`, `MaybeTlsReadHalfHandle`, `MaybeTlsWriteHalfHandle`, `AsyncReadWith`, `AsyncWriteWith`, and helpers (`configure_peer_verification`, `normalize_hostname_or_ip`, `drain_openssl_error_queue`, `format_openssl_error_string`, `map_x509_verify_error`, `format_alpn_csv`, `make_session_cache_key`). | ABI-locked within a minor release (`0.x`); may evolve across minor releases to track OpenSSL/Perno advances. |
| **Tier 3** | `perno_tls.experimental` | Evolving diagnostics & previews: `OpenSslVersionInfo`, `probe_openssl_version_info`, `TlsRuntimeStats`, `TlsStatsCollector`. | May change between minor releases while graduating to Tier 1 or Tier 2. |
| **Internal** | `perno_tls._compat` | Mojo `1.3.0` compiler/stdlib compatibility shims (`downcast`, `rebind_var`, `forget_deinit`, `optimization_level`, `sanitize_address`, `PERNO_TLS_VERSION`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`). | Private to `perno-tls`; not part of the public compatibility contract. |

> **Tier-1 Isolation Gate (`pixi run test-prelude`):** CI strictly verifies that `perno_tls/__init__.mojo` exports `<= 45` symbols (currently **44**) and does not leak Tier-2 SPI types (`TlsSession`, `TlsBackend`, `OpenSsl3Backend`, `BioPair`, `OpenSslLib`, `SessionCache`, `SniTableSnapshot`, `TicketKeyRing`, `TlsClockHook`).

---

## 4. Shipped Scope (`v0.1`–`v0.2`) vs. Post-`v0.2` Deferred Items

| Feature | Status | Notes |
| :--- | :---: | :--- |
| OpenSSL 3.x `OwnedDLHandle` SONAME backend (`TlsBackend` / `OpenSsl3Backend.shared()`) | **v0.1+** | Explicit `OSSL_LIB_CTX`, `_ex` libctx key loaders, cached function pointers, zero C macros |
| TLS 1.2 + TLS 1.3, `TLS_1_3_ONLY`, ECDHE+AEAD policy, strict hostname/IP SAN check | **v0.1+** | `SSL_OP_NO_COMPRESSION \| SSL_OP_NO_RENEGOTIATION`, `SSL_SESS_CACHE_OFF` on servers |
| In-memory & file `CertKeyPair`, hermetic `RootCertStore`, fallback OS/conda + `SSL_CERT_DIR` probes | **v0.1+** | Zero private-key byte retention after `EVP_PKEY` load |
| Sans-I/O `TlsSession` + `BioPair` (`BIO_nread0` / `BIO_nwrite0`) | **v0.1+** | Pure byte-buffer pump in `perno_tls.spi` |
| Layer-1 `TlsStream[S]`, `ClosingTlsStream`, 16 KiB `BufChain` coalescing + 2-iovec `writev` wraparound, poisoning | **v0.1+** | `AsyncClose`, `AsyncWriteVectored`, `StopToken` + `Duration` timeout + `alloc_spy == 0` steady-state |
| Post-handshake `into_split(io)` (`perno.spi.SplittableStream`, `TlsReadHalf`, `TlsWriteHalf`, `reunite()`) | **v0.1+** | Shard-slab `_TlsSplitCore` (`alloc_spy == 0`), zero-FD-leak errors, conditional `Deinitable`, `LocalMutex` flush ordering |
| ALPN (`selected_alpn()`), SNI (`SniEntry` / `from_resolver` / `strict_sni`) + shared `TlsAcceptor.copy()` live `.reload()`, mTLS (RFC 4514 DN + `peer_cert_chain_der`), OCSP stapling, `TicketKey.generate()`, DER-serialized LRU+TTL client cache, keylog | **v0.1+** | Strictly synchronous, non-throwing OpenSSL C callbacks; TSan-safe `SessionCacheMode.SHARED` + monotonic clock refresh |
| `perno-http` bridge (`TlsAcceptor`, `TlsConnector.connect_addr`, `TlsListener`, `TlsIncoming`, `MaybeTlsStream[S]`, `probe_idle_healthy(io)`, `abort_sync()`) | **v0.1+** | `Send + Copyable` acceptor/connector; zero-vtable `Plain \| Tls` with true plaintext `writev`; zero internal `perno.*` imports or private field access |
| `perno.spi.{constant_time_eq, secure_zero}` in `TicketKey` + wait-free `TlsAcceptor.{reload_count, ticket_rotation_count}` | **v0.2** | Strictly TLS-only (0 `libcrypto` exports), 0 hot-path instructions, `+0` Tier-1 symbols (`43/45`), 0 breaking changes (see [`CHANGELOG.md`](../CHANGELOG.md)) |
| Layer-0 P2300 `TlsSenders` | **Post-v0.2** | Deferred; Sans-I/O `TlsSession` + Layer-1 `TlsStream` cover v0.1–v0.2 |
| Linux kTLS kernel offload (`perno_tls.experimental`) | **Post-v0.2** | Deferred; BIO pair zero-copy rings cover v0.1–v0.2 |
| TLS 1.3 0-RTT early data | **Post-v0.2** | Deferred |
| macOS `Security.framework` Keychain trust integration | **Post-v0.2** | Deferred; OpenSSL trust stores + conda `ca-certificates` cover v0.1–v0.2 |

---

## 5. Downstream Consumption Workflows

### A. Pixi GitHub Repository Dependency via `pixi-build-mojo` *(Recommended)*

[`pixi.toml`](../pixi.toml) configures `[workspace] preview = ["pixi-build"]` and `pixi-build-mojo >=0.2.10,<1` with `openssl >=3.0,<4`, `ca-certificates`, and pinned `perno` in `[package.run-dependencies]`:

```toml
[workspace]
name = "my-tls-app"
version = "0.2.0"
channels = ["https://conda.modular.com/max/", "conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]
preview = ["pixi-build"]

[dependencies]
mojo = "==1.3.0"
perno-tls = { git = "https://github.com/IbarraSamuel/perno-tls", tag = "v1.3.0" }
# Or for a local checkout:
# perno-tls = { path = "/path/to/perno-tls" }
```

Install, run, and build with **zero `-I` flags**:

```bash
pixi install
pixi run mojo run --Werror main.mojo
pixi run mojo build --Werror -O3 main.mojo -o my-tls-app
```

Verify both local and GitHub consumer flows via `pixi run test-pixi-build`.

### B. Manual Precompiled `.mojoc` or `uv` PyPI Wheel Workflow

```bash
# Precompile `perno_tls.mojoc` locally (requires `perno.mojoc` on `-I` path)
pixi run build-package        # -> package/perno_tls.mojoc
pixi run test-mojoc           # isolated /tmp consumer + alloc_spy == 0
```

When using `uv` with the standard PyPI `mojo==1.3.0` wheel (`uv pip install "mojo==1.3.0"`), ensure OpenSSL 3.x shared libraries and a CA bundle are installed on the host (`CONDA_PREFIX`, `SSL_CERT_FILE`, or OS paths) and precompile both `perno` and `perno_tls` with the exact same `mojo-compiler`.

### C. Two-Step Local Conda Package Build (`rattler-build`)

Because `perno` is pinned directly from GitHub (`tag = "v1.3.0"` / `14a2689`), build `perno` into `./dist-conda` first, then build `perno-tls` against `./dist-conda`:

```bash
git clone https://github.com/IbarraSamuel/perno.git /tmp/_perno
git -C /tmp/_perno checkout v1.3.0

pixi exec rattler-build build \
  --recipe /tmp/_perno/conda.recipe/recipe.yaml \
  -c https://conda.modular.com/max -c conda-forge \
  --output-dir dist-conda

pixi exec rattler-build build \
  --recipe conda.recipe/recipe.yaml \
  -c ./dist-conda -c https://conda.modular.com/max -c conda-forge \
  --output-dir dist-conda
```
