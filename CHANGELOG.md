# Changelog

All notable changes to Perno-TLS are documented in this file.
Perno-TLS follows semantic versioning across lockstep `0.x` ecosystem releases
(`perno`, `perno-tls`, `perno-http`, `perno-web`).

## [Unreleased]

## [v1.3.2] - 2026-12-22

Patch release for Mojo `1.3.0` (`package.version = "0.2.0"`).

### Changed

- **Upstream Pin (`perno v1.3.2`)**:
  - Updated pinned upstream `perno` dependency (and CI packaging checkout) from
    `v1.3.1` to `v1.3.2` (`be7a4b2`, picking up the ASAP thread-join fix in
    `GpuPipelineExecutor` and `HeartbeatMonitor`) and refreshed `pixi.lock`.

## [v1.3.1] - 2026-12-22

Patch release for Mojo `1.3.0` (`package.version = "0.2.0"`).

### Changed

- **Packaging & Upstream Pin (`pixi-build-mojo >=0.3.0,<1`, `perno v1.3.1`)**:
  - Updated `pixi.toml` to require `pixi-build-mojo >=0.3.0,<1` with explicit
    `format = "precompiled"` under `[package.build.config.pkg]`.
  - Updated pinned upstream `perno` dependency (and CI packaging checkout) from
    `v1.3.0` to `v1.3.1` and refreshed `pixi.lock`.
- **Stable Mojo `1.3.0` (`421b1046`) Toolchain Upgrade**:
  - Switched Conda packaging to the stable `https://conda.modular.com/max/`
    channel and exact-pinned `mojo ==1.3.0` / `mojo-compiler ==1.3.0` across
    `pixi.toml`, `pixi.lock`, `conda.recipe/recipe.yaml`, GitHub Actions CI,
    `perno_tls._compat`, and documentation.
  - Updated pinned upstream `perno` (`0.2.0` / `v1.3.0`) to
    `14a268990e0524cd0cf817c1292e75656ea714c3`.
- **Wave 1 P1 & P2 Hardening, Performance & Mojo `1.3.0` Idioms**:
  - **Zero-Alloc Session Accessors & Copy/CA Optimizations**: Added zero-alloc
    `cipher_name()`, `peer_verified()` (via `SSL_get0_peer_certificate`), and
    `protocol_version_name()` across `TlsSession`, `TlsStream`, `MaybeTlsStream`,
    split halves, and handles (`alloc_spy == 0`); replaced scalar copy loops with
    `unsafe_memcpy` in `_ocsp_status_cb`, `_build_single_server_ctx`,
    `OcspResponse.from_der_bytes`, `TicketKey`, `handle_ticket_key_evp_cb`,
    `_x509_to_der`, and `TlsConnectionInfo`; replaced throwaway `SSL_CTX` in
    `_validate_cert_key_match` with `X509_check_private_key`; shared prewarmed
    `ClientSslCtxGuard` (`SSL_CTX` + parsed CA store) across
    `TlsConnector.with_shard_local_cache()` with per-`SSL` `ClientSslExData`
    cache routing.
  - **Safety & Reliability Hardening**: Enforced server-side
    `TlsConfig.alpn_required=True` when clients omit ALPN; propagated deadlines
    and `StopToken` across non-TCP transports (`UnixStream`, `AsyncPipe`,
    `AsyncReadWith`/`AsyncWriteWith`); added cold-path `err_ctx` capture on
    `accept`/`connect`/`connect_addr`/`handshake`; hoisted 16 KiB coalescing
    buffers off fast-path fiber frames; poisoned streams on `SSL_write` errors
    after `WANT_WRITE` flushes; raised `probe_idle_healthy` budget to 64 steps;
    hardened `SSL_CERT_DIR` fallback to require `<8-hex>.<digits>` hashed certs.
  - **Observability, Client OCSP Stapling & Wait-Free Reload Handle**: Wired
    opt-in `TlsConfig(enable_stats=True)` (`TlsStatsCollector` ->
    `TlsRuntimeStats`) across `TlsAcceptor`, `TlsConnector`, and `TlsSession`;
    added `TlsReloadHandle` (Tier 1, `44 / 45` symbols) with wait-free atomic
    `reload_count()`, `ticket_rotation_count()`, `total_reloads()`, and
    `ticket_ring_total_keys()`; added client-side OCSP staple request
    (`TlsClientConfig(request_ocsp_staple=True)`) and inspection
    (`peer_ocsp_response_bytes()`, `peer_ocsp_response()`,
    `TlsConnectionInfo.peer_ocsp_response`).
  - **Deduplication, FFI Pruning & Mojo `1.3.0` Cleanup**: Factored shared
    iovec/coalescing and plain fallback helpers across `stream.mojo` and
    `maybe_tls.mojo`; pruned 25 unused OpenSSL FFI symbol declarations and dead
    `TlsListener._closed`; migrated `*UntrackedOrigin` to `*UnsafeUntrackedOrigin`,
    removed redundant `enum.__eq__`, replaced `.value()`/`.unsafe_value()` with
    pattern matching, replaced typed `unsafe_bitcast` with `rebind`, and enabled
    compile-time ABI `comptime assert`s in `OpenSslLib.__init__` and
    `OsslParam.__init__`.
- **Mojo `1.3.0` Language & Compiler Compatibility**:
  - Migrated `TlsVersion`, `TlsProtocolPreset`, `ClientAuthMode`,
    `TlsVerifyMode`, and `SessionCacheMode` in `perno_tls/config.mojo` to
    stabilized `enum` syntax.
  - Updated `pop.global_alloc` `Pointer` constructors in
    `perno_tls/backend/openssl3.mojo`, `perno_tls/context.mojo`, and
    `perno_tls/ffi/openssl3.mojo` to use `kgen_pointer=`.
  - Updated `OcspResponse.as_bytes` (`perno_tls/certs.mojo`) to return
    `type_of(Span(self._der))` for Mojo `1.3.0` interior origins.
- **Documentation & Benchmarks**:
  - Updated compiler compatibility shim documentation across `README.md`,
    `COMPATIBILITY.md`, and `DESIGN.md` for stable Mojo `1.3.0`.
  - Refreshed comparative benchmarks (`bench/bench_tls.mojo` vs.
    `bench/bench_openssl_c.c` at `-O3`, `alloc_spy == 0`) on Mojo `1.3.0`
    (`421b1046`) and OpenSSL `3.6.5`.

### Migration Notes (`0.2.0 -> Unreleased`)

- No breaking API changes: Tier-1 `perno_tls` (`44 / 45` symbols) and Tier-2
  `perno_tls.spi` signatures remain source-compatible.
- Precompiled `.mojoc` artifacts now require exact-pinned
  `mojo-compiler ==1.3.0` (`421b1046`) on `https://conda.modular.com/max/`.

## [0.2.0] - 2026-12-11

100% source-additive release (`0` breaking changes to Tier-1 `perno_tls` or
Tier-2 `perno_tls.spi` signatures; Tier-1 prelude remains locked at **43 / 45**
symbols; strictly TLS-only with zero general-purpose `libcrypto` exports and
zero new runtime dependencies).

### Added

- **Cold-Path Acceptor Observability Counters (`perno_tls`, `perno_tls.spi`)**:
  - `TlsAcceptor.reload_count(self) -> UInt64` and
    `TlsAcceptor.ticket_rotation_count(self) -> UInt64` (backed by wait-free
    atomic generation counters on `ServerSnapshotController`; `0` instructions
    on handshake/record hot paths, `0` per-record atomic RMWs, and live visibility
    across shared `TlsAcceptor.copy()` handles).
  - `TicketKey.name_matches(self, key_name: Span[mut=False, UInt8, _]) -> Bool`
    span overload alongside the existing `BytePtr` overload.

### Changed

- **Constant-Time Hygiene (`perno_tls/tickets.mojo`)**:
  - Adopted `perno.spi.secure_zero` for `TicketKey.__deinit__` key cleansing
    (replacing the local `_zero_array` helper).
  - Upgraded `TicketKey.name_matches` to constant-time comparison via
    `perno.spi.constant_time_eq` (`alloc_spy == 0`).
- **Test & Benchmark Facade Hygiene**:
  - Migrated all remaining legacy internal `perno.*` imports across
    `tests/*.mojo`, `tests/compile_fail/*.mojo`, and `bench/bench_tls.mojo` to
    public `perno`, `perno.spi`, `perno.bytes`, and `perno.experimental` facades.
- **Lockstep `0.2.0` Packaging & Versioning**:
  - Bumped `PERNO_TLS_VERSION`, `pixi.toml`, and `conda.recipe/recipe.yaml` to
    `0.2.0`.
  - Pinned upstream `perno` `0.2.0` (`f5f8a81c06da0c534202d2e49bf2502c3ac63f48`)
    and tightened `conda.recipe/recipe.yaml` from unversioned `perno` to
    `perno >=0.2.0,<0.3` (with CI verification rejecting any `zstd`, `libbrotli`,
    `perno-compress`, `perno-ws`, or `mojn` leakage).

### Migration Notes (`0.1.0 -> 0.2.0`)

- No breaking API changes: all `0.1.0` Tier-1 `perno_tls` and Tier-2
  `perno_tls.spi` imports compile unchanged.
- Precompiled `.mojoc` artifacts remain exact-pinned to
  `mojo-compiler ==1.3.0.dev2026120805`.

## [0.1.0] - 2026-12-09

- Initial public release of Perno-TLS: versioned OpenSSL 3.x `OwnedDLHandle`
  backend (`OpenSsl3Backend.shared()`), Sans-I/O `TlsSession` + zero-copy
  `BioPair`, Layer-1 `TlsStream[S]` & zero-vtable `MaybeTlsStream[S]` with
  conditional `SplittableStream` + linear `Closing*` guards, `alloc_spy == 0`
  steady-state I/O, SNI hot reload, ALPN, mTLS, OCSP stapling, stateless session
  tickets, TSan-safe DER client `SessionCache`, `probe_idle_healthy(io)`, and
  hermetic `SimProactor` DST.
