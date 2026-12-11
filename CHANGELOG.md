# Changelog

All notable changes to Perno-TLS are documented in this file.
Perno-TLS follows semantic versioning across lockstep `0.x` ecosystem releases
(`perno`, `perno-tls`, `perno-http`, `perno-web`).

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
