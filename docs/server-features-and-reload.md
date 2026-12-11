# Server Features, Hot Reload, Tickets & Session Resumption

`perno-tls` ships the server and client features required by production web frameworks like `perno-http`: ALPN negotiation, multi-domain SNI with wait-free atomic certificate reload, mTLS, stateless session tickets, server OCSP stapling, and bounded LRU+TTL client session resumption.

> **Related Guides:** [Getting Started](getting-started.md) · [Security & Trust Store](security-and-trust.md) · [Architecture & I/O](architecture-and-io.md) · [Testing, DST & Sanitizers](testing-dst-and-sanitizers.md) · [DESIGN.md](../DESIGN.md)

---

## 1. ALPN Negotiation (`h2` / `http/1.1` / Custom)

Configure `TlsConfig.alpn_protocols` in preference order. On the server, `_alpn_select_cb` selects the first server-preferred protocol also offered by the client (or sends a fatal alert when `alpn_required=True` and there is no overlap). Post-handshake, call `stream.selected_alpn()` (`Optional[StringSpan]`, `alloc_spy == 0`) to dispatch `"h2"` vs. `"http/1.1"` without allocating a full `TlsConnectionInfo`.

```mojo
from std.testing import assert_equal, assert_true

from perno_tls import TlsConfig, TlsError


def main() raises:
    var cfg = TlsConfig()
    cfg.alpn_protocols.append(String("h2"))
    cfg.alpn_protocols.append(String("http/1.1"))
    cfg.alpn_required = True
    cfg.validate()
    assert_equal(len(cfg.alpn_protocols), 2)

    # Empty ALPN protocol identifiers are rejected eagerly
    var bad = TlsConfig()
    bad.alpn_protocols.append(String(""))
    var rejected = False
    try:
        bad.validate()
    except err:
        rejected = err == TlsError.INVALID_CONFIG
    assert_true(rejected)
```

---

## 2. Multi-Domain SNI & Wait-Free Atomic Hot Reload

`TlsServerConfig.sni_entries` (`List[SniEntry]`) — or `TlsServerConfig.from_resolver(StaticCertResolver(...))` — maps exact hostnames (`"api.example.com"`) and single-label wildcards (`"*.example.com"`, per RFC 6125) to per-domain `CertKeyPair`, optional per-domain `alpn_protocols`, and optional `OcspResponse`:

- **Wait-free readers**: `TlsAcceptor.accept(...)` acquires an atomic-refcounted `AcceptorSnapshotGuard` without ever taking the reload `SpinLock`.
- **Synchronous SNI callback & `strict_sni`**: `_sni_servername_cb` reads the pinned immutable `SniTableSnapshot` with zero allocations, zero locks, and zero exceptions. Set `strict_sni=True` to reject **both** unknown hostnames and missing SNI extensions with `SSL_AD_UNRECOGNIZED_NAME`.
- **Shared live atomic hot reload & wait-free counters**: `TlsAcceptor.copy()` shares the same refcounted `_AcceptorBox`, so calling `acceptor.reload(new_server_config)` on one handle updates every shard's listener live. `reload()` builds the new `SniTableSnapshot` completely off-lock, atomically swaps the pointer under `perno.spi.SpinLock`, drains in-progress acquires, and releases the old snapshot once active connections close. Observability scrapers can poll wait-free `acceptor.reload_count()` and `acceptor.ticket_rotation_count()` (`UInt64`, zero hot-path instructions) across any `TlsAcceptor.copy()`.
- **Preserved ticket keys**: `TlsAcceptor.reload(...)` preserves the active `TicketKeyRing` so in-flight client session tickets continue resuming seamlessly across certificate rotations.

```mojo
from perno_tls import (
    CertKeyPair,
    OcspResponse,
    SniEntry,
    StaticCertResolver,
    TlsAcceptor,
    TlsServerConfig,
)


def reload_multi_domain_acceptor(
    acceptor: TlsAcceptor,
    default_cert: CertKeyPair,
    wildcard_cert: CertKeyPair,
    ocsp_der: Span[UInt8, _],
) raises:
    # Option A: SniEntry list (supports per-domain OCSP staples & ALPN overrides)
    var staple = OcspResponse.from_der_bytes(ocsp_der)
    var entries = List[SniEntry]()
    entries.append(
        SniEntry(
            "*.example.com",
            wildcard_cert.copy(),
            ocsp_response=Optional(staple^),
        )
    )
    var next_cfg = TlsServerConfig(
        default_cert.copy(),
        sni_entries=entries^,
        strict_sni=False,
    )
    next_cfg.tls_config.alpn_protocols.append(String("h2"))
    next_cfg.tls_config.alpn_protocols.append(String("http/1.1"))
    acceptor.reload(next_cfg^)

    # Option B: declarative StaticCertResolver -> TlsServerConfig.from_resolver(...)
    var resolver = StaticCertResolver(default_cert.copy())
    resolver.add_entry("*.example.com", wildcard_cert.copy())
    var res_cfg = TlsServerConfig.from_resolver(resolver, strict_sni=True)
    acceptor.reload(res_cfg^)


def main():
    pass
```

---

## 3. Stateless Session Ticket Rotation (`TicketKey` / `TicketKeyRing`)

`TicketKey` holds an 80-byte `[name(16) || aes_256(32) || hmac_sha256(32)]` key (`TicketKey.generate()` or `TicketKey.from_bytes(...)`), zeroes its fields via `perno.spi.secure_zero` on `__deinit__`, and compares 16-byte key names in constant time via `perno.spi.constant_time_eq`. Server contexts also set `SSL_SESS_CACHE_OFF` to avoid OpenSSL's redundant stateful server-side cache when stateless tickets are active. `TlsAcceptor.rotate_ticket_keys(new_primary)` or `acceptor.rotate_ticket_keys_random()` promotes a new primary encryption key while retaining up to 4 previous decryption keys (returning `2` from OpenSSL's EVP ticket callback so clients automatically renew tickets under the new primary key):

```mojo
from std.collections import Array
from std.testing import assert_equal, assert_true

from perno_tls import TicketKey, TlsError
from perno_tls.spi import OpenSsl3Backend, TicketKeyRing


def main() raises:
    var backend = OpenSsl3Backend.shared()
    var ring = TicketKeyRing(backend)
    assert_equal(ring.total_keys(), 1)

    var k_gen = TicketKey.generate()
    ring.rotate(k_gen^)
    assert_equal(ring.total_keys(), 2)

    var raw = Array[UInt8, 80](fill=UInt8(0x42))
    var k2 = TicketKey.from_bytes(Span(raw))
    ring.rotate(k2^)
    assert_equal(ring.total_keys(), 3)

    ring.rotate_random()
    assert_equal(ring.total_keys(), 4)

    # Wrong key lengths fail cleanly
    var short_buf = Array[UInt8, 16](fill=UInt8(0))
    var bad = False
    try:
        _ = TicketKey.from_bytes(Span(short_buf))
    except err:
        bad = err == TlsError.INVALID_CONFIG
    assert_true(bad)
```

---

## 4. Mutual TLS (`ClientAuthMode`) & Peer Cert Inspection

Enable mTLS on the server by setting `client_auth` to `ClientAuthMode.OPTIONAL` or `ClientAuthMode.REQUIRED` alongside `client_ca_store`:

- Missing `client_ca_store` when `client_auth != NONE` is rejected immediately with `TlsError.TRUST_STORE_EMPTY`.
- On completion, `stream.connection_info()` exposes `peer_verified`, `peer_cert_der`, the full deduplicated `peer_cert_chain_der` (leaf + intermediates), and RFC 4514 `peer_subject` and `peer_issuer` DNs (via `X509_NAME_print_ex`).

```mojo
from std.testing import assert_true

from perno_tls import CertKeyPair, ClientAuthMode, TlsAcceptor, TlsError, TlsServerConfig


def require_mtls_validation(cert: CertKeyPair) raises:
    var cfg = TlsServerConfig(
        cert.copy(),
        client_auth=ClientAuthMode.REQUIRED,
        client_ca_store=None,
    )
    var rejected = False
    try:
        _ = TlsAcceptor(cfg^)
    except err:
        rejected = err == TlsError.TRUST_STORE_EMPTY
    assert_true(rejected)


def main():
    pass
```

---

## 5. Server OCSP Stapling (`OcspResponse`)

Attach caller-supplied DER bytes to `TlsServerConfig.ocsp_response` or per-domain `SniEntry.ocsp_response`. `perno-tls` performs zero background OCSP network fetching; `_ocsp_status_cb` copies the immutable DER bytes into `CRYPTO_malloc` memory when requested by the client.

```mojo
from std.collections import Array
from std.testing import assert_equal, assert_false

from perno_tls import OcspResponse


def main() raises:
    var der = Array[UInt8, 4](fill=UInt8(0x30))
    var resp = OcspResponse.from_der_bytes(Span(der))
    assert_false(resp.is_empty())
    assert_equal(resp.len(), 4)
```

---

## 6. Bounded Client `SessionCache` (`SHARED` vs. `SHARD_LOCAL`)

`TlsConnector` maintains a bounded LRU + TTL cache keyed by `(host_or_sni, port, alpn_csv)` using monotonic `io.io_now_ns()` (refreshed before every handshake step, read, and `probe_idle_healthy` so late TLS 1.3 `NewSessionTicket` messages on long-idle connections get their full TTL):

- **TSan-safe DER serialization**: Sessions are serialized via `i2d_SSL_SESSION` before locking and deserialized into fresh, unshared `SSL_SESSION*` handles via `d2i_SSL_SESSION` after unlocking, eliminating cross-thread OpenSSL `SSL_SESSION`/`peer_chain` mutation and refcount races while keeping all OpenSSL calls outside the lock.
- **`SessionCacheMode.SHARED` (default)**: Protects LRU metadata + DER copy under `perno.spi.SpinLock` (never held across OpenSSL calls or I/O).
- **`SessionCacheMode.SHARD_LOCAL` (`connector.with_shard_local_cache()`)**: Clones the connector with a lock-free per-shard `SessionCache` for maximum multi-core throughput.

```mojo
from std.testing import assert_equal, assert_true

from perno import Duration
from perno_tls import (
    SessionCacheConfig,
    SessionCacheMode,
    TlsClientConfig,
    TlsConnector,
)


def main() raises:
    var cfg = TlsClientConfig(
        session_cache=SessionCacheConfig(
            max_entries=128,
            ttl=Duration.secs(60),
            mode=SessionCacheMode.SHARED,
        )
    )
    var shared_conn = TlsConnector(cfg^)
    var shard_conn = shared_conn.with_shard_local_cache()
    assert_equal(shared_conn.cache_len(), 0)
    assert_equal(shard_conn.cache_len(), 0)
    shard_conn.clear_cache()
    assert_true(True)
```
