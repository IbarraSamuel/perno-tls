# Getting Started with Perno-TLS

**Perno-TLS** (`perno_tls`) brings hardened, zero-allocation TLS 1.2 and 1.3 to [`perno`](https://github.com/IbarraSamuel/perno) using **OpenSSL 3.x** (`openssl >=3.0,<4`) and pure-memory BIO pairs.

> **Related Guides:** [README](../README.md) · [Security & Trust Store](security-and-trust.md) · [Architecture & I/O](architecture-and-io.md) · [Server Features & Reload](server-features-and-reload.md) · [Testing, DST & Sanitizers](testing-dst-and-sanitizers.md) · [Benchmarks](benchmarks.md) · [Troubleshooting](troubleshooting.md) · [Compatibility & Packaging](compatibility.md)

---

## 1. Installation & Three-Tier API

Add `perno-tls` to your `pixi.toml` using [Mojo Forge](https://prefix.dev/mojo-forge):

```toml
[workspace]
name = "my-tls-app"
version = "0.2.0"
channels = ["https://prefix.dev/max", "https://prefix.dev/mojo-forge", "https://prefix.dev/conda-forge"]
platforms = ["osx-arm64", "linux-64", "linux-aarch64"]

[dependencies]
mojo = "==1.3.0"
perno-tls = ">=1.3.3,<1.4"
```

`pixi install` downloads prebuilt `perno_tls.mojoc` and `perno.mojoc` from Mojo Forge, links `openssl >=3.0,<4` and `ca-certificates`, and lets you run `pixi run mojo run --Werror main.mojo` with zero `-I` flags.

`perno-tls` exports three stability tiers (see [`docs/compatibility.md`](compatibility.md)):

- **`perno_tls` (Tier 1)**: Curated application prelude (`TlsAcceptor`, `TlsConnector`, `TlsListener`, `TlsIncoming`, `TlsStream`, `ClosingTlsStream`, `TlsReadHalf`, `TlsWriteHalf`, `MaybeTlsStream`, `ClosingMaybeTlsStream`, `TlsConnectionInfo`, `CertKeyPair`, `RootCertStore`, `OcspResponse`, `SniEntry`, `StaticCertResolver`, `TlsConfig`, `TlsServerConfig`, `TlsClientConfig`, `TicketKey`, `TlsError`, `TlsErrorContext`).
- **`perno_tls.spi` (Tier 2)**: Sans-I/O & systems programming interface (`TlsSession`, `BioPair`, `TlsIoStep`, `TlsClockHook`, `TlsBackend`, `OpenSsl3Backend`, `OpenSslLib`, `SessionCache`, `TicketKeyRing`, `SniTableSnapshot`, `ServerSnapshotController`).
- **`perno_tls.experimental` (Tier 3)**: Diagnostic previews (`OpenSslVersionInfo`, `probe_openssl_version_info`, `TlsRuntimeStats`).

---

## 2. Verifying OpenSSL 3.x Runtime Availability

`perno-tls` strictly loads versioned OpenSSL 3.x SONAMEs (`libssl.3.dylib` / `libcrypto.3.dylib` on macOS, `libssl.so.3` / `libcrypto.so.3` on Linux) and rejects Apple LibreSSL or OpenSSL 1.1:

```mojo
from std.testing import assert_equal, assert_true

from perno_tls.experimental import OpenSslVersionInfo, probe_openssl_version_info


def main() raises:
    var info = probe_openssl_version_info()
    assert_equal(info.major, UInt32(3))
    assert_equal(info.backend_name, "openssl3")
    assert_true(info.ssl_path.byte_length() > 0)
    print(info)
```

---

## 3. Configuring `TlsAcceptor` & `TlsConnector`

`TlsAcceptor` (server) and `TlsConnector` (client) are `Send + Copyable + Sync` handles backed by atomic refcounting, so you can share them across all `Runtime` P-core shards (`TlsAcceptor.copy()` shares the same live `.reload()` / ticket rotation state across every shard):

```mojo
from perno import Duration
from perno_tls import (
    CertKeyPair,
    RootCertStore,
    SessionCacheConfig,
    SessionCacheMode,
    TlsAcceptor,
    TlsClientConfig,
    TlsConfig,
    TlsConnector,
    TlsProtocolPreset,
    TlsServerConfig,
    TlsVerifyMode,
)


def build_server_acceptor(
    cert_pem: StringSpan, key_pem: StringSpan
) raises -> TlsAcceptor:
    var pair = CertKeyPair.from_pem_bytes(
        cert_pem.as_bytes(), key_pem.as_bytes()
    )
    var tls_cfg = TlsConfig(preset=TlsProtocolPreset.DEFAULT)
    tls_cfg.alpn_protocols.append(String("h2"))
    tls_cfg.alpn_protocols.append(String("http/1.1"))
    var srv_cfg = TlsServerConfig(pair^, tls_config=tls_cfg^)
    return TlsAcceptor(srv_cfg^)


def build_client_connector(ca_pem: StringSpan) raises -> TlsConnector:
    var roots = RootCertStore.empty()
    _ = roots.add_pem_bytes(ca_pem.as_bytes())
    var tls_cfg = TlsConfig()
    tls_cfg.alpn_protocols.append(String("h2"))
    var cli_cfg = TlsClientConfig(
        verify_mode=TlsVerifyMode.FULL,
        root_store=Optional(roots^),
        session_cache=SessionCacheConfig(
            max_entries=256,
            ttl=Duration.secs(300),
            mode=SessionCacheMode.SHARED,
        ),
        tls_config=tls_cfg^,
    )
    return TlsConnector(cli_cfg^)


def main() raises:
    # Use system CA trust store by default when `root_store=None`
    var default_client = TlsConnector()
    _ = default_client^
```

---

## 4. Linear `ClosingTlsStream` & Off-Accept-Loop `TlsListener`

`TlsListener.bind(io, addr, acceptor)` pairs a `TcpListener` with a `TlsAcceptor`. Calling `accept_incoming(io)` accepts the TCP socket and peer address without stalling the accept loop on the TLS handshake, returning a linear-friendly `TlsIncoming` ready to hand off to a worker fiber.

> **Fiber Stack Sizing for TLS Workers:** `perno` defaults spawned fiber stacks to **64 KiB** (`65536` bytes), whereas OpenSSL 3.x X.509 certificate verification and handshake call frames (plus `perno-tls`'s cold-path 16 KiB stack coalescing buffer when `write_chain`/`write_vectored` packs multiple small segments) can exceed 64 KiB under real certificate chains, mTLS, or `-O0` debug builds. Always pass **`usable_stack_bytes=262144` (256 KiB)** when spawning fibers that perform TLS handshakes or TLS I/O (e.g., `grp.spawn(io, _worker, usable_stack_bytes=262144)` or `grp[].spawn(io, arg^, _worker, usable_stack_bytes=262144)` — see [`examples/tls_echo.mojo`](../examples/tls_echo.mojo)).

```mojo
from std.collections import Array
from std.testing import assert_equal

from perno import Duration, FiberIo, IoGroup, SockAddr
from perno_tls import (
    TlsAcceptor,
    TlsConnector,
    TlsListener,
)


def run_tls_echo[
    I_Unused: Int = 0
](
    mut io: FiberIo[],
    acceptor: TlsAcceptor,
    connector: TlsConnector,
) raises -> Int:
    with TlsListener.bind(
        io,
        SockAddr.loopback(0),
        acceptor,
        handshake_timeout=Optional(Duration.secs(5)),
    ).closing(io) as listener:
        var addr = listener.local_addr()
        var grp = IoGroup.for_io(io)
        var echoed = 0

        def _worker(mut sio: FiberIo[]) raises {var listener, mut echoed}:
            var incoming, _ = listener.accept_incoming(sio)
            with incoming^.handshake_closing(sio) as conn:
                var buf = Array[UInt8, 64](fill=UInt8(0))
                var n = conn.read(sio, Span(buf))
                if n > 0:
                    conn.write_all(sio, Span(buf)[0:n])
                    echoed += n

        grp.spawn(io, _worker, usable_stack_bytes=262144)

        var stream = connector.connect_addr(
            io, addr, "localhost", timeout=Optional(Duration.secs(5))
        )
        with stream^.closing(io) as client:
            # Zero-alloc metadata inspection (alloc_spy == 0) + decoupled steady-state io_timeout=None
            _ = client.selected_alpn()
            client.write_all(io, "hello-tls".as_bytes())
            var reply = Array[UInt8, 9](fill=UInt8(0))
            var got = client.read_with(
                io, Span(reply), timeout=Optional(Duration.secs(5))
            )
            assert_equal(got, 9)

        grp^.wait_all_raising(io)
        return echoed


def main():
    pass
```

---

## 5. Deterministic Simulation (`perno.sim_run`) Preview

Because `TlsStream[S]`, `MaybeTlsStream[S]`, and `TlsListener` are generic over `I: Io` and use `io.io_wall_now_ns()` -> `X509_VERIFY_PARAM_set_time`, `io.io_now_ns()` for `SessionCache` TTLs, and `io.io_try_recv` for `probe_idle_healthy(io)`, the exact same TLS protocol code runs deterministically under `perno.sim_run(...)` with zero OS trust-store probes when `RootCertStore` is provided. See **[Testing, DST & Sanitizers](testing-dst-and-sanitizers.md)** for full runnable DST examples.
