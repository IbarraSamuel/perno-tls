# Troubleshooting & Compiler-Error Cookbook

`perno-tls` catches resource leaks, dangling stream handles, accidental stream copies, and Tier-1/Tier-2 boundary violations at **compile time**, and maps OpenSSL 3.x runtime errors cleanly into `TlsError` and `TlsErrorContext`.

Every compile-time recipe below maps to `tests/compile_fail/` (`pixi run test-compile-fail`).

> **Related Guides:** [Getting Started](getting-started.md) · [Security & Trust Store](security-and-trust.md) · [Architecture & I/O](architecture-and-io.md) · [Compatibility](compatibility.md)

---

## 1. Dropping a Linear `ClosingTlsStream` (`not Deinitable`)

- **Fixture:** `tests/compile_fail/fail_drop_closing_tls_stream.mojo`
- **Compiler diagnostics:** `abandoned without being explicitly destroyed` / `ClosingTlsStream must be consumed`
- **Cause:** `ClosingTlsStream` is linear (`not Deinitable`) so TLS `close_notify` and FD close can never be silently skipped.

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno import TcpStream
from perno.spi import Io
from perno_tls import ClosingTlsStream


def _bad[
    io_origin: MutOrigin, I: Io
](var g: ClosingTlsStream[io_origin=io_origin, S=TcpStream, I=I]):
    pass


def main():
    pass
```

**Fixed:** Consume `ClosingTlsStream` via `with stream^.closing(io) as s:`, `.close()`, or `.abort()`:

```mojo
from perno import TcpStream
from perno.spi import Io
from perno_tls import ClosingTlsStream


def _good[
    io_origin: MutOrigin, I: Io
](var g: ClosingTlsStream[io_origin=io_origin, S=TcpStream, I=I]) raises:
    g^.close()


def main():
    pass
```

---

## 2. Raising Over an Unconsumed `ClosingTlsStream`

- **Fixture:** `tests/compile_fail/fail_raise_over_closing_tls_stream.mojo`
- **Compiler diagnostics:** `abandoned without being explicitly destroyed` / `value was not consumed when an error is thrown`
- **Cause:** Calling a `raises` function between `stream^.closing(io)` and `.close()` leaves an unhandled unwind path.

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno import TcpStream
from perno.spi import Io
from perno_tls import ClosingTlsStream


def _may_raise() raises:
    raise Error("boom")


def _bad[
    io_origin: MutOrigin, I: Io
](var g: ClosingTlsStream[io_origin=io_origin, S=TcpStream, I=I]) raises:
    _may_raise()
    g^.close()


def main():
    pass
```

**Fixed:** Always use a `with` statement so `__exit__` runs automatically on unwind:

```mojo
from perno import TcpStream
from perno.spi import Io
from perno_tls import ClosingTlsStream


def _may_raise() raises:
    raise Error("boom")


def _good[
    io_origin: MutOrigin, I: Io
](var g: ClosingTlsStream[io_origin=io_origin, S=TcpStream, I=I]) raises:
    with g^ as _:
        _may_raise()


def main():
    pass
```

---

## 3. Dropping `ClosingMaybeTlsStream` or `ClosingTlsListener`

- **Fixtures:** `fail_drop_closing_maybe_tls_stream.mojo`, `fail_drop_closing_tls_listener.mojo`
- **Compiler diagnostics:** `abandoned without being explicitly destroyed` / `ClosingMaybeTlsStream` / `ClosingTlsListener`

**Broken (`ClosingMaybeTlsStream`):**
<!-- doc-test: compile-fail -->
```mojo
from perno import TcpStream
from perno.spi import Io
from perno_tls import ClosingMaybeTlsStream


def _bad[
    io_origin: MutOrigin, I: Io
](var g: ClosingMaybeTlsStream[io_origin=io_origin, S=TcpStream, I=I]):
    pass


def main():
    pass
```

**Broken (`ClosingTlsListener`):**
<!-- doc-test: compile-fail -->
```mojo
from perno.spi import Io
from perno_tls import ClosingTlsListener


def _bad[
    io_origin: MutOrigin, I: Io
](var g: ClosingTlsListener[io_origin=io_origin, I=I]):
    pass


def main():
    pass
```

**Fixed:** Use `with stream^.closing(io) as s:` / `with listener^.closing(io) as l:` or explicit `.close()`:

```mojo
from perno import TcpStream
from perno.spi import Io
from perno_tls import ClosingMaybeTlsStream, ClosingTlsListener


def _good[
    io_origin: MutOrigin, I: Io
](
    var ms: ClosingMaybeTlsStream[io_origin=io_origin, S=TcpStream, I=I],
    var l: ClosingTlsListener[io_origin=io_origin, I=I],
) raises:
    with ms^ as _:
        with l^ as _:
            pass


def main():
    pass
```

---

## 4. Dropping `ClosingTlsReadHalf` or `ClosingTlsWriteHalf`

- **Fixtures:** `fail_drop_closing_tls_read_half.mojo`, `fail_drop_closing_tls_write_half.mojo`
- **Compiler diagnostics:** `abandoned without being explicitly destroyed` / `ClosingTlsReadHalf` / `ClosingTlsWriteHalf`

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno.spi import OwnedReadHalf, OwnedWriteHalf
from perno.spi import Io
from perno_tls import ClosingTlsReadHalf


def _bad[
    io_origin: MutOrigin, I: Io
](
    var g: ClosingTlsReadHalf[
        io_origin=io_origin, R=OwnedReadHalf, W=OwnedWriteHalf, I=I
    ]
):
    pass


def main():
    pass
```

**Fixed:** Consume split guards via `with read_half^.closing(io) as r:` or `.close()`:

```mojo
from perno.spi import OwnedReadHalf, OwnedWriteHalf
from perno.spi import Io
from perno_tls import ClosingTlsReadHalf, ClosingTlsWriteHalf


def _good[
    io_origin: MutOrigin, I: Io
](
    var r: ClosingTlsReadHalf[
        io_origin=io_origin, R=OwnedReadHalf, W=OwnedWriteHalf, I=I
    ],
    var w: ClosingTlsWriteHalf[
        io_origin=io_origin, R=OwnedReadHalf, W=OwnedWriteHalf, I=I
    ],
) raises:
    with r^ as _:
        with w^ as _:
            pass


def main():
    pass
```

---

## 5. Escaping `TlsStreamHandle` Past `ClosingTlsStream`

- **Fixture:** `tests/compile_fail/fail_escape_tls_stream_handle.mojo`
- **Compiler diagnostics:** `cannot be consumed` / `used later`
- **Cause:** `TlsStreamHandle` borrows `ClosingTlsStream.stream` by `MutOrigin`; keeping it alive after `.close()` or `__exit__` is rejected statically.

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno import TcpStream
from perno.spi import Io
from perno_tls import ClosingTlsStream


def _bad[
    io_origin: MutOrigin, I: Io
](var g: ClosingTlsStream[io_origin=io_origin, S=TcpStream, I=I]) raises:
    var h = g.__enter__()
    g^.close()
    _ = h


def main():
    pass
```

**Fixed:** Use the handle strictly inside the `with` block:

```mojo
from perno import TcpStream
from perno.spi import Io
from perno_tls import ClosingTlsStream


def _good[
    io_origin: MutOrigin, I: Io
](var g: ClosingTlsStream[io_origin=io_origin, S=TcpStream, I=I]) raises:
    with g^ as h:
        _ = h.is_poisoned()


def main():
    pass
```

---

## 6. Copying Move-Only `TlsStream` or `TlsIncoming`

- **Fixtures:** `fail_non_copyable_tls_stream.mojo`, `fail_non_copyable_tls_incoming.mojo`
- **Compiler diagnostics:** `TlsStream` / `TlsIncoming` does not implement `Copyable`
- **Cause:** Active TLS connections and accepted sockets have unique linear ownership; only `TlsAcceptor` and `TlsConnector` are `Copyable`.

**Broken (`TlsStream`):**
<!-- doc-test: compile-fail -->
```mojo
from perno import TcpStream
from perno_tls import TlsStream


def _bad(s: TlsStream[TcpStream]) -> TlsStream[TcpStream]:
    return s.copy()


def main():
    pass
```

**Broken (`TlsIncoming`):**
<!-- doc-test: compile-fail -->
```mojo
from perno_tls import TlsIncoming


def _bad(inc: TlsIncoming) -> TlsIncoming:
    return inc.copy()


def main():
    pass
```

**Fixed:** Transfer ownership with `^` (`move`) instead of `.copy()`.

---

## 7. Importing Tier-2 SPI Internals from Tier-1 `perno_tls`

- **Fixture:** `tests/compile_fail/fail_tier1_no_spi_leak.mojo`
- **Compiler diagnostic:** `TlsSession` not found in `perno_tls`
- **Cause:** `perno_tls` exports only the curated Tier-1 prelude (`<= 45` symbols).

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno_tls import TlsSession


def main():
    _ = TlsSession
```

**Fixed:** Import Sans-I/O and backend internals from `perno_tls.spi`:

```mojo
from std.testing import assert_equal

from perno_tls.spi import OpenSsl3Backend, TlsIoStep


def main() raises:
    var backend = OpenSsl3Backend()
    assert_equal(backend.version_major(), UInt32(3))
    _ = TlsIoStep.DONE
```

---

## 8. Passing an Immutable `Span` to `TlsStream.read`

- **Cause:** `TlsStream.read(io, buf)` requires `Span[mut=True, UInt8, _]` (`MutSpan[UInt8, _]`).

**Broken:**
<!-- doc-test: compile-fail -->
```mojo
from perno import TcpStream
from perno.spi import Io
from perno_tls import TlsStream


def _bad[I: Io](mut io: I, mut s: TlsStream[TcpStream]) raises -> Int:
    var ro = StaticString("immutable").as_bytes()
    return s.read(io, ro)


def main():
    pass
```

**Fixed:** Allocate a mutable `Array` or `List` and pass `Span(buf)`:

```mojo
from std.collections import Array

from perno import TcpStream
from perno.spi import Io
from perno_tls import TlsStream


def _good[I: Io](mut io: I, mut s: TlsStream[TcpStream]) raises -> Int:
    var buf = Array[UInt8, 64](fill=UInt8(0))
    return s.read(io, Span(buf))


def main():
    pass
```

---

## 9. Runtime OpenSSL & TLS Diagnostics

| Error / Symptom | Root Cause | Resolution |
| :--- | :--- | :--- |
| **`TlsError.BACKEND_UNAVAILABLE`** | `libssl.3.dylib`/`libcrypto.3.dylib` (macOS) or `libssl.so.3`/`libcrypto.so.3` (Linux) not found, or `OPENSSL_version_major() != 3` (e.g., Apple LibreSSL or Homebrew OpenSSL 4.x). | Run inside `pixi run` (which installs `openssl >=3.0,<4` under `$CONDA_PREFIX/lib`) and check `probe_openssl_version_info()`. |
| **`TlsError.TRUST_STORE_EMPTY`** | System CA store has 0 certificates, an empty `RootCertStore` was passed, or `ClientAuthMode != NONE` was configured without `client_ca_store`. | Ensure `ca-certificates` is installed (`$CONDA_PREFIX/ssl/cert.pem`) or populate `RootCertStore` via `add_pem_bytes` / `add_pem_file`. |
| **`TlsError.UNEXPECTED_EOF` (`IoError.CONNABORTED`)** | Peer closed TCP without sending TLS `close_notify` (potential truncation attack). | Fix peer shutdown, or opt into `TlsConfig(ignore_unexpected_eof=True)` if interoperating with legacy peers. |
| **`TlsError.POISONED` (`IoError.CONNABORTED`)** | A `StopToken`, timeout, or transport write error interrupted a handshake or write after partial ciphertext was flushed to `S`. | Do not reuse the stream; `ClosingTlsStream.__exit__` calls `abort()` automatically. |
| **`IoError.INVAL` / `CONNABORTED` from `into_split(io)`** | Called `into_split(io)` on an un-handshaked, closed, or poisoned stream. | `into_split(io)` automatically aborts/closes the underlying FD before raising (zero FD leak); split only after handshake completion on healthy streams. |
| **Stall after calling `abort_sync()` on live shard** | `abort_sync()` calls raw POSIX `close(fd)` without clearing the proactor's `ReadinessAdapter` state, so a subsequent socket reusing that FD number won't be re-armed in `kqueue`/`epoll`. | Use `abort_sync()` **only** in emergency post-runtime destructors when no `Io` handle exists; always call `.close(io)` or `.abort(io)` whenever `Io` is available. |
| **`IoError.EPOLL_FALLBACK_REQUIRED` (`-1001`)** | Running under Docker seccomp where `io_uring_setup` is blocked (`LD-3`). | Set `PERNO_ALLOW_EPOLL_FALLBACK=1` or configure `ProactorConfig(allow_epoll_fallback=True)`. |
| **Stack overflow / `SIGSEGV` inside spawned TLS fiber** | `perno` defaults spawned fiber stacks to **64 KiB**, which OpenSSL 3.x X.509/handshake call frames + `perno-tls`'s 16 KiB `write_chain` stack coalescing buffer can exhaust under multi-cert chains or `-O0` builds. | Pass `usable_stack_bytes=262144` (256 KiB) when spawning fibers that run TLS handshakes or `write_chain` (e.g., `grp[].spawn(io, arg^, _worker, usable_stack_bytes=262144)`). |
