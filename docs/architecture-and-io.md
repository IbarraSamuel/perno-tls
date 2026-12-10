# Architecture, Sans-I/O & Full-Duplex Stream I/O

`perno-tls` separates cryptographic state progression from OS/proactor I/O so both custom protocols (Tier-2 Sans-I/O `TlsSession`) and high-performance fiber servers (Layer-1 `TlsStream[S]` and `MaybeTlsStream[S]`) achieve **`alloc_spy == 0`** steady-state data transfer.

> **Related Guides:** [Getting Started](getting-started.md) · [Server Features & Reload](server-features-and-reload.md) · [Troubleshooting](troubleshooting.md) · [DESIGN.md](../DESIGN.md)

---

## 1. OpenSSL 3.x Dynamic Loading & Macro-Free `ctrl`

`OpenSslLib` (`perno_tls.spi`) resolves `libcrypto.3.dylib`/`libssl.3.dylib` (macOS) or `libcrypto.so.3`/`libssl.so.3` (Linux) via `OwnedDLHandle` (`$CONDA_PREFIX/lib` → `<exe_dir>/../lib` → bare SONAME), validates `OPENSSL_version_major() == 3`, caches every C-ABI symbol once during `__init__`, and allocates an isolated `OSSL_LIB_CTX`.

All OpenSSL macro APIs (`SSL_CTX_set_min_proto_version`, `SSL_set_tlsext_host_name`, `BIO_set_write_buf_size`, etc.) are implemented directly via exported `SSL_CTX_ctrl`, `SSL_CTX_callback_ctrl`, `SSL_ctrl`, and `BIO_ctrl` calls using verified OpenSSL 3.x numeric opcodes.

---

## 2. Tier-2 Sans-I/O: `TlsSession` & `BioPair` (`perno_tls.spi`)

`TlsSession` performs zero socket or file-descriptor I/O. It attaches a preallocated `BIO_new_bio_pair` (default **`32_768` bytes** per direction, minimum `18_432` bytes) and exposes zero-copy ring slices (`net_read_view` / `net_write_view`) backed by `BIO_nread0` / `BIO_nwrite0`:

```mojo
from std.testing import assert_equal, assert_true

from perno_tls import TlsConfig, TlsError
from perno_tls.spi import BioPair, OpenSsl3Backend, TlsIoStep


def main() raises:
    var backend = OpenSsl3Backend()
    var pair = BioPair(backend, TlsConfig.DEFAULT_BIO_BUF_SIZE)
    assert_equal(pair.net_pending(), 0)
    assert_true(pair.net_write_guarantee() >= TlsConfig.DEFAULT_BIO_BUF_SIZE)

    var wview = pair.net_write_view()
    assert_true(len(wview) > 0)
    wview[0] = UInt8(0x16)
    pair.net_write_commit(1)
    assert_equal(pair.net_pending(), 1)

    var rview = pair.net_read_view()
    assert_equal(len(rview), 1)
    assert_equal(rview[0], UInt8(0x16))
    pair.net_read_commit(1)
    assert_equal(pair.net_pending(), 0)

    var step = TlsIoStep.BYTES(16)
    assert_true(step.is_bytes())
    assert_equal(step.bytes_count(), 16)
    _ = TlsError.OK
```

Because `BIO_nread0` returns a contiguous slice up to the internal ring wraparound boundary, transport flushers loop `while session.net_pending() > 0:` (at most 2 iterations on wraparound) and commit each chunk immediately via `net_read_commit(n)`.

---

## 3. Layer-1 `TlsStream[S]`, `BufChain` Coalescing & Poisoning

`TlsStream[S: AsyncRead & AsyncWrite & Movable]` implements `AsyncRead`, `AsyncWrite`, `Movable`, and conditional `Deinitable where conforms_to(S, Deinitable)`:

- **Linear `ClosingTlsStream`**: Calling `stream^.closing(io)` yields a `not Deinitable` guard returning a zero-cost 8-byte `TlsStreamHandle` (`[]`-free forwarding: `s.read(...)`, `s.write_all(...)`, `s.write_chain(...)`, `s.connection_info()`).
- **`BufChain` coalescing (`write_chain`)**: Feeds up to 16 `iovec` segments per batch into `SSL_write` + `chain.advance(...)` followed by a single serialized `wbio -> S` flush.
- **Explicit poisoning on mid-write/mid-handshake cancellation**: If a `StopToken`, `Duration` timeout, or underlying transport error aborts an operation **after** partial ciphertext bytes have already been flushed to `S`, `session.poisoned = True` is set before raising. Subsequent operations fail fast with `TlsError.POISONED` (`IoError.CONNABORTED`), and `ClosingTlsStream.__exit__` skips `close_notify` and runs `abort()`.

---

## 4. Full-Duplex Split (`into_split(io)`) & `LocalMutex` Ordering

After handshake completion, call `tls_stream^.into_split(io)` on a `TlsStream[TcpStream]` (or any `S: SplittableStream`) to obtain concurrent `(TlsReadHalf, TlsWriteHalf)`:

- **No lock across `read_half` yields**: `TlsReadHalf.read_with` invokes synchronous `SSL_read` and checks whether `net_pending()` grew or `SSL_ERROR_WANT_WRITE` occurred. **Only** when `SSL_read` itself emits outbound control records (e.g., a TLS 1.3 `KeyUpdate` response or alert) does `TlsReadHalf` acquire `LocalMutex` to flush `wbio -> write_half`. When `SSL_ERROR_WANT_READ` occurs, `read_half.read` yields with **zero mutexes held**.
- **Strict record sequence order**: `TlsWriteHalf` acquires `LocalMutex` around `SSL_write` + `wbio -> write_half` flushes so application writes and `TlsReadHalf`-emitted control records never interleave out of sequence.
- **Linear lifecycle**: Both halves support `.closing(io)`, independent `last_tls_error()` / `last_error_context()`, symmetric `poisoned` propagation, `reunite(write_half)` back into `TlsStream[TcpStream]`, and deterministic `SSL*` / `BIO*` teardown when the final half closes.

---

## 5. `MaybeTlsStream[S]` (`perno-http` Bridge)

`MaybeTlsStream[S]` is a zero-vtable tagged union (`Plain(S) | Tls(TlsStream[S])`) keeping `size_of[MaybeTlsStream[TcpStream]]() < 512` bytes while forwarding `AsyncRead`, `AsyncWrite`, `AsyncWriteVectored`, `AsyncClose`, `write_chain`, `closing(io)`, `into_split(io)`, `reunite()`, `probe_idle_healthy(io)`, `abort_sync()`, `last_tls_error()`, and `connection_info()`:

```mojo
from std.sys import size_of
from std.testing import assert_false, assert_true

from perno import IoError, TcpStream
from perno.io.stream import MemStream
from perno_tls import MaybeTlsStream, TlsError


def main() raises:
    assert_true(size_of[MaybeTlsStream[TcpStream]]() < 512)

    var mem = MemStream(List[UInt8]())
    var plain = MaybeTlsStream[MemStream].plain(mem^)
    assert_false(plain.is_tls())
    assert_false(plain.is_poisoned())
    assert_true(plain.last_tls_error() == TlsError.OK)
    assert_true(plain.connection_info() is None)
    _ = IoError.OK
```

---

## 6. `LD-5` Synchronous Error Queue Draining & `TlsError`

OpenSSL stores errors in a thread-local queue (`ERR_get_error()`). Following `LD-5`, `perno-tls` synchronously drains the entire OpenSSL error queue on the executing thread before any async yield or return, stashing `(TlsError, ossl_err: UInt64, verify_code: Int32)` in a 16-byte inline `TlsLastError` slot with zero heap allocation:

```mojo
from std.testing import assert_equal, assert_true

from perno import IoError
from perno_tls import TlsError, TlsErrorCode


def main() raises:
    # Lossless perno.IoError round-trip
    var wrapped = TlsError.from_io_error(IoError.TIMED_OUT)
    assert_true(wrapped.is_io_error())
    assert_true(wrapped.to_io_error() == IoError.TIMED_OUT)

    # TLS-specific code -> IoError mapping
    assert_true(TlsError.UNEXPECTED_EOF.to_io_error() == IoError.CONNABORTED)
    assert_true(TlsError.HOSTNAME_MISMATCH.to_io_error() == IoError.PERM)
    assert_true(TlsError.TRUST_STORE_EMPTY.to_io_error() == IoError.IO)
    assert_equal(TlsError.POISONED.code, TlsErrorCode.POISONED)
```
