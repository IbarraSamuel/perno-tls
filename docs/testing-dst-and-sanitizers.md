# Testing, Deterministic Simulation (`SimProactor`) & Sanitizers

`perno-tls` applies the same deterministic verification gates as `perno`: `SimProactor` DST, live OpenSSL 3.x CLI interop, `alloc_spy == 0` steady-state checks, AddressSanitizer/UBSan/LeakSanitizer, ThreadSanitizer, Docker seccomp `epoll` (`LD-3`), compile-fail guards, and `.mojoc` consumer tests.

> **Related Guides:** [Getting Started](getting-started.md) · [Security & Trust Store](security-and-trust.md) · [Architecture & I/O](architecture-and-io.md) · [Troubleshooting](troubleshooting.md)

---

## 1. Deterministic Simulation Testing (`SimProactor` + `perno.sim_run`)

Every TLS operation runs over `perno`'s `Io` trait. When executing on `SimProactor` via `perno.sim_run(...)`:

1. `_tls_wall_now_secs(io)` reads `SimProactor.wall_now_ns() // 1_000_000_000` and passes it to `X509_VERIFY_PARAM_set_time` before every handshake.
2. Providing an explicit `RootCertStore` skips `SSL_CTX_set_default_verify_paths()` and all host filesystem probes, making certificate verification 100% hermetic.
3. `SessionCache` expiration uses `io.io_now_ns()`, allowing simulated multi-minute TTL expiry in `< 1 ms` wall time.
4. `sim_run` automatically asserts zero leaked FDs (`open_fds == 0`) and zero memory leaks (`zero_leaks == True`).

```mojo
from std.testing import assert_equal, assert_true

from perno import Duration, FiberIo, SockAddr, TcpListener, TcpStream, sim_run
from perno.proactor import SimProactor
from perno_tls.spi import TlsClockHook


def main() raises:
    # Deterministic virtual clock hook for Tier-2 Sans-I/O & DST tests
    var fixed = TlsClockHook.fixed(1_700_000_000)
    assert_equal(fixed.now_unix_secs(), 1_700_000_000)

    def _sim_step(mut io: FiberIo[SimProactor]) raises -> Int:
        io.sleep(Duration.secs(10))
        with TcpListener.bind(io, SockAddr.loopback(0)).closing(io) as srv:
            var addr = srv.local_addr()
            with TcpStream.connect(io, addr).closing(io) as cli:
                _ = cli.send_all(io, "ok")
                with srv.accept(io).closing(io) as conn:
                    var buf = List[UInt8](length=2, fill=UInt8(0))
                    conn.recv_exact(io, Span(buf))
                    return len(buf)

    var res = sim_run(_sim_step, seed=UInt64(42))
    assert_equal(res.value, 2)
    assert_true(res.zero_leaks)
    assert_equal(res.open_fds, 0)
    assert_true(res.virtual_now_ns >= Duration.secs(10).as_ns())
```

---

## 2. `alloc_spy == 0` Steady-State Gate

In default BIO mode (`BIO_new_bio_pair` preallocated rings + `BIO_nread0`/`BIO_nwrite0` + stack `Array[iovec, 16]` for `write_chain`), post-handshake `read`, `write`, `write_all`, `write_chain`, and `TlsReadHalf`/`TlsWriteHalf` I/O perform **zero heap allocations**.

```bash
pixi run test-alloc-spy
```

Under `PERNO_REQUIRE_ALLOC_SPY=1`, `tests/support/alloc_spy.c` (`DYLD_INSERT_LIBRARIES` on macOS, `LD_PRELOAD` on Linux) intercepts `malloc`/`calloc`/`realloc`/`free` and fails immediately if any hot-path allocation occurs.

---

## 3. AddressSanitizer, LeakSanitizer & ThreadSanitizer

```bash
# AddressSanitizer + UBSan (plus detect_leaks=1 on Linux for test_sanitizers_lifecycle.mojo)
pixi run test-asan

# ThreadSanitizer (multi-shard TlsAcceptor hot reload, SessionCache, split halves)
pixi run test-tsan
```

`OpenSsl3Backend` wraps `OpenSslLib` in `ArcPointer[OpenSslLib]` so every `SSL*`, `BIO*`, `SSL_CTX*`, `X509*`, `EVP_PKEY*`, and `SSL_SESSION*` is freed **before** `OSSL_LIB_CTX_free` and `dlclose()`, ensuring zero leaks under Linux LSan and zero UAFs under ASan.

---

## 4. Live OpenSSL 3.x Interop, Docker Seccomp `epoll` & Packaging Gates

```bash
pixi run test-interop       # Live OpenSSL 3.x s_client / s_server interop
pixi run test-compile-fail  # Linear Closing*, handle escape, Copyable & Tier-1 guards
pixi run test-cross         # Cross-target LLVM/ASM IR verification
pixi run test-docs          # Compile all fenced mojo blocks in docs/*.md with --Werror
pixi run test-prelude       # Enforce <= 45 Tier-1 exports and zero SPI leaks
pixi run test-mojoc         # Isolated precompiled .mojoc consumer + alloc_spy == 0
pixi run test-pixi-build    # Fresh temp pixi-build-mojo consumer workspace
```

Under Docker seccomp containers where `io_uring_setup` returns `EPERM` (`LD-3`), setting `PERNO_ALLOW_EPOLL_FALLBACK=1` runs the full `TlsStream`, split, and OpenSSL interop suites cleanly over `perno`'s `EpollProactor`.
