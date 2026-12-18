# `perno-tls` — Living Design & Architecture Specification (`DESIGN.md`)

> **Repository**: `/Users/samuel/coding/mojo/perno-tls` (`https://github.com/IbarraSamuel/perno-tls`)  
> **Mojo Baseline**: `Mojo 1.3.0 (421b1046)` (`==1.3.0`)  
> **Pinned Runtime**: [`perno`](https://github.com/IbarraSamuel/perno) (`0.2.0`, `d839428eb5e2684244b9b1ed4fa287af25576ca0`, Apache-2.0)  
> **TLS Backend**: OpenSSL 3.x (`openssl >=3.0,<4` + `ca-certificates`)  
> **Stability & Packaging Contract**: Three-tier API (`perno_tls`, `perno_tls.spi`, `perno_tls.experimental`, internal `perno_tls._compat`) — see [`COMPATIBILITY.md`](COMPATIBILITY.md)

---

## 1. Overall Architecture & Acyclic Module DAG

`perno-tls` bridges `perno`'s zero-allocation thread-per-core async I/O runtime and future HTTP/web frameworks (`perno-http`). Its design follows `perno`'s priority hierarchy (**Speed → Safety → Robustness → Ease of use**) and obeys a strict acyclic dependency DAG from FFI bindings up through Layer-1 streams and `perno-http` bridge abstractions:

| Layer | Module(s) | Responsibility |
| :---: | :--- | :--- |
| **0** | `perno_tls/_compat/`, `perno_tls/error.mojo` | Mojo `1.3.0` compiler/stdlib compat shim (`downcast`, `rebind_var`, `forget_deinit`, version constants); 4-byte `TrivialRegisterPassable` `TlsError`, 16-byte `TlsLastError`, cold `@inline(.never)` `TlsErrorContext`, `X509_V_ERR_*` mapping, synchronous `ERR_get_error()` drainer (`LD-5`). |
| **1** | `perno_tls/ffi/openssl3.mojo` | Versioned OpenSSL 3.x `OwnedDLHandle` SONAME loader, verified numeric `ctrl` opcodes & constants (zero C macros), one-time cached `thin abi("C")` function pointers (`OpenSslLib`, incl. `_ex` libctx key loaders & `i2d`/`d2i_SSL_SESSION`), `_pin_lib` ASAP guard, `OSSL_LIB_CTX_new`/`free`, process-once `CRYPTO_get_ex_new_index` slots. |
| **2** | `perno_tls/backend/{trait,openssl3}.mojo` | Internal `TlsBackend` trait + opaque handle types; `OpenSsl3Backend` holding `ArcPointer[OpenSslLib]` (with process-wide `OpenSsl3Backend.shared()` singleton) for deterministic teardown after all OpenSSL objects are freed. |
| **3** | `perno_tls/certs.mojo`, `perno_tls/config.mojo`, `perno_tls/tickets.mojo`, `perno_tls/session_cache.mojo` | In-memory & file `CertKeyPair` (`EVP_PKEY*` via `_ex` libctx APIs, `OPENSSL_cleanse` on temp buffers), hermetic/system `RootCertStore` (`SSL_CERT_FILE`/`SSL_CERT_DIR`), `OcspResponse`, `SniEntry`, `StaticCertResolver`, security policy defaults (`TlsConfig`, `TlsServerConfig` + `from_resolver`, `TlsClientConfig`), `TicketKey` (`generate()`/`from_bytes()`, `perno.spi.secure_zero` + constant-time `perno.spi.constant_time_eq`)/`TicketKeyRing`, DER-serialized bounded LRU+TTL client `SessionCache` (`perno.spi.SpinLock`). |
| **4** | `perno_tls/context.mojo` | `SSL_CTX` policy (`SSL_SESS_CACHE_OFF` on servers) & trust-store builders, hostname/IP verification (`SockAddr.is_ip_literal`), strictly synchronous non-throwing OpenSSL C callbacks (`_sni_servername_cb`, `_alpn_select_cb`, `_ocsp_status_cb`, `_keylog_cb`, `_ticket_key_evp_cb`, `_client_new_session_cb`), `SniTableSnapshot`, wait-free `ServerSnapshotController`. |
| **5** | `perno_tls/session.mojo` | Tier-2 Sans-I/O `TlsSession` + `BioPair` (`BIO_new_bio_pair`, `BIO_nread0`/`BIO_nread`, `BIO_nwrite0`/`BIO_nwrite`), `TlsIoStep`, RFC 4514 `TlsConnectionInfo` (incl. full deduplicated `peer_cert_chain_der`), monotonic `SessionCache` clock refresh, and unified `io.io_wall_now_ns()` DST clock hooks (`TlsClockHook`). |
| **6** | `perno_tls/stream.mojo` | Layer-1 `TlsStream[S: AsyncRead & AsyncWrite & Movable]` (`AsyncClose`, `AsyncWriteVectored`, conditional `SplittableStream` & `Deinitable`), `ClosingTlsStream` (`not Deinitable`) + `TlsStreamHandle`, 16 KiB `BufChain` coalescing + 2-iovec `writev` BIO ring wraparound, `probe_idle_healthy(io)`, `abort_sync()`, cancellation/poisoning semantics, and co-located slab-backed full-duplex `_TlsSplitCore`, `TlsReadHalf`, `TlsWriteHalf`, `ClosingTlsReadHalf`/`ClosingTlsWriteHalf`. |
| **7** | `perno_tls/acceptor.mojo`, `perno_tls/connector.mojo`, `perno_tls/listener.mojo`, `perno_tls/maybe_tls.mojo` | `perno-http` bridge: `Send + Copyable` `TlsAcceptor` (shared live `.reload()` across copies + wait-free cold-path `.reload_count()` / `.ticket_rotation_count()`) & `TlsConnector` (single-deadline `connect_addr`), `TlsListener` (`AsyncClose`)/`TlsIncoming`/`ClosingTlsListener`, zero-vtable tagged union `MaybeTlsStream[S]` (`Plain \| Tls`, true plaintext `writev`, `probe_idle_healthy(io)`, `abort_sync()`, `ClosingMaybeTlsStream`, split halves parity). |
| **8** | `perno_tls/__init__.mojo`, `perno_tls/spi/`, `perno_tls/experimental/` | Strict three-tier API facades (`perno_tls` 43-symbol Tier-1 prelude `<= 45`, re-exporting `perno.spi.SplittableStream`; `perno_tls.spi` Tier-2 SPI; `perno_tls.experimental` Tier-3 diagnostics). All `perno_tls/*.mojo` files import strictly from `perno`, `perno.spi`, and `perno.bytes` (zero internal `perno.*` imports or proactor bitcast ladders). |

---

## 2. Three-Tier API Surface

1. **Tier 1 (`perno_tls`)** — Curated application prelude (`43` symbols, strictly `<= 45` enforced by `pixi run test-prelude`): `TlsAcceptor`, `TlsConnector`, `TlsListener`, `TlsIncoming`, `TlsListenerHandle`, `ClosingTlsListener`, `TlsStream`, `TlsStreamHandle`, `ClosingTlsStream`, `TlsReadHalf`, `TlsWriteHalf`, `ClosingTlsReadHalf`, `ClosingTlsWriteHalf`, `SplittableStream`, `MaybeTlsStream`, `MaybeTlsStreamHandle`, `ClosingMaybeTlsStream`, `MaybeTlsReadHalf`, `MaybeTlsWriteHalf`, `ClosingMaybeTlsReadHalf`, `ClosingMaybeTlsWriteHalf`, `TlsConnectionInfo`, `CertKeyPair`, `RootCertStore`, `OcspResponse`, `SniEntry`, `CertResolver`, `StaticCertResolver`, `TlsConfig`, `TlsServerConfig`, `TlsClientConfig`, `TlsVersion`, `TlsProtocolPreset`, `ClientAuthMode`, `TlsVerifyMode`, `SessionCacheConfig`, `SessionCacheMode`, `KeylogCallbackFn`, `TicketKey`, `TlsError`, `TlsErrorCode`, `TlsErrorContext`, and `PERNO_TLS_VERSION`. Does **not** leak Tier-2 SPI types (`TlsSession`, `TlsBackend`, `OpenSsl3Backend`, `BioPair`, `OpenSslLib`, `SessionCache`, `SniTableSnapshot`, `TicketKeyRing`, `TlsClockHook`).
2. **Tier 2 (`perno_tls.spi`)** — Sans-I/O & systems interface exposing `TlsSession`, `BioPair`, `TlsIoStep`, `TlsClockHook`, `TlsBackend`, `OpenSsl3Backend`, `OpenSslLib`, `SessionCache`, `SessionCacheState`, `TicketKeyRing`, `TicketKeySnapshot`, `SniTableSnapshot`, `AcceptorSnapshotGuard`, `ServerSnapshotController`, `ClientSslCtxOwner`, `ClientSslCtxGuard`, `ClientSslExData`, `SslCtxExData`, `TlsLastError`, and `*HalfHandle` views.
3. **Tier 3 (`perno_tls.experimental`)** — Evolving diagnostics: `OpenSslVersionInfo`, `probe_openssl_version_info()`, and `TlsRuntimeStats` (zero-global opt-in counters).
4. **Internal (`perno_tls._compat`)** — Isolated Mojo `1.3.0` compiler/stdlib compatibility shims (`downcast`, `rebind_var`, `forget_deinit`, `optimization_level`, `sanitize_address`, `TESTED_MOJO_MIN_VERSION`, `TESTED_MOJO_SNAPSHOT`).

---

## 3. OpenSSL 3.x `OwnedDLHandle` Loader & Macro-Free `ctrl` Design

### 3.1 Versioned SONAME Resolution & Validation (`perno_tls/ffi/openssl3.mojo`)

- **Strict versioned SONAMEs** (never unversioned `libssl.dylib` / `libssl.so`):
  - macOS: `CRYPTO_SONAME = "libcrypto.3.dylib"`, `SSL_SONAME = "libssl.3.dylib"`.
  - Linux: `CRYPTO_SONAME = "libcrypto.so.3"`, `SSL_SONAME = "libssl.so.3"`.
- **Search order** (`resolve_openssl_library_path`):
  1. `$CONDA_PREFIX/lib/<soname>` (if `CONDA_PREFIX` is set and the file exists).
  2. `<exe_dir>/../lib/<soname>` (relative to `argv()[0]`).
  3. Bare `<soname>` (`OwnedDLHandle` default dynamic linker search).
- `libcrypto` is loaded first (`RTLD.NOW | RTLD.GLOBAL` on Unix, ensuring `libssl`'s `DT_NEEDED` / `@rpath` resolves against the exact same OpenSSL 3 `libcrypto` instance rather than mixing system/Homebrew libraries).
- **Version check**: `OPENSSL_version_major()` is resolved from `libcrypto` and verified `== 3`; missing symbols or any other major version (e.g., Apple LibreSSL or OpenSSL 1.1 / 4.x) raises `TlsError.BACKEND_UNAVAILABLE`.

### 3.2 One-Time Symbol Caching, ASAP Guard & Deterministic Teardown

- **Zero per-call `dlsym`**: `OpenSslLib.__init__` resolves every OpenSSL 3.x function pointer once via `dl.get_symbol[NoneType](name)` and caches typed `def(...) thin abi("C") -> ...` function pointers as struct fields. Hot-path `SSL_read`, `SSL_write`, `BIO_nread0`, `BIO_nwrite0`, and `ERR_get_error` invoke cached C-ABI pointers directly.
- **ASAP destruction guard (`_pin_lib`)**: Every wrapper method on `OpenSslLib` calls `_pin_lib(self)` (an `inlined_assembly` `"r,~{memory}"` barrier with `has_side_effect=True`) after invoking the cached function pointer so Mojo's ASAP pass cannot destroy `OpenSslLib` (or `dlclose()` its `OwnedDLHandle`s) mid-C-call.
- **Explicit `OSSL_LIB_CTX`, shared default backend & refcounted teardown**: `OpenSslLib` allocates an isolated `OSSL_LIB_CTX_new()` context and passes it to `SSL_CTX_new_ex`, `RAND_bytes_ex`, `PEM_read_bio_PrivateKey_ex`, and `d2i_AutoPrivateKey_ex`. `OpenSsl3Backend` wraps `OpenSslLib` in `ArcPointer[OpenSslLib]` and exposes `OpenSsl3Backend.shared()` (a process-wide lazily initialized singleton used by default when `backend=None` so callers don't allocate redundant `OSSL_LIB_CTX` instances). Every `CertKeyPair`, `RootCertStore`, `TicketKeyRing`, `SessionCache`, `SniTableSnapshot`, `ClientSslCtxOwner`, and `TlsSession` retains a copy of `OpenSsl3Backend`, guaranteeing every `SSL*`, `BIO*`, `X509*`, `EVP_PKEY*`, `SSL_SESSION*`, and `SSL_CTX*` is deterministically freed **before** `OpenSslLib.__deinit__` executes `OSSL_LIB_CTX_free` and `dlclose()`—eliminating shutdown UAFs and satisfying Linux LSan (`detect_leaks=1`).
- **Process-wide `ex_data` indices & `dlclose`/`dlopen` trampoline refresh**: Two BSS-zeroed `pop.global_alloc` `Atomic[UInt64]` slots (`_perno_tls_ssl_ctx_ex_idx`, `_perno_tls_ssl_ex_idx`, serialized by `_perno_tls_ex_init_lock`) allocate `CRYPTO_get_ex_new_index` indices once per process, while `_ensure_callback_abi` refreshes atomic function-pointer slots (`_perno_tls_cb_ssl_get_ssl_ctx`, `_perno_tls_cb_ssl_ctx_get_ex_data`, `_perno_tls_cb_ssl_get_ex_data`) whenever an `OpenSslLib` is active so repeated `dlclose()`/`dlopen()` cycles in-process never jump to stale ASLR addresses.

### 3.3 Zero C Macros (`SSL_CTX_ctrl` / `SSL_ctrl` / `BIO_ctrl`)

OpenSSL convenience functions like `SSL_CTX_set_min_proto_version`, `SSL_set_tlsext_host_name`, `SSL_CTX_set_mode`, `SSL_CTX_add_extra_chain_cert`, and `BIO_set_write_buf_size` are C preprocessor macros and are **not** exported symbols in `libssl` or `libcrypto`. `perno-tls` calls the exported `SSL_CTX_ctrl`, `SSL_CTX_callback_ctrl`, `SSL_ctrl`, and `BIO_ctrl` symbols directly with numeric opcodes verified against OpenSSL 3.6.5 headers:

| Exported Symbol | Opcode Constant | Value | Purpose |
| :--- | :--- | :---: | :--- |
| `SSL_CTX_ctrl` | `SSL_CTRL_EXTRA_CHAIN_CERT` | `14` | Attach intermediate `X509*` (transfers ref) |
| `SSL_CTX_ctrl` | `SSL_CTRL_MODE` | `33` | `SSL_MODE_ENABLE_PARTIAL_WRITE \| ACCEPT_MOVING_WRITE_BUFFER \| RELEASE_BUFFERS` |
| `SSL_CTX_ctrl` | `SSL_CTRL_SET_SESS_CACHE_MODE` | `44` | `SSL_SESS_CACHE_CLIENT \| NO_INTERNAL_STORE` / `OFF` |
| `SSL_CTX_callback_ctrl` / `SSL_CTX_ctrl` | `SSL_CTRL_SET_TLSEXT_SERVERNAME_CB` / `ARG` | `53` / `54` | Install server SNI callback + `SniTableSnapshot*` arg |
| `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_HOSTNAME` | `55` | Set client SNI hostname (`TLSEXT_NAMETYPE_host_name = 0`) |
| `SSL_CTX_callback_ctrl` / `SSL_CTX_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB` / `ARG` | `63` / `64` | Install server OCSP status request callback |
| `SSL_ctrl` | `SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP` | `71` | Attach `CRYPTO_malloc`-copied OCSP DER staple |
| `SSL_CTX_ctrl` | `SSL_CTRL_SET_MIN_PROTO_VERSION` / `MAX` | `123` / `124` | Pin `TLS1_2_VERSION (0x0303)` / `TLS1_3_VERSION (0x0304)` |
| `BIO_ctrl` | `BIO_CTRL_FLUSH` / `BIO_C_SET_WRITE_BUF_SIZE` / `BIO_C_SHUTDOWN_WR` | `11` / `136` / `142` | Flush, size ring, and signal transport EOF to `network_bio` |

---

## 4. `BIO_new_bio_pair` Zero-Copy Ring I/O & `BioPair`

`BioPair` (`perno_tls/session.mojo`) creates a paired in-memory OpenSSL ring (`BIO_new_bio_pair(&internal_bio, buf_size, &network_bio, buf_size)`):
- `internal_bio` is transferred to OpenSSL via `SSL_set_bio(ssl, internal_bio, internal_bio)`.
- `network_bio` stays owned by `BioPair` / `TlsSession` and exposes zero-copy views directly into OpenSSL's preallocated ring buffers (default **`32_768` bytes** per direction, validated **`>= 18_432` bytes** so an entire max-size 16 KiB TLS record + overhead fits without stall; `SSL_MODE_RELEASE_BUFFERS` is opt-in via `TlsConfig(release_buffers=True)`):
  - **Outbound ciphertext (`wbio -> S`)**: `net_read_view()` calls `BIO_nread0(net_bio, &ptr)` to expose a contiguous `Span[UInt8]` inside the ring, writes directly to the transport (`S.write`), and commits via `net_read_commit(n)` (`BIO_nread`). When `chunk_len < net_pending()` (ring wraparound) on `TcpStream` or `OwnedWriteHalf` application flushes, `_flush_wbio` and `_flush_split_wbio_locked` send both discontiguous ring halves in a single 2-iovec `io.io_writev_with` syscall (guarded by `ssl_write_in_progress = True` in split mode so `TlsReadHalf` cannot overwrite precommitted bytes) with **zero scratch buffer copies** and **zero heap allocations (`alloc_spy == 0`)**.
  - **Inbound ciphertext (`S -> rbio`)**: `net_write_view()` calls `BIO_nwrite0(net_bio, &ptr)` to obtain a mutable `Span[mut=True, UInt8]` directly inside OpenSSL's receive ring, reads straight from `S.read(io, wview)`, and commits with `net_write_commit(n)` (`BIO_nwrite`), or signals EOF via `signal_transport_eof()` (`BIO_C_SHUTDOWN_WR`).

---

## 5. `LD-5` Synchronous Error Queue Draining & Compact Error Model

Following `perno`'s `LD-5` (zero cross-fiber TLS state pollution):
- **Synchronous draining**: Whenever any OpenSSL call returns `<= 0` or `SSL_ERROR_SSL` / `SSL_ERROR_SYSCALL` (or during PEM/DER parsing), `drain_openssl_error_queue` immediately pops `ERR_get_error()` in a loop until empty **on the executing OS thread before any async fiber yield or return**, capturing the first non-zero `UInt64` OpenSSL error code.
- **4-byte `TlsError` (`TrivialRegisterPassable`)**:
  - `0`: `OK`
  - `[-1999, -1]`: lossless `perno.IoError` pass-through (`TlsError.from_io_error` / `as_io_error`) preserving `AGAIN`, `TIMED_OUT`, `STOPPED`, `CANCELED`, `CONNRESET`, `PIPE`, `EOF`, etc.
  - `<= -2000`: TLS-specific codes (`WANT_READ = -2000` through `NOT_SPLITTABLE = -2021`), with `to_io_error()` mapping cleanly to `perno.IoError` (`UNEXPECTED_EOF`/`POISONED` → `CONNABORTED`; cert/verify failures → `PERM`; invalid config/PEM/key/split → `INVAL`; `CLOSED` → `BADF`; others → `IO`).
- **16-byte `TlsLastError` & cold `@inline(.never)` `TlsErrorContext`**:
  - Stored inline per direction (`last_read_err`, `last_write_err`) on `TlsSession`, `TlsReadHalf`, and `TlsWriteHalf` with **zero heap allocation**.
  - `last_error_context(op)` formats `ERR_error_string_n(ossl_err, buf, 256)` strictly on the `@inline(.never)` cold path and **never** includes raw private keys, ticket keys, or session secrets.
- **Strict EOF semantics**: OpenSSL's `SSL_R_UNEXPECTED_EOF_WHILE_READING` (`ERR_LIB_SSL=20, reason=294`) and silent `SSL_ERROR_SYSCALL` EOF (`ret == 0, ossl_err == 0`) map to `TlsError.UNEXPECTED_EOF` (`IoError.CONNABORTED`) by default, unless `TlsConfig(ignore_unexpected_eof=True)` sets `SSL_OP_IGNORE_UNEXPECTED_EOF`.

---

## 6. Wait-Free SNI Snapshot, Atomic Hot Reload & Synchronous C Callbacks

### 6.1 `SniTableSnapshot` & Wait-Free `ServerSnapshotController` (`perno_tls/context.mojo`, `perno_tls/acceptor.mojo`)

- **Immutable snapshots (`SniTableSnapshot`)**: Holds the default `SSL_CTX*`, normalized exact-match `(domain -> SSL_CTX*)` list, single-label wildcard (`*.domain` -> `SSL_CTX*`) list, `SslCtxExData*` per context, and an immutable `TicketKeySnapshot*` (`[primary, previous...]`).
- **Wait-free reader acquisition**: `ServerSnapshotController.acquire()` never touches `_reload_lock`:
  1. `acquiring.fetch_add[.sequential](1)`
  2. `addr = current.load[.sequential]()`
  3. `box[].refs.fetch_add[.relaxed](1)` (pins `AcceptorSnapshotBox` for the entire lifetime of the `TlsSession`!)
  4. `acquiring.fetch_sub[.release](1)`
- **Atomic hot reload (`reload` / `rotate_ticket_keys`)**:
  1. Builds the new `SniTableSnapshot` completely outside the lock (preserving the existing `TicketKeyRing` across `reload()`, or preserving the active `TlsServerConfig` across `rotate_ticket_keys()`).
  2. Under `perno.spi.SpinLock`, atomically swaps `_current` via CAS, waits for `_acquiring.load() == 0` so no reader is mid-dereference, unlocks, and releases the old box's reference (`_release_snapshot_box`). Because `TlsAcceptor.copy()` shares the same refcounted `_AcceptorBox`, reloading one handle updates every shard's listener live while active connections finish on their pinned old `SSL_CTX*` before freeing.

### 6.2 Synchronous, Non-Throwing OpenSSL C Callbacks

OpenSSL callbacks run inside `SSL_do_handshake` / `SSL_read` and **cannot** yield, lock contended mutexes, throw Mojo errors, or call arbitrary user closures:
- **`_sni_servername_cb`**: Reads `SniTableSnapshot*` from `arg` (pinned by `TlsSession`), performs zero-alloc ASCII lowercase exact then single-label wildcard matching, calls `SSL_set_SSL_CTX(ssl, matched_ctx)`, or returns `SSL_TLSEXT_ERR_ALERT_FATAL` (`2`) when `strict_sni=True` (rejecting **both** unrecognized and missing SNI extensions).
- **`_alpn_select_cb`**: Recovers `SslCtxExData*` via `SSL_get_SSL_CTX(ssl)` → `SSL_CTX_get_ex_data`, scans pre-encoded RFC 7301 `alpn_wire` in server-preference order, and selects the matching slice inside the client's offered wire buffer.
- **`_ocsp_status_cb`**: Copies immutable `ocsp_der` bytes into `CRYPTO_malloc(n)` and attaches via `SSL_ctrl(..., SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP, n, buf)`.
- **`_ticket_key_evp_cb`**: Reads `TicketKeySnapshot*` from `SslCtxExData*`, uses `RAND_bytes_ex(libctx, iv, 16, 0)` + `EVP_aes_256_cbc()` + `EVP_MAC_init` (`OsslParam` `"digest"="SHA256"`, `size_of == 40`, `align_of == 8`) for primary encryption (`enc == 1`) or multi-key decryption (`enc == 0`, returning `2` when a previous key matched so OpenSSL renews the ticket under the primary key). Server contexts also configure `SSL_SESS_CACHE_OFF` to disable OpenSSL's redundant stateful server-side cache when stateless tickets are active.
- **`_keylog_cb`**: Recovers `KeylogCallbackFn` (`def(StringSpan) thin -> None`) from `SslCtxExData*` and invokes it synchronously.
- **`_client_new_session_cb`**: Reads `SessionCacheState*` from `SslCtxExData*` and `ClientSslExData*` (`cache_key`, `now_ns`) from `SSL_get_ex_data(ssl, ssl_ex_idx)`. Before every `handshake_step`, `read_plaintext`, and `probe_idle_healthy`, `ClientSslExData.now_ns` is refreshed from monotonic `io.io_now_ns()` so late TLS 1.3 `NewSessionTicket` messages arriving on long-idle connections receive a full TTL from receipt time. `SessionCacheState.put_raw` serializes `SSL_SESSION*` via `i2d_SSL_SESSION` outside `perno.spi.SpinLock`, stores DER bytes in the LRU table, and calls `SSL_SESSION_free` on the calling thread (`return 1`); `get()` copies DER bytes under the lock and materializes a fresh, thread-private `SSL_SESSION*` via `d2i_SSL_SESSION`—eliminating cross-thread OpenSSL `SSL_SESSION`/`peer_chain` mutation and refcount races under TSan.

---

## 7. Layer-1 `TlsStream[S]`, Cancellation/Poisoning & Full-Duplex `into_split(io)`

### 7.1 `TlsStream[S]`, `BufChain` Coalescing, `probe_idle_healthy` & Poisoning (`perno_tls/stream.mojo`)

- **Standardized traits & linearity preservation**: `TlsStream[S]` conforms to `AsyncClose`, `AsyncRead`, `AsyncWrite`, `AsyncWriteVectored`, `Movable`, conditional `SplittableStream where conforms_to(S, SplittableStream)`, and conditional `Deinitable where conforms_to(S, Deinitable)`. `.closing(io)` returns linear `not Deinitable` `ClosingTlsStream` with zero-cost 8-byte `TlsStreamHandle` (`[]`-free forwarding) whose `__exit__` calls `abort()` if poisoned, else `close()`.
- **Decoupled `io_timeout` & bounded `close()`**: `TlsAcceptor.accept` and `TlsConnector.connect`/`connect_addr` return streams with `io_timeout = None` (decoupling steady-state idle keep-alive timeouts from `handshake_timeout`; callers pass explicit per-op timeouts via `read_with`/`write_with`/`write_chain_with` or configure `set_io_timeout(...)`). `close()` emits `close_notify`, calls `stream.shutdown_write(io)`, and when `wait_for_peer_close_notify=True` bounds peer shutdown wait to `DEFAULT_CLOSE_NOTIFY_TIMEOUT` (`5s`) if no explicit timeout is supplied.
- **`BufChain` coalescing (`write_chain` / `write_chain_with`) & `write_vectored`**: Populates a stack `Array[iovec, 16]` via `chain.fill_iovecs`, coalesces small segments into a 16 KiB stack buffer (`_WRITE_CHAIN_COALESCE_SIZE`) before `SSL_write` + `chain.advance(w)`, and flushes `wbio -> S` via 2-iovec `writev` on wraparound—maintaining `alloc_spy == 0` in steady state.
- **Idle keep-alive health probe (`probe_idle_healthy(io)`) & emergency `abort_sync()`**:
  - `probe_idle_healthy[I: Io](mut self, mut io: I) -> Bool where Self.S == TcpStream` uses `io.io_try_recv` (works identically on live OS proactors and `SimProactor` DST with `alloc_spy == 0`), silently absorbs TLS 1.3 `NewSessionTicket` and `KeyUpdate` control records (with a bounded control-flush deadline), and returns `False` on peer EOF/RST/`close_notify`, closed/poisoned stream, or unsolicited application bytes.
  - `abort_sync(mut self) where Self.S == TcpStream` provides emergency non-`Io` POSIX-FD teardown strictly for post-runtime destructor fallbacks (bypasses proactor `ReadinessAdapter` `io_close(fd)` tracking, so callers MUST prefer `.close(io)`/`.abort(io)` whenever an `Io` handle exists).
- **Poisoning semantics**: If a `StopToken`, `Duration` timeout, or underlying transport error interrupts a handshake or write **after** partial ciphertext bytes have already been flushed to `S` (`total_sent > 0` or `any_sent` or `poison_on_any_err`), `session.poisoned = True` is set immediately before raising. Subsequent `read`, `write`, `write_chain`, `key_update`, and `into_split` fail fast with `TlsError.POISONED` / `IoError.CONNABORTED`, and `ClosingTlsStream.__exit__` routes to `abort()`.

### 7.2 Post-Handshake Full-Duplex Split (`TlsReadHalf` / `TlsWriteHalf`)

Co-located in `perno_tls/stream.mojo` to avoid circular imports:
- `into_split[I: Io](deinit self, mut io: I) raises IoError` (`perno.spi.SplittableStream`, post-handshake only) aborts/closes `self` before raising `IoError.BADF` / `CONNABORTED` / `INVAL` on any precondition failure (zero leaked FDs), splits `TcpStream` via `tcp^.into_split(io)` (or any `S: SplittableStream`), and allocates `_TlsSplitCore[R, W]` (`refs = Atomic[UInt8](2)`) from `io.io_shard_slab_ptr()` (`alloc_spy == 0` in steady state, with heap fallback for oversized custom transports):
  - **No lock across `read_half.read()` yields**: `TlsReadHalf.read_with` refreshes `ClientSslExData.now_ns` and calls synchronous `SSL_read(ssl, buf)` first, measuring `net_pending()` before and after. **Only** if `SSL_read` itself emitted outbound control records (e.g., a TLS 1.3 `KeyUpdate` response or alert) or returned `SSL_ERROR_WANT_WRITE`, `TlsReadHalf` acquires `perno.spi.LocalMutex` (`io.async_op(cp[].write_flush_mutex.lock())`) to flush `wbio -> write_half`. When `SSL_read` returns `SSL_ERROR_WANT_READ`, `TlsReadHalf` calls `_read_with_ctrl` with **zero write mutexes held**, preventing reader/writer deadlocks.
  - **Strict TLS record sequence ordering**: `TlsWriteHalf` (`AsyncClose`, `AsyncWrite`, `AsyncWriteVectored`) acquires `write_flush_mutex` around `SSL_write` + `_flush_split_wbio_locked` (with 2-iovec `writev` BIO wraparound guarded by `ssl_write_in_progress = True`), serializing outbound records and backpressure with any `TlsReadHalf`-emitted control records.
  - **Conditional linearity & independent error slots**: `TlsReadHalf` and `TlsWriteHalf` conditionally conform to `Deinitable where conforms_to(R, Deinitable) and conforms_to(W, Deinitable)`, carry independent 16-byte `TlsLastError` slots, propagate `cp[].poisoned` symmetrically, support `reunite(write_half)` back into `TlsStream[TcpStream]` (returning `_TlsSplitCore` to the shard slab), provide linear `ClosingTlsReadHalf`/`ClosingTlsWriteHalf`, and deterministically free `SSL*`/`BIO*` when the final half drops `refs` to `0`.

---

## 8. Unified `Io` Wall Clock & `SimProactor` DST Hook

`perno_tls/session.mojo` reads wall time uniformly via `Int64(io.io_wall_now_ns() // UInt64(1_000_000_000))`—requiring **zero** concrete-proactor `comptime if` bitcast ladders across `KqueueProactor`, `IoUringProactor`, `EpollProactor`, `PollProactor`, and `SimProactor`.

Before every handshake, `TlsStream.handshake_with` and `TlsConnector.connect` invoke `session.set_verify_time(wall_secs)` (`X509_VERIFY_PARAM_set_time`), while `SessionCache` TTL expiration uses monotonic `io.io_now_ns()` (refreshed on late TLS 1.3 `NewSessionTicket` receipt), enabling deterministic testing of certificate `notBefore`/`notAfter` expiry, idle `probe_idle_healthy`, and `SessionCache` TTL expiration in `< 1 ms` wall time under `perno.sim_run` (with zero OS trust-store probes whenever `RootCertStore` is provided). Tier-2 Sans-I/O callers can also use `TlsClockHook` (`wall_clock()`, `fixed(secs)`, `from_fn(cb)`).

---

## 9. `perno-http` Bridge Abstractions

1. **`TlsAcceptor` & `TlsConnector` (`Send + Copyable + Sync`)**: Atomic-refcounted handles (`_AcceptorBox` / `_ConnectorBox`) safe to share across all `Runtime` P-core shards. `TlsAcceptor.copy()` shares live `.reload()` / `.rotate_ticket_keys*()` state across shards; `TlsServerConfig.from_resolver` supports custom `CertResolver` implementations. `TlsConnector.connect_addr` uses `TcpStream.connect_with` to share **one** single overall `deadline_ns` and `StopToken` across TCP connect and TLS handshake, and supports both TSan-safe DER-serialized `SessionCacheMode.SHARED` (`perno.spi.SpinLock` around LRU metadata only) and zero-lock `with_shard_local_cache()` (`SessionCacheMode.SHARD_LOCAL`). Both guarantee the underlying `stream` is closed/aborted if a handshake fails, times out, or cancels via `StopToken` (zero leaked FDs).
2. **Zero-alloc stream metadata & `TlsConnectionInfo`**:
   - Hot-path zero-alloc accessors on `TlsStream`, `MaybeTlsStream`, `*Half`, and handles (`alloc_spy == 0`): `selected_alpn()`, `server_name()`, `protocol_version()`, `is_resumed()`, `is_read_eof()`, `fd()`, `peer_addr(io)`, `local_addr(io)`.
   - Full post-handshake `TlsConnectionInfo` snapshot (`version`, `cipher_name`, `alpn`, `sni`, `resumed`, `peer_verified`, `peer_cert_der`, full deduplicated `peer_cert_chain_der`, RFC 4514 `peer_subject` & `peer_issuer` via `X509_NAME_print_ex`).
3. **`TlsListener` & `TlsIncoming`**: `TlsListener` conforms to `AsyncClose`; `accept_incoming(io)` accepts the TCP socket and captures `peer_addr` without blocking the accept loop on TLS handshaking; `TlsIncoming.handshake(io)` / `handshake_closing(io)` completes the handshake on the worker fiber (and `TlsListener.accept(io)` provides one-shot convenience).
4. **`MaybeTlsStream[S]` (`perno_tls/maybe_tls.mojo`)**: Zero-vtable tagged union (`Plain(S) | Tls(TlsStream[S])`) using `MaybeUninit[S]` + `MaybeUninit[TlsStream[S]]` (`size_of[MaybeTlsStream[TcpStream]]() < 512`, BIO rings live behind `BIO*`), conforming to `AsyncClose`, `AsyncRead`, `AsyncWrite`, `AsyncWriteVectored`, conditional `SplittableStream` & `Deinitable`, routing plaintext `write_chain_with` through true `TcpStream.write_chain_with` / `OwnedWriteHalf.write_chain_with` (`writev`, `alloc_spy == 0`), and forwarding `read_with`/`write_with`/`write_vectored`/`probe_idle_healthy(io)`/`abort_sync()`/`last_tls_error`/`last_error_context`/`connection_info`/`selected_alpn`/`closing(io)`/`into_split(io)`/`reunite()` identically across plain and TLS transports so downstream consumers (`perno-http`, `perno-web`) need **zero** private `._tls`/`._plain`/`._closed` field access.
