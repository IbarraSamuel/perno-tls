"""Sans-I/O `TlsSession`, `BioPair`, `TlsIoStep`, `TlsClockHook`, and `TlsConnectionInfo` (`perno_tls.spi`).

Provides a pure, non-yielding memory-BIO OpenSSL 3.x state machine with:
- Zero fd/socket I/O inside OpenSSL (`BIO_new_bio_pair` + `BIO_nread0`/`BIO_nwrite0`).
- Zero hot-path heap allocations (`TlsIoStep` is 16B `TrivialRegisterPassable`).
- Synchronous `ERR_get_error()` queue draining (`LD-5`) before any return/yield.
- DST wall-clock verification via `X509_VERIFY_PARAM_set_time`.
"""

from std.atomic import Atomic
from std.ffi import c_int, c_long, c_uint
from std.memory import (
    Layout,
    MutPointer,
    Pointer,
    ThinAllocation,
    alloc,
    dealloc,
    unsafe_memcpy,
)

from perno.spi import Io, Send, WallClock
from perno_tls.backend.`trait` import BioHandle, SslCtxHandle, SslHandle
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.certs import OcspResponse
from perno_tls.config import (
    TlsClientConfig,
    TlsConfig,
    TlsVerifyMode,
    TlsVersion,
)
from perno_tls.context import (
    AcceptorSnapshotGuard,
    ClientSslCtxOwner,
    ClientSslExData,
    _recover_ctx_ex_data,
    configure_peer_verification,
)
from perno_tls.error import (
    ERR_LIB_SSL,
    X509_V_OK,
    TlsError,
    TlsErrorContext,
    TlsLastError,
    err_get_lib,
    err_get_reason,
    is_unexpected_eof_ossl_err,
    map_x509_verify_error,
)
from perno_tls.ffi.openssl3 import (
    BIO_CTRL_INFO,
    BIO_C_SHUTDOWN_WR,
    OPENSSL_C_INT_MAX,
    SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP,
    SSL_ERROR_NONE,
    SSL_ERROR_SSL,
    SSL_ERROR_SYSCALL,
    SSL_ERROR_WANT_READ,
    SSL_ERROR_WANT_WRITE,
    SSL_ERROR_ZERO_RETURN,
    SSL_KEY_UPDATE_NOT_REQUESTED,
    SSL_KEY_UPDATE_REQUESTED,
    SSL_SENT_SHUTDOWN,
    TLSEXT_NAMETYPE_host_name,
    XN_FLAG_RFC2253,
    BytePtr,
    ImmBytePtr,
    Opaque,
    OpenSslLib,
)
from perno_tls.session_cache import SessionCache
from perno_tls.stats import TlsStatsCollector


# OpenSSL 3.x SSL reason codes from `sslerr.h`
comptime _SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE: Int32 = 199
comptime _SSL_R_NO_APPLICATION_PROTOCOL: Int32 = 235
comptime _SSL_R_TLSV1_UNRECOGNIZED_NAME: Int32 = 1112
comptime _SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED: Int32 = 1116
comptime _SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL: Int32 = 1120


# ===-----------------------------------------------------------------------===#
# DST Wall-Clock Hook (`TlsClockHook` + `_tls_wall_now_secs`)
# ===-----------------------------------------------------------------------===#


@inline(.always)
def _tls_wall_now_secs[I: Io](mut io: I) -> Int64:
    """Reads unified Unix epoch wall-clock seconds via `io.io_wall_now_ns()`.

    Works identically across all OS proactors, `AnyIo`, custom `Io` wrappers,
    and `SimProactor` virtual wall clocks.
    """
    return Int64(io.io_wall_now_ns() // UInt64(1_000_000_000))


@inline(.always)
def _noop_clock_fn() -> Int64:
    return 0


@fieldwise_init
struct TlsClockHook(
    Copyable, Defaultable, Movable, Send, TrivialRegisterPassable
):
    """Configurable wall-clock hook returning Unix epoch seconds for cert verification.
    """

    var _fixed_secs: Int64
    var _has_fixed: Bool
    var _has_cb: Bool
    var _cb: def() thin -> Int64

    @inline(.always)
    def __init__(out self):
        self._fixed_secs = 0
        self._has_fixed = False
        self._has_cb = False
        self._cb = _noop_clock_fn

    @staticmethod
    @inline(.always)
    def wall_clock() -> Self:
        return Self()

    @staticmethod
    @inline(.always)
    def fixed(unix_secs: Int64) -> Self:
        return Self(unix_secs, True, False, _noop_clock_fn)

    @staticmethod
    @inline(.always)
    def from_fn(cb: def() thin -> Int64) -> Self:
        return Self(0, False, True, cb)

    @inline(.always)
    def now_unix_secs(self) -> Int64:
        if self._has_fixed:
            return self._fixed_secs
        if self._has_cb:
            return self._cb()
        return Int64(WallClock.now_unix_secs())

    @inline(.always)
    def now_unix_secs[I: Io](self, mut io: I) -> Int64:
        if self._has_fixed:
            return self._fixed_secs
        if self._has_cb:
            return self._cb()
        return _tls_wall_now_secs(io)


# ===-----------------------------------------------------------------------===#
# BioPair (Zero-Copy OpenSSL BIO_new_bio_pair Ring Wrapper)
# ===-----------------------------------------------------------------------===#


struct BioPair(Deinitable, Movable):
    """Fixed-size OpenSSL memory BIO pair `(internal_bio, network_bio)`.

    `internal_bio` is transferred to `SSL_set_bio` upon attachment; `network_bio`
    remains owned by `BioPair` and exposes zero-copy `BIO_nread0`/`BIO_nwrite0`
    views into OpenSSL's internal ring buffers.
    """

    var _backend: OpenSsl3Backend
    var internal_bio: BioHandle
    var network_bio: BioHandle
    var buf_size: Int
    var _internal_attached: Bool
    var _freed: Bool

    def __init__(
        out self,
        backend: OpenSsl3Backend,
        buf_size: Int = TlsConfig.DEFAULT_BIO_BUF_SIZE,
    ) raises TlsError:
        var pair = backend.create_bio_pair(buf_size)
        self._backend = backend.copy()
        self.internal_bio = pair[0]
        self.network_bio = pair[1]
        self.buf_size = buf_size
        self._internal_attached = False
        self._freed = False

    def __init__(out self, *, deinit move: Self):
        self._backend = move._backend^
        self.internal_bio = move.internal_bio
        self.network_bio = move.network_bio
        self.buf_size = move.buf_size
        self._internal_attached = move._internal_attached
        self._freed = move._freed

    def __deinit__(deinit self):
        if not self._freed:
            if not self._internal_attached:
                self._backend.free_bio(self.internal_bio)
            self._backend.free_bio(self.network_bio)

    def attach_to_ssl(mut self, ssl: SslHandle):
        """Transfers `internal_bio` ownership to `ssl` via `SSL_set_bio`."""
        if not self._internal_attached and not self._freed:
            self._backend.lib().ssl_set_bio(
                ssl, self.internal_bio, self.internal_bio
            )
            self._internal_attached = True

    @inline(.always)
    def net_pending(self) -> Int:
        if self._freed:
            return 0
        return Int(self._backend.lib().bio_ctrl_pending(self.network_bio))

    @inline(.always)
    def net_write_guarantee(self) -> Int:
        if self._freed:
            return 0
        return Int(
            self._backend.lib().bio_ctrl_get_write_guarantee(self.network_bio)
        )

    @inline(.always)
    def net_read_request(self) -> Int:
        if self._freed:
            return 0
        return Int(
            self._backend.lib().bio_ctrl_get_read_request(self.network_bio)
        )

    @inline(.always)
    def net_read_view(self) -> Span[UInt8, ImmUnsafeUntrackedOrigin]:
        """Returns a zero-copy contiguous read slice of encrypted bytes in `network_bio`.
        """
        if self._freed:
            return Span[UInt8, ImmUnsafeUntrackedOrigin]()
        var ptr_opt: Optional[BytePtr] = None
        var pp = Pointer(to=ptr_opt).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var n = Int(self._backend.lib().bio_nread0(self.network_bio, pp))
        if n <= 0:
            return Span[UInt8, ImmUnsafeUntrackedOrigin]()
        guard case .some(ptr) = ptr_opt else:
            return Span[UInt8, ImmUnsafeUntrackedOrigin]()
        return Span[UInt8, ImmUnsafeUntrackedOrigin](
            unsafe_ptr=ptr.as_imm(), length=n
        )

    @inline(.always)
    def net_read_commit(mut self, n: Int):
        """Advances `network_bio`'s read ring cursor by `n` bytes (`BIO_nread`).
        """
        if self._freed or n <= 0:
            return
        ref lib = self._backend.lib()
        var rem = n
        while rem > 0:
            var step = rem if rem <= OPENSSL_C_INT_MAX else OPENSSL_C_INT_MAX
            var ptr_opt: Optional[BytePtr] = None
            var pp = Pointer(to=ptr_opt).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            var taken = Int(lib.bio_nread(self.network_bio, pp, c_int(step)))
            if taken <= 0:
                break
            rem -= taken

    @inline(.always)
    def net_write_view(
        mut self,
    ) -> Span[mut=True, UInt8, MutUnsafeUntrackedOrigin]:
        """Returns a zero-copy mutable ring slice in `network_bio` for incoming ciphertext.
        """
        if self._freed:
            return Span[mut=True, UInt8, MutUnsafeUntrackedOrigin]()
        var ptr_opt: Optional[BytePtr] = None
        var pp = Pointer(to=ptr_opt).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var n = Int(self._backend.lib().bio_nwrite0(self.network_bio, pp))
        if n <= 0:
            return Span[mut=True, UInt8, MutUnsafeUntrackedOrigin]()
        guard case .some(ptr) = ptr_opt else:
            return Span[mut=True, UInt8, MutUnsafeUntrackedOrigin]()
        return Span[mut=True, UInt8, MutUnsafeUntrackedOrigin](
            unsafe_ptr=ptr, length=n
        )

    @inline(.always)
    def net_write_commit(mut self, n: Int):
        """Commits `n` ciphertext bytes written into `net_write_view()` (`BIO_nwrite`).
        """
        if self._freed or n <= 0:
            return
        ref lib = self._backend.lib()
        var step = n if n <= OPENSSL_C_INT_MAX else OPENSSL_C_INT_MAX
        var ptr_opt: Optional[BytePtr] = None
        var pp = Pointer(to=ptr_opt).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        _ = lib.bio_nwrite(self.network_bio, pp, c_int(step))

    @inline(.always)
    def signal_transport_eof(mut self) -> Int:
        """Signals underlying transport EOF to OpenSSL (`BIO_C_SHUTDOWN_WR`)."""
        if self._freed:
            return 0
        return Int(
            self._backend.lib().bio_ctrl(
                self.network_bio, BIO_C_SHUTDOWN_WR, c_long(0), None
            )
        )

    def free_now(mut self):
        if not self._freed:
            if not self._internal_attached:
                self._backend.free_bio(self.internal_bio)
            self._backend.free_bio(self.network_bio)
            self._freed = True


# ===-----------------------------------------------------------------------===#
# TlsIoStep & TlsConnectionInfo
# ===-----------------------------------------------------------------------===#


@fieldwise_init
struct TlsIoStep(Defaultable, Equatable, TrivialRegisterPassable, Writable):
    """Zero-allocation result from a non-blocking Sans-I/O `TlsSession` step."""

    comptime _KIND_DONE: UInt8 = 0
    comptime _KIND_BYTES: UInt8 = 1
    comptime _KIND_WANT_READ: UInt8 = 2
    comptime _KIND_WANT_WRITE: UInt8 = 3
    comptime _KIND_EOF: UInt8 = 4
    comptime _KIND_ERROR: UInt8 = 5

    var kind: UInt8
    var bytes: Int
    var err: TlsError

    comptime DONE = Self(Self._KIND_DONE, 0, TlsError.OK)
    comptime WANT_READ = Self(Self._KIND_WANT_READ, 0, TlsError.WANT_READ)
    comptime WANT_WRITE = Self(Self._KIND_WANT_WRITE, 0, TlsError.WANT_WRITE)
    comptime EOF = Self(Self._KIND_EOF, 0, TlsError.ZERO_RETURN)

    @inline(.always)
    def __init__(out self):
        self.kind = Self._KIND_DONE
        self.bytes = 0
        self.err = TlsError.OK

    @staticmethod
    @inline(.always)
    def BYTES(n: Int) -> Self:
        return Self(Self._KIND_BYTES, n, TlsError.OK)

    @staticmethod
    @inline(.always)
    def ERROR(err: TlsError) -> Self:
        return Self(Self._KIND_ERROR, 0, err)

    @inline(.always)
    def is_done(self) -> Bool:
        return self.kind == Self._KIND_DONE

    @inline(.always)
    def is_bytes(self) -> Bool:
        return self.kind == Self._KIND_BYTES

    @inline(.always)
    def is_want_read(self) -> Bool:
        return self.kind == Self._KIND_WANT_READ

    @inline(.always)
    def is_want_write(self) -> Bool:
        return self.kind == Self._KIND_WANT_WRITE

    @inline(.always)
    def is_eof(self) -> Bool:
        return self.kind == Self._KIND_EOF

    @inline(.always)
    def is_error(self) -> Bool:
        return self.kind == Self._KIND_ERROR

    @inline(.always)
    def bytes_count(self) -> Int:
        return self.bytes

    @inline(.always)
    def error(self) -> TlsError:
        return self.err

    def write_to(self, mut writer: Some[Writer]):
        match self.kind:
            case == Self._KIND_DONE:
                writer.write("TlsIoStep.DONE")
            case == Self._KIND_BYTES:
                writer.write("TlsIoStep.BYTES(", self.bytes, ")")
            case == Self._KIND_WANT_READ:
                writer.write("TlsIoStep.WANT_READ")
            case == Self._KIND_WANT_WRITE:
                writer.write("TlsIoStep.WANT_WRITE")
            case == Self._KIND_EOF:
                writer.write("TlsIoStep.EOF")
            case _:
                writer.write("TlsIoStep.ERROR(", self.err, ")")


@inline(.always)
def _clone_bytes(src: Span[UInt8, _]) -> List[UInt8]:
    var n = len(src)
    if n == 0:
        return List[UInt8]()
    var out = List[UInt8](length=n, fill=UInt8(0))
    unsafe_memcpy(
        dest=out.unsafe_ptr(),
        src=src.unsafe_ptr().as_imm(),
        count=n,
    )
    return out^


struct TlsConnectionInfo(Copyable, Deinitable, Movable, Send, Writable):
    """Post-handshake negotiated TLS parameters and peer certificate metadata.
    """

    var version: TlsVersion
    var cipher_name: String
    var alpn: Optional[String]
    var sni: Optional[String]
    var resumed: Bool
    var peer_verified: Bool
    var peer_cert_der: Optional[List[UInt8]]
    var peer_cert_chain_der: List[List[UInt8]]
    var peer_subject: Optional[String]
    var peer_issuer: Optional[String]
    var peer_ocsp_response: Optional[OcspResponse]

    def __init__(
        out self,
        version: TlsVersion,
        var cipher_name: String,
        var alpn: Optional[String],
        var sni: Optional[String],
        resumed: Bool,
        peer_verified: Bool,
        var peer_cert_der: Optional[List[UInt8]],
        var peer_subject: Optional[String],
        var peer_issuer: Optional[String],
        var peer_cert_chain_der: List[List[UInt8]] = List[List[UInt8]](),
        var peer_ocsp_response: Optional[OcspResponse] = None,
    ):
        self.version = version
        self.cipher_name = cipher_name^
        self.alpn = alpn^
        self.sni = sni^
        self.resumed = resumed
        self.peer_verified = peer_verified
        self.peer_cert_der = peer_cert_der^
        self.peer_cert_chain_der = peer_cert_chain_der^
        self.peer_subject = peer_subject^
        self.peer_issuer = peer_issuer^
        self.peer_ocsp_response = peer_ocsp_response^

    def __init__(out self, *, copy: Self):
        self.version = copy.version
        self.cipher_name = copy.cipher_name
        self.alpn = copy.alpn
        self.sni = copy.sni
        self.resumed = copy.resumed
        self.peer_verified = copy.peer_verified
        if case .some(ref der) = copy.peer_cert_der:
            self.peer_cert_der = Optional(_clone_bytes(Span(der)))
        else:
            self.peer_cert_der = None
        self.peer_cert_chain_der = List[List[UInt8]](
            capacity=len(copy.peer_cert_chain_der)
        )
        for ci in range(len(copy.peer_cert_chain_der)):
            self.peer_cert_chain_der.append(
                _clone_bytes(Span(copy.peer_cert_chain_der[ci]))
            )
        self.peer_subject = copy.peer_subject
        self.peer_issuer = copy.peer_issuer
        self.peer_ocsp_response = copy.peer_ocsp_response.copy()

    def write_to(self, mut writer: Some[Writer]):
        writer.write(
            "TlsConnectionInfo(version=",
            self.version,
            ", cipher=",
            self.cipher_name,
            ", resumed=",
            self.resumed,
            ", peer_verified=",
            self.peer_verified,
        )
        if case .some(ref a) = self.alpn:
            writer.write(", alpn=", a)
        if case .some(ref s) = self.sni:
            writer.write(", sni=", s)
        writer.write(")")


def _x509_to_der(lib: OpenSslLib, cert: Opaque) -> Optional[List[UInt8]]:
    var der_ptr_opt: Optional[BytePtr] = None
    var der_len = Int(
        lib.i2d_x509(
            cert,
            Pointer(to=der_ptr_opt).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ](),
        )
    )
    if der_len <= 0:
        _ = lib.drain_errors()
        return None
    guard case .some(dp) = der_ptr_opt else:
        return None
    var der_list = _clone_bytes(
        Span[UInt8, ImmUnsafeUntrackedOrigin](
            unsafe_ptr=dp.as_imm(), length=der_len
        )
    )
    lib.crypto_free(
        Optional(dp.unsafe_bitcast[NoneType]()),
        None,
        c_int(0),
    )
    return Optional(der_list^)


def _bytes_list_eq(a: List[UInt8], b: List[UInt8]) -> Bool:
    if len(a) != len(b):
        return False
    for i in range(len(a)):
        if a[i] != b[i]:
            return False
    return True


def _x509_name_to_string(
    lib: OpenSslLib, name_opt: Optional[Opaque]
) -> Optional[String]:
    """Formats an `X509_NAME` as an unbounded RFC 4514 / RFC 2253 distinguished name.
    """
    guard case .some(name) = name_opt else:
        return None
    guard case .some(mem_meth) = lib.bio_s_mem() else:
        _ = lib.drain_errors()
        return None
    guard case .some(bio) = lib.bio_new(mem_meth) else:
        _ = lib.drain_errors()
        return None
    var printed = lib.x509_name_print_ex(bio, name, c_int(0), XN_FLAG_RFC2253)
    if printed < 0:
        _ = lib.bio_free(bio)
        _ = lib.drain_errors()
        return None
    var data_ptr_opt: Optional[BytePtr] = None
    var data_len = Int(
        lib.bio_ctrl(
            bio,
            BIO_CTRL_INFO,
            c_long(0),
            Optional(
                Pointer(to=data_ptr_opt)
                .unsafe_bitcast[NoneType]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            ),
        )
    )
    var res: Optional[String] = None
    if data_len == 0:
        res = Optional(String())
    elif data_len > 0:
        if case .some(dp) = data_ptr_opt:
            var sp = Span[UInt8, ImmUnsafeUntrackedOrigin](
                unsafe_ptr=dp.as_imm(), length=data_len
            )
            res = Optional(String(StringSpan(unsafe_from_utf8=sp)))
    _ = lib.bio_free(bio)
    _ = lib.drain_errors()
    return res^


# ===-----------------------------------------------------------------------===#
# Refcounted ClientSslCtxGuard (keeps SSL_CTX*, ExData, SessionCache alive)
# ===-----------------------------------------------------------------------===#


struct ClientSslCtxBox(Deinitable, not Movable):
    var refs: Atomic[UInt64]
    var owner: ClientSslCtxOwner


def _alloc_client_ctx_box(
    var built: ClientSslCtxOwner,
) -> MutPointer[ClientSslCtxBox, MutUnsafeUntrackedOrigin]:
    var layout = Layout[ClientSslCtxBox].single()
    var mem = alloc(layout)
    var ptr = mem^.into_thin().unsafe_leak()

    def _init_refs() -> Atomic[UInt64]:
        return Atomic[UInt64](UInt64(1))

    Pointer(to=ptr[].refs).unsafe_write(init_with=_init_refs)
    ClientSslCtxOwner.init_in_place(Pointer(to=ptr[].owner), built^)
    return ptr


def _alloc_client_ctx_box_in_place(
    backend: OpenSsl3Backend,
    config: TlsClientConfig,
    var session_cache: Optional[SessionCache] = None,
) raises TlsError -> MutPointer[ClientSslCtxBox, MutUnsafeUntrackedOrigin]:
    var layout = Layout[ClientSslCtxBox].single()
    var mem = alloc(layout)
    var ptr = mem^.into_thin().unsafe_leak()
    try:
        ClientSslCtxOwner.init_in_place(
            Pointer(to=ptr[].owner), backend, config, session_cache^
        )
    except err:
        dealloc(
            ThinAllocation[ClientSslCtxBox](
                unsafe_owned_ptr=ptr
            ).unsafe_with_layout(layout)
        )
        raise err

    def _init_refs() -> Atomic[UInt64]:
        return Atomic[UInt64](UInt64(1))

    Pointer(to=ptr[].refs).unsafe_write(init_with=_init_refs)
    return ptr


@inline(.always)
def _release_client_ctx_box(
    box: MutPointer[ClientSslCtxBox, MutUnsafeUntrackedOrigin],
):
    if box[].refs.fetch_sub[ordering=.acquire_release](UInt64(1)) == UInt64(1):
        box.unsafe_deinit_pointee()
        dealloc(
            ThinAllocation[ClientSslCtxBox](
                unsafe_owned_ptr=box
            ).unsafe_with_layout(Layout[ClientSslCtxBox].single())
        )


struct ClientSslCtxGuard(Copyable, Deinitable, Movable, Send):
    """Atomic-refcounted keep-alive for `ClientSslCtxOwner` across `TlsConnector` and `TlsSession`.
    """

    var _box: MutPointer[ClientSslCtxBox, MutUnsafeUntrackedOrigin]

    @inline(.always)
    def __init__(out self, var owner: ClientSslCtxOwner):
        self._box = _alloc_client_ctx_box(owner^)

    @inline(.always)
    def __init__(
        out self,
        *,
        box: MutPointer[ClientSslCtxBox, MutUnsafeUntrackedOrigin],
    ):
        self._box = box

    @staticmethod
    def build(
        backend: OpenSsl3Backend,
        config: TlsClientConfig,
        var session_cache: Optional[SessionCache] = None,
    ) raises TlsError -> Self:
        """Builds a refcounted `ClientSslCtxGuard` initializing `ClientSslCtxOwner` directly in-place.
        """
        return Self(
            box=_alloc_client_ctx_box_in_place(backend, config, session_cache^)
        )

    @inline(.always)
    def __init__(out self, *, copy: Self):
        _ = copy._box[].refs.fetch_add[ordering=.relaxed](UInt64(1))
        self._box = copy._box

    @inline(.always)
    def __deinit__(deinit self):
        _release_client_ctx_box(self._box)

    @inline(.always)
    def owner(ref self) -> ref[self] ClientSslCtxOwner:
        return self._box[].owner

    @inline(.always)
    def ssl_ctx(self) -> Opaque:
        return self._box[].owner.ctx


# ===-----------------------------------------------------------------------===#
# TlsSession (Tier-2 Sans-I/O State Machine)
# ===-----------------------------------------------------------------------===#


def _alloc_client_ex(
    var ex: ClientSslExData,
) -> MutPointer[ClientSslExData, MutUnsafeUntrackedOrigin]:
    var layout = Layout[ClientSslExData].single()
    var mem = alloc(layout)
    var ptr = mem^.into_thin().unsafe_leak()
    ptr.unsafe_write(ex^)
    return ptr


def _free_client_ex(ptr: MutPointer[ClientSslExData, MutUnsafeUntrackedOrigin]):
    ptr.unsafe_deinit_pointee()
    dealloc(
        ThinAllocation[ClientSslExData](
            unsafe_owned_ptr=ptr
        ).unsafe_with_layout(Layout[ClientSslExData].single())
    )


struct TlsSession(Deinitable, Movable):
    """Sans-I/O OpenSSL 3.x TLS session backed by an in-memory `BIO_new_bio_pair`.

    Performs zero socket or file-descriptor I/O. Callers drive `handshake_step()`,
    `read_plaintext()`, `write_plaintext()`, and `shutdown_step()`, pumping
    ciphertext between `net_read_view()`/`net_write_view()` and their transport.
    """

    var ssl: SslHandle
    var net_bio: BioHandle
    var _backend: OpenSsl3Backend
    var _server_guard: Optional[AcceptorSnapshotGuard]
    var _client_guard: Optional[ClientSslCtxGuard]
    var _session_cache: Optional[SessionCache]
    var _client_ex: Optional[
        MutPointer[ClientSslExData, MutUnsafeUntrackedOrigin]
    ]
    var _stats: Optional[TlsStatsCollector]
    var _stats_handshake_recorded: Bool
    var _stats_session_active: Bool
    var bio_buf_size: Int
    var ignore_unexpected_eof: Bool
    var wait_for_peer_close_notify: Bool
    var alpn_required: Bool
    var is_server: Bool
    var handshake_done: Bool
    var read_eof: Bool
    var write_shutdown: Bool
    var poisoned: Bool
    var last_read_err: TlsLastError
    var last_write_err: TlsLastError
    var _last_dir_is_write: Bool
    var _freed: Bool

    def __init__(
        out self,
        var backend: OpenSsl3Backend,
        ssl: SslHandle,
        net_bio: BioHandle,
        bio_buf_size: Int,
        is_server: Bool,
        ignore_unexpected_eof: Bool = False,
        wait_for_peer_close_notify: Bool = False,
        alpn_required: Bool = False,
        var server_guard: Optional[AcceptorSnapshotGuard] = None,
        var client_guard: Optional[ClientSslCtxGuard] = None,
        client_ex: Optional[
            MutPointer[ClientSslExData, MutUnsafeUntrackedOrigin]
        ] = None,
        var session_cache: Optional[SessionCache] = None,
        var stats: Optional[TlsStatsCollector] = None,
    ):
        self._backend = backend^
        self.ssl = ssl
        self.net_bio = net_bio
        self.bio_buf_size = bio_buf_size
        self.ignore_unexpected_eof = ignore_unexpected_eof
        self.wait_for_peer_close_notify = wait_for_peer_close_notify
        self.alpn_required = alpn_required
        self.is_server = is_server
        self.handshake_done = False
        self.read_eof = False
        self.write_shutdown = False
        self.poisoned = False
        self.last_read_err = TlsLastError()
        self.last_write_err = TlsLastError()
        self._last_dir_is_write = False
        self._server_guard = server_guard^
        self._client_guard = client_guard^
        self._session_cache = session_cache^
        self._client_ex = client_ex
        self._stats = stats^
        self._stats_handshake_recorded = False
        self._stats_session_active = False
        self._freed = False

    def __init__(out self, *, deinit move: Self):
        self._backend = move._backend^
        self.ssl = move.ssl
        self.net_bio = move.net_bio
        self.bio_buf_size = move.bio_buf_size
        self.ignore_unexpected_eof = move.ignore_unexpected_eof
        self.wait_for_peer_close_notify = move.wait_for_peer_close_notify
        self.alpn_required = move.alpn_required
        self.is_server = move.is_server
        self.handshake_done = move.handshake_done
        self.read_eof = move.read_eof
        self.write_shutdown = move.write_shutdown
        self.poisoned = move.poisoned
        self.last_read_err = move.last_read_err
        self.last_write_err = move.last_write_err
        self._last_dir_is_write = move._last_dir_is_write
        self._server_guard = move._server_guard^
        self._client_guard = move._client_guard^
        self._session_cache = move._session_cache^
        self._client_ex = move._client_ex
        self._stats = move._stats^
        self._stats_handshake_recorded = move._stats_handshake_recorded
        self._stats_session_active = move._stats_session_active
        self._freed = move._freed

    def __deinit__(deinit self):
        self._free_resources()

    def _free_resources(mut self):
        if not self._freed:
            self._freed = True
            if self._stats_session_active:
                self._stats_session_active = False
                if case .some(ref st) = self._stats:
                    st.record_session_closed()
            ref lib = self._backend.lib()
            if case .some(cex) = self._client_ex:
                _ = lib.ssl_set_ex_data(self.ssl, lib.ssl_ex_index(), None)
                lib.ssl_free(self.ssl)
                _free_client_ex(cex)
                self._client_ex = None
            else:
                lib.ssl_free(self.ssl)
            _ = lib.bio_free(self.net_bio)
            _ = lib.drain_errors()
            self._session_cache = None
            self._server_guard = None
            self._client_guard = None
            self._stats = None

    @inline(.always)
    def record_handshake_failure_if_unrecorded(mut self):
        """Records a handshake failure once on attached `TlsStatsCollector` (no-op when disabled).
        """
        if not self._stats_handshake_recorded:
            self._stats_handshake_recorded = True
            if case .some(ref st) = self._stats:
                st.record_handshake_failure()

    def free_now(mut self):
        """Deterministically releases `SSL*`, `BIO*`, and `SSL_CTX` snapshot refs immediately.
        """
        self._free_resources()

    @inline(.always)
    def has_session_cache(self) -> Bool:
        """Returns `True` if this client session attaches `ClientSslExData` for `SessionCache`.
        """
        return Bool(self._client_ex)

    @inline(.always)
    def refresh_cache_clock(mut self, now_ns: UInt64):
        """Refreshes `ClientSslExData.now_ns` so late TLS 1.3 `NewSessionTicket` arrivals record a fresh TTL.
        """
        if case .some(cex) = self._client_ex:
            cex[].now_ns = now_ns

    @staticmethod
    def new_server_raw(
        backend: OpenSsl3Backend,
        ssl_ctx: SslCtxHandle,
        *,
        bio_buf_size: Int = TlsConfig.DEFAULT_BIO_BUF_SIZE,
        ignore_unexpected_eof: Bool = False,
        wait_for_peer_close_notify: Bool = False,
        alpn_required: Bool = False,
        verify_time_secs: Optional[Int64] = None,
        var stats: Optional[TlsStatsCollector] = None,
    ) raises TlsError -> Self:
        """Creates a Sans-I/O server `TlsSession` from an externally owned `SSL_CTX*`.
        """
        if bio_buf_size < TlsConfig.MIN_BIO_BUF_SIZE:
            raise TlsError.INVALID_CONFIG
        ref lib = backend.lib()
        guard case .some(ssl) = lib.ssl_new(ssl_ctx) else:
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR
        var pair: Tuple[BioHandle, BioHandle]
        try:
            pair = backend.create_bio_pair(bio_buf_size)
        except err:
            lib.ssl_free(ssl)
            raise err
        lib.ssl_set_bio(ssl, pair[0], pair[0])
        lib.ssl_set_accept_state(ssl)
        if case .some(ts) = verify_time_secs:
            if case .some(param) = lib.ssl_get0_param(ssl):
                lib.x509_verify_param_set_time(param, ts)
        _ = lib.drain_errors()
        return Self(
            backend.copy(),
            ssl,
            pair[1],
            bio_buf_size,
            True,
            ignore_unexpected_eof=ignore_unexpected_eof,
            wait_for_peer_close_notify=wait_for_peer_close_notify,
            alpn_required=alpn_required,
            stats=stats^,
        )

    @staticmethod
    def new_server(
        backend: OpenSsl3Backend,
        var snap_guard: AcceptorSnapshotGuard,
        *,
        bio_buf_size: Int = TlsConfig.DEFAULT_BIO_BUF_SIZE,
        ignore_unexpected_eof: Bool = False,
        wait_for_peer_close_notify: Bool = False,
        alpn_required: Optional[Bool] = None,
        verify_time_secs: Optional[Int64] = None,
        var stats: Optional[TlsStatsCollector] = None,
    ) raises TlsError -> Self:
        """Creates a server `TlsSession` pinning an atomic `AcceptorSnapshotGuard`.
        """
        if bio_buf_size < TlsConfig.MIN_BIO_BUF_SIZE:
            raise TlsError.INVALID_CONFIG
        var eff_alpn_required = alpn_required.or_else(
            snap_guard.alpn_required()
        )
        var ctx = snap_guard.default_ssl_ctx()
        ref lib = backend.lib()
        guard case .some(ssl) = lib.ssl_new(ctx) else:
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR
        var pair: Tuple[BioHandle, BioHandle]
        try:
            pair = backend.create_bio_pair(bio_buf_size)
        except err:
            lib.ssl_free(ssl)
            raise err
        lib.ssl_set_bio(ssl, pair[0], pair[0])
        lib.ssl_set_accept_state(ssl)
        if case .some(ts) = verify_time_secs:
            if case .some(param) = lib.ssl_get0_param(ssl):
                lib.x509_verify_param_set_time(param, ts)
        _ = lib.drain_errors()
        return Self(
            backend.copy(),
            ssl,
            pair[1],
            bio_buf_size,
            True,
            ignore_unexpected_eof=ignore_unexpected_eof,
            wait_for_peer_close_notify=wait_for_peer_close_notify,
            alpn_required=eff_alpn_required,
            server_guard=Optional(snap_guard^),
            stats=stats^,
        )

    @staticmethod
    def new_client_raw(
        backend: OpenSsl3Backend,
        ssl_ctx: SslCtxHandle,
        server_name: StringSpan,
        *,
        verify_mode: TlsVerifyMode = TlsVerifyMode.FULL,
        sni_override: Optional[String] = None,
        disable_sni: Bool = False,
        bio_buf_size: Int = TlsConfig.DEFAULT_BIO_BUF_SIZE,
        ignore_unexpected_eof: Bool = False,
        wait_for_peer_close_notify: Bool = False,
        alpn_required: Bool = False,
        verify_time_secs: Optional[Int64] = None,
        var stats: Optional[TlsStatsCollector] = None,
    ) raises TlsError -> Self:
        """Creates a Sans-I/O client `TlsSession` from an externally owned `SSL_CTX*`.
        """
        if bio_buf_size < TlsConfig.MIN_BIO_BUF_SIZE:
            raise TlsError.INVALID_CONFIG
        ref lib = backend.lib()
        guard case .some(ssl) = lib.ssl_new(ssl_ctx) else:
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR
        try:
            configure_peer_verification(
                lib, ssl, server_name, verify_mode, sni_override, disable_sni
            )
            var pair = backend.create_bio_pair(bio_buf_size)
            lib.ssl_set_bio(ssl, pair[0], pair[0])
            lib.ssl_set_connect_state(ssl)
            if case .some(ts) = verify_time_secs:
                if case .some(param) = lib.ssl_get0_param(ssl):
                    lib.x509_verify_param_set_time(param, ts)
            _ = lib.drain_errors()
            return Self(
                backend.copy(),
                ssl,
                pair[1],
                bio_buf_size,
                False,
                ignore_unexpected_eof=ignore_unexpected_eof,
                wait_for_peer_close_notify=wait_for_peer_close_notify,
                alpn_required=alpn_required,
                stats=stats^,
            )
        except err:
            lib.ssl_free(ssl)
            raise err

    @staticmethod
    def new_client(
        backend: OpenSsl3Backend,
        var ctx_guard: ClientSslCtxGuard,
        server_name: StringSpan,
        *,
        verify_mode: TlsVerifyMode = TlsVerifyMode.FULL,
        sni_override: Optional[String] = None,
        disable_sni: Bool = False,
        bio_buf_size: Int = TlsConfig.DEFAULT_BIO_BUF_SIZE,
        ignore_unexpected_eof: Bool = False,
        wait_for_peer_close_notify: Bool = False,
        alpn_required: Bool = False,
        verify_time_secs: Optional[Int64] = None,
        var cache_key: String = String(),
        now_ns: UInt64 = 0,
        var session_cache: Optional[SessionCache] = None,
        var stats: Optional[TlsStatsCollector] = None,
    ) raises TlsError -> Self:
        """Creates a client `TlsSession` pinning `ClientSslCtxGuard` and optional session cache metadata.
        """
        if bio_buf_size < TlsConfig.MIN_BIO_BUF_SIZE:
            raise TlsError.INVALID_CONFIG
        ref lib = backend.lib()
        guard case .some(ssl) = lib.ssl_new(ctx_guard.ssl_ctx()) else:
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR

        var cex_ptr: Optional[
            MutPointer[ClientSslExData, MutUnsafeUntrackedOrigin]
        ] = None
        var active_cache: Optional[SessionCache] = session_cache^
        if not active_cache:
            active_cache = ctx_guard.owner()._session_cache.copy()
        try:
            configure_peer_verification(
                lib, ssl, server_name, verify_mode, sni_override, disable_sni
            )
            if cache_key.byte_length() > 0:
                if case .some(ref sc) = active_cache:
                    var ptr = _alloc_client_ex(
                        ClientSslExData(
                            cache_key, now_ns, Optional(sc.state_ptr())
                        )
                    )
                    cex_ptr = Optional(ptr)
                    if (
                        lib.ssl_set_ex_data(
                            ssl,
                            lib.ssl_ex_index(),
                            Optional(ptr.unsafe_bitcast[NoneType]()),
                        )
                        != 1
                    ):
                        _ = lib.drain_errors()
                        raise TlsError.OPENSSL_ERROR
                    if case .some(cached_sess) = sc.get(cache_key, now_ns):
                        _ = lib.ssl_set_session(ssl, cached_sess)
                        lib.ssl_session_free(cached_sess)
                        _ = lib.drain_errors()

            var pair = backend.create_bio_pair(bio_buf_size)
            lib.ssl_set_bio(ssl, pair[0], pair[0])
            lib.ssl_set_connect_state(ssl)
            if case .some(ts) = verify_time_secs:
                if case .some(param) = lib.ssl_get0_param(ssl):
                    lib.x509_verify_param_set_time(param, ts)
            _ = lib.drain_errors()
            return Self(
                backend.copy(),
                ssl,
                pair[1],
                bio_buf_size,
                False,
                ignore_unexpected_eof=ignore_unexpected_eof,
                wait_for_peer_close_notify=wait_for_peer_close_notify,
                alpn_required=alpn_required,
                client_guard=Optional(ctx_guard^),
                client_ex=cex_ptr,
                session_cache=active_cache^,
                stats=stats^,
            )
        except err:
            if case .some(ptr) = cex_ptr:
                _ = lib.ssl_set_ex_data(ssl, lib.ssl_ex_index(), None)
                lib.ssl_free(ssl)
                _free_client_ex(ptr)
            else:
                lib.ssl_free(ssl)
            raise err

    # ===-------------------------------------------------------------------===#
    # Verification Clock & Error Classification (LD-5 Synchronous Draining)
    # ===-------------------------------------------------------------------===#

    @inline(.always)
    def set_verify_time(mut self, unix_secs: Int64):
        """Sets the X.509 verification timestamp via `X509_VERIFY_PARAM_set_time`.
        """
        if self._freed:
            return
        ref lib = self._backend.lib()
        if case .some(param) = lib.ssl_get0_param(self.ssl):
            lib.x509_verify_param_set_time(param, unix_secs)

    def _classify_ssl_error(
        mut self,
        ret: c_int,
        is_write: Bool,
        is_handshake: Bool = False,
        is_shutdown: Bool = False,
    ) -> TlsIoStep:
        ref lib = self._backend.lib()
        var ssl_err = lib.ssl_get_error(self.ssl, ret)
        # LD-5: always drain thread-local OpenSSL error queue synchronously before yielding.
        var ossl_err = lib.drain_errors()

        if ssl_err == SSL_ERROR_WANT_READ:
            return TlsIoStep.WANT_READ
        if ssl_err == SSL_ERROR_WANT_WRITE:
            return TlsIoStep.WANT_WRITE
        if ssl_err == SSL_ERROR_ZERO_RETURN:
            self.read_eof = True
            if is_shutdown:
                return TlsIoStep.DONE
            if not is_write and not is_handshake:
                return TlsIoStep.EOF
            var err = TlsError.ZERO_RETURN
            if is_write:
                self.last_write_err.set(err, ossl_err, 0)
                self._last_dir_is_write = True
            else:
                self.last_read_err.set(err, ossl_err, 0)
                self._last_dir_is_write = False
            return TlsIoStep.ERROR(err)

        var verify_code = Int32(lib.ssl_get_verify_result(self.ssl))
        var mapped: TlsError
        if ssl_err == SSL_ERROR_SYSCALL:
            if ossl_err == 0 and ret == 0:
                if (
                    self.ignore_unexpected_eof
                    and not is_write
                    and not is_handshake
                ):
                    self.read_eof = True
                    return TlsIoStep.EOF
                mapped = TlsError.UNEXPECTED_EOF
            else:
                mapped = TlsError.SYSCALL
        else:
            # SSL_ERROR_SSL or unexpected code
            if verify_code != X509_V_OK:
                mapped = map_x509_verify_error(verify_code)
            elif is_unexpected_eof_ossl_err(ossl_err):
                if (
                    self.ignore_unexpected_eof
                    and not is_write
                    and not is_handshake
                ):
                    self.read_eof = True
                    return TlsIoStep.EOF
                mapped = TlsError.UNEXPECTED_EOF
            elif err_get_lib(ossl_err) == ERR_LIB_SSL:
                var reason = err_get_reason(ossl_err)
                if (
                    reason == _SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE
                    or reason == _SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED
                ):
                    mapped = TlsError.NO_PEER_CERT
                elif (
                    reason == _SSL_R_NO_APPLICATION_PROTOCOL
                    or reason == _SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL
                ):
                    mapped = TlsError.ALPN_MISMATCH
                elif reason == _SSL_R_TLSV1_UNRECOGNIZED_NAME:
                    mapped = TlsError.SNI_UNRECOGNIZED
                elif is_handshake or not self.handshake_done:
                    mapped = TlsError.HANDSHAKE_FAILED
                else:
                    mapped = TlsError.OPENSSL_ERROR
            elif is_handshake or not self.handshake_done:
                mapped = TlsError.HANDSHAKE_FAILED
            else:
                mapped = TlsError.OPENSSL_ERROR

        if is_write:
            self.last_write_err.set(mapped, ossl_err, verify_code)
            self._last_dir_is_write = True
        else:
            self.last_read_err.set(mapped, ossl_err, verify_code)
            self._last_dir_is_write = False
        return TlsIoStep.ERROR(mapped)

    # ===-------------------------------------------------------------------===#
    # Sans-I/O State Machine Pump Methods
    # ===-------------------------------------------------------------------===#

    def handshake_step(mut self) -> TlsIoStep:
        """Advances the TLS handshake by one non-blocking memory-BIO step."""
        if self._freed:
            self.last_read_err.set(TlsError.CLOSED)
            self._last_dir_is_write = False
            return TlsIoStep.ERROR(TlsError.CLOSED)
        if self.poisoned:
            self.last_read_err.set(TlsError.POISONED)
            self._last_dir_is_write = False
            return TlsIoStep.ERROR(TlsError.POISONED)
        if self.handshake_done:
            return TlsIoStep.DONE

        ref lib = self._backend.lib()
        var rc = lib.ssl_do_handshake(self.ssl)
        if rc == 1:
            _ = lib.drain_errors()
            var need_alpn = self.alpn_required
            if self.is_server:
                var overridden = False
                if case .some(ref sg) = self._server_guard:
                    overridden = self.alpn_required != sg.alpn_required()
                if not overridden:
                    if case .some(ex_ptr) = _recover_ctx_ex_data(self.ssl):
                        need_alpn = ex_ptr[].alpn_required
            if need_alpn:
                var alpn_ptr = ImmBytePtr.unsafe_dangling()
                var alpn_len: c_uint = 0
                lib.ssl_get0_alpn_selected(
                    self.ssl,
                    Pointer(to=alpn_ptr).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                    Pointer(to=alpn_len).unsafe_origin_cast[
                        MutUnsafeUntrackedOrigin
                    ](),
                )
                if alpn_len == 0:
                    self.last_read_err.set(TlsError.ALPN_MISMATCH)
                    self._last_dir_is_write = False
                    self.record_handshake_failure_if_unrecorded()
                    return TlsIoStep.ERROR(TlsError.ALPN_MISMATCH)
            self.handshake_done = True
            self.last_read_err.clear()
            self.last_write_err.clear()
            if not self._stats_handshake_recorded:
                self._stats_handshake_recorded = True
                if case .some(ref st) = self._stats:
                    st.record_handshake(lib.ssl_session_reused(self.ssl) == 1)
                    self._stats_session_active = True
            return TlsIoStep.DONE

        var step = self._classify_ssl_error(
            rc, is_write=False, is_handshake=True
        )
        if step.is_error():
            self.record_handshake_failure_if_unrecorded()
        return step

    def read_plaintext(mut self, dst: Span[mut=True, UInt8, _]) -> TlsIoStep:
        """Decrypts available TLS records from `rbio` into `dst` (zero alloc).
        """
        if self._freed:
            self.last_read_err.set(TlsError.CLOSED)
            self._last_dir_is_write = False
            return TlsIoStep.ERROR(TlsError.CLOSED)
        if self.poisoned:
            self.last_read_err.set(TlsError.POISONED)
            self._last_dir_is_write = False
            return TlsIoStep.ERROR(TlsError.POISONED)
        if self.read_eof:
            return TlsIoStep.EOF
        var n = len(dst)
        if n == 0:
            return TlsIoStep.BYTES(0)

        ref lib = self._backend.lib()
        var chunk = n if n <= OPENSSL_C_INT_MAX else OPENSSL_C_INT_MAX
        var ptr = (
            dst.unsafe_ptr()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        var rc = lib.ssl_read(self.ssl, ptr, c_int(chunk))
        if rc > 0:
            self.last_read_err.clear()
            if case .some(ref st) = self._stats:
                st.record_decrypted(Int(rc))
            return TlsIoStep.BYTES(Int(rc))
        return self._classify_ssl_error(rc, is_write=False)

    def write_plaintext(mut self, src: Span[UInt8, _]) -> TlsIoStep:
        """Encrypts plaintext bytes from `src` into `wbio` (zero alloc)."""
        if self._freed or self.write_shutdown:
            self.last_write_err.set(TlsError.CLOSED)
            self._last_dir_is_write = True
            return TlsIoStep.ERROR(TlsError.CLOSED)
        if self.poisoned:
            self.last_write_err.set(TlsError.POISONED)
            self._last_dir_is_write = True
            return TlsIoStep.ERROR(TlsError.POISONED)
        var n = len(src)
        if n == 0:
            return TlsIoStep.BYTES(0)

        ref lib = self._backend.lib()
        var chunk = n if n <= OPENSSL_C_INT_MAX else OPENSSL_C_INT_MAX
        var ptr = (
            src.unsafe_ptr()
            .as_imm()
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
        )
        var rc = lib.ssl_write(self.ssl, ptr, c_int(chunk))
        if rc > 0:
            self.last_write_err.clear()
            if case .some(ref st) = self._stats:
                st.record_encrypted(Int(rc))
            return TlsIoStep.BYTES(Int(rc))
        return self._classify_ssl_error(rc, is_write=True)

    def shutdown_step(mut self) -> TlsIoStep:
        """Initiates or continues TLS `close_notify` shutdown."""
        if self._freed:
            return TlsIoStep.DONE
        if self.poisoned:
            self.last_write_err.set(TlsError.POISONED)
            self._last_dir_is_write = True
            return TlsIoStep.ERROR(TlsError.POISONED)

        ref lib = self._backend.lib()
        var rc = lib.ssl_shutdown(self.ssl)
        if rc == 1:
            _ = lib.drain_errors()
            self.write_shutdown = True
            self.read_eof = True
            return TlsIoStep.DONE
        if rc == 0:
            _ = lib.drain_errors()
            self.write_shutdown = True
            return TlsIoStep.WANT_READ
        return self._classify_ssl_error(rc, is_write=True, is_shutdown=True)

    def key_update(mut self, request_peer_update: Bool = True) raises TlsError:
        """Queues a TLS 1.3 `KeyUpdate` and flushes the record into `wbio`."""
        if self._freed:
            raise TlsError.CLOSED
        if self.poisoned:
            raise TlsError.POISONED
        if not self.handshake_done:
            raise TlsError.INVALID_CONFIG

        ref lib = self._backend.lib()
        var req = (
            SSL_KEY_UPDATE_REQUESTED if request_peer_update else SSL_KEY_UPDATE_NOT_REQUESTED
        )
        if lib.ssl_key_update(self.ssl, req) != 1:
            var ossl = lib.drain_errors()
            self.last_write_err.set(TlsError.OPENSSL_ERROR, ossl, 0)
            self._last_dir_is_write = True
            raise TlsError.OPENSSL_ERROR

        var hrc = lib.ssl_do_handshake(self.ssl)
        if hrc != 1:
            var ssl_err = lib.ssl_get_error(self.ssl, hrc)
            var ossl = lib.drain_errors()
            if (
                ssl_err != SSL_ERROR_WANT_READ
                and ssl_err != SSL_ERROR_WANT_WRITE
            ):
                self.last_write_err.set(TlsError.OPENSSL_ERROR, ossl, 0)
                self._last_dir_is_write = True
                raise TlsError.OPENSSL_ERROR
        _ = lib.drain_errors()

    # ===-------------------------------------------------------------------===#
    # Zero-Copy Network-BIO Ring Operations
    # ===-------------------------------------------------------------------===#

    @inline(.always)
    def net_read_view(self) -> Span[UInt8, ImmUnsafeUntrackedOrigin]:
        if self._freed:
            return Span[UInt8, ImmUnsafeUntrackedOrigin]()
        var ptr_opt: Optional[BytePtr] = None
        var pp = Pointer(to=ptr_opt).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var n = Int(self._backend.lib().bio_nread0(self.net_bio, pp))
        if n <= 0:
            return Span[UInt8, ImmUnsafeUntrackedOrigin]()
        guard case .some(ptr) = ptr_opt else:
            return Span[UInt8, ImmUnsafeUntrackedOrigin]()
        return Span[UInt8, ImmUnsafeUntrackedOrigin](
            unsafe_ptr=ptr.as_imm(), length=n
        )

    @inline(.always)
    def net_read_commit(mut self, n: Int):
        if self._freed or n <= 0:
            return
        ref lib = self._backend.lib()
        var rem = n
        while rem > 0:
            var step = rem if rem <= OPENSSL_C_INT_MAX else OPENSSL_C_INT_MAX
            var ptr_opt: Optional[BytePtr] = None
            var pp = Pointer(to=ptr_opt).unsafe_origin_cast[
                MutUnsafeUntrackedOrigin
            ]()
            var taken = Int(lib.bio_nread(self.net_bio, pp, c_int(step)))
            if taken <= 0:
                break
            rem -= taken

    @inline(.always)
    def net_write_view(
        mut self,
    ) -> Span[mut=True, UInt8, MutUnsafeUntrackedOrigin]:
        if self._freed:
            return Span[mut=True, UInt8, MutUnsafeUntrackedOrigin]()
        var ptr_opt: Optional[BytePtr] = None
        var pp = Pointer(to=ptr_opt).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        var n = Int(self._backend.lib().bio_nwrite0(self.net_bio, pp))
        if n <= 0:
            return Span[mut=True, UInt8, MutUnsafeUntrackedOrigin]()
        guard case .some(ptr) = ptr_opt else:
            return Span[mut=True, UInt8, MutUnsafeUntrackedOrigin]()
        return Span[mut=True, UInt8, MutUnsafeUntrackedOrigin](
            unsafe_ptr=ptr, length=n
        )

    @inline(.always)
    def net_write_commit(mut self, n: Int):
        if self._freed or n <= 0:
            return
        ref lib = self._backend.lib()
        var step = n if n <= OPENSSL_C_INT_MAX else OPENSSL_C_INT_MAX
        var ptr_opt: Optional[BytePtr] = None
        var pp = Pointer(to=ptr_opt).unsafe_origin_cast[
            MutUnsafeUntrackedOrigin
        ]()
        _ = lib.bio_nwrite(self.net_bio, pp, c_int(step))

    @inline(.always)
    def net_pending(self) -> Int:
        if self._freed:
            return 0
        return Int(self._backend.lib().bio_ctrl_pending(self.net_bio))

    @inline(.always)
    def net_write_guarantee(self) -> Int:
        if self._freed:
            return 0
        return Int(
            self._backend.lib().bio_ctrl_get_write_guarantee(self.net_bio)
        )

    @inline(.always)
    def signal_transport_eof(mut self) -> Int:
        if self._freed:
            return 0
        return Int(
            self._backend.lib().bio_ctrl(
                self.net_bio, BIO_C_SHUTDOWN_WR, c_long(0), None
            )
        )

    @inline(.always)
    def sent_shutdown(self) -> Bool:
        if self._freed:
            return self.write_shutdown
        return (
            Int(self._backend.lib().ssl_get_shutdown(self.ssl))
            & Int(SSL_SENT_SHUTDOWN)
        ) != 0

    @inline(.always)
    def is_read_eof(self) -> Bool:
        return self.read_eof

    @inline(.always)
    def selected_alpn[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated ALPN protocol without heap allocation."""
        if self._freed or not self.handshake_done:
            return None
        ref lib = self._backend.lib()
        var alpn_ptr = ImmBytePtr.unsafe_dangling()
        var alpn_len: c_uint = 0
        lib.ssl_get0_alpn_selected(
            self.ssl,
            Pointer(to=alpn_ptr).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=alpn_len).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        if alpn_len == 0:
            return None
        return Optional(
            StringSpan[self_life](
                unsafe_from_utf8=Span[UInt8, self_life](
                    unsafe_ptr=alpn_ptr.unsafe_origin_cast[self_life](),
                    length=Int(alpn_len),
                )
            )
        )

    @inline(.always)
    def server_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated SNI hostname without heap allocation."""
        if self._freed or not self.handshake_done:
            return None
        ref lib = self._backend.lib()
        guard case .some(sni_cs) = lib.ssl_get_servername(
            self.ssl, TLSEXT_NAMETYPE_host_name
        ) else:
            return None
        var sni_bytes = sni_cs.as_bytes()
        if len(sni_bytes) == 0:
            return None
        return Optional(
            StringSpan[self_life](
                unsafe_from_utf8=Span[UInt8, self_life](
                    unsafe_ptr=sni_bytes.unsafe_ptr().unsafe_origin_cast[
                        self_life
                    ](),
                    length=len(sni_bytes),
                )
            )
        )

    @inline(.always)
    def cipher_name[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[StringSpan[self_life]]:
        """Returns the negotiated TLS cipher suite name without heap allocation.
        """
        if self._freed or not self.handshake_done:
            return None
        ref lib = self._backend.lib()
        guard case .some(cipher) = lib.ssl_get_current_cipher(self.ssl) else:
            return None
        guard case .some(cname) = lib.ssl_cipher_get_name(cipher) else:
            return None
        var cbytes = cname.as_bytes()
        if len(cbytes) == 0:
            return None
        return Optional(
            StringSpan[self_life](
                unsafe_from_utf8=Span[UInt8, self_life](
                    unsafe_ptr=cbytes.unsafe_ptr().unsafe_origin_cast[
                        self_life
                    ](),
                    length=len(cbytes),
                )
            )
        )

    @inline(.always)
    def peer_verified(self) -> Bool:
        """Returns `True` if a peer certificate was presented and verified cleanly (zero alloc).
        """
        if self._freed or not self.handshake_done:
            return False
        ref lib = self._backend.lib()
        if not lib.ssl_get0_peer_certificate(self.ssl):
            return False
        return lib.ssl_get_verify_result(self.ssl) == c_long(X509_V_OK)

    @inline(.always)
    def protocol_version(self) -> Optional[TlsVersion]:
        """Returns the negotiated TLS protocol version without heap allocation.
        """
        if self._freed or not self.handshake_done:
            return None
        return TlsVersion.from_wire_version(
            Int(self._backend.lib().ssl_version(self.ssl))
        )

    @inline(.always)
    def protocol_version_name(self) -> Optional[StaticString]:
        """Returns the negotiated TLS protocol version name (`"TLSv1.2"` / `"TLSv1.3"`) without heap allocation.
        """
        if case .some(ver) = self.protocol_version():
            return Optional(ver.name())
        return None

    @inline(.always)
    def is_resumed(self) -> Bool:
        """Returns `True` if this session resumed an earlier TLS session (zero alloc).
        """
        if self._freed or not self.handshake_done:
            return False
        return self._backend.lib().ssl_session_reused(self.ssl) == 1

    @inline(.always)
    def peer_ocsp_response_bytes[
        self_life: ImmOrigin
    ](ref[self_life] self) -> Optional[Span[UInt8, self_life]]:
        """Returns a zero-alloc view of the server's stapled OCSP response DER bytes, if received.
        """
        if self._freed or not self.handshake_done:
            return None
        ref lib = self._backend.lib()
        var resp_ptr_opt: Optional[ImmBytePtr] = None
        var resp_len = Int(
            lib.ssl_ctrl(
                self.ssl,
                SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP,
                c_long(0),
                Optional(
                    Pointer(to=resp_ptr_opt)
                    .unsafe_bitcast[NoneType]()
                    .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
                ),
            )
        )
        if resp_len <= 0:
            return None
        guard case .some(rp) = resp_ptr_opt else:
            return None
        return Optional(
            Span[UInt8, self_life](
                unsafe_ptr=rp.unsafe_origin_cast[self_life](),
                length=resp_len,
            )
        )

    def peer_ocsp_response(self) -> Optional[OcspResponse]:
        """Returns a copy of the peer's stapled OCSP response, if present."""
        guard case .some(sp) = self.peer_ocsp_response_bytes() else:
            return None
        return Optional(OcspResponse(_clone_bytes(sp)))

    # ===-------------------------------------------------------------------===#
    # Inspection & Cold-Path Diagnostics
    # ===-------------------------------------------------------------------===#

    @inline(.always)
    def last_read_error(self) -> TlsError:
        return self.last_read_err.tls_err

    @inline(.always)
    def last_write_error(self) -> TlsError:
        return self.last_write_err.tls_err

    @inline(.always)
    def last_tls_error(self) -> TlsError:
        if self._last_dir_is_write:
            return self.last_write_err.tls_err
        return self.last_read_err.tls_err

    @inline(.never)
    def last_error_context(self, op: StaticString = "tls") -> TlsErrorContext:
        var slot = (
            self.last_write_err if self._last_dir_is_write else self.last_read_err
        )
        return self._backend.error_context(
            slot.tls_err, op, slot.ossl_err, slot.verify_code
        )

    @inline(.never)
    def last_read_error_context(
        self, op: StaticString = "tls_read"
    ) -> TlsErrorContext:
        return self._backend.error_context(
            self.last_read_err.tls_err,
            op,
            self.last_read_err.ossl_err,
            self.last_read_err.verify_code,
        )

    @inline(.never)
    def last_write_error_context(
        self, op: StaticString = "tls_write"
    ) -> TlsErrorContext:
        return self._backend.error_context(
            self.last_write_err.tls_err,
            op,
            self.last_write_err.ossl_err,
            self.last_write_err.verify_code,
        )

    def connection_info(self) raises TlsError -> TlsConnectionInfo:
        """Extracts negotiated protocol version, cipher, ALPN, SNI, resumption, and peer cert.
        """
        if self._freed:
            raise TlsError.CLOSED
        if not self.handshake_done:
            raise TlsError.INVALID_CONFIG

        ref lib = self._backend.lib()
        var wire_ver = Int(lib.ssl_version(self.ssl))
        var version = TlsVersion.from_wire_version(wire_ver).or_else(
            TlsVersion.TLS_1_3
        )

        var cipher_name = String()
        if case .some(cipher) = lib.ssl_get_current_cipher(self.ssl):
            if case .some(cname) = lib.ssl_cipher_get_name(cipher):
                cipher_name = String(
                    StringSpan(unsafe_from_utf8=cname.as_bytes())
                )

        var alpn_opt: Optional[String] = None
        var alpn_ptr = ImmBytePtr.unsafe_dangling()
        var alpn_len: c_uint = 0
        lib.ssl_get0_alpn_selected(
            self.ssl,
            Pointer(to=alpn_ptr).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
            Pointer(to=alpn_len).unsafe_origin_cast[MutUnsafeUntrackedOrigin](),
        )
        if alpn_len > 0:
            alpn_opt = Optional(
                String(
                    StringSpan(
                        unsafe_from_utf8=Span(
                            unsafe_ptr=alpn_ptr, length=Int(alpn_len)
                        )
                    )
                )
            )

        var sni_opt: Optional[String] = None
        if case .some(sni_cs) = lib.ssl_get_servername(
            self.ssl, TLSEXT_NAMETYPE_host_name
        ):
            var sni_bytes = sni_cs.as_bytes()
            if len(sni_bytes) > 0:
                sni_opt = Optional(
                    String(StringSpan(unsafe_from_utf8=sni_bytes))
                )

        var resumed = lib.ssl_session_reused(self.ssl) == 1

        var peer_verified = False
        var peer_der: Optional[List[UInt8]] = None
        var peer_chain_der = List[List[UInt8]]()
        var peer_subj: Optional[String] = None
        var peer_iss: Optional[String] = None

        if case .some(peer_x509) = lib.ssl_get1_peer_certificate(self.ssl):
            peer_verified = lib.ssl_get_verify_result(self.ssl) == c_long(
                X509_V_OK
            )
            peer_der = _x509_to_der(lib, peer_x509)
            if case .some(ref leaf_der) = peer_der:
                peer_chain_der.append(_clone_bytes(Span(leaf_der)))

            if case .some(chain_sk) = lib.ssl_get_peer_cert_chain(self.ssl):
                var n_chain = Int(lib.openssl_sk_num(chain_sk))
                for ci in range(n_chain):
                    if case .some(cx) = lib.openssl_sk_value(
                        chain_sk, c_int(ci)
                    ):
                        if case .some(var cder) = _x509_to_der(lib, cx):
                            # Client-side SSL_get_peer_cert_chain includes leaf at
                            # index 0; server-side excludes leaf. Deduplicate index 0.
                            if (
                                ci == 0
                                and len(peer_chain_der) > 0
                                and _bytes_list_eq(peer_chain_der[0], cder)
                            ):
                                continue
                            peer_chain_der.append(cder^)

            peer_subj = _x509_name_to_string(
                lib, lib.x509_get_subject_name(peer_x509)
            )
            peer_iss = _x509_name_to_string(
                lib, lib.x509_get_issuer_name(peer_x509)
            )
            lib.x509_free(peer_x509)
            _ = lib.drain_errors()

        var peer_ocsp = self.peer_ocsp_response()

        return TlsConnectionInfo(
            version,
            cipher_name^,
            alpn_opt^,
            sni_opt^,
            resumed,
            peer_verified,
            peer_der^,
            peer_subj^,
            peer_iss^,
            peer_chain_der^,
            peer_ocsp^,
        )
