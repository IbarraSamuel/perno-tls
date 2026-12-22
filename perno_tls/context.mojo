"""OpenSSL 3.x `SSL_CTX` builders, trust store loader, hostname/IP verification, synchronous C callbacks, and wait-free SNI hot-reload snapshots."""

from std.atomic import Atomic
from std.collections.string.string_span import _get_kgen_string
from std.ffi import CStringSpan, c_int, c_long, c_size_t, c_uint
from std.memory import (
    ImmPointer,
    Layout,
    MutPointer,
    Pointer,
    ThinAllocation,
    alloc,
    dealloc,
    unsafe_memcpy,
)
from std.os import getenv, listdir
from std.os.path import exists, isdir
from std.sys import align_of

from perno import SockAddr
from perno.spi import Send, SpinLock, Sync, cpu_relax
from perno_tls._compat import forget_deinit
from perno_tls.backend.openssl3 import OpenSsl3Backend
from perno_tls.certs import (
    CertKeyPair,
    OcspResponse,
    RootCertStore,
    ascii_lower_eq,
    is_wildcard_sni_pattern,
    match_wildcard_sni_bytes,
    normalize_sni_name,
    wildcard_suffix_from_pattern,
)
from perno_tls.config import (
    ClientAuthMode,
    KeylogCallbackFn,
    TlsClientConfig,
    TlsConfig,
    TlsServerConfig,
    TlsVerifyMode,
    encode_alpn_wire,
)
from perno_tls.error import TlsError
from perno_tls.ffi.openssl3 import (
    SSL_AD_UNRECOGNIZED_NAME,
    SSL_CTRL_EXTRA_CHAIN_CERT,
    SSL_CTRL_MODE,
    SSL_CTRL_SET_MAX_PROTO_VERSION,
    SSL_CTRL_SET_MIN_PROTO_VERSION,
    SSL_CTRL_SET_SESS_CACHE_MODE,
    SSL_CTRL_SET_TLSEXT_HOSTNAME,
    SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG,
    SSL_CTRL_SET_TLSEXT_SERVERNAME_CB,
    SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB,
    SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG,
    SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP,
    SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE,
    SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER,
    SSL_MODE_ENABLE_PARTIAL_WRITE,
    SSL_MODE_RELEASE_BUFFERS,
    SSL_OP_CIPHER_SERVER_PREFERENCE,
    SSL_OP_IGNORE_UNEXPECTED_EOF,
    SSL_OP_NO_COMPRESSION,
    SSL_OP_NO_RENEGOTIATION,
    SSL_OP_NO_TICKET,
    SSL_SESS_CACHE_CLIENT,
    SSL_SESS_CACHE_NO_INTERNAL_STORE,
    SSL_SESS_CACHE_OFF,
    SSL_TLSEXT_ERR_ALERT_FATAL,
    SSL_TLSEXT_ERR_NOACK,
    SSL_TLSEXT_ERR_OK,
    SSL_VERIFY_CLIENT_ONCE,
    SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
    SSL_VERIFY_NONE,
    SSL_VERIFY_PEER,
    TLSEXT_NAMETYPE_host_name,
    TLSEXT_STATUSTYPE_ocsp,
    X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS,
    BytePtr,
    CStr,
    CStrOpt,
    FnSslGetExData,
    FnSslGetSslCtx,
    ImmBytePtr,
    Opaque,
    OpaqueOpt,
    OpenSslLib,
    ssl_ctx_ex_index_cached,
    ssl_ex_index_cached,
)
from perno_tls.session_cache import SessionCache, SessionCacheState
from perno_tls.tickets import (
    TicketKey,
    TicketKeyRing,
    TicketKeySnapshot,
    handle_ticket_key_evp_cb,
)


# ===-----------------------------------------------------------------------===#
# Process-Wide Atomic Callback Trampoline Function Slots (dlclose/dlopen safe)
# ===-----------------------------------------------------------------------===#

comptime _ZERO_U64: UInt64 = 0


@inline(.never)
def _cb_ssl_get_ssl_ctx_slot() -> (
    MutPointer[Atomic[UInt64], MutUnsafeUntrackedOrigin]
):
    var raw = Pointer[UInt64, MutUnsafeUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_tls_cb_ssl_get_ssl_ctx"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[
                UInt64, MutUnsafeUntrackedOrigin
            ]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_ZERO_U64,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


@inline(.never)
def _cb_ssl_ctx_get_ex_data_slot() -> (
    MutPointer[Atomic[UInt64], MutUnsafeUntrackedOrigin]
):
    var raw = Pointer[UInt64, MutUnsafeUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_tls_cb_ssl_ctx_get_ex_data"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[
                UInt64, MutUnsafeUntrackedOrigin
            ]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_ZERO_U64,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


@inline(.never)
def _cb_ssl_get_ex_data_slot() -> (
    MutPointer[Atomic[UInt64], MutUnsafeUntrackedOrigin]
):
    var raw = Pointer[UInt64, MutUnsafeUntrackedOrigin](
        kgen_pointer=__mlir_op.`pop.global_alloc`[
            name=_get_kgen_string["_perno_tls_cb_ssl_get_ex_data"](),
            count=Int(1).__mlir_index__(),
            _type=Pointer[
                UInt64, MutUnsafeUntrackedOrigin
            ]._mlir_kgen_pointer_type,
            alignment=align_of[UInt64]().__mlir_index__(),
            initializer=_ZERO_U64,
        ]()
    )
    return raw.unsafe_bitcast[Atomic[UInt64]]()


def _ensure_callback_abi(ref lib: OpenSslLib):
    """Refreshes atomic C-ABI trampoline pointers for the currently loaded `libssl`.

    Always updates the atomic slots rather than caching write-once across
    `dlclose()` + `dlopen()` cycles, preventing stale ASLR addresses when all
    `OpenSsl3Backend` handles in a process are dropped and later recreated.
    """
    var f1 = lib._ssl_get_ssl_ctx
    var f2 = lib._ssl_ctx_get_ex_data
    var f3 = lib._ssl_get_ex_data
    _cb_ssl_get_ssl_ctx_slot()[].store[ordering=.release](
        Pointer(to=f1).unsafe_bitcast[UInt64]()[]
    )
    _cb_ssl_ctx_get_ex_data_slot()[].store[ordering=.release](
        Pointer(to=f2).unsafe_bitcast[UInt64]()[]
    )
    _cb_ssl_get_ex_data_slot()[].store[ordering=.release](
        Pointer(to=f3).unsafe_bitcast[UInt64]()[]
    )


@inline(.always)
def _recover_ctx_ex_data(
    ssl: Opaque,
) -> Optional[ImmPointer[SslCtxExData, ImmUnsafeUntrackedOrigin]]:
    var idx = ssl_ctx_ex_index_cached()
    if idx < 0:
        return None
    var f1_bits = _cb_ssl_get_ssl_ctx_slot()[].load[ordering=.acquire]()
    var f2_bits = _cb_ssl_ctx_get_ex_data_slot()[].load[ordering=.acquire]()
    if f1_bits == UInt64(0) or f2_bits == UInt64(0):
        return None
    var get_ssl_ctx = Pointer(to=f1_bits).unsafe_bitcast[FnSslGetSslCtx]()[]
    var get_ctx_ex = Pointer(to=f2_bits).unsafe_bitcast[FnSslGetExData]()[]
    guard case .some(ssl_ctx) = get_ssl_ctx(ssl) else:
        return None
    guard case .some(raw) = get_ctx_ex(ssl_ctx, idx) else:
        return None
    return Optional(raw.unsafe_bitcast[SslCtxExData]().as_imm())


@inline(.always)
def _recover_ssl_ex_data(
    ssl: Opaque,
) -> Optional[MutPointer[ClientSslExData, MutUnsafeUntrackedOrigin]]:
    var idx = ssl_ex_index_cached()
    if idx < 0:
        return None
    var f3_bits = _cb_ssl_get_ex_data_slot()[].load[ordering=.acquire]()
    if f3_bits == UInt64(0):
        return None
    var get_ssl_ex = Pointer(to=f3_bits).unsafe_bitcast[FnSslGetExData]()[]
    guard case .some(raw) = get_ssl_ex(ssl, idx) else:
        return None
    return Optional(raw.unsafe_bitcast[ClientSslExData]())


# ===-----------------------------------------------------------------------===#
# Immutable Ex-Data Structures
# ===-----------------------------------------------------------------------===#


struct SslCtxExData(Deinitable, Movable):
    """Immutable per-`SSL_CTX` callback state attached at `ssl_ctx_ex_index()`.
    """

    var lib_ptr: ImmPointer[OpenSslLib, ImmUnsafeUntrackedOrigin]
    var alpn_wire: List[UInt8]
    var alpn_required: Bool
    var ocsp_der: List[UInt8]
    var keylog_cb: Optional[KeylogCallbackFn]
    var ticket_snapshot: Optional[
        ImmPointer[TicketKeySnapshot, ImmUnsafeUntrackedOrigin]
    ]
    var session_cache_ptr: Optional[
        MutPointer[SessionCacheState, MutUnsafeUntrackedOrigin]
    ]

    def __init__(
        out self,
        lib_ptr: ImmPointer[OpenSslLib, ImmUnsafeUntrackedOrigin],
        var alpn_wire: List[UInt8],
        alpn_required: Bool,
        var ocsp_der: List[UInt8],
        keylog_cb: Optional[KeylogCallbackFn],
        ticket_snapshot: Optional[
            ImmPointer[TicketKeySnapshot, ImmUnsafeUntrackedOrigin]
        ],
        session_cache_ptr: Optional[
            MutPointer[SessionCacheState, MutUnsafeUntrackedOrigin]
        ],
    ):
        self.lib_ptr = lib_ptr
        self.alpn_wire = alpn_wire^
        self.alpn_required = alpn_required
        self.ocsp_der = ocsp_der^
        self.keylog_cb = keylog_cb
        self.ticket_snapshot = ticket_snapshot
        self.session_cache_ptr = session_cache_ptr


struct ClientSslExData(Deinitable, Movable):
    """Per-`SSL*` metadata attached at `ssl_ex_index()` for client `new_session_cb`.
    """

    var cache_key: String
    var now_ns: UInt64
    var session_cache_ptr: Optional[
        MutPointer[SessionCacheState, MutUnsafeUntrackedOrigin]
    ]

    def __init__(
        out self,
        var cache_key: String,
        now_ns: UInt64,
        session_cache_ptr: Optional[
            MutPointer[SessionCacheState, MutUnsafeUntrackedOrigin]
        ] = None,
    ):
        self.cache_key = cache_key^
        self.now_ns = now_ns
        self.session_cache_ptr = session_cache_ptr


# ===-----------------------------------------------------------------------===#
# IP-Literal Detection & Hostname/SNI Verification
# ===-----------------------------------------------------------------------===#


def normalize_hostname_or_ip(server_name: StringSpan) -> Tuple[String, Bool]:
    """Strips optional `[...]` on IPv6 literals and classifies IP literal vs DNS name.
    """
    var b = server_name.as_bytes()
    var n = len(b)
    if n >= 2 and b[0] == UInt8(ord("[")) and b[n - 1] == UInt8(ord("]")):
        var inner = b[1 : n - 1]
        if SockAddr.is_ipv6_literal(inner):
            return (String(StringSpan(unsafe_from_utf8=inner)), True)
    if SockAddr.is_ip_literal(b):
        return (String(server_name), True)
    return (String(server_name), False)


def configure_peer_verification(
    ref lib: OpenSslLib,
    ssl: Opaque,
    server_name: StringSpan,
    verify_mode: TlsVerifyMode,
    sni_override: Optional[String] = None,
    disable_sni: Bool = False,
) raises TlsError:
    """Configures client SNI (skipping IP literals per RFC 6066) and strict host/IP SAN checks.
    """
    var norm = normalize_hostname_or_ip(server_name)
    var target = norm[0]
    var is_ip = norm[1]

    if not disable_sni:
        var sni_to_send = String()
        if case .some(ref ov) = sni_override:
            var ov_norm = normalize_hostname_or_ip(ov)
            if not ov_norm[1] and ov_norm[0].byte_length() > 0:
                sni_to_send = ov_norm[0]
        elif not is_ip and target.byte_length() > 0:
            sni_to_send = target

        if sni_to_send.byte_length() > 0:
            var sni_cstr = CStr(
                unsafe_from_ptr=sni_to_send.as_c_string_span()
                .ptr()
                .as_imm()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
            var sni_parg = Optional(
                sni_cstr.ptr()
                .unsafe_bitcast[NoneType]()
                .unsafe_mut_cast[True]()
                .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
            )
            var rc = lib.ssl_ctrl(
                ssl,
                SSL_CTRL_SET_TLSEXT_HOSTNAME,
                c_long(TLSEXT_NAMETYPE_host_name),
                sni_parg,
            )
            _ = sni_to_send^
            if rc != 1:
                _ = lib.drain_errors()
                raise TlsError.INVALID_CONFIG

    if verify_mode == TlsVerifyMode.FULL:
        if target.byte_length() == 0:
            raise TlsError.INVALID_CONFIG
        guard case .some(vparam) = lib.ssl_get0_param(ssl) else:
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR
        lib.x509_verify_param_set_hostflags(
            vparam, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS
        )
        if is_ip:
            var ip_copy = target
            var ip_cstr = CStr(
                unsafe_from_ptr=ip_copy.as_c_string_span()
                .ptr()
                .as_imm()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
            var rc = lib.x509_verify_param_set1_ip_asc(vparam, ip_cstr)
            _ = ip_copy^
            if rc != 1:
                _ = lib.drain_errors()
                raise TlsError.INVALID_CONFIG
        else:
            var host_copy = target
            var host_len = host_copy.byte_length()
            var host_cstr = CStr(
                unsafe_from_ptr=host_copy.as_c_string_span()
                .ptr()
                .as_imm()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
            var rc = lib.x509_verify_param_set1_host(
                vparam, host_cstr, c_size_t(host_len)
            )
            _ = host_copy^
            if rc != 1:
                _ = lib.drain_errors()
                raise TlsError.INVALID_CONFIG


# ===-----------------------------------------------------------------------===#
# Strictly Synchronous, Non-Throwing OpenSSL C Callbacks
# ===-----------------------------------------------------------------------===#


def _sni_servername_cb(
    ssl: Opaque,
    al: MutPointer[c_int, MutUnsafeUntrackedOrigin],
    arg: OpaqueOpt,
) abi("C") -> c_int:
    guard case .some(snap_raw) = arg else:
        return SSL_TLSEXT_ERR_OK
    var snap = snap_raw.unsafe_bitcast[SniTableSnapshot]().as_imm()
    ref lib = snap[]._backend.lib()
    var sni_opt = lib.ssl_get_servername(ssl, TLSEXT_NAMETYPE_host_name)
    guard case .some(sni_cstr) = sni_opt else:
        if snap[].strict_sni:
            al[] = SSL_AD_UNRECOGNIZED_NAME
            return SSL_TLSEXT_ERR_ALERT_FATAL
        return SSL_TLSEXT_ERR_OK

    var matched = snap[].match_domain_bytes(sni_cstr.as_bytes())
    if case .some(matched_ctx) = matched:
        _ = lib.ssl_set_ssl_ctx(ssl, matched_ctx)
        return SSL_TLSEXT_ERR_OK

    if snap[].strict_sni:
        al[] = SSL_AD_UNRECOGNIZED_NAME
        return SSL_TLSEXT_ERR_ALERT_FATAL
    return SSL_TLSEXT_ERR_OK


def _alpn_select_cb(
    ssl: Opaque,
    out_ptr: MutPointer[Optional[ImmBytePtr], MutUnsafeUntrackedOrigin],
    outlen_ptr: MutPointer[UInt8, MutUnsafeUntrackedOrigin],
    in_ptr_opt: Optional[ImmBytePtr],
    inlen: c_uint,
    arg: OpaqueOpt,
) abi("C") -> c_int:
    var ex_opt = _recover_ctx_ex_data(ssl)
    guard case .some(ex_ptr) = ex_opt else:
        return SSL_TLSEXT_ERR_NOACK

    var server_len = len(ex_ptr[].alpn_wire)
    if server_len == 0:
        return (
            SSL_TLSEXT_ERR_ALERT_FATAL if ex_ptr[].alpn_required else SSL_TLSEXT_ERR_NOACK
        )

    guard case .some(in_ptr) = in_ptr_opt else:
        return (
            SSL_TLSEXT_ERR_ALERT_FATAL if ex_ptr[].alpn_required else SSL_TLSEXT_ERR_NOACK
        )
    var client_len = Int(inlen)
    if client_len <= 0:
        return (
            SSL_TLSEXT_ERR_ALERT_FATAL if ex_ptr[].alpn_required else SSL_TLSEXT_ERR_NOACK
        )

    # Server preference order: iterate each [slen, sbytes...] entry in ex[].alpn_wire
    var si = 0
    while si < server_len:
        var slen = Int(ex_ptr[].alpn_wire[si])
        si += 1
        if slen <= 0 or si + slen > server_len:
            break

        var ci = 0
        while ci < client_len:
            var clen = Int(in_ptr[unsafe_offset=ci])
            ci += 1
            if clen <= 0 or ci + clen > client_len:
                break
            if clen == slen:
                var eq = True
                for k in range(slen):
                    if (
                        ex_ptr[].alpn_wire[si + k]
                        != in_ptr[unsafe_offset=ci + k]
                    ):
                        eq = False
                        break
                if eq:
                    out_ptr[] = Optional(in_ptr.unsafe_offset(ci))
                    outlen_ptr[] = UInt8(clen)
                    return SSL_TLSEXT_ERR_OK
            ci += clen
        si += slen

    return (
        SSL_TLSEXT_ERR_ALERT_FATAL if ex_ptr[].alpn_required else SSL_TLSEXT_ERR_NOACK
    )


def _ocsp_status_cb(ssl: Opaque, arg: OpaqueOpt) abi("C") -> c_int:
    var ex_opt = _recover_ctx_ex_data(ssl)
    guard case .some(ex_ptr) = ex_opt else:
        return SSL_TLSEXT_ERR_NOACK
    var n = len(ex_ptr[].ocsp_der)
    if n <= 0:
        return SSL_TLSEXT_ERR_NOACK

    ref lib = ex_ptr[].lib_ptr[]
    guard case .some(buf) = lib.crypto_malloc(c_size_t(n), None, c_int(0)) else:
        _ = lib.drain_errors()
        return SSL_TLSEXT_ERR_NOACK

    var bptr = buf.unsafe_bitcast[UInt8]()
    unsafe_memcpy(
        dest=bptr,
        src=ex_ptr[].ocsp_der.unsafe_ptr().as_imm(),
        count=n,
    )

    var rc = lib.ssl_ctrl(
        ssl,
        SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP,
        c_long(n),
        Optional(buf),
    )
    if rc != 1:
        _ = lib.drain_errors()
        lib.crypto_free(Optional(buf), None, c_int(0))
        return SSL_TLSEXT_ERR_NOACK
    return SSL_TLSEXT_ERR_OK


def _keylog_cb(ssl: Opaque, line_opt: CStrOpt) abi("C") -> None:
    guard case .some(line_cstr) = line_opt else:
        return
    var ex_opt = _recover_ctx_ex_data(ssl)
    guard case .some(ex_ptr) = ex_opt else:
        return
    if case .some(cb) = ex_ptr[].keylog_cb:
        var bytes = line_cstr.as_bytes()
        cb(StringSpan(unsafe_from_utf8=bytes))


def _ticket_key_evp_cb(
    ssl: Opaque,
    key_name: BytePtr,
    iv: BytePtr,
    cipher_ctx: Opaque,
    mac_ctx: Opaque,
    enc: c_int,
) abi("C") -> c_int:
    var ex_opt = _recover_ctx_ex_data(ssl)
    guard case .some(ex_ptr) = ex_opt else:
        return c_int(-1)
    guard case .some(tsnap) = ex_ptr[].ticket_snapshot else:
        return c_int(-1)
    return handle_ticket_key_evp_cb(
        ex_ptr[].lib_ptr[],
        tsnap[],
        key_name,
        iv,
        cipher_ctx,
        mac_ctx,
        enc,
    )


def _client_new_session_cb(ssl: Opaque, sess: Opaque) abi("C") -> c_int:
    var ssl_ex_opt = _recover_ssl_ex_data(ssl)
    guard case .some(client_ex) = ssl_ex_opt else:
        return c_int(0)
    if client_ex[].cache_key.byte_length() == 0:
        return c_int(0)
    var cache_ptr_opt = client_ex[].session_cache_ptr
    if not cache_ptr_opt:
        if case .some(ex_ptr) = _recover_ctx_ex_data(ssl):
            cache_ptr_opt = ex_ptr[].session_cache_ptr
    guard case .some(cache_ptr) = cache_ptr_opt else:
        return c_int(0)
    # Returning 1 transfers OpenSSL's initial SSL_SESSION reference to the cache
    # without double SSL_SESSION_up_ref; returning 0 lets OpenSSL free `sess`.
    return c_int(1) if cache_ptr[].put_raw(
        client_ex[].cache_key, sess, client_ex[].now_ns
    ) else c_int(0)


@inline(.always)
def _fn_to_opaque[F: TrivialRegisterPassable](f: F) -> OpaqueOpt:
    var local_f = f
    return Optional(Pointer(to=local_f).unsafe_bitcast[Opaque]()[])


# ===-----------------------------------------------------------------------===#
# Shared SSL_CTX Security Policy, Cert/Chain, & Trust Store Helpers
# ===-----------------------------------------------------------------------===#


def _apply_common_ssl_ctx_policy(
    ref lib: OpenSslLib, ctx: Opaque, cfg: TlsConfig, is_server: Bool
) raises TlsError:
    cfg.validate()
    var vers = cfg.resolved_versions()
    var min_v = vers[0]
    var max_v = vers[1]

    if (
        lib.ssl_ctx_ctrl(
            ctx,
            SSL_CTRL_SET_MIN_PROTO_VERSION,
            min_v.to_openssl_proto_version(),
            None,
        )
        != 1
    ):
        _ = lib.drain_errors()
        raise TlsError.INVALID_CONFIG
    if (
        lib.ssl_ctx_ctrl(
            ctx,
            SSL_CTRL_SET_MAX_PROTO_VERSION,
            max_v.to_openssl_proto_version(),
            None,
        )
        != 1
    ):
        _ = lib.drain_errors()
        raise TlsError.INVALID_CONFIG

    var ops = SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION
    if is_server:
        ops |= SSL_OP_CIPHER_SERVER_PREFERENCE
    if cfg.ignore_unexpected_eof:
        ops |= SSL_OP_IGNORE_UNEXPECTED_EOF
    _ = lib.ssl_ctx_set_options(ctx, ops)

    var mode = (
        SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER
    )
    if cfg.release_buffers:
        mode |= SSL_MODE_RELEASE_BUFFERS
    _ = lib.ssl_ctx_ctrl(ctx, SSL_CTRL_MODE, mode, None)

    var c12 = cfg.tls12_cipher_list
    if c12.byte_length() == 0:
        raise TlsError.INVALID_CONFIG
    var c12_cstr = CStr(
        unsafe_from_ptr=c12.as_c_string_span()
        .ptr()
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var rc12 = lib.ssl_ctx_set_cipher_list(ctx, c12_cstr)
    _ = c12^
    if rc12 != 1:
        _ = lib.drain_errors()
        raise TlsError.INVALID_CONFIG

    var c13 = cfg.tls13_ciphersuites
    if c13.byte_length() == 0:
        raise TlsError.INVALID_CONFIG
    var c13_cstr = CStr(
        unsafe_from_ptr=c13.as_c_string_span()
        .ptr()
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var rc13 = lib.ssl_ctx_set_ciphersuites(ctx, c13_cstr)
    _ = c13^
    if rc13 != 1:
        _ = lib.drain_errors()
        raise TlsError.INVALID_CONFIG


def _apply_cert_key_pair(
    ref lib: OpenSslLib, ctx: Opaque, cert: CertKeyPair
) raises TlsError:
    var n = cert.chain_len()
    if n <= 0:
        raise TlsError.INVALID_PEM
    if lib.ssl_ctx_use_certificate(ctx, cert.leaf_handle()) != 1:
        _ = lib.drain_errors()
        raise TlsError.INVALID_PEM
    for i in range(1, n):
        var inter = cert.extra_chain_handle(i)
        if lib.x509_up_ref(inter) != 1:
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR
        var rc = lib.ssl_ctx_ctrl(
            ctx, SSL_CTRL_EXTRA_CHAIN_CERT, c_long(0), Optional(inter)
        )
        if rc != 1:
            lib.x509_free(inter)
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR
    if lib.ssl_ctx_use_private_key(ctx, cert.pkey_handle()) != 1:
        _ = lib.drain_errors()
        raise TlsError.KEY_MISMATCH
    if lib.ssl_ctx_check_private_key(ctx) != 1:
        _ = lib.drain_errors()
        raise TlsError.KEY_MISMATCH


def _count_store_objects(ref lib: OpenSslLib, ctx: Opaque) -> Int:
    guard case .some(store) = lib.ssl_ctx_get_cert_store(ctx) else:
        return 0
    guard case .some(objs) = lib.x509_store_get0_objects(store) else:
        return 0
    var n = Int(lib.openssl_sk_num(objs))
    return n if n > 0 else 0


def _is_openssl_hash_cert_name(name: StringSpan) -> Bool:
    """Returns `True` if `name` matches OpenSSL `X509_LOOKUP_hash_dir` `<8-hex>.<digits>` naming.
    """
    var b = name.as_bytes()
    var n = len(b)
    if n < 10 or b[8] != UInt8(ord(".")):
        return False
    for i in range(8):
        var ch = b[i]
        var is_hex = (
            (ch >= UInt8(ord("0")) and ch <= UInt8(ord("9")))
            or (ch >= UInt8(ord("a")) and ch <= UInt8(ord("f")))
            or (ch >= UInt8(ord("A")) and ch <= UInt8(ord("F")))
        )
        if not is_hex:
            return False
    for i in range(9, n):
        var ch = b[i]
        if ch < UInt8(ord("0")) or ch > UInt8(ord("9")):
            return False
    return True


def _try_load_verify_file(
    ref lib: OpenSslLib, ctx: Opaque, var path: String
) -> Bool:
    if path.byte_length() == 0 or not exists(path):
        return False
    var before = _count_store_objects(lib, ctx)
    var cstr = CStr(
        unsafe_from_ptr=path.as_c_string_span()
        .ptr()
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var rc = lib.ssl_ctx_load_verify_file(ctx, cstr)
    _ = path^
    _ = lib.drain_errors()
    return rc == 1 and _count_store_objects(lib, ctx) > before


def _try_load_verify_dir(
    ref lib: OpenSslLib, ctx: Opaque, var path: String
) -> Bool:
    if path.byte_length() == 0 or not exists(path) or not isdir(path):
        return False
    var has_hashed_cert = False
    try:
        var entries = listdir(path)
        for i in range(len(entries)):
            if _is_openssl_hash_cert_name(entries[i]):
                has_hashed_cert = True
                break
    except:
        has_hashed_cert = False
    if not has_hashed_cert:
        return False
    var cstr = CStr(
        unsafe_from_ptr=path.as_c_string_span()
        .ptr()
        .as_imm()
        .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )
    var rc = lib.ssl_ctx_load_verify_dir(ctx, cstr)
    _ = path^
    _ = lib.drain_errors()
    return rc == 1


def _prewarm_trust_store(ref lib: OpenSslLib, ctx: Opaque):
    """Materializes OpenSSL 3.x lazy caches on every `X509` anchor in `ctx`'s store.
    """
    guard case .some(store) = lib.ssl_ctx_get_cert_store(ctx) else:
        return
    guard case .some(objs) = lib.x509_store_get0_objects(store) else:
        return
    var n = Int(lib.openssl_sk_num(objs))
    for i in range(n):
        if case .some(obj) = lib.openssl_sk_value(objs, c_int(i)):
            if case .some(x509) = lib.x509_object_get0_x509(obj):
                lib.prewarm_x509(x509)


def _configure_trust_store(
    ref lib: OpenSslLib,
    ctx: Opaque,
    explicit_store: Optional[RootCertStore],
) raises TlsError:
    """Loads either an explicit hermetic `RootCertStore` (zero OS probes) or system roots.
    """
    if case .some(ref store) = explicit_store:
        if store.len() <= 0:
            raise TlsError.TRUST_STORE_EMPTY
        guard case .some(x509_store) = lib.ssl_ctx_get_cert_store(ctx) else:
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR
        for i in range(store.len()):
            _ = lib.x509_store_add_cert(x509_store, store.cert_handle(i))
            _ = lib.drain_errors()
        if _count_store_objects(lib, ctx) <= 0:
            raise TlsError.TRUST_STORE_EMPTY
        _prewarm_trust_store(lib, ctx)
        return

    var env_file = getenv("SSL_CERT_FILE", "")
    var env_dir = getenv("SSL_CERT_DIR", "")
    var loaded_env_file = False
    var loaded_env_dir = False

    if env_file.byte_length() > 0:
        loaded_env_file = _try_load_verify_file(lib, ctx, env_file^)
    if env_dir.byte_length() > 0:
        loaded_env_dir = _try_load_verify_dir(lib, ctx, env_dir^)

    if not loaded_env_file and not loaded_env_dir:
        _ = lib.ssl_ctx_set_default_verify_paths(ctx)
        _ = lib.drain_errors()

    if not loaded_env_dir and _count_store_objects(lib, ctx) <= 0:
        var candidates = List[String]()
        var conda_prefix = getenv("CONDA_PREFIX", "")
        if conda_prefix.byte_length() > 0:
            candidates.append(conda_prefix + "/ssl/cert.pem")
            candidates.append(conda_prefix + "/ssl/cacert.pem")
        candidates.append(String("/etc/ssl/certs/ca-certificates.crt"))
        candidates.append(String("/etc/pki/tls/certs/ca-bundle.crt"))
        candidates.append(String("/etc/ssl/cert.pem"))
        candidates.append(String("/etc/openssl/cert.pem"))
        for i in range(len(candidates)):
            var p = candidates[i]
            _ = _try_load_verify_file(lib, ctx, p^)
            if _count_store_objects(lib, ctx) >= 1:
                break

    if not loaded_env_dir and _count_store_objects(lib, ctx) <= 0:
        raise TlsError.TRUST_STORE_EMPTY
    _prewarm_trust_store(lib, ctx)


def _alloc_ex_data(
    var ex: SslCtxExData,
) -> MutPointer[SslCtxExData, MutUnsafeUntrackedOrigin]:
    var layout = Layout[SslCtxExData].single()
    var mem = alloc(layout)
    var ptr = mem^.into_thin().unsafe_leak()
    ptr.unsafe_write(ex^)
    return ptr


def _free_ex_data(ptr: MutPointer[SslCtxExData, MutUnsafeUntrackedOrigin]):
    ptr.unsafe_deinit_pointee()
    dealloc(
        ThinAllocation[SslCtxExData](unsafe_owned_ptr=ptr).unsafe_with_layout(
            Layout[SslCtxExData].single()
        )
    )


def _build_single_server_ctx(
    ref lib: OpenSslLib,
    lib_ptr: ImmPointer[OpenSslLib, ImmUnsafeUntrackedOrigin],
    cert: CertKeyPair,
    alpn_protocols: List[String],
    alpn_required: Bool,
    ocsp_response: Optional[OcspResponse],
    cfg: TlsServerConfig,
    ticket_snapshot: Optional[
        ImmPointer[TicketKeySnapshot, ImmUnsafeUntrackedOrigin]
    ],
) raises TlsError -> Tuple[
    Opaque, MutPointer[SslCtxExData, MutUnsafeUntrackedOrigin]
]:
    guard case .some(meth) = lib.tls_server_method() else:
        _ = lib.drain_errors()
        raise TlsError.BACKEND_UNAVAILABLE
    guard case .some(ctx) = lib.ssl_ctx_new_ex(lib.libctx(), None, meth) else:
        _ = lib.drain_errors()
        raise TlsError.OPENSSL_ERROR

    try:
        _apply_common_ssl_ctx_policy(lib, ctx, cfg.tls_config, True)
        _apply_cert_key_pair(lib, ctx, cert)

        if cfg.client_auth == ClientAuthMode.NONE:
            lib.ssl_ctx_set_verify(ctx, SSL_VERIFY_NONE, None)
        elif cfg.client_auth == ClientAuthMode.OPTIONAL:
            _configure_trust_store(lib, ctx, cfg.client_ca_store)
            lib.ssl_ctx_set_verify(ctx, SSL_VERIFY_PEER, None)
        else:
            _configure_trust_store(lib, ctx, cfg.client_ca_store)
            lib.ssl_ctx_set_verify(
                ctx,
                SSL_VERIFY_PEER
                | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
                | SSL_VERIFY_CLIENT_ONCE,
                None,
            )

        # Disable OpenSSL's globally-locked internal stateful session-ID cache;
        # server-side resumption uses stateless session tickets exclusively.
        _ = lib.ssl_ctx_ctrl(
            ctx, SSL_CTRL_SET_SESS_CACHE_MODE, SSL_SESS_CACHE_OFF, None
        )

        if cfg.enable_tickets:
            _ = lib.ssl_ctx_set_timeout(ctx, c_long(cfg.ticket_timeout_secs))
            if case .some(_) = ticket_snapshot:
                if (
                    lib.ssl_ctx_set_tlsext_ticket_key_evp_cb(
                        ctx, _fn_to_opaque(_ticket_key_evp_cb)
                    )
                    != 1
                ):
                    _ = lib.drain_errors()
                    raise TlsError.OPENSSL_ERROR
        else:
            _ = lib.ssl_ctx_set_options(ctx, SSL_OP_NO_TICKET)

        var alpn_wire = encode_alpn_wire(alpn_protocols)
        var ocsp_bytes = List[UInt8]()
        if case .some(ref ocsp) = ocsp_response:
            var sp = ocsp.as_bytes()
            var sp_len = len(sp)
            if sp_len > 0:
                ocsp_bytes = List[UInt8](length=sp_len, fill=UInt8(0))
                unsafe_memcpy(
                    dest=ocsp_bytes.unsafe_ptr(),
                    src=sp.unsafe_ptr().as_imm(),
                    count=sp_len,
                )

        var ex_ptr = _alloc_ex_data(
            SslCtxExData(
                lib_ptr,
                alpn_wire^,
                alpn_required,
                ocsp_bytes^,
                cfg.tls_config.keylog_cb,
                ticket_snapshot,
                None,
            )
        )
        if (
            lib.ssl_ctx_set_ex_data(
                ctx,
                lib.ssl_ctx_ex_index(),
                Optional(ex_ptr.unsafe_bitcast[NoneType]()),
            )
            != 1
        ):
            _ = lib.drain_errors()
            _free_ex_data(ex_ptr)
            raise TlsError.OPENSSL_ERROR

        if len(ex_ptr[].alpn_wire) > 0 or ex_ptr[].alpn_required:
            lib.ssl_ctx_set_alpn_select_cb(
                ctx, _fn_to_opaque(_alpn_select_cb), None
            )

        if len(ex_ptr[].ocsp_der) > 0:
            _ = lib.ssl_ctx_callback_ctrl(
                ctx,
                SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB,
                _fn_to_opaque(_ocsp_status_cb),
            )
            _ = lib.ssl_ctx_ctrl(
                ctx, SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG, c_long(0), None
            )

        if cfg.tls_config.keylog_cb:
            lib.ssl_ctx_set_keylog_callback(ctx, _fn_to_opaque(_keylog_cb))

        return (ctx, ex_ptr)
    except err:
        lib.ssl_ctx_free(ctx)
        raise err


# ===-----------------------------------------------------------------------===#
# SniTableSnapshot & Wait-Free Atomic Hot Reload Controller
# ===-----------------------------------------------------------------------===#


struct SniTableSnapshot(Deinitable, Movable):
    """Immutable server SNI `SSL_CTX` table + pinned ticket/ALPN/OCSP metadata.
    """

    var _backend: OpenSsl3Backend
    var default_ctx: Opaque
    var exact_domains: List[String]
    var exact_ctxs: List[Opaque]
    var wildcard_suffixes: List[String]
    var wildcard_ctxs: List[Opaque]
    var all_ctxs: List[Opaque]
    var all_ex_data: List[MutPointer[SslCtxExData, MutUnsafeUntrackedOrigin]]
    var ticket_snapshot: Optional[
        MutPointer[TicketKeySnapshot, MutUnsafeUntrackedOrigin]
    ]
    var strict_sni: Bool
    var alpn_required: Bool
    var bio_buf_size: Int
    var ignore_unexpected_eof: Bool
    var wait_for_peer_close_notify: Bool

    def __init__(
        out self,
        var backend: OpenSsl3Backend,
        default_ctx: Opaque,
        var exact_domains: List[String],
        var exact_ctxs: List[Opaque],
        var wildcard_suffixes: List[String],
        var wildcard_ctxs: List[Opaque],
        var all_ctxs: List[Opaque],
        var all_ex_data: List[
            MutPointer[SslCtxExData, MutUnsafeUntrackedOrigin]
        ],
        ticket_snapshot: Optional[
            MutPointer[TicketKeySnapshot, MutUnsafeUntrackedOrigin]
        ],
        strict_sni: Bool,
        bio_buf_size: Int = TlsConfig.DEFAULT_BIO_BUF_SIZE,
        ignore_unexpected_eof: Bool = False,
        wait_for_peer_close_notify: Bool = False,
        alpn_required: Bool = False,
    ):
        self._backend = backend^
        self.default_ctx = default_ctx
        self.exact_domains = exact_domains^
        self.exact_ctxs = exact_ctxs^
        self.wildcard_suffixes = wildcard_suffixes^
        self.wildcard_ctxs = wildcard_ctxs^
        self.all_ctxs = all_ctxs^
        self.all_ex_data = all_ex_data^
        self.ticket_snapshot = ticket_snapshot
        self.strict_sni = strict_sni
        self.alpn_required = alpn_required
        self.bio_buf_size = bio_buf_size
        self.ignore_unexpected_eof = ignore_unexpected_eof
        self.wait_for_peer_close_notify = wait_for_peer_close_notify

    def __deinit__(deinit self):
        ref lib = self._backend.lib()
        for i in range(len(self.all_ctxs)):
            lib.ssl_ctx_free(self.all_ctxs[i])
        for i in range(len(self.all_ex_data)):
            _free_ex_data(self.all_ex_data[i])
        if case .some(ts_ptr) = self.ticket_snapshot:
            ts_ptr.unsafe_deinit_pointee()
            dealloc(
                ThinAllocation[TicketKeySnapshot](
                    unsafe_owned_ptr=ts_ptr
                ).unsafe_with_layout(Layout[TicketKeySnapshot].single())
            )

    @staticmethod
    def build(
        backend: OpenSsl3Backend,
        config: TlsServerConfig,
        ticket_ring: Optional[TicketKeyRing] = None,
    ) raises TlsError -> Self:
        config.validate()
        ref lib = backend.lib()
        _ensure_callback_abi(lib)
        var lib_ptr = (
            Pointer(to=lib)
            .as_imm()
            .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
        )

        var ticket_snap_ptr: Optional[
            MutPointer[TicketKeySnapshot, MutUnsafeUntrackedOrigin]
        ] = None
        var ticket_snap_imm: Optional[
            ImmPointer[TicketKeySnapshot, ImmUnsafeUntrackedOrigin]
        ] = None
        if config.enable_tickets:
            if case .some(ref ring) = ticket_ring:
                var mem = alloc(Layout[TicketKeySnapshot].single())
                var p = mem^.into_thin().unsafe_leak()
                p.unsafe_write(ring.snapshot())
                ticket_snap_ptr = Optional(p)
                ticket_snap_imm = Optional(p.as_imm())

        var all_ctxs = List[Opaque]()
        var all_ex_data = List[
            MutPointer[SslCtxExData, MutUnsafeUntrackedOrigin]
        ]()
        var exact_domains = List[String]()
        var exact_ctxs = List[Opaque]()
        var wildcard_suffixes = List[String]()
        var wildcard_ctxs = List[Opaque]()

        try:
            var def_pair = _build_single_server_ctx(
                lib,
                lib_ptr,
                config.cert,
                config.tls_config.alpn_protocols,
                config.tls_config.alpn_required,
                config.ocsp_response,
                config,
                ticket_snap_imm,
            )
            var default_ctx = def_pair[0]
            all_ctxs.append(default_ctx)
            all_ex_data.append(def_pair[1])

            for i in range(len(config.sni_entries)):
                ref entry = config.sni_entries[i]
                var norm = normalize_sni_name(entry.server_name)
                if norm.byte_length() == 0:
                    raise TlsError.INVALID_CONFIG
                var alpn: List[String]
                if case .some(ref entry_alpn) = entry.alpn_protocols:
                    alpn = entry_alpn.copy()
                else:
                    alpn = config.tls_config.alpn_protocols.copy()
                var entry_alpn_req = entry.alpn_required.or_else(
                    config.tls_config.alpn_required
                )
                var ocsp = (
                    entry.ocsp_response.copy() if entry.ocsp_response else config.ocsp_response.copy()
                )
                var pair = _build_single_server_ctx(
                    lib,
                    lib_ptr,
                    entry.cert,
                    alpn,
                    entry_alpn_req,
                    ocsp,
                    config,
                    ticket_snap_imm,
                )
                var ectx = pair[0]
                all_ctxs.append(ectx)
                all_ex_data.append(pair[1])

                if "*" in norm:
                    if not is_wildcard_sni_pattern(norm):
                        raise TlsError.INVALID_CONFIG
                    wildcard_suffixes.append(wildcard_suffix_from_pattern(norm))
                    wildcard_ctxs.append(ectx)
                else:
                    exact_domains.append(norm^)
                    exact_ctxs.append(ectx)

            return Self(
                backend.copy(),
                default_ctx,
                exact_domains^,
                exact_ctxs^,
                wildcard_suffixes^,
                wildcard_ctxs^,
                all_ctxs^,
                all_ex_data^,
                ticket_snap_ptr,
                config.strict_sni,
                config.tls_config.bio_buf_size,
                config.tls_config.ignore_unexpected_eof,
                config.tls_config.wait_for_peer_close_notify,
                config.tls_config.alpn_required,
            )
        except err:
            for i in range(len(all_ctxs)):
                lib.ssl_ctx_free(all_ctxs[i])
            for i in range(len(all_ex_data)):
                _free_ex_data(all_ex_data[i])
            if case .some(ts_ptr) = ticket_snap_ptr:
                ts_ptr.unsafe_deinit_pointee()
                dealloc(
                    ThinAllocation[TicketKeySnapshot](
                        unsafe_owned_ptr=ts_ptr
                    ).unsafe_with_layout(Layout[TicketKeySnapshot].single())
                )
            raise err

    def install_sni_callback_at_self(mut self) raises TlsError:
        """Installs `SSL_CTX_set_tlsext_servername_callback` pointing at stable `self`.
        """
        ref lib = self._backend.lib()
        var self_arg = Optional(
            Pointer(to=self)
            .unsafe_bitcast[NoneType]()
            .unsafe_origin_cast[MutUnsafeUntrackedOrigin]()
        )
        if (
            lib.ssl_ctx_callback_ctrl(
                self.default_ctx,
                SSL_CTRL_SET_TLSEXT_SERVERNAME_CB,
                _fn_to_opaque(_sni_servername_cb),
            )
            != 1
        ):
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR
        if (
            lib.ssl_ctx_ctrl(
                self.default_ctx,
                SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG,
                c_long(0),
                self_arg,
            )
            != 1
        ):
            _ = lib.drain_errors()
            raise TlsError.OPENSSL_ERROR

    @inline(.always)
    def match_domain_bytes(self, sni_bytes: Span[UInt8, _]) -> Optional[Opaque]:
        for i in range(len(self.exact_domains)):
            if ascii_lower_eq(sni_bytes, self.exact_domains[i].as_bytes()):
                return Optional(self.exact_ctxs[i])
        for i in range(len(self.wildcard_suffixes)):
            if match_wildcard_sni_bytes(
                sni_bytes, self.wildcard_suffixes[i].as_bytes()
            ):
                return Optional(self.wildcard_ctxs[i])
        return None

    def match_domain(self, sni: StringSpan) -> Optional[Opaque]:
        return self.match_domain_bytes(sni.as_bytes())

    @inline(.always)
    def default_ssl_ctx(self) -> Opaque:
        return self.default_ctx


struct AcceptorSnapshotBox(Deinitable, not Movable):
    """Heap-allocated refcounted box holding an immutable `SniTableSnapshot`."""

    var refs: Atomic[UInt64]
    var snapshot: SniTableSnapshot

    def __init__(out self, var snapshot: SniTableSnapshot):
        self.refs = Atomic[UInt64](UInt64(1))
        self.snapshot = snapshot^


def _alloc_snapshot_box(
    var snapshot: SniTableSnapshot,
) raises TlsError -> MutPointer[AcceptorSnapshotBox, MutUnsafeUntrackedOrigin]:
    var layout = Layout[AcceptorSnapshotBox].single()
    var mem = alloc(layout)
    var ptr = mem^.into_thin().unsafe_leak()

    def _init_atomic_one() -> Atomic[UInt64]:
        return Atomic[UInt64](UInt64(1))

    Pointer(to=ptr[].refs).unsafe_write(init_with=_init_atomic_one)
    Pointer(to=ptr[].snapshot).unsafe_write(snapshot^)
    try:
        ptr[].snapshot.install_sni_callback_at_self()
    except err:
        ptr.unsafe_deinit_pointee()
        dealloc(
            ThinAllocation[AcceptorSnapshotBox](
                unsafe_owned_ptr=ptr
            ).unsafe_with_layout(layout)
        )
        raise err
    return ptr


@inline(.always)
def _release_snapshot_box(
    box: MutPointer[AcceptorSnapshotBox, MutUnsafeUntrackedOrigin],
):
    if box[].refs.fetch_sub[ordering=.acquire_release](UInt64(1)) == UInt64(1):
        box.unsafe_deinit_pointee()
        dealloc(
            ThinAllocation[AcceptorSnapshotBox](
                unsafe_owned_ptr=box
            ).unsafe_with_layout(Layout[AcceptorSnapshotBox].single())
        )


struct AcceptorSnapshotGuard(Copyable, Deinitable, Movable, Send):
    """Refcounted pin keeping a `SniTableSnapshot` and its `SSL_CTX*`s alive for a connection.
    """

    var _box: MutPointer[AcceptorSnapshotBox, MutUnsafeUntrackedOrigin]

    @inline(.always)
    def __init__(
        out self, box: MutPointer[AcceptorSnapshotBox, MutUnsafeUntrackedOrigin]
    ):
        self._box = box

    @inline(.always)
    def __init__(out self, *, copy: Self):
        _ = copy._box[].refs.fetch_add[ordering=.relaxed](UInt64(1))
        self._box = copy._box

    @inline(.always)
    def __deinit__(deinit self):
        _release_snapshot_box(self._box)

    @inline(.always)
    def snapshot(ref self) -> ref[self] SniTableSnapshot:
        return self._box[].snapshot

    @inline(.always)
    def default_ssl_ctx(self) -> Opaque:
        return self._box[].snapshot.default_ctx

    @inline(.always)
    def ref_count(self) -> UInt64:
        return self._box[].refs.load[ordering=.acquire]()

    @inline(.always)
    def bio_buf_size(self) -> Int:
        return self._box[].snapshot.bio_buf_size

    @inline(.always)
    def ignore_unexpected_eof(self) -> Bool:
        return self._box[].snapshot.ignore_unexpected_eof

    @inline(.always)
    def wait_for_peer_close_notify(self) -> Bool:
        return self._box[].snapshot.wait_for_peer_close_notify

    @inline(.always)
    def alpn_required(self) -> Bool:
        return self._box[].snapshot.alpn_required


struct ServerSnapshotController(Deinitable, not Movable, Sync):
    """Wait-free reader / atomic writer controller backing `TlsAcceptor`.

    Retains active `TlsServerConfig` and `TicketKeyRing` so both `reload()` and
    `rotate_ticket_keys()` preserve certs, SNI, ALPN, mTLS, OCSP, and keylog.
    """

    var _backend: OpenSsl3Backend
    var _config: TlsServerConfig
    var _ticket_ring: Optional[TicketKeyRing]
    var _current: Atomic[UInt64]
    var _acquiring: Atomic[UInt64]
    var _reload_lock: SpinLock
    var _config_gen: Atomic[UInt64]
    var _ticket_gen: Atomic[UInt64]
    var _ticket_key_count: Atomic[UInt64]

    @staticmethod
    def init_in_place(
        ptr: MutPointer[Self, _],
        var backend: OpenSsl3Backend,
        var config: TlsServerConfig,
    ) raises TlsError:
        """Initializes a `ServerSnapshotController` directly in uninitialized memory at `ptr`.

        Validates `config`, creates the optional `TicketKeyRing`, and builds the
        initial `SniTableSnapshot` before writing any field to `ptr`. If this
        method raises `TlsError`, `ptr` remains uninitialized with zero leaked
        OpenSSL resources.
        """
        config.validate()
        var ring: Optional[TicketKeyRing] = None
        var key_count: UInt64 = 0
        if config.enable_tickets:
            var created = TicketKeyRing(backend)
            key_count = UInt64(created.total_keys())
            ring = Optional(created^)
        var snap = SniTableSnapshot.build(backend, config, ring)
        var box = _alloc_snapshot_box(snap^)
        var cur_addr = UInt64(Int(box))

        def _init_cur() {imm cur_addr} -> Atomic[UInt64]:
            return Atomic[UInt64](cur_addr)

        def _init_key_cnt() {imm key_count} -> Atomic[UInt64]:
            return Atomic[UInt64](key_count)

        def _init_zero() -> Atomic[UInt64]:
            return Atomic[UInt64](UInt64(0))

        def _init_lock() -> SpinLock:
            return SpinLock()

        Pointer(to=ptr[]._backend).unsafe_write(backend^)
        Pointer(to=ptr[]._config).unsafe_write(config^)
        Pointer(to=ptr[]._ticket_ring).unsafe_write(ring^)
        Pointer(to=ptr[]._current).unsafe_write(init_with=_init_cur)
        Pointer(to=ptr[]._acquiring).unsafe_write(init_with=_init_zero)
        Pointer(to=ptr[]._reload_lock).unsafe_write(init_with=_init_lock)
        Pointer(to=ptr[]._config_gen).unsafe_write(init_with=_init_zero)
        Pointer(to=ptr[]._ticket_gen).unsafe_write(init_with=_init_zero)
        Pointer(to=ptr[]._ticket_key_count).unsafe_write(
            init_with=_init_key_cnt
        )

    def __init__(
        out self,
        var backend: OpenSsl3Backend,
        var config: TlsServerConfig,
    ) raises TlsError:
        config.validate()
        var ring: Optional[TicketKeyRing] = None
        var key_count: UInt64 = 0
        if config.enable_tickets:
            var created = TicketKeyRing(backend)
            key_count = UInt64(created.total_keys())
            ring = Optional(created^)
        var snap = SniTableSnapshot.build(backend, config, ring)
        var box = _alloc_snapshot_box(snap^)
        self._backend = backend^
        self._config = config^
        self._ticket_ring = ring^
        self._current = Atomic[UInt64](UInt64(Int(box)))
        self._acquiring = Atomic[UInt64](UInt64(0))
        self._reload_lock = SpinLock()
        self._config_gen = Atomic[UInt64](UInt64(0))
        self._ticket_gen = Atomic[UInt64](UInt64(0))
        self._ticket_key_count = Atomic[UInt64](key_count)

    def __deinit__(deinit self):
        var addr = self._current.load[ordering=.acquire]()
        var box = MutPointer[AcceptorSnapshotBox, MutUnsafeUntrackedOrigin](
            unsafe_from_address=Int(addr)
        )
        _release_snapshot_box(box)

    @inline(.always)
    def acquire(mut self) -> AcceptorSnapshotGuard:
        """Wait-free snapshot acquire: never acquires `_reload_lock`."""
        _ = self._acquiring.fetch_add[ordering=.sequential](UInt64(1))
        var addr = self._current.load[ordering=.sequential]()
        var box = MutPointer[AcceptorSnapshotBox, MutUnsafeUntrackedOrigin](
            unsafe_from_address=Int(addr)
        )
        _ = box[].refs.fetch_add[ordering=.relaxed](UInt64(1))
        _ = self._acquiring.fetch_sub[ordering=.release](UInt64(1))
        return AcceptorSnapshotGuard(box)

    def _swap_and_release_old(
        mut self,
        new_box: MutPointer[AcceptorSnapshotBox, MutUnsafeUntrackedOrigin],
    ):
        var old_addr = self._current.load[ordering=.acquire]()
        while not self._current.compare_exchange[
            success_ordering=.sequential,
            failure_ordering=.sequential,
        ](old_addr, UInt64(Int(new_box))):
            pass
        var old_box = MutPointer[AcceptorSnapshotBox, MutUnsafeUntrackedOrigin](
            unsafe_from_address=Int(old_addr)
        )
        while self._acquiring.load[ordering=.sequential]() != UInt64(0):
            cpu_relax()
        self._reload_lock.unlock()
        _release_snapshot_box(old_box)

    def reload(mut self, var new_config: TlsServerConfig) raises TlsError:
        """Atomically swaps active `SniTableSnapshot` while preserving `TicketKeyRing`.

        Constructs all `SSL_CTX` objects completely outside `_reload_lock` and
        commits under a brief generation-checked critical section.
        """
        new_config.validate()

        while True:
            self._reload_lock.lock()
            var observed_ticket_gen = self._ticket_gen.load[ordering=.relaxed]()
            var next_ring = self._ticket_ring.copy()
            self._reload_lock.unlock()

            if new_config.enable_tickets and not next_ring:
                next_ring = Optional(TicketKeyRing(self._backend))

            var snap = SniTableSnapshot.build(
                self._backend, new_config, next_ring
            )
            var new_box = _alloc_snapshot_box(snap^)

            self._reload_lock.lock()
            if (
                self._ticket_gen.load[ordering=.relaxed]()
                == observed_ticket_gen
            ):
                var next_key_count: UInt64 = 0
                if case .some(ref nr) = next_ring:
                    next_key_count = UInt64(nr.total_keys())
                self._ticket_ring = next_ring^
                self._config = new_config^
                self._ticket_key_count.store[ordering=.release](next_key_count)
                var next_config_gen = self._config_gen.load[
                    ordering=.relaxed
                ]() + UInt64(1)
                self._config_gen.store[ordering=.release](next_config_gen)
                self._swap_and_release_old(new_box)
                return
            self._reload_lock.unlock()
            _release_snapshot_box(new_box)

    def rotate_ticket_keys(
        mut self, var new_primary: TicketKey
    ) raises TlsError:
        """Rotates `TicketKeyRing` and rebuilds `SniTableSnapshot` preserving active certs/config.

        Builds the replacement snapshot completely outside `_reload_lock`.
        """
        while True:
            self._reload_lock.lock()
            var observed_config_gen = self._config_gen.load[ordering=.relaxed]()
            var observed_ticket_gen = self._ticket_gen.load[ordering=.relaxed]()
            var cfg_copy = self._config.copy()
            var base_ring = self._ticket_ring.copy()
            self._reload_lock.unlock()

            var next_ring: TicketKeyRing
            if case .some(ref existing_ring) = base_ring:
                next_ring = existing_ring.copy()
                next_ring.rotate(new_primary.copy())
            else:
                next_ring = TicketKeyRing(self._backend, new_primary.copy())

            var ring_opt = Optional(next_ring.copy())
            var snap = SniTableSnapshot.build(self._backend, cfg_copy, ring_opt)
            var new_box = _alloc_snapshot_box(snap^)

            self._reload_lock.lock()
            if (
                self._config_gen.load[ordering=.relaxed]()
                == observed_config_gen
                and self._ticket_gen.load[ordering=.relaxed]()
                == observed_ticket_gen
            ):
                var next_key_count = UInt64(next_ring.total_keys())
                self._ticket_ring = Optional(next_ring^)
                self._ticket_key_count.store[ordering=.release](next_key_count)
                var next_ticket_gen = self._ticket_gen.load[
                    ordering=.relaxed
                ]() + UInt64(1)
                self._ticket_gen.store[ordering=.release](next_ticket_gen)
                self._swap_and_release_old(new_box)
                return
            self._reload_lock.unlock()
            _release_snapshot_box(new_box)

    @inline(.always)
    def backend(self) -> OpenSsl3Backend:
        return self._backend.copy()

    @inline(.always)
    def reload_count(self) -> UInt64:
        """Returns the number of committed `reload()` swaps (wait-free)."""
        return self._config_gen.load[ordering=.acquire]()

    @inline(.always)
    def ticket_rotation_count(self) -> UInt64:
        """Returns the number of committed `rotate_ticket_keys*()` swaps (wait-free).
        """
        return self._ticket_gen.load[ordering=.acquire]()

    @inline(.always)
    def ticket_ring_total_keys(self) -> Int:
        """Returns the active ticket key ring size (wait-free atomic load)."""
        return Int(self._ticket_key_count.load[ordering=.acquire]())


# ===-----------------------------------------------------------------------===#
# Client SSL_CTX Owner
# ===-----------------------------------------------------------------------===#


def _build_client_ssl_ctx_parts(
    backend: OpenSsl3Backend,
    config: TlsClientConfig,
    ref session_cache: Optional[SessionCache],
) raises TlsError -> Tuple[
    Opaque, MutPointer[SslCtxExData, MutUnsafeUntrackedOrigin]
]:
    config.validate()
    ref lib = backend.lib()
    _ensure_callback_abi(lib)
    var lib_ptr = (
        Pointer(to=lib).as_imm().unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
    )

    guard case .some(meth) = lib.tls_client_method() else:
        _ = lib.drain_errors()
        raise TlsError.BACKEND_UNAVAILABLE
    guard case .some(ctx) = lib.ssl_ctx_new_ex(lib.libctx(), None, meth) else:
        _ = lib.drain_errors()
        raise TlsError.OPENSSL_ERROR

    try:
        _apply_common_ssl_ctx_policy(lib, ctx, config.tls_config, False)

        if config.verify_mode == TlsVerifyMode.INSECURE_SKIP_VERIFY:
            lib.ssl_ctx_set_verify(ctx, SSL_VERIFY_NONE, None)
        else:
            _configure_trust_store(lib, ctx, config.root_store)
            lib.ssl_ctx_set_verify(ctx, SSL_VERIFY_PEER, None)

        if case .some(ref ccert) = config.client_cert:
            _apply_cert_key_pair(lib, ctx, ccert)

        if config.request_ocsp_staple:
            _ = lib.ssl_ctx_ctrl(
                ctx,
                SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE,
                TLSEXT_STATUSTYPE_ocsp,
                None,
            )

        var alpn_wire = encode_alpn_wire(config.tls_config.alpn_protocols)
        if len(alpn_wire) > 0:
            var ptr = (
                alpn_wire.unsafe_ptr()
                .as_imm()
                .unsafe_origin_cast[ImmUnsafeUntrackedOrigin]()
            )
            var rc = lib.ssl_ctx_set_alpn_protos(
                ctx, ptr, c_uint(len(alpn_wire))
            )
            if rc != 0:
                _ = lib.drain_errors()
                raise TlsError.INVALID_CONFIG

        var cache_ptr: Optional[
            MutPointer[SessionCacheState, MutUnsafeUntrackedOrigin]
        ] = None
        if case .some(ref sc) = session_cache:
            if sc.capacity() > 0 and config.session_cache.ttl.as_ns() > 0:
                cache_ptr = Optional(sc.state_ptr())
                _ = lib.ssl_ctx_ctrl(
                    ctx,
                    SSL_CTRL_SET_SESS_CACHE_MODE,
                    SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE,
                    None,
                )
                lib.ssl_ctx_sess_set_new_cb(
                    ctx, _fn_to_opaque(_client_new_session_cb)
                )
            else:
                _ = lib.ssl_ctx_ctrl(
                    ctx,
                    SSL_CTRL_SET_SESS_CACHE_MODE,
                    SSL_SESS_CACHE_OFF,
                    None,
                )
        else:
            _ = lib.ssl_ctx_ctrl(
                ctx, SSL_CTRL_SET_SESS_CACHE_MODE, SSL_SESS_CACHE_OFF, None
            )

        var ex_ptr = _alloc_ex_data(
            SslCtxExData(
                lib_ptr,
                alpn_wire^,
                config.tls_config.alpn_required,
                List[UInt8](),
                config.tls_config.keylog_cb,
                None,
                cache_ptr,
            )
        )
        if (
            lib.ssl_ctx_set_ex_data(
                ctx,
                lib.ssl_ctx_ex_index(),
                Optional(ex_ptr.unsafe_bitcast[NoneType]()),
            )
            != 1
        ):
            _ = lib.drain_errors()
            _free_ex_data(ex_ptr)
            raise TlsError.OPENSSL_ERROR

        if config.tls_config.keylog_cb:
            lib.ssl_ctx_set_keylog_callback(ctx, _fn_to_opaque(_keylog_cb))

        return (ctx, ex_ptr)
    except err:
        lib.ssl_ctx_free(ctx)
        raise err


struct ClientSslCtxOwner(Deinitable, not Movable, Sync):
    """Owns a client `SSL_CTX*`, its `_SslCtxExData*`, and optional `SessionCache`.
    """

    var _backend: OpenSsl3Backend
    var ctx: Opaque
    var _ex_data: MutPointer[SslCtxExData, MutUnsafeUntrackedOrigin]
    var _session_cache: Optional[SessionCache]

    def __init__(
        out self,
        var backend: OpenSsl3Backend,
        ctx: Opaque,
        ex_data: MutPointer[SslCtxExData, MutUnsafeUntrackedOrigin],
        var session_cache: Optional[SessionCache],
    ):
        self._backend = backend^
        self.ctx = ctx
        self._ex_data = ex_data
        self._session_cache = session_cache^

    def __deinit__(deinit self):
        ref lib = self._backend.lib()
        lib.ssl_ctx_free(self.ctx)
        _free_ex_data(self._ex_data)

    @staticmethod
    def init_in_place(
        ptr: MutPointer[Self, _],
        backend: OpenSsl3Backend,
        config: TlsClientConfig,
        var session_cache: Optional[SessionCache] = None,
    ) raises TlsError:
        """Builds and initializes a `ClientSslCtxOwner` directly in uninitialized memory at `ptr`.

        All fallible OpenSSL `SSL_CTX`, trust-store, and ex-data construction
        completes before any field is written to `ptr`. If this method raises
        `TlsError`, `ptr` remains uninitialized with zero leaked resources.
        """
        var parts = _build_client_ssl_ctx_parts(backend, config, session_cache)
        Pointer(to=ptr[]._backend).unsafe_write(backend.copy())
        ptr[].ctx = parts[0]
        ptr[]._ex_data = parts[1]
        Pointer(to=ptr[]._session_cache).unsafe_write(session_cache^)

    @staticmethod
    def init_in_place(
        ptr: MutPointer[Self, _],
        var existing: Self,
    ):
        """Places an already-built `ClientSslCtxOwner` into uninitialized memory at `ptr`.
        """
        Pointer(to=ptr[]._backend).unsafe_write(
            Pointer(to=existing._backend).unsafe_take_pointee()
        )
        ptr[].ctx = existing.ctx
        ptr[]._ex_data = existing._ex_data
        Pointer(to=ptr[]._session_cache).unsafe_write(
            Pointer(to=existing._session_cache).unsafe_take_pointee()
        )
        forget_deinit(existing^)

    @staticmethod
    def build(
        backend: OpenSsl3Backend,
        config: TlsClientConfig,
        var session_cache: Optional[SessionCache] = None,
    ) raises TlsError -> Self:
        var parts = _build_client_ssl_ctx_parts(backend, config, session_cache)
        return Self(backend.copy(), parts[0], parts[1], session_cache^)
